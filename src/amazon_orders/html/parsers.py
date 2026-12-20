"""Stateless BeautifulSoup4 HTML extractors for supported Amazon order & payment views."""

from __future__ import annotations

import datetime as _dt
from decimal import Decimal, InvalidOperation, localcontext
import re
from typing import Any, Literal, TypeVar
from urllib.parse import parse_qs, unquote, urlsplit

from bs4 import BeautifulSoup, Tag
from pydantic import ValidationError

from amazon_orders.contract.currencies import ISO_4217_CURRENCIES
from amazon_orders.contract.models import (
    MAX_DECIMAL_DIGITS,
    CoverageEntry,
    DeliveryGroup,
    DeliveryGroupLine,
    Merchant,
    MoneyAdjustment,
    MoneyCredit,
    MoneyDebit,
    MoneyMagnitude,
    OrderAdjustment,
    OrderCoverage,
    OrderLine,
    OrderTotal,
    PlannedTender,
    ProductId,
    TenderHint,
    TotalBasis,
    TransactionStatus,
    format_model_validation_error,
)
from amazon_orders.sources import PageDocument, PageView

from .detectors import detect_view_from_soup, parse_safe_soup
from .errors import HtmlParseError
from .types import ParsedOrderLink, ParsedOrderView, ParsedPage, ParsedTransactionRow

_TModel = TypeVar("_TModel")

# ---------------------------------------------------------------------------
# Strict Regexes & Normalization Tables
# ---------------------------------------------------------------------------

_WS_RE = re.compile(r"[\s\u00a0]+")
_ORDER_ID_RE = re.compile(
    r"(?<![A-Za-z0-9])((?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7})(?![A-Za-z0-9])",
    re.ASCII,
)
_ORDER_ID_EXACT_RE = re.compile(r"\A(?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7}\Z", re.ASCII)
_ASIN_RE = re.compile(r"\A(?:B0[A-Z0-9]{8}|\d{9}[\dX])\Z", re.ASCII)
_PRODUCT_PATH_RE = re.compile(
    r"\A(?:/[^/?#]+)*/(?:dp|gp/product|gp/aw/d|exec/obidos/ASIN|o/ASIN)/([A-Za-z0-9]{10})(?:/.*)?\Z",
    re.IGNORECASE,
)
_EXPLICIT_ASIN_TEXT_RE = re.compile(r"\bASIN\s*[:#]?\s*(B0[A-Z0-9]{8}|\d{9}[\dX])\b", re.ASCII)

# Full unmasked PAN detector across spaces, dashes, dots, underscores, slashes (13..19 digits)
_UNMASKED_PAN_RE = re.compile(r"(?<!\d)(?:\d[\s.\-_/\u00a0]?){13,19}(?!\d)", re.ASCII)
_SENSITIVE_TOKEN_RE = re.compile(
    r"(?:session[-_]?id|session[-_]?token|ubid-main|at-main|x-main|sess-at-main|csrf[-_]?token|cookie)\s*[:=]?",
    re.IGNORECASE,
)

# Strict order-detail URL paths & allowlisted query param names for safe order link extraction
_ORDER_DETAIL_HREF_PATHS: frozenset[str] = frozenset(
    {
        "/gp/your-account/order-details",
        "/your-orders/order-details",
        "/gp/css/summary/print.html",
        "/gp/digital/your-account/order-summary.html",
    }
)
_ORDER_ID_QUERY_PARAMS: frozenset[str] = frozenset({"orderid", "order_id", "oid"})

# Strict bounded ASCII integers (never accepts Unicode superscripts or PAN-length numbers)
_ASCII_POS_INT_RE = re.compile(r"\A[1-9]\d{0,3}\Z", re.ASCII)
_ASCII_NONNEG_INT_RE = re.compile(r"\A\d{1,4}\Z", re.ASCII)
_SAFE_TX_SOURCE_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{2,47}\Z", re.ASCII)
_TX_SOURCE_ID_FORBIDDEN_WORDS: tuple[str, ...] = (
    "session",
    "token",
    "cookie",
    "csrf",
    "ubid",
    "secret",
    "password",
    "auth",
)

# Money parsing (most specific numeric form first + strict trailing boundary rejecting truncation/scientific)
_CURRENCY_SYMBOL_MAP: dict[str, str] = {
    "$": "USD",
    "US$": "USD",
    "CA$": "CAD",
    "CDN$": "CAD",
    "C$": "CAD",
    "AU$": "AUD",
    "A$": "AUD",
    "NZ$": "NZD",
    "£": "GBP",
    "€": "EUR",
    "¥": "JPY",
}
_NUM_TOKEN = (
    r"(?:"
    r"\d{1,3}(?:,\d{3})+(?:\.\d+)?|"
    r"\d{1,3}(?:\.\d{3})+,\d{2}|"
    r"\d+,\d{2}|"
    r"\d+(?:\.\d+)?"
    r")(?![0-9.,eE])"
)
_MONEY_RE = re.compile(
    r"(?P<paren_open>\()?"
    r"(?P<sign1>[+−-])?\s*"
    r"(?:"
    rf"(?P<sym>CDN\$|US\$|CA\$|AU\$|NZ\$|C\$|A\$|[$£€¥])\s*(?P<sign2>[+−-])?\s*(?P<num1>{_NUM_TOKEN})"
    r"|"
    rf"(?<![A-Za-z])(?P<iso1>[A-Z]{{3}})\s+(?P<sign3>[+−-])?\s*(?P<num2>{_NUM_TOKEN})"
    r"|"
    rf"(?<![0-9.,])(?P<num3>{_NUM_TOKEN})(?:\s+(?P<iso2>[A-Z]{{3}})(?![A-Za-z])|\s*(?P<sym2>[€£¥]))"
    r")"
    r"(?P<paren_close>\))?",
    re.ASCII,
)

# Date parsing
_MONTHS: dict[str, int] = {
    "january": 1,
    "jan": 1,
    "february": 2,
    "feb": 2,
    "march": 3,
    "mar": 3,
    "april": 4,
    "apr": 4,
    "may": 5,
    "june": 6,
    "jun": 6,
    "july": 7,
    "jul": 7,
    "august": 8,
    "aug": 8,
    "september": 9,
    "sept": 9,
    "sep": 9,
    "october": 10,
    "oct": 10,
    "november": 11,
    "nov": 11,
    "december": 12,
    "dec": 12,
}
_MONTH_ALT = "|".join(sorted(_MONTHS.keys(), key=len, reverse=True))
_DATE_ISO_RE = re.compile(r"\b(?P<y>(?:19|20)\d{2})-(?P<m>0[1-9]|1[0-2])-(?P<d>0[1-9]|[12]\d|3[01])\b", re.ASCII)
_DATE_MDY_TEXT_RE = re.compile(
    rf"\b(?P<mon>{_MONTH_ALT})\.?\s+(?P<d>0?[1-9]|[12]\d|3[01]),\s*(?P<y>(?:19|20)\d{{2}})\b",
    re.IGNORECASE | re.ASCII,
)
_DATE_DMY_TEXT_RE = re.compile(
    rf"\b(?P<d>0?[1-9]|[12]\d|3[01])\s+(?P<mon>{_MONTH_ALT})\.?\s+(?P<y>(?:19|20)\d{{2}})\b",
    re.IGNORECASE | re.ASCII,
)
_DATE_SLASH_RE = re.compile(
    r"\b(?P<m>0?[1-9]|1[0-2])/(?P<d>0?[1-9]|[12]\d|3[01])/(?P<y>(?:19|20)\d{2})\b",
    re.ASCII,
)

# Quantity & cancelled quantity (explicit quantity markers only; never bare "8 x 10" from titles)
_QTY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:qty|quantity)\s*[:#]?\s*([1-9]\d{0,3})\b", re.IGNORECASE | re.ASCII),
    re.compile(r"\b([1-9]\d{0,3})\s+of\s*:", re.IGNORECASE | re.ASCII),
)
_CANCELLED_QTY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:qty\s+cancelled|qty\s+canceled|cancelled|canceled)\s*[:#]?\s*(\d{1,4})\b", re.IGNORECASE | re.ASCII),
    re.compile(r"\b(\d{1,4})\s+(?:cancelled|canceled)\b", re.IGNORECASE | re.ASCII),
)

# Canonical masked card networks
_CARD_NETWORKS: tuple[tuple[str, str], ...] = (
    ("amazon prime visa", "Amazon Prime Visa"),
    ("prime visa", "Prime Visa"),
    ("amazon rewards visa", "Amazon Rewards Visa"),
    ("amazon store card", "Amazon Store Card"),
    ("american express", "American Express"),
    ("mastercard", "Mastercard"),
    ("master card", "Mastercard"),
    ("diners club", "Diners Club"),
    ("discover", "Discover"),
    ("visa", "Visa"),
    ("amex", "American Express"),
    ("jcb", "JCB"),
)
_MASKED_LAST4_RE = re.compile(
    r"(?:"
    r"(?:\|\s*)?(?:ending\s+(?:in|with)|last\s+(?:4\s+)?digits\s*[:#]?|last\s+4\s*[:#]?)\s*|"
    r"(?:[•*]{4}[\s-]*){1,3}|"
    r"(?:\*{2,12}|•{2,12}|[xX]{2,12})[\s-]*"
    r")(?P<digits>\d{4})(?!\d)",
    re.IGNORECASE | re.ASCII,
)

_TX_SOURCE_ID_RE = re.compile(
    r"\b(?:transaction\s*(?:id|#)|tx\s*(?:id|#)|reference\s*(?:id|#))\s*[:#]?\s*([A-Za-z0-9._-]{3,48})\b",
    re.IGNORECASE | re.ASCII,
)

_RETURN_LINK_HREF_PREFIXES: tuple[str, ...] = (
    "/spr/returns",
    "/returns",
    "/gp/orc/returns",
)
_RETURN_LINK_PHRASES: tuple[str, ...] = (
    "view return/refund status",
    "view refund status",
    "return/refund status",
    "return or replace items",
    "replace item",
    "replacement ordered",
    "replacement issued",
)

_PARTIAL_PAYMENT_PHRASES: tuple[str, ...] = (
    "gift card transactions",
    "gift card activity",
    "gift card balance",
    "gift card purchases",
    "gift card spending",
    "gift card payments",
    "does not include gift card",
    "view your gift card",
    "separate gift card",
    "rewards transactions are shown",
    "not displayed here",
    "viewed separately",
)

_EMPTY_HISTORY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b0\s+orders\b", re.IGNORECASE | re.ASCII),
    re.compile(r"\bno\s+orders\s+(?:found|placed)\b", re.IGNORECASE | re.ASCII),
    re.compile(r"\bhave\s+not\s+placed\s+any\s+orders\b", re.IGNORECASE | re.ASCII),
)

_EMPTY_TX_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b0\s+transactions\b", re.IGNORECASE | re.ASCII),
    re.compile(r"\bno\s+(?:payment\s+|credit\s+card\s+)?transactions\b", re.IGNORECASE | re.ASCII),
)

_NON_TX_SUMMARY_LABEL_RE = re.compile(
    r"\b(?:order\s+total|grand\s+total|item\(s\)\s+subtotal|subtotal|shipping\s*&?\s*handling|estimated\s+tax)\b",
    re.IGNORECASE,
)

_VALID_TOTAL_BASES: frozenset[str] = frozenset(
    {"before_tenders", "remaining_due", "refund_total", "unknown"}
)


# ---------------------------------------------------------------------------
# Safe Model Construction & Low-Level Extraction Helpers
# ---------------------------------------------------------------------------


def _build(
    model_cls: type[_TModel],
    payload: Any,
    *,
    source_label: str | None,
    view: str,
) -> _TModel:
    """Validate and construct a contract Pydantic model, translating ValidationError to HtmlParseError."""
    try:
        return model_cls.model_validate(payload)  # type: ignore[attr-defined]
    except ValidationError as exc:
        raise HtmlParseError(
            "invalid_contract_value",
            f"Extracted value failed contract validation: {format_model_validation_error(exc)}",
            source_label=source_label,
            view=view,
        ) from None


def _norm_space(text: str) -> str:
    return _WS_RE.sub(" ", text).strip()


def _has_unmasked_pan(text: str) -> bool:
    """Check for 13..19-digit unmasked card PANs after stripping valid 3-7-7 Amazon order IDs."""
    without_oids = _ORDER_ID_RE.sub(" ", text)
    return _UNMASKED_PAN_RE.search(without_oids) is not None


def _clean_allowlisted_text(raw: str, *, max_len: int = 300) -> str | None:
    cleaned = _norm_space(raw)
    if not cleaned:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        cleaned = "".join(ch for ch in cleaned if ord(ch) >= 0x20 and ord(ch) != 0x7F).strip()
    if not cleaned:
        return None
    if _has_unmasked_pan(cleaned) or _SENSITIVE_TOKEN_RE.search(cleaned):
        return None
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    return cleaned or None


def _clean_tx_source_id(raw: str) -> str | None:
    cleaned = _norm_space(raw)
    if not cleaned:
        return None
    if not _SAFE_TX_SOURCE_ID_RE.fullmatch(cleaned):
        return None
    low = cleaned.lower()
    if any(word in low for word in _TX_SOURCE_ID_FORBIDDEN_WORDS):
        return None
    if _has_unmasked_pan(cleaned):
        return None
    return cleaned


def _extract_order_ids(text: str) -> tuple[str, ...]:
    seen: list[str] = []
    for m in _ORDER_ID_RE.finditer(text):
        oid = m.group(1)
        if oid not in seen:
            seen.append(oid)
    return tuple(seen)


def _normalize_number_str(num_str: str) -> str:
    # European format: "1.234,56" or "43,20"
    if "," in num_str and "." not in num_str:
        parts = num_str.split(",")
        if len(parts) == 2 and len(parts[1]) == 2:
            return f"{parts[0]}.{parts[1]}"
        return num_str.replace(",", "")
    if "," in num_str and "." in num_str:
        if num_str.rfind(",") > num_str.rfind("."):
            return num_str.replace(".", "").replace(",", ".")
        return num_str.replace(",", "")
    return num_str


def _parse_money_match(m: re.Match[str]) -> tuple[Decimal, str, Literal["neg", "pos", "none"]] | None:
    paren_open = bool(m.group("paren_open"))
    paren_close = bool(m.group("paren_close"))
    if paren_open != paren_close:
        # Unbalanced parens don't denote accounting negative; parse inner sign only
        paren_neg = False
    else:
        paren_neg = paren_open and paren_close

    sign_tok = m.group("sign1") or m.group("sign2") or m.group("sign3")
    if paren_neg or sign_tok in {"-", "−"}:
        explicit_sign: Literal["neg", "pos", "none"] = "neg"
    elif sign_tok == "+":
        explicit_sign = "pos"
    else:
        explicit_sign = "none"

    sym = m.group("sym")
    iso1 = m.group("iso1")
    iso2 = m.group("iso2")
    sym2 = m.group("sym2")
    raw_num = m.group("num1") or m.group("num2") or m.group("num3")
    if raw_num is None:
        return None

    currency: str | None = None
    if sym:
        currency = _CURRENCY_SYMBOL_MAP.get(sym)
    elif iso1:
        currency = iso1
    elif iso2:
        currency = iso2
    elif sym2:
        currency = _CURRENCY_SYMBOL_MAP.get(sym2)

    if currency is None or currency not in ISO_4217_CURRENCIES:
        return None

    normalized_num = _normalize_number_str(raw_num)
    try:
        dec = Decimal(normalized_num)
    except InvalidOperation:
        return None
    if not dec.is_finite():
        return None
    # Enforce contract fixed-point precision bound before returning
    _, digits, exp = dec.as_tuple()
    if not isinstance(exp, int):
        return None
    int_digits = max(len(digits) + exp, 1)
    frac_digits = max(-exp, 0)
    if len(digits) > MAX_DECIMAL_DIGITS or abs(exp) > MAX_DECIMAL_DIGITS or int_digits + frac_digits > MAX_DECIMAL_DIGITS:
        return None

    # Context-independent sign handling (unaffected by ambient decimal.getcontext().prec)
    if explicit_sign == "neg" and dec != 0:
        dec = dec.copy_negate()
    elif dec == 0 and dec.is_signed():
        dec = dec.copy_abs()
    return dec, currency, explicit_sign


def _parse_money_with_sign(
    text: str,
    *,
    full_match_only: bool = False,
) -> tuple[Decimal, str, Literal["neg", "pos", "none"]] | None:
    """Parse exact signed Decimal + ISO-4217 currency + explicit sign, unaffected by Decimal context."""
    norm = _norm_space(text)
    if not norm:
        return None
    if _has_unmasked_pan(norm):
        return None
    if full_match_only:
        m = _MONEY_RE.fullmatch(norm)
        return _parse_money_match(m) if m is not None else None
    for m in _MONEY_RE.finditer(norm):
        parsed = _parse_money_match(m)
        if parsed is not None:
            return parsed
    return None


def _parse_money(text: str, *, full_match_only: bool = False) -> tuple[Decimal, str] | None:
    parsed = _parse_money_with_sign(text, full_match_only=full_match_only)
    if parsed is None:
        return None
    return parsed[0], parsed[1]


def _has_explicit_sign(text: str) -> Literal["neg", "pos", "none"]:
    parsed = _parse_money_with_sign(text)
    return parsed[2] if parsed is not None else "none"


def _parse_date(text: str) -> _dt.date | None:
    norm = _norm_space(text)
    if not norm:
        return None

    m = _DATE_ISO_RE.search(norm)
    if m:
        try:
            return _dt.date(int(m.group("y")), int(m.group("m")), int(m.group("d")))
        except ValueError:
            return None

    m = _DATE_MDY_TEXT_RE.search(norm)
    if m:
        month = _MONTHS.get(m.group("mon").lower(), 0)
        try:
            return _dt.date(int(m.group("y")), month, int(m.group("d")))
        except ValueError:
            return None

    m = _DATE_DMY_TEXT_RE.search(norm)
    if m:
        month = _MONTHS.get(m.group("mon").lower(), 0)
        try:
            return _dt.date(int(m.group("y")), month, int(m.group("d")))
        except ValueError:
            return None

    m = _DATE_SLASH_RE.search(norm)
    if m:
        try:
            return _dt.date(int(m.group("y")), int(m.group("m")), int(m.group("d")))
        except ValueError:
            return None

    return None


def _extract_product_ids_from_anchor(anchor: Tag) -> tuple[ProductId, ...] | None:
    href = str(anchor.get("href", "")).strip()
    if not href:
        return None
    try:
        path = unquote(urlsplit(href).path or "")
    except ValueError:
        return None
    if not path:
        return None
    norm_path = path if path.startswith("/") else "/" + path
    m = _PRODUCT_PATH_RE.match(norm_path)
    if not m:
        return None
    asin = m.group(1).upper()
    if not _ASIN_RE.fullmatch(asin):
        return None
    return (ProductId(namespace="amazon.asin", value=asin),)


def _extract_product_ids(container: Tag) -> tuple[ProductId, ...] | None:
    seen: list[str] = []
    for a in container.find_all("a", href=True):
        pids = _extract_product_ids_from_anchor(a)
        if pids:
            for pid in pids:
                if pid.value not in seen:
                    seen.append(pid.value)

    if not seen:
        text = _norm_space(container.get_text(" ", strip=True))
        for m in _EXPLICIT_ASIN_TEXT_RE.finditer(text):
            asin = m.group(1).upper()
            if asin not in seen:
                seen.append(asin)

    if not seen:
        return None
    return tuple(ProductId(namespace="amazon.asin", value=val) for val in seen)


def _make_tender_hint(
    tender_type: str,
    *,
    network: str | None = None,
    last4: str | None = None,
    source_label: str | None = None,
    view: str = "order_details",
) -> TenderHint:
    kwargs: dict[str, object] = {"type": tender_type}
    if network is not None:
        kwargs["network"] = network
    if last4 is not None:
        kwargs["last4"] = last4
    return _build(TenderHint, kwargs, source_label=source_label, view=view)


def _make_planned_tender(
    tender_id: str,
    tender_type: str,
    amount: MoneyMagnitude | None,
    *,
    network: str | None = None,
    last4: str | None = None,
    source_label: str | None = None,
    view: str = "order_details",
) -> PlannedTender:
    kwargs: dict[str, object] = {
        "id": tender_id,
        "type": tender_type,
        "amount": amount,
    }
    if network is not None:
        kwargs["network"] = network
    if last4 is not None:
        kwargs["last4"] = last4
    return _build(PlannedTender, kwargs, source_label=source_label, view=view)


def _parse_tender_hint(
    text: str,
    *,
    source_label: str | None = None,
    view: str = "order_details",
) -> TenderHint | None:
    """Extract a masked TenderHint (`type`, optional `network`, `last4`), rejecting raw PANs."""
    norm = _norm_space(text)
    if not norm:
        return None

    # Critical privacy rule: strip order IDs first, then reject unmasked full card PANs!
    has_unmasked_pan = _has_unmasked_pan(norm)
    cleaned_for_match = _ORDER_ID_RE.sub(" ", norm)
    lower = cleaned_for_match.lower()

    if any(tok in lower for tok in ("gift card", "gift certificate", "gift balance")):
        return _make_tender_hint("gift_card", source_label=source_label, view=view)

    if any(tok in lower for tok in ("rewards points", "reward points", "shop with points")):
        return _make_tender_hint("rewards_points", source_label=source_label, view=view)

    if any(tok in lower for tok in ("checking account", "bank account", "checking", "ach")):
        last4 = None
        if not has_unmasked_pan:
            m4 = _MASKED_LAST4_RE.search(cleaned_for_match)
            if m4:
                last4 = m4.group("digits")
        return _make_tender_hint("bank_account", last4=last4, source_label=source_label, view=view)

    network: str | None = None
    for key, canonical in _CARD_NETWORKS:
        if re.search(rf"\b{re.escape(key)}\b", lower):
            network = canonical
            break

    last4 = None
    if not has_unmasked_pan:
        m4 = _MASKED_LAST4_RE.search(cleaned_for_match)
        if m4:
            last4 = m4.group("digits")

    if network is not None or last4 is not None or "credit card" in lower or "debit card" in lower:
        return _make_tender_hint(
            "card",
            network=network,
            last4=last4,
            source_label=source_label,
            view=view,
        )

    return None


def _normalize_order_status(raw: str | None, *, is_digital: bool = False) -> str:
    if not raw:
        return "unknown"
    lower = _norm_space(raw).lower()
    if not lower:
        return "unknown"

    # Negated / specific states MUST be checked BEFORE positive substrings!
    if re.search(r"\bnot\s+(?:yet\s+)?shipped\b", lower):
        return "ordered"
    if re.search(r"\b(?:not\s+delivered|undelivered)\b", lower):
        return "ordered"
    if re.search(r"\bpartially\s+cancell?ed\b", lower):
        return "partially_cancelled"
    if re.search(r"\breplacement\b", lower):
        return "replacement_issued"
    if re.search(r"\b(?:refunded|refund\s+issued|return\s+complete)\b", lower):
        return "refunded"
    if re.search(r"\b(?:return\s+received|returned)\b", lower):
        return "returned"
    if re.search(r"\breturn\s+started\b", lower):
        return "return_started"
    if re.search(r"\bcancell?ed\b", lower):
        return "cancelled"
    if is_digital and re.search(r"\b(?:delivered|completed|fulfilled|available)\b", lower):
        return "fulfilled_digital"
    if re.search(r"\bdelivered\b", lower):
        return "delivered"
    if re.search(r"\bout\s+for\s+delivery\b", lower):
        return "out_for_delivery"
    if re.search(r"\b(?:in\s+transit|shipped|arriving)\b", lower):
        return "shipped"
    if re.search(r"\b(?:preparing\s+for\s+shipment|ordered|order\s+placed|placed|pending)\b", lower):
        return "ordered"
    return "unknown"


def _normalize_tx_status(raw: str | None) -> TransactionStatus:
    if not raw:
        return "unknown"
    lower = _norm_space(raw).lower()
    # Negated phrases first so "incomplete" NEVER becomes "completed"
    if re.search(r"\b(?:incomplete|uncompleted|not\s+completed|unpaid)\b", lower):
        return "unknown"
    if re.search(r"\b(?:pending|in\s+progress|processing|authorized|authorizing)\b", lower):
        return "pending"
    if re.search(r"\b(?:failed|declined|rejected)\b", lower):
        return "failed"
    if re.search(r"\b(?:cancell?ed|voided)\b", lower):
        return "cancelled"
    if re.search(r"\b(?:completed|complete|posted|settled|charged|refunded|issued|paid)\b", lower):
        return "completed"
    return "unknown"


def _has_return_or_refund_status_link(soup: BeautifulSoup) -> bool:
    for a in soup.find_all("a"):
        href = str(a.get("href", "")).strip()
        if href:
            try:
                path = unquote(urlsplit(href).path or "").lower()
            except ValueError:
                path = ""
            if any(path.startswith(prefix) for prefix in _RETURN_LINK_HREF_PREFIXES):
                return True
        text = _norm_space(a.get_text(" ", strip=True)).lower()
        if any(phrase in text for phrase in _RETURN_LINK_PHRASES):
            return True
    return False


def _extract_merchant(soup: BeautifulSoup, *, source_label: str | None, view: str) -> Merchant | None:
    el = soup.select_one(
        ".merchant-name, [data-component='merchant'], [data-testid='merchant'], .seller-name"
    )
    if el is not None:
        raw = _norm_space(el.get_text(" ", strip=True))
        raw = re.sub(r"^(?:sold\s+by|supplied\s+by|merchant)\s*:\s*", "", raw, flags=re.IGNORECASE).strip()
        cleaned = _clean_allowlisted_text(raw, max_len=120)
        if cleaned:
            return _build(Merchant, {"name": cleaned}, source_label=source_label, view=view)

    for tag in soup.find_all(["span", "div", "p", "td", "dd", "li"]):
        if tag.find(["div", "table", "ul", "ol"]) is not None:
            continue
        text = _norm_space(tag.get_text(" ", strip=True))
        m = re.match(r"^(?:sold\s+by|supplied\s+by)\s*:\s*(.+)$", text, re.IGNORECASE)
        if m:
            candidate = m.group(1).strip().split("|", 1)[0].strip()
            cleaned = _clean_allowlisted_text(candidate, max_len=120)
            if cleaned:
                return _build(Merchant, {"name": cleaned}, source_label=source_label, view=view)
    return None


def _extract_order_id_from_page(soup: BeautifulSoup, *, source_label: str | None, view: str) -> str:
    # 1. Explicit element/attribute
    el = soup.select_one(
        ".order-id, #order-id, [data-component='order-id'], [data-testid='order-id'], [data-order-id]"
    )
    if el is not None:
        attr_oid = el.get("data-order-id")
        if isinstance(attr_oid, str):
            ids = _extract_order_ids(attr_oid)
            if ids:
                return ids[0]
        ids = _extract_order_ids(el.get_text(" ", strip=True))
        if ids:
            return ids[0]

    # 2. Labeled text in header/page
    for tag in soup.find_all(["h1", "h2", "span", "div", "p", "td", "th", "dd", "li", "b", "strong"]):
        if tag.find(["table", "section", "article"]) is not None:
            continue
        txt = _norm_space(tag.get_text(" ", strip=True))
        if re.search(r"order\s*(?:#|number|id)?", txt, re.IGNORECASE):
            ids = _extract_order_ids(txt)
            if ids:
                return ids[0]

    # 3. Single unambiguous order ID in page text
    all_ids = _extract_order_ids(soup.get_text(" ", strip=True))
    if len(all_ids) == 1:
        return all_ids[0]

    raise HtmlParseError(
        "missing_order_id",
        f"Unable to locate an Amazon order ID in {view} page.",
        source_label=source_label,
        view=view,
    ) from None


def _extract_placed_date(container: Tag) -> _dt.date | None:
    el = container.select_one(
        ".order-date, .placed-date, [data-component='order-date'], [data-testid='order-date']"
    )
    if el is not None:
        dt = _parse_date(el.get_text(" ", strip=True))
        if dt is not None:
            return dt

    for tag in container.find_all(["span", "div", "p", "td", "th", "dt", "dd", "li"]):
        if tag.find(["table", "section", "article"]) is not None:
            continue
        txt = _norm_space(tag.get_text(" ", strip=True))
        if re.search(r"(?:order\s+placed|ordered\s+on|placed\s+on|order\s+date)", txt, re.IGNORECASE):
            dt = _parse_date(txt)
            if dt is not None:
                return dt
            nxt = tag.find_next_sibling(["td", "dd", "span", "div"])
            if nxt is not None:
                dt = _parse_date(nxt.get_text(" ", strip=True))
                if dt is not None:
                    return dt
    return None


def _non_title_text(item_el: Tag, title_el: Tag | None) -> str:
    """Return text of `item_el` excluding the matched title element (so titles like '8 x 10' don't trigger qty)."""
    if title_el is None:
        return _norm_space(item_el.get_text(" ", strip=True))
    parts: list[str] = []
    for node in item_el.descendants:
        if isinstance(node, Tag):
            continue
        parent = node.parent
        inside_title = False
        while parent is not None and parent is not item_el:
            if parent is title_el:
                inside_title = True
                break
            parent = parent.parent
        if not inside_title:
            s = str(node).strip()
            if s:
                parts.append(s)
    return _norm_space(" ".join(parts))


def _extract_item_line(
    item_el: Tag,
    *,
    line_id: str,
    source_label: str | None,
    view: str,
) -> OrderLine | None:
    """Extract a single OrderLine from an item DOM container."""
    # Prioritize explicit title elements, picking the FIRST non-empty candidate (skips image-only <a>)
    title_el: Tag | None = None
    title: str | None = None
    for cand in item_el.select(
        ".item-title, .product-title, .yohtmlc-product-title, [data-component='item-title'], "
        "a[href*='/dp/'], a[href*='/gp/product/']"
    ):
        cand_clean = _clean_allowlisted_text(cand.get_text(" ", strip=True))
        if cand_clean is not None:
            title_el = cand
            title = cand_clean
            break

    product_ids = _extract_product_ids(item_el)

    if title is None and product_ids is None:
        return None

    # Quantity (strictly bounded ASCII 1..9999; never parses title text or PAN-length attributes)
    qty: int | None = None
    qty_attr = item_el.get("data-qty") or item_el.get("data-quantity")
    if isinstance(qty_attr, str):
        q_raw = qty_attr.strip()
        if _ASCII_POS_INT_RE.fullmatch(q_raw):
            qty = int(q_raw)
    if qty is None:
        qty_el = item_el.select_one(".item-qty, .qty, .quantity, [data-component='item-qty']")
        if qty_el is not None:
            q_txt = _norm_space(qty_el.get_text(" ", strip=True))
            if _ASCII_POS_INT_RE.fullmatch(q_txt):
                qty = int(q_txt)
            else:
                for pat in _QTY_PATTERNS:
                    qm = pat.search(q_txt)
                    if qm and _ASCII_POS_INT_RE.fullmatch(qm.group(1)):
                        qty = int(qm.group(1))
                        break
    if qty is None:
        other_text = _non_title_text(item_el, title_el)
        for pat in _QTY_PATTERNS:
            qm = pat.search(other_text)
            if qm and _ASCII_POS_INT_RE.fullmatch(qm.group(1)):
                qty = int(qm.group(1))
                break

    # Cancelled quantity (strictly bounded ASCII 0..9999)
    cancelled_qty: int | None = None
    c_attr = item_el.get("data-cancelled-qty") or item_el.get("data-canceled-qty")
    if isinstance(c_attr, str):
        c_raw = c_attr.strip()
        if _ASCII_NONNEG_INT_RE.fullmatch(c_raw):
            cancelled_qty = int(c_raw)
    if cancelled_qty is None:
        c_el = item_el.select_one(".cancelled-qty, .canceled-qty, [data-component='cancelled-qty']")
        if c_el is not None:
            c_txt = _norm_space(c_el.get_text(" ", strip=True))
            if _ASCII_NONNEG_INT_RE.fullmatch(c_txt):
                cancelled_qty = int(c_txt)
            else:
                for pat in _CANCELLED_QTY_PATTERNS:
                    cm = pat.search(c_txt)
                    if cm and _ASCII_NONNEG_INT_RE.fullmatch(cm.group(1)):
                        cancelled_qty = int(cm.group(1))
                        break
    if cancelled_qty is None:
        other_text = _non_title_text(item_el, title_el)
        for pat in _CANCELLED_QTY_PATTERNS:
            cm = pat.search(other_text)
            if cm and _ASCII_NONNEG_INT_RE.fullmatch(cm.group(1)):
                cancelled_qty = int(cm.group(1))
                break

    if qty is not None and cancelled_qty is not None and cancelled_qty > qty:
        raise HtmlParseError(
            "invalid_quantity",
            "Cancelled quantity exceeds ordered quantity on an order line.",
            source_label=source_label,
            view=view,
        ) from None

    # Unit price & extended price
    unit_price: MoneyMagnitude | None = None
    extended_price: MoneyMagnitude | None = None

    unit_el = item_el.select_one(
        ".unit-price, .item-price, .a-color-price, [data-component='unit-price'], td.price"
    )
    if unit_el is not None:
        parsed_money = _parse_money(unit_el.get_text(" ", strip=True))
        if parsed_money is not None and parsed_money[0] >= 0:
            unit_price = _build(
                MoneyMagnitude,
                {"amount": parsed_money[0], "currency": parsed_money[1]},
                source_label=source_label,
                view=view,
            )

    ext_el = item_el.select_one(
        ".extended-price, .line-total, [data-component='extended-price'], td.line-total"
    )
    if ext_el is not None:
        parsed_ext = _parse_money(ext_el.get_text(" ", strip=True))
        if parsed_ext is not None and parsed_ext[0] >= 0:
            extended_price = _build(
                MoneyMagnitude,
                {"amount": parsed_ext[0], "currency": parsed_ext[1]},
                source_label=source_label,
                view=view,
            )

    kwargs: dict[str, object] = {
        "id": line_id,
        "title": title,
        "quantity": qty,
    }
    if cancelled_qty is not None:
        kwargs["cancelled_quantity"] = cancelled_qty
    if unit_price is not None:
        kwargs["unit_price"] = unit_price
    if extended_price is not None:
        kwargs["extended_price"] = extended_price
    if product_ids is not None:
        kwargs["product_ids"] = product_ids
    return _build(OrderLine, kwargs, source_label=source_label, view=view)


_SUMMARY_ROW_SELECTOR = "tr, .summary-row, .od-line-item-row, .a-row, li"


def _extract_summary_rows(container: Tag) -> list[tuple[str, Decimal, str, str | None]]:
    """Extract (label, signed_decimal, currency, explicit_basis_or_None) without double-counting nested rows."""
    rows: list[tuple[str, Decimal, str, str | None]] = []
    seen_elements: set[int] = set()

    summary_containers = container.select(
        "#od-subtotals, .order-summary, .od-order-summary, table.order-summary, "
        "[data-component='order-summary'], .invoice-totals, .summary-totals"
    )
    for sc in summary_containers:
        row_els = sc.select(_SUMMARY_ROW_SELECTOR)
        for row_el in row_els:
            if id(row_el) in seen_elements:
                continue
            # Skip wrapper rows that contain nested summary rows (prevents double-counting <li><div class="summary-row">)
            if row_el.select_one(_SUMMARY_ROW_SELECTOR) is not None:
                continue
            seen_elements.add(id(row_el))

            explicit_basis_raw = row_el.get("data-total-basis")
            explicit_basis = (
                str(explicit_basis_raw).strip()
                if isinstance(explicit_basis_raw, str) and str(explicit_basis_raw).strip() in _VALID_TOTAL_BASES
                else None
            )

            label_text = ""
            amount_text = ""

            if row_el.name == "tr":
                cells = row_el.find_all(["th", "td"], recursive=False)
                if len(cells) >= 2:
                    label_text = _norm_space(cells[0].get_text(" ", strip=True)).rstrip(":")
                    amount_text = _norm_space(cells[-1].get_text(" ", strip=True))
            else:
                # Support .summary-label/.summary-value, .a-column pairs, or first/last span
                label_el = row_el.select_one(".summary-label, .label")
                value_el = row_el.select_one(".summary-value, .value, .amount")
                if label_el is None or value_el is None:
                    direct_cols = row_el.find_all(["div", "span"], recursive=False)
                    if len(direct_cols) >= 2:
                        label_el = direct_cols[0]
                        value_el = direct_cols[-1]
                if label_el is not None and value_el is not None and label_el is not value_el:
                    label_text = _norm_space(label_el.get_text(" ", strip=True)).rstrip(":")
                    amount_text = _norm_space(value_el.get_text(" ", strip=True))
                else:
                    full = _norm_space(row_el.get_text(" ", strip=True))
                    if ":" in full:
                        left, right = full.split(":", 1)
                        label_text = left.strip()
                        amount_text = right.strip()

            if not label_text or not amount_text:
                continue
            parsed = _parse_money(amount_text, full_match_only=True)
            if parsed is None:
                parsed = _parse_money(amount_text)
            if parsed is None:
                continue
            rows.append((label_text, parsed[0], parsed[1], explicit_basis))

    return rows


def _extract_planned_tender_amount(
    entry: Tag,
    *,
    entry_text: str,
    source_label: str | None,
    view: str,
) -> MoneyMagnitude | None:
    """Extract an explicitly associated contribution amount for a planned tender (never guesses from prose)."""
    # 1. Explicit data-amount attribute or dedicated amount element
    attr_amt = entry.get("data-amount")
    if isinstance(attr_amt, str) and attr_amt.strip():
        parsed = _parse_money(attr_amt, full_match_only=True)
        if parsed is not None:
            return _build(
                MoneyMagnitude,
                {"amount": parsed[0].copy_abs(), "currency": parsed[1]},
                source_label=source_label,
                view=view,
            )

    amt_el = entry.select_one(
        ".tender-amount, .payment-amount, .amount, [data-component='tender-amount']"
    )
    if amt_el is not None:
        parsed = _parse_money(amt_el.get_text(" ", strip=True), full_match_only=True)
        if parsed is not None:
            return _build(
                MoneyMagnitude,
                {"amount": parsed[0].copy_abs(), "currency": parsed[1]},
                source_label=source_label,
                view=view,
            )

    # 2. Strict "<tender description>: <MONEY>" format ONLY (rejects "limit $500", "ending in 1111 $43.20")
    if ":" in entry_text:
        _, right = entry_text.rsplit(":", 1)
        right_clean = right.strip()
        parsed = _parse_money(right_clean, full_match_only=True)
        if parsed is not None:
            return _build(
                MoneyMagnitude,
                {"amount": parsed[0].copy_abs(), "currency": parsed[1]},
                source_label=source_label,
                view=view,
            )
    return None


def _extract_payment_section_tenders(
    container: Tag,
    *,
    source_label: str | None,
    view: str,
) -> list[tuple[TenderHint, MoneyMagnitude | None]]:
    """Extract planned tenders from payment-method sections on order details / printable invoices."""
    results: list[tuple[TenderHint, MoneyMagnitude | None]] = []
    payment_containers = container.select(
        "#paymentMethod, .payment-method, .payment-methods, .payment-info, "
        "[data-component='payment-method'], [data-component='planned-tenders'], .pmts-instrument"
    )
    if not payment_containers:
        return results

    seen_exact: set[tuple[str, str | None, str | None, Decimal | None, str | None]] = set()
    for pc in payment_containers:
        entries = pc.select(".planned-tender, .tender-row, .payment-row, li, tr, p, div.method")
        if not entries:
            entries = [pc]
        for entry in entries:
            if entry is not pc and entry.select_one(".planned-tender, .tender-row, .payment-row, li, tr"):
                continue
            text = _norm_space(entry.get_text(" ", strip=True))
            if not text:
                continue
            hint = _parse_tender_hint(text, source_label=source_label, view=view)
            if hint is None:
                continue
            mag = _extract_planned_tender_amount(
                entry,
                entry_text=text,
                source_label=source_label,
                view=view,
            )
            exact_key = (
                hint.type,
                hint.network,
                hint.last4,
                mag.amount if mag is not None else None,
                mag.currency if mag is not None else None,
            )
            if exact_key in seen_exact:
                continue
            seen_exact.add(exact_key)
            results.append((hint, mag))

    return results


def _classify_summary_and_tenders(
    summary_rows: list[tuple[str, Decimal, str, str | None]],
    payment_tenders: list[tuple[TenderHint, MoneyMagnitude | None]],
    *,
    is_subscribe_and_save: bool,
    extra_group_totals: list[OrderTotal],
    source_label: str | None,
    view: str,
) -> tuple[
    tuple[OrderAdjustment, ...] | None,
    tuple[PlannedTender, ...] | None,
    tuple[OrderTotal, ...] | None,
    Literal["unknown", "partial", "complete"],
    bool,
]:
    """Classify order summary rows & payment tenders into adjustments, planned_tenders, and totals.

    Returns (adjustments, planned_tenders, totals, adjustments_cov_state, all_tenders_priced).
    """
    if not summary_rows and not payment_tenders and not extra_group_totals:
        return None, None, None, "unknown", False

    adjustments: list[OrderAdjustment] = []
    planned_tenders: list[PlannedTender] = []
    applied_deduction_tenders: list[tuple[str, Decimal, str]] = []
    raw_totals: list[tuple[str, Decimal, str, str | None]] = []
    unclassified_rows = 0

    def _next_tender_id(tender_type: str) -> str:
        existing_ids = {t.id for t in planned_tenders}
        base_map = {
            "gift_card": "pt_gift",
            "rewards_points": "pt_rewards",
            "card": "pt_card",
        }
        base = base_map.get(tender_type, "pt")
        if base not in existing_ids and base != "pt":
            return base
        n = 2 if base != "pt" else 1
        while f"{base}_{n}" in existing_ids:
            n += 1
        return f"{base}_{n}"

    subtotal_amount: Decimal | None = None
    subtotal_currency: str | None = None
    explicit_gross_total: tuple[Decimal, str] | None = None
    adjustment_items: list[tuple[Decimal, str]] = []

    for label, dec, cur, explicit_basis in summary_rows:
        low = label.lower()

        # 1. Applied funding tenders in summary (Gift Card / Rewards Points) -> distinct PlannedTenders
        if any(tok in low for tok in ("gift card", "gift certificate")):
            mag = _build(
                MoneyMagnitude,
                {"amount": dec.copy_abs(), "currency": cur},
                source_label=source_label,
                view=view,
            )
            tid = _next_tender_id("gift_card")
            planned_tenders.append(
                _make_planned_tender(tid, "gift_card", mag, source_label=source_label, view=view)
            )
            applied_deduction_tenders.append((tid, dec.copy_abs(), cur))
            continue

        if any(tok in low for tok in ("rewards points", "reward points", "shop with points")):
            mag = _build(
                MoneyMagnitude,
                {"amount": dec.copy_abs(), "currency": cur},
                source_label=source_label,
                view=view,
            )
            tid = _next_tender_id("rewards_points")
            planned_tenders.append(
                _make_planned_tender(tid, "rewards_points", mag, source_label=source_label, view=view)
            )
            applied_deduction_tenders.append((tid, dec.copy_abs(), cur))
            continue

        # 2. Adjustments
        if "subscribe & save" in low or "subscribe and save" in low:
            adjustments.append(
                _build(
                    OrderAdjustment,
                    {"type": "subscribe_and_save_discount", "amount": {"amount": dec, "currency": cur}},
                    source_label=source_label,
                    view=view,
                )
            )
            adjustment_items.append((dec, cur))
            continue
        if "free shipping" in low:
            adjustments.append(
                _build(
                    OrderAdjustment,
                    {"type": "free_shipping", "amount": {"amount": dec, "currency": cur}},
                    source_label=source_label,
                    view=view,
                )
            )
            adjustment_items.append((dec, cur))
            continue
        if "shipping" in low:
            adjustments.append(
                _build(
                    OrderAdjustment,
                    {"type": "shipping", "amount": {"amount": dec, "currency": cur}},
                    source_label=source_label,
                    view=view,
                )
            )
            adjustment_items.append((dec, cur))
            continue
        if "tax" in low and "before tax" not in low:
            adjustments.append(
                _build(
                    OrderAdjustment,
                    {"type": "tax", "amount": {"amount": dec, "currency": cur}},
                    source_label=source_label,
                    view=view,
                )
            )
            adjustment_items.append((dec, cur))
            continue
        if any(tok in low for tok in ("promotion", "promo", "coupon", "discount", "lightning deal")):
            adj_type = "coupon" if "coupon" in low else ("promotion" if "promo" in low else "discount")
            adjustments.append(
                _build(
                    OrderAdjustment,
                    {"type": adj_type, "amount": {"amount": dec, "currency": cur}},
                    source_label=source_label,
                    view=view,
                )
            )
            adjustment_items.append((dec, cur))
            continue

        # 3. Known total labels vs unrecognized summary rows
        is_known_total_label = any(
            tok in low
            for tok in (
                "subtotal",
                "total before tax",
                "gross total",
                "total before gift",
                "refund total",
                "total refund",
                "refund issued",
                "remaining balance",
                "remaining due",
                "balance due",
                "amount due",
                "remaining total",
                "grand total",
                "order total",
            )
        ) or low == "total"

        if not is_known_total_label or dec < 0:
            # Never silently drop unrecognized summary rows while claiming complete adjustments / known basis!
            unclassified_rows += 1
            continue

        if any(tok in low for tok in ("subtotal", "item(s) subtotal", "items subtotal")):
            subtotal_amount = dec
            subtotal_currency = cur
        if any(tok in low for tok in ("gross total", "total before gift")):
            explicit_gross_total = (dec, cur)
        raw_totals.append((label, dec, cur, explicit_basis))

    # Merge payment-section tenders cleanly (avoiding duplicating a tender already captured from summary)
    for hint, mag in payment_tenders:
        matched_idx: int | None = None
        for idx, existing in enumerate(planned_tenders):
            if (existing.type, existing.network, existing.last4) == (hint.type, hint.network, hint.last4):
                if mag is None or existing.amount is None or existing.amount == mag:
                    matched_idx = idx
                    break
        if matched_idx is not None:
            existing = planned_tenders[matched_idx]
            if existing.amount is None and mag is not None:
                planned_tenders[matched_idx] = _make_planned_tender(
                    existing.id,
                    existing.type,
                    mag,
                    network=existing.network,
                    last4=existing.last4,
                    source_label=source_label,
                    view=view,
                )
        else:
            tid = _next_tender_id(hint.type)
            planned_tenders.append(
                _make_planned_tender(
                    tid,
                    hint.type,
                    mag,
                    network=hint.network,
                    last4=hint.last4,
                    source_label=source_label,
                    view=view,
                )
            )

    # Exact high-precision same-currency arithmetic for basis verification
    totals: list[OrderTotal] = list(extra_group_totals)
    with localcontext() as ctx:
        ctx.prec = MAX_DECIMAL_DIGITS + 20

        for label, dec, cur, explicit_basis in raw_totals:
            low = label.lower()
            clean_label = _clean_allowlisted_text(label, max_len=100) or "Total"
            applied_ids: tuple[str, ...] | None = None
            basis: TotalBasis

            same_cur_deductions = [
                (tid, amt) for tid, amt, d_cur in applied_deduction_tenders if d_cur == cur
            ]
            other_cur_deductions = any(d_cur != cur for _, _, d_cur in applied_deduction_tenders)
            same_cur_deductions_sum = sum((amt for _, amt in same_cur_deductions), Decimal("0"))
            same_cur_deduction_ids = tuple(tid for tid, _ in same_cur_deductions)

            all_adjs_same_cur = all(a_cur == cur for _, a_cur in adjustment_items)
            same_cur_adjs_sum = sum((a for a, _ in adjustment_items), Decimal("0")) if all_adjs_same_cur else None

            expected_gross: Decimal | None = None
            if explicit_gross_total is not None and explicit_gross_total[1] == cur:
                expected_gross = explicit_gross_total[0]
            elif (
                subtotal_amount is not None
                and subtotal_currency == cur
                and same_cur_adjs_sum is not None
                and unclassified_rows == 0
            ):
                expected_gross = subtotal_amount + same_cur_adjs_sum

            if explicit_basis is not None:
                basis = explicit_basis  # type: ignore[assignment]
                if basis == "remaining_due" and same_cur_deduction_ids and not other_cur_deductions:
                    applied_ids = same_cur_deduction_ids
            elif any(tok in low for tok in ("refund total", "total refund", "refund issued")):
                basis = "refund_total"
            elif any(
                tok in low
                for tok in ("remaining balance", "remaining due", "balance due", "amount due", "remaining total")
            ):
                basis = "remaining_due"
                if same_cur_deduction_ids and not other_cur_deductions:
                    if expected_gross is None or dec == expected_gross - same_cur_deductions_sum:
                        applied_ids = same_cur_deduction_ids
            elif any(tok in low for tok in ("subtotal", "total before tax", "gross total", "total before gift")):
                basis = "before_tenders"
            elif any(tok in low for tok in ("grand total", "order total")) or low == "total":
                if unclassified_rows > 0 or other_cur_deductions or is_subscribe_and_save:
                    basis = "unknown"
                elif same_cur_deduction_ids:
                    if expected_gross is not None and dec == expected_gross - same_cur_deductions_sum:
                        basis = "remaining_due"
                        applied_ids = same_cur_deduction_ids
                    elif expected_gross is not None and dec == expected_gross:
                        basis = "before_tenders"
                    else:
                        basis = "unknown"
                elif expected_gross is not None and dec == expected_gross:
                    basis = "before_tenders"
                else:
                    basis = "unknown"
            else:
                basis = "unknown"

            tot_kwargs: dict[str, object] = {
                "label": clean_label,
                "value": {"amount": dec, "currency": cur},
                "scope": "order",
                "basis": basis,
            }
            if basis == "remaining_due":
                tot_kwargs["applied_tender_ids"] = applied_ids
            totals.append(_build(OrderTotal, tot_kwargs, source_label=source_label, view=view))

    # Determine adjustments coverage accurately:
    # - Unclassified summary rows present -> partial (even if adjustments list is empty)
    # - Full breakdown (subtotal or explicit adjustments) with zero unclassified rows -> complete
    # - Sparse summary with only a Grand Total row -> unknown (adjustments = None) so richer views win!
    has_breakdown = subtotal_amount is not None or bool(adjustments)
    if unclassified_rows > 0:
        out_adjustments: tuple[OrderAdjustment, ...] | None = tuple(adjustments)
        adj_cov_state: Literal["unknown", "partial", "complete"] = "partial"
    elif has_breakdown:
        out_adjustments = tuple(adjustments)
        adj_cov_state = "complete"
    else:
        out_adjustments = None
        adj_cov_state = "unknown"

    out_tenders = tuple(planned_tenders) if planned_tenders else None
    out_totals = tuple(totals) if totals else None
    all_tenders_priced = bool(planned_tenders) and all(t.amount is not None for t in planned_tenders)
    return out_adjustments, out_tenders, out_totals, adj_cov_state, all_tenders_priced


def _infer_currency(
    lines: tuple[OrderLine, ...] | None,
    adjustments: tuple[OrderAdjustment, ...] | None,
    planned_tenders: tuple[PlannedTender, ...] | None,
    totals: tuple[OrderTotal, ...] | None,
    *,
    soup: BeautifulSoup,
    source_label: str | None,
    view: str,
) -> str:
    if totals:
        return totals[0].value.currency
    if lines:
        for line in lines:
            if line.unit_price is not None:
                return line.unit_price.currency
            if line.extended_price is not None:
                return line.extended_price.currency
    if adjustments:
        return adjustments[0].amount.currency
    if planned_tenders:
        for tender in planned_tenders:
            if tender.amount is not None:
                return tender.amount.currency
    # Infer from explicit Amazon marketplace hint if no money values appeared on a sparse page
    html_lang = str(soup.html.get("lang", "")).lower() if soup.html else ""
    body_low = _norm_space(soup.get_text(" ", strip=True)).lower()
    if "amazon.co.uk" in body_low or html_lang == "en-gb":
        return "GBP"
    if "amazon.ca" in body_low or html_lang == "en-ca":
        return "CAD"
    if "amazon.co.jp" in body_low or html_lang == "ja-jp":
        return "JPY"
    if any(dom in body_low for dom in ("amazon.de", "amazon.fr", "amazon.es", "amazon.it")):
        return "EUR"
    if "amazon.com" in body_low or html_lang in {"en", "en-us"}:
        return "USD"
    raise HtmlParseError(
        "missing_currency",
        f"Unable to determine ISO 4217 currency from {view} page.",
        source_label=source_label,
        view=view,
    ) from None


# ---------------------------------------------------------------------------
# View-Specific Extractors
# ---------------------------------------------------------------------------


def _detect_subscribe_and_save(
    soup: BeautifulSoup,
    adjustments: tuple[OrderAdjustment, ...] | None,
) -> bool:
    if adjustments and any(a.type == "subscribe_and_save_discount" for a in adjustments):
        return True
    if soup.select_one(".subscribe-and-save, [data-subscribe-and-save='true']") is not None:
        return True
    for badge in soup.select(".order-header .badge, .subscription-badge, [data-component='subscription-badge']"):
        txt = _norm_space(badge.get_text(" ", strip=True)).lower()
        if "subscribe & save" in txt or "subscribe and save" in txt:
            return True
    return False


def _parse_order_details_like(
    soup: BeautifulSoup,
    *,
    view: PageView,
    observed_at: str,
    source_label: str | None,
) -> ParsedPage:
    """Parse `order_details`, `digital_order_details`, or `printable_invoice`."""
    is_digital = view == "digital_order_details"
    order_id = _extract_order_id_from_page(soup, source_label=source_label, view=view)
    placed = _extract_placed_date(soup)
    merchant = _extract_merchant(soup, source_label=source_label, view=view)
    has_return_link = _has_return_or_refund_status_link(soup)

    lines: list[OrderLine] = []
    skipped_items = 0
    delivery_groups: list[DeliveryGroup] = []
    group_totals: list[OrderTotal] = []
    shipment_statuses: list[str] = []

    shipment_els = soup.select(
        ".shipment, .delivery-group, [data-component='shipment'], [data-component='delivery-group']"
    )
    if shipment_els and not is_digital:
        for dg_idx, sh_el in enumerate(shipment_els, start=1):
            dg_id = f"dg{dg_idx}"
            st_el = sh_el.select_one(
                ".shipment-status, .delivery-status, [data-component='shipment-status'], h2, h3"
            )
            dg_status = _normalize_order_status(
                st_el.get_text(" ", strip=True) if st_el is not None else None
            )
            shipment_statuses.append(dg_status)

            item_els = sh_el.select(
                ".item-row, .order-item, [data-component='order-item'], tr.item-row, li.order-item"
            )
            dg_lines: list[DeliveryGroupLine] = []
            for item_el in item_els:
                line_id = f"l{len(lines) + 1}"
                line = _extract_item_line(
                    item_el,
                    line_id=line_id,
                    source_label=source_label,
                    view=view,
                )
                if line is not None:
                    lines.append(line)
                    dg_lines.append(
                        _build(
                            DeliveryGroupLine,
                            {"line_id": line_id, "quantity": line.quantity},
                            source_label=source_label,
                            view=view,
                        )
                    )
                else:
                    skipped_items += 1

            # Optional delivery-group-scoped total ("Total for This Shipment" -> basis unknown unless declared)
            sh_total_el = sh_el.select_one(".shipment-total, [data-component='shipment-total']")
            if sh_total_el is not None:
                m_tot = _parse_money(sh_total_el.get_text(" ", strip=True))
                if m_tot is not None and m_tot[0] >= 0:
                    sh_basis_raw = sh_total_el.get("data-total-basis")
                    sh_basis = (
                        str(sh_basis_raw).strip()
                        if isinstance(sh_basis_raw, str) and str(sh_basis_raw).strip() in _VALID_TOTAL_BASES
                        else "unknown"
                    )
                    group_totals.append(
                        _build(
                            OrderTotal,
                            {
                                "label": "Total for This Shipment",
                                "value": {"amount": m_tot[0], "currency": m_tot[1]},
                                "scope": "delivery_group",
                                "delivery_group_id": dg_id,
                                "basis": sh_basis,
                            },
                            source_label=source_label,
                            view=view,
                        )
                    )

            delivery_groups.append(
                _build(
                    DeliveryGroup,
                    {
                        "id": dg_id,
                        "status": dg_status,
                        "lines": tuple(dg_lines) if dg_lines else None,
                    },
                    source_label=source_label,
                    view=view,
                )
            )
    else:
        item_els = soup.select(
            ".item-row, .order-item, [data-component='order-item'], "
            "table.items tbody tr, table.items-ordered tbody tr, li.order-item"
        )
        for item_el in item_els:
            if item_el.name == "tr" and item_el.find("th") is not None and item_el.find("td") is None:
                continue
            line_id = f"l{len(lines) + 1}"
            line = _extract_item_line(
                item_el,
                line_id=line_id,
                source_label=source_label,
                view=view,
            )
            if line is not None:
                lines.append(line)
            else:
                skipped_items += 1

    summary_rows = _extract_summary_rows(soup)
    payment_tenders = _extract_payment_section_tenders(soup, source_label=source_label, view=view)

    # Pre-check subscribe_and_save (discount row or explicit order badge/class, never body promo text)
    pre_sns = (
        any("subscribe & save" in lbl.lower() or "subscribe and save" in lbl.lower() for lbl, _, _, _ in summary_rows)
        or _detect_subscribe_and_save(soup, None)
    )

    adjustments, planned_tenders, totals, adj_cov_state, all_tenders_priced = (
        _classify_summary_and_tenders(
            summary_rows,
            payment_tenders,
            is_subscribe_and_save=pre_sns,
            extra_group_totals=group_totals,
            source_label=source_label,
            view=view,
        )
    )
    is_subscribe_and_save = _detect_subscribe_and_save(soup, adjustments)

    # Fail closed on layout drift: page matched view header but yielded neither lines nor totals
    if not lines and not totals:
        raise HtmlParseError(
            "layout_drift",
            f"Recognized {view} container but failed to extract any order lines or totals.",
            source_label=source_label,
            view=view,
        ) from None

    out_lines: tuple[OrderLine, ...] | None = tuple(lines) if lines else None
    out_delivery_groups: tuple[DeliveryGroup, ...] | None
    if is_digital:
        out_delivery_groups = ()
        dg_cov = CoverageEntry(state="complete", scope=order_id, view=view, observed_at=observed_at)
    elif delivery_groups:
        out_delivery_groups = tuple(delivery_groups)
        dg_state: Literal["partial", "complete"] = "partial" if skipped_items > 0 else "complete"
        dg_cov = CoverageEntry(state=dg_state, scope=order_id, view=view, observed_at=observed_at)
    else:
        out_delivery_groups = None
        dg_cov = CoverageEntry(state="unknown")

    # Determine order status without fabricating "ordered" when nothing was observed
    status_el = soup.select_one(
        ".order-status, [data-component='order-status'], [data-testid='order-status']"
    )
    status = (
        _normalize_order_status(status_el.get_text(" ", strip=True), is_digital=is_digital)
        if status_el is not None
        else "unknown"
    )

    if status == "unknown":
        if out_lines and any(
            ln.cancelled_quantity is not None and ln.cancelled_quantity > 0 for ln in out_lines
        ):
            all_cancelled = all(
                ln.quantity is not None
                and ln.cancelled_quantity is not None
                and ln.cancelled_quantity == ln.quantity
                for ln in out_lines
            )
            status = "cancelled" if all_cancelled else "partially_cancelled"
        elif totals and any(t.basis == "refund_total" and t.value.amount > 0 for t in totals):
            status = "refunded"
        elif is_digital:
            status = "fulfilled_digital"
        elif shipment_statuses:
            non_unknown = [s for s in shipment_statuses if s != "unknown"]
            status = non_unknown[0] if non_unknown else "unknown"

    lines_state: Literal["unknown", "partial", "complete"]
    if out_lines is None:
        lines_cov = CoverageEntry(state="unknown")
    else:
        lines_state = "partial" if skipped_items > 0 else "complete"
        lines_cov = CoverageEntry(state=lines_state, scope=order_id, view=view, observed_at=observed_at)

    tenders_cov = (
        CoverageEntry(
            state="complete" if all_tenders_priced else "partial",
            scope=order_id,
            view=view,
            observed_at=observed_at,
        )
        if planned_tenders is not None
        else CoverageEntry(state="unknown")
    )
    adj_cov = (
        CoverageEntry(state=adj_cov_state, scope=order_id, view=view, observed_at=observed_at)
        if adj_cov_state != "unknown"
        else CoverageEntry(state="unknown")
    )
    totals_cov = (
        CoverageEntry(state="complete", scope=order_id, view=view, observed_at=observed_at)
        if totals is not None
        else CoverageEntry(state="unknown")
    )

    coverage = _build(
        OrderCoverage,
        {
            "lines": lines_cov,
            "payments": CoverageEntry(state="unknown"),
            "planned_tenders": tenders_cov,
            "delivery_groups": dg_cov,
            "adjustments": adj_cov,
            "totals": totals_cov,
        },
        source_label=source_label,
        view=view,
    )

    currency = _infer_currency(
        out_lines,
        adjustments,
        planned_tenders,
        totals,
        soup=soup,
        source_label=source_label,
        view=view,
    )
    ext_amazon: tuple[tuple[str, object], ...] = (
        (("subscribe_and_save", True),) if is_subscribe_and_save else ()
    )

    order_view = ParsedOrderView(
        order_id=order_id,
        view=view,
        observed_at=observed_at,
        placed=placed,
        status=status,
        currency=currency,
        lines=out_lines,
        delivery_groups=out_delivery_groups,
        adjustments=adjustments,
        planned_tenders=planned_tenders,
        totals=totals,
        coverage=coverage,
        merchant=merchant,
        extensions_amazon=ext_amazon,
        has_return_or_refund_status_link=has_return_link,
    )
    return ParsedPage(
        view=view,
        observed_at=observed_at,
        source_label=source_label,
        orders=(order_view,),
    )


def _parse_order_history(
    soup: BeautifulSoup,
    *,
    observed_at: str,
    source_label: str | None,
) -> ParsedPage:
    """Parse an `order_history` page containing zero or more order summary cards."""
    view: PageView = "order_history"
    cards = soup.select(".order-card, .js-order-card, [data-component='order-card'], article.order")
    if not cards:
        cards = soup.select("#ordersContainer .order, .order-history .order, .orders-list .order")

    if not cards:
        body_text = _norm_space(soup.get_text(" ", strip=True))
        if (
            soup.select_one(".empty-orders, [data-empty-orders='true']") is not None
            or any(pat.search(body_text) for pat in _EMPTY_HISTORY_PATTERNS)
        ):
            return ParsedPage(view=view, observed_at=observed_at, source_label=source_label, orders=())
        raise HtmlParseError(
            "layout_drift",
            "Order history page contained no recognizable order cards or empty-history marker.",
            source_label=source_label,
            view=view,
        ) from None

    orders: list[ParsedOrderView] = []
    for card in cards:
        order_id: str | None = None
        # Check data-order-id on the card element itself first!
        card_attr_oid = card.get("data-order-id")
        if isinstance(card_attr_oid, str):
            ids = _extract_order_ids(card_attr_oid)
            if ids:
                order_id = ids[0]

        if order_id is None:
            oid_el = card.select_one(".order-id, [data-order-id], [data-component='order-id']")
            if oid_el is not None:
                attr_oid = oid_el.get("data-order-id")
                if isinstance(attr_oid, str):
                    ids = _extract_order_ids(attr_oid)
                    if ids:
                        order_id = ids[0]
                if order_id is None:
                    ids = _extract_order_ids(oid_el.get_text(" ", strip=True))
                    if ids:
                        order_id = ids[0]
        if order_id is None:
            ids = _extract_order_ids(card.get_text(" ", strip=True))
            if ids:
                order_id = ids[0]
        if order_id is None:
            raise HtmlParseError(
                "layout_drift",
                "Order history card is missing a recognizable Amazon order ID.",
                source_label=source_label,
                view=view,
            ) from None

        placed = _extract_placed_date(card)
        status_el = card.select_one(
            ".order-status, .delivery-status, .shipment-status, [data-component='order-status']"
        )
        is_digital = order_id.startswith("D")
        status = _normalize_order_status(
            status_el.get_text(" ", strip=True) if status_el is not None else None,
            is_digital=is_digital,
        )

        # Displayed total on order history always has basis="unknown"
        total_el = card.select_one(".order-total, [data-component='order-total']")
        totals: tuple[OrderTotal, ...] | None = None
        if total_el is not None:
            m_tot = _parse_money(total_el.get_text(" ", strip=True))
            if m_tot is not None and m_tot[0] >= 0:
                totals = (
                    _build(
                        OrderTotal,
                        {
                            "label": "Order Total",
                            "value": {"amount": m_tot[0], "currency": m_tot[1]},
                            "scope": "order",
                            "basis": "unknown",
                        },
                        source_label=source_label,
                        view=view,
                    ),
                )
        else:
            for tag in card.find_all(["span", "div", "td", "dd", "p"]):
                txt = _norm_space(tag.get_text(" ", strip=True))
                if re.match(r"^(?:order\s+)?total\b", txt, re.IGNORECASE):
                    m_tot = _parse_money(txt)
                    if m_tot is not None and m_tot[0] >= 0:
                        totals = (
                            _build(
                                OrderTotal,
                                {
                                    "label": "Order Total",
                                    "value": {"amount": m_tot[0], "currency": m_tot[1]},
                                    "scope": "order",
                                    "basis": "unknown",
                                },
                                source_label=source_label,
                                view=view,
                            ),
                        )
                        break

        # Item titles & ASIN links (inspect each anchor individually so sibling anchors never merge!)
        item_els = card.select(".item-row, .order-item, [data-component='order-item'], li.order-item")
        lines: list[OrderLine] = []
        if item_els:
            for item_el in item_els:
                line = _extract_item_line(
                    item_el,
                    line_id=f"l{len(lines) + 1}",
                    source_label=source_label,
                    view=view,
                )
                if line is not None:
                    lines.append(line)
        else:
            fallback_by_asin: dict[str, tuple[str | None, tuple[ProductId, ...] | None]] = {}
            fallback_order: list[str] = []
            for a in card.select("a[href*='/dp/'], a[href*='/gp/product/']"):
                title = _clean_allowlisted_text(a.get_text(" ", strip=True))
                pids = _extract_product_ids_from_anchor(a)
                if not title and not pids:
                    continue
                if pids:
                    key = pids[0].value
                    if key not in fallback_by_asin:
                        fallback_by_asin[key] = (title, pids)
                        fallback_order.append(key)
                    elif fallback_by_asin[key][0] is None and title is not None:
                        fallback_by_asin[key] = (title, pids)
                else:
                    uniq_key = f"__title_{len(fallback_order)}"
                    fallback_by_asin[uniq_key] = (title, None)
                    fallback_order.append(uniq_key)
            for key in fallback_order:
                t_val, p_val = fallback_by_asin[key]
                line_kwargs: dict[str, object] = {
                    "id": f"l{len(lines) + 1}",
                    "title": t_val,
                    "quantity": None,
                }
                if p_val is not None:
                    line_kwargs["product_ids"] = p_val
                lines.append(_build(OrderLine, line_kwargs, source_label=source_label, view=view))

        out_lines = tuple(lines) if lines else None
        lines_cov = (
            CoverageEntry(state="partial", scope=order_id, view=view, observed_at=observed_at)
            if out_lines is not None
            else CoverageEntry(state="unknown")
        )
        totals_cov = (
            CoverageEntry(state="partial", scope=order_id, view=view, observed_at=observed_at)
            if totals is not None
            else CoverageEntry(state="unknown")
        )
        coverage = _build(
            OrderCoverage,
            {
                "lines": lines_cov,
                "payments": CoverageEntry(state="unknown"),
                "planned_tenders": CoverageEntry(state="unknown"),
                "delivery_groups": CoverageEntry(state="unknown"),
                "adjustments": CoverageEntry(state="unknown"),
                "totals": totals_cov,
            },
            source_label=source_label,
            view=view,
        )
        currency = _infer_currency(
            out_lines,
            None,
            None,
            totals,
            soup=soup,
            source_label=source_label,
            view=view,
        )
        orders.append(
            ParsedOrderView(
                order_id=order_id,
                view=view,
                observed_at=observed_at,
                placed=placed,
                status=status,
                currency=currency,
                lines=out_lines,
                delivery_groups=None,
                adjustments=None,
                planned_tenders=None,
                totals=totals,
                coverage=coverage,
                merchant=_extract_merchant(card, source_label=source_label, view=view),
                has_return_or_refund_status_link=_has_return_or_refund_status_link(card),
            )
        )

    return ParsedPage(
        view=view,
        observed_at=observed_at,
        source_label=source_label,
        orders=tuple(orders),
    )


def _parse_grocery_order_details(
    soup: BeautifulSoup,
    *,
    observed_at: str,
    source_label: str | None,
) -> ParsedPage:
    """Represent unsupported grocery layouts explicitly with `unknown` coverage (no invented lines/charges)."""
    view: PageView = "grocery_order_details"
    order_id = _extract_order_id_from_page(soup, source_label=source_label, view=view)
    placed = _extract_placed_date(soup)

    body_lower = _norm_space(soup.get_text(" ", strip=True)).lower()
    merchant = _extract_merchant(soup, source_label=source_label, view=view)
    if merchant is None:
        if "whole foods" in body_lower:
            merchant = _build(Merchant, {"name": "Whole Foods Market"}, source_label=source_label, view=view)
        elif "amazon fresh" in body_lower:
            merchant = _build(Merchant, {"name": "Amazon Fresh"}, source_label=source_label, view=view)

    status_el = soup.select_one(".order-status, .delivery-status, [data-component='order-status']")
    status = _normalize_order_status(status_el.get_text(" ", strip=True) if status_el is not None else None)

    totals: tuple[OrderTotal, ...] | None = None
    total_el = soup.select_one(".order-total, .grocery-total, [data-component='order-total']")
    if total_el is not None:
        m_tot = _parse_money(total_el.get_text(" ", strip=True))
        if m_tot is not None and m_tot[0] >= 0:
            totals = (
                _build(
                    OrderTotal,
                    {
                        "label": "Order Total",
                        "value": {"amount": m_tot[0], "currency": m_tot[1]},
                        "scope": "order",
                        "basis": "unknown",
                    },
                    source_label=source_label,
                    view=view,
                ),
            )

    coverage = _build(
        OrderCoverage,
        {
            "lines": CoverageEntry(state="unknown"),
            "payments": CoverageEntry(state="unknown"),
            "planned_tenders": CoverageEntry(state="unknown"),
            "delivery_groups": CoverageEntry(state="unknown"),
            "adjustments": CoverageEntry(state="unknown"),
            "totals": (
                CoverageEntry(state="partial", scope=order_id, view=view, observed_at=observed_at)
                if totals is not None
                else CoverageEntry(state="unknown")
            ),
        },
        source_label=source_label,
        view=view,
    )
    currency = _infer_currency(
        None,
        None,
        None,
        totals,
        soup=soup,
        source_label=source_label,
        view=view,
    )
    order_view = ParsedOrderView(
        order_id=order_id,
        view=view,
        observed_at=observed_at,
        placed=placed,
        status=status,
        currency=currency,
        lines=None,
        delivery_groups=None,
        adjustments=None,
        planned_tenders=None,
        totals=totals,
        coverage=coverage,
        merchant=merchant,
        extensions_amazon=(("unsupported_layout", "grocery"),),
    )
    return ParsedPage(
        view=view,
        observed_at=observed_at,
        source_label=source_label,
        orders=(order_view,),
    )


def _extract_allowlisted_href_order_ids(anchor: Tag) -> tuple[str, ...]:
    """Extract order IDs ONLY from recognized Amazon order-detail URLs and allowlisted query params."""
    href = str(anchor.get("href", "")).strip()
    if not href:
        return ()
    try:
        parts = urlsplit(href)
    except ValueError:
        return ()
    scheme = parts.scheme.lower()
    if scheme and scheme not in {"http", "https"}:
        return ()
    raw_path = unquote(parts.path or "")
    norm_path = (raw_path if raw_path.startswith("/") else "/" + raw_path).rstrip("/").lower()
    if norm_path not in _ORDER_DETAIL_HREF_PATHS:
        return ()

    params = parse_qs(parts.query, keep_blank_values=False)
    found: list[str] = []
    for key, values in params.items():
        if key.lower() not in _ORDER_ID_QUERY_PARAMS:
            continue
        for val in values:
            cleaned = val.strip()
            if _ORDER_ID_EXACT_RE.fullmatch(cleaned) and cleaned not in found:
                found.append(cleaned)
    return tuple(found)


def _extract_row_order_links(
    row_el: Tag,
    *,
    fallback_order_ids: tuple[str, ...],
    source_label: str | None,
    view: str,
) -> tuple[ParsedOrderLink, ...]:
    """Extract confirmed order links (with explicit per-order amounts ONLY when unambiguous)."""
    links_by_id: dict[str, MoneyMagnitude | None] = {}

    link_els = row_el.select(
        ".order-link, [data-component='order-link'], [data-order-link], .order-allocation"
    )
    for lel in link_els:
        attr_oid = lel.get("data-order-id")
        txt = _norm_space(lel.get_text(" ", strip=True))
        ids = _extract_order_ids(attr_oid) if isinstance(attr_oid, str) else ()
        if not ids:
            ids = _extract_order_ids(txt)
        if not ids:
            for a in ([lel] if lel.name == "a" else lel.find_all("a", href=True)):
                ids = _extract_allowlisted_href_order_ids(a)
                if ids:
                    break
        if not ids:
            continue

        amt_mag: MoneyMagnitude | None = None
        if len(ids) == 1:
            attr_amt = lel.get("data-amount")
            parsed_amt: tuple[Decimal, str] | None = None
            if isinstance(attr_amt, str) and attr_amt.strip():
                parsed_amt = _parse_money(attr_amt, full_match_only=True)
            else:
                # Strict allocation syntax only: after stripping order ID, remainder MUST be purely
                # a delimited/parenthetical money value (never "Order Total: $50.00")!
                remainder = _ORDER_ID_RE.sub("", txt).strip()
                if remainder.startswith("(") and remainder.endswith(")"):
                    inner = remainder[1:-1].strip()
                    parsed_amt = _parse_money(inner, full_match_only=True)
                elif remainder.startswith((":", "—", "–", "-")):
                    inner = remainder[1:].strip()
                    parsed_amt = _parse_money(inner, full_match_only=True)
            if parsed_amt is not None and parsed_amt[0] >= 0:
                amt_mag = _build(
                    MoneyMagnitude,
                    {"amount": parsed_amt[0], "currency": parsed_amt[1]},
                    source_label=source_label,
                    view=view,
                )
        for oid in ids:
            if oid not in links_by_id or (links_by_id[oid] is None and amt_mag is not None):
                links_by_id[oid] = amt_mag

    # Order IDs in dedicated order column or explicit order-detail anchors (never arbitrary URL params!)
    order_col_els = row_el.select(".tx-orders, td.orders, [data-component='tx-orders']")
    search_roots = order_col_els if order_col_els else [row_el]
    for root in search_roots:
        for oid in _extract_order_ids(root.get_text(" ", strip=True)):
            if oid not in links_by_id:
                links_by_id[oid] = None
        for a in root.find_all("a", href=True):
            for oid in _extract_allowlisted_href_order_ids(a):
                if oid not in links_by_id:
                    links_by_id[oid] = None

    if not links_by_id and len(fallback_order_ids) == 1:
        links_by_id[fallback_order_ids[0]] = None

    return tuple(ParsedOrderLink(order_id=oid, amount=amt) for oid, amt in links_by_id.items())


def _cell_contains_non_tx_markup(cell: Tag) -> bool:
    if cell.select_one(
        ".order-link, [data-order-link], [data-component='order-link'], .order-allocation"
    ) is not None:
        return True
    for a in cell.find_all("a"):
        href = str(a.get("href", "")).strip()
        try:
            path = unquote(urlsplit(href).path or "").lower()
        except ValueError:
            path = ""
        if any(path.startswith(prefix) for prefix in _RETURN_LINK_HREF_PREFIXES):
            return True
        a_txt = _norm_space(a.get_text(" ", strip=True)).lower()
        if any(phrase in a_txt for phrase in _RETURN_LINK_PHRASES):
            return True
    txt = _norm_space(cell.get_text(" ", strip=True))
    if _NON_TX_SUMMARY_LABEL_RE.search(txt):
        return True
    return False


def _has_pagination_controls(soup: BeautifulSoup) -> bool:
    if soup.select_one(".pagination, .a-pagination, [data-component='pagination'], nav[aria-label*='pagination' i]") is not None:
        return True
    for a in soup.find_all(["a", "button"]):
        txt = _norm_space(a.get_text(" ", strip=True)).lower()
        if txt in {"next", "next page", "previous", "load more", "show more"}:
            return True
    body_text = _norm_space(soup.get_text(" ", strip=True))
    if re.search(r"\bpage\s+\d+\s+of\s+[2-9]\d*\b", body_text, re.IGNORECASE):
        return True
    return False


def _parse_related_transactions(
    soup: BeautifulSoup,
    *,
    observed_at: str,
    source_label: str | None,
) -> ParsedPage:
    """Parse a `related_transactions` page into signed charge/refund rows and payment coverage."""
    view: PageView = "related_transactions"
    body_text = _norm_space(soup.get_text(" ", strip=True))
    body_lower = body_text.lower()
    has_pagination = _has_pagination_controls(soup)
    partial_payment_coverage = (
        has_pagination
        or any(phrase in body_lower for phrase in _PARTIAL_PAYMENT_PHRASES)
        or soup.select_one(".gift-card-notice, [data-coverage='partial'], [data-gift-card-redirect='true']")
        is not None
    )

    # Detect page-level scoped order IDs (e.g., "Related Transactions for Order #111-...")
    header_order_ids: list[str] = []
    for hdr in soup.select("h1, h2, .page-header, .order-scope, [data-order-scope]"):
        attr_scope = hdr.get("data-order-scope")
        if isinstance(attr_scope, str):
            for oid in _extract_order_ids(attr_scope):
                if oid not in header_order_ids:
                    header_order_ids.append(oid)
        for oid in _extract_order_ids(hdr.get_text(" ", strip=True)):
            if oid not in header_order_ids:
                header_order_ids.append(oid)

    explicit_rows = soup.select(
        ".transaction-row, tr.transaction-row, .apx-transactions-line-item-component-container, "
        "[data-component='transaction-row']"
    )
    if explicit_rows:
        row_els = explicit_rows
    else:
        row_els = [
            tr
            for tr in soup.select("table.transactions tbody tr, #transactions-table tbody tr")
            if tr.find("td") is not None and not _cell_contains_non_tx_markup(tr)
        ]

    if not row_els:
        if (
            soup.select_one(".empty-transactions, [data-empty-transactions='true']") is not None
            or any(pat.search(body_text) for pat in _EMPTY_TX_PATTERNS)
        ):
            return ParsedPage(
                view=view,
                observed_at=observed_at,
                source_label=source_label,
                transactions=(),
                payments_partial_coverage=partial_payment_coverage,
                payments_covered_order_ids=frozenset(header_order_ids),
                payments_scoped_order_ids=frozenset(header_order_ids),
            )
        raise HtmlParseError(
            "layout_drift",
            "Related transactions page contained no recognizable transaction rows or empty state.",
            source_label=source_label,
            view=view,
        ) from None

    rows: list[ParsedTransactionRow] = []
    covered_order_ids: set[str] = set(header_order_ids)

    for row_idx, row_el in enumerate(row_els):
        # Determine section-level status hint (walk up enclosing table/div/section ancestors)
        section_status: TransactionStatus = "unknown"
        for parent_sec in row_el.find_parents(["table", "div", "section"]):
            sec_attr = parent_sec.get("data-status")
            if isinstance(sec_attr, str) and sec_attr.strip():
                section_status = _normalize_tx_status(sec_attr)
                if section_status != "unknown":
                    break
            sec_heading = parent_sec.find(["h2", "h3", "caption"], recursive=False)
            if sec_heading is not None:
                section_status = _normalize_tx_status(sec_heading.get_text(" ", strip=True))
                if section_status != "unknown":
                    break

        # Row-level status
        status_attr = row_el.get("data-status")
        status_el = row_el.select_one(
            ".tx-status, .transaction-status, td.status, [data-component='tx-status']"
        )
        if isinstance(status_attr, str) and status_attr.strip():
            status = _normalize_tx_status(status_attr)
        elif status_el is not None:
            status = _normalize_tx_status(status_el.get_text(" ", strip=True))
        else:
            status = section_status

        # Date
        date_el = row_el.select_one(".tx-date, .transaction-date, td.date, [data-component='tx-date']")
        tx_date = (
            _parse_date(date_el.get_text(" ", strip=True))
            if date_el is not None
            else _parse_date(row_el.get_text(" ", strip=True))
        )

        # Signed amount (strictly from dedicated amount field or pure money td excluding allocations/summaries/return links)
        amt_el = row_el.select_one(".tx-amount, .transaction-amount, td.amount, [data-component='tx-amount']")
        amt_text = ""
        if amt_el is not None:
            if not _cell_contains_non_tx_markup(amt_el):
                amt_text = _norm_space(amt_el.get_text(" ", strip=True))
        if not amt_text:
            attr_amt = row_el.get("data-amount")
            if isinstance(attr_amt, str) and attr_amt.strip():
                amt_text = attr_amt.strip()
        if not amt_text:
            for cell in row_el.find_all(["td", "span", "div"], recursive=False):
                if _cell_contains_non_tx_markup(cell):
                    continue
                c_txt = _norm_space(cell.get_text(" ", strip=True))
                if _parse_money(c_txt, full_match_only=True) is not None:
                    amt_text = c_txt
                    break

        parsed_money = _parse_money_with_sign(amt_text, full_match_only=True)
        if parsed_money is None:
            raise HtmlParseError(
                "layout_drift",
                "Transaction row is missing a valid unambiguous monetary amount.",
                source_label=source_label,
                view=view,
            ) from None

        dec_amt, currency, explicit_sign = parsed_money

        # If unsigned, check explicit row kind/type markers (never guess!)
        if explicit_sign == "none":
            kind_hint = ""
            attr_kind = row_el.get("data-kind") or row_el.get("data-type")
            if isinstance(attr_kind, str):
                kind_hint = attr_kind.strip().lower()
            else:
                type_el = row_el.select_one(".tx-type, .transaction-type, td.type")
                if type_el is not None:
                    kind_hint = _norm_space(type_el.get_text(" ", strip=True)).lower()
            if kind_hint in {"charge", "debit", "payment"}:
                dec_amt = dec_amt.copy_abs().copy_negate() if dec_amt != 0 else dec_amt.copy_abs()
            elif kind_hint in {"refund", "credit"}:
                dec_amt = dec_amt.copy_abs()
            else:
                raise HtmlParseError(
                    "ambiguous_transaction_amount",
                    "Transaction row has an unsigned monetary amount without a debit or credit indicator.",
                    source_label=source_label,
                    view=view,
                ) from None

        if dec_amt == 0:
            raise HtmlParseError(
                "invalid_transaction_amount",
                "Transaction row has a zero monetary amount, which is neither a charge nor a refund.",
                source_label=source_label,
                view=view,
            ) from None

        # Masked tender hint
        tender_el = row_el.select_one(
            ".tx-tender, .payment-method, .tender, td.method, td.tender, [data-component='tx-tender']"
        )
        tender_text = (
            tender_el.get_text(" ", strip=True)
            if tender_el is not None
            else row_el.get_text(" ", strip=True)
        )
        tender = _parse_tender_hint(tender_text, source_label=source_label, view=view)

        # Optional transaction source_id (strictly allowlisted, rejects session/token shapes)
        tx_source_id: str | None = None
        attr_txid = row_el.get("data-transaction-id") or row_el.get("data-tx-id")
        if isinstance(attr_txid, str) and attr_txid.strip():
            tx_source_id = _clean_tx_source_id(attr_txid)
        if tx_source_id is None:
            txid_el = row_el.select_one(".tx-id, [data-component='tx-id']")
            if txid_el is not None:
                raw_txid = re.sub(
                    r"^(?:transaction\s*(?:id|#)|tx\s*(?:id|#))\s*[:#]?\s*",
                    "",
                    _norm_space(txid_el.get_text(" ", strip=True)),
                    flags=re.IGNORECASE,
                )
                tx_source_id = _clean_tx_source_id(raw_txid)
        if tx_source_id is None:
            m_txid = _TX_SOURCE_ID_RE.search(_norm_space(row_el.get_text(" ", strip=True)))
            if m_txid:
                tx_source_id = _clean_tx_source_id(m_txid.group(1))

        order_links = _extract_row_order_links(
            row_el,
            fallback_order_ids=tuple(header_order_ids),
            source_label=source_label,
            view=view,
        )
        for ol in order_links:
            covered_order_ids.add(ol.order_id)

        if dec_amt < 0:
            rows.append(
                ParsedTransactionRow(
                    kind="charge",
                    status=status,
                    date=tx_date,
                    amount=_build(
                        MoneyDebit,
                        {"amount": dec_amt, "currency": currency},
                        source_label=source_label,
                        view=view,
                    ),
                    tender=tender,
                    order_links=order_links,
                    observed_at=observed_at,
                    source_id=tx_source_id,
                    view=view,
                    row_index=row_idx,
                )
            )
        else:
            rows.append(
                ParsedTransactionRow(
                    kind="refund",
                    status=status,
                    date=tx_date,
                    amount=_build(
                        MoneyCredit,
                        {"amount": dec_amt, "currency": currency},
                        source_label=source_label,
                        view=view,
                    ),
                    tender=tender,
                    order_links=order_links,
                    observed_at=observed_at,
                    source_id=tx_source_id,
                    view=view,
                    row_index=row_idx,
                )
            )

    # Determine explicitly scoped order IDs for complete vs partial payment coverage:
    # - Header-scoped orders are explicitly scoped.
    # - Otherwise, if this is a "Related Transactions" page with no pagination/disclaimer and
    #   ALL rows relate to a single order (or a single shared transaction), those orders are scoped.
    # - Multi-order general transaction lists without explicit order scope remain partial!
    scoped_ids: set[str] = set(header_order_ids)
    if not scoped_ids and not partial_payment_coverage:
        h1_text = " ".join(
            _norm_space(h.get_text(" ", strip=True)).lower() for h in soup.find_all("h1")
        )
        is_related_view = "related transactions" in h1_text
        if is_related_view and (len(covered_order_ids) == 1 or len(rows) == 1):
            scoped_ids.update(covered_order_ids)

    return ParsedPage(
        view=view,
        observed_at=observed_at,
        source_label=source_label,
        transactions=tuple(rows),
        payments_partial_coverage=partial_payment_coverage,
        payments_covered_order_ids=frozenset(covered_order_ids),
        payments_scoped_order_ids=frozenset(scoped_ids),
    )


def parse_page(page: PageDocument) -> ParsedPage:
    """Parse a single `PageDocument` into an immutable `ParsedPage` intermediate view."""
    if not isinstance(page, PageDocument):
        raise HtmlParseError(
            "invalid_input",
            "Expected a PageDocument instance.",
        ) from None

    soup = parse_safe_soup(page.html, source_label=page.source_label)
    view = detect_view_from_soup(
        soup,
        view_hint=page.view_hint,
        source_label=page.source_label,
    )

    if view in {"order_details", "digital_order_details", "printable_invoice"}:
        return _parse_order_details_like(
            soup,
            view=view,
            observed_at=page.observed_at,
            source_label=page.source_label,
        )
    if view == "order_history":
        return _parse_order_history(
            soup,
            observed_at=page.observed_at,
            source_label=page.source_label,
        )
    if view == "grocery_order_details":
        return _parse_grocery_order_details(
            soup,
            observed_at=page.observed_at,
            source_label=page.source_label,
        )
    if view == "related_transactions":
        return _parse_related_transactions(
            soup,
            observed_at=page.observed_at,
            source_label=page.source_label,
        )

    raise HtmlParseError(
        "unrecognized_layout",
        "HTML page view is not supported.",
        source_label=page.source_label,
        view=view,
    ) from None


__all__ = ["parse_page"]
