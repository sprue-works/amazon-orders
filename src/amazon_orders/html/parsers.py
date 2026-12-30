"""Stateless BeautifulSoup4 HTML extractors for supported Amazon order & payment views."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
import datetime as _dt
from decimal import Decimal, InvalidOperation, localcontext
import re
from typing import Any, Literal, TypeVar
from urllib.parse import parse_qs, unquote, urlsplit

from bs4 import BeautifulSoup, CData, Comment, Declaration, ProcessingInstruction, Tag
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

from .detectors import (
    FRESH_DECOY_SELECTOR,
    FRESH_ITEM_SECTION,
    FRESH_ORDER_SELECTOR,
    FRESH_SUMMARY_SECTION,
    detect_view_from_soup,
    parse_safe_soup,
    select_fresh_sections,
    select_outside_decoys,
)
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
_LABELED_ORDER_ID_RE = re.compile(
    r"(?<!replacement\s)(?<!related\s)\b(?:amazon\.com\s+)?order\s*(?:#|number|id)\s*:?\s*((?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7})\b",
    re.IGNORECASE | re.ASCII,
)
_ORDER_ID_LABEL_ONLY_RE = re.compile(
    r"\A(?:amazon\.com\s+)?order\s*(?:#|number|id)\s*:?\Z",
    re.IGNORECASE | re.ASCII,
)
_PAYMENT_HEADING_LABELS: frozenset[str] = frozenset(
    {
        "payment method",
        "payment methods",
        "payment information",
    }
)
_QUALIFIER_BEFORE_ORDER_LABEL_RE = re.compile(r"\b(?:replacement|related)\b", re.IGNORECASE)
_PROMO_PROSE_RE = re.compile(
    r"\b(?:apply\s+for|get\s+a\s+bonus|offer\s+ends|sign\s+up|earn\s+\$|limited[- ]time\s+offer|instant\s+gift|get\s+approved)\b",
    re.IGNORECASE,
)
_WIDGET_ALLOWED_HREF_PREFIXES: tuple[str, ...] = (
    "/cpe/yourpayments",
    "/gp/your-account/order-details",
    "/your-orders/order-details",
    "/uff/your-account/order-details",
    "/gp/css/summary/print.html",
    "/gp/digital/your-account/order-summary.html",
    "/spr/returns",
    "/returns",
    "/gp/orc/returns",
)
_HEADING_TAGS: tuple[str, ...] = ("h1", "h2", "h3", "h4", "h5", "h6")
_CONTACT_PROSE_RE = re.compile(
    r"\b(?:phone|telephone|tel|mobile|cell|fax|contact|ssn|social\s+security|routing|tracking|ext\.?)\b",
    re.IGNORECASE,
)
_UPSELL_SECTION_RE = re.compile(
    r"\b(?:buy\s+it\s+again|customers?\s+also|frequently\s+bought|recommended|related\s+items?|sponsored|more\s+items\s+to\s+consider|inspired\s+by)\b",
    re.IGNORECASE,
)
_UPSELL_CLASS_TOKENS: frozenset[str] = frozenset(
    {
        "a-carousel",
        "a-carousel-container",
        "a-carousel-card",
        "rhf",
        "similarities",
        "recs",
        "recommendations",
        "upsell",
        "sponsored",
        "buy-it-again",
        "buyagain",
    }
)
_EXACT_TX_STATUS_MAP: dict[str, TransactionStatus] = {
    "completed": "completed",
    "complete": "completed",
    "posted": "completed",
    "settled": "completed",
    "charged": "completed",
    "refunded": "completed",
    "issued": "completed",
    "paid": "completed",
    "pending": "pending",
    "in progress": "pending",
    "processing": "pending",
    "authorized": "pending",
    "authorizing": "pending",
    "failed": "failed",
    "declined": "failed",
    "rejected": "failed",
    "cancelled": "cancelled",
    "canceled": "cancelled",
    "voided": "cancelled",
    "incomplete": "unknown",
    "uncompleted": "unknown",
    "unpaid": "unknown",
    "not completed": "unknown",
    "not yet completed": "unknown",
}
_ASIN_RE = re.compile(r"\A(?:B0[A-Z0-9]{8}|\d{9}[\dX])\Z", re.ASCII)
_PRODUCT_PATH_RE = re.compile(
    r"\A(?:/[^/?#]+)*/(?:dp|gp/product|gp/aw/d|exec/obidos/ASIN|o/ASIN)/([A-Za-z0-9]{10})(?:/.*)?\Z",
    re.IGNORECASE,
)
_EXPLICIT_ASIN_TEXT_RE = re.compile(r"\bASIN\s*[:#]?\s*(B0[A-Z0-9]{8}|\d{9}[\dX])\b", re.ASCII)

# Full unmasked PAN detector across repeated separators (e.g. "4111 - 2222 - 3333 - 4444", "4111.2222.3333.4444")
_UNMASKED_PAN_RE = re.compile(r"(?<!\d)\d(?:[\s.\-_/\u00a0]*\d){12,18}(?!\d)", re.ASCII)
# Word-bounded sensitive key-value tokens (never false-positives on "Cookie Sheet" or "Flat-Mains")
_SENSITIVE_TOKEN_RE = re.compile(
    r"\b(?:session[-_]?id|session[-_]?token|ubid-main|at-main|x-main|sess-at-main|csrf[-_]?token|cookie)\s*[:=]",
    re.IGNORECASE,
)
_SENSITIVE_OID_CONTEXT_RE = re.compile(
    r"\b(?:session[-_]?id|session[-_]?token|ubid-main|at-main|x-main|sess-at-main|csrf[-_]?token|cookie)\s*[:=]\s*"
    r"(?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7}",
    re.IGNORECASE | re.ASCII,
)
_INLINE_PRIVATE_LABEL_RE = re.compile(
    r"\b(?:gift\s+message|shipping\s+address|billing\s+address|delivery\s+address|delivery\s+instructions|ship\s+to|shipped\s+to)\b(?:\s*:)?",
    re.IGNORECASE,
)

# Exact supported Amazon marketplace domains (and their subdomains) for order-detail URLs
_AMAZON_MARKETPLACE_DOMAINS: frozenset[str] = frozenset(
    {
        "amazon.com",
        "amazon.co.uk",
        "amazon.ca",
        "amazon.de",
        "amazon.fr",
        "amazon.es",
        "amazon.it",
        "amazon.co.jp",
        "amazon.com.au",
        "amazon.com.mx",
        "amazon.com.br",
        "amazon.in",
        "amazon.nl",
        "amazon.se",
        "amazon.pl",
        "amazon.sg",
        "amazon.ae",
        "amazon.sa",
        "amazon.com.tr",
        "amazon.com.be",
        "amazon.eg",
        "amazon.ie",
    }
)
_ORDER_DETAIL_HREF_PATHS: frozenset[str] = frozenset(
    {
        "/gp/your-account/order-details",
        "/your-orders/order-details",
        "/uff/your-account/order-details",
        "/gp/css/order-details",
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
_TX_SOURCE_ID_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "completed",
        "complete",
        "pending",
        "failed",
        "cancelled",
        "canceled",
        "unknown",
        "none",
        "null",
        "not",
        "unavailable",
        "available",
        "n/a",
        "tbd",
    }
)

# Money parsing (most specific numeric form first + strict boundaries; allows trailing sentence punctuation)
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
    r"\d{1,3}(?:[ \u00a0]\d{3})+(?:[.,]\d{2})?|"
    r"\d+,\d{2}|"
    r"\d+(?:\.\d+)?"
    r")(?![0-9eE]|[.,]\d)"
)
_EUR_THOUSANDS_ONLY_RE = re.compile(r"\A\d{1,3}(?:\.\d{3})+\Z", re.ASCII)
_MONEY_RE = re.compile(
    r"(?<![+−-])"
    r"(?P<paren_open>\()?"
    r"(?P<sign1>[+−-])?\s*"
    r"(?:"
    rf"(?P<sym>CDN\$|US\$|CA\$|AU\$|NZ\$|C\$|A\$|[$£€¥])\s*(?P<sign2>[+−-])?\s*(?P<num1>{_NUM_TOKEN})"
    r"|"
    rf"(?<![A-Za-z0-9])(?P<iso1>[A-Z]{{3}})\s+(?P<sign3>[+−-])?\s*(?P<num2>{_NUM_TOKEN})"
    r"|"
    rf"(?<![A-Za-z0-9.,])(?P<num3>{_NUM_TOKEN})(?:\s+(?P<iso2>[A-Z]{{3}})(?![A-Za-z])|\s*(?P<sym2>[€£¥]))"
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
    r"\b(?P<a>0?[1-9]|[12]\d|3[01])/(?P<b>0?[1-9]|[12]\d|3[01])/(?P<y>(?:19|20)\d{2})\b",
    re.ASCII,
)
_EXACT_DATE_ONLY_RE = re.compile(
    rf"\A(?:(?:19|20)\d{{2}}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])|"
    rf"(?:{_MONTH_ALT})\.?\s+(?:0?[1-9]|[12]\d|3[01]),?\s+(?:19|20)\d{{2}}|"
    rf"(?:0?[1-9]|[12]\d|3[01])\s+(?:{_MONTH_ALT})\.?\s+(?:19|20)\d{{2}}|"
    rf"(?:0?[1-9]|[12]\d|3[01])/(?:0?[1-9]|[12]\d|3[01])/(?:19|20)\d{{2}})\Z",
    re.IGNORECASE | re.ASCII,
)
_PLACED_DATE_LABEL_RE = re.compile(
    r"(?:order\s+placed|ordered\s+on|placed\s+on|order\s+date)\s*:?\s*",
    re.IGNORECASE,
)

# Subscription orders show this instead. Only a date right after the label counts.
_SUBSCRIPTION_DATE_LABEL_RE = re.compile(r"\Asubscription\s+charged\s+on\s*:?\s*", re.IGNORECASE)
_OTHER_CHARGE_BEFORE_LABEL_RE = re.compile(r"\b(?:next|upcoming|future|previous|last)\s*:?\Z", re.IGNORECASE)
_LEADING_DATE_RE = re.compile(_EXACT_DATE_ONLY_RE.pattern.removesuffix(r"\Z") + r"(?!\d)", _EXACT_DATE_ONLY_RE.flags)

# Quantity & cancelled quantity (explicit quantity markers only)
_QTY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:qty|quantity)\s*[:#]?\s*([1-9]\d{0,3})\b", re.IGNORECASE | re.ASCII),
    re.compile(r"\b([1-9]\d{0,3})\s+of\s*:", re.IGNORECASE | re.ASCII),
)
_CANCELLED_QTY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:qty\s+cancell?ed|cancell?ed\s+qty|cancell?ed\s+quantity|cancell?ed)\s*[:#]?\s*(\d{1,4})\b",
        re.IGNORECASE | re.ASCII,
    ),
    re.compile(r"\b(\d{1,4})\s+cancell?ed\b", re.IGNORECASE | re.ASCII),
)

# Canonical masked card networks & word-bounded non-card tender patterns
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
_GIFT_CARD_RE = re.compile(r"\b(?:gift\s+card|gift\s+certificate|gift\s+balance)\b", re.IGNORECASE)
_REWARDS_RE = re.compile(r"\b(?:rewards?\s+points|shop\s+with\s+points)\b", re.IGNORECASE)
_BANK_ACCOUNT_RE = re.compile(r"\b(?:checking\s+account|bank\s+account|ach)\b", re.IGNORECASE)
_CARD_GENERIC_RE = re.compile(r"\b(?:credit\s+card|debit\s+card)\b", re.IGNORECASE)
_TENDER_LIMIT_PROSE_RE = re.compile(
    r"\b(?:credit\s+limit|limit|available\s+credit|available\s+balance|statement\s+balance|gift\s+card\s+balance|balance|credit\s+line|apr)\b",
    re.IGNORECASE,
)
_MASKED_LAST4_RE = re.compile(
    r"(?:"
    r"(?:\|\s*)?(?:ending\s+(?:in|with)|last\s+(?:4\s+)?digits\s*[:#]?|last\s+4\s*[:#]?)\s*|"
    r"(?:[•·●*]{4}[\s-]*){1,3}|"
    r"(?:\*{2,12}|[•·●]{2,12}|[xX]{2,12})[\s-]*"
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

_BLOCK_TAGS: tuple[str, ...] = (
    "div",
    "section",
    "article",
    "table",
    "ul",
    "ol",
    "form",
    "main",
    "header",
    "footer",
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


def _select_outermost(root: Tag, selector: str) -> list[Tag]:
    """Select matching elements keeping only outermost matches (prevents nested-wrapper duplication)."""
    matched = root.select(selector)
    if len(matched) <= 1:
        return matched
    id_set = {id(el) for el in matched}
    return [el for el in matched if not any(id(p) in id_set for p in el.parents)]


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
    if (
        _has_unmasked_pan(cleaned)
        or _SENSITIVE_TOKEN_RE.search(cleaned)
        or _INLINE_PRIVATE_LABEL_RE.search(cleaned)
    ):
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
    if low in _TX_SOURCE_ID_PLACEHOLDERS:
        return None
    if any(word in low for word in _TX_SOURCE_ID_FORBIDDEN_WORDS):
        return None
    if _has_unmasked_pan(cleaned):
        return None
    return cleaned


def _extract_order_ids(text: str) -> tuple[str, ...]:
    """Extract Amazon order IDs while stripping sensitive-token contexts (e.g. `session-id=111-...`)."""
    sanitized = _SENSITIVE_OID_CONTEXT_RE.sub(" ", text)
    seen: list[str] = []
    for m in _ORDER_ID_RE.finditer(sanitized):
        oid = m.group(1)
        if oid not in seen:
            seen.append(oid)
    return tuple(seen)


def _normalize_number_str(num_str: str, *, currency: str) -> str:
    cleaned = num_str.replace("\u00a0", " ")
    # Spaced European thousands: "1 234,56"
    if " " in cleaned:
        cleaned = cleaned.replace(" ", "")
    # European format: "1.234,56" or "43,20"
    if "," in cleaned and "." not in cleaned:
        parts = cleaned.split(",")
        if len(parts) == 2 and len(parts[1]) == 2:
            return f"{parts[0]}.{parts[1]}"
        return cleaned.replace(",", "")
    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            return cleaned.replace(".", "").replace(",", ".")
        return cleaned.replace(",", "")
    # EUR thousands without cents: "€1.234" -> "1234"
    if currency == "EUR" and _EUR_THOUSANDS_ONLY_RE.fullmatch(cleaned):
        return cleaned.replace(".", "")
    return cleaned


def _parse_money_match(m: re.Match[str]) -> tuple[Decimal, str, Literal["neg", "pos", "none"]] | None:
    sign1 = m.group("sign1")
    sign_inner = m.group("sign2") or m.group("sign3")
    # Reject contradictory or doubled signs like "+$-10.00" or "--$10.00"
    if sign1 is not None and sign_inner is not None:
        return None

    paren_open = bool(m.group("paren_open"))
    paren_close = bool(m.group("paren_close"))
    paren_neg = paren_open and paren_close
    if paren_neg and (sign1 is not None or sign_inner is not None):
        return None

    sign_tok = sign1 or sign_inner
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

    normalized_num = _normalize_number_str(raw_num, currency=currency)
    try:
        dec = Decimal(normalized_num)
    except InvalidOperation:
        return None
    if not dec.is_finite():
        return None
    _, digits, exp = dec.as_tuple()
    if not isinstance(exp, int):
        return None
    int_digits = max(len(digits) + exp, 1)
    frac_digits = max(-exp, 0)
    if (
        len(digits) > MAX_DECIMAL_DIGITS
        or abs(exp) > MAX_DECIMAL_DIGITS
        or int_digits + frac_digits > MAX_DECIMAL_DIGITS
    ):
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


def _prefers_dmy_dates(soup: BeautifulSoup | Tag) -> bool:
    root = soup if isinstance(soup, BeautifulSoup) else soup.find_parent("html")
    if isinstance(root, BeautifulSoup) and root.html:
        lang = str(root.html.get("lang", "")).lower()
        if lang in {"en-gb", "en-au", "de", "de-de", "fr", "fr-fr", "es", "es-es", "it", "it-it"}:
            return True
    txt = _norm_space(soup.get_text(" ", strip=True)).lower()
    return any(dom in txt for dom in ("amazon.co.uk", "amazon.de", "amazon.fr", "amazon.es", "amazon.it", "amazon.com.au"))


def _parse_date(text: str, *, prefer_dmy: bool = False) -> _dt.date | None:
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
        a, b, y = int(m.group("a")), int(m.group("b")), int(m.group("y"))
        if a > 12 and b <= 12:
            day, month = a, b
        elif b > 12 and a <= 12:
            month, day = a, b
        elif prefer_dmy:
            day, month = a, b
        else:
            month, day = a, b
        try:
            return _dt.date(y, month, day)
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
    """Extract a masked TenderHint (`type`, optional `network`, `last4`), rejecting raw PANs.

    Checks card networks BEFORE word-bounded bank keywords so words like 'each' or 'attached'
    never manufacture fake `bank_account` tenders.
    """
    norm = _norm_space(text)
    if not norm:
        return None

    has_unmasked_pan = _has_unmasked_pan(norm)
    cleaned_for_match = _ORDER_ID_RE.sub(" ", norm)
    lower = cleaned_for_match.lower()

    if _GIFT_CARD_RE.search(lower):
        return _make_tender_hint("gift_card", source_label=source_label, view=view)

    if _REWARDS_RE.search(lower):
        return _make_tender_hint("rewards_points", source_label=source_label, view=view)

    network: str | None = None
    for key, canonical in _CARD_NETWORKS:
        if re.search(rf"\b{re.escape(key)}\b", lower):
            network = canonical
            break

    last4: str | None = None
    if not has_unmasked_pan:
        m4 = _MASKED_LAST4_RE.search(cleaned_for_match)
        if m4:
            pre_window = lower[max(0, m4.start() - 40) : m4.start()]
            if not _CONTACT_PROSE_RE.search(pre_window):
                last4 = m4.group("digits")

    if network is not None or _CARD_GENERIC_RE.search(lower):
        return _make_tender_hint(
            "card",
            network=network,
            last4=last4,
            source_label=source_label,
            view=view,
        )

    if _BANK_ACCOUNT_RE.search(lower):
        return _make_tender_hint(
            "bank_account",
            last4=last4,
            source_label=source_label,
            view=view,
        )

    if last4 is not None:
        if _CONTACT_PROSE_RE.search(lower):
            return None
        return _make_tender_hint(
            "card",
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

    # Negated / specific states MUST be checked BEFORE positive keywords!
    if re.search(r"\bnot\s+(?:yet\s+)?shipped\b", lower):
        return "ordered"
    if re.search(r"\b(?:not\s+(?:yet\s+)?delivered|undelivered)\b", lower):
        return "ordered"
    if re.search(r"\bnot\s+(?:yet\s+)?(?:available|fulfilled|completed|refunded|cancell?ed)\b", lower):
        return "unknown"
    if re.search(r"\bpartially\s+cancell?ed\b", lower):
        return "partially_cancelled"
    if re.search(r"\breplacement\s+cancell?ed\b", lower):
        return "cancelled"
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
    if re.search(r"\b(?:in\s+transit|shipped)\b", lower):
        return "shipped"
    # Amazon also gives an arrival date before a package has left.
    if re.search(r"\barriving\b", lower):
        return "arriving"
    if re.search(r"\b(?:preparing\s+for\s+shipment|ordered|order\s+placed|placed|pending)\b", lower):
        return "ordered"
    return "unknown"


def _normalize_tx_status(raw: str | None) -> TransactionStatus:
    if not raw:
        return "unknown"
    lower = _norm_space(raw).lower()
    # Negated phrases FIRST so "Not yet completed", "Not charged", "Payment incomplete" stay unknown
    if re.search(
        r"\b(?:incomplete|uncompleted|unpaid|not\s+(?:yet\s+)?(?:completed|complete|charged|paid|settled|posted|refunded|issued))\b",
        lower,
    ):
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


def _has_return_or_refund_status_link(container: Tag) -> bool:
    anchors: list[Tag] = ([container] if container.name == "a" else []) + list(container.find_all("a"))
    for a in anchors:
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


def _extract_merchant(soup: BeautifulSoup | Tag, *, source_label: str | None, view: str) -> Merchant | None:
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
        if tag.find(_BLOCK_TAGS) is not None:
            continue
        text = _norm_space(tag.get_text(" ", strip=True))
        m = re.match(r"^(?:sold\s+by|supplied\s+by)\s*:\s*(.+)$", text, re.IGNORECASE)
        if m:
            candidate = m.group(1).strip().split("|", 1)[0].strip()
            cleaned = _clean_allowlisted_text(candidate, max_len=120)
            if cleaned:
                return _build(Merchant, {"name": cleaned}, source_label=source_label, view=view)
    return None


def _preceding_sibling_text(el: Tag) -> str:
    """Return normalized text from immediately preceding sibling nodes inside `el.parent`."""
    parts: list[str] = []
    prev = el.previous_sibling
    steps = 0
    while prev is not None and steps < 4:
        if isinstance(prev, (Comment, CData, ProcessingInstruction, Declaration)):
            prev = prev.previous_sibling
            continue
        if isinstance(prev, Tag):
            txt = _norm_space(prev.get_text(" ", strip=True))
            if txt:
                parts.append(txt)
                break
        else:
            txt = _norm_space(str(prev))
            if txt:
                parts.append(txt)
                break
        prev = prev.previous_sibling
        steps += 1
    parts.reverse()
    return " ".join(parts)


def _find_label_value_sibling(
    tag: Tag,
    *,
    label_text: str,
    value_tags: tuple[str, ...],
    stop_at: Tag | None = None,
    reject_qualifiers: bool = False,
) -> Tag | None:
    """Find the immediately adjacent value sibling for a label element.

    - Walks raw DOM siblings (skipping non-rendered comments, never skipping intervening text nodes,
      headings, or unrelated elements).
    - Allows skipping at most 1 empty non-heading spacer element (e.g. `<div></div>`).
    - Rejects any candidate value wrapper containing a heading (`<h1>`..`<h6>`).
    - Climbs up to 3 pure single-label wrappers (e.g. `<div><span>Order #</span></div>`) without
      crossing `stop_at`, and checks enclosing ancestor context up to `stop_at` for sensitive tokens
      or replacement/related qualifiers.
    """
    value_tag_set = set(value_tags)
    empty_spacer_tags = frozenset({"div", "span", "i", "b", "br"})

    def _has_disallowed_preceding_context(el: Tag) -> bool:
        pre_txt = _preceding_sibling_text(el)
        if not pre_txt:
            return False
        if _SENSITIVE_TOKEN_RE.search(pre_txt):
            return True
        if reject_qualifiers and _QUALIFIER_BEFORE_ORDER_LABEL_RE.search(pre_txt):
            return True
        return False

    def _has_disallowed_ancestor_context(el: Tag) -> bool:
        anc: Tag | None = el
        while isinstance(anc, Tag) and anc is not stop_at:
            if _has_disallowed_preceding_context(anc):
                return True
            anc = anc.parent if isinstance(anc.parent, Tag) else None
        return False

    def _immediate_next_value(el: Tag) -> Tag | None:
        if _has_disallowed_ancestor_context(el):
            return None
        skipped_empty = 0
        sib = el.next_sibling
        while sib is not None:
            if isinstance(sib, (Comment, CData, ProcessingInstruction, Declaration)):
                sib = sib.next_sibling
                continue
            if not isinstance(sib, Tag):
                if _norm_space(str(sib)):
                    # Non-empty intervening text node (e.g. `session-id=`) breaks adjacency!
                    return None
                sib = sib.next_sibling
                continue
            sib_txt = _norm_space(sib.get_text(" ", strip=True))
            if not sib_txt:
                if sib.name not in empty_spacer_tags or skipped_empty >= 1:
                    return None
                skipped_empty += 1
                sib = sib.next_sibling
                continue
            if sib.name in value_tag_set and sib.find(list(_HEADING_TAGS)) is None:
                return sib
            # Non-empty intervening heading, wrapper containing a heading, or non-value element stops search!
            return None
        return None

    if _has_disallowed_ancestor_context(tag):
        return None

    direct = _immediate_next_value(tag)
    if direct is not None:
        return direct

    cur: Tag = tag
    for _ in range(3):
        parent = cur.parent
        if (
            not isinstance(parent, Tag)
            or parent is stop_at
            or parent.name not in {"div", "td", "th", "dt", "li", "span", "p"}
        ):
            break
        if _norm_space(parent.get_text(" ", strip=True)) != label_text:
            break
        if _has_disallowed_ancestor_context(parent):
            return None
        cur = parent
        sib = _immediate_next_value(cur)
        if sib is not None:
            return sib
    return None


def _extract_order_id_from_page(soup: BeautifulSoup | Tag, *, source_label: str | None, view: str) -> str:
    # 1. Explicit selectors in strict priority order (prevents an unrelated early [data-order-id] hijacking)
    for selector in (
        "#order-id",
        ".order-id",
        "[data-component='order-id']",
        "[data-component='orderId']",
        "[data-testid='order-id']",
        ".order-header [data-order-id]",
        "#orderDetails[data-order-id]",
        "#printable-invoice[data-order-id]",
    ):
        el = soup.select_one(selector)
        if el is None:
            continue
        attr_oid = el.get("data-order-id")
        if isinstance(attr_oid, str):
            ids = _extract_order_ids(attr_oid)
            if ids:
                return ids[0]
        ids = _extract_order_ids(el.get_text(" ", strip=True))
        if ids:
            return ids[0]

    # 2. Leaf-only elements matching strict adjacent label pattern "Order #: <ID>" / "Order Number: <ID>"
    #    OR a pure label wrapper ("Order #") immediately followed by a sibling containing the order ID.
    scope_root: Tag = soup.select_one("#orderDetails, #printable-invoice") or soup
    labeled_candidates: list[str] = []
    for tag in scope_root.find_all(["h1", "h2", "span", "div", "p", "td", "th", "dt", "dd", "li", "b", "strong"]):
        if tag.find(_BLOCK_TAGS) is not None:
            continue
        txt = _norm_space(tag.get_text(" ", strip=True))
        if _SENSITIVE_TOKEN_RE.search(txt):
            continue
        matched_inline = False
        for m in _LABELED_ORDER_ID_RE.finditer(txt):
            matched_inline = True
            oid = m.group(1)
            if oid not in labeled_candidates:
                labeled_candidates.append(oid)
        if not matched_inline and _ORDER_ID_LABEL_ONLY_RE.fullmatch(txt):
            sib = _find_label_value_sibling(
                tag,
                label_text=txt,
                value_tags=("span", "bdi", "div", "td", "dd", "li", "p", "b", "strong"),
                stop_at=scope_root,
                reject_qualifiers=True,
            )
            if sib is not None and sib.find(_BLOCK_TAGS) is None:
                sib_txt = _norm_space(sib.get_text(" ", strip=True))
                if not _SENSITIVE_TOKEN_RE.search(sib_txt):
                    sib_ids = _extract_order_ids(sib_txt)
                    if len(sib_ids) == 1 and _ORDER_ID_EXACT_RE.fullmatch(sib_txt):
                        if sib_ids[0] not in labeled_candidates:
                            labeled_candidates.append(sib_ids[0])

    if len(labeled_candidates) == 1:
        return labeled_candidates[0]
    if len(labeled_candidates) > 1:
        raise HtmlParseError(
            "ambiguous_order_id",
            f"Multiple conflicting labeled order IDs found in {view} page.",
            source_label=source_label,
            view=view,
        ) from None

    # 3. Single unambiguous non-sensitive order ID in page header/title
    header_root = soup.select_one(".order-header, h1, header")
    if header_root is not None:
        hdr_ids = _extract_order_ids(header_root.get_text(" ", strip=True))
        if len(hdr_ids) == 1:
            return hdr_ids[0]

    raise HtmlParseError(
        "missing_order_id",
        f"Unable to locate an Amazon order ID in {view} page.",
        source_label=source_label,
        view=view,
    ) from None


def _extract_placed_date(container: Tag, *, prefer_dmy: bool = False) -> _dt.date | None:
    el = container.select_one(
        ".order-date, .placed-date, [data-component='order-date'], [data-testid='order-date']"
    )
    if el is not None:
        dt = _parse_date(el.get_text(" ", strip=True), prefer_dmy=prefer_dmy)
        if dt is not None:
            return dt

    # Leaf-only scan parsing strictly from text AFTER the placed-date label (or immediately adjacent sibling)
    for tag in container.find_all(["span", "div", "p", "td", "th", "dt", "dd", "li"]):
        if tag.find(_BLOCK_TAGS) is not None:
            continue
        txt = _norm_space(tag.get_text(" ", strip=True))
        m = _PLACED_DATE_LABEL_RE.search(txt)
        if not m:
            continue
        after_label = txt[m.end() :].strip()
        if after_label:
            dt = _parse_date(after_label, prefer_dmy=prefer_dmy)
            if dt is not None:
                return dt
            # First element carried non-empty unparseable text (e.g. "Order placed: TBD");
            # do NOT fall through to an unrelated sibling like "Delivered January 7, 2026"!
            continue
        nxt = _find_label_value_sibling(
            tag,
            label_text=txt,
            value_tags=("td", "dd", "span", "div", "li", "p"),
            stop_at=container,
        )
        if nxt is not None and nxt.find(_BLOCK_TAGS) is None:
            sib_txt = _norm_space(nxt.get_text(" ", strip=True))
            if not re.search(r"\b(?:delivered|shipped|arriving|return|refund)\b", sib_txt, re.IGNORECASE):
                dt = _parse_date(sib_txt, prefer_dmy=prefer_dmy)
                if dt is not None:
                    return dt
    return None


def _preceding_text(tag: Tag, *, stop_at: Tag) -> str:
    """Return the text just before `tag`, looking outside its wrappers up to `stop_at`."""
    node: Tag | None = tag
    while node is not None and node is not stop_at:
        text = _preceding_sibling_text(node)
        if text:
            return text
        node = node.parent
    return ""


def _extract_subscription_date(container: Tag, *, prefer_dmy: bool) -> _dt.date | None:
    for tag in container.find_all(["span", "div", "p", "td", "th", "dt", "dd", "li"]):
        if tag.find(_BLOCK_TAGS) is not None:
            continue
        txt = _norm_space(tag.get_text(" ", strip=True))
        label = _SUBSCRIPTION_DATE_LABEL_RE.match(txt)
        if label is None or _OTHER_CHARGE_BEFORE_LABEL_RE.search(_preceding_text(tag, stop_at=container)) is not None:
            continue
        value = txt[label.end() :]
        if not value:
            nxt = _find_label_value_sibling(
                tag,
                label_text=txt,
                value_tags=("td", "dd", "span", "div", "li", "p"),
                stop_at=container,
            )
            if nxt is None or nxt.find(_BLOCK_TAGS) is not None:
                continue
            value = _norm_space(nxt.get_text(" ", strip=True))
        date = _LEADING_DATE_RE.match(value)
        dt = _parse_date(date.group(), prefer_dmy=prefer_dmy) if date is not None else None
        if dt is not None:
            return dt
    return None


def _leaf_field_texts(item_el: Tag, title_el: Tag | None) -> list[str]:
    """Return individual leaf element texts inside `item_el` excluding `title_el` (prevents cross-span matches)."""
    texts: list[str] = []
    for child in item_el.find_all(["span", "div", "p", "td", "dd", "li", "small", "em", "strong"]):
        if child is title_el or (title_el is not None and title_el in child.parents):
            continue
        if title_el is not None and child in title_el.parents:
            continue
        if child.find(["span", "div", "p", "td", "dd", "li"]) is not None:
            continue
        txt = _norm_space(child.get_text(" ", strip=True))
        if txt:
            texts.append(txt)
    if not texts:
        # Direct text nodes of item_el when no child wrapper tags exist
        raw_parts = [str(c).strip() for c in item_el.children if not isinstance(c, Tag) and str(c).strip()]
        if raw_parts:
            texts.append(_norm_space(" ".join(raw_parts)))
    return texts


_LINE_THROUGH_STYLE_RE = re.compile(r"text-decoration(?:-line)?\s*:[^;]*\bline-through\b", re.IGNORECASE)


def _is_strike_price(el: Tag) -> bool:
    """Return True when a price element is struck through (a list or waived price, not the charged one)."""
    return any(
        cur.name in {"s", "del", "strike"}
        or "a-text-strike" in {str(c).lower() for c in (cur.get("class") or [])}
        or str(cur.get("data-a-strike", "")).lower() == "true"
        or _LINE_THROUGH_STYLE_RE.search(str(cur.get("style", ""))) is not None
        for cur in (el, *el.parents)
    )


def _charged_strings(el: Tag) -> list[str]:
    """Return the non-blank strings in `el`, leaving out struck-through content."""
    return [
        text
        for node in el.find_all(string=True)
        if (text := str(node).strip()) and isinstance(node.parent, Tag) and not _is_strike_price(node.parent)
    ]


def _charged_text(el: Tag) -> str:
    return _norm_space(" ".join(_charged_strings(el)))


# Invisible left-to-right and right-to-left marks around an amount
_DIRECTION_MARKS_RE = re.compile(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def _has_amount_text_beside(row: Tag, cells: Sequence[Tag]) -> bool:
    """Return True when a row has charged text outside `cells` with a digit or a currency."""
    return any(
        not any(p is cell for p in node.parents for cell in cells)
        and not _is_strike_price(node.parent)
        and (
            re.search(r"[\d$£€¥]", node) is not None
            or any(code in ISO_4217_CURRENCIES for code in re.findall(r"\b[A-Z]{3}\b", node))
        )
        for node in row.find_all(string=True)
    )


def _row_amount_strings(row: Tag, label_el: Tag, value_el: Tag) -> list[str]:
    """Return a summary row's amount strings.

    Text beside the value counts only when it could change it: a second amount, more of a split one, or a
    currency.
    """
    if not _has_amount_text_beside(row, (label_el, value_el)):
        return _charged_strings(value_el)
    in_label = {id(node) for node in label_el.find_all(string=True)}
    return [
        text
        for node in row.find_all(string=True)
        if id(node) not in in_label and (text := str(node).strip()) and not _is_strike_price(node.parent)
    ]


_CURRENCY_NAME_RE = re.compile(r"\b(?:dollars?|euros?|pounds?|yen|pesos?|francs?|rupees?|reais)\b", re.IGNORECASE)


def _is_plain_amount_note(note: str, currency: str) -> bool:
    """Return True for words after an amount that cannot change it: no digits and no other currency."""
    if re.match(r"\s*\(?\s*[A-Za-z]", note) is None or re.search(r"\d", note) or _CURRENCY_NAME_RE.search(note):
        return False
    if any(symbol in note for symbol in "$£€¥"):
        return False
    return not any(code in ISO_4217_CURRENCIES and code != currency for code in re.findall(r"\b[A-Z]{3}\b", note))


def _parse_one_amount(parts: Sequence[str], *, allow_note: bool = False) -> tuple[Decimal, str] | None:
    """Parse strings that together are exactly one amount, such as "$", "12", ".49". Otherwise return None.

    With `allow_note`, words may follow the amount, such as "$1.00 Details".
    """
    text = ""
    for part in filter(None, (_DIRECTION_MARKS_RE.sub("", p).strip() for p in parts)):
        if text and text[-1].isdigit() and part[0].isdigit():
            # "$12<sup>49</sup>" shows a price without its decimal point, so its value is unclear.
            return None
        # A currency code needs a space ("USD", "10.99"); a split number must not get one.
        apart = text and (
            (text[-1].isalpha() and (part[0].isalnum() or part[0] in "+-−")) or (text[-1].isdigit() and part[0].isalpha())
        )
        text += f" {part}" if apart else part
    text = _norm_space(text)
    parsed = _parse_money(text, full_match_only=True)
    if parsed is None and allow_note and (m := _MONEY_RE.match(text)) is not None:
        parsed = _parse_money(m.group(0), full_match_only=True)
        if parsed is not None and not _is_plain_amount_note(text[m.end() :], parsed[1]):
            return None
    return parsed


def _extract_item_line(
    item_el: Tag,
    *,
    line_id: str,
    source_label: str | None,
    view: str,
) -> OrderLine | None:
    """Extract a single OrderLine from an item DOM container."""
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

    leaf_texts = _leaf_field_texts(item_el, title_el)

    # Quantity (strictly bounded ASCII 1..9999; never reads title or cross-span text)
    qty: int | None = None
    qty_attr = item_el.get("data-qty") or item_el.get("data-quantity")
    if isinstance(qty_attr, str):
        q_raw = qty_attr.strip()
        if _ASCII_POS_INT_RE.fullmatch(q_raw):
            qty = int(q_raw)
    if qty is None:
        qty_el = item_el.select_one(
            ".item-qty, .qty, .quantity, .item-view-qty, .product-image__qty, [data-component='item-qty']"
        )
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
        for txt in leaf_texts:
            if re.search(r"\bcancell?ed\b", txt, re.IGNORECASE):
                continue
            for pat in _QTY_PATTERNS:
                qm = pat.search(txt)
                if qm and _ASCII_POS_INT_RE.fullmatch(qm.group(1)):
                    qty = int(qm.group(1))
                    break
            if qty is not None:
                break

    # Cancelled quantity (parsed strictly within individual leaf elements — never crosses span boundaries!)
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
        for txt in leaf_texts:
            for pat in _CANCELLED_QTY_PATTERNS:
                cm = pat.search(txt)
                if cm and _ASCII_NONNEG_INT_RE.fullmatch(cm.group(1)):
                    cancelled_qty = int(cm.group(1))
                    break
            if cancelled_qty is not None:
                break

    if qty is not None and cancelled_qty is not None and cancelled_qty > qty:
        raise HtmlParseError(
            "invalid_quantity",
            "Cancelled quantity exceeds ordered quantity on an order line.",
            source_label=source_label,
            view=view,
        ) from None

    # Unit price & extended price: dedicated selectors strictly first, then `.a-color-price`,
    # then `.a-price` fallback — always excluding strikethrough / list / comparison prices!
    def _extract_price_text(el: Tag) -> str:
        offscreen_el = next((o for o in el.select(".a-offscreen") if not _is_strike_price(o)), None)
        return _charged_text(offscreen_el if offscreen_el is not None else el)

    unit_price: MoneyMagnitude | None = None
    extended_price: MoneyMagnitude | None = None

    unit_el: Tag | None = None
    for tier_selector in (
        ".unit-price, .item-price, [data-component='unit-price'], td.price",
        ".a-color-price",
    ):
        for cand in item_el.select(tier_selector):
            if _is_strike_price(cand):
                continue
            unit_el = cand
            break
        if unit_el is not None:
            break

    if unit_el is not None:
        parsed_money = _parse_money(_extract_price_text(unit_el))
        if parsed_money is not None and parsed_money[0] >= 0:
            unit_price = _build(
                MoneyMagnitude,
                {"amount": parsed_money[0], "currency": parsed_money[1]},
                source_label=source_label,
                view=view,
            )
    else:
        non_strike_prices: list[tuple[Decimal, str]] = []
        for cand_price in item_el.select(".a-price"):
            if _is_strike_price(cand_price):
                continue
            pm = _parse_money(_extract_price_text(cand_price))
            if pm is not None and pm[0] >= 0 and pm not in non_strike_prices:
                non_strike_prices.append(pm)
        if len(non_strike_prices) == 1:
            unit_price = _build(
                MoneyMagnitude,
                {"amount": non_strike_prices[0][0], "currency": non_strike_prices[0][1]},
                source_label=source_label,
                view=view,
            )

    ext_el = item_el.select_one(
        ".extended-price, .line-total, [data-component='extended-price'], td.line-total"
    )
    if ext_el is not None:
        parsed_ext = _parse_money(_charged_text(ext_el))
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


def _extract_summary_rows(
    container: Tag,
) -> tuple[list[tuple[str, Decimal, str, str | None]], int]:
    """Extract summary rows and count unparseable labeled summary rows (e.g. `Tax: TBD`)."""
    rows: list[tuple[str, Decimal, str, str | None]] = []
    unparseable_count = 0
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
            amount_parts: list[str] = []

            if row_el.name == "tr":
                cells = row_el.find_all(["th", "td"], recursive=False)
                if len(cells) >= 2:
                    label_text = _norm_space(cells[0].get_text(" ", strip=True)).rstrip(":")
                    amount_parts = _row_amount_strings(row_el, cells[0], cells[-1])
            else:
                label_el = row_el.select_one(".summary-label, .od-line-item-row-label, .label")
                value_el = row_el.select_one(".summary-value, .od-line-item-row-content, .value, .amount")
                if label_el is None or value_el is None:
                    direct_cols = row_el.find_all(["div", "span"], recursive=False)
                    if len(direct_cols) >= 2:
                        label_el = direct_cols[0]
                        value_el = direct_cols[-1]
                if label_el is not None and value_el is not None and label_el is not value_el:
                    label_text = _norm_space(label_el.get_text(" ", strip=True)).rstrip(":")
                    amount_parts = _row_amount_strings(row_el, label_el, value_el)
                else:
                    parts = _charged_strings(row_el)
                    colon = next((i for i, part in enumerate(parts) if ":" in part), None)
                    if colon is not None:
                        left, right = parts[colon].split(":", 1)
                        label_text = _norm_space(" ".join([*parts[:colon], left]))
                        amount_parts = [right.strip(), *parts[colon + 1 :]]

            if not label_text:
                continue
            parsed = _parse_one_amount(amount_parts, allow_note=True)
            if parsed is None:
                # Count an empty or unclear value (e.g. "Tax: TBD") so coverage & basis stay conservative!
                unparseable_count += 1
                continue
            rows.append((label_text, parsed[0], parsed[1], explicit_basis))

    return rows, unparseable_count


def _extract_planned_tender_amount(
    entry: Tag,
    *,
    entry_text: str,
    source_label: str | None,
    view: str,
) -> MoneyMagnitude | None:
    """Extract an explicitly associated contribution amount for a planned tender (rejects limits/balances)."""
    if _TENDER_LIMIT_PROSE_RE.search(entry_text):
        return None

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

    amt_el = entry.select_one(".tender-amount, .payment-amount, [data-component='tender-amount']")
    if amt_el is not None:
        parsed = _parse_money(amt_el.get_text(" ", strip=True), full_match_only=True)
        if parsed is not None:
            return _build(
                MoneyMagnitude,
                {"amount": parsed[0].copy_abs(), "currency": parsed[1]},
                source_label=source_label,
                view=view,
            )

    # Strict "<tender description>: <MONEY>" format ONLY (and left side must not contain commas/prose)
    if ":" in entry_text:
        left, right = entry_text.rsplit(":", 1)
        left_clean = left.strip()
        right_clean = right.strip()
        if "," in left_clean or _TENDER_LIMIT_PROSE_RE.search(left_clean):
            return None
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
    explicit_containers: list[Tag] = _select_outermost(
        container,
        "#paymentMethod, .payment-method, .payment-methods, .payment-info, "
        "[data-component='payment-method'], [data-component='planned-tenders'], .pmts-instrument",
    )
    payment_containers: list[Tag] = list(explicit_containers)

    def _overlaps_existing(cand: Tag) -> bool:
        for existing in payment_containers:
            if cand is existing or existing in cand.parents or cand in existing.parents:
                return True
        return False

    for heading in container.find_all(["h2", "h3", "h4", "h5", "h6"]):
        h_txt = _norm_space(heading.get_text(" ", strip=True)).rstrip(":").lower()
        if h_txt not in _PAYMENT_HEADING_LABELS:
            continue
        # Walk raw immediate DOM sibling ONLY (skipping comments/whitespace, never skipping headings or text!)
        sib = heading.next_sibling
        while sib is not None and not isinstance(sib, Tag):
            if isinstance(sib, (Comment, CData, ProcessingInstruction, Declaration)):
                sib = sib.next_sibling
                continue
            if _norm_space(str(sib)):
                sib = None
                break
            sib = sib.next_sibling
        if (
            isinstance(sib, Tag)
            and sib.name in {"div", "section", "ul", "ol", "p", "table"}
            and not _overlaps_existing(sib)
        ):
            payment_containers.append(sib)

    if not payment_containers:
        return results

    def _br_segment_pairs(entry_tag: Tag) -> list[tuple[str, MoneyMagnitude | None]]:
        """Split an entry on `<br>` boundaries, scoping amount extraction strictly to each segment."""
        if entry_tag.find("br") is None:
            t = _norm_space(entry_tag.get_text(" ", strip=True))
            if not t:
                return []
            mag = _extract_planned_tender_amount(
                entry_tag,
                entry_text=t,
                source_label=source_label,
                view=view,
            )
            return [(t, mag)]

        # Group direct children into `<br>`-delimited slices so each tender keeps ONLY its own amount!
        slices: list[list[Any]] = [[]]
        for child in entry_tag.children:
            if isinstance(child, Tag) and child.name == "br":
                slices.append([])
            else:
                slices[-1].append(child)

        pairs: list[tuple[str, MoneyMagnitude | None]] = []
        for sl in slices:
            text_parts: list[str] = []
            seg_mag: MoneyMagnitude | None = None
            for node in sl:
                if isinstance(node, (Comment, CData, ProcessingInstruction, Declaration)):
                    continue
                if isinstance(node, Tag):
                    nt = _norm_space(node.get_text(" ", strip=True))
                    if nt:
                        text_parts.append(nt)
                    if seg_mag is None:
                        node_cls = {str(c).lower() for c in (node.get("class") or [])}
                        is_direct_amt_node = (
                            bool(node_cls & {"tender-amount", "payment-amount"})
                            or str(node.get("data-component", "")).lower() == "tender-amount"
                        )
                        if is_direct_amt_node:
                            parsed_direct = _parse_money(nt, full_match_only=True)
                            if parsed_direct is not None:
                                seg_mag = _build(
                                    MoneyMagnitude,
                                    {"amount": parsed_direct[0].copy_abs(), "currency": parsed_direct[1]},
                                    source_label=source_label,
                                    view=view,
                                )
                        elif (
                            node.select_one(".tender-amount, .payment-amount, [data-component='tender-amount']")
                            is not None
                            or (isinstance(node.get("data-amount"), str) and str(node.get("data-amount")).strip())
                        ):
                            seg_mag = _extract_planned_tender_amount(
                                node,
                                entry_text=nt,
                                source_label=source_label,
                                view=view,
                            )
                else:
                    s = _norm_space(str(node))
                    if s:
                        text_parts.append(s)
            seg_text = _norm_space(" ".join(text_parts))
            if not seg_text:
                continue
            if seg_mag is None and ":" in seg_text and not _TENDER_LIMIT_PROSE_RE.search(seg_text):
                left, right = seg_text.rsplit(":", 1)
                if "," not in left and not _TENDER_LIMIT_PROSE_RE.search(left):
                    parsed = _parse_money(right.strip(), full_match_only=True)
                    if parsed is not None:
                        seg_mag = _build(
                            MoneyMagnitude,
                            {"amount": parsed[0].copy_abs(), "currency": parsed[1]},
                            source_label=source_label,
                            view=view,
                        )
            pairs.append((seg_text, seg_mag))
        return pairs

    seen_elem_ids: set[int] = set()
    for pc in payment_containers:
        raw_entries = pc.select(".planned-tender, .tender-row, .payment-row, li, tr, p, div.method")
        if raw_entries:
            # Keep innermost matching entries so `<li><p>Visa ending in 4242</p></li>` is parsed ONCE!
            raw_entry_ids = {id(e) for e in raw_entries}
            entries = [
                e for e in raw_entries if not any(id(desc) in raw_entry_ids for desc in e.find_all(True))
            ]
        else:
            leaf_divs = [
                el
                for el in pc.find_all("div")
                if el.find(["div", "li", "tr", "p", "table", "section"]) is None
                and _norm_space(el.get_text(" ", strip=True))
            ]
            entries = leaf_divs if leaf_divs else [pc]

        pc_tenders: list[tuple[TenderHint, MoneyMagnitude | None]] = []
        # Track whether the IMMEDIATELY preceding non-empty segment was a bare network-only card tender
        # or a contact-prose label (e.g. `<div>Contact phone</div>` preceding `<div>ending in 9876</div>`).
        prev_was_bare_network = False
        prev_was_contact_prose = False
        for entry in entries:
            if id(entry) in seen_elem_ids:
                continue
            seen_elem_ids.add(id(entry))
            seg_pairs = _br_segment_pairs(entry)
            if not seg_pairs:
                continue
            # If an innermost `<p>` inside a single-tender `<li>`/`<tr>` has no amount, allow inheriting
            # a sibling `.tender-amount`/`.payment-amount` on that immediate `<li>`/`<tr>` container.
            parent_fallback_mag: MoneyMagnitude | None = None
            if len(seg_pairs) == 1 and seg_pairs[0][1] is None and isinstance(entry.parent, Tag) and entry.parent.name in {"li", "tr"}:
                parent_inner = [e for e in entries if e.parent is entry.parent]
                if len(parent_inner) == 1:
                    parent_fallback_mag = _extract_planned_tender_amount(
                        entry.parent,
                        entry_text=_norm_space(entry.parent.get_text(" ", strip=True)),
                        source_label=source_label,
                        view=view,
                    )

            for text, mag in seg_pairs:
                if mag is None and parent_fallback_mag is not None:
                    mag = parent_fallback_mag
                has_contact = _CONTACT_PROSE_RE.search(text) is not None
                if has_contact:
                    prev_was_bare_network = False
                hint = _parse_tender_hint(text, source_label=source_label, view=view)
                if hint is None:
                    prev_was_bare_network = False
                    prev_was_contact_prose = has_contact
                    continue
                # Reject a bare `ending in 9876` (no network/card keyword) immediately after contact prose!
                if (
                    prev_was_contact_prose
                    and hint.type == "card"
                    and hint.network is None
                    and not _CARD_GENERIC_RE.search(text.lower())
                ):
                    prev_was_bare_network = False
                    prev_was_contact_prose = False
                    continue
                prev_was_contact_prose = False
                # Coalesce IMMEDIATELY adjacent split divs `<div>Prime Visa</div><div>ending in 4242</div>`
                if (
                    prev_was_bare_network
                    and pc_tenders
                    and hint.type == "card"
                    and hint.network is None
                    and hint.last4 is not None
                ):
                    merged_hint = _make_tender_hint(
                        "card",
                        network=pc_tenders[-1][0].network,
                        last4=hint.last4,
                        source_label=source_label,
                        view=view,
                    )
                    pc_tenders[-1] = (merged_hint, mag)
                    prev_was_bare_network = False
                else:
                    pc_tenders.append((hint, mag))
                    prev_was_bare_network = (
                        hint.type == "card"
                        and hint.network is not None
                        and hint.last4 is None
                        and mag is None
                    )
        results.extend(pc_tenders)

    return results


def _is_subscription_discount_label(label: str) -> bool:
    """Match "Subscribe & Save" and the 2026 "Subscription saving" order-summary labels."""
    low = label.lower()
    return (
        "subscribe & save" in low
        or "subscribe and save" in low
        or re.fullmatch(r"(?:your\s+)?subscription\s+savings?", low.strip()) is not None
    )


_OTHER_DEDUCTION_RE = re.compile(r"\b(?:savings?|offer|deal|rebate|markdown)\b", re.IGNORECASE)
_NOT_A_DEDUCTION_RE = re.compile(
    r"\b(?:total|refund(?:s|ed)?|cards?|gift|points|balance|payments?|paid|ending|account)\b",
    re.IGNORECASE,
)


def _is_other_deduction_label(label: str) -> bool:
    """Match discount wording only, so refunds, tenders, and aggregates never become adjustments."""
    return _OTHER_DEDUCTION_RE.search(label) is not None and _NOT_A_DEDUCTION_RE.search(label) is None


# Whole labels only, with an optional two-letter state code and "(Local)" suffix.
_FEE_LABEL_RE = re.compile(
    r"(?:[a-z]{2}\s+)?(?:bottle\s+deposits?(?:\s+fees?)?|(?:sweetened\s+)?beverage\s+surcharges?)"
    r"(?:\s*\(\s*local\s*\))?[\s:]*",
    re.IGNORECASE,
)
_NOT_A_CHARGE_RE = re.compile(
    # Totals, refunds and payments
    r"\bpoint\(s\)|\b(?:\w*totals?|balances?|points|\w*cards?|certificates?|ending|refund(?:s|ed|ing)?|returned"
    r"|reimburse\w*|chargebacks?|\w*pay(?:s|able|ing|ments?|pal)?|\w*paid|charged|billed|debit(?:s|ed)?"
    r"|bank\s+transfers?|cash\w*|install?ments?|ebt|snap|affirm|klarna|due|financed"
    r"|collected)\b"
    # Savings, which some pages show as a positive amount
    r"|\b(?:sav(?:es?|ed|ings?)|discount\w*|offers?|deals?|rebates?|markdowns?|credit(?:s|ed)?|rewards?"
    r"|vouchers?|deduct\w*|waive\w*|price\s+(?:drop|cut|reduc|adjust)\w*|reduced|reductions?|less|back|off|free)\b",
    re.IGNORECASE,
)


def _is_other_charge_label(label: str) -> bool:
    """Match any unfamiliar label except totals, refunds, tenders and savings, which are not charges."""
    return _NOT_A_CHARGE_RE.search(label) is None and _parse_tender_hint(label) is None


_PLAIN_TOTAL_LABELS: frozenset[str] = frozenset({"total", "total for this order"})
_FINAL_TOTAL_RE = re.compile(
    r"grand total|order total|^total$|^total for this order$|amount due|balance due|remaining (?:balance|due|total)", re.IGNORECASE
)


def breakdown_reconciles(
    adjustments: Sequence[OrderAdjustment] | None,
    totals: Sequence[OrderTotal] | None,
    planned_tenders: Sequence[PlannedTender] | None,
) -> bool | None:
    """Return whether subtotal + adjustments matches the final total (None when it cannot be checked)."""
    subtotals: list[Decimal] = []
    finals: list[Decimal] = []
    currencies: set[str] = set()
    for total in totals or ():
        if total.scope != "order":
            continue
        low = total.label.lower().strip()
        if "subtotal" in low:
            subtotals.append(total.value.amount)
        elif "before" not in low and _FINAL_TOTAL_RE.search(low) is not None:
            finals.append(total.value.amount)
        else:
            continue
        currencies.add(total.value.currency)
    if not subtotals or not finals:
        return None
    deductions = [
        t.amount for t in planned_tenders or () if t.type in {"gift_card", "rewards_points"} and t.amount is not None
    ]
    currencies.update(a.amount.currency for a in adjustments or ())
    currencies.update(d.currency for d in deductions)
    if len(currencies) != 1:
        return None
    with localcontext() as ctx:
        ctx.prec = MAX_DECIMAL_DIGITS + 20
        adjustment_sum = sum((a.amount.amount for a in adjustments or ()), Decimal("0"))
        deduction_sum = sum((d.amount for d in deductions), Decimal("0"))
        # Per-shipment subtotals add up to the order subtotal. A single row stands for the whole order only
        # when every row repeats it or it already equals the sum of the others.
        subtotal_sum = sum(subtotals, Decimal("0"))
        candidates = {subtotal_sum}
        if len(set(subtotals)) == 1 or max(subtotals) * 2 == subtotal_sum:
            candidates.add(max(subtotals))
        expected: set[Decimal] = set()
        for subtotal in candidates:
            expected.update((subtotal + adjustment_sum, subtotal + adjustment_sum - deduction_sum))
        return all(final in expected for final in finals)


def _classify_summary_and_tenders(
    summary_rows: list[tuple[str, Decimal, str, str | None]],
    payment_tenders: list[tuple[TenderHint, MoneyMagnitude | None]],
    *,
    unparseable_summary_rows: int,
    is_subscribe_and_save: bool,
    extra_group_totals: list[OrderTotal],
    source_label: str | None,
    view: str,
) -> tuple[
    tuple[OrderAdjustment, ...] | None,
    tuple[PlannedTender, ...] | None,
    tuple[OrderTotal, ...] | None,
    Literal["unknown", "partial", "complete"],
    Literal["unknown", "partial", "complete"],
    bool,
]:
    """Classify order summary rows & payment tenders into adjustments, planned_tenders, and totals.

    Returns (adjustments, planned_tenders, totals, adjustments_cov_state, totals_cov_state, all_tenders_priced).
    """
    if not summary_rows and not payment_tenders and not extra_group_totals and unparseable_summary_rows == 0:
        return None, None, None, "unknown", "unknown", False

    adjustments: list[OrderAdjustment] = []
    planned_tenders: list[PlannedTender] = []
    applied_deduction_tenders: list[tuple[str, Decimal, str]] = []
    raw_totals: list[tuple[str, Decimal, str, str | None]] = []
    unclassified_rows = unparseable_summary_rows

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
    has_other_charge = False

    for label, dec, cur, explicit_basis in summary_rows:
        low = label.lower()

        # 1. Explicit gross-total / subtotal / refund labels FIRST (before gift-card substring matching!)
        if any(tok in low for tok in ("refund total", "total refund", "refund issued")):
            if dec < 0:
                unclassified_rows += 1
                continue
            raw_totals.append((label, dec, cur, explicit_basis))
            continue

        if any(tok in low for tok in ("total before gift", "total before rewards", "gross total", "total before tax", "subtotal")):
            if dec < 0:
                unclassified_rows += 1
                continue
            if "subtotal" in low:
                subtotal_amount = dec
                subtotal_currency = cur
            if any(tok in low for tok in ("gross total", "total before gift", "total before rewards")):
                explicit_gross_total = (dec, cur)
            raw_totals.append((label, dec, cur, explicit_basis))
            continue

        # 2. Applied funding tenders in summary (Gift Card / Rewards Points) -> distinct PlannedTenders
        if _GIFT_CARD_RE.search(low):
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

        if _REWARDS_RE.search(low):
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

        # 3. Adjustments
        if _is_subscription_discount_label(label):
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
        if "shipping" in low or low == "delivery fee":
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
        if low == "driver tip":
            adjustments.append(
                _build(
                    OrderAdjustment,
                    {"type": "tip", "amount": {"amount": dec, "currency": cur}},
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

        # 4. Remaining known total labels vs unrecognized summary rows
        is_known_total_label = any(
            tok in low
            for tok in (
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
        ) or low in _PLAIN_TOTAL_LABELS

        if dec > 0 and explicit_basis is None and _FEE_LABEL_RE.fullmatch(label) is not None:
            adjustments.append(
                _build(
                    OrderAdjustment,
                    {"type": "fee", "amount": {"amount": dec, "currency": cur}},
                    source_label=source_label,
                    view=view,
                )
            )
            adjustment_items.append((dec, cur))
            continue

        if not is_known_total_label or dec < 0:
            # Coverage stays "partial" and the basis stays conservative, but an unfamiliar discount or
            # charge keeps its amount so consumers can still see it. The raw label is never emitted.
            unclassified_rows += 1
            is_other_charge = dec > 0 and explicit_basis is None and _is_other_charge_label(label)
            has_other_charge = has_other_charge or is_other_charge
            if is_other_charge or (dec < 0 and _is_other_deduction_label(label)):
                adjustments.append(
                    _build(
                        OrderAdjustment,
                        {"type": "other", "amount": {"amount": dec, "currency": cur}},
                        source_label=source_label,
                        view=view,
                    )
                )
            continue

        raw_totals.append((label, dec, cur, explicit_basis))

    # Reconcile payment-section tenders 1-to-1 against summary tenders (preserving multiplicity!)
    used_summary_indices: set[int] = set()
    summary_tender_count = len(planned_tenders)
    for hint, mag in payment_tenders:
        matched_idx: int | None = None
        for idx in range(summary_tender_count):
            if idx in used_summary_indices:
                continue
            existing = planned_tenders[idx]
            if (existing.type, existing.network, existing.last4) == (hint.type, hint.network, hint.last4):
                if mag is None or existing.amount is None or existing.amount == mag:
                    matched_idx = idx
                    break
        if matched_idx is not None:
            used_summary_indices.add(matched_idx)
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
            elif any(
                tok in low
                for tok in ("subtotal", "total before tax", "gross total", "total before gift", "total before rewards")
            ):
                basis = "before_tenders"
            elif any(tok in low for tok in ("grand total", "order total")) or low in _PLAIN_TOTAL_LABELS:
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

    # Only a breakdown that adds up to the page's own final total may claim complete coverage. Otherwise a
    # page that omits a deduction could outrank another view that shows it.
    reconciles = breakdown_reconciles(adjustments, totals, planned_tenders)
    if reconciles is False or has_other_charge:
        # An aggregate such as "Your Savings" repeats deductions already listed: drop unfamiliar rows when
        # the recognized ones already explain the final total. Unfamiliar charges go first, so that they never
        # change which discounts are kept, and are always checked, since they can add up by coincidence.
        without_charges = [a for a in adjustments if a.type != "other" or a.amount.amount < 0]
        recognized = [a for a in adjustments if a.type != "other"]
        for kept in (without_charges, recognized):
            if len(kept) < len(adjustments) and breakdown_reconciles(kept, totals, planned_tenders):
                adjustments = kept
                break

    has_breakdown = subtotal_amount is not None or explicit_gross_total is not None or bool(adjustments)
    if not adjustments and subtotal_amount is None and unclassified_rows == 0:
        # A lone gross/grand total says nothing about which adjustments applied.
        out_adjustments: tuple[OrderAdjustment, ...] | None = None
        adj_cov_state: Literal["unknown", "partial", "complete"] = "unknown"
    elif unclassified_rows > 0 or reconciles is not True:
        out_adjustments = tuple(adjustments)
        adj_cov_state = "partial"
    else:
        out_adjustments = tuple(adjustments)
        adj_cov_state = "complete"

    if not totals:
        totals_cov_state: Literal["unknown", "partial", "complete"] = "unknown"
    elif has_breakdown and unclassified_rows == 0 and reconciles is True:
        totals_cov_state = "complete"
    else:
        # Sparse totals (e.g. only Grand Total with no subtotal/breakdown) stay partial so richer invoices win!
        totals_cov_state = "partial"

    out_tenders = tuple(planned_tenders) if planned_tenders else None
    out_totals = tuple(totals) if totals else None
    all_tenders_priced = bool(planned_tenders) and all(t.amount is not None for t in planned_tenders)
    return out_adjustments, out_tenders, out_totals, adj_cov_state, totals_cov_state, all_tenders_priced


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


_SHIPMENT_SELECTOR = ".shipment, .delivery-group, [data-component='shipment'], [data-component='delivery-group']"
_ITEM_SELECTOR = (
    ".item-row, .order-item, [data-component='order-item'], "
    "table.items tbody tr, table.items-ordered tbody tr, tr.item-row, li.order-item"
)


def _is_inside_upsell_section(el: Tag, *, stop_at: Tag) -> bool:
    """Return True if `el` sits inside a recommendation / carousel / 'Buy it again' upsell region.

    Checks class markers on ancestors up to `stop_at`, and inspects ONLY the nearest preceding
    section heading within each ancestor (including direct siblings inside `stop_at`), stopping
    as soon as a non-upsell heading (e.g. `<h4>Cancelled Items</h4>` or `<h3>Delivered</h3>`) is seen.
    """
    child_branch: Tag = el
    cur: Tag | None = el
    while isinstance(cur, Tag):
        cls_tokens = {str(c).lower() for c in (cur.get("class") or [])}
        if cls_tokens & _UPSELL_CLASS_TOKENS:
            return True
        if cur is not el:
            prev = child_branch.previous_sibling
            while prev is not None:
                if isinstance(prev, Tag):
                    if prev.name in _HEADING_TAGS:
                        h_txt = _norm_space(prev.get_text(" ", strip=True))
                        if h_txt:
                            return _UPSELL_SECTION_RE.search(h_txt) is not None
                    elif prev.select_one(".a-fixed-left-grid, .order-item, .item-row") is None:
                        headings = prev.find_all(list(_HEADING_TAGS))
                        if headings:
                            # Inspect nearest heading (last heading in this preceding header wrapper)
                            h_txt = _norm_space(headings[-1].get_text(" ", strip=True))
                            if h_txt:
                                return _UPSELL_SECTION_RE.search(h_txt) is not None
                prev = prev.previous_sibling
        if cur is stop_at:
            break
        child_branch = cur
        cur = cur.parent if isinstance(cur.parent, Tag) else None
    return False


def _select_order_detail_shipments(root: Tag) -> list[Tag]:
    """Select non-overlapping shipment containers, merging classic `.shipment` and 2026 `#shipment-top-row` boxes."""
    explicit = _select_outermost(root, _SHIPMENT_SELECTOR)
    selected: list[Tag] = list(explicit)
    selected_ids = {id(s) for s in selected}

    boxes = [
        box
        for box in root.select(".a-box")
        if box.select_one("#shipment-top-row, .od-status-message") is not None
    ]
    # Keep innermost `.a-box` that contains BOTH a shipment status marker AND an item row (when any box has items),
    # so an inner header-only `.a-box` never drops items living in its parent shipment `.a-box`!
    boxes_with_items = [
        b
        for b in boxes
        if b.select_one(f"{_ITEM_SELECTOR}, .a-fixed-left-grid") is not None
    ]
    candidate_boxes = boxes_with_items if boxes_with_items else boxes
    cand_ids = {id(b) for b in candidate_boxes}
    innermost_boxes = [
        b for b in candidate_boxes if not any(id(desc) in cand_ids for desc in b.find_all(True))
    ]

    for box in innermost_boxes:
        if id(box) in selected_ids:
            continue
        if any(id(p) in selected_ids for p in box.parents) or any(
            id(desc) in selected_ids for desc in box.find_all(True)
        ):
            continue
        selected.append(box)
        selected_ids.add(id(box))

    # Preserve document order deterministically
    if len(selected) > 1:
        doc_order = {id(tag): idx for idx, tag in enumerate(root.find_all(True))}
        selected.sort(key=lambda t: doc_order.get(id(t), 0))
    return selected


def _select_order_detail_items(
    root: Tag,
    *,
    allow_grid_fallback: bool,
    exclude_subtotals: bool = False,
) -> list[Tag]:
    """Select order item rows, merging classic `_ITEM_SELECTOR` and verified 2026 `.a-fixed-left-grid` rows."""
    explicit = _select_outermost(root, _ITEM_SELECTOR)
    if not allow_grid_fallback:
        return explicit

    selected: list[Tag] = list(explicit)
    selected_ids = {id(el) for el in selected}

    for grid in _select_outermost(root, ".a-fixed-left-grid"):
        if id(grid) in selected_ids:
            continue
        if any(id(p) in selected_ids for p in grid.parents) or any(
            id(desc) in selected_ids for desc in grid.find_all(True)
        ):
            continue
        if exclude_subtotals and grid.find_parent(id="od-subtotals") is not None:
            continue
        if _is_inside_upsell_section(grid, stop_at=root):
            continue
        has_product_link = grid.select_one("a[href*='/dp/'], a[href*='/gp/product/']") is not None
        has_price = grid.select_one(".a-price, .unit-price, .item-price, .a-color-price") is not None
        has_purchase_marker = (
            has_price
            or grid.select_one(".product-image__qty, .item-view-qty, .item-qty, .qty") is not None
            or re.search(r"\b(?:sold\s+by|supplied\s+by|qty\s*[:#]?)\b", _norm_space(grid.get_text(" ", strip=True)), re.IGNORECASE) is not None
        )
        # Require a product link AND positive purchase context (price / qty / seller) so upsell cards don't leak in
        if has_product_link and has_purchase_marker:
            selected.append(grid)
            selected_ids.add(id(grid))

    return selected


def _parse_order_details_like(
    soup: BeautifulSoup,
    *,
    view: PageView,
    observed_at: str,
    source_label: str | None,
) -> ParsedPage:
    """Parse `order_details`, `digital_order_details`, or `printable_invoice`."""
    is_digital = view == "digital_order_details"
    prefer_dmy = _prefers_dmy_dates(soup)
    scope_root: Tag = (
        soup.select_one("#orderDetails, .order-details, #printable-invoice, .printable-invoice") or soup
    )
    order_id = _extract_order_id_from_page(soup, source_label=source_label, view=view)
    charged = _extract_subscription_date(scope_root, prefer_dmy=prefer_dmy) or _extract_subscription_date(
        soup, prefer_dmy=prefer_dmy
    )
    placed = (
        charged
        or _extract_placed_date(scope_root, prefer_dmy=prefer_dmy)
        or _extract_placed_date(soup, prefer_dmy=prefer_dmy)
    )
    merchant = _extract_merchant(scope_root, source_label=source_label, view=view)
    has_return_link = _has_return_or_refund_status_link(scope_root)

    lines: list[OrderLine] = []
    skipped_items = 0
    delivery_groups: list[DeliveryGroup] = []
    group_totals: list[OrderTotal] = []
    shipment_statuses: list[str] = []
    seen_item_ids: set[int] = set()
    has_standalone_items_outside_shipments = False

    shipment_els = _select_order_detail_shipments(scope_root) if not is_digital else []
    if shipment_els:
        for dg_idx, sh_el in enumerate(shipment_els, start=1):
            dg_id = f"dg{dg_idx}"
            st_el = sh_el.select_one(
                ".shipment-status, .delivery-status, .od-status-message, [data-component='shipment-status'], h2, h3, h4"
            )
            dg_status = _normalize_order_status(
                st_el.get_text(" ", strip=True) if st_el is not None else None
            )
            shipment_statuses.append(dg_status)

            item_els = _select_order_detail_items(sh_el, allow_grid_fallback=True)
            dg_lines: list[DeliveryGroupLine] = []
            for item_el in item_els:
                if item_el.name == "tr" and item_el.find("th") is not None and item_el.find("td") is None:
                    continue
                seen_item_ids.add(id(item_el))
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

        # Capture standalone items outside shipment boxes (e.g. cancelled/unshipped items),
        # while strictly excluding upsell / Buy-it-again / carousel sections.
        for item_el in _select_order_detail_items(scope_root, allow_grid_fallback=True, exclude_subtotals=True):
            if id(item_el) in seen_item_ids:
                continue
            if any(id(p) in seen_item_ids for p in item_el.parents) or any(
                id(desc) in seen_item_ids for desc in item_el.find_all(True)
            ):
                continue
            if item_el.name == "tr" and item_el.find("th") is not None and item_el.find("td") is None:
                continue
            seen_item_ids.add(id(item_el))
            line_id = f"l{len(lines) + 1}"
            line = _extract_item_line(
                item_el,
                line_id=line_id,
                source_label=source_label,
                view=view,
            )
            if line is not None:
                lines.append(line)
                has_standalone_items_outside_shipments = True
            else:
                skipped_items += 1
    else:
        for item_el in _select_order_detail_items(scope_root, allow_grid_fallback=True, exclude_subtotals=True):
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

    summary_rows, unparseable_summary_rows = _extract_summary_rows(scope_root)
    payment_tenders = _extract_payment_section_tenders(scope_root, source_label=source_label, view=view)

    pre_sns = (
        any(_is_subscription_discount_label(lbl) for lbl, _, _, _ in summary_rows)
        or _detect_subscribe_and_save(soup, None)
    )

    adjustments, planned_tenders, totals, adj_cov_state, totals_cov_state, all_tenders_priced = (
        _classify_summary_and_tenders(
            summary_rows,
            payment_tenders,
            unparseable_summary_rows=unparseable_summary_rows,
            is_subscribe_and_save=pre_sns,
            extra_group_totals=group_totals,
            source_label=source_label,
            view=view,
        )
    )
    is_subscribe_and_save = _detect_subscribe_and_save(soup, adjustments)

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
        dg_state: Literal["partial", "complete"] = (
            "partial" if (skipped_items > 0 or has_standalone_items_outside_shipments) else "complete"
        )
        dg_cov = CoverageEntry(state=dg_state, scope=order_id, view=view, observed_at=observed_at)
    else:
        out_delivery_groups = None
        dg_cov = CoverageEntry(state="unknown")

    # Determine order status without fabricating "ordered" or "fulfilled_digital" when absent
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
        elif shipment_statuses:
            non_unknown = [s for s in shipment_statuses if s != "unknown"]
            if not non_unknown:
                status = "unknown"
            elif len(set(non_unknown)) == 1:
                status = non_unknown[0]
            else:
                # DOM-order-independent deterministic aggregation for mixed shipment statuses
                progress_rank = {
                    "cancelled": 0,
                    "ordered": 1,
                    "arriving": 2,
                    "shipped": 3,
                    "out_for_delivery": 4,
                    "delivered": 5,
                    "return_started": 6,
                    "returned": 7,
                    "refunded": 8,
                }
                status = min(non_unknown, key=lambda s: (progress_rank.get(s, 99), s))

    if out_lines is None:
        lines_cov = CoverageEntry(state="unknown")
    else:
        lines_state: Literal["partial", "complete"] = "partial" if skipped_items > 0 else "complete"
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
        CoverageEntry(state=totals_cov_state, scope=order_id, view=view, observed_at=observed_at)
        if totals_cov_state != "unknown"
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
        placed_is_charge_date=charged is not None,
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
    prefer_dmy = _prefers_dmy_dates(soup)
    cards = _select_outermost(
        soup,
        ".order-card, .js-order-card, [data-component='order-card'], article.order",
    )
    if not cards:
        cards = _select_outermost(
            soup,
            "#ordersContainer .order, .order-history .order, .orders-list .order",
        )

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
        card_attr_oid = card.get("data-order-id")
        if isinstance(card_attr_oid, str):
            ids = _extract_order_ids(card_attr_oid)
            if ids:
                order_id = ids[0]

        if order_id is None:
            for sel in (".order-id", "[data-component='order-id']", "[data-order-id]"):
                oid_el = card.select_one(sel)
                if oid_el is None:
                    continue
                attr_oid = oid_el.get("data-order-id")
                if isinstance(attr_oid, str):
                    ids = _extract_order_ids(attr_oid)
                    if ids:
                        order_id = ids[0]
                        break
                ids = _extract_order_ids(oid_el.get_text(" ", strip=True))
                if ids:
                    order_id = ids[0]
                    break
        if order_id is None:
            labeled_in_card: list[str] = []
            for tag in card.find_all(["span", "div", "p", "td", "th", "dt", "dd", "li", "b", "strong"]):
                if tag.find(_BLOCK_TAGS) is not None:
                    continue
                txt = _norm_space(tag.get_text(" ", strip=True))
                if _SENSITIVE_TOKEN_RE.search(txt):
                    continue
                matched_inline = False
                for m in _LABELED_ORDER_ID_RE.finditer(txt):
                    matched_inline = True
                    oid = m.group(1)
                    if oid not in labeled_in_card:
                        labeled_in_card.append(oid)
                if not matched_inline and _ORDER_ID_LABEL_ONLY_RE.fullmatch(txt):
                    sib = _find_label_value_sibling(
                        tag,
                        label_text=txt,
                        value_tags=("span", "bdi", "div", "td", "dd", "li", "p", "b", "strong"),
                        stop_at=card,
                        reject_qualifiers=True,
                    )
                    if sib is not None and sib.find(_BLOCK_TAGS) is None:
                        sib_txt = _norm_space(sib.get_text(" ", strip=True))
                        if not _SENSITIVE_TOKEN_RE.search(sib_txt):
                            sib_ids = _extract_order_ids(sib_txt)
                            if len(sib_ids) == 1 and _ORDER_ID_EXACT_RE.fullmatch(sib_txt):
                                if sib_ids[0] not in labeled_in_card:
                                    labeled_in_card.append(sib_ids[0])
            if len(labeled_in_card) == 1:
                order_id = labeled_in_card[0]
            elif len(labeled_in_card) > 1:
                raise HtmlParseError(
                    "ambiguous_order_id",
                    "Order history card contains conflicting labeled order IDs.",
                    source_label=source_label,
                    view=view,
                ) from None
        if order_id is None:
            ids = _extract_order_ids(card.get_text(" ", strip=True))
            if len(ids) == 1:
                order_id = ids[0]
            elif len(ids) > 1:
                raise HtmlParseError(
                    "ambiguous_order_id",
                    "Order history card contains multiple unlabeled order IDs.",
                    source_label=source_label,
                    view=view,
                ) from None
        if order_id is None:
            raise HtmlParseError(
                "layout_drift",
                "Order history card is missing a recognizable Amazon order ID.",
                source_label=source_label,
                view=view,
            ) from None

        charged = _extract_subscription_date(card, prefer_dmy=prefer_dmy)
        placed = charged or _extract_placed_date(card, prefer_dmy=prefer_dmy)
        status_el = card.select_one(
            ".order-status, .delivery-status, .shipment-status, [data-component='order-status']"
        )
        is_digital = order_id.startswith("D")
        status = _normalize_order_status(
            status_el.get_text(" ", strip=True) if status_el is not None else None,
            is_digital=is_digital,
        )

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
            for tag in card.find_all(["span", "div", "td", "dt", "dd", "p"]):
                if tag.find(_BLOCK_TAGS) is not None:
                    continue
                txt = _norm_space(tag.get_text(" ", strip=True))
                if re.match(r"^(?:order\s+)?total\b", txt, re.IGNORECASE):
                    m_tot = _parse_money(txt)
                    if m_tot is None and re.fullmatch(r"(?:order\s+)?total\s*:?", txt, re.IGNORECASE):
                        sib = _find_label_value_sibling(
                            tag,
                            label_text=txt,
                            value_tags=("span", "div", "td", "dd", "p"),
                            stop_at=card,
                        )
                        if sib is not None and sib.find(_BLOCK_TAGS) is None:
                            m_tot = _parse_money(sib.get_text(" ", strip=True), full_match_only=True)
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

        item_els = _select_outermost(
            card,
            ".item-row, .order-item, [data-component='order-item'], li.order-item",
        )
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
                placed_is_charge_date=charged is not None,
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


_FRESH_ITEM_COUNT_RE = re.compile(r"\A(?:([1-9]\d{0,3})|\(([1-9]\d{0,3})\))\Z", re.ASCII)
_FRESH_PLACED_RE = re.compile(
    r"\AOrdered\s+(?P<date>.+?)(?:\s+\d{1,2}:\d{2}\s*[AP]M)?\Z",
    re.IGNORECASE | re.ASCII,
)
_ITEM_SUBTOTAL_LABELS: frozenset[str] = frozenset({"item(s) subtotal", "items subtotal", "item subtotal"})


def _take_fresh_section(soup: BeautifulSoup, section: tuple[str, str]) -> Tag | None:
    """Return the one Fresh section without its decoys and foreign tables, or None when unclear."""
    found = select_fresh_sections(soup, section)
    for el in found:
        _drop_fresh_decoys(el, keep=section[1] if section is FRESH_ITEM_SECTION else None)
    contents = {
        (_norm_space(el.get_text(" ", strip=True)), tuple(str(a["href"]) for a in el.find_all("a", href=True)))
        for el in found
    }
    return found[0] if len(contents) == 1 else None


_FRESH_TABLE_SELECTOR = "table, [role='table'], [role='grid']"


def _drop_fresh_decoys(root: Tag, *, keep: str | None = None) -> None:
    """Remove alerts, carousels and tables from `root`.

    With `keep`, the table around that item list stays, and so do notes inside its rows: they supply no
    values either, but `_take_row_notes` must see them.
    """
    kept = {id(p) for el in (root.select(keep) if keep else ()) for p in (el, *el.parents)}
    kept -= {id(el) for el in root.select(FRESH_DECOY_SELECTOR)}
    for el in root.select(f"{FRESH_DECOY_SELECTOR}, {_FRESH_TABLE_SELECTOR}"):
        if el.decomposed or (keep and el.find_parent(attrs={"role": "row"}) is not None):
            continue
        if id(el) not in kept:
            el.decompose()


def _take_row_notes(row: Tag) -> list[Tag | None]:
    """Remove alerts, carousels and tables from an item row; return the cells whose notes had text."""
    noted: list[Tag | None] = []
    for el in row.select(f"{FRESH_DECOY_SELECTOR}, {_FRESH_TABLE_SELECTOR}"):
        if el.decomposed:
            continue
        if _norm_space(el.get_text(" ", strip=True)):
            noted.append(el.find_parent(attrs={"role": "gridcell"}))
        el.decompose()
    return noted


def _fresh_columns_match(table: Tag) -> bool:
    """Return True when the headings end in Quantity, Weight and Total, the layout rows are read by."""
    headings = [
        _norm_space(el.get_text(" ", strip=True)).rstrip(":").lower()
        for el in table.select("[role='columnheader']")
    ]
    return headings[-3:] == ["quantity", "weight", "total"] and headings.count("quantity") == 1


def _fresh_row_cells(row: Tag) -> list[Tag] | None:
    """Return a row's image, title, quantity, weight and total cells, or None for any other structure."""
    cells = row.select("[role='gridcell']")
    if (
        len(cells) != 5
        or "ufpo-item-image-column" not in (cells[0].get("class") or [])
        or "ufpo-item-weight-column" not in (cells[3].get("class") or [])
        or row.select_one("[role='row']") is not None
        or any(cell.select_one("[role='gridcell']") is not None for cell in cells)
    ):
        return None
    return cells


# A leading phrase only: product names such as "Meal Replacement Shake" use the same words.
_SUBSTITUTION_RE = re.compile(
    r"\A(?:(?:substituted|substitution|replacement)\s+for|replaced\s+(?:by|with))\b", re.IGNORECASE
)


def _fresh_title_and_product(title_cell: Tag) -> tuple[str, tuple[ProductId, ...]] | None:
    """Read a title cell that holds one product link and nothing else, or return None.

    Other text or links may describe a substitution, where the link names a product that was not delivered.
    """
    links = [(a, pids) for a in title_cell.find_all("a", href=True) if (pids := _extract_product_ids_from_anchor(a))]
    if len(links) != 1:
        return None
    link, product_ids = links[0]
    text = _norm_space(link.get_text(" ", strip=True))
    if _norm_space(title_cell.get_text(" ", strip=True)) != text or _SUBSTITUTION_RE.match(text):
        return None
    title = _clean_allowlisted_text(text)
    return (title, product_ids) if title is not None else None


def _extract_fresh_lines(
    items_root: Tag,
    *,
    source_label: str | None,
    view: str,
) -> tuple[tuple[OrderLine, ...], bool]:
    """Read the Fresh item table; also return whether every row was fully understood."""
    tables = _select_outermost(items_root, FRESH_ITEM_SECTION[1])
    if len(tables) != 1:
        return (), False
    table = tables[0]
    outer = table.find_parent(attrs={"role": "table"})
    if not _fresh_columns_match(outer if outer is not None and items_root in outer.parents else table):
        return (), False

    all_read = True
    lines: list[OrderLine] = []
    for row in _select_outermost(table, "[role='row']"):
        if row.select_one("[role='columnheader']") is not None and row.select_one("[role='gridcell']") is None:
            continue
        noted = _take_row_notes(row)
        cells = _fresh_row_cells(row)
        if cells is None:
            all_read = False
            continue
        image_cell, title_cell, quantity_cell, weight_cell, total_cell = cells
        # Text outside the four value cells may say that the item was substituted, refunded or missing.
        row_text = _norm_space(row.get_text(" ", strip=True))
        value_text = _norm_space(" ".join(cell.get_text(" ", strip=True) for cell in cells[1:]))
        if noted or image_cell.get_text(strip=True) or row_text != value_text:
            all_read = False

        product = None if any(cell is title_cell for cell in noted) else _fresh_title_and_product(title_cell)
        kwargs: dict[str, object] = {"id": f"l{len(lines) + 1}", "title": None, "quantity": None}
        if product is not None:
            kwargs["title"], kwargs["product_ids"] = product
        quantity_text = _norm_space(quantity_cell.get_text(" ", strip=True))
        if _ASCII_POS_INT_RE.fullmatch(quantity_text):
            kwargs["quantity"] = int(quantity_text)
        total = _parse_one_amount(_charged_strings(total_cell))
        if total is not None and total[0] >= 0:
            kwargs["extended_price"] = {"amount": total[0], "currency": total[1]}
        # Weight-priced items have not been seen, so how weight relates to the total is unknown.
        has_weight = bool(_norm_space(weight_cell.get_text(" ", strip=True)))
        if has_weight or len(kwargs) != 5 or kwargs["quantity"] is None:
            all_read = False
        lines.append(_build(OrderLine, kwargs, source_label=source_label, view=view))
    return tuple(lines), all_read


def _fresh_lines_add_up(
    lines: Sequence[OrderLine],
    *,
    items_root: Tag,
    summary_rows: Sequence[tuple[str, Decimal, str, str | None]],
) -> bool:
    """Return True when quantities match the stated item count and line totals match the item subtotal."""
    count_el = items_root.select_one("#ufpo-item-details-total-ordered-quantity")
    count_m = (
        _FRESH_ITEM_COUNT_RE.fullmatch(_norm_space(count_el.get_text(" ", strip=True)))
        if count_el is not None
        else None
    )
    if count_m is None or sum(ln.quantity or 0 for ln in lines) != int(count_m.group(1) or count_m.group(2)):
        return False
    subtotals = [(dec, cur) for label, dec, cur, _ in summary_rows if label.lower() in _ITEM_SUBTOTAL_LABELS]
    return len(subtotals) == 1 and _line_totals_match(lines, *subtotals[0])


def _line_totals_match(lines: Sequence[OrderLine], subtotal: Decimal, currency: str) -> bool:
    prices = [ln.extended_price for ln in lines if ln.extended_price is not None]
    if {p.currency for p in prices} != {currency}:
        return False
    with localcontext() as ctx:
        ctx.prec = MAX_DECIMAL_DIGITS + 20
        return sum((p.amount for p in prices), Decimal("0")) == subtotal


def line_totals_contradict(lines: Sequence[OrderLine], totals: Sequence[OrderTotal] | None) -> bool:
    """Return True when a stated item subtotal differs from the sum of the line totals."""
    return any(
        t.scope == "order"
        and t.label.lower().strip() in _ITEM_SUBTOTAL_LABELS
        and not _line_totals_match(lines, t.value.amount, t.value.currency)
        for t in totals or ()
    )


def _label_text(el: Tag) -> str:
    return _norm_space(el.get_text(" ", strip=True)).rstrip(":").strip()


def _is_control_beside_tip_label(tag: Tag) -> bool:
    is_control = (
        tag.name in {"a", "button"}
        or tag.get("role") in {"button", "link"}
        or "a-button" in (tag.get("class") or [])
    )
    return is_control and _label_text(tag).lower() != "driver tip"


def _fresh_summary_label(dt_el: Tag) -> str:
    """Return a row's label. The driver tip's label leaves out the links and buttons for changing the tip."""
    kept = " ".join(text for text in dt_el.strings if text.find_parent(_is_control_beside_tip_label) is None)
    is_tip = _norm_space(kept).rstrip(":").strip().lower() == "driver tip"
    return "Driver tip" if is_tip else _label_text(dt_el)


def _extract_fresh_summary_rows(
    summary: Tag,
) -> tuple[list[tuple[str, Decimal, str, str | None]], int]:
    """Read the Fresh summary `dt`/`dd` pairs in the row format `_classify_summary_and_tenders` takes."""
    rows: list[tuple[str, Decimal, str, str | None]] = []
    unparseable = 0
    lists = summary.select(FRESH_SUMMARY_SECTION[1])
    if len(lists) != 1:
        return [], len(lists)
    for pair in _fresh_summary_pairs(lists[0]):
        if pair is None:
            unparseable += 1
            continue
        dt_el, values = pair
        label = _fresh_summary_label(dt_el)
        if not label and not any(_norm_space(v.get_text(" ", strip=True)) for v in values):
            continue
        parsed = _parse_one_amount([text for v in values for text in _charged_strings(v)], allow_note=True)
        if not label or parsed is None:
            unparseable += 1
            continue
        rows.append((label, parsed[0], parsed[1], None))
    return rows, unparseable


def _fresh_summary_pairs(summary_list: Tag) -> list[tuple[Tag, list[Tag]] | None]:
    """Pair each label (`dt`) with its values (`dd`), giving None for a row whose pairing is unclear.

    The page wraps each pair in its own row element. Plain sibling pairs are read too. A label is never
    matched to a value in another row.
    """
    pairs: list[tuple[Tag, list[Tag]] | None] = []
    paired: set[int] = set()
    for child in summary_list.find_all(True, recursive=False):
        if id(child) in paired:
            continue
        values: list[Tag] = []
        if child.name == "dt":
            sib = child.find_next_sibling()
            while sib is not None and sib.name == "dd":
                values.append(sib)
                paired.add(id(sib))
                sib = sib.find_next_sibling()
            clear = child.find(["dt", "dd"]) is None
            label_el = child
        else:
            cells = [child] if child.name == "dd" else child.find_all(["dt", "dd"])
            if not cells and not child.get_text(strip=True):
                continue  # A separator
            clear = (
                [c.name for c in cells] == ["dt"] + ["dd"] * (len(cells) - 1)
                and all(c.find_parent("dl") is summary_list for c in cells)
                and not _has_amount_text_beside(child, cells)
            )
            if clear:
                label_el, values = cells[0], cells[1:]
        if clear and values and not any(v.find(["dt", "dd"]) is not None for v in values):
            pairs.append((label_el, values))
        else:
            pairs.append(None)
    return pairs


def _extract_fresh_placed_date(summary: Tag, *, prefer_dmy: bool) -> _dt.date | None:
    """Read "Ordered <date> <time>"; the page gives no time zone, so only the date is used."""
    for text in summary.stripped_strings:
        m = _FRESH_PLACED_RE.fullmatch(_norm_space(text))
        if m is not None and _EXACT_DATE_ONLY_RE.fullmatch(m.group("date")):
            return _parse_date(m.group("date"), prefer_dmy=prefer_dmy)
    return None


def _extract_fresh_status(soup: BeautifulSoup) -> str:
    """Read the status from the main heading, or from the line below it when the heading has none.

    Newer pages say "Delivered <date>" in the heading and give a hint below it. Older ones have a general
    heading and the status below it. Different statuses for the same element are never chosen between.
    """
    for selector in ("#ufpo-order-status-primary", "#ufpo-order-status-secondary"):
        statuses: set[str] = set()
        for el in select_outside_decoys(soup, selector):
            if el.decomposed or any(
                p.name == "table" or p.get("role") in {"table", "grid"} or "hide" in (p.get("class") or [])
                for p in (el, *el.parents)
            ):
                continue
            _drop_fresh_decoys(el)
            for part in el.select(".hide, ul, ol"):  # Hidden text and progress steps
                part.decompose()
            statuses.add(_normalize_order_status(el.get_text(" ", strip=True)))
        statuses.discard("unknown")
        if statuses:
            return statuses.pop() if len(statuses) == 1 else "unknown"
    return "unknown"


def _parse_fresh_order_details(
    soup: BeautifulSoup,
    *,
    observed_at: str,
    source_label: str | None,
) -> ParsedPage:
    """Parse an Amazon Fresh order page (`ufpo-` layout).

    Sections are found by id, because page scripts move them. Nothing is read from outside them: the page
    also has a "Buy again" carousel, always-present alerts and progress steps named like statuses. A field
    whose section is missing stays unknown, and a page without its own order number is refused.
    """
    view: PageView = "grocery_order_details"
    summary = _take_fresh_section(soup, FRESH_SUMMARY_SECTION)
    items_root = _take_fresh_section(soup, FRESH_ITEM_SECTION)
    out_lines: tuple[OrderLine, ...] | None = None
    all_read = False
    if items_root is not None:
        out_lines, all_read = _extract_fresh_lines(items_root, source_label=source_label, view=view)
    summary_rows, unparseable_rows = _extract_fresh_summary_rows(summary) if summary is not None else ([], 0)
    adjustments, planned_tenders, totals, adj_state, totals_state, all_tenders_priced = _classify_summary_and_tenders(
        summary_rows,
        [],
        unparseable_summary_rows=unparseable_rows,
        is_subscribe_and_save=False,
        extra_group_totals=[],
        source_label=source_label,
        view=view,
    )
    if not out_lines and not totals:
        raise HtmlParseError(
            "layout_drift",
            f"Recognized {view} container but failed to extract any order lines or totals.",
            source_label=source_label,
            view=view,
        ) from None
    if summary is None:
        raise HtmlParseError(
            "missing_order_id",
            f"Unable to locate an Amazon order ID in {view} page.",
            source_label=source_label,
            view=view,
        ) from None

    order_id = _extract_order_id_from_page(summary, source_label=source_label, view=view)
    lines_state: Literal["unknown", "partial", "complete"] = "unknown"
    if out_lines is not None and items_root is not None:
        complete = all_read and _fresh_lines_add_up(out_lines, items_root=items_root, summary_rows=summary_rows)
        lines_state = "complete" if complete else "partial"
    tenders_state: Literal["unknown", "partial", "complete"] = "unknown"
    if planned_tenders is not None:
        tenders_state = "complete" if all_tenders_priced else "partial"

    def _coverage(state: Literal["unknown", "partial", "complete"]) -> CoverageEntry:
        if state == "unknown":
            return CoverageEntry(state="unknown")
        return CoverageEntry(state=state, scope=order_id, view=view, observed_at=observed_at)

    order_view = ParsedOrderView(
        order_id=order_id,
        view=view,
        observed_at=observed_at,
        placed=_extract_fresh_placed_date(summary, prefer_dmy=_prefers_dmy_dates(soup)),
        status=_extract_fresh_status(soup),
        currency=_infer_currency(
            out_lines, adjustments, planned_tenders, totals, soup=soup, source_label=source_label, view=view
        ),
        lines=out_lines,
        delivery_groups=None,
        adjustments=adjustments,
        planned_tenders=planned_tenders,
        totals=totals,
        coverage=_build(
            OrderCoverage,
            {
                "lines": _coverage(lines_state),
                "payments": CoverageEntry(state="unknown"),
                "planned_tenders": _coverage(tenders_state),
                "delivery_groups": CoverageEntry(state="unknown"),
                "adjustments": _coverage(adj_state),
                "totals": _coverage(totals_state),
            },
            source_label=source_label,
            view=view,
        ),
    )
    return ParsedPage(view=view, observed_at=observed_at, source_label=source_label, orders=(order_view,))


def _parse_grocery_order_details(
    soup: BeautifulSoup,
    *,
    observed_at: str,
    source_label: str | None,
) -> ParsedPage:
    """Parse the Amazon Fresh layout, or mark any other grocery layout as explicitly unsupported."""
    if soup.select_one(FRESH_ORDER_SELECTOR) is not None:
        return _parse_fresh_order_details(soup, observed_at=observed_at, source_label=source_label)

    view: PageView = "grocery_order_details"
    body_lower = _norm_space(soup.get_text(" ", strip=True)).lower()
    merchant = _extract_merchant(soup, source_label=source_label, view=view)
    if merchant is None:
        if "whole foods" in body_lower:
            merchant = _build(Merchant, {"name": "Whole Foods Market"}, source_label=source_label, view=view)
        elif "amazon fresh" in body_lower:
            merchant = _build(Merchant, {"name": "Amazon Fresh"}, source_label=source_label, view=view)

    unknown = CoverageEntry(state="unknown")
    order_view = ParsedOrderView(
        order_id=_extract_order_id_from_page(soup, source_label=source_label, view=view),
        view=view,
        observed_at=observed_at,
        placed=_extract_placed_date(soup, prefer_dmy=_prefers_dmy_dates(soup)),
        status="unknown",
        currency=_infer_currency(None, None, None, None, soup=soup, source_label=source_label, view=view),
        lines=None,
        delivery_groups=None,
        adjustments=None,
        planned_tenders=None,
        totals=None,
        coverage=_build(
            OrderCoverage,
            {
                "lines": unknown,
                "payments": unknown,
                "planned_tenders": unknown,
                "delivery_groups": unknown,
                "adjustments": unknown,
                "totals": unknown,
            },
            source_label=source_label,
            view=view,
        ),
        merchant=merchant,
        extensions_amazon=(("unsupported_layout", "grocery"),),
    )
    return ParsedPage(view=view, observed_at=observed_at, source_label=source_label, orders=(order_view,))


def _is_amazon_marketplace_host(host: str) -> bool:
    low = host.strip().lower().rstrip(".")
    if low in _AMAZON_MARKETPLACE_DOMAINS:
        return True
    return any(low.endswith("." + domain) for domain in _AMAZON_MARKETPLACE_DOMAINS)


def _extract_allowlisted_href_order_ids(anchor: Tag) -> tuple[str, ...]:
    """Extract order IDs ONLY from relative or Amazon-hosted order-detail URLs and allowlisted query params."""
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
    host = (parts.hostname or "").lower()
    if host and not _is_amazon_marketplace_host(host):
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

    # Order IDs in dedicated order column or allowlisted order-detail anchors (never sensitive-token spans!)
    order_col_els = row_el.select(".tx-orders, td.orders, [data-component='tx-orders']")
    if order_col_els:
        for root in order_col_els:
            for oid in _extract_order_ids(root.get_text(" ", strip=True)):
                if oid not in links_by_id:
                    links_by_id[oid] = None
            for a in root.find_all("a", href=True):
                for oid in _extract_allowlisted_href_order_ids(a):
                    if oid not in links_by_id:
                        links_by_id[oid] = None
    else:
        anchors_to_scan = ([row_el] if row_el.name == "a" and row_el.has_attr("href") else []) + list(
            row_el.find_all("a", href=True)
        )
        for a in anchors_to_scan:
            for oid in _extract_allowlisted_href_order_ids(a):
                if oid not in links_by_id:
                    links_by_id[oid] = None
        # Scan leaf cells whose own text AND ancestors up to row_el do NOT contain sensitive tokens
        for cell in row_el.find_all(["td", "span", "div"]):
            if cell.find(["td", "tr", "table"]) is not None:
                continue
            in_sensitive = False
            cur: Tag | None = cell
            while cur is not None:
                if _SENSITIVE_TOKEN_RE.search(_norm_space(cur.get_text(" ", strip=True))):
                    in_sensitive = True
                    break
                if cur is row_el:
                    break
                cur = cur.parent if isinstance(cur.parent, Tag) else None
            if in_sensitive:
                continue
            c_txt = _norm_space(cell.get_text(" ", strip=True))
            for oid in _extract_order_ids(c_txt):
                if oid not in links_by_id:
                    links_by_id[oid] = None

    if not links_by_id and len(fallback_order_ids) == 1:
        links_by_id[fallback_order_ids[0]] = None

    return tuple(ParsedOrderLink(order_id=oid, amount=amt) for oid, amt in links_by_id.items())


def _has_allocation_or_non_tx_ancestor(el: Tag, *, stop_at: Tag) -> bool:
    """Return True if `el` or any ancestor up to `stop_at` is an allocation/order-link container."""
    cur: Tag | None = el
    while cur is not None:
        cls_tokens = {str(c).lower() for c in (cur.get("class") or [])}
        comp = str(cur.get("data-component", "")).lower()
        if (
            cls_tokens & {"order-link", "order-allocation", "tx-orders"}
            or cur.has_attr("data-order-link")
            or comp in {"order-link", "tx-orders"}
        ):
            return True
        if cur is stop_at:
            break
        cur = cur.parent if isinstance(cur.parent, Tag) else None
    return False


def _is_allocation_or_non_tx_element(el: Tag, *, stop_at: Tag | None = None) -> bool:
    """Return True if `el` (or its ancestors up to `stop_at` or descendants) is non-transaction markup."""
    if stop_at is not None and _has_allocation_or_non_tx_ancestor(el, stop_at=stop_at):
        return True
    cls_tokens = {str(c).lower() for c in (el.get("class") or [])}
    comp = str(el.get("data-component", "")).lower()
    if (
        cls_tokens & {"order-link", "order-allocation", "tx-orders"}
        or el.has_attr("data-order-link")
        or comp in {"order-link", "tx-orders"}
    ):
        return True
    if el.select_one(".order-link, [data-order-link], [data-component='order-link'], .order-allocation") is not None:
        return True
    if _has_return_or_refund_status_link(el):
        return True
    txt = _norm_space(el.get_text(" ", strip=True))
    if _NON_TX_SUMMARY_LABEL_RE.search(txt):
        return True
    return False


def _has_pagination_controls(soup: BeautifulSoup) -> bool:
    if (
        soup.select_one(
            ".pagination, .a-pagination, [data-component='pagination'], nav[aria-label*='pagination' i]"
        )
        is not None
    ):
        return True
    for a in soup.find_all(["a", "button"]):
        txt = _norm_space(a.get_text(" ", strip=True)).lower()
        if txt in {"next", "next page", "previous", "load more", "show more"}:
            return True
    body_text = _norm_space(soup.get_text(" ", strip=True))
    for m in re.finditer(r"\bpage\s+\d+\s+of\s+(\d+)\b", body_text, re.IGNORECASE):
        digits = m.group(1).lstrip("0") or "0"
        if len(digits) > 1 or digits not in {"0", "1"}:
            return True
    return False


_TX_GROUP_DATE_CLASS = "apx-transaction-date-container"
_TX_GROUP_HEADER_CLASS = "apx-transactions-sleeve-header-container"
_TX_STATUS_WORDS = "|".join(sorted(_EXACT_TX_STATUS_MAP, key=len, reverse=True))
_TX_STATUS_WORD_RE = re.compile(rf"\b(?:{_TX_STATUS_WORDS})\b", re.IGNORECASE)
_TX_NEGATED_STATUS_RE = re.compile(
    rf"\b(?:no|not|never|yet|unable|cannot|\w+n['’]t)\b(?:\W+\w+){{0,3}}?\W+(?:{_TX_STATUS_WORDS})\b", re.IGNORECASE
)
# A date `_parse_date` can't read: no year, a two-digit year or an impossible day
_UNREADABLE_DATE_RE = re.compile(
    rf"\b(?:(?:{_MONTH_ALT})\.?[\s-]+\d{{1,2}}(?:st|nd|rd|th)?|\d{{1,2}}(?:st|nd|rd|th)?[\s-]+(?:{_MONTH_ALT})|"
    r"(?:\d{1,2}|\d{4})\s*([/.-])\s*\d{1,2}\s*\1\s*\d{1,4})\b",
    re.IGNORECASE | re.ASCII,
)
# "1/8" is a date only as a whole text: "24/7 Market" is a name
_MONTH_DAY_SLASH_RE = re.compile(r"\A\d{1,2}/\d{1,2}\Z", re.ASCII)


def _exact_tx_status(text: str) -> TransactionStatus | None:
    return _EXACT_TX_STATUS_MAP.get(_norm_space(text).rstrip(":.").lower())


def _grouped_tx_status(row: Tag, group_status: TransactionStatus) -> TransactionStatus:
    """Return the status `row` states in its own text, else `group_status`.

    Status wording in the row that is unclear, or that contradicts the group, gives `unknown`.
    """
    row_text = _norm_space(row.get_text(" ", strip=True))
    if _TX_NEGATED_STATUS_RE.search(row_text):
        return "unknown"

    def contradicts(text: str) -> bool:
        words = _TX_STATUS_WORD_RE.findall(_norm_space(text))
        return bool({_exact_tx_status(word) for word in words} - {group_status})

    own = {_exact_tx_status(el.get_text(" ", strip=True)) for el in row.find_all(True)} - {None}
    for text in row.stripped_strings:
        exact = _exact_tx_status(text)
        if exact is not None:
            own.add(exact)
        elif contradicts(text):
            own.add("unknown")
    if not own:
        # A phrase such as "In progress" can be split across elements
        return "unknown" if contradicts(row_text) else group_status
    return next(iter(own)) if len(own) == 1 else "unknown"


def _find_tx_group_labels(
    row: Tag, *, date_holders: set[int], header_holders: set[int]
) -> tuple[Tag | None, Tag | None]:
    """Return the nearest date block and group header before `row`, never looking into another group.

    `date_holders` and `header_holders` hold the id() of every such block and of all its ancestors.
    """
    date_el: Tag | None = None
    date_done = False
    for level in (row, *row.parents):
        for sib in level.previous_siblings:
            if not isinstance(sib, Tag):
                continue
            classes = sib.get("class") or []
            if _TX_GROUP_HEADER_CLASS in classes:
                return date_el, sib
            if id(sib) in header_holders or not {"a-box", "a-box-title"}.isdisjoint(classes):
                return date_el, None  # `sib` is, or wraps, another group
            if not date_done and id(sib) in date_holders:
                # A block that merely contains a date also holds that date's rows: look no further
                date_done = True
                if _TX_GROUP_DATE_CLASS in classes:
                    date_el = sib
    return date_el, None


def _parse_related_transactions(
    soup: BeautifulSoup,
    *,
    observed_at: str,
    source_label: str | None,
) -> ParsedPage:
    """Parse a `related_transactions` page into signed charge/refund rows and payment coverage."""
    view: PageView = "related_transactions"
    prefer_dmy = _prefers_dmy_dates(soup)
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

    # Collect explicit transaction rows AND unmarked direct/tbody rows in transaction tables.
    # Retain innermost populated rows and suppress structural wrappers that merely enclose explicit rows!
    explicit_all = soup.select(
        ".transaction-row, tr.transaction-row, .apx-transactions-line-item-component-container, "
        "[data-component='transaction-row']"
    )
    explicit_id_set = {id(el) for el in explicit_all}
    # Keep elements that do NOT enclose another explicit transaction row (so wrapper around 2 rows yields 2 rows,
    # and wrapper around 1 row yields 1 row — never duplicating and never discarding!)
    explicit_leaf = [
        el for el in explicit_all if not any(id(desc) in explicit_id_set for desc in el.find_all(True))
    ]
    row_els: list[Tag] = list(explicit_leaf)
    seen_row_ids = {id(el) for el in row_els}

    for tbl in soup.select("table.transactions, #transactions-table"):
        candidate_trs: list[Tag] = []
        for child in tbl.children:
            if not isinstance(child, Tag):
                continue
            if child.name == "tr":
                candidate_trs.append(child)
            elif child.name == "tbody":
                for sub in child.children:
                    if isinstance(sub, Tag) and sub.name == "tr":
                        candidate_trs.append(sub)
        for tr in candidate_trs:
            if id(tr) in seen_row_ids:
                continue
            # Skip wrapper <tr> if it already encloses an explicit row OR is enclosed by one
            if any(id(p) in seen_row_ids for p in tr.parents) or any(
                id(desc) in seen_row_ids for desc in tr.find_all(True)
            ):
                continue
            if tr.find("td") is None:
                continue
            seen_row_ids.add(id(tr))
            row_els.append(tr)

    # 2026 React/Next.js Your Payments widget (`#cpefront-mpo-widget`) renders transaction rows as `<a role="link">`.
    # Order-ID-first discovery:
    # - Any anchor with a full-match monetary element (including wrapped `<div>-$25.00<span></span></div>`) AND an
    #   order ID is ALWAYS recognized as a transaction row (so real rows with "Promotion applied", "Refund approved",
    #   or arbitrary order hrefs are never dropped, while `/spr/returns` rows still fail closed cleanly!).
    # - For unlinked rows (no order ID), require non-promotional href + non-promotional prose + an exact standalone
    #   date leaf AND a distinct concise tender leaf so promo banners never fabricate refunds.
    widget_row_ids: set[int] = set()
    for widget in soup.select("#cpefront-mpo-widget"):
        for cand_a in widget.find_all("a"):
            if id(cand_a) in seen_row_ids:
                continue
            if any(id(p) in seen_row_ids for p in cand_a.parents) or any(
                id(desc) in seen_row_ids for desc in cand_a.find_all(True)
            ):
                continue

            has_money_el = False
            for cell in cand_a.find_all(["div", "span"]):
                if _is_allocation_or_non_tx_element(cell, stop_at=cand_a):
                    continue
                c_txt = _norm_space(cell.get_text(" ", strip=True))
                if c_txt and _parse_money(c_txt, full_match_only=True) is not None:
                    has_money_el = True
                    break
            if not has_money_el:
                continue

            has_order_id = bool(_extract_allowlisted_href_order_ids(cand_a))
            if not has_order_id:
                for cell in cand_a.find_all(["div", "span"]):
                    if cell.find(["table", "tr", "td"]) is not None:
                        continue
                    c_txt = _norm_space(cell.get_text(" ", strip=True))
                    if c_txt and not _SENSITIVE_TOKEN_RE.search(c_txt) and _extract_order_ids(c_txt):
                        has_order_id = True
                        break

            if has_order_id:
                seen_row_ids.add(id(cand_a))
                widget_row_ids.add(id(cand_a))
                row_els.append(cand_a)
                continue

            # Unlinked anchor (no order ID): strict anti-promo checks + exact standalone date & distinct tender leaves
            href = str(cand_a.get("href", "")).strip()
            if href and href != "#":
                try:
                    href_path = unquote(urlsplit(href).path or "").lower()
                except ValueError:
                    href_path = ""
                if href_path and not any(href_path.startswith(p) for p in _WIDGET_ALLOWED_HREF_PREFIXES):
                    continue
            cand_text = _norm_space(cand_a.get_text(" ", strip=True))
            if _PROMO_PROSE_RE.search(cand_text):
                continue

            date_leaf_ids: set[int] = set()
            tender_leaf_ids: set[int] = set()
            for leaf in cand_a.find_all(["div", "span"]):
                if leaf.find(["div", "span", "table", "tr", "td"]) is not None:
                    continue
                l_txt = _norm_space(leaf.get_text(" ", strip=True))
                if not l_txt:
                    continue
                # Strict exact standalone date leaf (rejects `"Offer ends Dec 31, 2026"`)
                if _EXACT_DATE_ONLY_RE.fullmatch(l_txt) and _parse_date(l_txt, prefer_dmy=prefer_dmy) is not None:
                    date_leaf_ids.add(id(leaf))
                # Standalone tender leaf distinct from date leaf
                if len(l_txt) <= 48 and _parse_tender_hint(l_txt, source_label=source_label, view=view) is not None:
                    tender_leaf_ids.add(id(leaf))
            if any(d_id != t_id for d_id in date_leaf_ids for t_id in tender_leaf_ids):
                seen_row_ids.add(id(cand_a))
                widget_row_ids.add(id(cand_a))
                row_els.append(cand_a)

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
    group_date_holders, group_header_holders = (
        {id(holder) for el in soup.select(f".{cls}") for holder in (el, *el.parents)}
        for cls in (_TX_GROUP_DATE_CLASS, _TX_GROUP_HEADER_CLASS)
    )

    for row_idx, row_el in enumerate(row_els):
        # Never fabricate a charge or refund from a return/refund status-link row or order-summary row!
        if _has_return_or_refund_status_link(row_el):
            raise HtmlParseError(
                "invalid_transaction_row",
                "Encountered a return/refund status link row inside transactions table; refusing to fabricate a transaction.",
                source_label=source_label,
                view=view,
            ) from None
        for cell in row_el.find_all(["td", "th", "span", "div"], recursive=False):
            if (
                _has_allocation_or_non_tx_ancestor(cell, stop_at=row_el)
                or cell.select_one(".order-link, .order-allocation, [data-order-link], [data-component='order-link']")
                is not None
            ):
                continue
            if _NON_TX_SUMMARY_LABEL_RE.search(_norm_space(cell.get_text(" ", strip=True))):
                raise HtmlParseError(
                    "invalid_transaction_row",
                    "Encountered an order-summary label row inside transactions table; refusing to fabricate a transaction.",
                    source_label=source_label,
                    view=view,
                ) from None

        group_date_el: Tag | None = None
        group_header_el: Tag | None = None
        if group_date_holders or group_header_holders:
            group_date_el, group_header_el = _find_tx_group_labels(
                row_el, date_holders=group_date_holders, header_holders=group_header_holders
            )

        # Section-level status hint
        section_status: TransactionStatus = "unknown"
        section_is_nearer = False
        for parent_sec in row_el.find_parents(["table", "div", "section"]):
            sec_attr = parent_sec.get("data-status")
            if isinstance(sec_attr, str) and sec_attr.strip():
                section_status = _normalize_tx_status(sec_attr)
                if section_status != "unknown":
                    section_is_nearer = id(parent_sec) not in group_header_holders
                    break
            sec_heading = parent_sec.find(["h2", "h3", "caption"], recursive=False)
            if sec_heading is not None:
                section_status = _normalize_tx_status(sec_heading.get_text(" ", strip=True))
                if section_status != "unknown":
                    section_is_nearer = id(parent_sec) not in group_header_holders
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

        # The row's own status wins, then a section status inside the group, then the group header
        if (
            group_header_el is not None
            and not (isinstance(status_attr, str) and status_attr.strip())
            and (status_el is None or not _norm_space(status_el.get_text(" ", strip=True)))
        ):
            header_status = _exact_tx_status(group_header_el.get_text(" ", strip=True)) or "unknown"
            status = _grouped_tx_status(row_el, section_status if section_is_nearer else header_status)
        elif status == "unknown" and id(row_el) in widget_row_ids:
            leaf_statuses: set[TransactionStatus] = set()
            saw_conflicting_unknown = False
            for leaf in row_el.find_all(["div", "span"]):
                if leaf.find(["div", "span", "td", "tr", "table"]) is not None:
                    continue
                if _is_allocation_or_non_tx_element(leaf, stop_at=row_el):
                    continue
                l_txt = _norm_space(leaf.get_text(" ", strip=True)).rstrip(":.").lower()
                if not l_txt or l_txt not in _EXACT_TX_STATUS_MAP:
                    continue
                mapped = _EXACT_TX_STATUS_MAP[l_txt]
                if mapped == "unknown":
                    saw_conflicting_unknown = True
                else:
                    leaf_statuses.add(mapped)
            if not saw_conflicting_unknown and len(leaf_statuses) == 1:
                status = next(iter(leaf_statuses))

        # Date
        date_el = row_el.select_one(".tx-date, .transaction-date, td.date, [data-component='tx-date']")
        tx_date = (
            _parse_date(date_el.get_text(" ", strip=True), prefer_dmy=prefer_dmy)
            if date_el is not None
            else _parse_date(row_el.get_text(" ", strip=True), prefer_dmy=prefer_dmy)
        )
        is_group_date = False
        if (
            tx_date is None
            and group_date_el is not None
            and (date_el is None or not _norm_space(date_el.get_text(" ", strip=True)))
        ):
            row_text = _norm_space(row_el.get_text(" ", strip=True))
            group_date_text = _norm_space(group_date_el.get_text(" ", strip=True))
            tx_date = _parse_date(row_text, prefer_dmy=prefer_dmy)
            # A partial or impossible date in the row is still the row's own, so it stays undated
            if (
                tx_date is None
                and not _UNREADABLE_DATE_RE.search(row_text)
                and not any(_MONTH_DAY_SLASH_RE.fullmatch(text) for text in row_el.stripped_strings)
                and _EXACT_DATE_ONLY_RE.fullmatch(group_date_text)
            ):
                tx_date = _parse_date(group_date_text, prefer_dmy=prefer_dmy)
                is_group_date = True

        # Signed amount: collect ALL eligible dedicated amount cells (excluding allocation ancestors);
        # require exactly 1 unambiguous eligible amount cell!
        dedicated_amts: list[str] = []
        for amt_cand in row_el.select(".tx-amount, .transaction-amount, td.amount, [data-component='tx-amount']"):
            if _is_allocation_or_non_tx_element(amt_cand, stop_at=row_el):
                continue
            cand_txt = _norm_space(amt_cand.get_text(" ", strip=True))
            if cand_txt:
                dedicated_amts.append(cand_txt)

        amt_text = ""
        if len(dedicated_amts) == 1:
            amt_text = dedicated_amts[0]
        elif len(dedicated_amts) > 1:
            raise HtmlParseError(
                "ambiguous_transaction_amount",
                "Transaction row contains multiple ambiguous transaction amount fields.",
                source_label=source_label,
                view=view,
            ) from None

        if not amt_text:
            attr_amt = row_el.get("data-amount")
            if isinstance(attr_amt, str) and attr_amt.strip():
                amt_text = attr_amt.strip()
        if not amt_text:
            # Collect all full-match monetary fields across all depths and keep outermost matching
            # elements so:
            # - `<td>-$25.00<span></span></td>` and `<td>-<span>$25.00</span></td>` keep their full signed text
            # - nested wrapper+leaf representations of ONE amount deduplicate to 1
            # - mixed-depth conflicting amounts (e.g. `<div>-$2.00</div>` + `<div><span>-$25.00</span></div>`)
            #   yield 2 distinct outermost monetary elements and fail closed with `ambiguous_transaction_amount`!
            money_els: list[Tag] = []
            for cell in row_el.find_all(["td", "span", "div"]):
                if _is_allocation_or_non_tx_element(cell, stop_at=row_el):
                    continue
                c_txt = _norm_space(cell.get_text(" ", strip=True))
                if c_txt and _parse_money(c_txt, full_match_only=True) is not None:
                    money_els.append(cell)
            money_el_ids = {id(el) for el in money_els}
            outermost_money_els = [
                el for el in money_els if not any(id(p) in money_el_ids for p in el.parents)
            ]
            eligible_amounts = [_norm_space(el.get_text(" ", strip=True)) for el in outermost_money_els]
            if len(eligible_amounts) == 1:
                amt_text = eligible_amounts[0]
            elif len(eligible_amounts) > 1:
                raise HtmlParseError(
                    "ambiguous_transaction_amount",
                    "Transaction row contains multiple ambiguous monetary amount cells.",
                    source_label=source_label,
                    view=view,
                ) from None

        parsed_money = _parse_money_with_sign(amt_text, full_match_only=True)
        if parsed_money is None:
            raise HtmlParseError(
                "layout_drift",
                "Transaction row is missing a valid unambiguous monetary amount.",
                source_label=source_label,
                view=view,
            ) from None

        dec_amt, currency, explicit_sign = parsed_money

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

        # Optional transaction source_id (bounded strictly to ID attribute/element; never scans across cells!)
        tx_source_id: str | None = None
        attr_txid = row_el.get("data-transaction-id") or row_el.get("data-tx-id")
        if isinstance(attr_txid, str) and attr_txid.strip():
            tx_source_id = _clean_tx_source_id(attr_txid)
        txid_el = row_el.select_one(".tx-id, [data-component='tx-id']")
        if tx_source_id is None and txid_el is not None:
            raw_txid = re.sub(
                r"^(?:transaction\s*(?:id|#)|tx\s*(?:id|#))\s*[:#]?\s*",
                "",
                _norm_space(txid_el.get_text(" ", strip=True)),
                flags=re.IGNORECASE,
            )
            tx_source_id = _clean_tx_source_id(raw_txid)
        if tx_source_id is None and txid_el is None:
            for cell in row_el.find_all(["td", "span", "div"]):
                if cell.find(["td", "tr", "table"]) is not None:
                    continue
                c_txt = _norm_space(cell.get_text(" ", strip=True))
                m_txid = _TX_SOURCE_ID_RE.search(c_txt)
                if m_txid:
                    cand = _clean_tx_source_id(m_txid.group(1))
                    if cand is not None:
                        tx_source_id = cand
                        break

        # A grouped row may name its order only in text or in an unrecognized link; without the order number,
        # a dated row could match another order's charge
        text_order_ids: tuple[str, ...] = ()
        if group_date_el is not None or group_header_el is not None:
            grouped_row_text = _norm_space(row_el.get_text(" ", strip=True))
            if not _SENSITIVE_TOKEN_RE.search(grouped_row_text):
                text_order_ids = _extract_order_ids(grouped_row_text)

        order_links = _extract_row_order_links(
            row_el,
            fallback_order_ids=() if text_order_ids else tuple(header_order_ids),
            source_label=source_label,
            view=view,
        )
        if not order_links:
            order_links = tuple(ParsedOrderLink(order_id=oid, amount=None) for oid in text_order_ids)
        if is_group_date and not order_links and re.search(r"\border\b", row_el.get_text(" "), re.IGNORECASE):
            tx_date = None  # The row names an order that can't be read, so a date could match it to the wrong charge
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

    # Scoped order IDs: header-named orders OR single-order "Related Transactions" view where
    # EVERY transaction row links to that order (no unlinked rows!)
    scoped_ids: set[str] = set(header_order_ids)
    if not scoped_ids and not partial_payment_coverage:
        h1_text = " ".join(
            _norm_space(h.get_text(" ", strip=True)).lower() for h in soup.find_all("h1")
        )
        if (
            "related transactions" in h1_text
            and len(covered_order_ids) == 1
            and all(bool(r.order_links) for r in rows)
        ):
            scoped_ids.update(covered_order_ids)

    return ParsedPage(
        view=view,
        observed_at=observed_at,
        source_label=source_label,
        transactions=tuple(rows),
        payments_partial_coverage=partial_payment_coverage,
        payments_covered_order_ids=frozenset(covered_order_ids),
        payments_scoped_order_ids=frozenset(scoped_ids),
        has_pagination=has_pagination,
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
        parsed = _parse_order_history(
            soup,
            observed_at=page.observed_at,
            source_label=page.source_label,
        )
        if page.skipped_order_ids:
            kept = tuple(o for o in parsed.orders if o.order_id not in page.skipped_order_ids)
            parsed = replace(parsed, orders=kept)
        return parsed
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
