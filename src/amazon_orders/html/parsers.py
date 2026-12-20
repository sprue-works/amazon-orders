"""Stateless BeautifulSoup4 HTML extractors for supported Amazon order & payment views."""

from __future__ import annotations

import datetime as _dt
from decimal import Decimal, InvalidOperation
import re
from urllib.parse import unquote, urlsplit

from bs4 import BeautifulSoup, Tag
from pydantic import ValidationError

from amazon_orders.contract.currencies import ISO_4217_CURRENCIES
from amazon_orders.contract.models import (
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

# ---------------------------------------------------------------------------
# Strict Regexes & Normalization Tables
# ---------------------------------------------------------------------------

_WS_RE = re.compile(r"[\s\u00a0]+")
_ORDER_ID_RE = re.compile(r"(?<![A-Za-z0-9])((?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7})(?![A-Za-z0-9])", re.ASCII)
_ASIN_RE = re.compile(r"\A(?:B0[A-Z0-9]{8}|\d{9}[\dX])\Z", re.ASCII)
_PRODUCT_PATH_RE = re.compile(
    r"\A(?:/[^/?#]+)*/(?:dp|gp/product|gp/aw/d|exec/obidos/ASIN|o/ASIN)/([A-Za-z0-9]{10})(?:/.*)?\Z",
    re.IGNORECASE,
)
_EXPLICIT_ASIN_TEXT_RE = re.compile(r"\bASIN\s*[:#]?\s*(B0[A-Z0-9]{8}|\d{9}[\dX])\b", re.ASCII)

# Full unmasked PAN detector (13..19 digits with optional spaces/dashes) - never extract last4 from this!
_UNMASKED_PAN_RE = re.compile(r"(?<!\d)(?:\d[\s-]?){13,19}(?!\d)", re.ASCII)
_SENSITIVE_TOKEN_RE = re.compile(
    r"(?:session[-_]?id|ubid-main|at-main|x-main|sess-at-main|csrf[-_]?token|cookie)\s*[:=]",
    re.IGNORECASE,
)

# Money parsing
_CURRENCY_SYMBOL_MAP: dict[str, str] = {
    "$": "USD",
    "US$": "USD",
    "CA$": "CAD",
    "C$": "CAD",
    "AU$": "AUD",
    "£": "GBP",
    "€": "EUR",
    "¥": "JPY",
}
_MONEY_RE = re.compile(
    r"(?P<paren_open>\()?"
    r"(?P<sign1>[+−-])?\s*"
    r"(?:"
    r"(?P<sym>US\$|CA\$|AU\$|C\$|[$£€¥])\s*(?P<sign2>[+−-])?\s*(?P<num1>\d{1,3}(?:,\d{3})*(?:\.\d+)?|\d+(?:\.\d+)?|\d{1,3}(?:\.\d{3})*,\d{2}|\d+,\d{2})"
    r"|"
    r"(?P<iso1>[A-Z]{3})\s+(?P<sign3>[+−-])?\s*(?P<num2>\d{1,3}(?:,\d{3})*(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"|"
    r"(?P<num3>\d{1,3}(?:,\d{3})*(?:\.\d+)?|\d+(?:\.\d+)?|\d{1,3}(?:\.\d{3})*,\d{2}|\d+,\d{2})\s*(?P<iso2>[A-Z]{3}|[€£$])"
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

# Quantity & cancelled quantity
_QTY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:qty|quantity)\s*[:#]?\s*([1-9]\d{0,3})\b", re.IGNORECASE | re.ASCII),
    re.compile(r"\b([1-9]\d{0,3})\s+of\s*:", re.IGNORECASE | re.ASCII),
    re.compile(r"(?:^|\s)[x×]\s*([1-9]\d{0,3})(?:\s|$)", re.IGNORECASE | re.ASCII),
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
    r"\b(?:transaction\s*(?:id|#)|tx\s*(?:id|#)|reference\s*(?:id|#))\s*[:#]?\s*([A-Za-z0-9_-]{3,64})\b",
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

_PARTIAL_GIFT_CARD_PHRASES: tuple[str, ...] = (
    "gift card transactions",
    "gift card activity",
    "gift card balance",
    "does not include gift card",
    "gift card payments are shown",
    "view your gift card",
    "separate gift card",
    "rewards transactions are shown",
)

_VALID_TOTAL_BASES: frozenset[str] = frozenset(
    {"before_tenders", "remaining_due", "refund_total", "unknown"}
)


# ---------------------------------------------------------------------------
# Low-Level Extraction Helpers
# ---------------------------------------------------------------------------


def _norm_space(text: str) -> str:
    return _WS_RE.sub(" ", text).strip()


def _clean_allowlisted_text(raw: str, *, max_len: int = 300) -> str | None:
    cleaned = _norm_space(raw)
    if not cleaned:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        cleaned = "".join(ch for ch in cleaned if ord(ch) >= 0x20 and ord(ch) != 0x7F).strip()
    if not cleaned:
        return None
    if _UNMASKED_PAN_RE.search(cleaned) or _SENSITIVE_TOKEN_RE.search(cleaned):
        return None
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    return cleaned or None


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


def _parse_money(text: str) -> tuple[Decimal, str] | None:
    """Parse exact signed Decimal + ISO-4217 currency from text (never negative zero)."""
    norm = _norm_space(text)
    if not norm:
        return None
    # Prevent parsing digits from an unmasked PAN
    if _UNMASKED_PAN_RE.search(norm):
        return None
    m = _MONEY_RE.search(norm)
    if m is None:
        return None

    paren_neg = bool(m.group("paren_open") and m.group("paren_close"))
    sign_tok = m.group("sign1") or m.group("sign2") or m.group("sign3")
    is_neg = paren_neg or sign_tok in {"-", "−"}

    sym = m.group("sym")
    iso1 = m.group("iso1")
    iso2 = m.group("iso2")
    raw_num = m.group("num1") or m.group("num2") or m.group("num3")
    if raw_num is None:
        return None

    currency: str | None = None
    if sym:
        currency = _CURRENCY_SYMBOL_MAP.get(sym)
    elif iso1:
        currency = iso1
    elif iso2:
        currency = _CURRENCY_SYMBOL_MAP.get(iso2, iso2)

    if currency is None or currency not in ISO_4217_CURRENCIES:
        return None

    normalized_num = _normalize_number_str(raw_num)
    try:
        dec = Decimal(normalized_num)
    except InvalidOperation:
        return None
    if not dec.is_finite():
        return None
    if is_neg and dec != 0:
        dec = -dec
    if dec == 0 and dec.is_signed():
        dec = abs(dec)
    return dec, currency


def _has_explicit_sign(text: str) -> Literal["neg", "pos", "none"]:
    norm = _norm_space(text)
    m = _MONEY_RE.search(norm)
    if m is None:
        return "none"
    if m.group("paren_open") and m.group("paren_close"):
        return "neg"
    sign_tok = m.group("sign1") or m.group("sign2") or m.group("sign3")
    if sign_tok in {"-", "−"}:
        return "neg"
    if sign_tok == "+":
        return "pos"
    return "none"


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


def _extract_product_ids(container: Tag) -> tuple[ProductId, ...] | None:
    seen: list[str] = []
    for a in container.find_all("a", href=True):
        href = str(a.get("href", "")).strip()
        if not href:
            continue
        try:
            path = unquote(urlsplit(href).path or "")
        except ValueError:
            continue
        if not path:
            continue
        norm_path = path if path.startswith("/") else "/" + path
        m = _PRODUCT_PATH_RE.match(norm_path)
        if m:
            asin = m.group(1).upper()
            if _ASIN_RE.fullmatch(asin) and asin not in seen:
                seen.append(asin)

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
) -> TenderHint:
    kwargs: dict[str, object] = {"type": tender_type}
    if network is not None:
        kwargs["network"] = network
    if last4 is not None:
        kwargs["last4"] = last4
    return TenderHint.model_validate(kwargs)


def _make_planned_tender(
    tender_id: str,
    tender_type: str,
    amount: MoneyMagnitude | None,
    *,
    network: str | None = None,
    last4: str | None = None,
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
    return PlannedTender.model_validate(kwargs)


def _parse_tender_hint(text: str) -> TenderHint | None:
    """Extract a masked TenderHint (`type`, optional `network`, `last4`), rejecting raw PANs."""
    norm = _norm_space(text)
    if not norm:
        return None

    # Critical privacy rule: NEVER extract last4 from an unmasked full card PAN!
    has_unmasked_pan = _UNMASKED_PAN_RE.search(norm) is not None
    lower = norm.lower()

    if any(tok in lower for tok in ("gift card", "gift certificate", "gift balance")):
        return _make_tender_hint("gift_card")

    if any(tok in lower for tok in ("rewards points", "reward points", "shop with points")):
        return _make_tender_hint("rewards_points")

    if any(tok in lower for tok in ("checking account", "bank account", "checking", "ach")):
        last4 = None
        if not has_unmasked_pan:
            m4 = _MASKED_LAST4_RE.search(norm)
            if m4:
                last4 = m4.group("digits")
        return _make_tender_hint("bank_account", last4=last4)

    network: str | None = None
    for key, canonical in _CARD_NETWORKS:
        if re.search(rf"\b{re.escape(key)}\b", lower):
            network = canonical
            break

    last4 = None
    if not has_unmasked_pan:
        m4 = _MASKED_LAST4_RE.search(norm)
        if m4:
            last4 = m4.group("digits")

    if network is not None or last4 is not None or "credit card" in lower or "debit card" in lower:
        return _make_tender_hint("card", network=network, last4=last4)

    return None


def _normalize_order_status(raw: str | None, *, is_digital: bool = False) -> str:
    if not raw:
        return "fulfilled_digital" if is_digital else "unknown"
    lower = _norm_space(raw).lower()
    if not lower:
        return "fulfilled_digital" if is_digital else "unknown"

    if "partially cancelled" in lower or "partially canceled" in lower:
        return "partially_cancelled"
    if "replacement" in lower:
        return "replacement_issued"
    if "refunded" in lower or "refund issued" in lower or "return complete" in lower:
        return "refunded"
    if "return received" in lower or "returned" in lower:
        return "returned"
    if "return started" in lower:
        return "return_started"
    if "cancelled" in lower or "canceled" in lower:
        return "cancelled"
    if is_digital and any(tok in lower for tok in ("delivered", "completed", "fulfilled", "available")):
        return "fulfilled_digital"
    if "delivered" in lower:
        return "delivered"
    if "out for delivery" in lower:
        return "out_for_delivery"
    if "in transit" in lower or "shipped" in lower or "arriving" in lower:
        return "shipped"
    if any(tok in lower for tok in ("preparing for shipment", "not yet shipped", "ordered", "order placed", "placed", "pending")):
        return "ordered"
    return "unknown"


def _normalize_tx_status(raw: str | None) -> TransactionStatus:
    if not raw:
        return "unknown"
    lower = _norm_space(raw).lower()
    if any(tok in lower for tok in ("pending", "in progress", "processing", "authorized", "authorizing")):
        return "pending"
    if any(tok in lower for tok in ("completed", "complete", "posted", "settled", "charged", "refunded", "issued", "paid")):
        return "completed"
    if any(tok in lower for tok in ("failed", "declined", "rejected")):
        return "failed"
    if any(tok in lower for tok in ("cancelled", "canceled", "voided")):
        return "cancelled"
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


def _extract_merchant(soup: BeautifulSoup) -> Merchant | None:
    el = soup.select_one(
        ".merchant-name, [data-component='merchant'], [data-testid='merchant'], .seller-name"
    )
    if el is not None:
        raw = _norm_space(el.get_text(" ", strip=True))
        raw = re.sub(r"^(?:sold\s+by|supplied\s+by|merchant)\s*:\s*", "", raw, flags=re.IGNORECASE).strip()
        cleaned = _clean_allowlisted_text(raw, max_len=120)
        if cleaned:
            return Merchant(name=cleaned)

    for tag in soup.find_all(["span", "div", "p", "td", "dd", "li"]):
        if tag.find(["div", "table", "ul", "ol"]) is not None:
            continue
        text = _norm_space(tag.get_text(" ", strip=True))
        m = re.match(r"^(?:sold\s+by|supplied\s+by)\s*:\s*(.+)$", text, re.IGNORECASE)
        if m:
            candidate = m.group(1).strip()
            # Avoid picking up trailing buttons/links text if separated by pipe
            candidate = candidate.split("|", 1)[0].strip()
            cleaned = _clean_allowlisted_text(candidate, max_len=120)
            if cleaned:
                return Merchant(name=cleaned)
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
    for tag in soup.find_all(["h1", "h2", "span", "div", "p", "td", "dd", "li", "b", "strong"]):
        if tag.find(["table", "section", "article"]) is not None:
            continue
        txt = _norm_space(tag.get_text(" ", strip=True))
        if re.search(r"order\s*(?:#|number|id)?", txt, re.IGNORECASE):
            ids = _extract_order_ids(txt)
            if ids:
                return ids[0]

    # 3. Any order ID in page text (only if unambiguous single order ID)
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

    for tag in container.find_all(["span", "div", "p", "td", "dd", "li"]):
        if tag.find(["table", "section", "article"]) is not None:
            continue
        txt = _norm_space(tag.get_text(" ", strip=True))
        if re.search(r"(?:order\s+placed|ordered\s+on|placed\s+on|order\s+date)", txt, re.IGNORECASE):
            dt = _parse_date(txt)
            if dt is not None:
                return dt
            # Check next sibling (e.g., <th>Order Placed</th><td>January 10, 2026</td>)
            nxt = tag.find_next_sibling(["td", "dd", "span", "div"])
            if nxt is not None:
                dt = _parse_date(nxt.get_text(" ", strip=True))
                if dt is not None:
                    return dt
    return None


def _extract_item_line(
    item_el: Tag,
    *,
    line_id: str,
    default_qty: int | None,
    source_label: str | None,
    view: str,
) -> OrderLine | None:
    """Extract a single OrderLine from an item DOM container."""
    title_el = item_el.select_one(
        ".item-title, .product-title, .yohtmlc-product-title, [data-component='item-title'], "
        "a[href*='/dp/'], a[href*='/gp/product/']"
    )
    title_raw = title_el.get_text(" ", strip=True) if title_el is not None else ""
    title = _clean_allowlisted_text(title_raw)
    product_ids = _extract_product_ids(item_el)

    if title is None and product_ids is None:
        return None

    # Quantity
    qty: int | None = None
    qty_attr = item_el.get("data-qty") or item_el.get("data-quantity")
    if isinstance(qty_attr, str) and qty_attr.strip().isdigit():
        parsed_q = int(qty_attr.strip())
        if parsed_q >= 1:
            qty = parsed_q
    if qty is None:
        qty_el = item_el.select_one(".item-qty, .qty, .quantity, [data-component='item-qty']")
        if qty_el is not None:
            q_txt = _norm_space(qty_el.get_text(" ", strip=True))
            if q_txt.isdigit() and int(q_txt) >= 1:
                qty = int(q_txt)
            else:
                for pat in _QTY_PATTERNS:
                    qm = pat.search(q_txt)
                    if qm:
                        qty = int(qm.group(1))
                        break
    if qty is None:
        item_text = _norm_space(item_el.get_text(" ", strip=True))
        for pat in _QTY_PATTERNS:
            qm = pat.search(item_text)
            if qm:
                qty = int(qm.group(1))
                break
    if qty is None:
        qty = default_qty

    # Cancelled quantity
    cancelled_qty: int | None = None
    c_attr = item_el.get("data-cancelled-qty") or item_el.get("data-canceled-qty")
    if isinstance(c_attr, str) and c_attr.strip().isdigit():
        cancelled_qty = int(c_attr.strip())
    if cancelled_qty is None:
        c_el = item_el.select_one(".cancelled-qty, .canceled-qty, [data-component='cancelled-qty']")
        if c_el is not None:
            c_txt = _norm_space(c_el.get_text(" ", strip=True))
            if c_txt.isdigit():
                cancelled_qty = int(c_txt)
            else:
                for pat in _CANCELLED_QTY_PATTERNS:
                    cm = pat.search(c_txt)
                    if cm:
                        cancelled_qty = int(cm.group(1))
                        break
    if cancelled_qty is None:
        item_text = _norm_space(item_el.get_text(" ", strip=True))
        for pat in _CANCELLED_QTY_PATTERNS:
            cm = pat.search(item_text)
            if cm:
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
            unit_price = MoneyMagnitude(amount=parsed_money[0], currency=parsed_money[1])

    ext_el = item_el.select_one(
        ".extended-price, .line-total, [data-component='extended-price'], td.line-total"
    )
    if ext_el is not None:
        parsed_ext = _parse_money(ext_el.get_text(" ", strip=True))
        if parsed_ext is not None and parsed_ext[0] >= 0:
            extended_price = MoneyMagnitude(amount=parsed_ext[0], currency=parsed_ext[1])

    try:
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
        return OrderLine.model_validate(kwargs)
    except ValidationError as exc:
        raise HtmlParseError(
            "invalid_order_line",
            f"Order line failed contract validation: {format_model_validation_error(exc)}",
            source_label=source_label,
            view=view,
        ) from None


def _extract_summary_rows(container: Tag) -> list[tuple[str, Decimal, str, str | None]]:
    """Extract (label, signed_decimal, currency, explicit_basis_or_None) from summary containers."""
    rows: list[tuple[str, Decimal, str, str | None]] = []
    seen_elements: set[int] = set()

    summary_containers = container.select(
        "#od-subtotals, .order-summary, .od-order-summary, table.order-summary, "
        "[data-component='order-summary'], .invoice-totals, .summary-totals"
    )
    for sc in summary_containers:
        row_els = sc.select("tr, .summary-row, .od-line-item-row, li")
        for row_el in row_els:
            if id(row_el) in seen_elements:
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

            # Prefer explicit label/value cells or spans
            label_el = row_el.select_one(".summary-label, .label, th, td:first-child, span:first-child")
            value_el = row_el.select_one(".summary-value, .value, .amount, td:last-child, span:last-child")

            if row_el.name == "tr":
                cells = row_el.find_all(["th", "td"], recursive=False)
                if len(cells) >= 2:
                    label_text = _norm_space(cells[0].get_text(" ", strip=True)).rstrip(":")
                    amount_text = _norm_space(cells[-1].get_text(" ", strip=True))
            elif label_el is not None and value_el is not None and label_el is not value_el:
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
            parsed = _parse_money(amount_text)
            if parsed is None:
                continue
            rows.append((label_text, parsed[0], parsed[1], explicit_basis))

    return rows


def _extract_payment_section_tenders(container: Tag) -> list[tuple[TenderHint, MoneyMagnitude | None]]:
    """Extract planned tenders from payment-method sections on order details / printable invoices."""
    results: list[tuple[TenderHint, MoneyMagnitude | None]] = []
    payment_containers = container.select(
        "#paymentMethod, .payment-method, .payment-methods, .payment-info, "
        "[data-component='payment-method'], [data-component='planned-tenders'], .pmts-instrument"
    )
    if not payment_containers:
        return results

    seen_keys: set[tuple[str, str | None, str | None]] = set()
    for pc in payment_containers:
        entries = pc.select(".planned-tender, .tender-row, .payment-row, li, tr, p, div.method")
        if not entries:
            entries = [pc]
        for entry in entries:
            # Skip wrapper divs that contain child tender entries
            if entry is not pc and entry.select_one(".planned-tender, .tender-row, .payment-row, li, tr"):
                continue
            text = _norm_space(entry.get_text(" ", strip=True))
            if not text:
                continue
            hint = _parse_tender_hint(text)
            if hint is None:
                continue
            money = _parse_money(text)
            mag = (
                MoneyMagnitude(amount=abs(money[0]), currency=money[1])
                if money is not None
                else None
            )
            key = (hint.type, hint.network, hint.last4)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            results.append((hint, mag))

    return results


def _classify_summary_and_tenders(
    summary_rows: list[tuple[str, Decimal, str, str | None]],
    payment_tenders: list[tuple[TenderHint, MoneyMagnitude | None]],
    *,
    is_subscribe_and_save: bool,
    extra_group_totals: list[OrderTotal],
) -> tuple[
    tuple[OrderAdjustment, ...] | None,
    tuple[PlannedTender, ...] | None,
    tuple[OrderTotal, ...] | None,
    bool,
    bool,
]:
    """Classify order summary rows & payment tenders into adjustments, planned_tenders, and totals.

    Returns (adjustments, planned_tenders, totals, has_summary_section, all_tenders_have_amounts).
    """
    if not summary_rows and not payment_tenders and not extra_group_totals:
        return None, None, None, False, False

    adjustments: list[OrderAdjustment] = []
    planned_tenders: list[PlannedTender] = []
    tender_keys: dict[tuple[str, str | None, str | None], int] = {}
    applied_deduction_tender_ids: list[str] = []
    raw_totals: list[tuple[str, Decimal, str, str | None]] = []

    def _add_or_update_tender(
        hint: TenderHint,
        amount: MoneyMagnitude | None,
        *,
        is_deducted: bool = False,
    ) -> str:
        key = (hint.type, hint.network, hint.last4)
        if key in tender_keys:
            idx = tender_keys[key]
            existing = planned_tenders[idx]
            if existing.amount is None and amount is not None:
                updated = _make_planned_tender(
                    existing.id,
                    existing.type,
                    amount,
                    network=existing.network,
                    last4=existing.last4,
                )
                planned_tenders[idx] = updated
            tid = existing.id
        else:
            if hint.type == "gift_card" and not any(t.id == "pt_gift" for t in planned_tenders):
                tid = "pt_gift"
            elif hint.type == "rewards_points" and not any(t.id == "pt_rewards" for t in planned_tenders):
                tid = "pt_rewards"
            elif hint.type == "card" and not any(t.id == "pt_card" for t in planned_tenders):
                tid = "pt_card"
            else:
                tid = f"pt{len(planned_tenders) + 1}"
            planned_tenders.append(
                _make_planned_tender(
                    tid,
                    hint.type,
                    amount,
                    network=hint.network,
                    last4=hint.last4,
                )
            )
            tender_keys[key] = len(planned_tenders) - 1
        if is_deducted and tid not in applied_deduction_tender_ids:
            applied_deduction_tender_ids.append(tid)
        return tid

    subtotal_amount: Decimal | None = None
    adjustments_sum = Decimal("0")
    deducted_tenders_sum = Decimal("0")
    explicit_gross_total: Decimal | None = None

    for label, dec, cur, explicit_basis in summary_rows:
        low = label.lower()

        # 1. Applied funding tenders in summary (Gift Card / Rewards Points) -> planned_tenders (NOT adjustments!)
        if any(tok in low for tok in ("gift card", "gift certificate")):
            mag = MoneyMagnitude(amount=abs(dec), currency=cur)
            _add_or_update_tender(TenderHint(type="gift_card"), mag, is_deducted=True)
            deducted_tenders_sum += abs(dec)
            continue

        if any(tok in low for tok in ("rewards points", "reward points", "shop with points")):
            mag = MoneyMagnitude(amount=abs(dec), currency=cur)
            _add_or_update_tender(TenderHint(type="rewards_points"), mag, is_deducted=True)
            deducted_tenders_sum += abs(dec)
            continue

        # 2. Adjustments
        if "subscribe & save" in low or "subscribe and save" in low:
            adjustments.append(
                OrderAdjustment(type="subscribe_and_save_discount", amount=MoneyAdjustment(amount=dec, currency=cur))
            )
            adjustments_sum += dec
            continue
        if "free shipping" in low:
            adjustments.append(
                OrderAdjustment(type="free_shipping", amount=MoneyAdjustment(amount=dec, currency=cur))
            )
            adjustments_sum += dec
            continue
        if "shipping" in low:
            adjustments.append(
                OrderAdjustment(type="shipping", amount=MoneyAdjustment(amount=dec, currency=cur))
            )
            adjustments_sum += dec
            continue
        if "tax" in low and "before tax" not in low:
            adjustments.append(
                OrderAdjustment(type="tax", amount=MoneyAdjustment(amount=dec, currency=cur))
            )
            adjustments_sum += dec
            continue
        if any(tok in low for tok in ("promotion", "promo", "coupon", "discount", "lightning deal")):
            adj_type = "coupon" if "coupon" in low else ("promotion" if "promo" in low else "discount")
            adjustments.append(
                OrderAdjustment(type=adj_type, amount=MoneyAdjustment(amount=dec, currency=cur))
            )
            adjustments_sum += dec
            continue

        # 3. Totals
        if dec < 0:
            # Negative unlabeled adjustment
            continue
        if any(tok in low for tok in ("subtotal", "item(s) subtotal", "items subtotal")):
            subtotal_amount = dec
        if any(tok in low for tok in ("gross total", "total before gift")):
            explicit_gross_total = dec
        raw_totals.append((label, dec, cur, explicit_basis))

    # Add payment-section tenders after summary deductions so gift_card/rewards appear first cleanly
    for hint, mag in payment_tenders:
        _add_or_update_tender(hint, mag, is_deducted=False)

    # Resolve totals with accurate basis semantics
    totals: list[OrderTotal] = list(extra_group_totals)
    for label, dec, cur, explicit_basis in raw_totals:
        low = label.lower()
        clean_label = _clean_allowlisted_text(label, max_len=100) or "Total"
        applied_ids: tuple[str, ...] | None = None
        basis: TotalBasis

        if explicit_basis is not None:
            basis = explicit_basis  # type: ignore[assignment]
            if basis == "remaining_due" and applied_deduction_tender_ids:
                applied_ids = tuple(applied_deduction_tender_ids)
        elif any(tok in low for tok in ("refund total", "total refund", "refund issued")):
            basis = "refund_total"
        elif any(tok in low for tok in ("remaining balance", "remaining due", "balance due", "amount due", "remaining total")):
            basis = "remaining_due"
            if applied_deduction_tender_ids:
                applied_ids = tuple(applied_deduction_tender_ids)
        elif any(tok in low for tok in ("subtotal", "total before tax", "gross total", "total before gift")):
            basis = "before_tenders"
        elif any(tok in low for tok in ("grand total", "order total", "total")):
            if applied_deduction_tender_ids:
                expected_gross = (
                    explicit_gross_total
                    if explicit_gross_total is not None
                    else (subtotal_amount + adjustments_sum if subtotal_amount is not None else None)
                )
                if expected_gross is not None and dec == expected_gross - deducted_tenders_sum:
                    basis = "remaining_due"
                    applied_ids = tuple(applied_deduction_tender_ids)
                elif expected_gross is not None and dec == expected_gross:
                    basis = "before_tenders"
                else:
                    basis = "unknown"
            elif is_subscribe_and_save:
                basis = "unknown"
            elif subtotal_amount is not None or adjustments:
                basis = "before_tenders"
            else:
                basis = "unknown"
        else:
            basis = "unknown"

        tot_kwargs: dict[str, object] = {
            "label": clean_label,
            "value": MoneyMagnitude(amount=dec, currency=cur),
            "scope": "order",
            "basis": basis,
        }
        if basis == "remaining_due":
            tot_kwargs["applied_tender_ids"] = applied_ids
        totals.append(OrderTotal.model_validate(tot_kwargs))

    has_summary = bool(summary_rows)
    out_adjustments = tuple(adjustments) if has_summary else None
    out_tenders = tuple(planned_tenders) if planned_tenders else None
    out_totals = tuple(totals) if totals else None
    all_tenders_priced = bool(planned_tenders) and all(t.amount is not None for t in planned_tenders)
    return out_adjustments, out_tenders, out_totals, has_summary, all_tenders_priced


def _infer_currency(
    lines: tuple[OrderLine, ...] | None,
    adjustments: tuple[OrderAdjustment, ...] | None,
    planned_tenders: tuple[PlannedTender, ...] | None,
    totals: tuple[OrderTotal, ...] | None,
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
    return "USD"


# ---------------------------------------------------------------------------
# View-Specific Extractors
# ---------------------------------------------------------------------------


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
    merchant = _extract_merchant(soup)
    has_return_link = _has_return_or_refund_status_link(soup)

    body_lower = _norm_space(soup.get_text(" ", strip=True)).lower()
    is_subscribe_and_save = (
        "subscribe & save" in body_lower
        or "subscribe and save" in body_lower
        or soup.select_one(".subscribe-and-save, [data-subscribe-and-save='true']") is not None
    )

    lines: list[OrderLine] = []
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
                    default_qty=1,
                    source_label=source_label,
                    view=view,
                )
                if line is not None:
                    lines.append(line)
                    dg_lines.append(DeliveryGroupLine(line_id=line_id, quantity=line.quantity))

            # Optional delivery-group-scoped total ("Total for This Shipment")
            sh_total_el = sh_el.select_one(".shipment-total, [data-component='shipment-total']")
            if sh_total_el is not None:
                m_tot = _parse_money(sh_total_el.get_text(" ", strip=True))
                if m_tot is not None and m_tot[0] >= 0:
                    group_totals.append(
                        OrderTotal(
                            label="Total for This Shipment",
                            value=MoneyMagnitude(amount=m_tot[0], currency=m_tot[1]),
                            scope="delivery_group",
                            delivery_group_id=dg_id,
                            basis="before_tenders",
                        )
                    )

            delivery_groups.append(
                DeliveryGroup(
                    id=dg_id,
                    status=dg_status,
                    lines=tuple(dg_lines) if dg_lines else None,
                )
            )
    else:
        item_els = soup.select(
            ".item-row, .order-item, [data-component='order-item'], "
            "table.items tbody tr, table.items-ordered tbody tr, li.order-item"
        )
        for item_el in item_els:
            # Skip header rows in tables
            if item_el.name == "tr" and item_el.find("th") is not None and item_el.find("td") is None:
                continue
            line_id = f"l{len(lines) + 1}"
            line = _extract_item_line(
                item_el,
                line_id=line_id,
                default_qty=1,
                source_label=source_label,
                view=view,
            )
            if line is not None:
                lines.append(line)

    summary_rows = _extract_summary_rows(soup)
    payment_tenders = _extract_payment_section_tenders(soup)
    adjustments, planned_tenders, totals, has_summary, all_tenders_priced = (
        _classify_summary_and_tenders(
            summary_rows,
            payment_tenders,
            is_subscribe_and_save=is_subscribe_and_save,
            extra_group_totals=group_totals,
        )
    )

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
        dg_cov = CoverageEntry(
            state="complete",
            scope=order_id,
            view=view,
            observed_at=observed_at,
        )
    elif delivery_groups:
        out_delivery_groups = tuple(delivery_groups)
        dg_cov = CoverageEntry(
            state="complete",
            scope=order_id,
            view=view,
            observed_at=observed_at,
        )
    else:
        out_delivery_groups = None
        dg_cov = CoverageEntry(state="unknown")

    # Determine order status
    status_el = soup.select_one(
        ".order-status, [data-component='order-status'], [data-testid='order-status']"
    )
    if status_el is not None:
        status = _normalize_order_status(status_el.get_text(" ", strip=True), is_digital=is_digital)
    else:
        status = "unknown"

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
        elif "replacement issued" in body_lower or "replacement ordered" in body_lower:
            status = "replacement_issued"
        elif totals and any(t.basis == "refund_total" for t in totals):
            status = "refunded"
        elif is_digital:
            status = "fulfilled_digital"
        elif shipment_statuses:
            non_unknown = [s for s in shipment_statuses if s != "unknown"]
            status = non_unknown[0] if non_unknown else ("unknown" if view == "printable_invoice" else "ordered")
        else:
            status = "unknown" if view == "printable_invoice" else "ordered"

    lines_cov = (
        CoverageEntry(state="complete", scope=order_id, view=view, observed_at=observed_at)
        if out_lines is not None
        else CoverageEntry(state="unknown")
    )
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
        CoverageEntry(state="complete", scope=order_id, view=view, observed_at=observed_at)
        if has_summary
        else CoverageEntry(state="unknown")
    )
    totals_cov = (
        CoverageEntry(state="complete", scope=order_id, view=view, observed_at=observed_at)
        if totals is not None
        else CoverageEntry(state="unknown")
    )

    coverage = OrderCoverage(
        lines=lines_cov,
        payments=CoverageEntry(state="unknown"),
        planned_tenders=tenders_cov,
        delivery_groups=dg_cov,
        adjustments=adj_cov,
        totals=totals_cov,
    )

    currency = _infer_currency(out_lines, adjustments, planned_tenders, totals)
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
        # Check direct `.order` containers inside `#ordersContainer` / `.order-history`
        cards = soup.select("#ordersContainer .order, .order-history .order, .orders-list .order")

    if not cards:
        body_lower = _norm_space(soup.get_text(" ", strip=True)).lower()
        if any(
            phrase in body_lower
            for phrase in ("0 orders", "no orders found", "have not placed any orders", "no orders placed")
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
        oid_el = card.select_one(".order-id, [data-order-id], [data-component='order-id']")
        order_id: str | None = None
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

        # Displayed total on order history always has basis="unknown" (funding deductions not shown)
        total_el = card.select_one(".order-total, [data-component='order-total']")
        totals: tuple[OrderTotal, ...] | None = None
        if total_el is not None:
            m_tot = _parse_money(total_el.get_text(" ", strip=True))
            if m_tot is not None and m_tot[0] >= 0:
                totals = (
                    OrderTotal(
                        label="Order Total",
                        value=MoneyMagnitude(amount=m_tot[0], currency=m_tot[1]),
                        scope="order",
                        basis="unknown",
                    ),
                )
        else:
            for tag in card.find_all(["span", "div", "td", "dd", "p"]):
                txt = _norm_space(tag.get_text(" ", strip=True))
                if re.match(r"^(?:order\s+)?total\b", txt, re.IGNORECASE):
                    m_tot = _parse_money(txt)
                    if m_tot is not None and m_tot[0] >= 0:
                        totals = (
                            OrderTotal(
                                label="Order Total",
                                value=MoneyMagnitude(amount=m_tot[0], currency=m_tot[1]),
                                scope="order",
                                basis="unknown",
                            ),
                        )
                        break

        # Item titles & ASIN links
        item_els = card.select(".item-row, .order-item, [data-component='order-item'], li.order-item")
        lines: list[OrderLine] = []
        if item_els:
            for item_el in item_els:
                line = _extract_item_line(
                    item_el,
                    line_id=f"l{len(lines) + 1}",
                    default_qty=None,
                    source_label=source_label,
                    view=view,
                )
                if line is not None:
                    lines.append(line)
        else:
            # Fallback to explicit product links inside the card (deduplicate image+title link pairs)
            fallback_by_asin: dict[str, tuple[str | None, tuple[ProductId, ...] | None]] = {}
            fallback_order: list[str] = []
            for a in card.select("a[href*='/dp/'], a[href*='/gp/product/']"):
                title = _clean_allowlisted_text(a.get_text(" ", strip=True))
                pids = _extract_product_ids(a.parent if isinstance(a.parent, Tag) else card)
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
                lines.append(
                    OrderLine(
                        id=f"l{len(lines) + 1}",
                        title=t_val,
                        quantity=None,
                        product_ids=p_val,
                    )
                )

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
        coverage = OrderCoverage(
            lines=lines_cov,
            payments=CoverageEntry(state="unknown"),
            planned_tenders=CoverageEntry(state="unknown"),
            delivery_groups=CoverageEntry(state="unknown"),
            adjustments=CoverageEntry(state="unknown"),
            totals=totals_cov,
        )
        currency = _infer_currency(out_lines, None, None, totals)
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
                merchant=_extract_merchant(card),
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
    merchant = _extract_merchant(soup)
    if merchant is None:
        if "whole foods" in body_lower:
            merchant = Merchant(name="Whole Foods Market")
        elif "amazon fresh" in body_lower:
            merchant = Merchant(name="Amazon Fresh")

    status_el = soup.select_one(".order-status, .delivery-status, [data-component='order-status']")
    status = _normalize_order_status(status_el.get_text(" ", strip=True) if status_el is not None else None)

    # Optionally capture a displayed headline total with basis="unknown", never inventing lines/charges
    totals: tuple[OrderTotal, ...] | None = None
    total_el = soup.select_one(".order-total, .grocery-total, [data-component='order-total']")
    if total_el is not None:
        m_tot = _parse_money(total_el.get_text(" ", strip=True))
        if m_tot is not None and m_tot[0] >= 0:
            totals = (
                OrderTotal(
                    label="Order Total",
                    value=MoneyMagnitude(amount=m_tot[0], currency=m_tot[1]),
                    scope="order",
                    basis="unknown",
                ),
            )

    coverage = OrderCoverage(
        lines=CoverageEntry(state="unknown"),
        payments=CoverageEntry(state="unknown"),
        planned_tenders=CoverageEntry(state="unknown"),
        delivery_groups=CoverageEntry(state="unknown"),
        adjustments=CoverageEntry(state="unknown"),
        totals=(
            CoverageEntry(state="partial", scope=order_id, view=view, observed_at=observed_at)
            if totals is not None
            else CoverageEntry(state="unknown")
        ),
    )
    currency = _infer_currency(None, None, None, totals)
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


def _extract_row_order_links(
    row_el: Tag,
    *,
    fallback_order_ids: tuple[str, ...],
) -> tuple[ParsedOrderLink, ...]:
    """Extract confirmed order links (with explicit per-order amounts ONLY when explicitly shown)."""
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
            continue
        amt_mag: MoneyMagnitude | None = None
        # Only capture per-order amount when this link element carries a single order ID and an explicit amount
        if len(ids) == 1:
            attr_amt = lel.get("data-amount")
            if isinstance(attr_amt, str):
                parsed_amt = _parse_money(attr_amt)
            else:
                # Remove the order ID and unwrap prose parentheses like "111-... ($12.00)"
                remainder = _ORDER_ID_RE.sub("", txt).strip()
                if remainder.startswith("(") and remainder.endswith(")"):
                    remainder = remainder[1:-1].strip()
                parsed_amt = _parse_money(remainder)
            if parsed_amt is not None and parsed_amt[0] >= 0:
                amt_mag = MoneyMagnitude(amount=parsed_amt[0], currency=parsed_amt[1])
        for oid in ids:
            if oid not in links_by_id or (links_by_id[oid] is None and amt_mag is not None):
                links_by_id[oid] = amt_mag

    # Also capture any order IDs appearing elsewhere in the row (text or strictly allowlisted 3-7-7 href IDs)
    for oid in _extract_order_ids(row_el.get_text(" ", strip=True)):
        if oid not in links_by_id:
            links_by_id[oid] = None
    for a in row_el.find_all("a", href=True):
        href_str = str(a.get("href", ""))
        for oid in _extract_order_ids(href_str):
            if oid not in links_by_id:
                links_by_id[oid] = None

    if not links_by_id and len(fallback_order_ids) == 1:
        links_by_id[fallback_order_ids[0]] = None

    return tuple(ParsedOrderLink(order_id=oid, amount=amt) for oid, amt in links_by_id.items())


def _parse_related_transactions(
    soup: BeautifulSoup,
    *,
    observed_at: str,
    source_label: str | None,
) -> ParsedPage:
    """Parse a `related_transactions` page into signed charge/refund rows and payment coverage."""
    view: PageView = "related_transactions"
    body_lower = _norm_space(soup.get_text(" ", strip=True)).lower()
    partial_gift_card_coverage = (
        any(phrase in body_lower for phrase in _PARTIAL_GIFT_CARD_PHRASES)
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

    row_els = soup.select(
        ".transaction-row, tr.transaction-row, .apx-transactions-line-item-component-container, "
        "[data-component='transaction-row']"
    )
    if not row_els:
        row_els = [
            tr
            for tr in soup.select("table.transactions tbody tr, #transactions-table tbody tr")
            if tr.find("td") is not None
        ]

    if not row_els:
        if any(
            phrase in body_lower
            for phrase in ("no transactions", "0 transactions", "no payment transactions", "no credit card transactions")
        ):
            return ParsedPage(
                view=view,
                observed_at=observed_at,
                source_label=source_label,
                transactions=(),
                payments_partial_coverage=partial_gift_card_coverage,
                payments_covered_order_ids=frozenset(header_order_ids),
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

        # Signed amount
        amt_el = row_el.select_one(".tx-amount, .transaction-amount, td.amount, [data-component='tx-amount']")
        amt_text = amt_el.get_text(" ", strip=True) if amt_el is not None else ""
        if not amt_text:
            attr_amt = row_el.get("data-amount")
            amt_text = str(attr_amt) if isinstance(attr_amt, str) else ""
        if not amt_text:
            # Scan row cells for a money string (excluding order-link allocation spans)
            for cell in row_el.find_all(["td", "span", "div"], recursive=False):
                if "order-link" in " ".join(cell.get("class", [])):
                    continue
                c_txt = _norm_space(cell.get_text(" ", strip=True))
                if _parse_money(c_txt) is not None:
                    amt_text = c_txt
                    break

        parsed_money = _parse_money(amt_text)
        if parsed_money is None:
            raise HtmlParseError(
                "layout_drift",
                "Transaction row is missing a valid monetary amount.",
                source_label=source_label,
                view=view,
            ) from None

        dec_amt, currency = parsed_money
        explicit_sign = _has_explicit_sign(amt_text)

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
                dec_amt = -abs(dec_amt)
            elif kind_hint in {"refund", "credit"}:
                dec_amt = abs(dec_amt)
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
        tender = _parse_tender_hint(tender_text)

        # Optional transaction source_id
        tx_source_id: str | None = None
        attr_txid = row_el.get("data-transaction-id") or row_el.get("data-tx-id")
        if isinstance(attr_txid, str) and attr_txid.strip():
            tx_source_id = _clean_allowlisted_text(attr_txid, max_len=80)
        if tx_source_id is None:
            txid_el = row_el.select_one(".tx-id, [data-component='tx-id']")
            if txid_el is not None:
                raw_txid = re.sub(
                    r"^(?:transaction\s*(?:id|#)|tx\s*(?:id|#))\s*[:#]?\s*",
                    "",
                    _norm_space(txid_el.get_text(" ", strip=True)),
                    flags=re.IGNORECASE,
                )
                tx_source_id = _clean_allowlisted_text(raw_txid, max_len=80)
        if tx_source_id is None:
            m_txid = _TX_SOURCE_ID_RE.search(_norm_space(row_el.get_text(" ", strip=True)))
            if m_txid:
                tx_source_id = _clean_allowlisted_text(m_txid.group(1), max_len=80)

        order_links = _extract_row_order_links(
            row_el,
            fallback_order_ids=tuple(header_order_ids),
        )
        for ol in order_links:
            covered_order_ids.add(ol.order_id)

        if dec_amt < 0:
            rows.append(
                ParsedTransactionRow(
                    kind="charge",
                    status=status,
                    date=tx_date,
                    amount=MoneyDebit(amount=dec_amt, currency=currency),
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
                    amount=MoneyCredit(amount=dec_amt, currency=currency),
                    tender=tender,
                    order_links=order_links,
                    observed_at=observed_at,
                    source_id=tx_source_id,
                    view=view,
                    row_index=row_idx,
                )
            )

    return ParsedPage(
        view=view,
        observed_at=observed_at,
        source_label=source_label,
        transactions=tuple(rows),
        payments_partial_coverage=partial_gift_card_coverage,
        payments_covered_order_ids=frozenset(covered_order_ids),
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
