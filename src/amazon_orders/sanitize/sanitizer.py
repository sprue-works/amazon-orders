"""Default-deny (keep-only) offline HTML sanitizer for owner-provided Amazon pages.

Architecture:
- Pure Python with BeautifulSoup4 (`html.parser`); zero dependency on Cyclopts
  and zero network, browser, or Amazon account access.
- Default-deny: EVERY text node and EVERY attribute value is dropped or replaced
  with a typed placeholder unless an explicit allowlist rule keeps it. An
  unrecognized Amazon layout loses text data rather than leaking it.
- Structure preserved for downstream HTML extraction (#7): element tags, nesting,
  order, conservative `class`/`id` selector tokens, closed structural attributes
  (`role`, `colspan`, `rowspan`, `scope`, `dir`, `lang`, `type`), and normalized
  structural `href` paths (`/dp/<SYNTHETIC_ASIN>`, `/gp/product/<SYNTHETIC_ASIN>`,
  or fixed known Amazon view paths; everything else becomes `#`).
- Text kept only when the ENTIRE normalized text node matches:
  1. An exact entry in the fixed Amazon UI label vocabulary (canonicalized), OR
  2. A strict full-node typed grammar: currency amount (kept as-is), calendar
     date (kept as-is), explicit quantity (`Qty: N`, `N of:`, etc.), masked card
     hint reduced to `<Network> ending in <SYNTHETIC_LAST4>`, synthetic order ID,
     or synthetic ASIN, OR
  3. An exact `<VOCAB_LABEL>[: ] <TYPED_VALUE>` pair.
  Everything else in a text node becomes `[TEXT]`.
- Output filenames carry nothing from input filenames (`page-001.html`, ...).
- Independent fail-closed audit re-parses serialized HTML from scratch and
  asserts the full allowlist invariant (plus optional `--redact-term` checks)
  before writing any file.
"""

from __future__ import annotations

import codecs
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
from typing import Any
from urllib.parse import unquote, urlsplit

from bs4 import (
    BeautifulSoup,
    CData,
    Comment,
    Declaration,
    Doctype,
    NavigableString,
    ProcessingInstruction,
    Tag,
)

# ---------------------------------------------------------------------------
# Closed Allowlists & Strict Grammars
# ---------------------------------------------------------------------------

_STRIP_TAGS: frozenset[str] = frozenset(
    {
        "script",
        "style",
        "iframe",
        "frame",
        "frameset",
        "object",
        "embed",
        "applet",
        "base",
        "link",
        "noscript",
        "template",
        "meta",
        "svg",
        "math",
        "canvas",
        "audio",
        "video",
        "source",
        "track",
        "portal",
        "param",
        "xmp",
        "listing",
        "plaintext",
        "noembed",
        "noframes",
    }
)

_SAFE_TAG_NAME_RE = re.compile(r"\A[a-z][a-z0-9-]{0,31}\Z", re.ASCII)

# Closed allowlist of HTML attribute names permitted in sanitized output.
# All other attributes (title, aria-label, alt, value, data-*, src, srcset,
# action, formaction, name, style, on*, etc.) are removed unconditionally.
_ALLOWED_ATTRS: frozenset[str] = frozenset(
    {
        "id",
        "class",
        "href",
        "role",
        "colspan",
        "rowspan",
        "scope",
        "dir",
        "lang",
        "type",
    }
)

_ALLOWED_ROLES: frozenset[str] = frozenset(
    {
        "alert",
        "article",
        "banner",
        "button",
        "cell",
        "columnheader",
        "contentinfo",
        "dialog",
        "grid",
        "gridcell",
        "group",
        "heading",
        "link",
        "list",
        "listitem",
        "main",
        "navigation",
        "none",
        "presentation",
        "region",
        "row",
        "rowgroup",
        "rowheader",
        "section",
        "status",
        "tab",
        "table",
        "tablist",
        "tabpanel",
    }
)
_ALLOWED_SCOPES: frozenset[str] = frozenset({"col", "row", "colgroup", "rowgroup"})
_ALLOWED_DIRS: frozenset[str] = frozenset({"ltr", "rtl", "auto"})
_ALLOWED_LANG_RE = re.compile(r"\A[a-z]{2}(?:-[a-z]{2})?\Z", re.ASCII)
_ALLOWED_SPAN_INT_RE = re.compile(r"\A[1-9]\d?\Z", re.ASCII)
_ALLOWED_TYPE_BY_TAG: dict[str, frozenset[str]] = {
    "button": frozenset({"button", "submit", "reset"}),
    "input": frozenset({"text", "checkbox", "radio", "search", "number", "button", "submit", "reset"}),
    "ol": frozenset({"1", "a", "A", "i", "I"}),
}

# Closed set of known Amazon structural paths kept on <a href="..."> (no query strings/fragments)
_ALLOWED_HREF_PATHS: frozenset[str] = frozenset(
    {
        "/gp/your-account/order-details",
        "/your-orders/order-details",
        "/your-orders/orders",
        "/gp/css/order-history",
        "/gp/css/summary/print.html",
        "/cpe/yourpayments/transactions",
        "/spr/returns",
        "/spr/returns/status",
        "/spr/returns/cart",
        "/gp/help/seller/at-a-glance.html",
        "/gp/aag/main",
        "/gp/buyagain",
        "/progress-tracker/package",
    }
)

_AMAZON_HOST_RE = re.compile(r"(?:^|\.)amazon\.[a-z.]{2,}$", re.IGNORECASE)
_PRODUCT_URL_PATH_RE = re.compile(
    r"\A(?:/[^/?#]+)*/(dp|gp/product|gp/aw/d|exec/obidos/ASIN|o/ASIN|product-reviews)/([A-Za-z0-9]{10})(?:/.*)?\Z",
    re.IGNORECASE,
)
_REF_SEGMENT_RE = re.compile(r"/ref=[^/?#]*", re.IGNORECASE)

# Synthetic identifier shapes
_RAW_ORDER_ID_RE = re.compile(r"\A((?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7})\Z")
_SYNTHETIC_ORDER_ID_RE = re.compile(r"\A(?:111|[A-Z]01)-(\d{7})-\1\Z")
_RAW_ASIN_RE = re.compile(r"\A(B0[A-Z0-9]{8})\Z")
_ASIN_OR_ISBN10_RE = re.compile(r"\A(?:B0[A-Z0-9]{8}|\d{9}[\dX])\Z")
_SYNTHETIC_ASIN_RE = re.compile(r"\AB0(?:00SYN\d{3}|0SYN\d{4}|SYN\d{5}|S\d{7})\Z")
_SYNTHETIC_HREF_PRODUCT_RE = re.compile(
    r"\A/(?:dp|gp/product)/(B0(?:00SYN\d{3}|0SYN\d{4}|SYN\d{5}|S\d{7}))\Z"
)

_SYNTHETIC_LAST4_POOL: tuple[str, ...] = (
    "4242",
    "5100",
    "3782",
    "6011",
    "4000",
    "5555",
    "1111",
    "2222",
    "3333",
    "7777",
    "8888",
    "9999",
)

# Conservative CSS selector token checks (rejects long digit runs, ASINs, hex/base64 blobs, emails)
_SELECTOR_CHARS_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_-]{0,47}\Z", re.ASCII)
_SELECTOR_LONG_DIGITS_RE = re.compile(r"\d{3,}")
_SELECTOR_FOUR_CAPS_RE = re.compile(r"[A-Z]{4,}")
_SELECTOR_ASIN_RE = re.compile(r"b0[a-z0-9]{8}", re.IGNORECASE)
_SELECTOR_HEX_BLOB_RE = re.compile(r"\A(?=.*[a-fA-F])(?=.*\d)[0-9a-fA-F]{6,}\Z")
_SELECTOR_CLEAN_CAMEL_RE = re.compile(r"\A(?:[a-z]+|[A-Z][a-z]+)(?:[A-Z][a-z]+)*(?:[A-Z]{1,3})?\Z")

# Fixed vocabulary of known Amazon UI labels (canonical casing; matched case-insensitively full-node)
_CANONICAL_UI_LABELS: tuple[str, ...] = (
    # Order / Invoice / Summary labels
    "Order Details",
    "Order Summary",
    "Order Placed",
    "Ordered on",
    "Order Total",
    "Order #",
    "Order#",
    "Order Number",
    "Amazon.com order number",
    "Related Digital Order",
    "Digital Order",
    "Grand Total",
    "Total",
    "Subtotal",
    "Item(s) Subtotal",
    "Items Subtotal",
    "Shipping & Handling",
    "Shipping and Handling",
    "Shipping",
    "Free Shipping",
    "Standard Shipping",
    "Estimated tax to be collected",
    "Estimated Tax",
    "Tax",
    "Sales Tax",
    "Total before tax",
    "Total for This Shipment",
    "Promotion Applied",
    "Promotional Credit",
    "Discount",
    "Subscribe & Save",
    "Coupon",
    "Gift Card",
    "Gift Card Amount",
    "Gift Certificate/Card",
    "Rewards Points",
    "Reward Points",
    "Points",
    "Refund",
    "Refund Total",
    "Refund Issued",
    "Total Refund",
    "Credit",
    "Pending",
    "Completed",
    "Cancelled",
    "Canceled",
    "Delivered",
    "Shipped",
    "Arriving",
    "Out for delivery",
    "In transit",
    "Preparing for shipment",
    "Not yet shipped",
    "Return started",
    "Return complete",
    "Return received",
    "Replacement",
    # Section & table headers
    "Shipping Address",
    "Billing Address",
    "Delivery Address",
    "Ship to",
    "Shipped to",
    "Billing",
    "Payment Method",
    "Payment Methods",
    "Payment information",
    "Credit Card transactions",
    "Transactions",
    "Related Transactions",
    "Items Ordered",
    "Items",
    "Price",
    "Qty",
    "Quantity",
    "Condition",
    "Condition: New",
    "Condition: Used",
    "Sold by",
    "Supplied by",
    "Fulfilled by",
    "Status",
    "Date",
    "Method",
    "Order",
    "Amount",
    "Type",
    "Description",
    "Gift Message",
    "Delivery Instructions",
    "Tracking ID",
    "Tracking Number",
    "Account Number",
    "Phone",
    "Claim Code",
    "Gift Card Claim Code",
    "Recipient",
    "Return",
    "Details",
    "ASIN",
    # UI links / actions (important so #7 distinguishes status links from credits)
    "View or Print invoice",
    "Printable Order Summary",
    "Invoice",
    "View order details",
    "View return/refund status",
    "View refund status",
    "Return or replace items",
    "Return items",
    "Replace item",
    "Track package",
    "Buy it again",
    "Buy again",
    "View your item",
    "Write a product review",
    "Leave seller feedback",
    "Leave delivery feedback",
    "Get product support",
    "Problem with order",
    "Archive order",
    "Cancel items",
    "View gift receipt",
    "View transactions",
    "Your Orders",
    "Your Account",
    "Your Payments",
    "Your Payments - Transactions",
    "seller profile",
    "Add to Cart",
    # Card / tender labels
    "Visa",
    "Mastercard",
    "American Express",
    "Amex",
    "Discover",
    "Diners Club",
    "JCB",
    "Prime Visa",
    "Amazon Prime Visa",
    "Amazon Store Card",
    "Amazon Rewards Visa",
    "Amazon Gift Card",
    "Debit Card",
    "Credit Card",
    "Checking",
    "Checking Account",
    "Bank Account",
)

_UI_LABEL_LOOKUP: dict[str, str] = {label.casefold(): label for label in _CANONICAL_UI_LABELS}

# Subset of UI labels that may legitimately precede a typed value in a single node
# (e.g., "Order Total: $44.27", "Ordered on March 3, 2026", "Order #111-0000001-0000001")
_LABEL_PREFIX_CANONICAL: dict[str, str] = {
    label.casefold(): label
    for label in (
        "Order Total",
        "Grand Total",
        "Total",
        "Subtotal",
        "Item(s) Subtotal",
        "Items Subtotal",
        "Shipping & Handling",
        "Shipping and Handling",
        "Shipping",
        "Standard Shipping",
        "Estimated tax to be collected",
        "Estimated Tax",
        "Tax",
        "Sales Tax",
        "Total before tax",
        "Total for This Shipment",
        "Promotion Applied",
        "Promotional Credit",
        "Discount",
        "Subscribe & Save",
        "Gift Card",
        "Gift Card Amount",
        "Refund",
        "Refund Total",
        "Refund Issued",
        "Total Refund",
        "Credit",
        "Price",
        "Amount",
        "Order Placed",
        "Ordered on",
        "Delivered",
        "Shipped",
        "Arriving",
        "Date",
        "Order #",
        "Order#",
        "Order",
        "Order Number",
        "Amazon.com order number",
        "Related Digital Order",
        "Digital Order",
        "Order Details",
        "ASIN",
        "Payment Method",
        "Method",
    )
}

# Strict full-node currency grammar (capped at <=7 integer digits so PANs never match!)
_CURRENCY_SYM = r"(?:CA\$|US\$|AU\$|C\$|[$£€¥])"
_CURRENCY_ISO = r"(?:USD|EUR|GBP|CAD|AUD|JPY)"
_AMOUNT_NUM = r"(?:\d{1,3}(?:,\d{3}){0,2}|\d{1,7})(?:[.,]\d{2})"
_AMOUNT_JPY = r"(?:\d{1,3}(?:,\d{3}){0,2}|\d{1,7})"
_STRICT_CURRENCY_RE = re.compile(
    rf"\A(?:"
    rf"[+-]?{_CURRENCY_SYM}\s*{_AMOUNT_NUM}|"
    rf"\({_CURRENCY_SYM}\s*{_AMOUNT_NUM}\)|"
    rf"[+-]?¥\s*{_AMOUNT_JPY}|"
    rf"[+-]?{_CURRENCY_ISO}\s+{_AMOUNT_NUM}|"
    rf"[+-]?{_AMOUNT_NUM}\s+{_CURRENCY_ISO}"
    rf")\Z"
)

# Strict full-node calendar date grammar (valid months/days, years 1900-2099)
_MONTH_NAMES = (
    r"(?:January|February|March|April|May|June|July|August|September|October|November|December|"
    r"Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)"
)
_STRICT_DATE_RE = re.compile(
    rf"\A(?:"
    rf"(?:19|20)\d{{2}}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])|"
    rf"{_MONTH_NAMES}\s+(?:[1-9]|[12]\d|3[01])(?:,\s*(?:19|20)\d{{2}})?|"
    rf"(?:0?[1-9]|[12]\d|3[01])\s+{_MONTH_NAMES}\s+(?:19|20)\d{{2}}|"
    rf"(?:0?[1-9]|1[0-2])/(?:0?[1-9]|[12]\d|3[01])/(?:19|20)\d{{2}}"
    rf")\Z"
)

# Strict full-node explicit quantity grammar (1..999 only; never bare digits!)
_STRICT_QTY_RE = re.compile(
    r"\A(?:"
    r"(?:Qty|Quantity)\s*:?\s*[1-9]\d{0,2}|"
    r"[1-9]\d{0,2}\s+of:|"
    r"[x×]\s*[1-9]\d{0,2}"
    r")\Z",
    re.IGNORECASE,
)

# Canonical card network/type labels for masked card hints
_CANONICAL_CARD_NETWORKS: dict[str, str] = {
    name.casefold(): name
    for name in (
        "Amazon Prime Visa",
        "Prime Visa",
        "Amazon Store Card",
        "Amazon Rewards Visa",
        "American Express",
        "Visa",
        "Mastercard",
        "Amex",
        "Discover",
        "Diners Club",
        "JCB",
        "Debit Card",
        "Credit Card",
        "Checking",
        "Checking Account",
        "Bank Account",
        "Card",
    )
}
_CANONICAL_CARD_NETWORKS["master card"] = "Mastercard"

_NETWORK_ALT = "|".join(
    re.escape(k) for k in sorted(_CANONICAL_CARD_NETWORKS.keys(), key=len, reverse=True)
)

# Strict full-node input masked card hint (anything else in the node disqualifies it!)
_STRICT_RAW_MASKED_CARD_RE = re.compile(
    rf"\A(?:(?P<net>{_NETWORK_ALT})\s+)?"
    r"(?:"
    r"(?:\|\s*)?(?:ending\s+(?:in|with)|last\s+(?:4\s+)?digits\s*[:#]?|last\s+4\s*[:#]?)\s*|"
    r"(?:[•*]{4}[\s-]*){1,3}|"
    r"(?:\*{2,12}|•{2,12}|[xX]{2,12})[\s-]*"
    r")(?P<digits>\d{4})\Z",
    re.IGNORECASE,
)

_CANONICAL_NETWORK_ALT = "|".join(
    re.escape(v) for v in sorted(set(_CANONICAL_CARD_NETWORKS.values()), key=len, reverse=True)
)

# Strict full-node sanitized masked card hint emitted & verified by the independent audit
_STRICT_SYNTHETIC_MASKED_CARD_RE = re.compile(
    rf"\A(?P<net>{_CANONICAL_NETWORK_ALT}) ending in (?P<digits>\d{{4}})\Z"
)

# Raw lexical checks for independent audit (guards against parser differentials)
_AUDIT_RAW_COMMENT_RE = re.compile(r"<!--")
_AUDIT_RAW_PI_RE = re.compile(r"<\?")
_AUDIT_RAW_DECL_RE = re.compile(r"<!(?!DOCTYPE\s+html>)", re.IGNORECASE)
_AUDIT_RAW_FORBIDDEN_TAG_RE = re.compile(
    r"<\s*/?\s*(?:" + "|".join(sorted(_STRIP_TAGS)) + r")\b",
    re.IGNORECASE,
)
_AUDIT_RAW_HIDDEN_INPUT_RE = re.compile(
    r"<\s*input\b[^>]*\btype\s*=\s*(?:[\"'])?(?:hidden|password)\b",
    re.IGNORECASE,
)

# Exact placeholder emitted for all non-allowlisted text nodes
TEXT_PLACEHOLDER = "[TEXT]"
ID_PLACEHOLDER = "san-id"
CLASS_PLACEHOLDER = "san-cls"


# ---------------------------------------------------------------------------
# Public Data Structures & Exceptions
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SanitizeOptions:
    """Configuration for keep-only offline HTML sanitization."""

    strict_audit: bool = True
    extra_redact_terms: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuditFinding:
    """Strictly redacted audit finding (never echoes raw input text or secrets)."""

    code: str
    message: str
    line: int | None = None
    filename: str | None = None


class SanitizationError(Exception):
    """Base error for sanitization failures."""


class UnsafeOutputPathError(SanitizationError):
    """Raised when an output path would mutate inputs in place or write inside a git repo."""


class SanitizationAuditError(SanitizationError):
    """Raised when the independent allowlist audit detects any non-allowlisted content."""

    def __init__(self, findings: Sequence[AuditFinding]) -> None:
        self.findings: tuple[AuditFinding, ...] = tuple(findings)
        summary = f"Post-sanitization allowlist audit failed with {len(self.findings)} finding(s)."
        super().__init__(summary)


@dataclass(frozen=True)
class SanitizedDocument:
    """Result of sanitizing a single HTML document."""

    html: str
    findings: tuple[AuditFinding, ...] = ()


@dataclass(frozen=True)
class SanitizedFileResult:
    """Result of sanitizing a single input file to a neutral output path."""

    input_path: Path
    output_path: Path


@dataclass(frozen=True)
class BatchSanitizationResult:
    """Summary of sanitizing one or more local HTML files in one deterministic session."""

    files: tuple[SanitizedFileResult, ...]
    order_ids_mapped: int
    asins_mapped: int
    last4_mapped: int
    findings: tuple[AuditFinding, ...] = ()


@dataclass
class SanitizationContext:
    """Deterministic cross-file synthetic ID table for a single invocation."""

    _order_id_map: dict[str, str] = field(default_factory=dict)
    _synthetic_order_ids: set[str] = field(default_factory=set)
    _original_non_synthetic_order_ids: set[str] = field(default_factory=set)
    _prefix_order_counters: dict[str, int] = field(default_factory=dict)

    _asin_map: dict[str, str] = field(default_factory=dict)
    _synthetic_asins: set[str] = field(default_factory=set)
    _original_non_synthetic_asins: set[str] = field(default_factory=set)

    _last4_map: dict[str, str] = field(default_factory=dict)
    _synthetic_last4s: set[str] = field(default_factory=set)

    @property
    def synthetic_order_ids(self) -> frozenset[str]:
        return frozenset(self._synthetic_order_ids)

    @property
    def original_non_synthetic_order_ids(self) -> frozenset[str]:
        return frozenset(self._original_non_synthetic_order_ids)

    @property
    def synthetic_asins(self) -> frozenset[str]:
        return frozenset(self._synthetic_asins)

    @property
    def original_non_synthetic_asins(self) -> frozenset[str]:
        return frozenset(self._original_non_synthetic_asins)

    @property
    def synthetic_last4s(self) -> frozenset[str]:
        return frozenset(self._synthetic_last4s)

    @property
    def order_ids_mapped(self) -> int:
        return len(self._order_id_map)

    @property
    def asins_mapped(self) -> int:
        return len(self._asin_map)

    @property
    def last4_mapped(self) -> int:
        return len(self._last4_map)

    def map_order_id(self, raw_order_id: str) -> str:
        """Map an Amazon order ID deterministically to a valid synthetic 3-7-7 order ID."""
        existing = self._order_id_map.get(raw_order_id)
        if existing is not None:
            return existing

        prefix = f"{raw_order_id[0].upper()}01" if raw_order_id[0].isalpha() else "111"
        num = self._prefix_order_counters.get(prefix, 0) + 1
        synthetic = f"{prefix}-{num:07d}-{num:07d}"
        while (
            synthetic in self._synthetic_order_ids
            or synthetic in self._original_non_synthetic_order_ids
        ):
            num += 1
            synthetic = f"{prefix}-{num:07d}-{num:07d}"
        self._prefix_order_counters[prefix] = num

        self._order_id_map[raw_order_id] = synthetic
        self._synthetic_order_ids.add(synthetic)
        if raw_order_id != synthetic:
            self._original_non_synthetic_order_ids.add(raw_order_id)
        return synthetic

    def map_asin(self, raw_asin: str) -> str:
        """Map an Amazon ASIN or ISBN-10 deterministically to a 10-character B0... ASIN."""
        normalized = raw_asin.strip().upper()
        existing = self._asin_map.get(normalized)
        if existing is not None:
            return existing

        idx = len(self._asin_map) + 1
        synthetic = _format_synthetic_asin(idx)
        while synthetic in self._synthetic_asins or synthetic in self._original_non_synthetic_asins:
            idx += 1
            synthetic = _format_synthetic_asin(idx)

        self._asin_map[normalized] = synthetic
        self._synthetic_asins.add(synthetic)
        if normalized != synthetic:
            self._original_non_synthetic_asins.add(normalized)
        return synthetic

    def map_last4(self, raw_last4: str) -> str:
        """Map a masked payment last-4 hint deterministically to a distinct synthetic 4-digit code."""
        existing = self._last4_map.get(raw_last4)
        if existing is not None:
            return existing

        for candidate in _SYNTHETIC_LAST4_POOL:
            if candidate != raw_last4 and candidate not in self._synthetic_last4s:
                self._last4_map[raw_last4] = candidate
                self._synthetic_last4s.add(candidate)
                return candidate

        for n in range(1, 10000):
            candidate = f"{n:04d}"
            if candidate != raw_last4 and candidate not in self._synthetic_last4s:
                self._last4_map[raw_last4] = candidate
                self._synthetic_last4s.add(candidate)
                return candidate

        raise RuntimeError("Exhausted synthetic last4 space")  # pragma: no cover


def _format_synthetic_asin(idx: int) -> str:
    if idx <= 999:
        return f"B000SYN{idx:03d}"
    if idx <= 9999:
        return f"B00SYN{idx:04d}"
    if idx <= 99999:
        return f"B0SYN{idx:05d}"
    return f"B0S{idx:07d}"[:10]


# ---------------------------------------------------------------------------
# Selector Token & Attribute Allowlist Logic
# ---------------------------------------------------------------------------


def is_safe_selector_token(token: str) -> bool:
    """Return True iff token matches the conservative CSS class/id allowlist pattern.

    Rejects:
    - Non-ASCII or punctuation outside [A-Za-z0-9_-] (emails, URLs, etc.)
    - Digit runs of 3+ digits or 4+ total digits (order IDs, ZIPs, phones, PANs, years, last4s)
    - 4+ consecutive uppercase letters (ALL-CAPS tokens/canaries)
    - ASIN shapes (B0xxxxxxxx)
    - Hex-blob segments (6+ hex chars mixing [a-f] and digits)
    - Long mixed alphanumeric segments (len >= 8 mixing letters and digits)
    - Random mixed-case base64/token blobs (non-camelCase case transitions)
    """
    if not _SELECTOR_CHARS_RE.fullmatch(token):
        return False
    if _SELECTOR_LONG_DIGITS_RE.search(token):
        return False
    if sum(1 for ch in token if ch.isdigit()) >= 4:
        return False
    if _SELECTOR_FOUR_CAPS_RE.search(token):
        return False
    if _SELECTOR_ASIN_RE.search(token):
        return False

    for seg in re.split(r"[-_]+", token):
        if not seg:
            continue
        has_alpha = any(c.isalpha() for c in seg)
        has_digit = any(c.isdigit() for c in seg)
        has_upper = any(c.isupper() for c in seg)
        has_lower = any(c.islower() for c in seg)

        if has_alpha and has_digit:
            if len(seg) >= 8:
                return False
            if _SELECTOR_HEX_BLOB_RE.fullmatch(seg):
                return False
            if has_upper and has_lower:
                return False
        elif has_upper and has_lower:
            if not _SELECTOR_CLEAN_CAMEL_RE.fullmatch(seg):
                return False

    return True


def _sanitize_href(raw_url: str, context: SanitizationContext) -> str:
    """Return a synthetic or strictly allowlisted structural path for <a href>, else '#'."""
    cleaned = raw_url.strip()
    if not cleaned:
        return "#"
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return "#"

    scheme = parsed.scheme.lower()
    if scheme and scheme not in {"http", "https"}:
        return "#"

    host = (parsed.hostname or "").lower()
    if host and not _AMAZON_HOST_RE.search(host):
        return "#"

    path = unquote(parsed.path or "")
    if not path:
        return "#"

    # 1. Product path -> /dp/<SYNTHETIC_ASIN> or /gp/product/<SYNTHETIC_ASIN>
    norm_for_match = path if path.startswith("/") else "/" + path
    prod_match = _PRODUCT_URL_PATH_RE.match(norm_for_match)
    if prod_match:
        raw_prefix = prod_match.group(1).lower()
        raw_asin = prod_match.group(2).upper()
        if _ASIN_OR_ISBN10_RE.fullmatch(raw_asin):
            synth_asin = context.map_asin(raw_asin)
            prefix = "gp/product" if raw_prefix == "gp/product" else "dp"
            return f"/{prefix}/{synth_asin}"

    # 2. Strip /ref=... suffix and check exact closed allowlist of structural Amazon paths
    stripped_path = _REF_SEGMENT_RE.sub("", norm_for_match).rstrip("/")
    if stripped_path in _ALLOWED_HREF_PATHS:
        return stripped_path
    # Handle case-insensitive exact match to canonical allowlisted path
    lower_path = stripped_path.lower()
    for allowed in _ALLOWED_HREF_PATHS:
        if lower_path == allowed.lower():
            return allowed

    # 3. Default-deny: every other URL becomes '#'
    return "#"


def _sanitize_tag_attributes(tag: Tag, context: SanitizationContext) -> None:
    """Replace tag attributes using the strict default-deny allowlist."""
    new_attrs: dict[str, Any] = {}

    for attr_name, attr_val in list(tag.attrs.items()):
        lower = attr_name.lower()
        if lower not in _ALLOWED_ATTRS:
            continue

        if lower == "class":
            tokens = attr_val if isinstance(attr_val, list) else str(attr_val).split()
            clean_tokens: list[str] = []
            saw_placeholder = False
            for raw_tok in tokens:
                tok = str(raw_tok).strip()
                if not tok:
                    continue
                if is_safe_selector_token(tok):
                    clean_tokens.append(tok)
                elif not saw_placeholder:
                    clean_tokens.append(CLASS_PLACEHOLDER)
                    saw_placeholder = True
            if clean_tokens:
                new_attrs["class"] = clean_tokens
            continue

        val_str = (" ".join(attr_val) if isinstance(attr_val, list) else str(attr_val)).strip()
        if not val_str:
            continue

        if lower == "id":
            new_attrs["id"] = val_str if is_safe_selector_token(val_str) else ID_PLACEHOLDER
        elif lower == "href":
            if tag.name == "a":
                new_attrs["href"] = _sanitize_href(val_str, context)
        elif lower == "role":
            if val_str.lower() in _ALLOWED_ROLES:
                new_attrs["role"] = val_str.lower()
        elif lower in {"colspan", "rowspan"}:
            if _ALLOWED_SPAN_INT_RE.fullmatch(val_str):
                new_attrs[lower] = val_str
        elif lower == "scope":
            if val_str.lower() in _ALLOWED_SCOPES:
                new_attrs["scope"] = val_str.lower()
        elif lower == "dir":
            if val_str.lower() in _ALLOWED_DIRS:
                new_attrs["dir"] = val_str.lower()
        elif lower == "lang":
            if _ALLOWED_LANG_RE.fullmatch(val_str.lower()):
                new_attrs["lang"] = val_str.lower()
        elif lower == "type":
            allowed_types = _ALLOWED_TYPE_BY_TAG.get(tag.name)
            if allowed_types and val_str in allowed_types:
                new_attrs["type"] = val_str
            elif allowed_types and val_str.lower() in allowed_types:
                new_attrs["type"] = val_str.lower()

    tag.attrs = new_attrs


# ---------------------------------------------------------------------------
# Strict Full-Node Text Classification (Default-Deny)
# ---------------------------------------------------------------------------


def _match_typed_value(value: str, context: SanitizationContext) -> str | None:
    """Match a full normalized string against strict typed grammars; return emitted value or None."""
    if not value:
        return None

    # 1. Currency amount (kept as-is; capped <= 7 integer digits)
    if _STRICT_CURRENCY_RE.fullmatch(value):
        return value

    # 2. Calendar date (kept as-is)
    if _STRICT_DATE_RE.fullmatch(value):
        return value

    # 3. Explicit quantity (1..999)
    if _STRICT_QTY_RE.fullmatch(value):
        return value

    # 4. Masked card hint -> reduced to "<Network> ending in <SYNTHETIC_LAST4>"
    card_m = _STRICT_RAW_MASKED_CARD_RE.fullmatch(value)
    if card_m:
        raw_net = card_m.group("net")
        canonical_net = (
            _CANONICAL_CARD_NETWORKS[raw_net.casefold()] if raw_net else "Card"
        )
        synth_last4 = context.map_last4(card_m.group("digits"))
        return f"{canonical_net} ending in {synth_last4}"

    # 5. Amazon Order ID -> deterministic synthetic 3-7-7 order ID
    oid_m = _RAW_ORDER_ID_RE.fullmatch(value)
    if oid_m:
        return context.map_order_id(oid_m.group(1))

    # 6. Amazon ASIN -> deterministic synthetic B0... ASIN
    asin_m = _RAW_ASIN_RE.fullmatch(value)
    if asin_m:
        return context.map_asin(asin_m.group(1))

    return None


def _split_label_prefix(norm: str) -> tuple[str, str, str] | None:
    """If norm is '<EXACT_ALLOWED_LABEL><sep><REST>', return (canonical_label, sep, rest)."""
    # 1. Colon-separated: "Order Total: $44.27", "Order Number: 114-...", "ASIN: B08N5WRWNW"
    if ":" in norm:
        left, right = norm.split(":", 1)
        left_key = left.strip().casefold()
        right_val = right.strip()
        if right_val and left_key in _LABEL_PREFIX_CANONICAL:
            return _LABEL_PREFIX_CANONICAL[left_key], ": ", right_val

    # 2. Space-separated or "Order#114-..." for known prefix labels
    for key, canonical in sorted(
        _LABEL_PREFIX_CANONICAL.items(), key=lambda item: len(item[0]), reverse=True
    ):
        if len(norm) <= len(key):
            continue
        if not norm[: len(key)].casefold() == key:
            continue
        rest = norm[len(key) :]
        if key.endswith("#"):
            rest_val = rest.strip()
            if rest_val:
                return canonical, " ", rest_val
        elif rest[0] == " ":
            rest_val = rest.strip()
            if rest_val:
                return canonical, " ", rest_val

    return None


def _sanitize_text_node(raw_text: str, context: SanitizationContext) -> str:
    """Transform a single text node under strict default-deny keep-only rules."""
    if not raw_text or not raw_text.strip():
        return raw_text

    leading_ws = " " if raw_text[0].isspace() else ""
    trailing_ws = " " if raw_text[-1].isspace() else ""
    norm = re.sub(r"[\s\u00a0]+", " ", raw_text).strip()

    # 1. Exact match in fixed Amazon UI label vocabulary (optional trailing ':')
    has_colon = norm.endswith(":")
    lookup_key = norm[:-1].strip().casefold() if has_colon else norm.casefold()
    if lookup_key in _UI_LABEL_LOOKUP:
        canonical = _UI_LABEL_LOOKUP[lookup_key]
        out = f"{canonical}:" if has_colon and not canonical.endswith(":") else canonical
        return f"{leading_ws}{out}{trailing_ws}"

    # 2. Strict full-node typed value
    typed = _match_typed_value(norm, context)
    if typed is not None:
        return f"{leading_ws}{typed}{trailing_ws}"

    # 3. Exact "<VOCAB_LABEL>[: ] <STRICT_TYPED_VALUE>"
    split = _split_label_prefix(norm)
    if split is not None:
        label, sep, rest = split
        typed_rest = _match_typed_value(rest, context)
        if typed_rest is not None:
            return f"{leading_ws}{label}{sep}{typed_rest}{trailing_ws}"

    # 4. Default-deny: everything else becomes [TEXT]
    return f"{leading_ws}{TEXT_PLACEHOLDER}{trailing_ws}"


# ---------------------------------------------------------------------------
# Independent Fail-Closed Allowlist Audit
# ---------------------------------------------------------------------------


def _compile_flexible_term_re(term: str) -> re.Pattern[str] | None:
    parts = term.strip().split()
    if not parts:
        return None
    pattern = r"[\s\u00a0]+".join(re.escape(p) for p in parts)
    return re.compile(pattern, re.IGNORECASE)


def _is_valid_sanitized_typed_value(
    value: str,
    *,
    context: SanitizationContext | None,
) -> bool:
    """Verify a value strictly matches an allowed sanitized typed grammar (no raw IDs!)."""
    if _STRICT_CURRENCY_RE.fullmatch(value):
        return True
    if _STRICT_DATE_RE.fullmatch(value):
        return True
    if _STRICT_QTY_RE.fullmatch(value):
        return True

    card_m = _STRICT_SYNTHETIC_MASKED_CARD_RE.fullmatch(value)
    if card_m:
        digits = card_m.group("digits")
        if context is not None and digits not in context.synthetic_last4s:
            return False
        return True

    if _SYNTHETIC_ORDER_ID_RE.fullmatch(value):
        if context is not None and value not in context.synthetic_order_ids:
            return False
        return True

    if _SYNTHETIC_ASIN_RE.fullmatch(value):
        if context is not None and value not in context.synthetic_asins:
            return False
        return True

    return False


def _is_allowed_sanitized_text(
    norm: str,
    *,
    context: SanitizationContext | None,
) -> bool:
    """Assert the allowlist invariant on a single normalized text node."""
    if norm == TEXT_PLACEHOLDER:
        return True

    has_colon = norm.endswith(":")
    lookup_key = norm[:-1].strip().casefold() if has_colon else norm.casefold()
    if lookup_key in _UI_LABEL_LOOKUP:
        return True

    if _is_valid_sanitized_typed_value(norm, context=context):
        return True

    split = _split_label_prefix(norm)
    if split is not None:
        _, _, rest = split
        if _is_valid_sanitized_typed_value(rest, context=context):
            return True

    return False


def _is_allowed_sanitized_href(
    href: str,
    *,
    context: SanitizationContext | None,
) -> bool:
    """Assert the allowlist invariant on an <a href> attribute value."""
    if href == "#" or href in _ALLOWED_HREF_PATHS:
        return True
    m = _SYNTHETIC_HREF_PRODUCT_RE.fullmatch(href)
    if m:
        asin = m.group(1)
        if context is not None and asin not in context.synthetic_asins:
            return False
        return True
    return False


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def audit_sanitized_html(
    html: str,
    *,
    context: SanitizationContext | None = None,
    extra_forbidden: Iterable[str] = (),
    filename: str | None = None,
) -> tuple[AuditFinding, ...]:
    """Independent allowlist audit pass.

    Re-parses serialized HTML from scratch and asserts that EVERY element,
    attribute name, attribute value, selector token, and text node belongs
    strictly to the closed allowlist vocabulary, typed grammar, or placeholder
    set. Also checks optional `--redact-term` belt-and-braces terms. Returned
    diagnostics NEVER echo raw content.
    """
    findings: list[AuditFinding] = []
    seen: set[tuple[str, int | None, str]] = set()

    def _add(code: str, description: str, offset: int | None = None) -> None:
        line = _line_number_at(html, offset) if offset is not None else None
        key = (code, line, description)
        if key in seen:
            return
        seen.add(key)
        loc = f" near line {line}" if line is not None else ""
        findings.append(
            AuditFinding(
                code=code,
                message=f"{description}{loc} [REDACTED]",
                line=line,
                filename=filename,
            )
        )

    # 1. Raw lexical assertions (defense against parser differentials & raw comments/tags)
    if "\x00" in html:
        _add("disallowed_nul", "NUL byte detected in serialized output", html.find("\x00"))
    for m in _AUDIT_RAW_COMMENT_RE.finditer(html):
        _add("disallowed_comment", "HTML comment detected in serialized output", m.start())
    for m in _AUDIT_RAW_PI_RE.finditer(html):
        _add("disallowed_processing_instruction", "Processing instruction detected", m.start())
    for m in _AUDIT_RAW_DECL_RE.finditer(html):
        _add("disallowed_declaration", "Non-standard HTML declaration detected", m.start())
    for m in _AUDIT_RAW_FORBIDDEN_TAG_RE.finditer(html):
        _add("disallowed_tag", "Stripped/active HTML tag detected", m.start())
    for m in _AUDIT_RAW_HIDDEN_INPUT_RE.finditer(html):
        _add("disallowed_tag", "Hidden/password <input> element detected", m.start())

    # 2. Independent DOM re-parse asserting the allowlist invariant on EVERY node & attribute
    soup = BeautifulSoup(html, "html.parser")
    all_attr_values: list[str] = []

    for node in soup.descendants:
        if isinstance(node, (Comment, CData, ProcessingInstruction)):
            _add("disallowed_node", "Disallowed non-content HTML node detected")
            continue
        if isinstance(node, Doctype):
            if str(node).strip().lower() != "html":
                _add("disallowed_declaration", "Non-standard DOCTYPE detected")
            continue
        if isinstance(node, Declaration):
            _add("disallowed_declaration", "Disallowed declaration node detected")
            continue

        if isinstance(node, Tag):
            if node.name in _STRIP_TAGS or not _SAFE_TAG_NAME_RE.fullmatch(node.name):
                _add("disallowed_tag", "Disallowed HTML element detected")
                continue

            for attr_name, attr_val in node.attrs.items():
                lower = attr_name.lower()
                if lower not in _ALLOWED_ATTRS:
                    _add("disallowed_attribute", "Non-allowlisted HTML attribute detected")
                    continue

                if lower == "class":
                    tokens = attr_val if isinstance(attr_val, list) else str(attr_val).split()
                    for raw_tok in tokens:
                        tok = str(raw_tok)
                        all_attr_values.append(tok)
                        if tok != CLASS_PLACEHOLDER and not is_safe_selector_token(tok):
                            _add("disallowed_selector_token", "Untrusted CSS class token detected")
                    continue

                val_str = " ".join(attr_val) if isinstance(attr_val, list) else str(attr_val)
                all_attr_values.append(val_str)

                if lower == "id":
                    if val_str != ID_PLACEHOLDER and not is_safe_selector_token(val_str):
                        _add("disallowed_selector_token", "Untrusted HTML id token detected")
                elif lower == "href":
                    if node.name != "a" or not _is_allowed_sanitized_href(val_str, context=context):
                        _add("disallowed_href", "Non-allowlisted href attribute detected")
                elif lower == "role":
                    if val_str not in _ALLOWED_ROLES:
                        _add("disallowed_attribute_value", "Non-allowlisted role attribute value detected")
                elif lower in {"colspan", "rowspan"}:
                    if not _ALLOWED_SPAN_INT_RE.fullmatch(val_str):
                        _add("disallowed_attribute_value", "Non-allowlisted table span attribute detected")
                elif lower == "scope":
                    if val_str not in _ALLOWED_SCOPES:
                        _add("disallowed_attribute_value", "Non-allowlisted scope attribute value detected")
                elif lower == "dir":
                    if val_str not in _ALLOWED_DIRS:
                        _add("disallowed_attribute_value", "Non-allowlisted dir attribute value detected")
                elif lower == "lang":
                    if not _ALLOWED_LANG_RE.fullmatch(val_str):
                        _add("disallowed_attribute_value", "Non-allowlisted lang attribute value detected")
                elif lower == "type":
                    allowed_types = _ALLOWED_TYPE_BY_TAG.get(node.name)
                    if not allowed_types or val_str not in allowed_types:
                        _add("disallowed_attribute_value", "Non-allowlisted type attribute value detected")
            continue

        if isinstance(node, NavigableString):
            norm = re.sub(r"[\s\u00a0]+", " ", str(node)).strip()
            if not norm:
                continue
            if not _is_allowed_sanitized_text(norm, context=context):
                _add("disallowed_text_node", "Non-allowlisted text node detected")

    # 3. Context-backed check: no original non-synthetic order ID or ASIN may survive anywhere
    if context is not None:
        for orig_oid in sorted(context.original_non_synthetic_order_ids):
            idx = html.find(orig_oid)
            if idx != -1:
                _add("unpseudonymized_order_id", "Original pre-sanitization order ID survived", idx)
        for orig_asin in sorted(context.original_non_synthetic_asins):
            idx = html.upper().find(orig_asin.upper())
            if idx != -1:
                _add("unpseudonymized_asin", "Original pre-sanitization ASIN survived", idx)

    # 4. Belt-and-braces `--redact-term` verification (raw, visible text, and attribute values)
    visible_spaced = re.sub(r"[\s\u00a0]+", " ", soup.get_text(" "))
    visible_literal = soup.get_text("")
    attr_joined = " ".join(all_attr_values)

    for term in extra_forbidden:
        pat = _compile_flexible_term_re(term)
        if pat is None:
            continue
        m_raw = pat.search(html)
        if m_raw:
            _add("forbidden_term_survived", "Explicitly forbidden --redact-term survived", m_raw.start())
            continue
        if pat.search(visible_spaced) or pat.search(visible_literal) or pat.search(attr_joined):
            _add("forbidden_term_survived", "Explicitly forbidden --redact-term survived")

    return tuple(findings)


# ---------------------------------------------------------------------------
# Public Single-Document & Batch Sanitization API
# ---------------------------------------------------------------------------


def sanitize_html(
    html: str,
    *,
    context: SanitizationContext | None = None,
    options: SanitizeOptions | None = None,
    filename: str | None = None,
) -> SanitizedDocument:
    """Sanitize a single HTML document under strict default-deny keep-only rules."""
    ctx = context if context is not None else SanitizationContext()
    opts = options if options is not None else SanitizeOptions()

    normalized_input = html.replace("\r\n", "\n").replace("\r", "\n")
    soup = BeautifulSoup(normalized_input, "html.parser")

    # 1. Remove comments, CDATA, processing instructions, non-html declarations; normalize Doctype
    for node in list(soup.descendants):
        if isinstance(node, (Comment, CData, ProcessingInstruction)):
            node.extract()
        elif isinstance(node, Doctype):
            if str(node).strip().lower() != "html":
                node.replace_with(Doctype("html"))
        elif isinstance(node, Declaration):
            node.extract()

    # 2. Remove active/forbidden tags, hidden/password inputs, and unsafe tag names
    for tag in list(soup.find_all(True)):
        if tag.decomposed:
            continue
        if tag.name in _STRIP_TAGS or not _SAFE_TAG_NAME_RE.fullmatch(tag.name):
            tag.decompose()
            continue
        if tag.name == "input":
            input_type = str(tag.get("type", "")).strip().lower()
            if input_type in {"hidden", "password"}:
                tag.decompose()
                continue

    # 3. Apply strict attribute allowlist on every surviving element
    for tag in soup.find_all(True):
        if not tag.decomposed:
            _sanitize_tag_attributes(tag, ctx)

    # 4. Apply strict default-deny keep-only classification to every text node
    for node in list(soup.descendants):
        if isinstance(node, NavigableString) and not isinstance(
            node, (Doctype, Comment, CData, ProcessingInstruction, Declaration)
        ):
            original_str = str(node)
            sanitized_str = _sanitize_text_node(original_str, ctx)
            if sanitized_str != original_str:
                node.replace_with(NavigableString(sanitized_str))

    serialized = str(soup).replace("\r\n", "\n").replace("\r", "\n")
    if serialized and not serialized.endswith("\n"):
        serialized += "\n"

    # 5. Independent fail-closed allowlist audit
    findings = audit_sanitized_html(
        serialized,
        context=ctx,
        extra_forbidden=opts.extra_redact_terms,
        filename=filename,
    )
    if opts.strict_audit and findings:
        raise SanitizationAuditError(findings)

    return SanitizedDocument(html=serialized, findings=findings)


def is_path_inside_git_repo(path: Path) -> bool:
    """Return True if path (or any ancestor) is inside a git repository or worktree."""
    resolved = path.resolve(strict=False)
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists():
            return True
    return False


def _decode_html_bytes(raw: bytes) -> str:
    """Decode locally saved browser HTML bytes safely (UTF-8/UTF-16/UTF-32/cp1252) with fail-closed checks."""
    text: str
    if raw.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        text = raw.decode("utf-32")
    elif raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        text = raw.decode("utf-16")
    elif raw.startswith(codecs.BOM_UTF8):
        text = raw.decode("utf-8-sig")
    elif b"\x00" in raw[:1024]:
        decoded_utf16: str | None = None
        for enc in ("utf-16-le", "utf-16-be"):
            try:
                candidate = raw.decode(enc)
                if "\x00" not in candidate and "<" in candidate:
                    decoded_utf16 = candidate
                    break
            except UnicodeDecodeError:
                continue
        if decoded_utf16 is None:
            raise SanitizationError("Unable to decode input file cleanly as text HTML (contains NUL bytes).")
        text = decoded_utf16
    else:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            try:
                text = raw.decode("cp1252")
            except UnicodeDecodeError as exc:
                raise SanitizationError(
                    "Unable to decode input file cleanly as UTF-8 or Windows-1252."
                ) from exc

    if "\x00" in text:
        raise SanitizationError("Decoded input HTML contains NUL bytes; refusing to sanitize.")
    if text:
        replacement_ratio = text.count("\ufffd") / len(text)
        if replacement_ratio > 0.01:
            raise SanitizationError("Decoded input HTML contains excessive invalid character replacements.")
    return text


def _allocate_neutral_destinations(
    input_paths: Sequence[Path],
    out_dir: Path,
    *,
    allow_repo_output: bool,
) -> list[tuple[Path, Path]]:
    """Allocate neutral `page-NNN.html` destinations carrying zero bytes from input filenames."""
    resolved_out = out_dir.resolve(strict=False)
    resolved_inputs = [p.resolve(strict=True) for p in input_paths]
    input_set = set(resolved_inputs)

    for inp in resolved_inputs:
        if resolved_out == inp.parent:
            raise UnsafeOutputPathError(
                "Refusing to write sanitized files into the same directory as an input file."
            )

    pairs: list[tuple[Path, Path]] = []
    for idx, inp in enumerate(resolved_inputs, start=1):
        dest = resolved_out / f"page-{idx:03d}.html"

        if dest.is_symlink():
            raise UnsafeOutputPathError("Refusing to write through a symlinked destination path.")

        dest_resolved = dest.resolve(strict=False)
        if not dest_resolved.is_relative_to(resolved_out):
            raise UnsafeOutputPathError(
                "Refusing to write to a destination outside the target output directory."
            )
        if not allow_repo_output and is_path_inside_git_repo(dest_resolved):
            raise UnsafeOutputPathError("Refusing to write sanitized HTML inside a git repository.")
        if dest_resolved in input_set:
            raise UnsafeOutputPathError("Refusing to overwrite an input file in place.")
        if dest.exists():
            for existing_inp in resolved_inputs:
                if os.path.samefile(dest, existing_inp):
                    raise UnsafeOutputPathError("Refusing to overwrite an input file in place.")

        pairs.append((inp, dest))

    return pairs


def sanitize_files(
    input_files: Sequence[Path],
    *,
    out_dir: Path,
    allow_repo_output: bool = False,
    options: SanitizeOptions | None = None,
    context: SanitizationContext | None = None,
) -> BatchSanitizationResult:
    """Sanitize one or more local HTML files into neutral `page-NNN.html` files in `out_dir`.

    - Never mutates input files in place.
    - Never carries input filenames into output paths or diagnostics.
    - Refuses writing inside a git repository unless `allow_repo_output=True`.
    - Sanitizes and audits ALL files in memory before writing ANY output file.
    """
    if not input_files:
        raise ValueError("At least one input HTML file must be provided.")

    if out_dir.exists() and not out_dir.is_dir():
        raise UnsafeOutputPathError("Output path is not a directory.")

    if not allow_repo_output and is_path_inside_git_repo(out_dir):
        raise UnsafeOutputPathError(
            "Refusing to write sanitized HTML inside a git repository. "
            "Choose an output directory outside the repository or pass --allow-repo-output explicitly."
        )

    validated_inputs: list[Path] = []
    for idx, path in enumerate(input_files, start=1):
        if not path.exists():
            raise FileNotFoundError(f"Input file not found (input#{idx}).")
        if not path.is_file():
            raise IsADirectoryError(f"Input path is not a regular file (input#{idx}).")
        validated_inputs.append(path)

    file_pairs = _allocate_neutral_destinations(
        validated_inputs,
        out_dir,
        allow_repo_output=allow_repo_output,
    )

    ctx = context if context is not None else SanitizationContext()
    opts = options if options is not None else SanitizeOptions()

    # Phase 1: Sanitize and independently audit ALL files in memory before writing anything
    staged_html: list[str] = []
    all_findings: list[AuditFinding] = []
    non_strict = SanitizeOptions(strict_audit=False, extra_redact_terms=opts.extra_redact_terms)

    for idx, (inp, _) in enumerate(file_pairs, start=1):
        try:
            raw_bytes = inp.read_bytes()
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise SanitizationError(f"Unable to read input file (input#{idx}): {reason}.") from exc
        raw_html = _decode_html_bytes(raw_bytes)
        doc = sanitize_html(raw_html, context=ctx, options=non_strict, filename=f"input#{idx}")
        if doc.findings:
            all_findings.extend(doc.findings)
        staged_html.append(doc.html)

    if opts.strict_audit and all_findings:
        raise SanitizationAuditError(all_findings)

    # Phase 2: All files passed audit — create output directory and write neutral outputs
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise SanitizationError(f"Unable to create output directory: {reason}.") from exc

    written: list[SanitizedFileResult] = []
    for idx, ((inp, dest), html_out) in enumerate(zip(file_pairs, staged_html, strict=True), start=1):
        if dest.is_symlink():
            raise UnsafeOutputPathError("Refusing to write through a symlinked destination path.")
        try:
            dest.write_text(html_out, encoding="utf-8", newline="\n")
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise SanitizationError(f"Unable to write sanitized output (input#{idx}): {reason}.") from exc
        written.append(SanitizedFileResult(input_path=inp, output_path=dest))

    return BatchSanitizationResult(
        files=tuple(written),
        order_ids_mapped=ctx.order_ids_mapped,
        asins_mapped=ctx.asins_mapped,
        last4_mapped=ctx.last4_mapped,
        findings=tuple(all_findings),
    )
