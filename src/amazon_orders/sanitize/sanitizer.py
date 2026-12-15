"""Reusable offline HTML sanitization library for owner-provided Amazon pages.

This module has zero dependency on Cyclopts or any network/browser/account APIs.
It parses locally saved Amazon HTML (order details, printable invoices, related
transactions, grocery/returns), strips active/tracking/session payloads,
deterministically pseudonymizes identifying fields across multiple files in a
single invocation while preserving DOM structure needed by downstream HTML
extraction (#7), and runs a fail-closed post-sanitization audit pass.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

from bs4 import BeautifulSoup, CData, Comment, Declaration, Doctype, NavigableString, ProcessingInstruction, Tag

# ---------------------------------------------------------------------------
# Constants & Patterns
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
        "canvas",
        "audio",
        "video",
        "source",
        "track",
        "portal",
        "param",
    }
)

_ALLOWED_ATTRS: frozenset[str] = frozenset(
    {
        "id",
        "class",
        "role",
        "lang",
        "dir",
        "colspan",
        "rowspan",
        "scope",
        "headers",
        "href",
        "type",
        "datetime",
        "charset",
        "aria-label",
        "aria-hidden",
        "aria-expanded",
        "aria-level",
        "alt",
        "title",
        "width",
        "height",
        "align",
        "valign",
        "border",
        "cellpadding",
        "cellspacing",
        "summary",
        "abbr",
        "start",
        "reversed",
        "disabled",
        "readonly",
        "checked",
        "selected",
    }
)

_ALLOWED_DATA_ATTRS: frozenset[str] = frozenset(
    {
        "data-asin",
        "data-order-id",
        "data-component",
        "data-component-type",
        "data-testid",
        "data-test-id",
        "data-cy",
    }
)

_SAFE_STRUCTURAL_DATA_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z", re.ASCII)

_DANGEROUS_URL_SCHEMES: frozenset[str] = frozenset(
    {"javascript", "vbscript", "data", "mailto", "tel", "blob", "file"}
)

_TRACKING_IMG_HINTS: tuple[str, ...] = (
    "fls-na.",
    "fls-eu.",
    "fls-fe.",
    "uedata",
    "/gp/r.html",
    "pixel",
    "beacon",
    "doubleclick",
    "google-analytics",
    "bat.bing",
    "transparent-pixel",
    "1x1",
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

# Order IDs: standard 3-7-7 numeric (e.g., 114-3941689-8772232) or digital (D01-1234567-1234567)
_ORDER_ID_RE = re.compile(r"\b((?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7})\b")
_SYNTHETIC_ORDER_ID_RE = re.compile(r"\A(?:111|D01)-000(\d{4})-000\1\Z")
_SYNTHETIC_ORDER_ID_INLINE_RE = re.compile(r"\b(?:111|D01)-000(\d{4})-000\1\b")

# ASINs: B0 + 8 uppercase alphanumeric chars (avoid matching lowercase prose words)
_ASIN_RE = re.compile(r"\b(B0[A-Z0-9]{8})\b")
_ASIN_STRICT_RE = re.compile(r"\A(?:B0[A-Z0-9]{8}|\d{9}[\dX])\Z")
_SYNTHETIC_ASIN_RE = re.compile(r"\AB0(?:00SYN\d{3}|0SYN\d{4}|SYN\d{5})\Z")

# Product URL patterns (strips leading title slug and trailing /ref=...)
_PRODUCT_URL_PATH_RE = re.compile(
    r"^(?:/[^/?#]+)*/(dp|gp/product|gp/aw/d|exec/obidos/ASIN|o/ASIN|product-reviews)/([A-Za-z0-9]{10})(?:/.*)?$",
    re.IGNORECASE,
)
_REF_SEGMENT_RE = re.compile(r"/ref=[^/?#]*", re.IGNORECASE)
_AMAZON_HOST_RE = re.compile(r"(?:^|\.)amazon\.[a-z.]{2,}$", re.IGNORECASE)

# Non-title link texts (Amazon UI actions/buttons on order pages)
_ACTION_LINK_TEXTS: frozenset[str] = frozenset(
    {
        "buy it again",
        "view your item",
        "write a product review",
        "return or replace items",
        "return items",
        "replace item",
        "track package",
        "get product support",
        "leave seller feedback",
        "leave delivery feedback",
        "view or print invoice",
        "printable order summary",
        "invoice",
        "order details",
        "view order details",
        "problem with order",
        "archive order",
        "ask product question",
        "view return/refund status",
        "view refund status",
        "cancel items",
        "change shipping speed",
        "view gift receipt",
        "seller profile",
        "ask a question",
        "view transactions",
        "transactions",
        "related transactions",
        "order summary",
        "help",
        "customer service",
        "sign out",
        "your orders",
        "your account",
    }
)

# Token / Secret / Session / CSRF patterns
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_AMZN_OAUTH_RE = re.compile(r"\b(?:Atza|Atna|Atzr)\|[A-Za-z0-9._+/=-]{12,}")
_AMZN_ACCOUNT_ID_RE = re.compile(r"\bamzn1\.(?:account|ask|application)\.[A-Za-z0-9._-]{6,}\b", re.IGNORECASE)

_SENSITIVE_KEY_NAMES = (
    r"anti-csrftoken-a2z|x-csrf-token|csrf[_-]?token|csrf|"
    r"session[_-]?token|session[_-]?id|sessionid|"
    r"ubid-main|ubid-acb[a-z0-9]+|sess-at-main|at-main|at-acb[a-z0-9]+|"
    r"sst-main|x-main|x-acb[a-z0-9]+|csm-hit|"
    r"x-amz-security-token|x-amz-id-2|x-amz-request-id|"
    r"auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|"
    r"jsessionid|phpsessid|ue_sid|ue_id|ue_mid|"
    r"customer[_-]?id|customerid|directed[_-]?id|sid"
)

_COOKIE_HEADER_RE = re.compile(
    r"\b(?:Set-)?Cookie\s*:\s*[^\r\n<]+",
    re.IGNORECASE,
)
_AUTH_BEARER_RE = re.compile(
    r"\b(?:Authorization\s*:\s*)?Bearer\s+[A-Za-z0-9._+/=-]{8,}",
    re.IGNORECASE,
)
_SENSITIVE_KV_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])(?:{_SENSITIVE_KEY_NAMES})\s*(?:=|:)\s*\"?[^\s;,\"'<>\r\n]{{4,}}\"?"
)
_SENSITIVE_JSON_KV_RE = re.compile(
    rf'(?i)"(?:{_SENSITIVE_KEY_NAMES})"\s*:\s*"[^"\r\n]{{4,}}"'
)
_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_LONG_BASE64_PADDED_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={1,2}(?![A-Za-z0-9+/=])")
_LONG_OPAQUE_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_/-])(?=[A-Za-z0-9_-]*[A-Z])(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_=-]{40,}(?![A-Za-z0-9_/-])"
)

# Email & Phone
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?1[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)"
)
_LABELED_PHONE_RE = re.compile(
    r"(?i)\b((?:Phone|Telephone|Tel|Mobile|Cell|Fax)\s*(?:Number|No\.?|#)?\s*[:#]\s*)([+\d()., -]{7,24})"
)

# Full PAN (13-19 digits, contiguous or single-space/hyphen grouped)
_PAN_CONTIGUOUS_RE = re.compile(r"(?<!\d)\d{13,19}(?!\d)")
_PAN_GROUPED_RE = re.compile(r"(?<![\dA-Za-z])(?:\d{1,8}[ -]){1,5}\d{1,8}(?![\dA-Za-z])")

# Gift card claim codes (e.g., AQ23-4B5C6D-7E8F) & labeled bank/account numbers
_CLAIM_CODE_RE = re.compile(r"\b(?=[A-Z0-9-]*[A-Z])[A-Z0-9]{4}-[A-Z0-9]{6}-[A-Z0-9]{4}\b")
_LABELED_CLAIM_CODE_RE = re.compile(
    r"(?i)\b((?:Claim|Gift\s+Card|Redemption|Voucher|Promo)\s+Code\s*[:#]\s*)([A-Za-z0-9-]{6,30})\b"
)
_LABELED_ACCOUNT_NUM_RE = re.compile(
    r"(?i)\b((?:Account|Routing|IBAN|Swift)\s*(?:Number|No\.?|#)\s*[:#]\s*)([A-Za-z0-9 -]{4,34})"
)

# Tracking numbers
_TRACKING_AMZL_RE = re.compile(r"\b(TBA\d{12,15})\b")
_TRACKING_UPS_RE = re.compile(r"\b(1Z[0-9A-Z]{16})\b")
_TRACKING_USPS_RE = re.compile(r"\b((?:94|93|92|95)\d{18,22})\b")
_LABELED_TRACKING_RE = re.compile(
    r"(?i)\b(Tracking\s+(?:ID|Number|No\.?|#)\s*:?\s*)([A-Z0-9-]{8,30})\b"
)

# Masked last-4 hints (single combined pass to avoid double-mapping; preserves labels & amounts)
_LAST4_COMBINED_RE = re.compile(
    r"(?i)(?P<prefix>"
    r"\b(?:ending\s+(?:in|with)|last\s+(?:4\s+)?digits\s*[:#]?|last\s+4\s*[:#]?)\s*|"
    r"\b(?:Amazon\s+Prime\s+Visa|Prime\s+Visa|Amazon\s+Store\s+Card|Amazon\s+Rewards\s+Visa|"
    r"American\s+Express|Visa|Master\s*Card|Amex|Discover|Diners(?:\s+Club)?|JCB|"
    r"Debit(?:\s+Card)?|Credit(?:\s+Card)?|Checking(?:\s+Account)?|Bank\s+Account|Card)\s*"
    r"(?:(?:[•*xX]{2,12}[\s-]*)+|-\s*)|"
    r"(?:[•*]{4}[\s-]*){1,3}|"
    r"(?:\*{4,12}|•{4,12}|[xX]{4,12})[\s-]*"
    r")(?P<digits>\d{4})\b"
)

# Personal greetings, addresses, inline labeled PII, URLs in text
_GREETING_HELLO_RE = re.compile(r"\b(Hello,\s+)([A-Z][A-Za-z' .-]{1,40})(?=\s*$|[|!,.<\r\n])")
_DELIVERING_TO_RE = re.compile(r"\b(Delivering\s+to\s+)([A-Za-z .'-]+?\s+\d{5}(?:-\d{4})?)\b", re.IGNORECASE)
_DELIVER_TO_NAME_CITY_RE = re.compile(
    r"\b(Deliver\s+to\s+)([A-Z][A-Za-z' .-]{1,30}\s*-\s*[A-Za-z .'-]+\s+\d{5}(?:-\d{4})?)\b"
)
_NOT_USER_SIGNOUT_RE = re.compile(r"\bNot\s+[A-Z][A-Za-z' .-]{1,30}\?\s*Sign\s+Out\b")
_POSSESSIVE_AMAZON_RE = re.compile(r"\b[A-Z][A-Za-z'-]{1,30}'s\s+Amazon(?:\.com)?\b")
_PO_BOX_RE = re.compile(r"\bP\.?\s*O\.?\s*Box\s+\d+\b", re.IGNORECASE)
_STREET_ADDRESS_RE = re.compile(
    r"\b\d{1,6}\s+(?:[NSEW]\.?\s+)?[A-Za-z0-9.'-]+(?:\s+[A-Za-z0-9.'-]+){0,4}\s+"
    r"(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Dr|Drive|Ln|Lane|Ct|Court|Pl|Place|"
    r"Way|Cir|Circle|Ter|Terrace|Pkwy|Parkway|Hwy|Highway|Loop|Trl|Trail|Sq|Square)\b\.?"
    r"(?:\s*,?\s*(?:Apt|Apartment|Suite|Ste|Unit|Fl|Floor|Bldg|#)\s*[A-Za-z0-9-]+)?"
    r"(?:\s*,\s*[A-Za-z .'-]+,\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?",
    re.IGNORECASE,
)
_CITY_STATE_ZIP_RE = re.compile(r"\b(?!Sample City,\s*ST\s+00000\b)[A-Za-z][A-Za-z .'-]{1,30},\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?\b")
_INLINE_PII_LABEL_RE = re.compile(
    r"(?i)\b(Ship(?:ped)?\s+to|Deliver\s+to|Recipient|Customer\s+Name|Account\s+Holder|"
    r"Billed\s+to|Cardholder|Ordered\s+by)\s*:\s*([^|\r\n<]+?)"
    r"(?=(?:\s+(?:Card|Total|Subtotal|Order|Payment|Visa|Master\s*Card|Amex|American\s+Express|"
    r"Discover|Gift|Amount|Tax|Shipping|Status|Date|Qty|Item|Grand\s+Total)\s*:|\s*\||\s*$))"
)
_INLINE_GIFT_MSG_RE = re.compile(
    r"(?i)\b(Gift\s+(?:Message|Note)|Delivery\s+(?:Instructions|Note)|Gate\s+Code|Access\s+Code)\s*:\s*[^\r\n<]+"
)
_INLINE_SELLER_RE = re.compile(
    r"(?i)\b((?:Sold|Supplied|Fulfilled)\s+by\s*:\s*)([^\s\r\n<(][^\r\n<(]*?)(\s*\([^)]*\)|\s*\()?(?=\s*(?:\r?\n|$))"
)
_INLINE_URL_RE = re.compile(r"https?://[^\s<>\"']+")

# DOM structural section classifiers
_ACCOUNT_HEADER_TOKENS = (
    "nav-link-accountlist",
    "nav-your-amazon-text",
    "glow-ingress",
    "nav-global-location",
    "nav-flyout-accountlist",
    "nav-al-your-account",
    "account-header",
    "accountheader",
    "customer-header",
    "customer-name",
)

_ADDRESS_CONTAINER_TOKENS = (
    "displayaddressdiv",
    "displayaddressul",
    "od-shipping-address",
    "shipping-address",
    "shippingaddress",
    "billing-address",
    "billingaddress",
    "delivery-address",
    "deliveryaddress",
    "recipient-address",
    "yohtmlc-recipient",
    "ship-to-address",
    "shiptoaddress",
    "bill-to-address",
    "billtoaddress",
)

_GIFT_MSG_CONTAINER_TOKENS = (
    "gift-message",
    "giftmessage",
    "gift_message",
    "gift-note",
    "giftnote",
    "delivery-instructions",
    "deliveryinstructions",
    "delivery_instructions",
    "delivery-note",
    "deliverynote",
    "gate-code",
    "access-code",
)

_SELLER_CONTAINER_TOKENS = (
    "seller-name",
    "sellername",
    "seller_name",
    "merchant-name",
    "merchantname",
)

_TRACKING_CONTAINER_TOKENS = (
    "tracking-id",
    "trackingid",
    "tracking_id",
    "tracking-number",
    "trackingnumber",
    "tracking_number",
    "carrier-tracking",
)

_PRODUCT_TITLE_TOKENS = (
    "yohtmlc-product-title",
    "itemtitle",
    "item-title",
    "product-title",
    "producttitle",
    "od-item-title",
    "uf-item-title",
    "digital-item-title",
    "item-name",
    "product-name",
)

_ADDRESS_HEADING_RE = re.compile(
    r"\A(?:(?:Shipping|Billing|Delivery)\s+Address|(?:Ship|Bill|Deliver|Sold)\s+To|Recipient|Account\s+Holder|Cardholder|Ordered\s+By)\s*:?\Z",
    re.IGNORECASE,
)
_GIFT_HEADING_RE = re.compile(
    r"\A(?:Gift\s+(?:Message|Note)|Delivery\s+(?:Instructions|Note)|Gate\s+Code|Access\s+Code)\s*:?\Z",
    re.IGNORECASE,
)
_INVOICE_QTY_OF_RE = re.compile(r"\A(\s*\d+\s+of:\s*)(.*)\Z", re.IGNORECASE | re.DOTALL)
_PROTECTED_SUMMARY_MARKERS = (
    "order summary",
    "grand total",
    "items ordered",
    "payment information",
    "credit card transactions",
)

# Audit patterns (applied to raw serialized output; never echo matched text!)
_AUDIT_SCRIPT_TAG_RE = re.compile(r"<\s*script\b", re.IGNORECASE)
_AUDIT_JS_URI_RE = re.compile(r"\bjavascript\s*:", re.IGNORECASE)
_AUDIT_INLINE_EVENT_RE = re.compile(r"<[a-zA-Z][^>]*\s+on[a-z]+\s*=", re.IGNORECASE)
_AUDIT_ACTIVE_TAG_RE = re.compile(
    r"<\s*(?:iframe|frame|frameset|object|embed|applet|noscript|link|style|template)\b",
    re.IGNORECASE,
)
_AUDIT_HIDDEN_INPUT_RE = re.compile(
    r"<\s*input\b[^>]*\btype\s*=\s*(?:[\"'])?(?:hidden|password)\b",
    re.IGNORECASE,
)
_AUDIT_COMMENT_RE = re.compile(r"<!--")
_AUDIT_SENSITIVE_DATA_ATTR_RE = re.compile(
    r"<[a-zA-Z][^>]*\s+data-(?:a-state|a-modal|csa-|csrf|session|customer|token|tracking|ue-|pmts-|reftag)",
    re.IGNORECASE,
)
_AUDIT_QUERY_STRING_RE = re.compile(
    r"""\b(?:href|src|action)\s*=\s*(?:"[^"]*\?[^"]*"|'[^']*\?[^']*')""",
    re.IGNORECASE,
)
_AUDIT_SESSION_MARKER_RE = re.compile(
    rf"(?i)(?:{_COOKIE_HEADER_RE.pattern}|{_AUTH_BEARER_RE.pattern}|"
    rf"{_JWT_RE.pattern}|{_AMZN_OAUTH_RE.pattern}|{_AMZN_ACCOUNT_ID_RE.pattern}|"
    rf"(?<![A-Za-z0-9_-])(?:anti-csrftoken-a2z|x-csrf-token|csrf[_-]?token|"
    rf"session[_-]?token|session[_-]?id|sessionid|ubid-main|sess-at-main|at-main|"
    rf"x-amz-security-token|jsessionid|phpsessid)\s*(?:=|:))"
)


# ---------------------------------------------------------------------------
# Public Data Structures & Exceptions
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SanitizeOptions:
    """Configuration for offline HTML sanitization."""

    scrub_titles: bool = True
    strict_audit: bool = True
    extra_redact_terms: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuditFinding:
    """Strictly redacted audit finding (never carries raw secret/PII substrings)."""

    code: str
    message: str
    line: int | None = None
    filename: str | None = None


class SanitizationError(Exception):
    """Base error for sanitization failures."""


class UnsafeOutputPathError(SanitizationError):
    """Raised when an output path would mutate inputs in place or write inside a git repo."""


class SanitizationAuditError(SanitizationError):
    """Raised when the fail-closed post-sanitization audit detects residual sensitive data."""

    def __init__(self, findings: Sequence[AuditFinding]) -> None:
        self.findings: tuple[AuditFinding, ...] = tuple(findings)
        summary = f"Post-sanitization audit failed with {len(self.findings)} finding(s)."
        super().__init__(summary)


@dataclass(frozen=True)
class SanitizedDocument:
    """Result of sanitizing a single HTML document."""

    html: str
    findings: tuple[AuditFinding, ...] = ()


@dataclass(frozen=True)
class SanitizedFileResult:
    """Result of sanitizing a single input file to a destination path."""

    input_path: Path
    output_path: Path


@dataclass(frozen=True)
class BatchSanitizationResult:
    """Summary of sanitizing one or more local HTML files in one deterministic session."""

    files: tuple[SanitizedFileResult, ...]
    order_ids_mapped: int
    asins_mapped: int
    titles_mapped: int
    last4_mapped: int
    tracking_numbers_mapped: int
    sellers_mapped: int


@dataclass
class SanitizationContext:
    """Deterministic cross-file pseudonymization table for a single invocation."""

    _order_id_map: dict[str, str] = field(default_factory=dict)
    _synthetic_order_ids: set[str] = field(default_factory=set)
    _original_non_synthetic_order_ids: set[str] = field(default_factory=set)
    _digital_order_counter: int = 0
    _standard_order_counter: int = 0

    _asin_map: dict[str, str] = field(default_factory=dict)
    _synthetic_asins: set[str] = field(default_factory=set)
    _original_non_synthetic_asins: set[str] = field(default_factory=set)

    _title_by_key: dict[str, str] = field(default_factory=dict)
    _title_counter: int = 0

    _last4_map: dict[str, str] = field(default_factory=dict)
    _used_last4: set[str] = field(default_factory=set)

    _tracking_map: dict[str, str] = field(default_factory=dict)
    _seller_map: dict[str, str] = field(default_factory=dict)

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
    def order_ids_mapped(self) -> int:
        return len(self._order_id_map)

    @property
    def asins_mapped(self) -> int:
        return len(self._asin_map)

    @property
    def titles_mapped(self) -> int:
        return self._title_counter

    @property
    def last4_mapped(self) -> int:
        return len(self._last4_map)

    @property
    def tracking_numbers_mapped(self) -> int:
        return len(self._tracking_map)

    @property
    def sellers_mapped(self) -> int:
        return len(self._seller_map)

    def map_order_id(self, raw_order_id: str) -> str:
        """Map an Amazon order ID deterministically to a synthetic 3-7-7 order ID."""
        if raw_order_id in self._synthetic_order_ids:
            return raw_order_id
        existing = self._order_id_map.get(raw_order_id)
        if existing is not None:
            return existing

        if raw_order_id[0].isalpha():
            self._digital_order_counter += 1
            num = self._digital_order_counter
            synthetic = f"D01-{num:07d}-{num:07d}"
        else:
            self._standard_order_counter += 1
            num = self._standard_order_counter
            synthetic = f"111-{num:07d}-{num:07d}"

        self._order_id_map[raw_order_id] = synthetic
        self._synthetic_order_ids.add(synthetic)
        if raw_order_id != synthetic:
            self._original_non_synthetic_order_ids.add(raw_order_id)
        return synthetic

    def map_asin(self, raw_asin: str) -> str:
        """Map an Amazon ASIN deterministically to a synthetic 10-character B0... ASIN."""
        normalized = raw_asin.strip().upper()
        if normalized in self._synthetic_asins:
            return normalized
        existing = self._asin_map.get(normalized)
        if existing is not None:
            return existing

        idx = len(self._asin_map) + 1
        if idx <= 999:
            synthetic = f"B000SYN{idx:03d}"
        elif idx <= 9999:
            synthetic = f"B00SYN{idx:04d}"
        else:
            synthetic = f"B0SYN{idx:05d}"

        self._asin_map[normalized] = synthetic
        self._synthetic_asins.add(synthetic)
        if normalized != synthetic:
            self._original_non_synthetic_asins.add(normalized)
        return synthetic

    def map_title(self, raw_title: str, *, asin: str | None = None) -> str:
        """Map a product title deterministically to 'Sample Item N'."""
        cleaned = re.sub(r"\s+", " ", raw_title).strip()
        if re.fullmatch(r"Sample Item \d+", cleaned):
            return cleaned

        title_key = f"title:{cleaned.casefold()}" if cleaned else None
        asin_key: str | None = None
        if asin is not None:
            synth_asin = self.map_asin(asin)
            asin_key = f"asin:{synth_asin}"
            if asin_key in self._title_by_key:
                return self._title_by_key[asin_key]
            if title_key is not None and title_key in self._title_by_key:
                existing = self._title_by_key[title_key]
                self._title_by_key[asin_key] = existing
                return existing
        elif title_key is not None and title_key in self._title_by_key:
            return self._title_by_key[title_key]

        self._title_counter += 1
        synthetic = f"Sample Item {self._title_counter}"
        if asin_key is not None:
            self._title_by_key[asin_key] = synthetic
        if title_key is not None:
            self._title_by_key.setdefault(title_key, synthetic)
        return synthetic

    def map_last4(self, raw_last4: str) -> str:
        """Map a masked payment last-4 hint deterministically to a safe synthetic 4-digit code."""
        existing = self._last4_map.get(raw_last4)
        if existing is not None:
            return existing

        for candidate in _SYNTHETIC_LAST4_POOL:
            if candidate != raw_last4 and candidate not in self._used_last4:
                self._last4_map[raw_last4] = candidate
                self._used_last4.add(candidate)
                return candidate

        for n in range(1, 10000):
            candidate = f"{n:04d}"
            if candidate != raw_last4 and candidate not in self._used_last4:
                self._last4_map[raw_last4] = candidate
                self._used_last4.add(candidate)
                return candidate

        raise RuntimeError("Exhausted synthetic last4 space")  # pragma: no cover

    def map_tracking(self, raw_tracking: str) -> str:
        """Map a carrier tracking number deterministically to TRACKSYN0001, ..."""
        normalized = raw_tracking.strip().upper()
        if re.fullmatch(r"TRACKSYN\d{4,}", normalized):
            return normalized
        existing = self._tracking_map.get(normalized)
        if existing is not None:
            return existing
        synthetic = f"TRACKSYN{len(self._tracking_map) + 1:04d}"
        self._tracking_map[normalized] = synthetic
        return synthetic

    def map_seller(self, raw_seller: str) -> str:
        """Map a seller name deterministically to Sample Seller 1, ..."""
        cleaned = re.sub(r"\s+", " ", raw_seller).strip()
        if not cleaned:
            return ""
        if re.fullmatch(r"Sample Seller \d+", cleaned):
            return cleaned
        key = cleaned.casefold()
        existing = self._seller_map.get(key)
        if existing is not None:
            return existing
        synthetic = f"Sample Seller {len(self._seller_map) + 1}"
        self._seller_map[key] = synthetic
        return synthetic


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------


def _normalize_marker_tokens(tag: Tag) -> str:
    """Return a lowercased string combining tag id, classes, and data-component."""
    parts: list[str] = []
    tag_id = tag.get("id")
    if isinstance(tag_id, str):
        parts.append(tag_id)
    cls = tag.get("class")
    if isinstance(cls, list):
        parts.extend(str(c) for c in cls)
    elif isinstance(cls, str):
        parts.append(cls)
    for attr in ("data-component", "data-component-type", "data-testid", "data-test-id"):
        val = tag.get(attr)
        if isinstance(val, str):
            parts.append(val)
    return " ".join(parts).lower()


def _has_any_token(haystack: str, tokens: tuple[str, ...]) -> bool:
    return any(tok in haystack for tok in tokens)


def _contains_protected_summary(tag: Tag) -> bool:
    text_lower = tag.get_text(" ", strip=True).lower()
    return any(marker in text_lower for marker in _PROTECTED_SUMMARY_MARKERS)


def _extract_asin_from_url(url: str) -> str | None:
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return None
    m = _PRODUCT_URL_PATH_RE.match(parsed.path or "")
    if not m:
        return None
    candidate = m.group(2).upper()
    if _ASIN_STRICT_RE.fullmatch(candidate):
        return candidate
    return None


def _find_associated_asin(tag: Tag) -> str | None:
    """Find an ASIN associated with a tag via its href, data-asin, descendants, or near ancestors."""
    href = tag.get("href")
    if isinstance(href, str):
        asin = _extract_asin_from_url(href)
        if asin:
            return asin

    data_asin = tag.get("data-asin")
    if isinstance(data_asin, str) and _ASIN_STRICT_RE.fullmatch(data_asin.strip().upper()):
        return data_asin.strip().upper()

    for link in tag.find_all("a", href=True):
        link_href = link.get("href")
        if isinstance(link_href, str):
            asin = _extract_asin_from_url(link_href)
            if asin:
                return asin

    parent = tag.parent
    depth = 0
    while isinstance(parent, Tag) and depth < 4:
        p_asin = parent.get("data-asin")
        if isinstance(p_asin, str) and _ASIN_STRICT_RE.fullmatch(p_asin.strip().upper()):
            return p_asin.strip().upper()
        parent = parent.parent
        depth += 1

    return None


def _is_tracking_pixel(tag: Tag) -> bool:
    """Detect 1x1 tracking pixel <img> tags and beacon URLs."""
    width = str(tag.get("width", "")).strip().lower().removesuffix("px")
    height = str(tag.get("height", "")).strip().lower().removesuffix("px")
    if width in {"0", "1"} and height in {"0", "1"}:
        return True
    src = str(tag.get("src", "")).lower()
    if any(hint in src for hint in _TRACKING_IMG_HINTS):
        return True
    style = str(tag.get("style", "")).lower().replace(" ", "")
    if "display:none" in style or "visibility:hidden" in style:
        return True
    return False


def _is_sensitive_input(tag: Tag) -> bool:
    input_type = str(tag.get("type", "")).strip().lower()
    if input_type in {"hidden", "password"}:
        return True
    combined = " ".join(
        str(tag.get(attr, "")) for attr in ("name", "id", "autocomplete")
    ).lower()
    sensitive_names = (
        "csrf",
        "token",
        "session",
        "password",
        "card",
        "pan",
        "cvv",
        "ssn",
        "routing",
        "account",
    )
    return any(tok in combined for tok in sensitive_names)


def _is_synthetic_order_id(text: str) -> bool:
    return bool(_SYNTHETIC_ORDER_ID_RE.fullmatch(text))


def _digits_count(text: str) -> int:
    return sum(1 for ch in text if ch.isdigit())


def _synthetic_order_id_spans(text: str) -> list[tuple[int, int]]:
    return [m.span() for m in _SYNTHETIC_ORDER_ID_INLINE_RE.finditer(text)]


def _overlaps_any_span(span: tuple[int, int], spans: Sequence[tuple[int, int]]) -> bool:
    start, end = span
    return any(start < s_end and end > s_start for s_start, s_end in spans)


def _scrub_pans(text: str) -> str:
    """Scrub 13-19 digit PANs (contiguous or grouped) while preserving synthetic order IDs."""
    text = _PAN_CONTIGUOUS_RE.sub("[REDACTED_CARD_NUMBER]", text)
    protected_spans = _synthetic_order_id_spans(text)

    def _replace_grouped(match: re.Match[str]) -> str:
        val = match.group(0)
        if _is_synthetic_order_id(val) or _overlaps_any_span(match.span(), protected_spans):
            return val
        count = _digits_count(val)
        if 13 <= count <= 19:
            return "[REDACTED_CARD_NUMBER]"
        return val

    text = _PAN_GROUPED_RE.sub(_replace_grouped, text)
    return text


def _sanitize_url(raw_url: str, context: SanitizationContext) -> str | None:
    """Sanitize a URL attribute value: strip queries/fragments/slugs, pseudonymize IDs."""
    cleaned = raw_url.strip()
    if not cleaned:
        return None
    if cleaned.startswith("#"):
        return "#"

    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return None

    scheme = parsed.scheme.lower()
    if scheme in _DANGEROUS_URL_SCHEMES:
        return None
    if scheme and scheme not in {"http", "https"}:
        return None

    host = (parsed.hostname or "").lower()
    if host and not _AMAZON_HOST_RE.search(host):
        # External links (e.g., carrier tracking URLs, ad trackers) are stripped to '#'
        return "#"

    path = parsed.path or "/"
    # 1. Normalize product paths to strip private product title slugs and tracking refs
    prod_match = _PRODUCT_URL_PATH_RE.match(path)
    if prod_match:
        prefix = prod_match.group(1)
        raw_asin = prod_match.group(2).upper()
        if _ASIN_STRICT_RE.fullmatch(raw_asin):
            synth_asin = context.map_asin(raw_asin)
            # Canonicalize prefix casing for /dp/ and /gp/product/
            norm_prefix = (
                "dp"
                if prefix.lower() == "dp"
                else "gp/product"
                if prefix.lower() == "gp/product"
                else prefix
            )
            return f"/{norm_prefix}/{synth_asin}"

    # 2. Strip /ref=... tracking segments
    path = _REF_SEGMENT_RE.sub("", path)

    # 3. Redact profile/seller/account identifiers in URL path
    path = _AMZN_ACCOUNT_ID_RE.sub("[REDACTED_ACCOUNT]", path)
    path = re.sub(r"(/gp/profile/)[^/]+", r"\1[REDACTED_ACCOUNT]", path, flags=re.IGNORECASE)

    # 4. Pseudonymize any order ID or ASIN in path
    path = _ORDER_ID_RE.sub(lambda m: context.map_order_id(m.group(1)), path)
    path = _ASIN_RE.sub(lambda m: context.map_asin(m.group(1)), path)

    # 5. Scrub any residual tokens, emails, PANs, tracking numbers in path
    path = _JWT_RE.sub("[REDACTED_TOKEN]", path)
    path = _AMZN_OAUTH_RE.sub("[REDACTED_TOKEN]", path)
    path = _EMAIL_RE.sub("[REDACTED_EMAIL]", path)
    path = _TRACKING_AMZL_RE.sub(lambda m: context.map_tracking(m.group(1)), path)
    path = _TRACKING_UPS_RE.sub(lambda m: context.map_tracking(m.group(1)), path)
    path = _scrub_pans(path)
    path = _LONG_HEX_RE.sub("[REDACTED_TOKEN]", path)
    path = _LONG_BASE64_PADDED_RE.sub("[REDACTED_TOKEN]", path)

    if not path.startswith("/"):
        path = "/" + path
    return path


def _sanitize_text(
    text: str,
    context: SanitizationContext,
    options: SanitizeOptions,
) -> str:
    """Apply ordered pseudonymization and redaction passes to a text string."""
    if not text or not text.strip():
        return text

    out = text

    # 1. User-supplied explicit redaction terms (longest first)
    if options.extra_redact_terms:
        for term in sorted(
            (t for t in options.extra_redact_terms if t),
            key=len,
            reverse=True,
        ):
            out = re.sub(re.escape(term), "[REDACTED]", out, flags=re.IGNORECASE)

    # 2. Inline URLs in plain text (strip query strings / slugs before other passes)
    out = _INLINE_URL_RE.sub(
        lambda m: _sanitize_url(m.group(0), context) or "[REDACTED_URL]",
        out,
    )

    # 3. Cookies, JWTs, OAuth, CSRF, session/auth markers & high-entropy tokens
    #    (Run BEFORE order ID mapping because Amazon session-id/ubid-main cookies use 3-7-7 format!)
    out = _COOKIE_HEADER_RE.sub("[REDACTED_TOKEN]", out)
    out = _AUTH_BEARER_RE.sub("[REDACTED_TOKEN]", out)
    out = _JWT_RE.sub("[REDACTED_TOKEN]", out)
    out = _AMZN_OAUTH_RE.sub("[REDACTED_TOKEN]", out)
    out = _AMZN_ACCOUNT_ID_RE.sub("[REDACTED_TOKEN]", out)
    out = _SENSITIVE_JSON_KV_RE.sub('"[REDACTED_KEY]": "[REDACTED_TOKEN]"', out)
    out = _SENSITIVE_KV_RE.sub("[REDACTED_TOKEN]", out)
    out = _LONG_HEX_RE.sub("[REDACTED_TOKEN]", out)
    out = _LONG_BASE64_PADDED_RE.sub("[REDACTED_TOKEN]", out)
    out = _LONG_OPAQUE_TOKEN_RE.sub("[REDACTED_TOKEN]", out)

    # 4. Deterministic Order ID pseudonymization (before PAN scrubbing!)
    out = _ORDER_ID_RE.sub(lambda m: context.map_order_id(m.group(1)), out)

    # 5. Deterministic ASIN pseudonymization
    out = _ASIN_RE.sub(lambda m: context.map_asin(m.group(1)), out)

    # 6. Email addresses (must leave zero residual email addresses!)
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)

    # 7. Tracking numbers (before PAN scrubbing so 20-22 digit USPS IDs map cleanly)
    out = _TRACKING_AMZL_RE.sub(lambda m: context.map_tracking(m.group(1)), out)
    out = _TRACKING_UPS_RE.sub(lambda m: context.map_tracking(m.group(1)), out)
    out = _TRACKING_USPS_RE.sub(lambda m: context.map_tracking(m.group(1)), out)
    out = _LABELED_TRACKING_RE.sub(
        lambda m: f"{m.group(1)}{context.map_tracking(m.group(2))}",
        out,
    )

    # 8. Full card/account numbers (13-19 digits) & gift card claim codes
    out = _scrub_pans(out)
    out = _LABELED_CLAIM_CODE_RE.sub(r"\1[REDACTED_CLAIM_CODE]", out)
    out = _CLAIM_CODE_RE.sub("[REDACTED_CLAIM_CODE]", out)
    out = _LABELED_ACCOUNT_NUM_RE.sub(r"\1[REDACTED_ACCOUNT_NUMBER]", out)

    # 9. Masked last-4 hints (single combined pass; preserves card network/type labels & amounts)
    out = _LAST4_COMBINED_RE.sub(
        lambda m: f"{m.group('prefix')}{context.map_last4(m.group('digits'))}",
        out,
    )

    # 10. Phone numbers
    out = _LABELED_PHONE_RE.sub(r"\1[REDACTED_PHONE]", out)
    out = _PHONE_RE.sub("[REDACTED_PHONE]", out)

    # 11. Personal greetings, seller labels, gift messages, inline labeled PII, addresses
    out = _GREETING_HELLO_RE.sub(r"\1Sample Customer", out)
    out = _DELIVERING_TO_RE.sub(r"\1Sample City 00000", out)
    out = _DELIVER_TO_NAME_CITY_RE.sub(r"\1Sample Customer - Sample City 00000", out)
    out = _NOT_USER_SIGNOUT_RE.sub("Not Sample Customer? Sign Out", out)
    out = _POSSESSIVE_AMAZON_RE.sub("Sample Customer's Amazon", out)
    out = _INLINE_GIFT_MSG_RE.sub(
        lambda m: (
            f"{m.group(1)}: [REDACTED_GIFT_MESSAGE]"
            if "gift" in m.group(1).lower()
            else f"{m.group(1)}: [REDACTED_DELIVERY_INSTRUCTIONS]"
        ),
        out,
    )
    out = _INLINE_SELLER_RE.sub(
        lambda m: f"{m.group(1)}{context.map_seller(m.group(2))}{m.group(3) or ''}",
        out,
    )
    out = _INLINE_PII_LABEL_RE.sub(
        lambda m: (
            f"{m.group(1)}: Sample Customer"
            if any(
                k in m.group(1).lower()
                for k in ("recipient", "customer", "holder", "cardholder", "ordered")
            )
            else f"{m.group(1)}: [REDACTED_ADDRESS]"
        ),
        out,
    )
    out = _PO_BOX_RE.sub("[REDACTED_ADDRESS]", out)
    out = _STREET_ADDRESS_RE.sub("[REDACTED_ADDRESS]", out)
    out = _CITY_STATE_ZIP_RE.sub("Sample City, ST 00000", out)

    return out


def _replace_tag_text_preserving_structure(tag: Tag, replacement: str) -> None:
    """Replace visible text inside a leaf/near-leaf tag without destroying its element wrapper."""
    if not any(isinstance(child, Tag) for child in tag.contents):
        tag.string = replacement
        return

    replaced = False
    for node in list(tag.descendants):
        if isinstance(node, NavigableString) and node.strip():
            if not replaced:
                node.replace_with(NavigableString(replacement))
                replaced = True
            else:
                node.replace_with(NavigableString(""))


def _scrub_address_block(container: Tag, *, start_line_idx: int = 0) -> int:
    """Scrub address/name lines inside a known address container while keeping headings and DOM tags."""
    line_idx = start_line_idx
    for node in list(container.descendants):
        if not isinstance(node, NavigableString):
            continue
        stripped = node.strip()
        if not stripped:
            continue
        parent = node.parent
        if isinstance(parent, Tag):
            if parent.name in {"h1", "h2", "h3", "h4", "h5", "h6"} or _ADDRESS_HEADING_RE.fullmatch(
                stripped
            ):
                continue
            parent_classes = " ".join(parent.get("class") or []).lower()
            if "displayaddressfullname" in parent_classes:
                node.replace_with(NavigableString("Sample Customer"))
                line_idx += 1
                continue
            if "displayaddressaddressline1" in parent_classes:
                node.replace_with(NavigableString("100 Sample St"))
                line_idx += 1
                continue
            if "displayaddressaddressline2" in parent_classes:
                node.replace_with(NavigableString("Unit 1"))
                line_idx += 1
                continue
            if "displayaddresscitystateorregionpostalcode" in parent_classes:
                node.replace_with(NavigableString("Sample City, ST 00000"))
                line_idx += 1
                continue
            if "displayaddresscountryname" in parent_classes:
                node.replace_with(NavigableString("Sample Country"))
                line_idx += 1
                continue
            if "displayaddressphonenumber" in parent_classes:
                node.replace_with(NavigableString("[REDACTED_PHONE]"))
                line_idx += 1
                continue

        # Generic address block lines: first line -> Sample Customer, next -> 100 Sample St, etc.
        if line_idx == 0:
            node.replace_with(NavigableString("Sample Customer"))
        elif line_idx == 1:
            node.replace_with(NavigableString("100 Sample St"))
        elif line_idx == 2:
            node.replace_with(NavigableString("Sample City, ST 00000"))
        else:
            node.replace_with(NavigableString("[REDACTED_ADDRESS]"))
        line_idx += 1
    return line_idx


def _scrub_following_siblings_as_address(heading: Tag) -> None:
    """Scrub address lines immediately following a bold/heading label inside a printable invoice cell."""
    line_idx = 0
    for sib in list(heading.next_siblings):
        if isinstance(sib, Tag):
            if sib.name == "br":
                continue
            if sib.name in {"table", "h1", "h2", "h3", "h4", "h5", "h6", "hr"}:
                break
            sib_text = sib.get_text(" ", strip=True)
            if sib.name in {"b", "strong"} and sib_text.endswith(":"):
                break
            if _contains_protected_summary(sib):
                break
            if sib_text:
                line_idx = _scrub_address_block(sib, start_line_idx=line_idx)
        elif isinstance(sib, NavigableString):
            stripped = sib.strip()
            if not stripped:
                continue
            if line_idx == 0:
                sib.replace_with(NavigableString("Sample Customer"))
            elif line_idx == 1:
                sib.replace_with(NavigableString("100 Sample St"))
            elif line_idx == 2:
                sib.replace_with(NavigableString("Sample City, ST 00000"))
            else:
                sib.replace_with(NavigableString("[REDACTED_ADDRESS]"))
            line_idx += 1


def _scrub_following_siblings_as_gift_note(heading: Tag, *, is_gift: bool) -> None:
    placeholder = "[REDACTED_GIFT_MESSAGE]" if is_gift else "[REDACTED_DELIVERY_INSTRUCTIONS]"
    replaced = False
    for sib in list(heading.next_siblings):
        if isinstance(sib, Tag):
            if sib.name == "br":
                continue
            if sib.name in {"table", "h1", "h2", "h3", "h4", "h5", "h6", "hr"}:
                break
            sib_text = sib.get_text(" ", strip=True)
            if sib.name in {"b", "strong"} and sib_text.endswith(":"):
                break
            if _contains_protected_summary(sib):
                break
            if sib_text:
                _replace_tag_text_preserving_structure(sib, "" if replaced else placeholder)
                replaced = True
        elif isinstance(sib, NavigableString):
            if not sib.strip():
                continue
            sib.replace_with(NavigableString("" if replaced else placeholder))
            replaced = True


def _scrub_dom_sections(
    soup: BeautifulSoup,
    context: SanitizationContext,
    options: SanitizeOptions,
) -> None:
    """Perform Amazon DOM-aware scrubbing before stripping data-* attributes."""
    # 1. Account / navigation / location headers
    for tag in soup.find_all(True):
        if tag.decomposed:
            continue
        markers = _normalize_marker_tokens(tag)
        if _has_any_token(markers, _ACCOUNT_HEADER_TOKENS) and not _contains_protected_summary(tag):
            _replace_tag_text_preserving_structure(tag, "Sample Customer")

    # 2. Address / recipient containers (by class/id/data-component)
    for tag in soup.find_all(True):
        if tag.decomposed:
            continue
        markers = _normalize_marker_tokens(tag)
        if _has_any_token(markers, _ADDRESS_CONTAINER_TOKENS) and not _contains_protected_summary(tag):
            _scrub_address_block(tag)

    # 3. Address / gift headings (e.g. printable invoice <b>Shipping Address:</b><br>...)
    for heading in soup.find_all(["b", "strong", "h1", "h2", "h3", "h4", "h5", "h6", "span", "div"]):
        if heading.decomposed:
            continue
        # Only leaf headings
        if heading.find(["div", "table", "ul", "ol", "p"]):
            continue
        text = heading.get_text(" ", strip=True)
        if _ADDRESS_HEADING_RE.fullmatch(text):
            _scrub_following_siblings_as_address(heading)
        elif _GIFT_HEADING_RE.fullmatch(text):
            _scrub_following_siblings_as_gift_note(heading, is_gift="gift" in text.lower())

    # 4. Gift message & delivery instruction containers
    for tag in soup.find_all(True):
        if tag.decomposed:
            continue
        markers = _normalize_marker_tokens(tag)
        if _has_any_token(markers, _GIFT_MSG_CONTAINER_TOKENS) and not _contains_protected_summary(tag):
            placeholder = (
                "[REDACTED_GIFT_MESSAGE]"
                if "gift" in markers
                else "[REDACTED_DELIVERY_INSTRUCTIONS]"
            )
            # Keep any child heading label, replace message text
            heading_tags = {
                h
                for h in tag.find_all(["h1", "h2", "h3", "h4", "h5", "h6", "b", "strong", "label"])
                if _GIFT_HEADING_RE.fullmatch(h.get_text(" ", strip=True))
            }
            replaced = False
            for node in list(tag.descendants):
                if not isinstance(node, NavigableString) or not node.strip():
                    continue
                if any(parent in heading_tags for parent in node.parents):
                    continue
                node.replace_with(NavigableString("" if replaced else placeholder))
                replaced = True

    # 5. Seller containers and seller links
    for tag in soup.find_all(True):
        if tag.decomposed:
            continue
        markers = _normalize_marker_tokens(tag)
        if _has_any_token(markers, _SELLER_CONTAINER_TOKENS) and not _contains_protected_summary(tag):
            raw = tag.get_text(" ", strip=True)
            if raw:
                _replace_tag_text_preserving_structure(tag, context.map_seller(raw))

    for link in soup.find_all("a", href=True):
        if link.decomposed:
            continue
        href = str(link.get("href", ""))
        if any(seg in href.lower() for seg in ("/gp/help/seller/", "/sp?", "/seller/")):
            raw = link.get_text(" ", strip=True)
            if raw and raw.lower() not in _ACTION_LINK_TEXTS:
                _replace_tag_text_preserving_structure(link, context.map_seller(raw))

    # 6. Tracking number containers
    for tag in soup.find_all(True):
        if tag.decomposed:
            continue
        markers = _normalize_marker_tokens(tag)
        if _has_any_token(markers, _TRACKING_CONTAINER_TOKENS) and not _contains_protected_summary(tag):
            raw = tag.get_text(" ", strip=True)
            if raw:
                m = _LABELED_TRACKING_RE.search(raw)
                if m:
                    replacement = _LABELED_TRACKING_RE.sub(
                        lambda mm: f"{mm.group(1)}{context.map_tracking(mm.group(2))}",
                        raw,
                    )
                else:
                    replacement = context.map_tracking(raw)
                _replace_tag_text_preserving_structure(tag, replacement)

    # 7. Product titles (default ON; preserves DOM containers and sanitized /dp/<ASIN> links)
    if options.scrub_titles:
        # 7a. Product links (/dp/<ASIN>, /gp/product/<ASIN>, ...)
        for link in soup.find_all("a", href=True):
            if link.decomposed:
                continue
            href = str(link.get("href", ""))
            asin = _extract_asin_from_url(href)
            if not asin:
                continue
            raw_text = link.get_text(" ", strip=True)
            if not raw_text:
                continue
            if raw_text.lower() in _ACTION_LINK_TEXTS:
                continue
            synth_title = context.map_title(raw_text, asin=asin)
            _replace_tag_text_preserving_structure(link, synth_title)
            if link.has_attr("title"):
                link["title"] = synth_title

        # 7b. Explicit product-title containers (may or may not wrap an <a>)
        for tag in soup.find_all(True):
            if tag.decomposed:
                continue
            markers = _normalize_marker_tokens(tag)
            if not _has_any_token(markers, _PRODUCT_TITLE_TOKENS):
                continue
            if _contains_protected_summary(tag):
                continue
            raw_text = tag.get_text(" ", strip=True)
            if not raw_text or re.fullmatch(r"Sample Item \d+", raw_text):
                continue
            asin = _find_associated_asin(tag)
            synth_title = context.map_title(raw_text, asin=asin)
            _replace_tag_text_preserving_structure(tag, synth_title)

        # 7c. Printable invoice "1 of: <i>Product Title</i>" / "2 of: Product Title" pattern
        for cell in soup.find_all(["td", "div", "p", "li"]):
            if cell.decomposed:
                continue
            # Inspect direct children so we don't touch outer layout cells
            for child in list(cell.contents):
                if not isinstance(child, NavigableString):
                    continue
                m = _INVOICE_QTY_OF_RE.match(str(child))
                if not m:
                    continue
                qty_prefix = m.group(1)
                trailing = m.group(2).strip()
                if trailing:
                    if not re.fullmatch(r"Sample Item \d+", trailing):
                        synth_title = context.map_title(trailing, asin=_find_associated_asin(cell))
                        child.replace_with(NavigableString(f"{qty_prefix}{synth_title}"))
                else:
                    # Look at immediate next sibling element (commonly <i>, <b>, <a>, <span>)
                    nxt = child.next_sibling
                    while isinstance(nxt, NavigableString) and not nxt.strip():
                        nxt = nxt.next_sibling
                    if isinstance(nxt, Tag) and nxt.name in {"i", "b", "em", "strong", "a", "span"}:
                        raw_title = nxt.get_text(" ", strip=True)
                        if raw_title and not re.fullmatch(r"Sample Item \d+", raw_title):
                            asin = _find_associated_asin(nxt) or _find_associated_asin(cell)
                            synth_title = context.map_title(raw_title, asin=asin)
                            _replace_tag_text_preserving_structure(nxt, synth_title)


def _sanitize_attributes(
    soup: BeautifulSoup,
    context: SanitizationContext,
    options: SanitizeOptions,
) -> None:
    """Filter and sanitize HTML attributes across all remaining tags."""
    for tag in soup.find_all(True):
        if tag.decomposed:
            continue

        if tag.name == "meta":
            charset = tag.get("charset")
            if isinstance(charset, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,32}", charset.strip()):
                tag.attrs = {"charset": charset.strip()}
            else:
                tag.decompose()
            continue

        new_attrs: dict[str, Any] = {}
        for attr_name, attr_val in list(tag.attrs.items()):
            lower = attr_name.lower()

            # Drop all inline event handlers and inline styles
            if lower.startswith("on") or lower == "style":
                continue

            # Strict allowlist for data-* attributes
            if lower.startswith("data-"):
                if lower not in _ALLOWED_DATA_ATTRS:
                    continue
                val_str = " ".join(attr_val) if isinstance(attr_val, list) else str(attr_val)
                val_str = val_str.strip()
                if lower == "data-asin":
                    if _ASIN_STRICT_RE.fullmatch(val_str.upper()):
                        new_attrs[lower] = context.map_asin(val_str)
                elif lower == "data-order-id":
                    m = _ORDER_ID_RE.search(val_str)
                    if m:
                        new_attrs[lower] = context.map_order_id(m.group(1))
                elif _SAFE_STRUCTURAL_DATA_RE.fullmatch(val_str):
                    cleaned_val = _sanitize_text(val_str, context, options)
                    if _SAFE_STRUCTURAL_DATA_RE.fullmatch(cleaned_val):
                        new_attrs[lower] = cleaned_val
                continue

            if lower not in _ALLOWED_ATTRS:
                continue

            if lower == "href":
                href_str = " ".join(attr_val) if isinstance(attr_val, list) else str(attr_val)
                sanitized_href = _sanitize_url(href_str, context)
                if sanitized_href is not None:
                    new_attrs["href"] = sanitized_href
                continue

            if lower == "class":
                classes = attr_val if isinstance(attr_val, list) else str(attr_val).split()
                clean_classes: list[str] = []
                for cls in classes:
                    c = _sanitize_text(str(cls), context, options)
                    if c and "[REDACTED" not in c:
                        clean_classes.append(c)
                if clean_classes:
                    new_attrs["class"] = clean_classes
                continue

            val_str = " ".join(attr_val) if isinstance(attr_val, list) else str(attr_val)

            if tag.name == "img" and lower in {"alt", "title"}:
                if val_str.strip():
                    new_attrs[lower] = "Sample Image"
                continue

            if lower in {"id", "aria-label", "title", "alt", "summary"}:
                cleaned = _sanitize_text(val_str, context, options)
                if cleaned:
                    new_attrs[lower] = cleaned
                continue

            # Remaining structural attributes (role, colspan, rowspan, scope, type, lang, dir, etc.)
            cleaned = _sanitize_text(val_str, context, options)
            if cleaned:
                new_attrs[lower] = cleaned

        tag.attrs = new_attrs


# ---------------------------------------------------------------------------
# Public API: Sanitization & Fail-Closed Audit
# ---------------------------------------------------------------------------


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def audit_sanitized_html(
    html: str,
    *,
    context: SanitizationContext | None = None,
    extra_forbidden: Iterable[str] = (),
    filename: str | None = None,
) -> tuple[AuditFinding, ...]:
    """Fail-closed post-sanitization audit pass.

    Scans raw serialized HTML for residual active tags, event handlers, comments,
    emails, 13-19 digit PANs, un-pseudonymized order IDs/ASINs, session/CSRF
    markers, sensitive data-* attributes, claim codes, tracking numbers, and
    URL query strings. Returned diagnostics NEVER echo raw matched values.
    """
    findings: list[AuditFinding] = []

    def _add(code: str, description: str, offset: int | None = None) -> None:
        line = _line_number_at(html, offset) if offset is not None else None
        loc = f" near line {line}" if line is not None else ""
        findings.append(
            AuditFinding(
                code=code,
                message=f"{description}{loc} [REDACTED]",
                line=line,
                filename=filename,
            )
        )

    for m in _AUDIT_SCRIPT_TAG_RE.finditer(html):
        _add("residual_script_tag", "Residual <script> tag detected", m.start())

    for m in _AUDIT_JS_URI_RE.finditer(html):
        _add("residual_script_tag", "Residual javascript: URI detected", m.start())

    for m in _AUDIT_INLINE_EVENT_RE.finditer(html):
        _add("residual_script_tag", "Residual inline on* event handler detected", m.start())

    for m in _AUDIT_ACTIVE_TAG_RE.finditer(html):
        _add("residual_active_tag", "Residual stripped active/tracking HTML tag detected", m.start())

    for m in _AUDIT_HIDDEN_INPUT_RE.finditer(html):
        _add("residual_active_tag", "Residual hidden/password <input> element detected", m.start())

    for m in _AUDIT_COMMENT_RE.finditer(html):
        _add("residual_html_comment", "Residual HTML comment detected", m.start())

    for m in _AUDIT_SENSITIVE_DATA_ATTR_RE.finditer(html):
        _add(
            "residual_session_or_csrf_marker",
            "Residual sensitive data-* attribute detected",
            m.start(),
        )

    for m in _AUDIT_QUERY_STRING_RE.finditer(html):
        _add("residual_query_string", "Residual URL query string detected in attribute", m.start())

    for m in _EMAIL_RE.finditer(html):
        _add("residual_email", "Residual email address detected", m.start())

    for m in _PAN_CONTIGUOUS_RE.finditer(html):
        _add("residual_pan", "Residual 13-19 digit card/account number detected", m.start())

    protected_order_spans = _synthetic_order_id_spans(html)
    for m in _PAN_GROUPED_RE.finditer(html):
        val = m.group(0)
        if _is_synthetic_order_id(val) or _overlaps_any_span(m.span(), protected_order_spans):
            continue
        if 13 <= _digits_count(val) <= 19:
            _add("residual_pan", "Residual 13-19 digit card/account number detected", m.start())

    for m in _ORDER_ID_RE.finditer(html):
        val = m.group(1)
        is_allowed = _is_synthetic_order_id(val)
        if context is not None:
            is_allowed = is_allowed and (val in context.synthetic_order_ids)
        if not is_allowed:
            _add("unpseudonymized_order_id", "Un-pseudonymized Amazon order ID detected", m.start())

    if context is not None:
        for orig_oid in context.original_non_synthetic_order_ids:
            idx = html.find(orig_oid)
            if idx != -1:
                _add(
                    "unpseudonymized_order_id",
                    "Original pre-sanitization order ID survived in output",
                    idx,
                )
        for orig_asin in context.original_non_synthetic_asins:
            idx = html.upper().find(orig_asin.upper())
            if idx != -1:
                _add(
                    "unpseudonymized_asin",
                    "Original pre-sanitization ASIN survived in output",
                    idx,
                )

    for m in _AUDIT_SESSION_MARKER_RE.finditer(html):
        _add(
            "residual_session_or_csrf_marker",
            "Residual session, cookie, token, or CSRF marker detected",
            m.start(),
        )

    for m in _CLAIM_CODE_RE.finditer(html):
        _add("residual_claim_code", "Residual gift card claim code detected", m.start())

    for m in _TRACKING_AMZL_RE.finditer(html):
        _add("residual_tracking_number", "Residual carrier tracking number detected", m.start())

    for m in _TRACKING_UPS_RE.finditer(html):
        _add("residual_tracking_number", "Residual carrier tracking number detected", m.start())

    html_lower = html.lower()
    for term in extra_forbidden:
        if term and term.lower() in html_lower:
            idx = html_lower.find(term.lower())
            _add("residual_forbidden_term", "Residual explicitly forbidden term detected", idx)

    return tuple(findings)


def sanitize_html(
    html: str,
    *,
    context: SanitizationContext | None = None,
    options: SanitizeOptions | None = None,
    filename: str | None = None,
) -> SanitizedDocument:
    """Sanitize a single HTML document offline and run the fail-closed audit pass."""
    ctx = context if context is not None else SanitizationContext()
    opts = options if options is not None else SanitizeOptions()

    normalized_input = html.replace("\r\n", "\n").replace("\r", "\n")
    soup = BeautifulSoup(normalized_input, "html.parser")

    # 1. Strip comments, CDATA, processing instructions, non-DOCTYPE declarations
    for node in list(soup.descendants):
        if isinstance(node, (Comment, CData, ProcessingInstruction)):
            node.extract()
        elif isinstance(node, Declaration) and not isinstance(node, Doctype):
            node.extract()

    # 2. Strip active, script, tracking, hidden input, and style elements
    for tag in list(soup.find_all(True)):
        if tag.decomposed:
            continue
        if tag.name in _STRIP_TAGS:
            tag.decompose()
            continue
        if tag.name == "input" and _is_sensitive_input(tag):
            tag.decompose()
            continue
        if tag.name == "img" and _is_tracking_pixel(tag):
            tag.decompose()
            continue

    # 3. Structural DOM-aware scrubbing (uses class/id/data-component/href before attr filtering)
    _scrub_dom_sections(soup, ctx, opts)

    # 4. Attribute filtering, URL query/slug stripping, and data-* allowlisting
    _sanitize_attributes(soup, ctx, opts)

    # 5. Text-level deterministic pseudonymization and redaction across remaining text nodes
    for node in list(soup.descendants):
        if isinstance(node, NavigableString) and not isinstance(
            node, (Doctype, Comment, CData, ProcessingInstruction, Declaration)
        ):
            original_str = str(node)
            sanitized_str = _sanitize_text(original_str, ctx, opts)
            if sanitized_str != original_str:
                node.replace_with(NavigableString(sanitized_str))

    serialized = str(soup).replace("\r\n", "\n").replace("\r", "\n")
    if serialized and not serialized.endswith("\n"):
        serialized += "\n"

    findings = audit_sanitized_html(
        serialized,
        context=ctx,
        extra_forbidden=opts.extra_redact_terms,
        filename=filename,
    )
    if opts.strict_audit and findings:
        raise SanitizationAuditError(findings)

    return SanitizedDocument(html=serialized, findings=findings)


# ---------------------------------------------------------------------------
# File / Batch Sanitization with Non-In-Place & Git-Repo Safety
# ---------------------------------------------------------------------------


def is_path_inside_git_repo(path: Path) -> bool:
    """Return True if path (or any ancestor) is inside a git repository or worktree."""
    resolved = path.resolve(strict=False)
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists():
            return True
    return False


def _decode_html_bytes(raw: bytes) -> str:
    """Decode locally saved browser HTML bytes (UTF-8 first, cp1252 fallback)."""
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def _compute_destination_paths(
    input_paths: Sequence[Path],
    out_dir: Path,
) -> list[tuple[Path, Path]]:
    """Compute collision-free non-in-place destination paths inside out_dir."""
    resolved_out = out_dir.resolve(strict=False)
    resolved_inputs = [p.resolve(strict=True) for p in input_paths]

    for inp in resolved_inputs:
        if resolved_out == inp.parent:
            raise UnsafeOutputPathError(
                "Refusing to write sanitized files into the same directory as an input file."
            )

    used_names: dict[str, int] = {}
    pairs: list[tuple[Path, Path]] = []
    input_set = set(resolved_inputs)

    for inp in resolved_inputs:
        stem = inp.stem
        suffix = inp.suffix or ".html"
        base_name = f"{stem}{suffix}"
        count = used_names.get(base_name.lower(), 0) + 1
        used_names[base_name.lower()] = count
        if count == 1:
            dest_name = base_name
        else:
            dest_name = f"{stem}-{count}{suffix}"

        dest = resolved_out / dest_name
        dest_resolved = dest.resolve(strict=False)
        if dest_resolved in input_set:
            raise UnsafeOutputPathError(
                "Refusing to overwrite an input file in place."
            )
        if dest.exists():
            for existing_inp in resolved_inputs:
                if os.path.samefile(dest, existing_inp):
                    raise UnsafeOutputPathError(
                        "Refusing to overwrite an input file in place."
                    )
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
    """Sanitize one or more local HTML files into out_dir with fail-closed auditing.

    - Never mutates input files in place.
    - Refuses to write inside a git repository unless allow_repo_output=True.
    - Sanitizes and audits ALL files in memory before writing ANY output file.
    """
    if not input_files:
        raise ValueError("At least one input HTML file must be provided.")

    if out_dir.exists() and not out_dir.is_dir():
        raise UnsafeOutputPathError(f"Output path is not a directory: {out_dir}")

    if not allow_repo_output and is_path_inside_git_repo(out_dir):
        raise UnsafeOutputPathError(
            "Refusing to write sanitized HTML inside a git repository. "
            "Choose an output directory outside the repository or pass --allow-repo-output explicitly."
        )

    validated_inputs: list[Path] = []
    for path in input_files:
        if not path.exists():
            raise FileNotFoundError(f"Input file not found: {path}")
        if not path.is_file():
            raise IsADirectoryError(f"Input path is not a regular file: {path}")
        validated_inputs.append(path)

    file_pairs = _compute_destination_paths(validated_inputs, out_dir)

    ctx = context if context is not None else SanitizationContext()
    opts = options if options is not None else SanitizeOptions()

    # Phase 1: Sanitize and audit ALL files in memory before writing anything to disk.
    staged: list[tuple[Path, Path, str]] = []
    all_findings: list[AuditFinding] = []
    non_strict_opts = SanitizeOptions(
        scrub_titles=opts.scrub_titles,
        strict_audit=False,
        extra_redact_terms=opts.extra_redact_terms,
    )

    for idx, (inp, dest) in enumerate(file_pairs, start=1):
        raw_html = _decode_html_bytes(inp.read_bytes())
        safe_label = f"input#{idx}"
        doc = sanitize_html(
            raw_html,
            context=ctx,
            options=non_strict_opts,
            filename=safe_label,
        )
        if doc.findings:
            all_findings.extend(doc.findings)
        staged.append((inp, dest, doc.html))

    if opts.strict_audit and all_findings:
        raise SanitizationAuditError(all_findings)

    # Phase 2: All files passed audit — create output directory and write sanitized outputs.
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[SanitizedFileResult] = []
    for inp, dest, sanitized_html in staged:
        dest.write_text(sanitized_html, encoding="utf-8", newline="\n")
        written.append(SanitizedFileResult(input_path=inp, output_path=dest))

    return BatchSanitizationResult(
        files=tuple(written),
        order_ids_mapped=ctx.order_ids_mapped,
        asins_mapped=ctx.asins_mapped,
        titles_mapped=ctx.titles_mapped,
        last4_mapped=ctx.last4_mapped,
        tracking_numbers_mapped=ctx.tracking_numbers_mapped,
        sellers_mapped=ctx.sellers_mapped,
    )
