"""Reusable offline HTML sanitization library for owner-provided Amazon pages.

This module has zero dependency on Cyclopts or any network/browser/account APIs.
It parses locally saved Amazon HTML (order details, printable invoices, related
transactions, grocery/returns), strips active/tracking/session payloads,
deterministically pseudonymizes identifying fields across multiple files in a
single invocation while preserving DOM structure needed by downstream HTML
extraction (#7), propagates DOM-discovered PII across all files in a second pass,
sanitizes output filenames, and runs a fail-closed post-sanitization audit pass.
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
        "data-card-network",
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

# Allowlisted payment network/wallet labels preserved on <img> alt / data-card-network
_SAFE_CARD_NETWORK_ALTS: frozenset[str] = frozenset(
    {
        "visa",
        "mastercard",
        "master card",
        "american express",
        "amex",
        "discover",
        "diners club",
        "diners",
        "jcb",
        "prime visa",
        "amazon prime visa",
        "amazon store card",
        "amazon rewards visa",
        "gift card",
        "amazon gift card",
        "debit card",
        "credit card",
        "checking",
        "checking account",
        "bank account",
        "apple pay",
        "paypal",
        "venmo",
        "affirm",
        "snap ebt",
        "ebt",
        "fsa",
        "hsa",
    }
)

_ISSUER_IMG_NETWORK_HINTS: tuple[tuple[str, str], ...] = (
    ("american-express", "american-express"),
    ("american_express", "american-express"),
    ("amex", "amex"),
    ("mastercard", "mastercard"),
    ("discover", "discover"),
    ("diners", "diners"),
    ("visa", "visa"),
    ("jcb", "jcb"),
    ("giftcard", "gift-card"),
    ("gift-card", "gift-card"),
    ("gift_card", "gift-card"),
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

# Order IDs: standard 3-7-7 numeric (e.g. 114-3941689-8772232) or letter-prefixed (D01-..., P01-...)
# Use alphanumeric boundaries (not \b) so underscore-adjacent IDs like order_114-... also match!
_ORDER_ID_RE = re.compile(r"(?<![A-Za-z0-9])((?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7})(?![A-Za-z0-9])")
_SYNTHETIC_ORDER_ID_RE = re.compile(r"\A(?:111|[A-Z]01)-(\d{7})-\1\Z")
_SYNTHETIC_ORDER_ID_INLINE_RE = re.compile(r"(?<![A-Za-z0-9])(?:111|[A-Z]01)-(\d{7})-\1(?![A-Za-z0-9])")

# ASINs: B0 + 8 uppercase alphanumeric chars (alphanumeric boundaries catch item_B08N5WRWNW too)
_ASIN_RE = re.compile(r"(?<![A-Za-z0-9])(B0[A-Z0-9]{8})(?![A-Za-z0-9])")
_ASIN_STRICT_RE = re.compile(r"\A(?:B0[A-Z0-9]{8}|\d{9}[\dX])\Z")
_LABELED_ISBN_ASIN_RE = re.compile(r"(?i:\b(?:ASIN|ISBN(?:-?10)?)\s*[:#]\s*)(\d{9}[\dX])\b")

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
        "add to cart",
        "add to list",
        "archive order",
        "ask a question",
        "ask product question",
        "buy again",
        "buy it again",
        "cancel items",
        "change shipping speed",
        "contact seller",
        "customer service",
        "get product support",
        "gift receipt",
        "help",
        "invoice",
        "learn more",
        "leave delivery feedback",
        "leave seller feedback",
        "order details",
        "order summary",
        "print invoice",
        "printable order summary",
        "problem with order",
        "rate this item",
        "related transactions",
        "replace item",
        "return items",
        "return or replace items",
        "see all reviews",
        "see details",
        "see more",
        "seller profile",
        "share",
        "shop now",
        "sign out",
        "track package",
        "track your package",
        "transactions",
        "view details",
        "view gift receipt",
        "view invoice",
        "view or print invoice",
        "view order",
        "view order details",
        "view refund status",
        "view return/refund status",
        "view transactions",
        "view your item",
        "write a product review",
        "your account",
        "your orders",
    }
)

# Token / Secret / Session / CSRF patterns
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_AMZN_OAUTH_RE = re.compile(r"\b(?:Atza|Atna|Atzr)\|[A-Za-z0-9._+/=-]{12,}")
_AMZN_ACCOUNT_ID_RE = re.compile(
    r"\bamzn1\.(?:account|ask|application)\.[A-Za-z0-9._-]{6,}\b", re.IGNORECASE
)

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
_FILENAME_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,12}")
_FILENAME_ORDER_ID_RE = re.compile(r"(?<!\d)((?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7})(?!\d)")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?1[\s\u00a0.-]?)?(?:\(\d{3}\)|\d{3})[\s\u00a0.-]\d{3}[\s\u00a0.-]\d{4}(?!\d)"
)
_LABELED_PHONE_RE = re.compile(
    r"(?i:\b((?:Phone|Telephone|Tel|Mobile|Cell|Fax)\s*(?:Number|No\.?|#)?\s*[:#]\s*))([+\d().,\u00a0 -]{7,24})"
)

# Full PAN (13-19 digits, contiguous or grouped with spaces/nbsp/ASCII or Unicode dashes)
_PAN_SEP = r"[ \t\u00a0\u2010-\u2015\u2212-]"
_PAN_CONTIGUOUS_RE = re.compile(r"(?<!\d)\d{13,19}(?!\d)")
_PAN_GROUPED_RUN_RE = re.compile(
    rf"(?<![\dA-Za-z])(?:\d{{1,8}}{_PAN_SEP})+\d{{1,8}}(?![\dA-Za-z])"
)
_PAN_DIGIT_GROUP_RE = re.compile(r"\d{1,8}")
# ISO dates / timestamps protected from grouped-PAN false positives
_ISO_DATETIME_RE = re.compile(
    r"\b(?:19|20)\d{2}-\d{2}-\d{2}(?:[T \t\u00a0]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?\b"
)

# Gift card claim codes (e.g., AQ23-4B5C6D-7E8F) & labeled bank/account numbers
_CLAIM_CODE_RE = re.compile(r"\b(?=[A-Z0-9-]*[A-Z])[A-Z0-9]{4}-[A-Z0-9]{6}-[A-Z0-9]{4}\b")
_LABELED_CLAIM_CODE_RE = re.compile(
    r"(?i:\b((?:Claim|Gift\s+Card|Redemption|Voucher|Promo)\s+Code\s*[:#]\s*))([A-Za-z0-9-]{6,30})\b"
)
_LABELED_ACCOUNT_NUM_RE = re.compile(
    r"(?i:\b((?:Account|Routing|IBAN|Swift)\s*(?:Number|No\.?|#)\s*[:#]\s*))([A-Za-z0-9 -]{4,34})"
)

# Tracking numbers (only the label is case-insensitive; value must contain a digit!)
_TRACKING_AMZL_RE = re.compile(r"(?<![A-Za-z0-9])(TBA\d{12,15})(?![A-Za-z0-9])")
_TRACKING_UPS_RE = re.compile(r"(?<![A-Za-z0-9])(1Z[0-9A-Z]{16})(?![A-Za-z0-9])")
_TRACKING_USPS_RE = re.compile(r"(?<![A-Za-z0-9])((?:94|93|92|95)\d{18,22})(?![A-Za-z0-9])")
_LABELED_TRACKING_RE = re.compile(
    r"(?i:\b(Tracking\s+(?:ID|Number|No\.?|#)\s*:?\s*))(?=[A-Z0-9-]*\d)([A-Z0-9-]{8,30})\b"
)

# Masked last-4 hints:
# - Never match bare "Card - 1234.56" or "Mastercard - 2026-03-05" or "Promotion ending in 2026"
# - Requires unambiguous masking chars (*, •, x/X) OR last-4 wording (with lookahead against decimals/dates)
_PAYMENT_CONTEXT_HINT_RE = re.compile(
    r"(?i)\b(?:visa|master\s*card|amex|american\s+express|discover|diners|jcb|"
    r"card|debit|credit|checking|bank|account|payment|tender|ending)\b"
)
_NON_PAYMENT_ENDING_PREFIX_RE = re.compile(
    r"(?i)\b(?:promotion|offer|trial|deal|sale|event|period|season|year|campaign|discount|window)\s+\Z"
)
_LAST4_COMBINED_RE = re.compile(
    r"(?P<prefix>"
    r"(?i:\b(?:ending\s+(?:in|with)|last\s+(?:4\s+)?digits\s*[:#]?|last\s+4\s*[:#]?)\s*)|"
    r"(?i:\b(?:Amazon\s+Prime\s+Visa|Prime\s+Visa|Amazon\s+Store\s+Card|Amazon\s+Rewards\s+Visa|"
    r"American\s+Express|Visa|Master\s*Card|Amex|Discover|Diners(?:\s+Club)?|JCB|"
    r"Debit(?:\s+Card)?|Credit(?:\s+Card)?|Checking(?:\s+Account)?|Bank\s+Account|Card)\s*"
    r"(?:(?:[•*xX]{2,12}[\s\u00a0-]*)+))|"
    r"(?:[•*]{4}[\s\u00a0-]*){1,3}|"
    r"(?:\*{4,12}|•{4,12}|[xX]{4,12})[\s\u00a0-]*"
    r")(?P<digits>\d{4})\b(?![.,]\d|-\d{2}\b)"
)

# Unicode-aware letter class for international names & cities
_UL = r"[^\W\d_]"

# Personal greetings, addresses, inline labeled PII, URLs in text
_GREETING_HELLO_RE = re.compile(
    rf"\b(Hello,\s+)({_UL}(?:{_UL}|[' .-])+?)(?=\s*(?:$|[|!,.<\r\n]))"
)
_DELIVERING_TO_RE = re.compile(
    rf"\b(Delivering\s+to\s+)({_UL}(?:{_UL}|[ .'-])+?\s+\d{{5}}(?:-\d{{4}})?)\b",
    re.IGNORECASE,
)
_DELIVER_TO_NAME_CITY_RE = re.compile(
    rf"\b(Deliver\s+to\s+)({_UL}(?:{_UL}|[' .-])+?\s*-\s*{_UL}(?:{_UL}|[ .'-])+?\s+\d{{5}}(?:-\d{{4}})?)\b"
)
_NOT_USER_SIGNOUT_RE = re.compile(rf"\bNot\s+{_UL}(?:{_UL}|[' .-])+?\?\s*Sign\s+Out\b")
_POSSESSIVE_AMAZON_RE = re.compile(rf"\b{_UL}(?:{_UL}|['-]){{1,30}}'s\s+Amazon(?:\.com)?\b")
_PO_BOX_RE = re.compile(r"\bP\.?\s*O\.?\s*Box\s+\d+\b", re.IGNORECASE)

# Case-sensitive street suffix + strict non-sentence-crossing street name to avoid mangling
# product titles like "Seagate 2 TB Portable External Hard Drive" or "10 PM. Place your order"
_STREET_SUFFIX_RE = (
    r"(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Dr|Drive|Ln|Lane|Ct|Court|"
    r"Pl|Place|Way|Cir|Circle|Ter|Terrace|Pkwy|Parkway|Hwy|Highway|Loop|Trl|Trail|Sq|Square)"
)
_STREET_ADDRESS_RE = re.compile(
    rf"\b\d{{1,6}}\s+(?:[NSEW]\.?\s+)?(?:[A-Z][A-Za-z0-9'-]*\s+){{1,4}}{_STREET_SUFFIX_RE}\b\.?"
    r"(?:\s*,?\s*(?:Apt|Apartment|Suite|Ste|Unit|Fl|Floor|Bldg|#)\s*[A-Za-z0-9-]+)?"
    rf"(?:\s*,\s*{_UL}(?:{_UL}|[ .'-])+,\s*[A-Z]{{2}}\s+\d{{5}}(?:-\d{{4}})?)?"
)
_NON_ADDRESS_PHRASE_RE = re.compile(
    r"(?i)\b(?:Hard\s+Drive|Flash\s+Drive|Thumb\s+Drive|USB\s+Drive|Solid\s+State\s+Drive|"
    r"Disk\s+Drive|Pen\s+Drive|External\s+Drive|Optical\s+Drive|Sample\s+St)\b"
)
_CITY_STATE_ZIP_RE = re.compile(
    rf"\b{_UL}(?:{_UL}|[ .'-]){{1,30}},\s*[A-Z]{{2}}\s+\d{{5}}(?:-\d{{4}})?\b"
)
_INLINE_PII_LABEL_RE = re.compile(
    r"(?i)\b(Ship(?:ped)?\s+to|Deliver\s+to|Recipient|Customer\s+Name|Account\s+Holder|"
    r"Billed\s+to|Cardholder|Ordered\s+by)\s*:\s*([^\s|\r\n<][^|\r\n<]*?)"
    r"(?=(?:\s+(?:Card|Total|Subtotal|Order|Payment|Visa|Master\s*Card|Amex|American\s+Express|"
    r"Discover|Gift|Amount|Tax|Shipping|Status|Date|Qty|Item|Grand\s+Total)\s*:|\s*\||\s*$))"
)
_INLINE_GIFT_MSG_RE = re.compile(
    r"(?i)\b(Gift\s+(?:Message|Note)|Delivery\s+(?:Instructions|Note)|Gate\s+Code|Access\s+Code)\s*:\s*[^\r\n<]+"
)
_INLINE_SELLER_RE = re.compile(
    r"(?i)\b((?:Sold|Supplied|Fulfilled)\s+by\s*:\s*)([^\s\r\n<(|$£€][^\r\n<(|$£€]*?)"
    r"(?=\s*(?:\(|$|\r?\n|\||Qty\b|Condition\s*:|[$£€]))"
)
_INLINE_URL_RE = re.compile(r"https?://[^\s<>\"']+")

# Monetary / quantity / shipment-status guards (never wipe economic/shipment facts!)
_MONETARY_OR_QTY_RE = re.compile(
    r"(?i)(?:[$£€¥]\s*\d|\b\d+(?:[.,]\d{2})\s*(?:USD|EUR|GBP|CAD|AUD)\b|"
    r"\bQty\s*[:#]?\s*\d+|\bQuantity\s*[:#]?\s*\d+|\b\d+\s+of:\b)"
)
_SHIPMENT_STATUS_RE = re.compile(
    r"(?i)\b(?:Delivered|Shipped|Arriving|Out\s+for\s+delivery|Preparing\s+for\s+shipment|"
    r"In\s+transit|Cancelled|Canceled|Refunded|Return\s+(?:started|complete|received))\b"
)
_NON_ADDRESS_CLASS_TOKENS: frozenset[str] = frozenset(
    {
        "status",
        "shipment-status",
        "total",
        "grand-total",
        "price",
        "item-price",
        "uf-price",
        "qty",
        "quantity",
        "item-qty",
        "amount",
        "txn-amount",
        "payment",
        "summary",
        "order-summary",
        "od-subtotals",
        "item",
        "yohtmlc-item",
    }
)
_METADATA_DESCENDANT_CLASSES: frozenset[str] = frozenset(
    {
        "qty",
        "quantity",
        "item-qty",
        "price",
        "item-price",
        "uf-price",
        "amount",
        "total",
        "status",
        "badge",
        "promo",
        "discount",
    }
)
_TITLE_DESCENDANT_CLASSES: frozenset[str] = frozenset(
    {
        "title",
        "item-title",
        "product-title",
        "yohtmlc-product-title",
        "od-item-title",
        "uf-item-title",
        "digital-item-title",
        "name",
        "item-name",
        "product-name",
    }
)

# Exact DOM token sets (matched against exact lowercased id / class / data-component tokens!)
_ACCOUNT_HEADER_TOKENS: frozenset[str] = frozenset(
    {
        "nav-link-accountlist",
        "nav-link-accountlist-nav-line-1",
        "nav-your-amazon-text",
        "glow-ingress-block",
        "glow-ingress-line1",
        "glow-ingress-line2",
        "nav-global-location-popover-link",
        "nav-global-location-slot",
        "nav-flyout-accountlist",
        "nav-al-your-account",
        "account-header",
        "accountheader",
        "customer-header",
        "customer-name",
    }
)

_ADDRESS_CONTAINER_TOKENS: frozenset[str] = frozenset(
    {
        "displayaddressdiv",
        "displayaddressul",
        "od-shipping-address",
        "od-shipping-address-container",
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
    }
)

_GIFT_MSG_CONTAINER_TOKENS: frozenset[str] = frozenset(
    {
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
    }
)

_SELLER_CONTAINER_TOKENS: frozenset[str] = frozenset(
    {
        "seller-name",
        "sellername",
        "seller_name",
        "merchant-name",
        "merchantname",
    }
)

_TRACKING_CONTAINER_TOKENS: frozenset[str] = frozenset(
    {
        "tracking-id",
        "trackingid",
        "tracking_id",
        "tracking-number",
        "trackingnumber",
        "tracking_number",
        "carrier-tracking",
    }
)

_PRODUCT_TITLE_TOKENS: frozenset[str] = frozenset(
    {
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
    }
)

_ADDRESS_HEADING_RE = re.compile(
    r"\A(?:(?:Shipping|Billing|Delivery)\s+Address|(?:Ship|Bill|Deliver|Sold)\s+To|Recipient|Account\s+Holder|Cardholder|Ordered\s+By)\s*:?\Z",
    re.IGNORECASE,
)
_GIFT_HEADING_RE = re.compile(
    r"\A(?:Gift\s+(?:Message|Note)|Delivery\s+(?:Instructions|Note)|Gate\s+Code|Access\s+Code)\s*:?\Z",
    re.IGNORECASE,
)
_SELLER_LABEL_ONLY_RE = re.compile(
    r"\A(?:Sold|Supplied|Fulfilled)\s+by\s*:\Z",
    re.IGNORECASE,
)
_RECIPIENT_LABEL_ONLY_RE = re.compile(
    r"\A(?:Recipient|Customer\s+Name|Account\s+Holder|Cardholder|Ordered\s+By)\s*:?\Z",
    re.IGNORECASE,
)
_CELL_ACCOUNT_LABEL_RE = re.compile(
    r"\A(?:Account|Routing|IBAN|Swift)\s*(?:Number|No\.?|#)\s*:?\Z",
    re.IGNORECASE,
)
_CELL_PHONE_LABEL_RE = re.compile(
    r"\A(?:Phone|Telephone|Tel|Mobile|Cell|Fax)\s*(?:Number|No\.?|#)?\s*:?\Z",
    re.IGNORECASE,
)
_CELL_CLAIM_LABEL_RE = re.compile(
    r"\A(?:Claim|Gift\s+Card|Redemption|Voucher|Promo)\s+Code\s*:?\Z",
    re.IGNORECASE,
)
_CELL_TRACKING_LABEL_RE = re.compile(
    r"\ATracking\s+(?:ID|Number|No\.?|#)\s*:?\Z",
    re.IGNORECASE,
)
_INVOICE_QTY_OF_RE = re.compile(r"\A(\s*\d+\s+of:\s*)(.*)\Z", re.IGNORECASE | re.DOTALL)
_INVOICE_TRAILING_META_RE = re.compile(
    r"^(.*?)\s*((?:[-|]\s*)?(?:[$£€¥]\s*\d[\d,]*(?:\.\d{2})?|\b\d[\d,]*(?:\.\d{2})\s*(?:USD|EUR|GBP|CAD|AUD)\b|\bQty\s*[:#]?\s*\d+|\bCondition\s*:.*).*)$",
    re.IGNORECASE,
)
_PROTECTED_SUMMARY_MARKERS = (
    "order summary",
    "grand total",
    "items ordered",
    "payment information",
    "credit card transactions",
)

# Inline elements across which a single PII/card value may be split in Amazon DOM
_INLINE_TAGS: frozenset[str] = frozenset(
    {
        "span",
        "b",
        "strong",
        "i",
        "em",
        "small",
        "u",
        "font",
        "a",
        "mark",
        "abbr",
        "time",
        "code",
        "bdi",
        "bdo",
        "sup",
        "sub",
        "s",
        "ins",
        "del",
        "cite",
        "data",
        "q",
        "samp",
        "kbd",
        "var",
    }
)

# Audit patterns (applied to raw serialized output; never echo matched text!)
_AUDIT_SCRIPT_TAG_RE = re.compile(r"<\s*script\b", re.IGNORECASE)
_AUDIT_JS_URI_ATTR_RE = re.compile(
    r"""<[a-zA-Z][^>]*\s+[a-zA-Z0-9_:-]+\s*=\s*(?:"\s*javascript\s*:|'\s*javascript\s*:|javascript\s*:)""",
    re.IGNORECASE,
)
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

_GENERIC_PLACEHOLDERS_LOWER: frozenset[str] = frozenset(
    {
        "sample customer",
        "100 sample st",
        "unit 1",
        "sample city, st 00000",
        "sample country",
        "sample image",
        "united states",
        "usa",
        "us",
        "canada",
        "united kingdom",
        "uk",
    }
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
    findings: tuple[AuditFinding, ...] = ()


@dataclass
class SanitizationContext:
    """Deterministic cross-file pseudonymization table for a single invocation."""

    _order_id_map: dict[str, str] = field(default_factory=dict)
    _synthetic_order_ids: set[str] = field(default_factory=set)
    _original_non_synthetic_order_ids: set[str] = field(default_factory=set)
    _prefix_order_counters: dict[str, int] = field(default_factory=dict)

    _asin_map: dict[str, str] = field(default_factory=dict)
    _synthetic_asins: set[str] = field(default_factory=set)
    _original_non_synthetic_asins: set[str] = field(default_factory=set)

    _title_by_asin: dict[str, str] = field(default_factory=dict)
    _title_by_norm: dict[str, str] = field(default_factory=dict)
    _title_norm_owner_asin: dict[str, str] = field(default_factory=dict)
    _raw_titles_to_synthetic: dict[str, str] = field(default_factory=dict)
    _title_counter: int = 0

    _last4_map: dict[str, str] = field(default_factory=dict)
    _used_last4: set[str] = field(default_factory=set)

    _tracking_map: dict[str, str] = field(default_factory=dict)
    _seller_map: dict[str, str] = field(default_factory=dict)
    _raw_sellers_to_synthetic: dict[str, str] = field(default_factory=dict)
    _scrubbed_names: set[str] = field(default_factory=set)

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

    def record_scrubbed_name(self, raw_name: str) -> None:
        """Record a customer/recipient name discovered during DOM scrubbing for cross-file propagation."""
        cleaned = re.sub(r"\s+", " ", raw_name).strip()
        if len(cleaned) < 3:
            return
        lower = cleaned.casefold()
        if lower in _GENERIC_PLACEHOLDERS_LOWER or lower.startswith("[redacted"):
            return
        if _MONETARY_OR_QTY_RE.search(cleaned) or _SHIPMENT_STATUS_RE.search(cleaned):
            return
        # Only propagate multi-word names or unambiguous single-token proper names (>= 4 chars, letters)
        if re.search(r"\d", cleaned):
            return
        if " " in cleaned or len(cleaned) >= 4:
            self._scrubbed_names.add(cleaned)

    def map_order_id(self, raw_order_id: str) -> str:
        """Map an Amazon order ID deterministically while preserving its category prefix."""
        if raw_order_id in self._synthetic_order_ids and raw_order_id not in self._order_id_map:
            return raw_order_id
        existing = self._order_id_map.get(raw_order_id)
        if existing is not None:
            return existing

        prefix = f"{raw_order_id[0].upper()}01" if raw_order_id[0].isalpha() else "111"
        num = self._prefix_order_counters.get(prefix, 0) + 1
        synthetic = f"{prefix}-{num:07d}-{num:07d}"
        while synthetic in self._synthetic_order_ids:
            num += 1
            synthetic = f"{prefix}-{num:07d}-{num:07d}"
        self._prefix_order_counters[prefix] = num

        self._order_id_map[raw_order_id] = synthetic
        self._synthetic_order_ids.add(synthetic)
        if raw_order_id != synthetic:
            self._original_non_synthetic_order_ids.add(raw_order_id)
        return synthetic

    def map_asin(self, raw_asin: str) -> str:
        """Map an Amazon ASIN / ISBN-10 deterministically to a 10-character B0... ASIN."""
        normalized = raw_asin.strip().upper()
        if normalized in self._synthetic_asins and normalized not in self._asin_map:
            return normalized
        existing = self._asin_map.get(normalized)
        if existing is not None:
            return existing

        idx = len(self._asin_map) + 1
        synthetic = _format_synthetic_asin(idx)
        while synthetic in self._synthetic_asins:
            idx += 1
            synthetic = _format_synthetic_asin(idx)

        self._asin_map[normalized] = synthetic
        self._synthetic_asins.add(synthetic)
        if normalized != synthetic:
            self._original_non_synthetic_asins.add(normalized)
        return synthetic

    def map_title(self, raw_title: str, *, asin: str | None = None) -> str:
        """Map a product title deterministically to 'Sample Item N'."""
        cleaned = re.sub(r"\s+", " ", raw_title).strip()
        if not cleaned:
            return ""
        if re.fullmatch(r"Sample Item \d+", cleaned):
            return cleaned

        norm = cleaned.casefold()
        synth_asin = self.map_asin(asin) if asin is not None else None

        if synth_asin is not None:
            if synth_asin in self._title_by_asin:
                synthetic = self._title_by_asin[synth_asin]
                # Register alternate title alias for this ASIN if unclaimed by another ASIN
                owner = self._title_norm_owner_asin.get(norm)
                if owner is None or owner == synth_asin:
                    self._title_by_norm[norm] = synthetic
                    self._title_norm_owner_asin[norm] = synth_asin
                self._raw_titles_to_synthetic.setdefault(cleaned, synthetic)
                return synthetic

            # Reuse an unowned title mapping (e.g. printable invoice seen before order details)
            if norm in self._title_by_norm and norm not in self._title_norm_owner_asin:
                synthetic = self._title_by_norm[norm]
                self._title_by_asin[synth_asin] = synthetic
                self._title_norm_owner_asin[norm] = synth_asin
                self._raw_titles_to_synthetic.setdefault(cleaned, synthetic)
                return synthetic

            self._title_counter += 1
            synthetic = f"Sample Item {self._title_counter}"
            self._title_by_asin[synth_asin] = synthetic
            if norm not in self._title_by_norm:
                self._title_by_norm[norm] = synthetic
                self._title_norm_owner_asin[norm] = synth_asin
            self._raw_titles_to_synthetic.setdefault(cleaned, synthetic)
            return synthetic

        # No ASIN available — look up by normalized title
        if norm in self._title_by_norm:
            synthetic = self._title_by_norm[norm]
            self._raw_titles_to_synthetic.setdefault(cleaned, synthetic)
            return synthetic

        self._title_counter += 1
        synthetic = f"Sample Item {self._title_counter}"
        self._title_by_norm[norm] = synthetic
        self._raw_titles_to_synthetic.setdefault(cleaned, synthetic)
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
            self._raw_sellers_to_synthetic.setdefault(cleaned, existing)
            return existing
        synthetic = f"Sample Seller {len(self._seller_map) + 1}"
        self._seller_map[key] = synthetic
        self._raw_sellers_to_synthetic.setdefault(cleaned, synthetic)
        return synthetic


def _format_synthetic_asin(idx: int) -> str:
    """Format a deterministic 10-character B0... synthetic ASIN."""
    if idx <= 999:
        return f"B000SYN{idx:03d}"
    if idx <= 9999:
        return f"B00SYN{idx:04d}"
    if idx <= 99999:
        return f"B0SYN{idx:05d}"
    return f"B0S{idx:07d}"[:10]


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------


def _compile_flexible_term_re(term: str) -> re.Pattern[str] | None:
    """Compile a literal term into a case-insensitive regex matching across any whitespace/&nbsp;."""
    parts = term.strip().split()
    if not parts:
        return None
    pattern = r"[\s\u00a0]+".join(re.escape(p) for p in parts)
    # Add word-like boundaries on alphanumeric edges to prevent partial-word mangling
    if parts[0][0].isalnum():
        pattern = rf"(?<![A-Za-z0-9]){pattern}"
    if parts[-1][-1].isalnum():
        pattern = rf"{pattern}(?![A-Za-z0-9])"
    return re.compile(pattern, re.IGNORECASE)


def _tag_marker_token_set(tag: Tag) -> set[str]:
    """Return exact lowercased tokens from tag id, class list, and structural data-* attributes."""
    tokens: set[str] = set()
    tag_id = tag.get("id")
    if isinstance(tag_id, str) and tag_id.strip():
        tokens.add(tag_id.strip().lower())
    cls = tag.get("class")
    if isinstance(cls, list):
        for c in cls:
            if str(c).strip():
                tokens.add(str(c).strip().lower())
    elif isinstance(cls, str):
        for c in cls.split():
            tokens.add(c.lower())
    for attr in ("data-component", "data-component-type", "data-testid", "data-test-id"):
        val = tag.get(attr)
        if isinstance(val, str) and val.strip():
            tokens.add(val.strip().lower())
    return tokens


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


def _detect_card_network_from_img(tag: Tag) -> tuple[str | None, str | None]:
    """Return (preserved_alt, data_card_network) if <img> represents a payment card network icon."""
    alt_val = tag.get("alt")
    preserved_alt: str | None = None
    network_slug: str | None = None
    if isinstance(alt_val, str):
        alt_clean = re.sub(r"\s+", " ", alt_val).strip()
        if alt_clean.lower() in _SAFE_CARD_NETWORK_ALTS:
            preserved_alt = alt_clean
            network_slug = re.sub(r"\s+", "-", alt_clean.lower())

    src_val = str(tag.get("src", "")).lower()
    if network_slug is None and src_val:
        if any(k in src_val for k in ("issuer", "payment", "card", "pmts", "checkout")):
            for hint, slug in _ISSUER_IMG_NETWORK_HINTS:
                if hint in src_val:
                    network_slug = slug
                    break

    return preserved_alt, network_slug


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


def _protected_numeric_spans(text: str) -> list[tuple[int, int]]:
    """Return spans of synthetic order IDs and ISO dates/timestamps exempt from grouped-PAN scrubbing."""
    spans = [m.span() for m in _SYNTHETIC_ORDER_ID_INLINE_RE.finditer(text)]
    spans.extend(m.span() for m in _ISO_DATETIME_RE.finditer(text))
    return spans


def _overlaps_any_span(span: tuple[int, int], spans: Sequence[tuple[int, int]]) -> bool:
    start, end = span
    return any(start < s_end and end > s_start for s_start, s_end in spans)


def _mask_protected_numeric_spans(text: str) -> str:
    """Return a same-length view of text with synthetic order IDs & ISO dates masked out."""
    spans = _protected_numeric_spans(text)
    if not spans:
        return text
    chars = list(text)
    for start, end in spans:
        for i in range(start, end):
            chars[i] = "#"
    return "".join(chars)


def _find_grouped_pan_spans(text: str) -> list[tuple[int, int]]:
    """Find 13-19 digit grouped PAN spans without letting adjacent dates/order IDs or trailing expiry dates shield a PAN."""
    masked = _mask_protected_numeric_spans(text)
    result: list[tuple[int, int]] = []
    for match in _PAN_GROUPED_RUN_RE.finditer(masked):
        run_start = match.start()
        val = match.group(0)
        total = _digits_count(val)
        if 13 <= total <= 19:
            result.append(match.span())
        elif total > 19:
            # Extract consecutive digit groups (e.g. "4111 1111 1111 1111 12-2026" -> catch "4111 1111 1111 1111")
            groups = [(m.start(), m.end(), len(m.group(0))) for m in _PAN_DIGIT_GROUP_RE.finditer(val)]
            i = 0
            while i < len(groups):
                acc = 0
                best_j: int | None = None
                for j in range(i, len(groups)):
                    acc += groups[j][2]
                    if 13 <= acc <= 19:
                        best_j = j
                    elif acc > 19:
                        break
                if best_j is not None:
                    result.append((run_start + groups[i][0], run_start + groups[best_j][1]))
                    i = best_j + 1
                else:
                    i += 1
    return result


def _scrub_pans(text: str) -> str:
    """Scrub 13-19 digit PANs (contiguous or grouped) while preserving synthetic order IDs & ISO dates."""
    text = _PAN_CONTIGUOUS_RE.sub("[REDACTED_CARD_NUMBER]", text)
    pan_spans = _find_grouped_pan_spans(text)
    if not pan_spans:
        return text
    out = text
    for start, end in reversed(pan_spans):
        out = out[:start] + "[REDACTED_CARD_NUMBER]" + out[end:]
    return out


def _replace_last4_in_text(
    text: str,
    context: SanitizationContext,
) -> tuple[str, list[tuple[int, int]]]:
    """Replace masked last-4 card hints; returns (updated_text, mapped_digit_spans_in_updated_text)."""
    mapped_spans: list[tuple[int, int]] = []

    def _repl(match: re.Match[str]) -> str:
        prefix = match.group("prefix")
        digits = match.group("digits")
        # Avoid turning "Promotion ending in 2026" into a masked card last-4
        if prefix.lower().startswith("ending"):
            before = text[: match.start()]
            if _NON_PAYMENT_ENDING_PREFIX_RE.search(before):
                return match.group(0)
            if digits.startswith(("19", "20")) and not _PAYMENT_CONTEXT_HINT_RE.search(before[-80:]):
                return match.group(0)
        synth = context.map_last4(digits)
        # Since len(synth) == len(digits) == 4, offsets in updated text match offsets in text!
        mapped_spans.append((match.start("digits"), match.end("digits")))
        return f"{prefix}{synth}"

    return _LAST4_COMBINED_RE.sub(_repl, text), mapped_spans


def _compile_url_term_re(term: str) -> re.Pattern[str] | None:
    """Compile a term for URL path scrubbing across spaces, hyphens, underscores, dots, pluses, or compact."""
    parts = term.strip().split()
    if not parts:
        return None
    pattern = r"[\s._+-]*".join(re.escape(p) for p in parts)
    return re.compile(pattern, re.IGNORECASE)


def _sanitize_url(
    raw_url: str,
    context: SanitizationContext,
    options: SanitizeOptions | None = None,
) -> str | None:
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

    had_leading_slash = (parsed.path or "").startswith("/") or bool(host)
    # Decode percent-encoding (e.g. %20, %40) before sanitizing path segments
    path = unquote(parsed.path or ("/" if had_leading_slash else ""))

    # 1. Normalize product paths to strip private product title slugs and tracking refs
    prod_match = _PRODUCT_URL_PATH_RE.match(path if path.startswith("/") else "/" + path)
    if prod_match:
        prefix = prod_match.group(1)
        raw_asin = prod_match.group(2).upper()
        if _ASIN_STRICT_RE.fullmatch(raw_asin):
            synth_asin = context.map_asin(raw_asin)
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
    path = _FILENAME_ORDER_ID_RE.sub(lambda m: context.map_order_id(m.group(1)), path)
    path = _ASIN_RE.sub(lambda m: context.map_asin(m.group(1)), path)

    # 5. Scrub any residual tokens, emails, PANs, tracking numbers, and extra redact terms in path
    path = _JWT_RE.sub("[REDACTED_TOKEN]", path)
    path = _AMZN_OAUTH_RE.sub("[REDACTED_TOKEN]", path)
    path = _FILENAME_EMAIL_RE.sub("[REDACTED_EMAIL]", path)
    path = _TRACKING_AMZL_RE.sub(lambda m: context.map_tracking(m.group(1)), path)
    path = _TRACKING_UPS_RE.sub(lambda m: context.map_tracking(m.group(1)), path)
    path = _scrub_pans(path)
    path = _LONG_HEX_RE.sub("[REDACTED_TOKEN]", path)
    path = _LONG_BASE64_PADDED_RE.sub("[REDACTED_TOKEN]", path)

    if options and options.extra_redact_terms:
        for term in sorted((t for t in options.extra_redact_terms if t.strip()), key=len, reverse=True):
            pat = _compile_url_term_re(term)
            if pat:
                path = pat.sub("redacted", path)

    if had_leading_slash and not path.startswith("/"):
        path = "/" + path
    return path


def _sanitize_text_with_meta(
    text: str,
    context: SanitizationContext,
    options: SanitizeOptions,
) -> tuple[str, list[tuple[int, int]]]:
    """Apply ordered pseudonymization and redaction passes; returns (sanitized, mapped_last4_spans)."""
    if not text or not text.strip():
        return text, []

    out = text

    # 1. User-supplied explicit redaction terms (longest first, flexible whitespace/&nbsp;)
    if options.extra_redact_terms:
        for term in sorted(
            (t for t in options.extra_redact_terms if t.strip()),
            key=len,
            reverse=True,
        ):
            pat = _compile_flexible_term_re(term)
            if pat:
                out = pat.sub("[REDACTED]", out)

    # 2. Inline URLs in plain text (strip query strings / slugs before other passes)
    out = _INLINE_URL_RE.sub(
        lambda m: _sanitize_url(m.group(0), context, options) or "[REDACTED_URL]",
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

    # 5. Deterministic ASIN & labeled ISBN-10 pseudonymization
    out = _ASIN_RE.sub(lambda m: context.map_asin(m.group(1)), out)
    out = _LABELED_ISBN_ASIN_RE.sub(
        lambda m: f"{m.group(0)[: m.start(1) - m.start(0)]}{context.map_asin(m.group(1))}",
        out,
    )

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
    out, mapped_last4_spans = _replace_last4_in_text(out, context)

    # 10. Phone numbers
    before_post_last4 = out
    out = _LABELED_PHONE_RE.sub(r"\1[REDACTED_PHONE]", out)
    out = _PHONE_RE.sub("[REDACTED_PHONE]", out)

    # 11. Personal greetings, seller labels, gift messages, inline labeled PII, addresses
    def _replace_greeting(m: re.Match[str]) -> str:
        name = m.group(2).strip()
        if name.casefold() != "sample customer":
            context.record_scrubbed_name(name)
        return f"{m.group(1)}Sample Customer"

    out = _GREETING_HELLO_RE.sub(_replace_greeting, out)
    out = _DELIVERING_TO_RE.sub(
        lambda m: m.group(0)
        if m.group(2).strip().casefold() == "sample city 00000"
        else f"{m.group(1)}Sample City 00000",
        out,
    )
    out = _DELIVER_TO_NAME_CITY_RE.sub(
        lambda m: f"{m.group(1)}Sample Customer - Sample City 00000",
        out,
    )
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
        lambda m: f"{m.group(1)}{context.map_seller(m.group(2))}",
        out,
    )

    def _replace_inline_pii(m: re.Match[str]) -> str:
        label = m.group(1)
        val = m.group(2).strip()
        if any(
            k in label.lower()
            for k in ("recipient", "customer", "holder", "cardholder", "ordered")
        ):
            context.record_scrubbed_name(val)
            return f"{label}: Sample Customer"
        return f"{label}: [REDACTED_ADDRESS]"

    out = _INLINE_PII_LABEL_RE.sub(_replace_inline_pii, out)
    out = _PO_BOX_RE.sub("[REDACTED_ADDRESS]", out)
    out = _STREET_ADDRESS_RE.sub(
        lambda m: m.group(0) if _NON_ADDRESS_PHRASE_RE.search(m.group(0)) else "[REDACTED_ADDRESS]",
        out,
    )
    out = _CITY_STATE_ZIP_RE.sub(
        lambda m: m.group(0)
        if m.group(0).strip().casefold() == "sample city, st 00000"
        else "Sample City, ST 00000",
        out,
    )

    # Re-align mapped_last4_spans if post-last4 replacements shifted offsets (rare)
    if mapped_last4_spans and out != before_post_last4:
        # Conservative re-locate only exact matched synthetic 4-digit spans
        relocated: list[tuple[int, int]] = []
        for s_start, s_end in mapped_last4_spans:
            token = before_post_last4[s_start:s_end]
            idx = out.find(token)
            if idx != -1:
                relocated.append((idx, idx + len(token)))
        mapped_last4_spans = relocated

    return out, mapped_last4_spans


def _sanitize_text(
    text: str,
    context: SanitizationContext,
    options: SanitizeOptions,
) -> str:
    """Apply ordered pseudonymization and redaction passes to a text string."""
    out, _ = _sanitize_text_with_meta(text, context, options)
    return out


# ---------------------------------------------------------------------------
# Cross-Node Inline Span Scrubbing (handles values split across <span>/<b> tags)
# ---------------------------------------------------------------------------


def _collect_inline_text_nodes(container: Tag) -> list[NavigableString]:
    """Collect NavigableStrings inside container without crossing into nested block elements."""
    nodes: list[NavigableString] = []

    def _walk(el: Tag) -> None:
        for child in el.children:
            if isinstance(child, NavigableString):
                if not isinstance(child, (Doctype, Comment, CData, ProcessingInstruction, Declaration)):
                    nodes.append(child)
            elif isinstance(child, Tag) and child.name in _INLINE_TAGS:
                _walk(child)

    _walk(container)
    return nodes


def _apply_span_replacements(
    nodes: list[NavigableString],
    spans: list[tuple[int, int]],
    edits: list[tuple[int, int, str]],
    *,
    last4_edit_spans: set[tuple[int, int]] | None = None,
    mapped_last4_char_spans: dict[int, list[tuple[int, int]]] | None = None,
) -> bool:
    """Apply non-overlapping (start, end, replacement) edits across a list of NavigableStrings."""
    if not edits:
        return False
    node_texts = [str(n) for n in nodes]
    per_node_last4_spans: dict[int, list[tuple[int, int]]] = {}
    if mapped_last4_char_spans is not None:
        for idx, node in enumerate(nodes):
            existing = mapped_last4_char_spans.get(id(node))
            if existing:
                per_node_last4_spans[idx] = list(existing)

    for start, end, replacement in sorted(edits, key=lambda item: item[0], reverse=True):
        is_last4 = last4_edit_spans is not None and (start, end) in last4_edit_spans
        inserted = False
        for idx, (n_start, n_end) in enumerate(spans):
            if end <= n_start or start >= n_end:
                continue
            local_start = max(0, start - n_start)
            local_end = min(len(node_texts[idx]), end - n_start)
            rep = replacement if not inserted else ""
            delta = len(rep) - (local_end - local_start)
            node_texts[idx] = node_texts[idx][:local_start] + rep + node_texts[idx][local_end:]
            inserted = True
            # Shift any previously recorded spans in this node that lie after local_end
            if idx in per_node_last4_spans and delta != 0:
                per_node_last4_spans[idx] = [
                    (a + delta, b + delta) if a >= local_end else (a, b)
                    for a, b in per_node_last4_spans[idx]
                ]
            if is_last4 and rep:
                per_node_last4_spans.setdefault(idx, []).append((local_start, local_start + len(rep)))

    changed = False
    for idx, (node, new_text) in enumerate(zip(nodes, node_texts, strict=True)):
        if str(node) != new_text:
            new_node = NavigableString(new_text)
            node.replace_with(new_node)
            nodes[idx] = new_node
            changed = True
            if mapped_last4_char_spans is not None and idx in per_node_last4_spans:
                mapped_last4_char_spans[id(new_node)] = per_node_last4_spans[idx]
    return changed


def _run_cross_node_pass_on_container(
    container: Tag,
    context: SanitizationContext,
    options: SanitizeOptions,
    *,
    insert_space: bool,
    propagation_rules: Sequence[tuple[re.Pattern[str], str]] = (),
    include_primary: bool = True,
    mapped_last4_char_spans: dict[int, list[tuple[int, int]]] | None = None,
) -> None:
    """Run cross-node matching over a container's inline text nodes (literal or space-joined)."""
    nodes = _collect_inline_text_nodes(container)
    if len(nodes) < 2:
        return

    pieces: list[str] = []
    spans: list[tuple[int, int]] = []
    pos = 0
    for idx, node in enumerate(nodes):
        s = str(node)
        if (
            insert_space
            and idx > 0
            and pieces
            and pieces[-1]
            and s
            and not pieces[-1][-1].isspace()
            and not s[0].isspace()
        ):
            pieces.append(" ")
            pos += 1
        start = pos
        pieces.append(s)
        pos += len(s)
        spans.append((start, pos))

    combined = "".join(pieces)
    if not combined.strip():
        return

    edits: list[tuple[int, int, str]] = []
    claimed: list[tuple[int, int]] = []
    last4_edit_spans: set[tuple[int, int]] = set()

    def _touched_node_indices(match_start: int, match_end: int) -> list[int]:
        return [
            idx
            for idx, (n_start, n_end) in enumerate(spans)
            if match_end > n_start and match_start < n_end
        ]

    def _spans_multiple_nodes(match_start: int, match_end: int) -> bool:
        return len(_touched_node_indices(match_start, match_end)) >= 2

    def _digits_already_mapped(d_start: int, d_end: int) -> bool:
        if mapped_last4_char_spans is None:
            return False
        for idx in _touched_node_indices(d_start, d_end):
            recorded = mapped_last4_char_spans.get(id(nodes[idx]))
            if not recorded:
                continue
            n_start, _ = spans[idx]
            local_span = (max(0, d_start - n_start), max(0, d_end - n_start))
            if _overlaps_any_span(local_span, recorded):
                return True
        return False

    def _record_edit(
        start: int,
        end: int,
        repl: str,
        *,
        full_match_span: tuple[int, int] | None = None,
        is_last4: bool = False,
    ) -> None:
        if start >= end:
            return
        check_start, check_end = full_match_span if full_match_span is not None else (start, end)
        if not _spans_multiple_nodes(check_start, check_end):
            return
        if _overlaps_any_span((start, end), claimed):
            return
        edits.append((start, end, repl))
        claimed.append((start, end))
        if is_last4:
            last4_edit_spans.add((start, end))

    if include_primary:
        # Order IDs & ASINs split across spans
        for m in _ORDER_ID_RE.finditer(combined):
            if not _is_synthetic_order_id(m.group(1)):
                _record_edit(
                    m.start(1),
                    m.end(1),
                    context.map_order_id(m.group(1)),
                    full_match_span=m.span(),
                )

        for m in _ASIN_RE.finditer(combined):
            val = m.group(1)
            if val not in context.synthetic_asins:
                _record_edit(
                    m.start(1),
                    m.end(1),
                    context.map_asin(val),
                    full_match_span=m.span(),
                )

        # Masked last-4 split across spans (skip ONLY if those exact digit offsets were already mapped!)
        for m in _LAST4_COMBINED_RE.finditer(combined):
            if not _spans_multiple_nodes(m.start(), m.end()):
                continue
            d_start, d_end = m.start("digits"), m.end("digits")
            if _digits_already_mapped(d_start, d_end):
                continue
            prefix = m.group("prefix")
            digits = m.group("digits")
            if prefix.lower().startswith("ending"):
                before = combined[: m.start()]
                if _NON_PAYMENT_ENDING_PREFIX_RE.search(before):
                    continue
                if digits.startswith(("19", "20")) and not _PAYMENT_CONTEXT_HINT_RE.search(before[-80:]):
                    continue
            _record_edit(
                d_start,
                d_end,
                context.map_last4(digits),
                full_match_span=m.span(),
                is_last4=True,
            )

        # Labeled phone split across spans (group 1 = label, group 2 = phone value)
        for m in _LABELED_PHONE_RE.finditer(combined):
            val = m.group(2).strip()
            if val and "[REDACTED" not in val:
                _record_edit(
                    m.start(2),
                    m.end(2),
                    "[REDACTED_PHONE]",
                    full_match_span=m.span(),
                )

        # Labeled tracking split across spans
        for m in _LABELED_TRACKING_RE.finditer(combined):
            val = m.group(2)
            if not val.startswith("TRACKSYN"):
                _record_edit(
                    m.start(2),
                    m.end(2),
                    context.map_tracking(val),
                    full_match_span=m.span(),
                )

        # Labeled claim code / account number split across spans (group 1 = label, group 2 = value)
        for m in _LABELED_CLAIM_CODE_RE.finditer(combined):
            if "[REDACTED" not in m.group(2):
                _record_edit(
                    m.start(2),
                    m.end(2),
                    "[REDACTED_CLAIM_CODE]",
                    full_match_span=m.span(),
                )
        for m in _LABELED_ACCOUNT_NUM_RE.finditer(combined):
            if "[REDACTED" not in m.group(2):
                _record_edit(
                    m.start(2),
                    m.end(2),
                    "[REDACTED_ACCOUNT_NUMBER]",
                    full_match_span=m.span(),
                )

        # Emails & PANs split across spans
        for m in _EMAIL_RE.finditer(combined):
            _record_edit(m.start(), m.end(), "[REDACTED_EMAIL]")

        for m in _PAN_CONTIGUOUS_RE.finditer(combined):
            _record_edit(m.start(), m.end(), "[REDACTED_CARD_NUMBER]")
        for p_start, p_end in _find_grouped_pan_spans(combined):
            _record_edit(p_start, p_end, "[REDACTED_CARD_NUMBER]")

        # User extra_redact_terms split across inline tags (e.g. "Morgan <b>Canary</b>")
        for term in sorted((t for t in options.extra_redact_terms if t.strip()), key=len, reverse=True):
            pat = _compile_flexible_term_re(term)
            if pat:
                for m in pat.finditer(combined):
                    _record_edit(m.start(), m.end(), "[REDACTED]")

    # Pass 2 propagation rules across inline tags
    for pat, replacement in propagation_rules:
        for m in pat.finditer(combined):
            _record_edit(m.start(), m.end(), replacement)

    _apply_span_replacements(
        nodes,
        spans,
        edits,
        last4_edit_spans=last4_edit_spans,
        mapped_last4_char_spans=mapped_last4_char_spans,
    )


def _scrub_cross_node_patterns(
    soup: BeautifulSoup,
    context: SanitizationContext,
    options: SanitizeOptions,
    *,
    propagation_rules: Sequence[tuple[re.Pattern[str], str]] = (),
    include_primary: bool = True,
    mapped_last4_char_spans: dict[int, list[tuple[int, int]]] | None = None,
) -> None:
    """Scrub patterns split across sibling/nested inline elements inside any non-inline container."""
    containers: list[Tag] = [
        tag for tag in soup.find_all(True) if not tag.decomposed and tag.name not in _INLINE_TAGS
    ]
    root_inline_nodes = _collect_inline_text_nodes(soup)
    if len(root_inline_nodes) >= 2:
        containers.append(soup)

    for container in containers:
        if getattr(container, "decomposed", False):
            continue
        _run_cross_node_pass_on_container(
            container,
            context,
            options,
            insert_space=False,
            propagation_rules=propagation_rules,
            include_primary=include_primary,
            mapped_last4_char_spans=mapped_last4_char_spans,
        )
        _run_cross_node_pass_on_container(
            container,
            context,
            options,
            insert_space=True,
            propagation_rules=propagation_rules,
            include_primary=include_primary,
            mapped_last4_char_spans=mapped_last4_char_spans,
        )


# ---------------------------------------------------------------------------
# DOM-Aware Scrubbing
# ---------------------------------------------------------------------------


def _is_pure_metadata_text(text: str) -> bool:
    """Return True if text consists essentially of a price, quantity, or shipment status token."""
    cleaned = text.strip()
    if not cleaned:
        return False
    stripped = _MONETARY_OR_QTY_RE.sub("", cleaned)
    stripped = _SHIPMENT_STATUS_RE.sub("", stripped)
    # Remove harmless punctuation/separators/currency signs/dates left over
    stripped = re.sub(r"[\s:.,()/\-+–—$£€¥]+", "", stripped)
    return len(stripped) <= 2


def _is_protected_metadata_element(tag: Tag) -> bool:
    """Return True ONLY for leaf/metadata elements holding quantity, price, status, or promo labels."""
    tokens = _tag_marker_token_set(tag)
    if tokens & _METADATA_DESCENDANT_CLASSES:
        # Never protect a wrapper that also holds an explicit title child
        if not any(
            _tag_marker_token_set(ch) & _TITLE_DESCENDANT_CLASSES for ch in tag.find_all(True)
        ):
            return True
    # Only consider pure-text metadata for leaf elements (so a wrapper like
    # <span>Private Socks <span class="price">$19.99</span></span> is NOT protected as a whole!)
    if tag.find(True) is not None:
        return False
    text = tag.get_text(" ", strip=True)
    return _is_pure_metadata_text(text)


def _replace_tag_text_preserving_structure(
    tag: Tag,
    replacement: str,
    *,
    preserve_metadata_children: bool = False,
) -> None:
    """Replace visible text inside a tag without destroying its element wrapper or metadata children."""
    if not any(isinstance(child, Tag) for child in tag.contents):
        tag.string = replacement
        return

    if preserve_metadata_children:
        # Prefer replacing an explicit title-bearing child tag if one exists
        title_children = [
            child
            for child in tag.find_all(True)
            if _tag_marker_token_set(child) & _TITLE_DESCENDANT_CLASSES
            and not _is_protected_metadata_element(child)
        ]
        if title_children:
            _replace_tag_text_preserving_structure(title_children[0], replacement)
            return

        # Otherwise replace only text nodes NOT inside protected metadata child tags
        protected_nodes = {
            child for child in tag.find_all(True) if _is_protected_metadata_element(child)
        }
        replaced = False
        for node in list(tag.descendants):
            if not isinstance(node, NavigableString) or not node.strip():
                continue
            if any(parent in protected_nodes for parent in node.parents):
                continue
            if not replaced:
                node.replace_with(NavigableString(replacement))
                replaced = True
            else:
                node.replace_with(NavigableString(""))
        return

    replaced = False
    for node in list(tag.descendants):
        if isinstance(node, NavigableString) and node.strip():
            if not replaced:
                node.replace_with(NavigableString(replacement))
                replaced = True
            else:
                node.replace_with(NavigableString(""))


def _extract_title_text_from_tag(tag: Tag) -> str:
    """Extract only the product title text from a link/container, excluding qty/price/status children."""
    if not any(isinstance(child, Tag) for child in tag.contents):
        return tag.get_text(" ", strip=True)

    title_children = [
        child
        for child in tag.find_all(True)
        if _tag_marker_token_set(child) & _TITLE_DESCENDANT_CLASSES
        and not _is_protected_metadata_element(child)
    ]
    if title_children:
        return title_children[0].get_text(" ", strip=True)

    protected_nodes = {
        child for child in tag.find_all(True) if _is_protected_metadata_element(child)
    }
    parts: list[str] = []
    for node in tag.descendants:
        if not isinstance(node, NavigableString) or not node.strip():
            continue
        if any(parent in protected_nodes for parent in node.parents):
            continue
        parts.append(node.strip())
    return " ".join(parts)


def _scrub_address_block(
    container: Tag,
    context: SanitizationContext,
    *,
    start_line_idx: int = 0,
) -> int:
    """Scrub address/name lines inside a known address container while preserving headings & prices."""
    line_idx = start_line_idx
    for node in list(container.descendants):
        if not isinstance(node, NavigableString):
            continue
        stripped = node.strip()
        if not stripped:
            continue
        # Never wipe monetary, quantity, or shipment-status text
        if _MONETARY_OR_QTY_RE.search(stripped) or _SHIPMENT_STATUS_RE.search(stripped):
            continue
        parent = node.parent
        if isinstance(parent, Tag):
            if parent.name in {"h1", "h2", "h3", "h4", "h5", "h6"} or _ADDRESS_HEADING_RE.fullmatch(
                stripped
            ):
                continue
            parent_tokens = _tag_marker_token_set(parent)
            if parent_tokens & _NON_ADDRESS_CLASS_TOKENS:
                continue
            if "displayaddressfullname" in parent_tokens:
                context.record_scrubbed_name(stripped)
                node.replace_with(NavigableString("Sample Customer"))
                line_idx += 1
                continue
            if "displayaddressaddressline1" in parent_tokens:
                node.replace_with(NavigableString("100 Sample St"))
                line_idx += 1
                continue
            if "displayaddressaddressline2" in parent_tokens:
                node.replace_with(NavigableString("Unit 1"))
                line_idx += 1
                continue
            if "displayaddresscitystateorregionpostalcode" in parent_tokens:
                node.replace_with(NavigableString("Sample City, ST 00000"))
                line_idx += 1
                continue
            if "displayaddresscountryname" in parent_tokens:
                node.replace_with(NavigableString("Sample Country"))
                line_idx += 1
                continue
            if "displayaddressphonenumber" in parent_tokens:
                node.replace_with(NavigableString("[REDACTED_PHONE]"))
                line_idx += 1
                continue

        if line_idx == 0:
            context.record_scrubbed_name(stripped)
            node.replace_with(NavigableString("Sample Customer"))
        elif line_idx == 1:
            node.replace_with(NavigableString("100 Sample St"))
        elif line_idx == 2:
            node.replace_with(NavigableString("Sample City, ST 00000"))
        else:
            node.replace_with(NavigableString("[REDACTED_ADDRESS]"))
        line_idx += 1
    return line_idx


def _is_sibling_section_boundary(sib: Tag) -> bool:
    """Return True if sibling element starts a non-address / non-gift section (status, price, item, etc.)."""
    if sib.name in {"table", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "section", "article", "form"}:
        return True
    sib_tokens = _tag_marker_token_set(sib)
    if sib_tokens & _NON_ADDRESS_CLASS_TOKENS:
        return True
    sib_text = sib.get_text(" ", strip=True)
    if sib.name in {"b", "strong"} and sib_text.endswith(":"):
        return True
    if _contains_protected_summary(sib):
        return True
    if _MONETARY_OR_QTY_RE.search(sib_text) or _SHIPMENT_STATUS_RE.search(sib_text):
        return True
    if _ORDER_ID_RE.search(sib_text):
        return True
    return False


def _scrub_following_siblings_as_address(heading: Tag, context: SanitizationContext) -> None:
    """Scrub address lines immediately following an address label, stopping at non-address transitions."""
    line_idx = 0
    for sib in list(heading.next_siblings):
        if isinstance(sib, Tag):
            if sib.name == "br":
                continue
            if _is_sibling_section_boundary(sib):
                break
            sib_text = sib.get_text(" ", strip=True)
            if sib_text:
                line_idx = _scrub_address_block(sib, context, start_line_idx=line_idx)
        elif isinstance(sib, NavigableString):
            stripped = sib.strip()
            if not stripped:
                continue
            if _MONETARY_OR_QTY_RE.search(stripped) or _SHIPMENT_STATUS_RE.search(stripped):
                break
            if line_idx == 0:
                context.record_scrubbed_name(stripped)
                sib.replace_with(NavigableString("Sample Customer"))
            elif line_idx == 1:
                sib.replace_with(NavigableString("100 Sample St"))
            elif line_idx == 2:
                sib.replace_with(NavigableString("Sample City, ST 00000"))
            else:
                sib.replace_with(NavigableString("[REDACTED_ADDRESS]"))
            line_idx += 1


def _is_gift_sibling_section_boundary(sib: Tag) -> bool:
    """Return True if sibling starts a new section after a gift/delivery heading (does NOT stop on $ inside note)."""
    if sib.name in {"table", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "section", "article", "form"}:
        return True
    sib_tokens = _tag_marker_token_set(sib)
    if sib_tokens & _NON_ADDRESS_CLASS_TOKENS:
        return True
    sib_text = sib.get_text(" ", strip=True)
    if sib.name in {"b", "strong"} and sib_text.endswith(":"):
        return True
    if _contains_protected_summary(sib):
        return True
    if _ORDER_ID_RE.search(sib_text):
        return True
    # Stop if this sibling element itself begins a new labeled sub-block
    for child in sib.find_all(["b", "strong", "h1", "h2", "h3", "h4", "h5", "h6", "span"]):
        ctext = child.get_text(" ", strip=True)
        if _GIFT_HEADING_RE.fullmatch(ctext) or _ADDRESS_HEADING_RE.fullmatch(ctext):
            return True
    return False


def _scrub_following_siblings_as_gift_note(heading: Tag, *, is_gift: bool) -> None:
    placeholder = "[REDACTED_GIFT_MESSAGE]" if is_gift else "[REDACTED_DELIVERY_INSTRUCTIONS]"
    replaced = False
    replaced_block = False
    for sib in list(heading.next_siblings):
        if isinstance(sib, Tag):
            if sib.name == "br":
                continue
            if _is_gift_sibling_section_boundary(sib):
                break
            is_block = sib.name in {"div", "p", "ul", "ol", "dl", "blockquote"}
            if replaced_block and is_block:
                break
            sib_text = sib.get_text(" ", strip=True)
            if sib_text:
                _replace_tag_text_preserving_structure(sib, "" if replaced else placeholder)
                replaced = True
                if is_block:
                    replaced_block = True
        elif isinstance(sib, NavigableString):
            stripped = sib.strip()
            if not stripped:
                continue
            if replaced_block or _ORDER_ID_RE.search(stripped):
                break
            sib.replace_with(NavigableString("" if replaced else placeholder))
            replaced = True


def _scrub_dom_sections(
    soup: BeautifulSoup,
    context: SanitizationContext,
    options: SanitizeOptions,
) -> None:
    """Perform Amazon DOM-aware scrubbing before stripping data-* attributes."""
    # 1. Account / navigation / location headers (exact token match!)
    for tag in soup.find_all(True):
        if tag.decomposed:
            continue
        tokens = _tag_marker_token_set(tag)
        matched_acct = tokens & _ACCOUNT_HEADER_TOKENS
        if matched_acct and not _contains_protected_summary(tag):
            # Inspect each individual text node so nested labels like "Hello, Mari" + "Account & Lists"
            # don't hide the greeting name before the outer element is rewritten!
            for text_node in list(tag.descendants):
                if not isinstance(text_node, NavigableString):
                    continue
                t = str(text_node).strip()
                if not t:
                    continue
                m = _GREETING_HELLO_RE.search(t)
                if m:
                    context.record_scrubbed_name(m.group(2))
                pm = _POSSESSIVE_AMAZON_RE.search(t)
                if pm:
                    owner = pm.group(0).split("'s", 1)[0].strip()
                    context.record_scrubbed_name(owner)
            if "customer-name" in matched_acct:
                raw_cust = tag.get_text(" ", strip=True)
                if raw_cust:
                    context.record_scrubbed_name(raw_cust)
            for desc in tag.find_all(True):
                if "customer-name" in _tag_marker_token_set(desc):
                    raw_desc = desc.get_text(" ", strip=True)
                    if raw_desc:
                        context.record_scrubbed_name(raw_desc)
            _replace_tag_text_preserving_structure(tag, "Sample Customer")
            if tag.has_attr("title"):
                tag["title"] = "Sample Customer"
            if tag.has_attr("aria-label"):
                tag["aria-label"] = "Sample Customer"

    # 2. Address / recipient containers (exact token match!)
    for tag in soup.find_all(True):
        if tag.decomposed:
            continue
        tokens = _tag_marker_token_set(tag)
        if (tokens & _ADDRESS_CONTAINER_TOKENS) and not _contains_protected_summary(tag):
            _scrub_address_block(tag, context)

    # 3. Address / gift headings (e.g. printable invoice <b>Shipping Address:</b><br>...)
    for heading in soup.find_all(["b", "strong", "h1", "h2", "h3", "h4", "h5", "h6", "span", "div"]):
        if heading.decomposed:
            continue
        if heading.find(["div", "table", "ul", "ol", "p"]):
            continue
        text = heading.get_text(" ", strip=True)
        if _ADDRESS_HEADING_RE.fullmatch(text):
            _scrub_following_siblings_as_address(heading, context)
        elif _GIFT_HEADING_RE.fullmatch(text):
            _scrub_following_siblings_as_gift_note(heading, is_gift="gift" in text.lower())

    # 4. Gift message & delivery instruction containers (exact token match!)
    for tag in soup.find_all(True):
        if tag.decomposed:
            continue
        tokens = _tag_marker_token_set(tag)
        matched_gift_tokens = tokens & _GIFT_MSG_CONTAINER_TOKENS
        if matched_gift_tokens and not _contains_protected_summary(tag):
            placeholder = (
                "[REDACTED_GIFT_MESSAGE]"
                if any("gift" in t for t in matched_gift_tokens)
                else "[REDACTED_DELIVERY_INSTRUCTIONS]"
            )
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

    # 5. Seller containers, seller links (including /gp/aag/), and sibling after "Sold by:"
    for tag in soup.find_all(True):
        if tag.decomposed:
            continue
        tokens = _tag_marker_token_set(tag)
        if (tokens & _SELLER_CONTAINER_TOKENS) and not _contains_protected_summary(tag):
            raw = tag.get_text(" ", strip=True)
            if raw:
                _replace_tag_text_preserving_structure(tag, context.map_seller(raw))

    for link in soup.find_all("a", href=True):
        if link.decomposed:
            continue
        href = str(link.get("href", "")).lower()
        if any(seg in href for seg in ("/gp/help/seller/", "/gp/aag/", "/sp?", "/seller/")):
            raw = link.get_text(" ", strip=True)
            if raw and raw.lower() not in _ACTION_LINK_TEXTS:
                _replace_tag_text_preserving_structure(link, context.map_seller(raw))

    # Handle "Sold by: <span>Seller Name</span>" AND "<span>Sold by:</span><span>Seller Name</span>"
    for node in list(soup.descendants):
        if not isinstance(node, NavigableString):
            continue
        stripped = str(node).strip()
        if not _SELLER_LABEL_ONLY_RE.fullmatch(stripped):
            continue
        nxt = node.next_sibling
        while isinstance(nxt, NavigableString) and not nxt.strip():
            nxt = nxt.next_sibling
        if nxt is None and isinstance(node.parent, Tag):
            parent = node.parent
            if parent.name in {"span", "b", "strong", "label", "dt", "th", "div"} and (
                parent.get_text(" ", strip=True) == stripped
            ):
                nxt = parent.next_sibling
                while isinstance(nxt, NavigableString) and not nxt.strip():
                    nxt = nxt.next_sibling
        if isinstance(nxt, Tag) and (nxt.name in _INLINE_TAGS or nxt.name in {"dd", "td"}) and not _is_protected_metadata_element(nxt):
            raw = nxt.get_text(" ", strip=True)
            if raw and raw.lower() not in _ACTION_LINK_TEXTS:
                _replace_tag_text_preserving_structure(nxt, context.map_seller(raw))

    # Handle "Recipient: <span>Elena Rostova</span>" (bare text label followed by inline value)
    for node in list(soup.descendants):
        if not isinstance(node, NavigableString):
            continue
        stripped = str(node).strip()
        if not _RECIPIENT_LABEL_ONLY_RE.fullmatch(stripped):
            continue
        nxt = node.next_sibling
        while isinstance(nxt, NavigableString) and not nxt.strip():
            nxt = nxt.next_sibling
        if isinstance(nxt, Tag) and nxt.name in _INLINE_TAGS and not _is_protected_metadata_element(nxt):
            raw = nxt.get_text(" ", strip=True)
            if raw:
                context.record_scrubbed_name(raw)
                _replace_tag_text_preserving_structure(nxt, "Sample Customer")

    # Handle table-cell and definition-list label-value pairs (<tr><td>Account Number:</td><td>...</td></tr>)
    for label_cell in soup.find_all(["td", "th", "dt"]):
        if label_cell.decomposed:
            continue
        label_text = label_cell.get_text(" ", strip=True)
        if not label_text:
            continue
        nxt = label_cell.next_sibling
        while isinstance(nxt, NavigableString) and not nxt.strip():
            nxt = nxt.next_sibling
        if not isinstance(nxt, Tag) or nxt.name not in {"td", "dd"}:
            continue
        raw_val = nxt.get_text(" ", strip=True)
        if not raw_val:
            continue
        if _CELL_ACCOUNT_LABEL_RE.fullmatch(label_text):
            _replace_tag_text_preserving_structure(nxt, "[REDACTED_ACCOUNT_NUMBER]")
        elif _CELL_PHONE_LABEL_RE.fullmatch(label_text):
            _replace_tag_text_preserving_structure(nxt, "[REDACTED_PHONE]")
        elif _CELL_CLAIM_LABEL_RE.fullmatch(label_text):
            _replace_tag_text_preserving_structure(nxt, "[REDACTED_CLAIM_CODE]")
        elif _CELL_TRACKING_LABEL_RE.fullmatch(label_text):
            _replace_tag_text_preserving_structure(nxt, context.map_tracking(raw_val))
        elif _RECIPIENT_LABEL_ONLY_RE.fullmatch(label_text):
            context.record_scrubbed_name(raw_val)
            _replace_tag_text_preserving_structure(nxt, "Sample Customer")

    # 6. Tracking number containers (exact token match!)
    for tag in soup.find_all(True):
        if tag.decomposed:
            continue
        tokens = _tag_marker_token_set(tag)
        if (tokens & _TRACKING_CONTAINER_TOKENS) and not _contains_protected_summary(tag):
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

    # 7. Product titles (default ON; preserves DOM containers, metadata children & sanitized /dp/<ASIN> links)
    if options.scrub_titles:
        # 7a. Product links (/dp/<ASIN>, /gp/product/<ASIN>, ...)
        for link in soup.find_all("a", href=True):
            if link.decomposed:
                continue
            href = str(link.get("href", ""))
            asin = _extract_asin_from_url(href)
            if not asin:
                continue
            raw_text = _extract_title_text_from_tag(link)
            if raw_text:
                if raw_text.lower() in _ACTION_LINK_TEXTS:
                    continue
                synth_title = context.map_title(raw_text, asin=asin)
                _replace_tag_text_preserving_structure(
                    link, synth_title, preserve_metadata_children=True
                )
                if link.has_attr("title"):
                    link["title"] = synth_title
                if link.has_attr("aria-label"):
                    link["aria-label"] = synth_title
            else:
                # Image-only product link: scrub title/aria-label attributes using the ASIN
                attr_title = str(link.get("title") or link.get("aria-label") or "").strip()
                if attr_title and attr_title.lower() not in _ACTION_LINK_TEXTS:
                    synth_title = context.map_title(attr_title, asin=asin)
                    if link.has_attr("title"):
                        link["title"] = synth_title
                    if link.has_attr("aria-label"):
                        link["aria-label"] = synth_title

        # 7b. Explicit product-title containers (exact token match!)
        for tag in soup.find_all(True):
            if tag.decomposed:
                continue
            tokens = _tag_marker_token_set(tag)
            if not (tokens & _PRODUCT_TITLE_TOKENS):
                continue
            if _contains_protected_summary(tag):
                continue
            raw_text = _extract_title_text_from_tag(tag)
            if not raw_text or re.fullmatch(r"Sample Item \d+", raw_text):
                continue
            asin = _find_associated_asin(tag)
            synth_title = context.map_title(raw_text, asin=asin)
            _replace_tag_text_preserving_structure(
                tag, synth_title, preserve_metadata_children=True
            )
            if tag.has_attr("title"):
                tag["title"] = synth_title
            if tag.has_attr("aria-label"):
                tag["aria-label"] = synth_title

        # 7c. Printable invoice "1 of: <i>Product Title</i>" / "2 of: Product Title - $14.99" pattern
        for cell in soup.find_all(["td", "div", "p", "li"]):
            if cell.decomposed:
                continue
            for child in list(cell.contents):
                if not isinstance(child, NavigableString):
                    continue
                m = _INVOICE_QTY_OF_RE.match(str(child))
                if not m:
                    continue
                qty_prefix = m.group(1)
                trailing = m.group(2).strip()
                if trailing:
                    meta_suffix = ""
                    title_part = trailing
                    meta_m = _INVOICE_TRAILING_META_RE.match(trailing)
                    if meta_m and meta_m.group(1).strip():
                        title_part = meta_m.group(1).strip()
                        meta_suffix = f" {meta_m.group(2).strip()}"
                    if not re.fullmatch(r"Sample Item \d+", title_part):
                        synth_title = context.map_title(title_part, asin=_find_associated_asin(cell))
                        child.replace_with(NavigableString(f"{qty_prefix}{synth_title}{meta_suffix}"))
                else:
                    nxt = child.next_sibling
                    while isinstance(nxt, NavigableString) and not nxt.strip():
                        nxt = nxt.next_sibling
                    if isinstance(nxt, Tag) and nxt.name in {"i", "b", "em", "strong", "a", "span"}:
                        raw_title = _extract_title_text_from_tag(nxt)
                        if raw_title and not re.fullmatch(r"Sample Item \d+", raw_title):
                            asin = _find_associated_asin(nxt) or _find_associated_asin(cell)
                            synth_title = context.map_title(raw_title, asin=asin)
                            _replace_tag_text_preserving_structure(
                                nxt, synth_title, preserve_metadata_children=True
                            )
                            if nxt.has_attr("title"):
                                nxt["title"] = synth_title
                            if nxt.has_attr("aria-label"):
                                nxt["aria-label"] = synth_title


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
            http_equiv = str(tag.get("http-equiv", "")).strip().lower()
            if isinstance(charset, str) and charset.strip():
                # Outputs are always encoded as UTF-8; normalize charset declaration to match bytes!
                tag.attrs = {"charset": "utf-8"}
            elif http_equiv == "content-type":
                tag.attrs = {"charset": "utf-8"}
            else:
                tag.decompose()
            continue

        preserved_img_alt: str | None = None
        detected_img_network: str | None = None
        if tag.name == "img":
            preserved_img_alt, detected_img_network = _detect_card_network_from_img(tag)

        new_attrs: dict[str, Any] = {}
        for attr_name, attr_val in list(tag.attrs.items()):
            lower = attr_name.lower()

            if lower.startswith("on") or lower == "style":
                continue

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
                elif lower == "data-card-network":
                    if val_str.lower() in _SAFE_CARD_NETWORK_ALTS or re.fullmatch(
                        r"[a-z]+(?:-[a-z]+)?", val_str.lower()
                    ):
                        new_attrs[lower] = val_str.lower()
                elif _SAFE_STRUCTURAL_DATA_RE.fullmatch(val_str):
                    cleaned_val = _sanitize_text(val_str, context, options)
                    if _SAFE_STRUCTURAL_DATA_RE.fullmatch(cleaned_val):
                        new_attrs[lower] = cleaned_val
                continue

            if lower not in _ALLOWED_ATTRS:
                continue

            if lower == "href":
                href_str = " ".join(attr_val) if isinstance(attr_val, list) else str(attr_val)
                sanitized_href = _sanitize_url(href_str, context, options)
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
                if lower == "alt" and preserved_img_alt is not None:
                    new_attrs["alt"] = preserved_img_alt
                elif val_str.strip():
                    new_attrs[lower] = "Sample Image"
                continue

            cleaned = _sanitize_text(val_str, context, options)
            if cleaned:
                new_attrs[lower] = cleaned

        if tag.name == "img" and detected_img_network and "data-card-network" not in new_attrs:
            new_attrs["data-card-network"] = detected_img_network

        tag.attrs = new_attrs


def _apply_extra_redact_terms_to_str(text: str, terms: Sequence[str], replacement: str) -> str:
    out = text
    for term in sorted((t for t in terms if t.strip()), key=len, reverse=True):
        pat = _compile_flexible_term_re(term)
        if pat:
            out = pat.sub(replacement, out)
    return out


def _build_propagation_rules(
    context: SanitizationContext,
    options: SanitizeOptions,
) -> tuple[list[tuple[re.Pattern[str], str, bool]], list[tuple[re.Pattern[str], str]]]:
    """Build ordered propagation rules: (text_rules, url_rules).

    Each text_rule is (pattern, replacement, is_single_word_name) so --keep-titles can
    avoid clobbering brand names inside product titles with single-word customer names.
    """
    raw_entries: list[tuple[str, str, bool]] = []

    # Registered ISBN-10 / original ASINs
    for orig_asin in sorted(context.original_non_synthetic_asins):
        synth = context._asin_map.get(orig_asin)
        if synth:
            raw_entries.append((orig_asin, synth, False))

    # Registered tracking numbers
    for orig_track, synth_track in context._tracking_map.items():
        if orig_track != synth_track:
            raw_entries.append((orig_track, synth_track, False))

    # DOM-discovered titles (when scrub_titles=True)
    if options.scrub_titles:
        for orig_title, synth_title in context._raw_titles_to_synthetic.items():
            if len(orig_title) >= 3:
                raw_entries.append((orig_title, synth_title, False))

    # DOM-discovered sellers
    for orig_seller, synth_seller in context._raw_sellers_to_synthetic.items():
        if len(orig_seller) >= 3:
            raw_entries.append((orig_seller, synth_seller, False))

    # DOM-discovered customer/recipient names (+ partial --redact-term variants!)
    for orig_name in sorted(context._scrubbed_names):
        is_single = " " not in orig_name.strip()
        raw_entries.append((orig_name, "Sample Customer", is_single))
        if options.extra_redact_terms:
            redacted_variant = _apply_extra_redact_terms_to_str(
                orig_name, options.extra_redact_terms, "[REDACTED]"
            )
            if redacted_variant != orig_name and redacted_variant.strip() != "[REDACTED]":
                raw_entries.append((redacted_variant, "Sample Customer", False))
            fn_variant = _apply_extra_redact_terms_to_str(
                orig_name, options.extra_redact_terms, "redacted"
            )
            if fn_variant != orig_name and fn_variant.strip().lower() != "redacted":
                raw_entries.append((fn_variant, "Sample Customer", False))

    # Longest raw strings first to avoid partial shadowing
    raw_entries.sort(key=lambda item: len(item[0]), reverse=True)

    text_rules: list[tuple[re.Pattern[str], str, bool]] = []
    url_rules: list[tuple[re.Pattern[str], str]] = []
    for raw_val, repl, is_single_name in raw_entries:
        pat = _compile_flexible_term_re(raw_val)
        if pat is not None:
            text_rules.append((pat, repl, is_single_name))
        if not is_single_name:
            upat = _compile_url_term_re(raw_val)
            if upat is not None:
                url_rules.append((upat, "redacted" if repl == "Sample Customer" else repl))
    return text_rules, url_rules


def _is_inside_kept_product_title(node: NavigableString) -> bool:
    """Return True if node is inside a product link or product-title container."""
    for parent in node.parents:
        if not isinstance(parent, Tag):
            continue
        if parent.name == "a":
            href = str(parent.get("href", ""))
            if _extract_asin_from_url(href):
                return True
        if _tag_marker_token_set(parent) & _PRODUCT_TITLE_TOKENS:
            return True
    return False


def _apply_propagation_pass(
    soup: BeautifulSoup,
    context: SanitizationContext,
    options: SanitizeOptions,
    text_rules: Sequence[tuple[re.Pattern[str], str, bool]],
    url_rules: Sequence[tuple[re.Pattern[str], str]],
) -> None:
    """Propagate DOM-discovered PII (names, titles, sellers, ISBN-10s) across text nodes, spans, and attributes."""
    if not text_rules and not url_rules:
        return

    cross_node_rules = [
        (pat, repl)
        for pat, repl, is_single in text_rules
        if options.scrub_titles or not is_single
    ]
    # 1. Cross-node inline spans (catches propagated names/titles split across <span>/<b>)
    _scrub_cross_node_patterns(
        soup, context, options, propagation_rules=cross_node_rules, include_primary=False
    )

    # 2. Individual text nodes
    for node in list(soup.descendants):
        if isinstance(node, NavigableString) and not isinstance(
            node, (Doctype, Comment, CData, ProcessingInstruction, Declaration)
        ):
            text = str(node)
            if not text.strip():
                continue
            in_kept_title = (not options.scrub_titles) and _is_inside_kept_product_title(node)
            updated = text
            for pat, repl, is_single in text_rules:
                if in_kept_title and is_single:
                    continue
                updated = pat.sub(repl, updated)
            if updated != text:
                node.replace_with(NavigableString(updated))

    # 3. Remaining string attributes (aria-label, title, alt, href, id, etc.)
    for tag in soup.find_all(True):
        if tag.decomposed:
            continue
        for attr_name in ("aria-label", "title", "alt", "summary", "id"):
            val = tag.get(attr_name)
            if not isinstance(val, str) or not val.strip():
                continue
            updated = val
            for pat, repl, _ in text_rules:
                updated = pat.sub(repl, updated)
            if updated != val:
                tag[attr_name] = updated
        href_val = tag.get("href")
        if isinstance(href_val, str) and href_val.strip():
            updated_href = unquote(href_val)
            for upat, repl in url_rules:
                updated_href = upat.sub(repl, updated_href)
            if updated_href != href_val:
                tag["href"] = updated_href


def _prescan_asin_titles(
    soups: Sequence[BeautifulSoup],
    context: SanitizationContext,
    options: SanitizeOptions,
) -> None:
    """Pre-register (ASIN, title) pairs from product links across a batch so invoice-first permutations reconcile."""
    if not options.scrub_titles:
        return
    for soup in soups:
        for link in soup.find_all("a", href=True):
            href = str(link.get("href", ""))
            asin = _extract_asin_from_url(href)
            if not asin:
                continue
            raw_text = _extract_title_text_from_tag(link)
            if not raw_text:
                raw_text = str(link.get("title") or link.get("aria-label") or "").strip()
            if raw_text and raw_text.lower() not in _ACTION_LINK_TEXTS:
                context.map_title(raw_text, asin=asin)


def _prepare_sanitized_soup(
    html_or_soup: str | BeautifulSoup,
    context: SanitizationContext,
    options: SanitizeOptions,
) -> BeautifulSoup:
    """Run Pass 1 sanitization (strip active tags, DOM scrub, attrs, single-node text, cross-node scrub)."""
    if isinstance(html_or_soup, BeautifulSoup):
        soup = html_or_soup
    else:
        normalized_input = html_or_soup.replace("\r\n", "\n").replace("\r", "\n")
        soup = BeautifulSoup(normalized_input, "html.parser")

    # 1. Strip comments, CDATA, processing instructions, non-DOCTYPE declarations; normalize Doctype
    for node in list(soup.descendants):
        if isinstance(node, (Comment, CData, ProcessingInstruction)):
            node.extract()
        elif isinstance(node, Doctype):
            if str(node).strip().lower() != "html":
                node.replace_with(Doctype("html"))
        elif isinstance(node, Declaration):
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
    _scrub_dom_sections(soup, context, options)

    # 4. Attribute filtering, URL query/slug stripping, and data-* allowlisting
    _sanitize_attributes(soup, context, options)

    # 5. Text-level deterministic pseudonymization and redaction across remaining text nodes
    mapped_last4_char_spans: dict[int, list[tuple[int, int]]] = {}
    for node in list(soup.descendants):
        if isinstance(node, NavigableString) and not isinstance(
            node, (Doctype, Comment, CData, ProcessingInstruction, Declaration)
        ):
            original_str = str(node)
            sanitized_str, last4_spans = _sanitize_text_with_meta(original_str, context, options)
            if sanitized_str != original_str:
                new_node = NavigableString(sanitized_str)
                node.replace_with(new_node)
                if last4_spans:
                    mapped_last4_char_spans[id(new_node)] = last4_spans
            elif last4_spans:
                mapped_last4_char_spans[id(node)] = last4_spans

    # 6. Cross-node inline span scrubbing ONLY for matches spanning >=2 nodes (tracks exact last-4 spans!)
    _scrub_cross_node_patterns(
        soup,
        context,
        options,
        include_primary=True,
        mapped_last4_char_spans=mapped_last4_char_spans,
    )

    return soup


def _serialize_soup(soup: BeautifulSoup) -> str:
    serialized = str(soup).replace("\r\n", "\n").replace("\r", "\n")
    if serialized and not serialized.endswith("\n"):
        serialized += "\n"
    return serialized


# ---------------------------------------------------------------------------
# Public API: Sanitization & Fail-Closed Audit
# ---------------------------------------------------------------------------


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _collect_context_forbidden_terms(
    context: SanitizationContext,
    *,
    include_titles: bool = True,
) -> list[str]:
    """Collect DOM-discovered raw PII terms from context for fail-closed audit enforcement."""
    terms: set[str] = set()
    terms.update(context._scrubbed_names)
    for seller in context._raw_sellers_to_synthetic:
        if len(seller) >= 3:
            terms.add(seller)
    if include_titles:
        for title in context._raw_titles_to_synthetic:
            if len(title) >= 3:
                terms.add(title)
    for tracking in context._tracking_map:
        if len(tracking) >= 6:
            terms.add(tracking)
    return sorted(terms)


def audit_sanitized_html(
    html: str,
    *,
    context: SanitizationContext | None = None,
    extra_forbidden: Iterable[str] = (),
    filename: str | None = None,
    check_titles: bool = True,
) -> tuple[AuditFinding, ...]:
    """Fail-closed post-sanitization audit pass.

    Scans both raw serialized HTML and parsed visible text (to catch values split
    across inline tags or &nbsp;) for residual active tags, event handlers, comments,
    emails, 13-19 digit PANs, un-pseudonymized order IDs/ASINs, session/CSRF
    markers, sensitive data-* attributes, claim codes, tracking numbers, URL query
    strings, and DOM-discovered / caller-forbidden terms. Returned diagnostics NEVER
    echo raw matched values.
    """
    findings: list[AuditFinding] = []
    seen_keys: set[tuple[str, int | None]] = set()

    def _add(code: str, description: str, offset: int | None = None) -> None:
        line = _line_number_at(html, offset) if offset is not None else None
        key = (code, line)
        if key in seen_keys:
            return
        seen_keys.add(key)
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

    for m in _AUDIT_JS_URI_ATTR_RE.finditer(html):
        _add("residual_script_tag", "Residual javascript: URI attribute detected", m.start())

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

    for p_start, _ in _find_grouped_pan_spans(html):
        _add("residual_pan", "Residual 13-19 digit card/account number detected", p_start)

    for m in _ORDER_ID_RE.finditer(html):
        val = m.group(1)
        is_allowed = _is_synthetic_order_id(val)
        if context is not None:
            is_allowed = is_allowed and (val in context.synthetic_order_ids)
        if not is_allowed:
            _add("unpseudonymized_order_id", "Un-pseudonymized Amazon order ID detected", m.start())

    if context is not None:
        for orig_oid in sorted(context.original_non_synthetic_order_ids):
            idx = html.find(orig_oid)
            if idx != -1:
                _add(
                    "unpseudonymized_order_id",
                    "Original pre-sanitization order ID survived in output",
                    idx,
                )
        for orig_asin in sorted(context.original_non_synthetic_asins):
            pat = _compile_flexible_term_re(orig_asin)
            if pat:
                m = pat.search(html)
                if m:
                    _add(
                        "unpseudonymized_asin",
                        "Original pre-sanitization ASIN survived in output",
                        m.start(),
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

    # Visible combined-text audit (BOTH literal concatenation AND space-joined) + decoded URL attributes
    decoded_urls: list[str] = []
    if "<" in html:
        soup = BeautifulSoup(html, "html.parser")
        visible_spaced = re.sub(r"[\s\u00a0]+", " ", soup.get_text(" "))
        visible_literal = soup.get_text("")
        for tag in soup.find_all(True):
            for attr in ("href", "src", "action"):
                aval = tag.get(attr)
                if isinstance(aval, str) and aval:
                    decoded_urls.append(unquote(aval))
    else:
        visible_spaced = re.sub(r"[\s\u00a0]+", " ", html)
        visible_literal = html

    for vis in (visible_literal, visible_spaced):
        if _EMAIL_RE.search(vis):
            _add("residual_email", "Residual email address detected in visible text")
        if _PAN_CONTIGUOUS_RE.search(vis) or _find_grouped_pan_spans(vis):
            _add("residual_pan", "Residual 13-19 digit card/account number detected in visible text")
        for m in _ORDER_ID_RE.finditer(vis):
            val = m.group(1)
            is_allowed = _is_synthetic_order_id(val)
            if context is not None:
                is_allowed = is_allowed and (val in context.synthetic_order_ids)
            if not is_allowed:
                _add(
                    "unpseudonymized_order_id",
                    "Un-pseudonymized Amazon order ID detected in visible text",
                )
                break
        if context is not None:
            for orig_asin in sorted(context.original_non_synthetic_asins):
                if orig_asin.upper() in vis.upper():
                    _add(
                        "unpseudonymized_asin",
                        "Original pre-sanitization ASIN survived in visible text",
                    )
                    break

    for dec_url in decoded_urls:
        if _FILENAME_EMAIL_RE.search(dec_url):
            _add("residual_email", "Residual encoded email address detected in URL attribute")
        for m in _FILENAME_ORDER_ID_RE.finditer(dec_url):
            val = m.group(1)
            is_allowed = _is_synthetic_order_id(val) and (
                context is None or val in context.synthetic_order_ids
            )
            if not is_allowed:
                _add("unpseudonymized_order_id", "Un-pseudonymized order ID detected in URL attribute")

    if context is not None and context._last4_map:
        raw_last4_set = set(context._last4_map.keys()) - context._used_last4
        if raw_last4_set:
            for vis in (visible_literal, visible_spaced):
                for m in _LAST4_COMBINED_RE.finditer(vis):
                    if m.group("digits") in raw_last4_set:
                        _add(
                            "residual_last4",
                            "Original un-pseudonymized masked last-4 hint survived in visible text",
                        )
                        break

    # Check explicitly forbidden terms + context-discovered raw PII terms (flexible whitespace & URL slugs)
    all_forbidden: list[str] = [t for t in extra_forbidden if t and t.strip()]
    if context is not None:
        for term in _collect_context_forbidden_terms(context, include_titles=check_titles):
            if not check_titles and " " not in term and term in context._scrubbed_names:
                continue
            all_forbidden.append(term)

    for term in all_forbidden:
        pat = _compile_flexible_term_re(term)
        if pat is None:
            continue
        m_raw = pat.search(html)
        if m_raw:
            _add("residual_forbidden_term", "Residual sensitive or forbidden term detected", m_raw.start())
            continue
        if pat.search(visible_literal) or pat.search(visible_spaced):
            _add("residual_forbidden_term", "Residual sensitive or forbidden term detected in visible text")
            continue
        upat = _compile_url_term_re(term)
        if upat and any(upat.search(u) for u in decoded_urls):
            _add("residual_forbidden_term", "Residual sensitive or forbidden term detected in URL attribute")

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

    soup = _prepare_sanitized_soup(html, ctx, opts)
    text_rules, url_rules = _build_propagation_rules(ctx, opts)
    _apply_propagation_pass(soup, ctx, opts, text_rules, url_rules)

    serialized = _serialize_soup(soup)

    findings = audit_sanitized_html(
        serialized,
        context=ctx,
        extra_forbidden=opts.extra_redact_terms,
        filename=filename,
        check_titles=opts.scrub_titles,
    )
    if opts.strict_audit and findings:
        raise SanitizationAuditError(findings)

    return SanitizedDocument(html=serialized, findings=findings)


# ---------------------------------------------------------------------------
# File / Batch Sanitization with Non-In-Place, Filename & Git-Repo Safety
# ---------------------------------------------------------------------------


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
        # Fail closed on BOM-less UTF-16/binary unless it cleanly decodes as UTF-16 without NULs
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
                raise SanitizationError("Unable to decode input file cleanly as UTF-8 or Windows-1252.") from exc

    if "\x00" in text:
        raise SanitizationError("Decoded input HTML contains NUL bytes; refusing to sanitize.")
    if text:
        replacement_ratio = text.count("\ufffd") / len(text)
        if replacement_ratio > 0.01:
            raise SanitizationError("Decoded input HTML contains excessive invalid character replacements.")
    return text


def _filename_has_sensitive_residue(
    candidate: str,
    context: SanitizationContext,
    options: SanitizeOptions,
) -> bool:
    """Strict boundary-relaxed filename audit so emails/order IDs/PII never leak in output paths."""
    decoded = unquote(candidate)
    if _FILENAME_EMAIL_RE.search(decoded) or "@" in decoded:
        return True
    for m in _FILENAME_ORDER_ID_RE.finditer(decoded):
        val = m.group(1)
        if not (_is_synthetic_order_id(val) and val in context.synthetic_order_ids):
            return True
    if _PAN_CONTIGUOUS_RE.search(decoded) or _find_grouped_pan_spans(decoded):
        return True
    if _TRACKING_AMZL_RE.search(decoded) or _TRACKING_UPS_RE.search(decoded):
        return True
    for orig_oid in context.original_non_synthetic_order_ids:
        if orig_oid in decoded:
            return True
    for orig_asin in context.original_non_synthetic_asins:
        if orig_asin.upper() in decoded.upper():
            return True
    for term in options.extra_redact_terms:
        upat = _compile_url_term_re(term)
        if upat and upat.search(decoded):
            return True
    for name in context._scrubbed_names:
        upat = _compile_url_term_re(name)
        if upat and upat.search(decoded):
            return True
    return bool(
        audit_sanitized_html(
            decoded,
            context=context,
            extra_forbidden=options.extra_redact_terms,
            check_titles=options.scrub_titles,
        )
    )


def _sanitize_output_filename(
    raw_name: str,
    idx: int,
    context: SanitizationContext,
    options: SanitizeOptions,
    text_rules: Sequence[tuple[re.Pattern[str], str, bool]],
    url_rules: Sequence[tuple[re.Pattern[str], str]],
) -> str:
    """Sanitize an output filename stem so raw order IDs/emails/PII never leak into output paths."""
    p = Path(raw_name)
    stem = unquote(p.stem)
    suffix = p.suffix.lower() if p.suffix and re.fullmatch(r"\.[a-z0-9]{1,8}", p.suffix.lower()) else ".html"

    # Boundary-relaxed scrubbing first for underscore/letter-adjacent emails & order IDs in filenames
    sanitized_stem = _FILENAME_ORDER_ID_RE.sub(lambda m: context.map_order_id(m.group(1)), stem)
    sanitized_stem = _FILENAME_EMAIL_RE.sub("redacted", sanitized_stem)
    sanitized_stem = _sanitize_text(sanitized_stem, context, options)
    for pat, repl, _ in text_rules:
        sanitized_stem = pat.sub(repl, sanitized_stem)
    for upat, repl in url_rules:
        sanitized_stem = upat.sub(repl, sanitized_stem)
    for term in sorted((t for t in options.extra_redact_terms if t.strip()), key=len, reverse=True):
        upat = _compile_url_term_re(term)
        if upat:
            sanitized_stem = upat.sub("redacted", sanitized_stem)

    # Replace redaction brackets and filesystem-unsafe characters cleanly
    sanitized_stem = re.sub(r"\[REDACTED[^\]]*\]", "redacted", sanitized_stem)
    sanitized_stem = re.sub(r"[\\/:*?\"<>|\x00-\x1f]+", "_", sanitized_stem)
    sanitized_stem = re.sub(r"\s+", " ", sanitized_stem).strip(" ._-")

    if not sanitized_stem or sanitized_stem.lower() == "redacted":
        sanitized_stem = f"page-{idx:03d}"

    candidate = f"{sanitized_stem}{suffix}"

    # Fail-closed audit on the filename itself — fall back to neutral page-NNN.html if anything remains!
    if _filename_has_sensitive_residue(candidate, context, options):
        candidate = f"page-{idx:03d}{suffix}"

    return candidate


def _allocate_destination_paths(
    input_paths: Sequence[Path],
    sanitized_basenames: Sequence[str],
    out_dir: Path,
    *,
    allow_repo_output: bool,
) -> list[tuple[Path, Path]]:
    """Allocate collision-free, non-in-place, symlink-safe destination paths inside out_dir."""
    resolved_out = out_dir.resolve(strict=False)
    resolved_inputs = [p.resolve(strict=True) for p in input_paths]
    input_set = set(resolved_inputs)

    for inp in resolved_inputs:
        if resolved_out == inp.parent:
            raise UnsafeOutputPathError(
                "Refusing to write sanitized files into the same directory as an input file."
            )

    used_names: set[str] = set()
    pairs: list[tuple[Path, Path]] = []

    for inp, base_name in zip(resolved_inputs, sanitized_basenames, strict=True):
        base_path = Path(base_name)
        stem = base_path.stem
        suffix = base_path.suffix or ".html"

        dest_name = f"{stem}{suffix}"
        counter = 2
        while dest_name.lower() in used_names:
            dest_name = f"{stem}-{counter}{suffix}"
            counter += 1
        used_names.add(dest_name.lower())

        dest = resolved_out / dest_name

        # Refuse symlink destinations (prevents escaping out_dir or overwriting repo/input files)
        if dest.is_symlink():
            raise UnsafeOutputPathError(
                "Refusing to write through a symlinked destination path."
            )

        dest_resolved = dest.resolve(strict=False)
        if not dest_resolved.is_relative_to(resolved_out):
            raise UnsafeOutputPathError(
                "Refusing to write to a destination outside the target output directory."
            )
        if not allow_repo_output and is_path_inside_git_repo(dest_resolved):
            raise UnsafeOutputPathError(
                "Refusing to write sanitized HTML inside a git repository."
            )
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

    # Defensive uniqueness invariant
    assert len({d for _, d in pairs}) == len(pairs)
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
    - Runs two-pass cross-file pseudonymization & PII propagation, sanitizes output
      filenames, and audits ALL files in memory before writing ANY output file.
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

    # Check same-directory guard up front before doing work
    resolved_out = out_dir.resolve(strict=False)
    for path in validated_inputs:
        if resolved_out == path.resolve(strict=True).parent:
            raise UnsafeOutputPathError(
                "Refusing to write sanitized files into the same directory as an input file."
            )

    ctx = context if context is not None else SanitizationContext()
    opts = options if options is not None else SanitizeOptions()

    # Phase 0: Read, decode, and parse ALL inputs in memory (redacting OS error paths)
    raw_soups: list[BeautifulSoup] = []
    for idx, path in enumerate(validated_inputs, start=1):
        try:
            raw_bytes = path.read_bytes()
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise SanitizationError(f"Unable to read input file (input#{idx}): {reason}.") from exc
        raw_html = _decode_html_bytes(raw_bytes)
        normalized = raw_html.replace("\r\n", "\n").replace("\r", "\n")
        raw_soups.append(BeautifulSoup(normalized, "html.parser"))

    # Pre-scan product link (ASIN, title) pairs across the whole batch so invoice-first
    # permutations reconcile alternate titles consistently.
    _prescan_asin_titles(raw_soups, ctx, opts)

    # Phase 1: Run Pass 1 DOM/text sanitization across ALL files in memory
    soups = [_prepare_sanitized_soup(soup, ctx, opts) for soup in raw_soups]

    # Phase 2: Build cross-file propagation rules from all DOM-discovered PII and run Pass 2
    text_rules, url_rules = _build_propagation_rules(ctx, opts)
    sanitized_docs: list[str] = []
    all_findings: list[AuditFinding] = []

    for idx, soup in enumerate(soups, start=1):
        _apply_propagation_pass(soup, ctx, opts, text_rules, url_rules)
        serialized = _serialize_soup(soup)
        safe_label = f"input#{idx}"
        doc_findings = audit_sanitized_html(
            serialized,
            context=ctx,
            extra_forbidden=opts.extra_redact_terms,
            filename=safe_label,
            check_titles=opts.scrub_titles,
        )
        if doc_findings:
            all_findings.extend(doc_findings)
        sanitized_docs.append(serialized)

    if opts.strict_audit and all_findings:
        raise SanitizationAuditError(all_findings)

    # Phase 3: Sanitize output filenames using the shared context (never leak raw order IDs/emails!)
    sanitized_names = [
        _sanitize_output_filename(p.name, idx, ctx, opts, text_rules, url_rules)
        for idx, p in enumerate(validated_inputs, start=1)
    ]
    file_pairs = _allocate_destination_paths(
        validated_inputs,
        sanitized_names,
        out_dir,
        allow_repo_output=allow_repo_output,
    )

    # Phase 4: All files passed audit — create output directory and write sanitized outputs.
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise SanitizationError(f"Unable to create output directory: {reason}.") from exc

    written: list[SanitizedFileResult] = []
    for idx, ((inp, dest), sanitized_html) in enumerate(
        zip(file_pairs, sanitized_docs, strict=True), start=1
    ):
        if dest.is_symlink():
            raise UnsafeOutputPathError("Refusing to write through a symlinked destination path.")
        try:
            dest.write_text(sanitized_html, encoding="utf-8", newline="\n")
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise SanitizationError(f"Unable to write sanitized output (input#{idx}): {reason}.") from exc
        written.append(SanitizedFileResult(input_path=inp, output_path=dest))

    return BatchSanitizationResult(
        files=tuple(written),
        order_ids_mapped=ctx.order_ids_mapped,
        asins_mapped=ctx.asins_mapped,
        titles_mapped=ctx.titles_mapped,
        last4_mapped=ctx.last4_mapped,
        tracking_numbers_mapped=ctx.tracking_numbers_mapped,
        sellers_mapped=ctx.sellers_mapped,
        findings=tuple(all_findings),
    )
