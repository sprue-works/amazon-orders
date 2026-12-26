"""Strict loopback CDP endpoint, marketplace host, and Amazon URL allowlist validation."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
import ipaddress
import re
from typing import Literal
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlsplit, urlunsplit

from .errors import BrowserFetchError

DEFAULT_CDP_URL = "http://127.0.0.1:9222"
DEFAULT_MARKETPLACE = "www.amazon.com"

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

KNOWN_MARKETPLACE_HOSTS: frozenset[str] = frozenset(
    {
        "www.amazon.com",
        "www.amazon.co.uk",
        "www.amazon.ca",
        "www.amazon.de",
        "www.amazon.fr",
        "www.amazon.es",
        "www.amazon.it",
        "www.amazon.co.jp",
        "www.amazon.com.au",
        "www.amazon.com.mx",
        "www.amazon.com.br",
        "www.amazon.in",
        "www.amazon.nl",
        "www.amazon.se",
        "www.amazon.pl",
        "www.amazon.sg",
        "www.amazon.ae",
        "www.amazon.sa",
        "www.amazon.com.tr",
        "www.amazon.com.be",
        "www.amazon.eg",
        "www.amazon.ie",
    }
)

AmazonLinkKind = Literal[
    "order_history",
    "order_details",
    "printable_invoice",
    "related_transactions",
]

_ALLOWLISTED_PATHS: dict[AmazonLinkKind, tuple[str, ...]] = {
    "order_history": (
        "/your-orders/orders",
        "/gp/your-account/order-history",
        "/gp/css/order-history",
    ),
    "order_details": (
        "/gp/your-account/order-details",
        "/your-orders/order-details",
        "/uff/your-account/order-details",
        "/gp/css/order-details",
        "/gp/digital/your-account/order-summary.html",
    ),
    "printable_invoice": (
        "/gp/css/summary/print.html",
        "/gp/your-account/invoice",
        "/your-orders/invoice",
    ),
    "related_transactions": (
        "/cpe/yourpayments/transactions",
    ),
}

_AMAZON_ORDER_ID_RE = re.compile(r"\A(?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7}\Z", re.ASCII)
_SAFE_REF_SEGMENT_RE = re.compile(r"\A/ref=[A-Za-z0-9._-]{1,128}\Z", re.ASCII)
_ORDER_ID_QUERY_KEYS: frozenset[str] = frozenset({"orderid", "order_id", "oid"})


@dataclass(frozen=True)
class LoopbackEndpoint:
    """Validated loopback-only TCP endpoint for HTTP or WebSocket CDP traffic."""

    scheme: Literal["http", "ws"]
    host: str
    port: int
    path: str

    @property
    def host_header(self) -> str:
        if ":" in self.host:
            return f"[{self.host}]:{self.port}"
        return f"{self.host}:{self.port}"

    def __repr__(self) -> str:
        return f"LoopbackEndpoint(scheme={self.scheme!r}, port={self.port!r})"


def _has_unsafe_url_chars(raw: str) -> bool:
    if not raw:
        return True
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return True
    for ch in raw:
        code = ord(ch)
        if code <= 0x20 or code == 0x7F or ch == "\\":
            return True
    return False


def _has_path_traversal(path: str) -> bool:
    if "\\" in path:
        return True
    decoded = unquote(path)
    if "\\" in decoded or "\x00" in decoded:
        return True
    for candidate in (path, decoded):
        for seg in candidate.split("/"):
            if seg in {".", ".."}:
                return True
    return False


def is_loopback_ip(ip_str: str) -> bool:
    """Return True iff `ip_str` is a valid IPv4/IPv6 loopback address."""
    clean = ip_str.split("%", 1)[0]
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def validate_cdp_url(raw_url: str) -> LoopbackEndpoint:
    """Validate that `raw_url` is a loopback-only HTTP CDP endpoint (`http://127.0.0.1:<port>`, etc.).

    Rejects non-http schemes, non-loopback hosts, embedded credentials, paths, queries, fragments,
    missing/invalid ports, control characters, and backslashes without echoing the input URL.
    """
    if not isinstance(raw_url, str) or _has_unsafe_url_chars(raw_url):
        raise BrowserFetchError(
            "invalid_cdp_url",
            "CDP URL must be a loopback HTTP URL (e.g. http://127.0.0.1:9222).",
        ) from None

    try:
        parts = urlsplit(raw_url)
    except ValueError:
        raise BrowserFetchError(
            "invalid_cdp_url",
            "CDP URL is malformed.",
        ) from None

    if parts.scheme.lower() != "http":
        raise BrowserFetchError(
            "invalid_cdp_url",
            "CDP URL must use the http scheme on a loopback host (e.g. http://127.0.0.1:9222).",
        ) from None

    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise BrowserFetchError(
            "invalid_cdp_url",
            "CDP URL must not contain embedded credentials.",
        ) from None

    if parts.query or parts.fragment or "#" in raw_url or "?" in raw_url:
        raise BrowserFetchError(
            "invalid_cdp_url",
            "CDP URL must not contain query parameters or fragments.",
        ) from None

    if parts.path not in ("", "/"):
        raise BrowserFetchError(
            "invalid_cdp_url",
            "CDP URL must not contain a URL path.",
        ) from None

    host = (parts.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        raise BrowserFetchError(
            "non_loopback_cdp",
            "CDP URL must target a loopback host (127.0.0.1, localhost, or [::1]).",
        ) from None

    try:
        port = parts.port
    except ValueError:
        raise BrowserFetchError(
            "invalid_cdp_url",
            "CDP URL contains an invalid port number.",
        ) from None

    if port is None or port < 1 or port > 65535:
        raise BrowserFetchError(
            "invalid_cdp_url",
            "CDP URL must include an explicit TCP port between 1 and 65535.",
        ) from None

    return LoopbackEndpoint(scheme="http", host=host, port=port, path="/")


def validate_cdp_ws_url(raw_url: str, *, expected_port: int) -> LoopbackEndpoint:
    """Validate a CDP `webSocketDebuggerUrl` returned by `/json/version` (loopback `ws://` only)."""
    if not isinstance(raw_url, str) or _has_unsafe_url_chars(raw_url):
        raise BrowserFetchError(
            "invalid_cdp_response",
            "Browser returned a malformed WebSocket debugger URL.",
        ) from None

    try:
        parts = urlsplit(raw_url)
    except ValueError:
        raise BrowserFetchError(
            "invalid_cdp_response",
            "Browser returned a malformed WebSocket debugger URL.",
        ) from None

    if parts.scheme.lower() != "ws":
        raise BrowserFetchError(
            "invalid_cdp_response",
            "Browser WebSocket debugger URL must use the ws scheme.",
        ) from None

    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise BrowserFetchError(
            "invalid_cdp_response",
            "Browser WebSocket debugger URL must not contain embedded credentials.",
        ) from None

    if parts.query or parts.fragment or "#" in raw_url or "?" in raw_url:
        raise BrowserFetchError(
            "invalid_cdp_response",
            "Browser WebSocket debugger URL must not contain query parameters or fragments.",
        ) from None

    host = (parts.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        raise BrowserFetchError(
            "non_loopback_cdp",
            "Browser WebSocket debugger URL must target a loopback host.",
        ) from None

    try:
        port = parts.port
    except ValueError:
        raise BrowserFetchError(
            "invalid_cdp_response",
            "Browser WebSocket debugger URL contains an invalid port.",
        ) from None

    if port != expected_port:
        raise BrowserFetchError(
            "non_loopback_cdp",
            "Browser WebSocket debugger URL port does not match the configured CDP port.",
        ) from None

    path = parts.path
    if not path.startswith("/devtools/") or _has_path_traversal(path):
        raise BrowserFetchError(
            "invalid_cdp_response",
            "Browser WebSocket debugger URL path is not a valid /devtools/ endpoint.",
        ) from None

    return LoopbackEndpoint(scheme="ws", host=host, port=port, path=path)


def validate_marketplace(host: str) -> str:
    """Validate `host` against the strict exact allowlist of known Amazon retail marketplaces."""
    if not isinstance(host, str) or _has_unsafe_url_chars(host):
        raise BrowserFetchError(
            "invalid_marketplace",
            "Marketplace must be a supported Amazon retail hostname (e.g. www.amazon.com).",
        ) from None
    normalized = host.lower()
    if normalized not in KNOWN_MARKETPLACE_HOSTS:
        raise BrowserFetchError(
            "invalid_marketplace",
            "Marketplace must be a supported Amazon retail hostname (e.g. www.amazon.com).",
        ) from None
    return normalized


def validate_amazon_order_id(order_id: str) -> str:
    """Validate that `order_id` matches Amazon's strict order ID format (zero injection risk)."""
    if not isinstance(order_id, str):
        raise BrowserFetchError(
            "invalid_order_id",
            "Order ID must be a valid Amazon order identifier (e.g. 111-0000001-0000001).",
        ) from None
    try:
        order_id.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise BrowserFetchError(
            "invalid_order_id",
            "Order ID must be a valid Amazon order identifier (e.g. 111-0000001-0000001).",
        ) from None
    cleaned = order_id.strip(" ")
    if not _AMAZON_ORDER_ID_RE.fullmatch(cleaned):
        raise BrowserFetchError(
            "invalid_order_id",
            "Order ID must be a valid Amazon order identifier (e.g. 111-0000001-0000001).",
        ) from None
    return cleaned


def _path_matches_allowed_kinds(path: str, allowed_kinds: Collection[AmazonLinkKind]) -> bool:
    if not path.startswith("/") or _has_path_traversal(path):
        return False
    lower_path = path.lower()
    for kind in allowed_kinds:
        for base_path in _ALLOWLISTED_PATHS[kind]:
            if lower_path == base_path or lower_path == f"{base_path}/":
                return True
            if lower_path.startswith(base_path + "/"):
                suffix = path[len(base_path) :]
                if _SAFE_REF_SEGMENT_RE.fullmatch(suffix):
                    return True
    return False


def validate_amazon_url(
    raw_url: str,
    *,
    marketplace: str,
    allowed_kinds: Collection[AmazonLinkKind] | None = None,
) -> str:
    """Validate an HTTPS URL strictly on `marketplace` and return its canonical fragment-free form."""
    expected_host = validate_marketplace(marketplace)
    if not isinstance(raw_url, str) or _has_unsafe_url_chars(raw_url):
        raise BrowserFetchError(
            "disallowed_url",
            "Refused to navigate to a malformed or non-HTTPS URL.",
        ) from None

    try:
        parts = urlsplit(raw_url)
    except ValueError:
        raise BrowserFetchError(
            "disallowed_url",
            "Refused to navigate to a malformed URL.",
        ) from None

    if parts.scheme.lower() != "https":
        raise BrowserFetchError(
            "disallowed_url",
            "Refused to navigate to a non-HTTPS URL.",
        ) from None

    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise BrowserFetchError(
            "disallowed_url",
            "Refused to navigate to a URL containing embedded credentials.",
        ) from None

    host = (parts.hostname or "").lower()
    if host != expected_host:
        raise BrowserFetchError(
            "disallowed_url",
            "Refused to navigate outside the configured Amazon marketplace host.",
        ) from None

    try:
        port = parts.port
    except ValueError:
        raise BrowserFetchError(
            "disallowed_url",
            "Refused to navigate to a URL with an invalid port.",
        ) from None

    if port is not None and port != 443:
        raise BrowserFetchError(
            "disallowed_url",
            "Refused to navigate to a non-standard HTTPS port.",
        ) from None

    path = parts.path or "/"
    if _has_path_traversal(path):
        raise BrowserFetchError(
            "disallowed_url",
            "Refused to navigate to a URL containing path traversal segments.",
        ) from None

    if allowed_kinds is not None and not _path_matches_allowed_kinds(path, allowed_kinds):
        raise BrowserFetchError(
            "disallowed_url",
            "Refused to navigate to a non-allowlisted Amazon URL path.",
        ) from None

    return urlunsplit(("https", expected_host, path, parts.query, ""))


def is_recognized_page_url(url: str, *, marketplace: str) -> bool:
    """Return True iff `url` is any order, invoice, or transactions page on `marketplace`."""
    try:
        validate_amazon_url(url, marketplace=marketplace, allowed_kinds=tuple(_ALLOWLISTED_PATHS))
    except BrowserFetchError:
        return False
    return True


def resolve_allowlisted_link(
    href: str,
    *,
    base_url: str,
    marketplace: str,
    allowed_kinds: Collection[AmazonLinkKind],
    expected_order_id: str | None = None,
) -> str | None:
    """Resolve a DOM `href` against `base_url` and return a canonical URL iff strictly allowlisted.

    Returns `None` for off-domain, non-HTTPS, `javascript:`, `data:`, traversal, or non-allowlisted links.
    When `expected_order_id` is supplied and the link query specifies an order ID parameter, it must match.
    """
    if not isinstance(href, str):
        return None
    stripped = href.strip()
    if not stripped or stripped.startswith("#"):
        return None
    low = stripped.lower()
    if low.startswith(("javascript:", "data:", "vbscript:", "file:", "about:", "mailto:", "tel:")):
        return None
    if _has_unsafe_url_chars(stripped):
        return None

    try:
        joined = urljoin(base_url, stripped)
        canonical = validate_amazon_url(
            joined,
            marketplace=marketplace,
            allowed_kinds=allowed_kinds,
        )
    except (ValueError, BrowserFetchError):
        return None

    if expected_order_id is not None:
        query_pairs = parse_qsl(urlsplit(canonical).query, keep_blank_values=True)
        found_oids = [val.strip() for key, val in query_pairs if key.lower() in _ORDER_ID_QUERY_KEYS]
        if found_oids and not all(val == expected_order_id for val in found_oids):
            return None

    return canonical


def extract_query_order_ids(url: str) -> tuple[str, ...]:
    """Return any order ID query parameter values present on `url`."""
    try:
        query = urlsplit(url).query
    except ValueError:
        return ()
    return tuple(
        val.strip()
        for key, val in parse_qsl(query, keep_blank_values=False)
        if key.lower() in _ORDER_ID_QUERY_KEYS and val.strip()
    )


def build_order_history_url(marketplace: str, *, time_filter: str | None = None, digital: bool = False) -> str:
    """Build the canonical HTTPS starting URL for Amazon order history or its Digital Orders list."""
    host = validate_marketplace(marketplace)
    params: dict[str, str] = {}
    if time_filter is not None:
        params["timeFilter"] = time_filter
    if digital:
        params["orderFilter"] = "digital"
    query = f"?{urlencode(params)}" if params else ""
    return f"https://{host}/your-orders/orders{query}"


def is_digital_list_url(url: str) -> bool:
    """Return True iff an order-history `url` still asks for the Digital Orders list."""
    try:
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    except ValueError:
        return False
    filters = {val.strip().lower() for key, val in pairs if key.lower() == "orderfilter"}
    return filters == {"digital"}


def build_order_details_url(marketplace: str, order_id: str) -> str:
    """Build a strictly validated, URL-encoded Amazon order-details URL."""
    host = validate_marketplace(marketplace)
    clean_oid = validate_amazon_order_id(order_id)
    query = urlencode({"orderID": clean_oid})
    return f"https://{host}/gp/your-account/order-details?{query}"


def build_transactions_url(marketplace: str) -> str:
    """Build the canonical HTTPS URL for Amazon related payment transactions."""
    host = validate_marketplace(marketplace)
    return f"https://{host}/cpe/yourpayments/transactions"


__all__ = [
    "AmazonLinkKind",
    "DEFAULT_CDP_URL",
    "DEFAULT_MARKETPLACE",
    "KNOWN_MARKETPLACE_HOSTS",
    "LOOPBACK_HOSTS",
    "LoopbackEndpoint",
    "build_order_details_url",
    "build_order_history_url",
    "build_transactions_url",
    "extract_query_order_ids",
    "is_digital_list_url",
    "is_loopback_ip",
    "is_recognized_page_url",
    "resolve_allowlisted_link",
    "validate_amazon_order_id",
    "validate_amazon_url",
    "validate_cdp_url",
    "validate_cdp_ws_url",
    "validate_marketplace",
]
