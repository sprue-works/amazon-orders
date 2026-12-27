"""Local loopback browser-backed `PageFetcher` and zero-dependency CDP transport."""

from .cdp import (
    DEFAULT_CONNECT_TIMEOUT_SECONDS,
    DEFAULT_NAVIGATION_TIMEOUT_SECONDS,
    CdpBrowserTransport,
)
from .cooldown import (
    DEFAULT_COOLDOWN_HOURS,
    DEFAULT_COOLDOWN_SECONDS,
    OBJECTION_ERROR_CODES,
    check_cooldown,
    compute_cooldown_expiry,
    parse_retry_after,
    resolve_default_cooldown_path,
    write_cooldown,
)
from .errors import AmazonObjectionError, BrowserFetchError
from .fetcher import (
    DEFAULT_MAX_PAGES,
    DEFAULT_PAGE_DELAY_SECONDS,
    MAX_PAGES_CEILING,
    MAX_PAGE_DELAY_SECONDS,
    MIN_PAGE_DELAY_SECONDS,
    BrowserPageFetcher,
)
from .guards import check_fetched_page
from .own_browser import OwnBrowserTransport
from .transport import BrowserTransport, FetchedPage
from .urls import (
    DEFAULT_CDP_URL,
    DEFAULT_MARKETPLACE,
    KNOWN_MARKETPLACE_HOSTS,
    LOOPBACK_HOSTS,
    LoopbackEndpoint,
    validate_amazon_order_id,
    validate_amazon_url,
    validate_cdp_url,
    validate_cdp_ws_url,
    validate_marketplace,
)

__all__ = [
    "AmazonObjectionError",
    "BrowserFetchError",
    "BrowserPageFetcher",
    "BrowserTransport",
    "CdpBrowserTransport",
    "DEFAULT_CDP_URL",
    "DEFAULT_CONNECT_TIMEOUT_SECONDS",
    "DEFAULT_COOLDOWN_HOURS",
    "DEFAULT_COOLDOWN_SECONDS",
    "DEFAULT_MARKETPLACE",
    "DEFAULT_MAX_PAGES",
    "DEFAULT_NAVIGATION_TIMEOUT_SECONDS",
    "DEFAULT_PAGE_DELAY_SECONDS",
    "FetchedPage",
    "KNOWN_MARKETPLACE_HOSTS",
    "LOOPBACK_HOSTS",
    "LoopbackEndpoint",
    "MAX_PAGES_CEILING",
    "MAX_PAGE_DELAY_SECONDS",
    "MIN_PAGE_DELAY_SECONDS",
    "OBJECTION_ERROR_CODES",
    "OwnBrowserTransport",
    "check_cooldown",
    "check_fetched_page",
    "compute_cooldown_expiry",
    "parse_retry_after",
    "resolve_default_cooldown_path",
    "validate_amazon_order_id",
    "validate_amazon_url",
    "validate_cdp_url",
    "validate_cdp_ws_url",
    "validate_marketplace",
    "write_cooldown",
]
