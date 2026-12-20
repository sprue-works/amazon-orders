"""Local loopback browser-backed `PageFetcher` and zero-dependency CDP transport."""

from .cdp import (
    DEFAULT_CONNECT_TIMEOUT_SECONDS,
    DEFAULT_NAVIGATION_TIMEOUT_SECONDS,
    CdpBrowserTransport,
)
from .errors import BrowserFetchError
from .fetcher import (
    DEFAULT_MAX_HISTORY_PAGES,
    DEFAULT_MAX_ORDERS,
    BrowserPageFetcher,
)
from .guards import check_fetched_page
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
    "BrowserFetchError",
    "BrowserPageFetcher",
    "BrowserTransport",
    "CdpBrowserTransport",
    "DEFAULT_CDP_URL",
    "DEFAULT_CONNECT_TIMEOUT_SECONDS",
    "DEFAULT_MARKETPLACE",
    "DEFAULT_MAX_HISTORY_PAGES",
    "DEFAULT_MAX_ORDERS",
    "DEFAULT_NAVIGATION_TIMEOUT_SECONDS",
    "FetchedPage",
    "KNOWN_MARKETPLACE_HOSTS",
    "LOOPBACK_HOSTS",
    "LoopbackEndpoint",
    "check_fetched_page",
    "validate_amazon_order_id",
    "validate_amazon_url",
    "validate_cdp_url",
    "validate_cdp_ws_url",
    "validate_marketplace",
]
