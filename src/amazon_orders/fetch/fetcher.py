"""Local browser-backed `PageFetcher` (`BrowserPageFetcher`) over any `BrowserTransport`."""

from __future__ import annotations

from collections.abc import Collection, Sequence
import datetime as _dt
import re
from typing import Any

from bs4 import Tag

from amazon_orders.html.detectors import parse_safe_soup
from amazon_orders.html.parsers import _extract_order_ids, _select_outermost, parse_page
from amazon_orders.sources import (
    DEFAULT_MAX_HTML_BYTES,
    DEFAULT_MAX_TOTAL_HTML_BYTES,
    PageDocument,
    _validate_date_window,
)

from .cdp import (
    DEFAULT_CONNECT_TIMEOUT_SECONDS,
    DEFAULT_NAVIGATION_TIMEOUT_SECONDS,
    CdpBrowserTransport,
)
from .errors import BrowserFetchError
from .guards import check_fetched_page
from .transport import BrowserTransport, FetchedPage
from .urls import (
    AmazonLinkKind,
    DEFAULT_CDP_URL,
    DEFAULT_MARKETPLACE,
    build_order_details_url,
    build_order_history_url,
    build_transactions_url,
    extract_query_order_ids,
    resolve_allowlisted_link,
    validate_amazon_order_id,
    validate_amazon_url,
    validate_marketplace,
)

DEFAULT_MAX_HISTORY_PAGES = 20
DEFAULT_MAX_ORDERS = 200

_WS_RE = re.compile(r"\s+")
_NEXT_LINK_TEXT_RE = re.compile(r"\Anext(?:\s+page)?(?:\s*[→»>])?\Z", re.IGNORECASE)


def _norm_text(text: str) -> str:
    return _WS_RE.sub(" ", text).strip()


def _extract_printable_invoice_url(
    html: str,
    *,
    base_url: str,
    marketplace: str,
    order_id: str,
    source_label: str | None,
) -> str | None:
    """Find the first strictly allowlisted same-marketplace printable-invoice link on a details page."""
    soup = parse_safe_soup(html, source_label=source_label)
    for anchor in soup.find_all("a", href=True):
        href = str(anchor.get("href", ""))
        candidate = resolve_allowlisted_link(
            href,
            base_url=base_url,
            marketplace=marketplace,
            allowed_kinds=("printable_invoice",),
            expected_order_id=order_id,
        )
        if candidate is not None:
            return candidate
    return None


def _extract_transactions_url(
    html: str,
    *,
    base_url: str,
    marketplace: str,
    order_id: str,
    source_label: str | None,
) -> str | None:
    """Find the first strictly allowlisted same-marketplace related-transactions link on a details page."""
    soup = parse_safe_soup(html, source_label=source_label)
    for anchor in soup.find_all("a", href=True):
        href = str(anchor.get("href", ""))
        candidate = resolve_allowlisted_link(
            href,
            base_url=base_url,
            marketplace=marketplace,
            allowed_kinds=("related_transactions",),
            expected_order_id=order_id,
        )
        if candidate is not None:
            return candidate
    return None


def _extract_card_order_detail_urls(
    html: str,
    *,
    base_url: str,
    marketplace: str,
    source_label: str | None,
) -> dict[str, str]:
    """Map order IDs on an order-history page to allowlisted card detail links (when query carries orderID)."""
    soup = parse_safe_soup(html, source_label=source_label)
    cards = _select_outermost(
        soup,
        ".order-card, .js-order-card, [data-component='order-card'], article.order",
    )
    if not cards:
        cards = _select_outermost(
            soup,
            "#ordersContainer .order, .order-history .order, .orders-list .order",
        )

    mapping: dict[str, str] = {}
    for card in cards:
        card_oids = _extract_order_ids(card.get_text(" ", strip=True))
        card_attr = card.get("data-order-id")
        if isinstance(card_attr, str):
            attr_oids = _extract_order_ids(card_attr)
            if attr_oids:
                card_oids = attr_oids
        if not card_oids:
            continue
        card_oid = card_oids[0]
        if card_oid in mapping:
            continue
        for anchor in card.find_all("a", href=True):
            href = str(anchor.get("href", ""))
            candidate = resolve_allowlisted_link(
                href,
                base_url=base_url,
                marketplace=marketplace,
                allowed_kinds=("order_details",),
                expected_order_id=card_oid,
            )
            if candidate is None:
                continue
            q_oids = extract_query_order_ids(candidate)
            if card_oid in q_oids:
                mapping[card_oid] = candidate
                break
    return mapping


def _extract_next_history_url(
    html: str,
    *,
    base_url: str,
    marketplace: str,
    source_label: str | None,
) -> str | None:
    """Extract the strictly allowlisted same-marketplace next-page link from an order-history page."""
    soup = parse_safe_soup(html, source_label=source_label)

    candidate_anchors: list[Tag] = []
    candidate_anchors.extend(soup.select("a[rel~='next'][href]"))
    candidate_anchors.extend(soup.select(".a-pagination li.a-last:not(.a-disabled) a[href]"))
    candidate_anchors.extend(soup.select(".pagination a.next[href], a.next-page[href]"))
    for nav in soup.select(".a-pagination, .pagination, nav[aria-label]"):
        for anchor in nav.find_all("a", href=True):
            text = _norm_text(anchor.get_text(" ", strip=True))
            if _NEXT_LINK_TEXT_RE.fullmatch(text):
                candidate_anchors.append(anchor)

    seen_ids: set[int] = set()
    for anchor in candidate_anchors:
        if id(anchor) in seen_ids:
            continue
        seen_ids.add(id(anchor))
        href = str(anchor.get("href", ""))
        resolved = resolve_allowlisted_link(
            href,
            base_url=base_url,
            marketplace=marketplace,
            allowed_kinds=("order_history",),
        )
        if resolved is not None:
            return resolved
    return None


class _FetchSession:
    """Per-invocation in-memory fetch buffer with URL deduplication and aggregate byte bounds."""

    def __init__(
        self,
        transport: BrowserTransport,
        *,
        marketplace: str,
        max_html_bytes: int,
        max_total_bytes: int,
    ) -> None:
        self._transport = transport
        self._marketplace = marketplace
        self._max_html_bytes = max_html_bytes
        self._max_total_bytes = max_total_bytes
        self._total_bytes = 0
        self._counter = 0
        self._cache: dict[str, tuple[PageDocument, str]] = {}
        self.docs: list[PageDocument] = []

    def fetch(
        self,
        url: str,
        *,
        allowed_kinds: Collection[AmazonLinkKind],
    ) -> tuple[PageDocument, str]:
        canonical = validate_amazon_url(
            url,
            marketplace=self._marketplace,
            allowed_kinds=allowed_kinds,
        )
        cached = self._cache.get(canonical)
        if cached is not None:
            return cached

        raw_page = self._transport.fetch_url(canonical)
        if not isinstance(raw_page, FetchedPage):
            raise BrowserFetchError(
                "invalid_fetched_page",
                "Browser transport returned a non-FetchedPage object.",
            ) from None

        html_bytes = len(raw_page.html.encode("utf-8", errors="strict"))
        if html_bytes > self._max_html_bytes:
            raise BrowserFetchError(
                "page_too_large",
                f"Fetched HTML page exceeds maximum supported size of {self._max_html_bytes} bytes.",
            ) from None
        if self._total_bytes + html_bytes > self._max_total_bytes:
            raise BrowserFetchError(
                "total_size_exceeded",
                f"Total fetched HTML size exceeds maximum supported aggregate limit of {self._max_total_bytes} bytes.",
            ) from None

        # Fail closed on off-marketplace redirects, sign-in/MFA gates, or CAPTCHA challenges
        check_fetched_page(raw_page, marketplace=self._marketplace)

        # Canonicalize final URL (strip fragment) for alias deduplication
        final_canonical = validate_amazon_url(
            raw_page.url,
            marketplace=self._marketplace,
            allowed_kinds=None,
        )
        existing_final = self._cache.get(final_canonical)
        if existing_final is not None:
            self._cache[canonical] = existing_final
            return existing_final

        self._total_bytes += html_bytes
        self._counter += 1
        label = f"browser-{self._counter:03d}"
        doc = PageDocument(
            html=raw_page.html,
            observed_at=raw_page.observed_at,
            view_hint=None,
            source_label=label,
        )
        entry = (doc, final_canonical)
        self._cache[canonical] = entry
        self._cache[final_canonical] = entry
        self.docs.append(doc)
        return entry


class BrowserPageFetcher:
    """Stateless local browser-backed `PageFetcher` conforming to `amazon_orders.sources.PageFetcher`.

    - Connects strictly to the owner's local browser via a `BrowserTransport` (default: loopback
      `CdpBrowserTransport`) without ever exporting cookies, passwords, MFA codes, or tokens.
    - Keeps all fetched HTML strictly in memory as `PageDocument`s (never writes raw HTML to disk).
    - Fails closed on off-marketplace redirects, sign-in/MFA gates, and CAPTCHA/anti-bot challenges.
    """

    def __init__(
        self,
        transport: BrowserTransport | None = None,
        *,
        cdp_url: str | None = None,
        marketplace: str = DEFAULT_MARKETPLACE,
        max_pages: int = DEFAULT_MAX_HISTORY_PAGES,
        max_orders: int = DEFAULT_MAX_ORDERS,
        max_html_bytes: int = DEFAULT_MAX_HTML_BYTES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_HTML_BYTES,
        connect_timeout_seconds: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        navigation_timeout_seconds: float = DEFAULT_NAVIGATION_TIMEOUT_SECONDS,
    ) -> None:
        if transport is not None and cdp_url is not None:
            raise BrowserFetchError(
                "invalid_config",
                "Cannot supply both transport and cdp_url to BrowserPageFetcher.",
            ) from None

        self._marketplace = validate_marketplace(marketplace)

        for cfg_name, cfg_val in (
            ("max_pages", max_pages),
            ("max_orders", max_orders),
            ("max_html_bytes", max_html_bytes),
            ("max_total_bytes", max_total_bytes),
        ):
            if isinstance(cfg_val, bool) or not isinstance(cfg_val, int) or cfg_val < 1:
                raise BrowserFetchError(
                    "invalid_config",
                    f"{cfg_name} must be a positive integer.",
                ) from None

        if transport is None:
            self._transport: BrowserTransport = CdpBrowserTransport(
                cdp_url=DEFAULT_CDP_URL if cdp_url is None else cdp_url,
                connect_timeout_seconds=connect_timeout_seconds,
                navigation_timeout_seconds=navigation_timeout_seconds,
                max_html_bytes=max_html_bytes,
            )
        else:
            if not isinstance(transport, BrowserTransport):
                raise BrowserFetchError(
                    "invalid_config",
                    "transport must implement the BrowserTransport protocol.",
                ) from None
            self._transport = transport

        self._max_pages = max_pages
        self._max_orders = max_orders
        self._max_html_bytes = max_html_bytes
        self._max_total_bytes = max_total_bytes
        self._closed = False

    def __repr__(self) -> str:
        return (
            f"BrowserPageFetcher(marketplace={self._marketplace!r}, "
            f"max_pages={self._max_pages!r}, max_orders={self._max_orders!r})"
        )

    def __enter__(self) -> BrowserPageFetcher:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying browser transport idempotently."""
        if not self._closed:
            self._closed = True
            self._transport.close()

    def _new_session(self) -> _FetchSession:
        if self._closed:
            raise BrowserFetchError(
                "transport_closed",
                "BrowserPageFetcher has already been closed.",
            ) from None
        return _FetchSession(
            self._transport,
            marketplace=self._marketplace,
            max_html_bytes=self._max_html_bytes,
            max_total_bytes=self._max_total_bytes,
        )

    def _fetch_order_detail_and_invoice(
        self,
        session: _FetchSession,
        *,
        order_id: str,
        detail_url: str,
    ) -> str | None:
        """Fetch order details + optional allowlisted printable invoice; return optional linked tx URL."""
        detail_doc, final_detail_url = session.fetch(
            detail_url,
            allowed_kinds=("order_details",),
        )
        invoice_url = _extract_printable_invoice_url(
            detail_doc.html,
            base_url=final_detail_url,
            marketplace=self._marketplace,
            order_id=order_id,
            source_label=detail_doc.source_label,
        )
        if invoice_url is not None:
            session.fetch(invoice_url, allowed_kinds=("printable_invoice",))

        return _extract_transactions_url(
            detail_doc.html,
            base_url=final_detail_url,
            marketplace=self._marketplace,
            order_id=order_id,
            source_label=detail_doc.source_label,
        )

    def fetch_order_pages(self, order_id: str) -> tuple[PageDocument, ...]:
        """Fetch order details, allowlisted printable invoice (if linked), and related transactions."""
        clean_oid = validate_amazon_order_id(order_id)
        session = self._new_session()

        detail_url = build_order_details_url(self._marketplace, clean_oid)
        linked_tx_url = self._fetch_order_detail_and_invoice(
            session,
            order_id=clean_oid,
            detail_url=detail_url,
        )

        tx_url = linked_tx_url or build_transactions_url(self._marketplace)
        session.fetch(tx_url, allowed_kinds=("related_transactions",))
        return tuple(session.docs)

    def fetch_list_pages(
        self,
        *,
        since: _dt.date | None = None,
        before: _dt.date | None = None,
    ) -> tuple[PageDocument, ...]:
        """Paginate order history for `[since, before)` and fetch details/invoices/transactions."""
        since_val, before_val = _validate_date_window(since, before)
        if since_val is not None and before_val is not None and since_val == before_val:
            # Empty half-open window [d, d): no browser requests needed.
            return ()

        session = self._new_session()
        visited_history_urls: set[str] = set()
        next_history_url: str | None = build_order_history_url(self._marketplace)

        matching_orders: list[tuple[str, str]] = []
        seen_order_ids: set[str] = set()
        pages_fetched = 0

        while next_history_url is not None and pages_fetched < self._max_pages:
            canonical_hist = validate_amazon_url(
                next_history_url,
                marketplace=self._marketplace,
                allowed_kinds=("order_history",),
            )
            if canonical_hist in visited_history_urls:
                break
            visited_history_urls.add(canonical_hist)

            hist_doc, final_hist_url = session.fetch(
                canonical_hist,
                allowed_kinds=("order_history",),
            )
            visited_history_urls.add(final_hist_url)
            pages_fetched += 1

            parsed = parse_page(hist_doc)
            if parsed.view != "order_history":
                raise BrowserFetchError(
                    "unexpected_page_view",
                    "Order history navigation returned an unexpected Amazon page view.",
                    source_label=hist_doc.source_label,
                ) from None

            if not parsed.orders:
                break

            card_detail_urls = _extract_card_order_detail_urls(
                hist_doc.html,
                base_url=final_hist_url,
                marketplace=self._marketplace,
                source_label=hist_doc.source_label,
            )

            page_dates: list[_dt.date] = []
            for order_view in parsed.orders:
                placed = order_view.placed
                if placed is not None:
                    page_dates.append(placed)

                # Determine whether this order falls within half-open [since, before)
                if since_val is not None or before_val is not None:
                    if placed is None:
                        continue
                    if since_val is not None and placed < since_val:
                        continue
                    if before_val is not None and placed >= before_val:
                        continue

                if order_view.order_id in seen_order_ids:
                    continue
                seen_order_ids.add(order_view.order_id)
                if len(matching_orders) >= self._max_orders:
                    raise BrowserFetchError(
                        "order_limit_exceeded",
                        f"Matched order count exceeded maximum supported limit of {self._max_orders} orders.",
                    ) from None

                detail_url = card_detail_urls.get(order_view.order_id) or build_order_details_url(
                    self._marketplace,
                    order_view.order_id,
                )
                matching_orders.append((order_view.order_id, detail_url))

            # Early stop: Amazon order history is newest-first; once a page's oldest dated
            # order is strictly earlier than `since`, older pages cannot fall in [since, before).
            if since_val is not None and page_dates and min(page_dates) < since_val:
                break

            if pages_fetched >= self._max_pages:
                break

            next_history_url = _extract_next_history_url(
                hist_doc.html,
                base_url=final_hist_url,
                marketplace=self._marketplace,
                source_label=hist_doc.source_label,
            )

        if matching_orders:
            tx_urls: list[str] = []
            default_tx_url = build_transactions_url(self._marketplace)
            for order_id, detail_url in matching_orders:
                linked_tx = self._fetch_order_detail_and_invoice(
                    session,
                    order_id=order_id,
                    detail_url=detail_url,
                )
                tx_candidate = linked_tx or default_tx_url
                if tx_candidate not in tx_urls:
                    tx_urls.append(tx_candidate)

            for tx_url in tx_urls:
                session.fetch(tx_url, allowed_kinds=("related_transactions",))

        return tuple(session.docs)

    def fetch_pages(
        self,
        *,
        order_ids: Sequence[str] | None = None,
        since: _dt.date | None = None,
        before: _dt.date | None = None,
    ) -> tuple[PageDocument, ...]:
        """Fetch pages scoped by `order_ids` or delegate to bounded `fetch_list_pages`."""
        since_val, before_val = _validate_date_window(since, before)

        if order_ids is not None:
            if isinstance(order_ids, (str, bytes, bytearray)):
                raise BrowserFetchError(
                    "invalid_filter",
                    "order_ids must be a sequence of order ID strings, not a bare string.",
                ) from None
            cleaned_ids = tuple(validate_amazon_order_id(oid) for oid in order_ids)
            if not cleaned_ids:
                return ()
            if len(cleaned_ids) > self._max_orders:
                raise BrowserFetchError(
                    "order_limit_exceeded",
                    f"Requested order count exceeded maximum supported limit of {self._max_orders} orders.",
                ) from None

            session = self._new_session()
            tx_urls: list[str] = []
            default_tx_url = build_transactions_url(self._marketplace)
            seen_oids: set[str] = set()
            for oid in cleaned_ids:
                if oid in seen_oids:
                    continue
                seen_oids.add(oid)
                linked_tx = self._fetch_order_detail_and_invoice(
                    session,
                    order_id=oid,
                    detail_url=build_order_details_url(self._marketplace, oid),
                )
                tx_candidate = linked_tx or default_tx_url
                if tx_candidate not in tx_urls:
                    tx_urls.append(tx_candidate)

            for tx_url in tx_urls:
                session.fetch(tx_url, allowed_kinds=("related_transactions",))
            return tuple(session.docs)

        return self.fetch_list_pages(since=since_val, before=before_val)


__all__ = [
    "BrowserPageFetcher",
    "DEFAULT_MAX_HISTORY_PAGES",
    "DEFAULT_MAX_ORDERS",
]
