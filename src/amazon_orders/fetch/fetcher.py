"""Local browser-backed `PageFetcher` (`BrowserPageFetcher`) over any `BrowserTransport`."""

from __future__ import annotations

from collections.abc import Collection, Sequence
import datetime as _dt
import re
from typing import Any
import warnings

from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning, Tag, XMLParsedAsHTMLWarning

from amazon_orders.html.parsers import _extract_order_ids, _select_outermost, parse_page
from amazon_orders.html.types import ParsedPage
from amazon_orders.sources import (
    DEFAULT_MAX_HTML_BYTES,
    DEFAULT_MAX_TOTAL_HTML_BYTES,
    PageDocument,
    PageView,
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
_YEAR_FILTER_RE = re.compile(r"\Ayear-((?:19|20)\d{2})\Z", re.IGNORECASE | re.ASCII)
_MONTHS_FILTER_RE = re.compile(r"\Amonths-([1-9]\d{0,2})\Z", re.IGNORECASE | re.ASCII)
_DAYS_FILTER_RE = re.compile(r"\Alast([1-9]\d{0,2})\Z", re.IGNORECASE | re.ASCII)

_EXPECTED_VIEWS_BY_KIND: dict[AmazonLinkKind, frozenset[PageView]] = {
    "order_history": frozenset({"order_history"}),
    "order_details": frozenset({"order_details", "digital_order_details", "grocery_order_details"}),
    "printable_invoice": frozenset({"printable_invoice"}),
    "related_transactions": frozenset({"related_transactions"}),
}

_LINK_SOUP_STRIP_TAGS: tuple[str, ...] = (
    "script",
    "style",
    "noscript",
    "template",
    "iframe",
    "svg",
    "math",
)


def _norm_text(text: str) -> str:
    return _WS_RE.sub(" ", text).strip()


def _parse_link_soup(html: str) -> BeautifulSoup:
    """Parse HTML for structural navigation links, preserving `.a-popover-preload` menus."""
    try:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)
            warnings.filterwarnings("ignore", category=MarkupResemblesLocatorWarning)
            soup = BeautifulSoup(html, "html.parser")
    except Exception:
        raise BrowserFetchError(
            "malformed_html",
            "Browser returned unreadable HTML markup.",
        ) from None
    for tag in soup.find_all(list(_LINK_SOUP_STRIP_TAGS)):
        tag.decompose()
    return soup


def _extract_printable_invoice_url(
    soup: BeautifulSoup,
    *,
    base_url: str,
    marketplace: str,
    order_id: str,
) -> str | None:
    """Find the first strictly allowlisted same-marketplace printable-invoice link (including popovers)."""
    fallback: str | None = None
    for anchor in soup.find_all("a", href=True):
        href = str(anchor.get("href", ""))
        candidate = resolve_allowlisted_link(
            href,
            base_url=base_url,
            marketplace=marketplace,
            allowed_kinds=("printable_invoice",),
            expected_order_id=order_id,
        )
        if candidate is None:
            continue
        if order_id in extract_query_order_ids(candidate):
            return candidate
        if fallback is None:
            fallback = candidate
    return fallback


def _extract_transactions_url(
    soup: BeautifulSoup,
    *,
    base_url: str,
    marketplace: str,
    order_id: str,
) -> str | None:
    """Find allowlisted related-transactions link, preferring order-scoped links over generic ones."""
    fallback: str | None = None
    for anchor in soup.find_all("a", href=True):
        href = str(anchor.get("href", ""))
        candidate = resolve_allowlisted_link(
            href,
            base_url=base_url,
            marketplace=marketplace,
            allowed_kinds=("related_transactions",),
            expected_order_id=order_id,
        )
        if candidate is None:
            continue
        if order_id in extract_query_order_ids(candidate):
            return candidate
        if fallback is None:
            fallback = candidate
    return fallback


def _extract_card_order_detail_urls(
    soup: BeautifulSoup,
    *,
    base_url: str,
    marketplace: str,
) -> dict[str, str]:
    """Map order IDs on an order-history page to allowlisted card detail links carrying `orderID`."""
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


def _extract_next_page_url(
    soup: BeautifulSoup,
    *,
    base_url: str,
    marketplace: str,
    allowed_kind: AmazonLinkKind,
) -> str | None:
    """Extract a strictly allowlisted same-marketplace next-page `<a href>` link."""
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
            allowed_kinds=(allowed_kind,),
        )
        if resolved is not None:
            return resolved
    return None


def _has_unsupported_next_control(soup: BeautifulSoup) -> bool:
    """Return True if an active non-link pagination Next control (button/submit) exists."""
    for li in soup.select(".a-pagination li.a-last:not(.a-disabled)"):
        if li.find("a", href=True) is None:
            ctrl = li.find(["button", "input"])
            if ctrl is not None and not ctrl.has_attr("disabled"):
                return True
    for btn in soup.find_all(["button", "input"]):
        if btn.has_attr("disabled") or str(btn.get("aria-disabled", "")).lower() == "true":
            continue
        if btn.name == "input":
            in_type = str(btn.get("type", "")).strip().lower()
            if in_type not in {"submit", "button"}:
                continue
            label = _norm_text(str(btn.get("value", "")))
        else:
            label = _norm_text(btn.get_text(" ", strip=True))
        if _NEXT_LINK_TEXT_RE.fullmatch(label):
            return True
    return False


def _extract_time_filter_state(soup: BeautifulSoup) -> tuple[str | None, list[int]]:
    """Inspect `<select name="timeFilter">` if present; return (selected_value, available_years)."""
    select = soup.select_one("select[name='timeFilter'], select#time-filter, select#orderFilter")
    if select is None:
        return None, []
    selected_val: str | None = None
    years: list[int] = []
    options = select.find_all("option")
    for idx, opt in enumerate(options):
        raw_val = str(opt.get("value", "")).strip()
        if not raw_val:
            continue
        if opt.has_attr("selected") or (idx == 0 and selected_val is None):
            selected_val = raw_val
        m = _YEAR_FILTER_RE.fullmatch(raw_val)
        if m is not None:
            yr = int(m.group(1))
            if yr not in years:
                years.append(yr)
    years.sort(reverse=True)
    return selected_val, years


def _rolling_filter_covers_window(
    selected_filter: str,
    *,
    observed_at: str,
    since: _dt.date | None,
    before: _dt.date | None,
) -> bool:
    """Return True iff a rolling `timeFilter` (`months-3`, `last30`) safely covers `[since, before)`."""
    if since is None:
        return False
    try:
        obs_date = _dt.date.fromisoformat(observed_at[:10])
    except ValueError:
        return False
    m_months = _MONTHS_FILTER_RE.fullmatch(selected_filter)
    if m_months is not None:
        months = int(m_months.group(1))
        # Conservative lower bound (28 days/month minus 5-day buffer) so boundary months expand to year-YYYY
        safe_days = max(months * 28 - 5, 1)
        return since >= (obs_date - _dt.timedelta(days=safe_days))
    m_days = _DAYS_FILTER_RE.fullmatch(selected_filter)
    if m_days is not None:
        days = int(m_days.group(1))
        safe_days = max(days - 3, 1)
        return since >= (obs_date - _dt.timedelta(days=safe_days))
    return False


def _year_overlaps_window(year: int, *, since: _dt.date | None, before: _dt.date | None) -> bool:
    year_start = _dt.date(year, 1, 1)
    year_end = _dt.date(year, 12, 31)
    if since is not None and year_end < since:
        return False
    if before is not None and year_start >= before:
        return False
    return True


def _dates_are_descending(dates: Sequence[_dt.date]) -> bool:
    return len(dates) >= 1 and all(dates[i] >= dates[i + 1] for i in range(len(dates) - 1))


class _FetchSession:
    """Per-invocation in-memory fetch buffer with URL deduplication, view validation, and byte bounds."""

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
        self._cache: dict[str, tuple[PageDocument, str, ParsedPage]] = {}
        self.docs: list[PageDocument] = []

    def fetch(
        self,
        url: str,
        *,
        allowed_kinds: Collection[AmazonLinkKind],
        expected_order_id: str | None = None,
    ) -> tuple[PageDocument, str, ParsedPage]:
        canonical = validate_amazon_url(
            url,
            marketplace=self._marketplace,
            allowed_kinds=allowed_kinds,
        )
        expected_views: set[PageView] = set()
        for kind in allowed_kinds:
            expected_views.update(_EXPECTED_VIEWS_BY_KIND[kind])

        cached = self._cache.get(canonical)
        if cached is not None:
            doc, final_url, parsed = cached
            self._validate_parsed_match(
                parsed,
                expected_views=expected_views,
                expected_order_id=expected_order_id,
                source_label=doc.source_label,
            )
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

        # 1. Fail closed on off-marketplace redirects, sign-in/MFA gates, or CAPTCHA challenges
        check_fetched_page(raw_page, marketplace=self._marketplace)

        # 2. Enforce that the post-redirect final URL STILL belongs to `allowed_kinds`
        try:
            final_canonical = validate_amazon_url(
                raw_page.url,
                marketplace=self._marketplace,
                allowed_kinds=allowed_kinds,
            )
        except BrowserFetchError:
            raise BrowserFetchError(
                "unexpected_redirect",
                "Browser redirected to an unexpected Amazon page path.",
            ) from None

        existing_final = self._cache.get(final_canonical)
        if existing_final is not None:
            doc, _, parsed = existing_final
            self._validate_parsed_match(
                parsed,
                expected_views=expected_views,
                expected_order_id=expected_order_id,
                source_label=doc.source_label,
            )
            self._cache[canonical] = existing_final
            return existing_final

        label = f"browser-{self._counter + 1:03d}"
        doc = PageDocument(
            html=raw_page.html,
            observed_at=raw_page.observed_at,
            view_hint=None,
            source_label=label,
        )

        # 3. Validate parsed view and expected order identity BEFORE accepting/caching
        parsed = parse_page(doc)
        self._validate_parsed_match(
            parsed,
            expected_views=expected_views,
            expected_order_id=expected_order_id,
            source_label=label,
        )

        self._total_bytes += html_bytes
        self._counter += 1
        entry = (doc, final_canonical, parsed)
        self._cache[canonical] = entry
        self._cache[final_canonical] = entry
        self.docs.append(doc)
        return entry

    @staticmethod
    def _validate_parsed_match(
        parsed: ParsedPage,
        *,
        expected_views: set[PageView],
        expected_order_id: str | None,
        source_label: str | None,
    ) -> None:
        if parsed.view not in expected_views:
            raise BrowserFetchError(
                "unexpected_page_view",
                "Fetched page did not match the expected Amazon page view.",
                source_label=source_label,
            ) from None
        if expected_order_id is not None:
            if not any(order.order_id == expected_order_id for order in parsed.orders):
                raise BrowserFetchError(
                    "order_mismatch",
                    "Fetched Amazon order page did not match the requested order ID.",
                    source_label=source_label,
                ) from None


class BrowserPageFetcher:
    """Stateless local browser-backed `PageFetcher` conforming to `amazon_orders.sources.PageFetcher`.

    - Connects strictly to the owner's local browser via a `BrowserTransport` (default: loopback
      `CdpBrowserTransport`) without ever exporting cookies, passwords, MFA codes, or tokens.
    - Keeps all fetched HTML strictly in memory as `PageDocument`s (never writes raw HTML to disk).
    - Fails closed on off-marketplace redirects, sign-in/MFA gates, CAPTCHA challenges,
      mismatched views/orders, pagination cycles, and page/order/byte caps.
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
    ) -> tuple[str | None, ParsedPage]:
        """Fetch order details + optional allowlisted printable invoice; return (linked_tx_url, parsed)."""
        detail_doc, final_detail_url, parsed_detail = session.fetch(
            detail_url,
            allowed_kinds=("order_details",),
            expected_order_id=order_id,
        )
        link_soup = _parse_link_soup(detail_doc.html)
        invoice_url = _extract_printable_invoice_url(
            link_soup,
            base_url=final_detail_url,
            marketplace=self._marketplace,
            order_id=order_id,
        )
        if invoice_url is not None:
            session.fetch(
                invoice_url,
                allowed_kinds=("printable_invoice",),
                expected_order_id=order_id,
            )

        linked_tx = _extract_transactions_url(
            link_soup,
            base_url=final_detail_url,
            marketplace=self._marketplace,
            order_id=order_id,
        )
        return linked_tx, parsed_detail

    def _fetch_transactions_pages(
        self,
        session: _FetchSession,
        initial_url: str,
    ) -> None:
        """Paginate allowlisted `related_transactions` pages, failing closed on truncation or cycles."""
        visited: set[str] = set()
        next_url: str | None = initial_url
        pages_fetched = 0

        while next_url is not None:
            canonical = validate_amazon_url(
                next_url,
                marketplace=self._marketplace,
                allowed_kinds=("related_transactions",),
            )
            if canonical in visited:
                raise BrowserFetchError(
                    "pagination_cycle",
                    "Related transactions pagination encountered a cycle.",
                ) from None
            if pages_fetched >= self._max_pages:
                raise BrowserFetchError(
                    "page_limit_exceeded",
                    f"Related transactions pagination exceeded maximum supported limit of {self._max_pages} pages.",
                ) from None

            visited.add(canonical)
            tx_doc, final_tx_url, _parsed_tx = session.fetch(
                canonical,
                allowed_kinds=("related_transactions",),
            )
            visited.add(final_tx_url)
            pages_fetched += 1

            link_soup = _parse_link_soup(tx_doc.html)
            next_link = _extract_next_page_url(
                link_soup,
                base_url=final_tx_url,
                marketplace=self._marketplace,
                allowed_kind="related_transactions",
            )
            if next_link is None:
                if _has_unsupported_next_control(link_soup):
                    raise BrowserFetchError(
                        "unsupported_pagination",
                        "Related transactions page uses a non-link pagination control that cannot be crawled safely.",
                        source_label=tx_doc.source_label,
                    ) from None
                break
            next_url = next_link

    def _crawl_history_stream(
        self,
        session: _FetchSession,
        *,
        start_url: str,
        since_val: _dt.date | None,
        before_val: _dt.date | None,
        matching_orders: list[tuple[str, str]],
        seen_order_ids: set[str],
        total_pages_counter: list[int],
    ) -> tuple[PageDocument, BeautifulSoup]:
        """Crawl one order-history sequence starting at `start_url`; return first page doc + soup."""
        visited_in_stream: set[str] = set()
        next_url: str | None = start_url
        first_doc: PageDocument | None = None
        first_soup: BeautifulSoup | None = None

        while next_url is not None:
            canonical = validate_amazon_url(
                next_url,
                marketplace=self._marketplace,
                allowed_kinds=("order_history",),
            )
            if canonical in visited_in_stream:
                raise BrowserFetchError(
                    "pagination_cycle",
                    "Order history pagination encountered a cycle.",
                ) from None
            if total_pages_counter[0] >= self._max_pages:
                raise BrowserFetchError(
                    "page_limit_exceeded",
                    f"Order history pagination exceeded maximum supported limit of {self._max_pages} pages.",
                ) from None

            visited_in_stream.add(canonical)
            hist_doc, final_hist_url, parsed = session.fetch(
                canonical,
                allowed_kinds=("order_history",),
            )
            visited_in_stream.add(final_hist_url)
            total_pages_counter[0] += 1

            link_soup = _parse_link_soup(hist_doc.html)
            if first_doc is None:
                first_doc = hist_doc
                first_soup = link_soup

            card_detail_urls = _extract_card_order_detail_urls(
                link_soup,
                base_url=final_hist_url,
                marketplace=self._marketplace,
            )

            page_dates: list[_dt.date] = []
            for order_view in parsed.orders:
                placed = order_view.placed
                if placed is not None:
                    page_dates.append(placed)
                    if since_val is not None and placed < since_val:
                        continue
                    if before_val is not None and placed >= before_val:
                        continue
                # Keep undated cards (`placed is None`) as candidates so their details page
                # can supply the authoritative placement date before query-layer filtering.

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

            # Conservative early stop: stop only when this page's dated orders are strictly
            # non-increasing (newest-first) AND its oldest dated order precedes `since`.
            if (
                since_val is not None
                and page_dates
                and _dates_are_descending(page_dates)
                and min(page_dates) < since_val
            ):
                break

            next_link = _extract_next_page_url(
                link_soup,
                base_url=final_hist_url,
                marketplace=self._marketplace,
                allowed_kind="order_history",
            )
            if next_link is None:
                if _has_unsupported_next_control(link_soup):
                    raise BrowserFetchError(
                        "unsupported_pagination",
                        "Order history page uses a non-link pagination control that cannot be crawled safely.",
                        source_label=hist_doc.source_label,
                    ) from None
                break
            next_url = next_link

        assert first_doc is not None and first_soup is not None
        return first_doc, first_soup

    def fetch_order_pages(self, order_id: str) -> tuple[PageDocument, ...]:
        """Fetch order details, allowlisted printable invoice (if linked), and paginated transactions."""
        clean_oid = validate_amazon_order_id(order_id)
        session = self._new_session()

        detail_url = build_order_details_url(self._marketplace, clean_oid)
        linked_tx_url, _parsed = self._fetch_order_detail_and_invoice(
            session,
            order_id=clean_oid,
            detail_url=detail_url,
        )

        tx_url = linked_tx_url or build_transactions_url(self._marketplace)
        self._fetch_transactions_pages(session, tx_url)
        return tuple(session.docs)

    def fetch_list_pages(
        self,
        *,
        since: _dt.date | None = None,
        before: _dt.date | None = None,
    ) -> tuple[PageDocument, ...]:
        """Paginate order history (including `timeFilter=year-YYYY` expansion) and fetch matched details/tx."""
        since_val, before_val = _validate_date_window(since, before)
        if since_val is not None and before_val is not None and since_val == before_val:
            return ()

        session = self._new_session()
        matching_orders: list[tuple[str, str]] = []
        seen_order_ids: set[str] = set()
        total_history_pages = [0]

        first_doc, first_soup = self._crawl_history_stream(
            session,
            start_url=build_order_history_url(self._marketplace),
            since_val=since_val,
            before_val=before_val,
            matching_orders=matching_orders,
            seen_order_ids=seen_order_ids,
            total_pages_counter=total_history_pages,
        )

        # Inspect `<select name="timeFilter">` (present on live Amazon) so rolling views like
        # `months-3` never silently omit older orders within `[since, before)` or unfiltered `list`.
        selected_filter, available_years = _extract_time_filter_state(first_soup)
        if selected_filter is not None:
            sel_year_match = _YEAR_FILTER_RE.fullmatch(selected_filter)
            selected_year = int(sel_year_match.group(1)) if sel_year_match is not None else None
            is_rolling = (
                _MONTHS_FILTER_RE.fullmatch(selected_filter) is not None
                or _DAYS_FILTER_RE.fullmatch(selected_filter) is not None
            )

            need_year_expansion = False
            if is_rolling:
                need_year_expansion = not _rolling_filter_covers_window(
                    selected_filter,
                    observed_at=first_doc.observed_at,
                    since=since_val,
                    before=before_val,
                )
            elif selected_year is not None:
                need_year_expansion = True

            if need_year_expansion:
                target_years = [
                    yr
                    for yr in available_years
                    if yr != selected_year and _year_overlaps_window(yr, since=since_val, before=before_val)
                ]
                if is_rolling and not available_years:
                    raise BrowserFetchError(
                        "incomplete_history_window",
                        "Order history page is restricted to a rolling time window without selectable year filters.",
                        source_label=first_doc.source_label,
                    ) from None
                for yr in target_years:
                    self._crawl_history_stream(
                        session,
                        start_url=build_order_history_url(self._marketplace, time_filter=f"year-{yr}"),
                        since_val=since_val,
                        before_val=before_val,
                        matching_orders=matching_orders,
                        seen_order_ids=seen_order_ids,
                        total_pages_counter=total_history_pages,
                    )

        if matching_orders:
            tx_urls: list[str] = []
            default_tx_url = build_transactions_url(self._marketplace)
            for order_id, detail_url in matching_orders:
                linked_tx, _parsed_detail = self._fetch_order_detail_and_invoice(
                    session,
                    order_id=order_id,
                    detail_url=detail_url,
                )
                tx_candidate = linked_tx or default_tx_url
                if tx_candidate not in tx_urls:
                    tx_urls.append(tx_candidate)

            for tx_url in tx_urls:
                self._fetch_transactions_pages(session, tx_url)

        return tuple(session.docs)

    def fetch_pages(
        self,
        *,
        order_ids: Sequence[str] | None = None,
        since: _dt.date | None = None,
        before: _dt.date | None = None,
    ) -> tuple[PageDocument, ...]:
        """Fetch pages scoped by `order_ids` and/or `[since, before)`."""
        since_val, before_val = _validate_date_window(since, before)
        if since_val is not None and before_val is not None and since_val == before_val:
            return ()

        if order_ids is not None:
            if isinstance(order_ids, (str, bytes, bytearray)):
                raise BrowserFetchError(
                    "invalid_filter",
                    "order_ids must be a sequence of order ID strings, not a bare string.",
                ) from None
            deduped_ids: list[str] = []
            seen_oids: set[str] = set()
            for raw_oid in order_ids:
                clean_oid = validate_amazon_order_id(raw_oid)
                if clean_oid not in seen_oids:
                    seen_oids.add(clean_oid)
                    deduped_ids.append(clean_oid)
            if not deduped_ids:
                return ()
            if len(deduped_ids) > self._max_orders:
                raise BrowserFetchError(
                    "order_limit_exceeded",
                    f"Requested order count exceeded maximum supported limit of {self._max_orders} orders.",
                ) from None

            session = self._new_session()
            tx_urls: list[str] = []
            default_tx_url = build_transactions_url(self._marketplace)
            has_date_filter = since_val is not None or before_val is not None
            kept_docs: list[PageDocument] = []
            tx_start_idx_docs: list[PageDocument] = []

            for oid in deduped_ids:
                before_len = len(session.docs)
                linked_tx, parsed_detail = self._fetch_order_detail_and_invoice(
                    session,
                    order_id=oid,
                    detail_url=build_order_details_url(self._marketplace, oid),
                )
                order_docs = session.docs[before_len:]
                if has_date_filter:
                    matched_order_views = [o for o in parsed_detail.orders if o.order_id == oid]
                    placed = matched_order_views[0].placed if matched_order_views else None
                    if placed is None:
                        continue
                    if since_val is not None and placed < since_val:
                        continue
                    if before_val is not None and placed >= before_val:
                        continue
                kept_docs.extend(order_docs)
                tx_candidate = linked_tx or default_tx_url
                if tx_candidate not in tx_urls:
                    tx_urls.append(tx_candidate)

            if kept_docs:
                tx_before_len = len(session.docs)
                for tx_url in tx_urls:
                    self._fetch_transactions_pages(session, tx_url)
                tx_start_idx_docs = session.docs[tx_before_len:]
                return tuple(kept_docs + tx_start_idx_docs)
            return ()

        return self.fetch_list_pages(since=since_val, before=before_val)


__all__ = [
    "BrowserPageFetcher",
    "DEFAULT_MAX_HISTORY_PAGES",
    "DEFAULT_MAX_ORDERS",
]
