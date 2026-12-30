"""Local browser-backed `PageFetcher` (`BrowserPageFetcher`) over any `BrowserTransport`."""

from __future__ import annotations

from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field, replace
import datetime as _dt
import math
from pathlib import Path
import re
import time
from typing import Any, NoReturn
from urllib.parse import parse_qsl, urlsplit
import warnings

from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning, Tag, XMLParsedAsHTMLWarning

from amazon_orders.html.detectors import _is_hidden_element
from amazon_orders.html.errors import HtmlParseError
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
from .cooldown import (
    OBJECTION_ERROR_CODES,
    check_cooldown,
    utc_now,
    write_cooldown,
)
from .errors import BrowserFetchError
from .guards import check_fetched_page, check_objection, is_unrecognized_redirect, make_objection, redacted_page_address
from .transport import BrowserTransport, FetchedPage, ScrollingBrowserTransport, SignInBrowserTransport
from .urls import (
    AmazonLinkKind,
    DEFAULT_CDP_URL,
    DEFAULT_MARKETPLACE,
    build_order_details_url,
    build_order_history_url,
    build_transactions_url,
    extract_query_order_ids,
    is_digital_list_url,
    resolve_allowlisted_link,
    validate_amazon_order_id,
    validate_amazon_url,
    validate_marketplace,
)

DEFAULT_MAX_PAGES = 60
MAX_PAGES_CEILING = 200
MIN_PAGE_DELAY_SECONDS = 5.0
DEFAULT_PAGE_DELAY_SECONDS = 5.0
MAX_PAGE_DELAY_SECONDS = 3600.0

_WS_RE = re.compile(r"\s+")
_NEXT_EXPLICIT_TEXT_RE = re.compile(
    r"\A(?:next\s+page(?:\s*[→»>])?|"
    r"(?:load|show|see)\s+more(?:\s+(?:orders|transactions))?)\Z",
    re.IGNORECASE,
)
_NEXT_SHORT_TEXT_RE = re.compile(r"\Anext(?:\s*[→»>])?\Z", re.IGNORECASE)
_NEXT_WIDGET_NAME_RE = re.compile(r"nextpage(?:navigationevent)?|next_page", re.IGNORECASE)
_YEAR_FILTER_RE = re.compile(r"\Ayear-((?:19|20)\d{2})\Z", re.IGNORECASE | re.ASCII)
_MONTHS_FILTER_RE = re.compile(r"\Amonths-([1-9]\d{0,2})\Z", re.IGNORECASE | re.ASCII)
_DAYS_FILTER_RE = re.compile(r"\Alast([1-9]\d{0,2})\Z", re.IGNORECASE | re.ASCII)
_ROLLING_30_DAYS_RE = re.compile(r"\b(?:past|last)\s+30\s+days\b", re.IGNORECASE)
_ROLLING_3_MONTHS_RE = re.compile(r"\b(?:past|last)\s+3\s+months\b", re.IGNORECASE)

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


# The digital list, or one digital order, could not be read. Every other error still ends the run.
_UNREADABLE_PAGE_CODES: frozenset[str] = frozenset(
    {
        "empty_page",
        "incomplete_history_window",
        "malformed_html",
        "order_mismatch",
        "pagination_cycle",
        "unexpected_page_view",
        "unexpected_redirect",
        "unsupported_pagination",
    }
)


def _is_unreadable_page(exc: BrowserFetchError | HtmlParseError) -> bool:
    return isinstance(exc, HtmlParseError) or exc.code in _UNREADABLE_PAGE_CODES


@dataclass
class _ListCrawl:
    """Orders found by one `list` run, shared by the main list and the Digital Orders list."""

    digital: bool = False  # True while the Digital Orders list is being read
    # Order ID -> the address on its card, or None when no card had a usable link.
    matching_orders: dict[str, str | None] = field(default_factory=dict)
    digital_order_ids: set[str] = field(default_factory=set)
    read_doc_ids: set[int] = field(default_factory=set)


@dataclass(frozen=True)
class _NextPageOutcome:
    url: str | None
    unsupported: bool


@dataclass(frozen=True)
class _TimeFilterInfo:
    present: bool
    selected: str | None
    available_years: tuple[int, ...]
    rolling_text_filter: str | None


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


def _has_class_token(tag: Tag, tokens: frozenset[str]) -> bool:
    cls = tag.get("class")
    if isinstance(cls, list):
        return any(str(c).lower() in tokens for c in cls)
    if isinstance(cls, str):
        return any(c.lower() in tokens for c in cls.split())
    return False


def _is_visible_and_enabled(tag: Tag) -> bool:
    """Return True iff `tag` and all its ancestors are visible and not disabled."""
    disabled_classes = frozenset({"a-disabled", "disabled"})
    cur: Tag | None = tag
    while isinstance(cur, Tag):
        if _is_hidden_element(cur):
            return False
        if cur.has_attr("disabled") or str(cur.get("aria-disabled", "")).strip().lower() == "true":
            return False
        if _has_class_token(cur, disabled_classes):
            return False
        cur = cur.parent if isinstance(cur.parent, Tag) else None
    return True


def _is_inside_excluded_region(tag: Tag) -> bool:
    """Exclude carousels and dialogs from pagination button heuristics."""
    excluded_classes = frozenset({"a-carousel-container", "a-carousel"})
    cur: Tag | None = tag
    while isinstance(cur, Tag):
        role = str(cur.get("role", "")).strip().lower()
        if role in {"dialog", "alertdialog"} or _has_class_token(cur, excluded_classes):
            return True
        cur = cur.parent if isinstance(cur.parent, Tag) else None
    return False


def _is_inside_pagination_region(tag: Tag) -> bool:
    pag_classes = frozenset({"a-pagination", "pagination", "a-button", "a-button-inner"})
    cur: Tag | None = tag
    while isinstance(cur, Tag):
        if cur.name in {"nav", "form"} or _has_class_token(cur, pag_classes):
            return True
        comp = str(cur.get("data-component", "")).lower()
        if "pagination" in comp:
            return True
        cur = cur.parent if isinstance(cur.parent, Tag) else None
    return False


def _extract_printable_invoice_url(
    soup: BeautifulSoup,
    *,
    base_url: str,
    marketplace: str,
    order_id: str,
) -> str | None:
    """Find allowlisted same-marketplace printable-invoice link (including `.a-popover-preload`)."""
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


def _control_label(ctrl: Tag) -> str:
    if ctrl.name == "input":
        val = _norm_text(str(ctrl.get("value", "")))
        if val:
            return val
        aria = _norm_text(str(ctrl.get("aria-label", "")))
        if aria:
            return aria
        # Amazon payment widget wraps <input type="submit"> alongside <span class="a-button-text">
        parent = ctrl.parent if isinstance(ctrl.parent, Tag) else None
        if parent is not None:
            btn_text = parent.select_one(".a-button-text")
            if btn_text is not None:
                return _norm_text(btn_text.get_text(" ", strip=True))
        btn_wrap = ctrl.find_parent(class_=re.compile(r"\ba-button\b"))
        if isinstance(btn_wrap, Tag):
            btn_text = btn_wrap.select_one(".a-button-text")
            if btn_text is not None:
                return _norm_text(btn_text.get_text(" ", strip=True))
        return ""
    text = _norm_text(ctrl.get_text(" ", strip=True))
    if text:
        return text
    return _norm_text(str(ctrl.get("aria-label", "")))


def _find_next_page(
    soup: BeautifulSoup,
    *,
    base_url: str,
    marketplace: str,
    allowed_kind: AmazonLinkKind,
    expected_order_id: str | None = None,
) -> _NextPageOutcome:
    """Classify pagination continuation cleanly into allowlisted URL, unsupported control, or end."""
    candidate_anchors: list[Tag] = []
    candidate_anchors.extend(soup.select("a[rel~='next']"))
    candidate_anchors.extend(soup.select(".a-pagination li.a-last a"))
    candidate_anchors.extend(soup.select(".pagination a.next, a.next-page"))
    for anchor in soup.find_all("a"):
        if _is_inside_excluded_region(anchor):
            continue
        text = _norm_text(anchor.get_text(" ", strip=True))
        aria = _norm_text(str(anchor.get("aria-label", "")))
        if _NEXT_EXPLICIT_TEXT_RE.fullmatch(text) or (aria and _NEXT_EXPLICIT_TEXT_RE.fullmatch(aria)):
            candidate_anchors.append(anchor)
        elif (
            _NEXT_SHORT_TEXT_RE.fullmatch(text) or (aria and _NEXT_SHORT_TEXT_RE.fullmatch(aria))
        ) and _is_inside_pagination_region(anchor):
            candidate_anchors.append(anchor)

    seen_ids: set[int] = set()
    active_anchors: list[Tag] = []
    for anchor in candidate_anchors:
        if id(anchor) in seen_ids:
            continue
        seen_ids.add(id(anchor))
        if not _is_visible_and_enabled(anchor) or _is_inside_excluded_region(anchor):
            continue
        active_anchors.append(anchor)

    for anchor in active_anchors:
        href = str(anchor.get("href", ""))
        if not href:
            continue
        resolved = resolve_allowlisted_link(
            href,
            base_url=base_url,
            marketplace=marketplace,
            allowed_kinds=(allowed_kind,),
            expected_order_id=expected_order_id,
        )
        if resolved is not None:
            return _NextPageOutcome(url=resolved, unsupported=False)

    # An active visible continuation anchor existed, but none resolved to an allowlisted link.
    if active_anchors:
        return _NextPageOutcome(url=None, unsupported=True)

    # Check visible, enabled non-link pagination controls (Amazon widget submits, Load more, etc.)
    for li in soup.select(".a-pagination li.a-last"):
        if not _is_visible_and_enabled(li) or _is_inside_excluded_region(li):
            continue
        if li.find("a", href=True) is None:
            ctrl = li.find(["button", "input"])
            if isinstance(ctrl, Tag) and _is_visible_and_enabled(ctrl):
                return _NextPageOutcome(url=None, unsupported=True)

    for ctrl in soup.find_all(["button", "input"]):
        if not _is_visible_and_enabled(ctrl) or _is_inside_excluded_region(ctrl):
            continue
        if ctrl.name == "input":
            in_type = str(ctrl.get("type", "")).strip().lower()
            if in_type not in {"submit", "button"}:
                continue
            ctrl_name = str(ctrl.get("name", ""))
            if _NEXT_WIDGET_NAME_RE.search(ctrl_name):
                return _NextPageOutcome(url=None, unsupported=True)
        label = _control_label(ctrl)
        if not label:
            continue
        if _NEXT_EXPLICIT_TEXT_RE.fullmatch(label):
            return _NextPageOutcome(url=None, unsupported=True)
        if _NEXT_SHORT_TEXT_RE.fullmatch(label):
            if ctrl.name == "button" or _is_inside_pagination_region(ctrl):
                return _NextPageOutcome(url=None, unsupported=True)

    return _NextPageOutcome(url=None, unsupported=False)


def _inspect_time_filter(soup: BeautifulSoup) -> _TimeFilterInfo:
    """Inspect `<select name="timeFilter">` (or equivalent filter select / rolling text markers)."""
    select = soup.select_one("select[name='timeFilter'], select#time-filter, select#orderFilter")
    if select is None:
        for cand in soup.find_all("select"):
            opt_vals = [str(o.get("value", "")).strip() for o in cand.find_all("option")]
            if any(_YEAR_FILTER_RE.fullmatch(v) or _MONTHS_FILTER_RE.fullmatch(v) for v in opt_vals):
                select = cand
                break

    if select is not None:
        options = select.find_all("option")
        selected_val: str | None = None
        for opt in options:
            if opt.has_attr("selected"):
                selected_val = str(opt.get("value", "")).strip()
                break
        if selected_val is None and options:
            # Inspect the first option verbatim (an empty placeholder yields "" -> fail closed!)
            selected_val = str(options[0].get("value", "")).strip()

        years: list[int] = []
        for opt in options:
            raw_val = str(opt.get("value", "")).strip()
            m = _YEAR_FILTER_RE.fullmatch(raw_val)
            if m is not None:
                yr = int(m.group(1))
                if yr not in years:
                    years.append(yr)
        years.sort(reverse=True)
        return _TimeFilterInfo(
            present=True,
            selected=selected_val,
            available_years=tuple(years),
            rolling_text_filter=None,
        )

    # No <select> found: check visible text for rolling-window restriction markers
    visible_text = _norm_text(soup.get_text(" ", strip=True))
    rolling_text_filter: str | None = None
    if _ROLLING_30_DAYS_RE.search(visible_text) is not None:
        rolling_text_filter = "last30"
    elif _ROLLING_3_MONTHS_RE.search(visible_text) is not None:
        rolling_text_filter = "months-3"
    return _TimeFilterInfo(
        present=False,
        selected=None,
        available_years=(),
        rolling_text_filter=rolling_text_filter,
    )


def _rolling_filter_covers_window(
    selected_filter: str,
    *,
    observed_at: str,
    since: _dt.date | None,
) -> bool:
    """Return True iff a rolling `timeFilter` (`months-3`, `last30`) safely covers `since`."""
    if since is None:
        return False
    try:
        obs_date = _dt.date.fromisoformat(observed_at[:10])
    except ValueError:
        return False
    m_months = _MONTHS_FILTER_RE.fullmatch(selected_filter)
    if m_months is not None:
        months = int(m_months.group(1))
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


def _extract_url_time_filter(url: str) -> str | None:
    try:
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=False)
    except ValueError:
        return None
    for key, val in pairs:
        if key.lower() == "timefilter" and val.strip():
            return val.strip()
    return None


def _reaches_back(parsed: ParsedPage, since: _dt.date) -> bool:
    """Whether the transactions list goes back past `since`.

    Pending rows come first, dated or not, so only the last row tells, and only if it is not pending.
    """
    last = parsed.transactions[-1] if parsed.transactions else None
    return last is not None and last.status != "pending" and last.date is not None and last.date < since


def _is_general_list_url(url: str) -> bool:
    """Whether a transactions address asks for nothing more specific than the general list."""
    return all(key.lower() in {"ref", "ref_"} for key, _value in parse_qsl(urlsplit(url).query, keep_blank_values=True))


def _is_for_one_order(url: str, parsed: ParsedPage) -> bool:
    """Whether a transactions page is not the general list.

    At the general address, only the address counts: a short general list can name just one order.
    """
    return not _is_general_list_url(url) and bool(extract_query_order_ids(url) or parsed.payments_scoped_order_ids)


def _count_list_rows(html: str) -> int:
    """Count the links with an amount in the transactions widget, readable or not."""
    links = _parse_link_soup(html).select("#cpefront-mpo-widget a")
    return sum(1 for link in links if re.search(r"[$£€¥]\s*\d|\d[.,]\d\d(?!\d)", link.get_text()))


class _FetchSession:
    """Per-invocation in-memory fetch buffer with pacing, shared page budget, caching, and bounds."""

    def __init__(
        self,
        transport: BrowserTransport,
        *,
        marketplace: str,
        max_pages: int,
        max_html_bytes: int,
        max_total_bytes: int,
        wait_for_pacing: Callable[[], None],
        mark_load_ended: Callable[[], None],
        cooldown_path: Path | None,
        wall_clock: Callable[[], _dt.datetime],
        progress_callback: Callable[[int, int], None] | None,
        date_scoped: bool,
    ) -> None:
        self._transport = transport
        self._marketplace = marketplace
        self._max_pages = max_pages
        self._max_html_bytes = max_html_bytes
        self._max_total_bytes = max_total_bytes
        self._wait_for_pacing = wait_for_pacing
        self._mark_load_ended = mark_load_ended
        self._cooldown_path = cooldown_path
        self._wall_clock = wall_clock
        self._progress_callback = progress_callback
        self._date_scoped = date_scoped
        self._pages_loaded = 0
        self._pages_reported = 0
        self._total_bytes = 0
        self._counter = 0
        self._tx_stream_counter = 0
        self._cache: dict[str, tuple[PageDocument, str, ParsedPage]] = {}
        self.docs: list[PageDocument] = []
        self.transactions_incomplete = False  # a scrolled list ended before the start of the date range

    def next_tx_stream_id(self) -> int:
        self._tx_stream_counter += 1
        return self._tx_stream_counter

    def report_unreadable_page(self) -> None:
        """Report a loaded page that the run goes on without, so that the progress count has no gap."""
        if self._pages_reported < self._pages_loaded:
            self._report_progress()

    def _report_progress(self) -> None:
        self._pages_reported = self._pages_loaded
        if self._progress_callback is not None:
            self._progress_callback(self._pages_loaded, self._max_pages)

    def _page_limit_message(self) -> str:
        can_raise = self._max_pages < MAX_PAGES_CEILING
        raise_hint = f"raise --max-pages (up to {MAX_PAGES_CEILING})"
        if self._date_scoped:
            hint = "narrow the date range with --since and --before"
            if can_raise:
                hint += f" or {raise_hint}"
        else:
            hint = raise_hint if can_raise else "use saved HTML pages instead"
        return f"Browser fetch needs more than the run limit of {self._max_pages} pages; {hint}."

    def _handle_objection(
        self,
        exc: BrowserFetchError,
    ) -> NoReturn:
        """Persist the cooldown for an Amazon objection, then stop the run."""
        expires_str, written = write_cooldown(
            exc.code,
            cooldown_path=self._cooldown_path,
            wall_clock=self._wall_clock,
            retry_after=getattr(exc, "retry_after", None),
        )
        if written:
            msg = f"{exc.message} Browser fetching is in cooldown until {expires_str}."
        else:
            msg = (
                f"{exc.message} Warning: failed to write cooldown state file; "
                f"do not retry before {expires_str}."
            )
        raise BrowserFetchError(exc.code, msg, source_label=exc.source_label) from None

    def _open_for_sign_in(self, transport: SignInBrowserTransport) -> NoReturn:
        """Show the order list in the tool's own browser, so that the user can sign in there."""
        self._wait_for_pacing()
        try:
            transport.open_for_sign_in(
                build_order_history_url(self._marketplace), check_page=self._check_sign_in_window
            )
        except BrowserFetchError as exc:
            if exc.code in OBJECTION_ERROR_CODES:
                self._handle_objection(exc)
            message = "Amazon wants you to sign in, but the window for it could not be opened; run the command again."
        else:
            message = (
                "Amazon wants you to sign in. Chrome Beta stays open with your orders page, maybe behind other "
                "windows: click Chrome Beta in the Dock, sign in there, then run the command again."
            )
        raise BrowserFetchError("auth_required", message) from None

    def _check_sign_in_window(self, page: FetchedPage) -> None:
        """Check the page shown to the user like any other, except that it may ask for a sign-in."""
        try:
            self._check_loaded_page(page)
        except BrowserFetchError as exc:
            if exc.code != "auth_required":
                raise

    def _load_checked_page(
        self, canonical: str, *, scroll_since: _dt.date | None = None
    ) -> tuple[FetchedPage, int]:
        """Load one page and check it, first scrolling its transactions list back to `scroll_since`."""
        kept: list[FetchedPage] = []  # at most one
        try:
            if scroll_since is not None and isinstance(self._transport, ScrollingBrowserTransport):
                raw_page = self._transport.fetch_and_scroll(
                    canonical,
                    check_page=self._check_loaded_page,
                    should_scroll=self._scroll_decider(scroll_since, kept),
                )
                raw_page = kept[0] if kept else raw_page
            else:
                raw_page = self._transport.fetch_url(canonical)
        finally:
            self._mark_load_ended()
        self._pages_loaded += 1
        return raw_page, self._check_loaded_page(raw_page)

    def _scroll_decider(self, since: _dt.date, kept: list[FetchedPage]) -> Callable[[FetchedPage, bool], bool]:
        """Return `should_scroll` for the general transactions list (see `ScrollingBrowserTransport`).

        When it first agrees to a scroll, it counts the page, reports progress and waits for the usual delay.
        That page stays counted if the scroll turns out not to be needed after the delay. The last page is left
        to the caller to count. `kept` holds the page to use: the latest one, unless the list lost rows at the
        same address.
        """
        kept_rows = 0
        scrolled_rows = 0  # rows there were at the last scroll

        def _should_scroll(page: FetchedPage, waited: bool) -> bool:
            nonlocal kept_rows, scrolled_rows
            self._mark_load_ended()
            row_count = _count_list_rows(page.html)
            if kept and row_count < kept_rows and page.url.split("#")[0] == kept[0].url.split("#")[0]:
                return False
            kept[:] = [page]
            kept_rows = row_count
            try:
                final_url = validate_amazon_url(
                    page.url, marketplace=self._marketplace, allowed_kinds=("related_transactions",)
                )
                parsed = parse_page(PageDocument(html=page.html, observed_at=page.observed_at))
            except (BrowserFetchError, HtmlParseError):
                return False  # `fetch` reports it
            next_page = _find_next_page(
                _parse_link_soup(page.html),
                base_url=final_url,
                marketplace=self._marketplace,
                allowed_kind="related_transactions",
            )
            if (
                not parsed.transactions
                or _is_for_one_order(final_url, parsed)
                or next_page.url is not None
                or next_page.unsupported
            ):
                return False  # not the general list, or one with ordinary pages
            self.transactions_incomplete = not _reaches_back(parsed, since)
            if (
                not self.transactions_incomplete
                or parsed.transactions[-1].date is None
                or row_count <= scrolled_rows
                or (not waited and self._pages_loaded + 1 >= self._max_pages)
            ):
                return False
            if waited:
                scrolled_rows = row_count
                return True
            self._pages_loaded += 1
            self._report_progress()
            self._wait_for_pacing()
            return True

        return _should_scroll

    def _check_loaded_page(self, raw_page: FetchedPage) -> int:
        """Check a page and return its size, reporting objections ahead of size, host, and auth errors."""
        if not isinstance(raw_page, FetchedPage):
            raise BrowserFetchError(
                "invalid_fetched_page",
                "Browser transport returned a non-FetchedPage object.",
            ) from None

        html_bytes = len(raw_page.html.encode("utf-8", errors="strict"))
        load_error: BrowserFetchError | None = None
        if html_bytes > self._max_html_bytes:
            load_error = BrowserFetchError(
                "page_too_large",
                f"Fetched HTML page exceeds maximum supported size of {self._max_html_bytes} bytes.",
            )
        elif self._total_bytes + html_bytes > self._max_total_bytes:
            load_error = BrowserFetchError(
                "total_size_exceeded",
                f"Total fetched HTML size exceeds maximum supported aggregate limit of {self._max_total_bytes} bytes.",
            )
        if load_error is not None:
            check_objection(raw_page, max_html_chars=self._max_html_bytes)
        else:
            try:
                check_fetched_page(raw_page, marketplace=self._marketplace)
            except BrowserFetchError as exc:
                if exc.code != "empty_page":
                    raise
                load_error = exc
        # An unknown page may be a human check, even if it is empty or too large to keep.
        if is_unrecognized_redirect(
            raw_page.url,
            raw_page.html,
            marketplace=self._marketplace,
            max_html_chars=self._max_html_bytes,
        ):
            raise make_objection(
                "unrecognized_redirect", raw_page.retry_after, page_address=redacted_page_address(raw_page.url)
            )
        if load_error is not None:
            raise load_error from None
        return html_bytes

    def fetch(
        self,
        url: str,
        *,
        allowed_kinds: Collection[AmazonLinkKind],
        expected_order_id: str | None = None,
        label_override: str | None = None,
        scroll_since: _dt.date | None = None,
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
            if scroll_since is not None:  # another address led to this list earlier, without scrolling it
                self.transactions_incomplete = not _reaches_back(parsed, scroll_since)
            self._validate_parsed_match(
                parsed,
                final_url=final_url,
                expected_views=expected_views,
                expected_order_id=expected_order_id,
                source_label=doc.source_label,
            )
            return cached

        # Enforce the single shared run page budget BEFORE sleeping or loading the next page.
        # A run that needs exactly `max_pages` pages succeeds; only needing one more fails.
        if self._pages_loaded >= self._max_pages:
            raise BrowserFetchError("page_limit_exceeded", self._page_limit_message()) from None

        # Enforce sequential fixed pacing between end of previous page load and start of next.
        self._wait_for_pacing()

        # Single decision point for Amazon's objections, whether the transport raised one or the
        # returned page shows one: write the cooldown before any other error can end the run.
        try:
            raw_page, html_bytes = self._load_checked_page(canonical, scroll_since=scroll_since)
        except BrowserFetchError as exc:
            if exc.code in OBJECTION_ERROR_CODES:
                self._handle_objection(exc)
            if exc.code == "auth_required" and isinstance(self._transport, SignInBrowserTransport):
                self._open_for_sign_in(self._transport)
            raise

        # Enforce that the post-redirect final URL STILL belongs to `allowed_kinds`. Only another
        # recognized order page gets here, so this redirect starts no cooldown.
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
        if existing_final is not None and scroll_since is None:  # a scrolled copy can have more rows
            doc, _, parsed = existing_final
            self._validate_parsed_match(
                parsed,
                final_url=final_canonical,
                expected_views=expected_views,
                expected_order_id=expected_order_id,
                source_label=doc.source_label,
            )
            self._cache[canonical] = existing_final
            self._report_progress()
            return existing_final

        label = label_override if label_override is not None else f"browser-{self._counter + 1:03d}"
        doc = PageDocument(
            html=raw_page.html,
            observed_at=raw_page.observed_at,
            view_hint=None,
            source_label=label,
        )

        # Validate parsed view and expected order identity/scope BEFORE accepting/caching
        parsed = parse_page(doc)
        self._validate_parsed_match(
            parsed,
            final_url=final_canonical,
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
        self._report_progress()
        return entry

    @staticmethod
    def _validate_parsed_match(
        parsed: ParsedPage,
        *,
        final_url: str,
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
        if expected_order_id is None:
            return
        if parsed.view == "related_transactions":
            url_oids = extract_query_order_ids(final_url)
            if url_oids and not all(oid == expected_order_id for oid in url_oids):
                raise BrowserFetchError(
                    "order_mismatch",
                    "Fetched related transactions page redirected to a different order ID.",
                    source_label=source_label,
                ) from None
            if parsed.payments_scoped_order_ids and expected_order_id not in parsed.payments_scoped_order_ids:
                raise BrowserFetchError(
                    "order_mismatch",
                    "Fetched related transactions page was scoped to a different order ID.",
                    source_label=source_label,
                ) from None
            return
        if not any(order.order_id == expected_order_id for order in parsed.orders):
            raise BrowserFetchError(
                "order_mismatch",
                "Fetched Amazon order page did not match the requested order ID.",
                source_label=source_label,
            ) from None


class BrowserPageFetcher:
    """Local browser-backed `PageFetcher` conforming to `amazon_orders.sources.PageFetcher`.

    - Connects strictly to the owner's local browser via a `BrowserTransport` (default: loopback
      `CdpBrowserTransport`) without ever exporting cookies, passwords, MFA codes, or tokens.
    - Enforces strictly sequential page loads with a fixed minimum 5-second delay between loads,
      a single shared page budget per run (default 60, ceiling 200), and a persistent 24-hour
      (or `Retry-After`) cooldown after HTTP 429, HTTP 503, or CAPTCHA/human-verification stops.
    - Keeps all fetched HTML strictly in memory as `PageDocument`s (never writes raw HTML to disk).
    - Fails closed on off-marketplace redirects, sign-in/MFA gates, CAPTCHA challenges,
      mismatched views/orders, unsupported pagination, pagination cycles, and page/byte caps.
    """

    def __init__(
        self,
        transport: BrowserTransport | None = None,
        *,
        cdp_url: str | None = None,
        marketplace: str = DEFAULT_MARKETPLACE,
        max_pages: int = DEFAULT_MAX_PAGES,
        page_delay_seconds: float = DEFAULT_PAGE_DELAY_SECONDS,
        max_html_bytes: int = DEFAULT_MAX_HTML_BYTES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_HTML_BYTES,
        connect_timeout_seconds: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        navigation_timeout_seconds: float = DEFAULT_NAVIGATION_TIMEOUT_SECONDS,
        cooldown_path: Path | None = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], _dt.datetime] = utc_now,
        sleeper: Callable[[float], None] = time.sleep,
        progress_callback: Callable[[int, int], None] | None = None,
        warning_callback: Callable[[str, str], None] | None = None,
    ) -> None:
        if transport is not None and cdp_url is not None:
            raise BrowserFetchError(
                "invalid_config",
                "Cannot supply both transport and cdp_url to BrowserPageFetcher.",
            ) from None

        self._marketplace = validate_marketplace(marketplace)

        if (
            isinstance(max_pages, bool)
            or not isinstance(max_pages, int)
            or max_pages < 1
            or max_pages > MAX_PAGES_CEILING
        ):
            raise BrowserFetchError(
                "invalid_config",
                f"max_pages must be an integer between 1 and {MAX_PAGES_CEILING}.",
            ) from None

        if isinstance(page_delay_seconds, bool) or not isinstance(page_delay_seconds, (int, float)):
            raise BrowserFetchError(
                "invalid_config",
                f"page_delay_seconds must be a number between {MIN_PAGE_DELAY_SECONDS:g} and {MAX_PAGE_DELAY_SECONDS:g}.",
            ) from None
        delay_val = float(page_delay_seconds)
        if not math.isfinite(delay_val) or delay_val < MIN_PAGE_DELAY_SECONDS or delay_val > MAX_PAGE_DELAY_SECONDS:
            raise BrowserFetchError(
                "invalid_config",
                f"page_delay_seconds must be between {MIN_PAGE_DELAY_SECONDS:g} and {MAX_PAGE_DELAY_SECONDS:g} seconds.",
            ) from None

        for cfg_name, cfg_val in (
            ("max_html_bytes", max_html_bytes),
            ("max_total_bytes", max_total_bytes),
        ):
            if isinstance(cfg_val, bool) or not isinstance(cfg_val, int) or cfg_val < 1:
                raise BrowserFetchError(
                    "invalid_config",
                    f"{cfg_name} must be a positive integer.",
                ) from None

        if cooldown_path is not None:
            if not isinstance(cooldown_path, Path) or "\x00" in str(cooldown_path):
                raise BrowserFetchError(
                    "invalid_config",
                    "cooldown_path must be a valid pathlib.Path.",
                ) from None

        for fn_name, fn_val in (
            ("monotonic_clock", monotonic_clock),
            ("wall_clock", wall_clock),
            ("sleeper", sleeper),
        ):
            if not callable(fn_val):
                raise BrowserFetchError(
                    "invalid_config",
                    f"{fn_name} must be callable.",
                ) from None

        if progress_callback is not None and not callable(progress_callback):
            raise BrowserFetchError(
                "invalid_config",
                "progress_callback must be callable.",
            ) from None
        if warning_callback is not None and not callable(warning_callback):
            raise BrowserFetchError(
                "invalid_config",
                "warning_callback must be callable.",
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
        self._page_delay_seconds = delay_val
        self._max_html_bytes = max_html_bytes
        self._max_total_bytes = max_total_bytes
        self._cooldown_path = cooldown_path
        self._monotonic_clock = monotonic_clock
        self._wall_clock = wall_clock
        self._sleeper = sleeper
        self._progress_callback = progress_callback
        self._warning_callback = warning_callback
        self._last_load_end: float | None = None
        self._closed = False

    def __repr__(self) -> str:
        return (
            f"BrowserPageFetcher(marketplace={self._marketplace!r}, "
            f"max_pages={self._max_pages!r}, page_delay_seconds={self._page_delay_seconds!r})"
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

    def _wait_for_pacing(self) -> None:
        if self._last_load_end is None:
            return
        elapsed = max(0.0, float(self._monotonic_clock()) - self._last_load_end)
        remaining = self._page_delay_seconds - elapsed
        if remaining > 0.0:
            self._sleeper(remaining)

    def _mark_load_ended(self) -> None:
        self._last_load_end = float(self._monotonic_clock())

    def _ensure_ready(self) -> None:
        if self._closed:
            raise BrowserFetchError(
                "transport_closed",
                "BrowserPageFetcher has already been closed.",
            ) from None
        check_cooldown(self._cooldown_path, wall_clock=self._wall_clock)

    def _new_session(self, *, date_scoped: bool = True) -> _FetchSession:
        self._ensure_ready()
        return _FetchSession(
            self._transport,
            marketplace=self._marketplace,
            max_pages=self._max_pages,
            max_html_bytes=self._max_html_bytes,
            max_total_bytes=self._max_total_bytes,
            wait_for_pacing=self._wait_for_pacing,
            mark_load_ended=self._mark_load_ended,
            cooldown_path=self._cooldown_path,
            wall_clock=self._wall_clock,
            progress_callback=self._progress_callback,
            date_scoped=date_scoped,
        )

    def _fetch_order_detail_and_invoice(
        self,
        session: _FetchSession,
        *,
        order_id: str,
        detail_url: str,
        open_invoice: bool = True,
    ) -> tuple[str | None, ParsedPage, ParsedPage | None]:
        """Fetch order details + optional allowlisted printable invoice; return (linked_tx, detail, invoice)."""
        detail_doc, final_detail_url, parsed_detail = session.fetch(
            detail_url,
            allowed_kinds=("order_details",),
            expected_order_id=order_id,
        )
        link_soup = _parse_link_soup(detail_doc.html)
        invoice_url = (
            _extract_printable_invoice_url(
                link_soup,
                base_url=final_detail_url,
                marketplace=self._marketplace,
                order_id=order_id,
            )
            if open_invoice
            else None
        )
        parsed_invoice: ParsedPage | None = None
        if invoice_url is not None:
            _inv_doc, _inv_url, parsed_invoice = session.fetch(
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
        return linked_tx, parsed_detail, parsed_invoice

    def _fetch_transactions_pages(
        self,
        session: _FetchSession,
        initial_url: str,
        *,
        expected_order_id: str | None = None,
        since: _dt.date | None = None,
        scroll: bool = False,
    ) -> bool:
        """Paginate allowlisted `related_transactions` pages, preserving split twin debits.

        With `since`, the general list is only read back to that date. With `scroll`, a list that loads older
        rows as it scrolls is first scrolled back to it. Returns whether the general list needs no other load.
        """
        is_general = False
        stream_id = session.next_tx_stream_id()
        visited: set[str] = set()
        next_url: str | None = initial_url
        pages_fetched = 0

        # If the initial URL is explicitly order-scoped, propagate that scope throughout pagination.
        scoped_oid = expected_order_id
        if scoped_oid is None:
            init_oids = extract_query_order_ids(initial_url)
            if len(init_oids) == 1:
                scoped_oid = init_oids[0]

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

            visited.add(canonical)
            page_label = f"browser-tx{stream_id}-p{pages_fetched + 1:03d}"
            tx_doc, final_tx_url, parsed_tx = session.fetch(
                canonical,
                allowed_kinds=("related_transactions",),
                expected_order_id=scoped_oid,
                label_override=page_label,
                scroll_since=since if scroll and pages_fetched == 0 else None,
            )
            visited.add(final_tx_url)
            if pages_fetched == 0:
                # Amazon may add something to the general address. After an order's link, that proves nothing.
                is_general = _is_general_list_url(final_tx_url) or (
                    scroll and not _is_for_one_order(final_tx_url, parsed_tx)
                )
            pages_fetched += 1
            if is_general and since is not None and _reaches_back(parsed_tx, since):
                return True  # later pages are older still

            link_soup = _parse_link_soup(tx_doc.html)
            outcome = _find_next_page(
                link_soup,
                base_url=final_tx_url,
                marketplace=self._marketplace,
                allowed_kind="related_transactions",
                expected_order_id=scoped_oid,
            )
            if outcome.unsupported:
                raise BrowserFetchError(
                    "unsupported_pagination",
                    "Related transactions page uses a pagination control that cannot be crawled safely.",
                    source_label=tx_doc.source_label,
                ) from None
            next_url = outcome.url
            if next_url is not None and scroll:
                session.transactions_incomplete = False  # the next pages supply the older rows
        return is_general and (scroll or pages_fetched > 1)

    def _fetch_list_page(
        self,
        session: _FetchSession,
        url: str,
        *,
        crawl: _ListCrawl,
    ) -> tuple[PageDocument, str, ParsedPage, BeautifulSoup]:
        """Fetch one order-list page, never leaving the Digital Orders list while reading it."""
        if not crawl.digital or is_digital_list_url(url):
            doc, final_url, parsed = session.fetch(url, allowed_kinds=("order_history",))
            if not crawl.digital or is_digital_list_url(final_url):
                return doc, final_url, parsed, _parse_link_soup(doc.html)
        raise BrowserFetchError(
            "unexpected_redirect",
            "Amazon left the Digital Orders list.",
        ) from None

    def _record_history_page_orders(
        self,
        *,
        crawl: _ListCrawl,
        doc: PageDocument,
        parsed: ParsedPage,
        link_soup: BeautifulSoup,
        final_hist_url: str,
        since_val: _dt.date | None,
        before_val: _dt.date | None,
    ) -> list[_dt.date]:
        crawl.read_doc_ids.add(id(doc))
        card_detail_urls = _extract_card_order_detail_urls(
            link_soup,
            base_url=final_hist_url,
            marketplace=self._marketplace,
        )
        page_dates: list[_dt.date] = []
        for order_view in parsed.orders:
            order_id = order_view.order_id
            if crawl.digital or order_id.startswith("D"):
                # Even a card outside the range can supply the link that a digital order needs.
                crawl.digital_order_ids.add(order_id)
                if order_id in crawl.matching_orders and crawl.matching_orders[order_id] is None:
                    crawl.matching_orders[order_id] = card_detail_urls.get(order_id)
            placed = order_view.placed
            if placed is not None:
                page_dates.append(placed)
                if since_val is not None and placed < since_val:
                    continue
                if before_val is not None and placed >= before_val:
                    continue
            # Keep undated cards (`placed is None`) as candidates so their details page
            # can supply the authoritative placement date before query-layer filtering.
            if order_id not in crawl.matching_orders:
                crawl.matching_orders[order_id] = card_detail_urls.get(order_id)
        return page_dates

    def _crawl_history_stream(
        self,
        session: _FetchSession,
        *,
        start_url: str,
        crawl: _ListCrawl,
        since_val: _dt.date | None,
        before_val: _dt.date | None,
        expected_time_filter: str | None = None,
        disallowed_redirect_url: str | None = None,
        initial_page: tuple[PageDocument, str, ParsedPage, BeautifulSoup] | None = None,
    ) -> None:
        """Crawl one order-history sequence, failing closed on cycles, caps, and ignored filters."""
        visited_in_stream: set[str] = set()
        next_url: str | None = start_url
        saw_strict_descending = False
        saw_ascending = False
        prev_page_min_date: _dt.date | None = None
        is_first_page = True

        while next_url is not None:
            if is_first_page and initial_page is not None:
                hist_doc, final_hist_url, parsed, link_soup = initial_page
                visited_in_stream.add(validate_amazon_url(start_url, marketplace=self._marketplace, allowed_kinds=("order_history",)))
                visited_in_stream.add(final_hist_url)
            else:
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

                next_tf = _extract_url_time_filter(canonical)
                if (
                    crawl.digital
                    and expected_time_filter is not None
                    and next_tf is not None
                    and next_tf.lower() != expected_time_filter.lower()
                ):
                    raise BrowserFetchError(
                        "incomplete_history_window",
                        "The next Digital Orders page is for a different time range.",
                    ) from None

                visited_in_stream.add(canonical)
                hist_doc, final_hist_url, parsed, link_soup = self._fetch_list_page(
                    session, canonical, crawl=crawl
                )
                visited_in_stream.add(final_hist_url)

            if expected_time_filter is not None:
                # Verify EVERY page in an expanded `timeFilter=year-YYYY` stream honored the
                # requested year and did not redirect back to a rolling view or different filter.
                if disallowed_redirect_url is not None and final_hist_url == disallowed_redirect_url:
                    raise BrowserFetchError(
                        "incomplete_history_window",
                        "Order history year filter redirected back to the default rolling view.",
                        source_label=hist_doc.source_label,
                    ) from None
                url_tf = _extract_url_time_filter(final_hist_url)
                if url_tf is not None and url_tf.lower() != expected_time_filter.lower():
                    raise BrowserFetchError(
                        "incomplete_history_window",
                        "Order history redirected to a different timeFilter than requested.",
                        source_label=hist_doc.source_label,
                    ) from None
                tf_state = _inspect_time_filter(link_soup)
                if tf_state.rolling_text_filter not in (None, expected_time_filter):
                    raise BrowserFetchError(
                        "incomplete_history_window",
                        "Order history year page fell back to a rolling time window.",
                        source_label=hist_doc.source_label,
                    ) from None
                if tf_state.present and (
                    tf_state.selected is None
                    or tf_state.selected.lower() != expected_time_filter.lower()
                ):
                    raise BrowserFetchError(
                        "incomplete_history_window",
                        "Order history page did not activate the requested year timeFilter.",
                        source_label=hist_doc.source_label,
                    ) from None
                if (
                    crawl.digital
                    and _YEAR_FILTER_RE.fullmatch(expected_time_filter) is not None
                    and url_tf is None
                    and not tf_state.present
                ):
                    raise BrowserFetchError(
                        "incomplete_history_window",
                        "Nothing on the Digital Orders page confirms the requested year.",
                        source_label=hist_doc.source_label,
                    ) from None

            is_first_page = False

            page_dates = self._record_history_page_orders(
                crawl=crawl,
                doc=hist_doc,
                parsed=parsed,
                link_soup=link_soup,
                final_hist_url=final_hist_url,
                since_val=since_val,
                before_val=before_val,
            )

            # Update ordering evidence across the stream (never assume descending from a singleton page!)
            if any(page_dates[i] < page_dates[i + 1] for i in range(len(page_dates) - 1)):
                saw_ascending = True
            if prev_page_min_date is not None and page_dates and max(page_dates) > prev_page_min_date:
                saw_ascending = True
            if not saw_ascending and page_dates:
                if (len(page_dates) >= 2 and page_dates[0] > page_dates[-1]) or (
                    prev_page_min_date is not None and prev_page_min_date > max(page_dates)
                ):
                    saw_strict_descending = True

            # Early stop only when descending order is positively established, every order on this
            # page has a parseable date, and the page's oldest date is strictly earlier than `since`.
            if (
                since_val is not None
                and not saw_ascending
                and saw_strict_descending
                and page_dates
                and len(page_dates) == len(parsed.orders)
                and min(page_dates) < since_val
            ):
                break

            if page_dates:
                prev_page_min_date = min(page_dates)

            outcome = _find_next_page(
                link_soup,
                base_url=final_hist_url,
                marketplace=self._marketplace,
                allowed_kind="order_history",
            )
            if outcome.unsupported:
                raise BrowserFetchError(
                    "unsupported_pagination",
                    "Order history page uses a pagination control that cannot be crawled safely.",
                    source_label=hist_doc.source_label,
                ) from None
            next_url = outcome.url

    def fetch_order_pages(self, order_id: str) -> tuple[PageDocument, ...]:
        """Fetch order details, allowlisted printable invoice (if linked), and paginated transactions."""
        clean_oid = validate_amazon_order_id(order_id)
        session = self._new_session(date_scoped=False)

        detail_url = build_order_details_url(self._marketplace, clean_oid)
        linked_tx_url, _parsed_det, _parsed_inv = self._fetch_order_detail_and_invoice(
            session,
            order_id=clean_oid,
            detail_url=detail_url,
        )

        tx_url = linked_tx_url or build_transactions_url(self._marketplace)
        scoped_oid = clean_oid if linked_tx_url is not None and clean_oid in extract_query_order_ids(linked_tx_url) else None
        self._fetch_transactions_pages(session, tx_url, expected_order_id=scoped_oid)
        return tuple(session.docs)

    def _crawl_order_list(
        self,
        session: _FetchSession,
        *,
        crawl: _ListCrawl,
        since_val: _dt.date | None,
        before_val: _dt.date | None,
    ) -> None:
        """Read the main order list, or the Digital Orders list, for `[since, before)`."""
        # Fetch page 1 of default order history first so we inspect `timeFilter` BEFORE spending
        # pagination budget crawling pages 2..N of a rolling 3-month view.
        start_url = build_order_history_url(self._marketplace, digital=crawl.digital)
        first_doc, final_first_url, first_parsed, first_soup = self._fetch_list_page(
            session, start_url, crawl=crawl
        )
        tf = _inspect_time_filter(first_soup)

        if tf.rolling_text_filter is not None:
            if not _rolling_filter_covers_window(
                tf.rolling_text_filter,
                observed_at=first_doc.observed_at,
                since=since_val,
            ):
                raise BrowserFetchError(
                    "incomplete_history_window",
                    "Order history page appears restricted to a rolling time window without selectable year filters.",
                    source_label=first_doc.source_label,
                ) from None

        if tf.present:
            selected = tf.selected or ""
            sel_year_match = _YEAR_FILTER_RE.fullmatch(selected)
            selected_year = int(sel_year_match.group(1)) if sel_year_match is not None else None
            is_rolling = (
                _MONTHS_FILTER_RE.fullmatch(selected) is not None
                or _DAYS_FILTER_RE.fullmatch(selected) is not None
            )
            if selected_year is None and not is_rolling:
                raise BrowserFetchError(
                    "incomplete_history_window",
                    "Order history page has a missing or unrecognized timeFilter selection.",
                    source_label=first_doc.source_label,
                ) from None

            if is_rolling and not _rolling_filter_covers_window(
                selected,
                observed_at=first_doc.observed_at,
                since=since_val,
            ):
                if not tf.available_years:
                    raise BrowserFetchError(
                        "incomplete_history_window",
                        "Order history page is restricted to a rolling time window without selectable year filters.",
                        source_label=first_doc.source_label,
                    ) from None
                # Record page 1 matches (deduplicated by order ID), skip paginating rolling
                # pages 2..N, and crawl each overlapping `year-YYYY` stream directly!
                self._record_history_page_orders(
                    crawl=crawl,
                    doc=first_doc,
                    parsed=first_parsed,
                    link_soup=first_soup,
                    final_hist_url=final_first_url,
                    since_val=since_val,
                    before_val=before_val,
                )
                target_years = [
                    yr
                    for yr in tf.available_years
                    if _year_overlaps_window(yr, since=since_val, before=before_val)
                ]
                for yr in target_years:
                    year_filter = f"year-{yr}"
                    self._crawl_history_stream(
                        session,
                        crawl=crawl,
                        start_url=build_order_history_url(self._marketplace, time_filter=year_filter, digital=crawl.digital),
                        since_val=since_val,
                        before_val=before_val,
                        expected_time_filter=year_filter,
                        disallowed_redirect_url=final_first_url,
                    )
            else:
                # Rolling window covers [since, before) OR a specific year-YYYY is selected
                if crawl.digital and selected_year is not None and not _year_overlaps_window(
                    selected_year, since=since_val, before=before_val
                ):
                    # Only undated cards can match here, so the rest of this year is not worth loading.
                    self._record_history_page_orders(
                        crawl=crawl,
                        doc=first_doc,
                        parsed=first_parsed,
                        link_soup=first_soup,
                        final_hist_url=final_first_url,
                        since_val=since_val,
                        before_val=before_val,
                    )
                else:
                    self._crawl_history_stream(
                        session,
                        crawl=crawl,
                        start_url=start_url,
                        since_val=since_val,
                        before_val=before_val,
                        expected_time_filter=selected if crawl.digital else None,
                        initial_page=(first_doc, final_first_url, first_parsed, first_soup),
                    )
                if selected_year is not None:
                    target_years = [
                        yr
                        for yr in tf.available_years
                        if yr != selected_year and _year_overlaps_window(yr, since=since_val, before=before_val)
                    ]
                    for yr in target_years:
                        year_filter = f"year-{yr}"
                        self._crawl_history_stream(
                            session,
                            crawl=crawl,
                            start_url=build_order_history_url(self._marketplace, time_filter=year_filter, digital=crawl.digital),
                            since_val=since_val,
                            before_val=before_val,
                            expected_time_filter=year_filter,
                            disallowed_redirect_url=final_first_url,
                        )
        else:
            # No timeFilter select present: paginate the default order history stream normally.
            self._crawl_history_stream(
                session,
                crawl=crawl,
                start_url=start_url,
                since_val=since_val,
                before_val=before_val,
                initial_page=(first_doc, final_first_url, first_parsed, first_soup),
            )
            if crawl.digital and first_parsed.orders:
                raise BrowserFetchError(
                    "incomplete_history_window",
                    "Digital Orders page has no time menu, so it may not show every order.",
                    source_label=first_doc.source_label,
                ) from None

    def fetch_list_pages(
        self,
        *,
        since: _dt.date | None = None,
        before: _dt.date | None = None,
    ) -> tuple[PageDocument, ...]:
        """Read the main and Digital Orders lists, then fetch each matching order and its transactions.

        With `since`, the general transactions list is always read too, scrolled back to that date.
        """
        since_val, before_val = _validate_date_window(since, before)
        self._ensure_ready()
        if since_val is not None and before_val is not None and since_val == before_val:
            return ()

        session = self._new_session()
        crawl = _ListCrawl()
        self._crawl_order_list(session, crawl=crawl, since_val=since_val, before_val=before_val)

        crawl.digital = True
        main_doc_count = len(session.docs)
        digital_list_incomplete = False
        try:
            self._crawl_order_list(session, crawl=crawl, since_val=since_val, before_val=before_val)
        except (BrowserFetchError, HtmlParseError) as exc:
            if not _is_unreadable_page(exc):
                raise
            digital_list_incomplete = True
            session.report_unreadable_page()
            # Keep only the pages that passed every check. The others may list unrelated orders.
            session.docs[main_doc_count:] = [
                doc for doc in session.docs[main_doc_count:] if id(doc) in crawl.read_doc_ids
            ]
        list_doc_count = len(session.docs)

        skipped_order_ids: set[str] = set()
        tx_requests: list[tuple[str, str | None]] = []
        seen_tx_urls: set[str] = set()
        default_tx_url = build_transactions_url(self._marketplace)
        for order_id, detail_url in crawl.matching_orders.items():
            if detail_url is None:
                if order_id in crawl.digital_order_ids:
                    # A built address would be a guess here, and a wrong guess can start a cooldown.
                    skipped_order_ids.add(order_id)
                    continue
                detail_url = build_order_details_url(self._marketplace, order_id)
            doc_count = len(session.docs)
            try:
                linked_tx, _parsed_det, _parsed_inv = self._fetch_order_detail_and_invoice(
                    session,
                    order_id=order_id,
                    detail_url=detail_url,
                    # A digital order's own page has every amount, and its invoice link may lead anywhere.
                    open_invoice=order_id not in crawl.digital_order_ids,
                )
            except (BrowserFetchError, HtmlParseError) as exc:
                if order_id not in crawl.digital_order_ids or not _is_unreadable_page(exc):
                    raise
                session.report_unreadable_page()
                del session.docs[doc_count:]
                skipped_order_ids.add(order_id)
                continue
            tx_candidate = linked_tx or default_tx_url
            if tx_candidate not in seen_tx_urls:
                seen_tx_urls.add(tx_candidate)
                scoped_oid = (
                    order_id
                    if linked_tx is not None and order_id in extract_query_order_ids(linked_tx)
                    else None
                )
                tx_requests.append((tx_candidate, scoped_oid))

        general_tx_urls: list[str] = []
        if since_val is not None:
            # The general list also has charges dated in the range whose order is older, so it is always read:
            # once, and last, so that scrolling it never uses up a page that something else needs.
            # The default address is there in case an order's link leads elsewhere.
            general_tx_urls = [*(url for url, _ in tx_requests if _is_general_list_url(url)), default_tx_url]
            tx_requests = [req for req in tx_requests if not _is_general_list_url(req[0])]
        general_list_read = False
        for tx_url, scoped_oid in tx_requests:
            if self._fetch_transactions_pages(session, tx_url, expected_order_id=scoped_oid, since=since_val):
                general_list_read = True
        for tx_url in general_tx_urls:
            if not general_list_read:
                session.transactions_incomplete = False
                general_list_read = self._fetch_transactions_pages(session, tx_url, since=since_val, scroll=True)
        if since_val is not None and not general_list_read:
            session.transactions_incomplete = True

        if skipped_order_ids:
            # Otherwise the list card alone would still produce a record.
            session.docs[:list_doc_count] = [
                replace(doc, skipped_order_ids=frozenset(skipped_order_ids))
                for doc in session.docs[:list_doc_count]
            ]
        if self._warning_callback is not None:
            if digital_list_incomplete:
                self._warning_callback(
                    "digital_orders_incomplete",
                    "the Digital Orders list could not be fully read; digital orders may be missing.",
                )
            if skipped_order_ids:
                self._warning_callback(
                    "digital_orders_skipped",
                    f"{len(skipped_order_ids)} digital order(s) were left out because their list entry has no "
                    "usable link or their page could not be read.",
                )
            if session.transactions_incomplete:
                self._warning_callback(
                    "transactions_incomplete",
                    "the transactions list did not load back to the start of the date range; "
                    "older charges may be missing.",
                )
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
            self._ensure_ready()
            if (since_val is not None and before_val is not None and since_val == before_val) or not deduped_ids:
                return ()

            session = self._new_session(date_scoped=False)
            tx_requests: list[tuple[str, str | None]] = []
            seen_tx_urls: set[str] = set()
            default_tx_url = build_transactions_url(self._marketplace)
            has_date_filter = since_val is not None or before_val is not None
            kept_docs: list[PageDocument] = []

            for oid in deduped_ids:
                before_len = len(session.docs)
                linked_tx, parsed_detail, parsed_invoice = self._fetch_order_detail_and_invoice(
                    session,
                    order_id=oid,
                    detail_url=build_order_details_url(self._marketplace, oid),
                )
                order_docs = session.docs[before_len:]
                if has_date_filter:
                    # Combine placement date across order details and linked printable invoice
                    placed: _dt.date | None = None
                    for pv in (parsed_detail, parsed_invoice):
                        if pv is None:
                            continue
                        for order_view in pv.orders:
                            if order_view.order_id == oid and order_view.placed is not None:
                                placed = order_view.placed
                                break
                        if placed is not None:
                            break
                    if placed is None:
                        continue
                    if since_val is not None and placed < since_val:
                        continue
                    if before_val is not None and placed >= before_val:
                        continue
                kept_docs.extend(order_docs)
                tx_candidate = linked_tx or default_tx_url
                if tx_candidate not in seen_tx_urls:
                    seen_tx_urls.add(tx_candidate)
                    scoped_oid = (
                        oid
                        if linked_tx is not None and oid in extract_query_order_ids(linked_tx)
                        else None
                    )
                    tx_requests.append((tx_candidate, scoped_oid))

            if kept_docs:
                tx_before_len = len(session.docs)
                for tx_url, scoped_oid in tx_requests:
                    self._fetch_transactions_pages(session, tx_url, expected_order_id=scoped_oid)
                return tuple(kept_docs + session.docs[tx_before_len:])
            return ()

        return self.fetch_list_pages(since=since_val, before=before_val)


__all__ = [
    "BrowserPageFetcher",
    "DEFAULT_MAX_PAGES",
    "DEFAULT_PAGE_DELAY_SECONDS",
    "MAX_PAGES_CEILING",
    "MAX_PAGE_DELAY_SECONDS",
    "MIN_PAGE_DELAY_SECONDS",
]
