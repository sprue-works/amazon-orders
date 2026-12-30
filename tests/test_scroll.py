"""Issue #39: scrolling the general transactions list to load older charges (synthetic data only)."""

from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

import amazon_orders.fetch.cdp as cdp
import amazon_orders.fetch.fetcher as fetcher_mod
from amazon_orders.contract import SnapshotRecord
from amazon_orders.fetch import BrowserFetchError, BrowserPageFetcher
from amazon_orders.fetch.transport import FetchedPage
from amazon_orders.html.errors import HtmlParseError
from amazon_orders.query import get_order_snapshots, list_snapshots

from test_fetch import FakeClock, FakeLoopbackCdpServer, _fixture_html

BASE = "https://www.amazon.com"
U_MAIN = f"{BASE}/your-orders/orders"
U_TX = f"{BASE}/cpe/yourpayments/transactions"
R1 = "111-0000001-0000001"
R2 = "111-0000002-0000002"
OLD = "111-0000009-0000009"
U_R1 = f"{BASE}/gp/your-account/order-details?orderID={R1}"
U_R2 = f"{BASE}/gp/your-account/order-details?orderID={R2}"
U_TX_R1 = f"{U_TX}?orderId={R1}"
SINCE = "2026-01-05"
WARNING = "transactions_incomplete"


def _row(date: str | None, amount: str = "-$43.20", order_id: str = OLD) -> str:
    date_html = f"<div><span>{date}</span></div>" if date else "<div><span>Pending</span></div>"
    return (
        f'<div><a href="#" role="link">{date_html}<div><span>Visa</span> <span>•••• 4242</span></div>'
        f"<div>Order # {order_id}</div><div>{amount}</div></a></div>"
    )


def _tx_html(rows: list[str], extra: str = "") -> str:
    return (
        '<html lang="en-us"><head><title>Your Payments</title></head><body><div id="cpefront-mpo-widget">'
        f'<div style="overflow-y: auto">{"".join(rows)}<div></div></div></div>{extra}</body></html>'
    )


def _step(rows: list[str], **kwargs: Any) -> dict[str, Any]:
    return {"html": _tx_html(rows), "rows": len(rows), **kwargs}


# The pending row is first and has no date. The charge for R1 needs one scroll, and the January 2 row a second.
# The January 20 row is always listed for its own date, although its order is not.
ROWS_1 = [_row(None, "-$5.00"), _row("January 20, 2026", "-$7.00")]
ROWS_2 = [*ROWS_1, _row("January 11, 2026", order_id=R1)]
ROWS_3 = [*ROWS_2, _row("January 2, 2026", "-$9.00")]
STEPS = [_step(ROWS_1), _step(ROWS_2), _step(ROWS_3), _step([*ROWS_3, _row("December 1, 2025", "-$1.00")])]


def _history(*order_ids: str) -> str:
    cards = "".join(
        f'<article class="order-card"><div class="order-header"><span class="order-date">Order Placed: January 10, 2026'
        f'</span><span class="order-id">Order # {oid}</span></div></article>'
        for oid in order_ids
    )
    return (
        '<html lang="en"><head><title>Your Orders</title></head><body>'
        f'<main id="ordersContainer" class="order-history">{cards}</main></body></html>'
    )


def _details(order_id: str = R1, *, tx_href: str | None = None) -> str:
    html = _fixture_html("order_details_standard.html").replace(R1, order_id)
    return html.replace("</main>", f'<a href="{tx_href}">Transactions</a></main>') if tx_href else html


def _response(status: int, *, url: str = f"{BASE}/data", req_id: str = "xhr-1", **headers: str) -> dict[str, Any]:
    return {
        "method": "Network.responseReceived",
        "params": {
            "requestId": req_id,
            "frameId": "F1",
            "type": "Fetch",
            "response": {"url": url, "status": status, "headers": headers},
        },
    }


class Run:
    """One `list` or `get` run over the fake CDP server, and everything it reported."""

    def __init__(
        self,
        tmp_path: Path,
        steps: list[dict[str, Any]] | None,
        *,
        pages: dict[str, str] | None = None,
        steps_by_url: dict[str, list[dict[str, Any]]] | None = None,
        redirects: dict[str, str] | None = None,
        since: str | None = SINCE,
        get: bool = False,
        server_args: dict[str, Any] | None = None,
        **fetcher_args: Any,
    ) -> None:
        self.cooldown_path = tmp_path / "cooldown.json"
        self.clock = FakeClock()
        self.progress: list[int] = []
        self.warnings: list[str] = []
        self.error: BrowserFetchError | None = None
        self.records: tuple[SnapshotRecord, ...] = ()
        self.urls: list[str] = []
        html = {
            U_MAIN: _history(R1),
            U_R1: _details(),
            U_TX: steps[0]["html"] if steps else _tx_html(ROWS_1),
            **(pages or {}),
        }
        scroll_steps = {**({U_TX: steps} if steps else {}), **(steps_by_url or {})}
        with FakeLoopbackCdpServer(
            {url: ((redirects or {}).get(url, url), page) for url, page in html.items()}, scroll_steps=scroll_steps, **(server_args or {})
        ) as server:
            with BrowserPageFetcher(
                cdp_url=server.cdp_url,
                cooldown_path=self.cooldown_path,
                monotonic_clock=self.clock.monotonic,
                wall_clock=self.clock.wall,
                sleeper=self.clock.sleep,
                progress_callback=lambda loaded, _limit: self.progress.append(loaded),
                warning_callback=lambda code, _message: self.warnings.append(code),
                **fetcher_args,
            ) as fetcher:
                load = fetcher._transport._fetch  # type: ignore[attr-defined]

                def _record(url: str, **kwargs: Any) -> Any:
                    self.urls.append(url)
                    return load(url, **kwargs)

                fetcher._transport._fetch = _record  # type: ignore[attr-defined]
                try:
                    self.records = (
                        get_order_snapshots(fetcher, R1) if get else list_snapshots(fetcher, since=since)
                    )
                except BrowserFetchError as exc:
                    self.error = exc
            assert server.server_errors == []
            assert server.closed_targets == server.created_targets
            self.scrolls = len(server.scrolls)

    @property
    def charges(self) -> list[str]:
        return [str(r.data.amount.amount) for r in self.records if r.kind == "charge"]  # type: ignore[union-attr]

    @property
    def cooldown(self) -> dict[str, Any] | None:
        return json.loads(self.cooldown_path.read_text()) if self.cooldown_path.exists() else None


@pytest.fixture(autouse=True)
def _short_waits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cdp, "_SCROLL_ROWS_WAIT_SECONDS", 0.2)
    monkeypatch.setattr(cdp, "_HYDRATION_POLL_INTERVAL_SECONDS", 0.01)


def test_list_scrolls_until_the_last_row_is_older_than_since(tmp_path: Path) -> None:
    run = Run(tmp_path, STEPS)
    assert run.error is None
    assert run.scrolls == 2
    assert run.charges == ["-43.20", "-7.00"]  # the first was loaded by a scroll, and is listed once
    assert run.warnings == []
    # Main list, digital list, details, transactions and two scrolls, with the usual delay between all of them.
    assert run.progress == [1, 2, 3, 4, 5, 6]
    assert run.clock.sleeps == [5.0] * 5
    assert run.cooldown is None


def test_scrolls_use_a_raised_delay(tmp_path: Path) -> None:
    assert Run(tmp_path, STEPS, page_delay_seconds=12.5).clock.sleeps == [12.5] * 5


@pytest.mark.parametrize(("last", "scrolls"), [("January 5, 2026", 1), ("January 4, 2026", 0)])
def test_the_last_row_must_be_dated_before_since(tmp_path: Path, last: str, scrolls: int) -> None:
    run = Run(tmp_path, [_step([*ROWS_1, _row(last)])])
    assert run.scrolls == scrolls
    assert run.warnings == ([WARNING] if scrolls else [])


@pytest.mark.parametrize("loaded", [1, 2])
def test_a_scroll_without_new_rows_ends_scrolling_with_a_warning(tmp_path: Path, loaded: int) -> None:
    run = Run(tmp_path, STEPS[:loaded])
    assert run.error is None
    assert run.scrolls == loaded
    assert run.charges == [*["-43.20"] * (loaded - 1), "-7.00"]
    assert run.warnings == [WARNING]
    assert run.progress == list(range(1, 5 + loaded))
    assert run.cooldown is None


@pytest.mark.parametrize("max_pages", [4, 5])
def test_the_page_limit_ends_scrolling_with_a_warning(tmp_path: Path, max_pages: int) -> None:
    run = Run(tmp_path, STEPS, max_pages=max_pages)
    assert run.error is None
    assert run.scrolls == max_pages - 4
    assert run.charges == [*["-43.20"] * (max_pages - 4), "-7.00"]
    assert run.progress == list(range(1, max_pages + 1))
    assert run.warnings == [WARNING]


def test_a_last_row_without_a_date_ends_scrolling_with_a_warning(tmp_path: Path) -> None:
    run = Run(tmp_path, [STEPS[0], _step([*ROWS_2, _row(None)]), STEPS[2]])
    assert run.error is None
    assert run.scrolls == 1
    assert run.charges == ["-43.20", "-7.00"]
    assert run.warnings == [WARNING]


def test_order_specific_pages_load_first_and_never_scroll(tmp_path: Path) -> None:
    # R2 comes first and needs the general list. R1 has its own transactions page.
    own_page = _step([_row("January 11, 2026", order_id=R1)])
    pages = {
        U_MAIN: _history(R2, R1),
        U_R2: _details(R2),
        U_R1: _details(tx_href=f"/cpe/yourpayments/transactions?orderId={R1}"),
        U_TX_R1: own_page["html"],
    }
    run = Run(tmp_path, STEPS, pages=pages, steps_by_url={U_TX_R1: [own_page, own_page]}, max_pages=7)
    assert run.error is None
    assert run.urls[-2:] == [U_TX_R1, U_TX]
    assert run.scrolls == 1  # the seventh page
    assert run.warnings == [WARNING]
    assert run.charges == ["-43.20", "-7.00"]  # the first is on both transactions pages

    alone = Run(tmp_path, None, pages={**pages, U_MAIN: _history(R1)}, steps_by_url={U_TX_R1: [own_page, own_page]})
    assert (alone.scrolls, alone.warnings, alone.urls[-2:]) == (0, [], [U_TX_R1, U_TX])


def test_list_without_since_and_get_do_not_scroll(tmp_path: Path) -> None:
    for run in (Run(tmp_path, STEPS, since=None), Run(tmp_path, STEPS, get=True)):
        assert run.error is None
        assert (run.scrolls, run.warnings, run.urls[-1]) == (0, [], U_TX)


@pytest.mark.parametrize("max_pages", [4, 60])
def test_a_page_without_a_scrollable_list_behaves_as_before(tmp_path: Path, max_pages: int) -> None:
    run = Run(tmp_path, [{**STEPS[0], "rows": None}], max_pages=max_pages)
    assert run.error is None
    assert (run.scrolls, run.warnings, run.progress) == (0, [], [1, 2, 3, 4])


def test_a_list_with_a_next_page_link_is_paged_not_scrolled(tmp_path: Path) -> None:
    u_next = f"{U_TX}?page=2"
    link = f'<ul class="a-pagination"><li class="a-last"><a href="{u_next}">Next</a></li></ul>'
    run = Run(
        tmp_path,
        [{"html": _tx_html(ROWS_1, link), "rows": 2}, STEPS[1]],
        pages={u_next: _tx_html([_row("January 11, 2026", order_id=R1)])},
        max_pages=5,
    )
    assert run.error is None
    assert (run.scrolls, run.warnings, run.urls[-1]) == (0, [], u_next)


HUMAN_CHECK = (
    '<html><head><title>Amazon.com</title></head><body><form action="/checkpoint/validate">'
    '<input type="checkbox"> I am human</form></body></html>'
)
SIGN_IN = '<html><head><title>Sign-In</title></head><body><form name="signIn"></form></body></html>'


@pytest.mark.parametrize(
    ("moved", "code", "cooldown"),
    [
        ({"url": U_TX, "html": HUMAN_CHECK}, "captcha_detected", True),
        ({"url": f"{BASE}/ap/signin", "html": SIGN_IN}, "auth_required", False),
        ({"url": f"{BASE}/something-else", "html": "<html><body>Hello</body></html>"}, "unrecognized_redirect", True),
        ({"url": U_R1, "html": _details()}, "unexpected_redirect", False),
        ({"url": "https://example.com/", "html": "<html><body>Hello</body></html>"}, "off_marketplace_redirect", False),
    ],
)
def test_a_scroll_that_leads_to_another_page_is_handled_like_a_page_load(
    tmp_path: Path, moved: dict[str, Any], code: str, cooldown: bool
) -> None:
    run = Run(tmp_path, [STEPS[0], {**moved, "rows": None}, STEPS[2]])
    assert run.error is not None and run.error.code == code
    assert run.records == ()
    assert run.scrolls == 1
    assert (run.cooldown is not None) == cooldown
    if run.cooldown is not None:
        assert run.cooldown["reason"] == code
    assert ("The page was www.amazon.com/something-else." in run.error.message) == (code == "unrecognized_redirect")


def test_a_page_that_never_finishes_loading_after_a_scroll(tmp_path: Path) -> None:
    for html, code in ((HUMAN_CHECK, "captcha_detected"), (_details(), "browser_timeout")):
        stuck = {"url": U_R1, "html": html, "rows": None, "ready": False}
        run = Run(tmp_path, [STEPS[0], stuck], navigation_timeout_seconds=0.5)
        assert run.error is not None and run.error.code == code
        run.cooldown_path.unlink(missing_ok=True)


@pytest.mark.parametrize(("status", "code"), [(429, "http_429"), (503, "http_503")])
@pytest.mark.parametrize("retry_in", ["headers", "extra_before", "extra_after"])
def test_an_objection_while_scrolling_ends_the_run(tmp_path: Path, status: int, code: str, retry_in: str) -> None:
    retry = {"Retry-After": "172800"}
    extra = {"method": "Network.responseReceivedExtraInfo", "params": {"requestId": "xhr-1", "headers": retry}}
    events = {
        "headers": [_response(status, **retry)],
        "extra_before": [extra, _response(status)],
        "extra_after": [_response(status), extra],
    }[retry_in]
    # The rows arrive all the same, so only the answer can end the run.
    run = Run(tmp_path, [STEPS[0], {**STEPS[1], "events": events}, STEPS[2]])
    assert run.error is not None and run.error.code == code
    assert run.scrolls == 1
    assert run.cooldown is not None
    expires = _dt.datetime.fromisoformat(run.cooldown["expires_at"].replace("Z", "+00:00"))
    assert expires - run.clock.wall() == _dt.timedelta(days=2)


def test_other_answers_while_scrolling_do_not_end_the_run(tmp_path: Path) -> None:
    events = [_response(429, url="https://tracker.example.com/x"), _response(404), _response(200)]
    run = Run(tmp_path, [STEPS[0], {**STEPS[1], "events": events}, STEPS[2]])
    assert (run.error, run.scrolls, run.cooldown) == (None, 2, None)


def test_a_background_objection_before_scrolling_does_not_end_the_run(tmp_path: Path) -> None:
    run = Run(tmp_path, STEPS, server_args={"subresource_responses": {U_TX: [("Fetch", 429, {"Retry-After": "60"})]}})
    assert (run.error, run.scrolls, run.cooldown) == (None, 2, None)


def test_scrolling_never_makes_payment_coverage_more_complete(tmp_path: Path) -> None:
    for steps in (STEPS, STEPS[:2]):
        run = Run(tmp_path, steps)
        (order,) = [r.data for r in run.records if r.kind == "order"]
        assert order.coverage.payments.state == "partial"  # type: ignore[union-attr]


@pytest.mark.parametrize("status", [429, 503])
@pytest.mark.parametrize("extra_first", [False, True])
def test_an_objection_seen_only_in_the_extra_info_ends_the_run(tmp_path: Path, status: int, extra_first: bool) -> None:
    def _events(url: str) -> list[dict[str, Any]]:
        request = {"requestId": "xhr-1", "frameId": "F1", "type": "Fetch", "request": {"url": url}}
        extra = {"requestId": "xhr-1", "statusCode": status, "headers": {"Retry-After": "172800"}}
        events = [
            {"method": "Network.requestWillBeSent", "params": request},
            {"method": "Network.responseReceivedExtraInfo", "params": extra},
        ]
        return events[::-1] if extra_first else events

    run = Run(tmp_path, [STEPS[0], {**STEPS[1], "events": _events(f"{BASE}/data")}, STEPS[2]])
    assert run.error is not None and run.error.code == f"http_{status}"
    assert run.cooldown is not None
    run.cooldown_path.unlink()
    other = Run(tmp_path, [STEPS[0], {**STEPS[1], "events": _events("https://tracker.example.com/x")}, STEPS[2]])
    assert (other.error, other.scrolls, other.cooldown) == (None, 2, None)


@pytest.mark.parametrize("url", [U_TX, f"{BASE}/something-else"])
def test_a_page_that_changes_during_the_delay_is_read_once_loaded(tmp_path: Path, url: str) -> None:
    loading = {"url": url, "html": "<html><body></body></html>", "rows": None, "ready": False, "next_after": "state"}
    check = {"url": url, "html": HUMAN_CHECK, "rows": None}
    run = Run(tmp_path, [STEPS[0], {**STEPS[1], "next_after": "html"}, loading, check])
    assert run.error is not None and run.error.code == "captcha_detected"
    assert run.scrolls == 1
    assert run.cooldown is not None


def test_a_check_shown_with_the_list_during_the_delay_ends_the_run_before_the_next_scroll(tmp_path: Path) -> None:
    check = {**STEPS[1], "html": _tx_html(ROWS_2, HUMAN_CHECK)}
    run = Run(tmp_path, [STEPS[0], {**STEPS[1], "next_after": "html"}, check, STEPS[2]])
    assert run.error is not None and run.error.code == "captcha_detected"
    assert run.scrolls == 1
    assert run.cooldown is not None


@pytest.mark.parametrize("rows", [ROWS_1, []])
def test_rows_that_disappear_are_not_lost(tmp_path: Path, rows: list[str]) -> None:
    fewer = {"html": _tx_html(rows), "rows": len(rows) or None}
    redrawn = Run(tmp_path, [STEPS[1], {**fewer, "next_after": "state"}, STEPS[2]])
    assert (redrawn.error, redrawn.scrolls, redrawn.charges, redrawn.warnings) == (None, 1, ["-43.20", "-7.00"], [])
    # Gone after a scroll, and gone during the delay before it.
    for steps in ([STEPS[1], fewer], [STEPS[0], {**STEPS[1], "next_after": "html"}, fewer]):
        gone = Run(tmp_path, steps)
        assert (gone.error, gone.charges, gone.warnings) == (None, ["-43.20", "-7.00"], [WARNING])


def test_a_sign_in_page_is_seen_even_if_rows_disappear(tmp_path: Path) -> None:
    run = Run(tmp_path, [STEPS[1], {"html": _tx_html(ROWS_1, SIGN_IN), "rows": 2}])
    assert run.error is not None and run.error.code == "auth_required"
    assert run.records == ()


def test_an_unreadable_older_row_fails_the_run(tmp_path: Path) -> None:
    with pytest.raises(HtmlParseError):
        Run(tmp_path, [STEPS[0], _step([*ROWS_1, _row("January 11, 2026", "$0.00")])])


def _request(req_id: str, url: str = f"{BASE}/data") -> dict[str, Any]:
    params = {"requestId": req_id, "frameId": "F1", "type": "Fetch", "request": {"url": url}}
    return {"method": "Network.requestWillBeSent", "params": params}


def _extra_info(req_id: str, status: int) -> dict[str, Any]:
    params = {"requestId": req_id, "statusCode": status, "headers": {"Retry-After": "172800"}}
    return {"method": "Network.responseReceivedExtraInfo", "params": params}


def test_an_objection_is_seen_after_many_requests(tmp_path: Path) -> None:
    events = []
    for i in range(1100):
        events += [_request(f"r{i}"), {"method": "Network.loadingFinished", "params": {"requestId": f"r{i}"}}]
    events += [_request("last"), _extra_info("last", 429)]
    run = Run(tmp_path, [STEPS[0], {**STEPS[1], "events": events}, STEPS[2]])
    assert run.error is not None and run.error.code == "http_429"


def test_an_objection_from_another_site_after_a_redirect_does_not_end_the_run(tmp_path: Path) -> None:
    events = [_request("r1"), _request("r1", "https://tracker.example.com/x"), _extra_info("r1", 503)]
    run = Run(tmp_path, [STEPS[0], {**STEPS[1], "events": events}, STEPS[2]])
    assert (run.error, run.scrolls, run.cooldown) == (None, 2, None)


def test_a_list_that_another_address_led_to_is_not_loaded_again(tmp_path: Path) -> None:
    pages = {
        U_MAIN: _history(R1, R2),
        U_R1: _details(tx_href=f"/cpe/yourpayments/transactions?orderId={R1}"),
        U_R2: _details(R2),
        U_TX_R1: _tx_html([_row(None, order_id=R1), _row("January 20, 2026", "-$7.00")]),
    }
    run = Run(tmp_path, STEPS, pages=pages, redirects={U_TX_R1: U_TX})
    assert (run.error, run.scrolls, run.urls[-1], run.warnings) == (None, 0, U_TX_R1, [WARNING])
    assert run.charges == ["-43.20", "-7.00"]  # pending here, and dated on the page that is not loaded again
    pages[U_TX_R1] = STEPS[2]["html"]
    assert Run(tmp_path, STEPS, pages=pages, redirects={U_TX_R1: U_TX}).warnings == []

    # Two different addresses for the list: only the first is loaded.
    u_ref = f"{U_TX}?ref_=od"
    pages = {**pages, U_R1: _details(tx_href="/cpe/yourpayments/transactions?ref_=od"), u_ref: STEPS[2]["html"]}
    run = Run(tmp_path, STEPS, pages=pages, steps_by_url={u_ref: STEPS[2:]})
    assert (run.error, run.urls[-1], run.charges, run.warnings) == (None, u_ref, ["-43.20", "-7.00"], [])


def test_a_list_that_reaches_back_during_the_delay_is_not_scrolled_again(tmp_path: Path) -> None:
    # The January 2 row arrives by itself after the first scroll was read.
    run = Run(tmp_path, [STEPS[0], {**STEPS[1], "next_after": "html"}, STEPS[2], STEPS[3]])
    assert (run.error, run.scrolls, run.charges, run.warnings) == (None, 1, ["-43.20", "-7.00"], [])
    # The delay was already spent, so the second scroll stays counted.
    assert run.progress == [1, 2, 3, 4, 5, 6]
    assert run.clock.sleeps == [5.0] * 5


def test_rows_that_arrive_during_the_delay_do_not_hide_a_scroll_without_new_rows(tmp_path: Path) -> None:
    more = _step([*ROWS_2, _row("January 10, 2026", "-$8.00")])
    run = Run(tmp_path, [STEPS[0], {**STEPS[1], "next_after": "html"}, more])
    assert (run.error, run.scrolls, run.warnings) == (None, 2, [WARNING])
    assert run.progress == [1, 2, 3, 4, 5, 6]


def test_request_addresses_seen_while_scrolling_are_not_kept() -> None:
    tracker = cdp._MainDocumentHttpTracker(session_id="S1", main_frame_id="F1")
    tracker.marketplace = "www.amazon.com"
    tracker.scrolling = True
    urlsplit.cache_clear()
    for i in range(3):
        url = f"{BASE}/data?secret={i}"
        for event in (_request(f"r{i}", url), _response(429 if i else 200, url=url, req_id=f"r{i}")):
            tracker.observe({"sessionId": "S1", **event})
    assert tracker.objection is not None
    assert urlsplit.cache_info().currsize == 0
    assert "secret" not in repr(vars(tracker))


def test_only_the_marketplace_host_counts_while_scrolling() -> None:
    tracker = cdp._MainDocumentHttpTracker(session_id="S1", main_frame_id="F1")
    tracker.marketplace = "www.amazon.com"
    for url in ("https://WWW.amazon.com:443/x", BASE, f"{BASE}?a=1"):
        assert tracker._is_marketplace_url(url)
    for url in ("https://www.amazon.com.example.com/", "https://wwwxamazon.com/", f"https://example.com/{BASE}", None):
        assert not tracker._is_marketplace_url(url)


def test_only_the_latest_page_is_kept_while_scrolling() -> None:
    session = fetcher_mod._FetchSession.__new__(fetcher_mod._FetchSession)
    session._marketplace, session._pages_loaded, session._max_pages = "www.amazon.com", 0, 60
    session._mark_load_ended = session._report_progress = session._wait_for_pacing = lambda: None  # type: ignore
    kept: list[FetchedPage] = []
    decide = session._scroll_decider(_dt.date.fromisoformat(SINCE), kept)
    for step, waited in ((STEPS[0], False), (STEPS[0], True), (STEPS[1], False)):
        page = FetchedPage(url=U_TX, html=step["html"], observed_at="2026-01-21T00:00:00Z")
        assert decide(page, waited)
        assert kept == [page]
