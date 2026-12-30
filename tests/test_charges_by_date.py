"""Issue #53: charges and refunds dated in the range, also when their order is older (synthetic data only)."""

from __future__ import annotations

import datetime as _dt
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from amazon_orders.contract import SnapshotRecord
from amazon_orders.contract.models import ChargeData, ChargeLink, ChargeLinks, MoneyCredit, MoneyDebit
from amazon_orders.contract.models import RefundData, RefundLinks
from amazon_orders.fetch import BrowserFetchError
from amazon_orders.query import get_order_snapshots, list_snapshots
from amazon_orders.sources import LocalHtmlSource, PageDocument

from test_digital import BASE, EMPTY_TX, MAIN_EMPTY, MAIN_ONE, R1, U_DIGITAL, U_MAIN, U_R1, U_TX, _card
from test_digital import _list, _list_page, _order_ids, _run_main, _transport
from test_fetch import FIXTURES_DIR, OBS_T1, _fast_fetcher, _fixture_html
from test_scroll import OLD, ROWS_1, STEPS, WARNING, Run, _details, _history, _row, _short_waits, _tx_html  # noqa: F401

U_TX_R1 = f"{U_TX}?orderId={R1}"
UNDATED = "undated_transactions"
NO_ORDER = _row("January 14, 2026", "-$3.00").replace(f"<div>Order # {OLD}</div>", "")
LINKED = _details(tx_href=f"/cpe/yourpayments/transactions?orderId={R1}")


def _saved(tmp_path: Path, *pages: str) -> LocalHtmlSource:
    paths = []
    for i, html in enumerate(pages):
        path = tmp_path / f"page-{i}.html"
        path.write_text(html, encoding="utf-8")
        paths.append(path)
    return LocalHtmlSource(paths, observed_at=OBS_T1)


def _amounts(records: tuple[SnapshotRecord, ...]) -> list[str]:
    return sorted(str(r.data.amount.amount) for r in records if r.kind != "order")  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# Selection
# ---------------------------------------------------------------------------


def test_transactions_of_older_orders_are_listed_unchanged() -> None:
    source = LocalHtmlSource(sorted(FIXTURES_DIR.glob("related_transactions_*.html")), observed_at=OBS_T1)
    everything = list_snapshots(source)
    assert len(everything) == 8
    assert list_snapshots(source, since="2000-01-01") == everything
    january = list_snapshots(source, since="2026-01-20", before="2026-02-01")
    assert january == tuple(r for r in everything if str(r.data.date)[:7] == "2026-01" and r.data.date.day >= 20)  # type: ignore[union-attr]
    assert [r.kind for r in january] == ["charge", "charge", "refund"]


@pytest.mark.parametrize(
    ("since", "before", "expected"),
    [
        ("2026-01-12", "2026-01-14", ["-2.00", "-3.00"]),
        ("2026-01-13", None, ["-3.00", "-4.00"]),
        (None, "2026-01-13", ["-1.00", "-2.00"]),
    ],
)
def test_since_is_included_and_before_is_not(
    tmp_path: Path, since: str | None, before: str | None, expected: list[str]
) -> None:
    rows = [_row(f"January {day}, 2026", f"-${n}.00") for n, day in ((4, 14), (3, 13), (2, 12), (1, 11))]
    source = _saved(tmp_path, _tx_html(rows))
    assert _amounts(list_snapshots(source, since=since, before=before)) == expected


def test_older_order_is_left_out_and_its_charge_keeps_the_link(tmp_path: Path) -> None:
    # R1 was placed on January 10.
    source = _saved(tmp_path, _details(), _tx_html([_row("January 20, 2026", order_id=R1), NO_ORDER]))
    records = list_snapshots(source, since="2026-01-12")
    assert _order_ids(records) == []
    assert _amounts(records) == ["-3.00", "-43.20"]
    links = {str(r.data.amount.amount): r.data.links.orders for r in records}  # type: ignore[union-attr]
    assert [link.order_id for link in links["-43.20"] or ()] == [R1]
    assert not links["-3.00"]


def test_charge_of_a_selected_order_is_listed_whatever_its_date(tmp_path: Path) -> None:
    rows = [_row("March 1, 2026", order_id=R1), _row("March 1, 2026", "-$7.00")]
    records = list_snapshots(_saved(tmp_path, _details(), _tx_html(rows)), since="2026-01-10", before="2026-01-11")
    assert _order_ids(records) == [R1]
    assert _amounts(records) == ["-43.20"]


def test_charge_of_an_undated_order_is_listed_by_its_own_date(tmp_path: Path) -> None:
    undated = _fixture_html("order_details_standard.html").replace("January 10, 2026", "")
    warnings: list[str] = []
    records = list_snapshots(
        _saved(tmp_path, undated, _tx_html([_row("January 20, 2026", order_id=R1)])),
        since="2026-01-12",
        warning_callback=lambda code, _message: warnings.append(code),
    )
    assert (_order_ids(records), _amounts(records), warnings) == ([], ["-43.20"], ["undated_orders"])


def test_the_date_of_the_combined_record_decides(tmp_path: Path) -> None:
    # The older page shows the charge on January 11, and the newer one on January 13.
    docs = [
        PageDocument(html=_tx_html([_row("January 11, 2026")]), observed_at="2026-01-12T00:00:00Z"),
        PageDocument(html=_tx_html([_row("January 13, 2026")]), observed_at="2026-01-14T00:00:00Z"),
    ]

    class _Fetcher:
        def fetch_pages(self, **_kwargs: Any) -> list[PageDocument]:
            return docs

        fetch_list_pages = fetch_order_pages = fetch_pages

    (record,) = list_snapshots(_Fetcher())  # type: ignore[arg-type]
    assert list_snapshots(_Fetcher(), since="2026-01-13") == (record,)  # type: ignore[arg-type]
    assert list_snapshots(_Fetcher(), before="2026-01-13") == ()  # type: ignore[arg-type]


@pytest.mark.parametrize("status", ["pending", "completed"])
@pytest.mark.parametrize(
    ("refund_date", "listed", "warned"), [("2026-01-20", True, 0), ("2026-02-20", False, 0), (None, False, 1)]
)
def test_refund_of_a_charge_selected_by_date_needs_its_own_date(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, status: Any, refund_date: str | None, listed: bool, warned: int
) -> None:
    def _record(kind: Any, record_id: str, data: ChargeData | RefundData) -> SnapshotRecord:
        return SnapshotRecord(
            v=1, source="amazon", kind=kind, id=record_id, source_id=None, observed_at=OBS_T1, data=data
        )

    common: dict[str, Any] = {"status": status, "tender": None, "view": "related_transactions"}
    no_links: dict[str, Any] = {"orders": None, "lines": None, "delivery_groups": None}
    charge = ChargeData(
        date=_dt.date(2026, 1, 15),
        amount=MoneyDebit(amount=Decimal("-10.00"), currency="USD"),
        links=ChargeLinks(**no_links),
        **common,
    )
    link = ChargeLink(charge_id="chg_1", state="confirmed", basis="related_transactions")
    refund = RefundData(
        date=_dt.date.fromisoformat(refund_date) if refund_date else None,
        amount=MoneyCredit(amount=Decimal("10.00"), currency="USD"),
        links=RefundLinks(charges=(link,), **no_links),
        **common,
    )
    records = (_record("charge", "chg_1", charge), _record("refund", "ref_1", refund))
    monkeypatch.setattr("amazon_orders.query.parse_pages", lambda docs, *, source: records)
    warnings: list[str] = []
    result = list_snapshots(
        _saved(tmp_path, EMPTY_TX),
        since="2026-01-01",
        before="2026-02-01",
        warning_callback=lambda code, _message: warnings.append(code),
    )
    assert result == records[: 1 + listed]
    assert warnings == [UNDATED] * warned


def test_undated_transactions_are_listed_only_through_a_selected_order(
    tmp_path: Path, capfdbinary: pytest.CaptureFixture[bytes]
) -> None:
    rows = [_row(None, order_id=R1), _row(None, "-$5.00"), _row(None, "+$6.00"), _row("January 2, 2026", "-$7.00")]
    source = _saved(tmp_path, _details(), _tx_html(rows))
    for kwargs, expected in (
        ({"since": "2026-01-10"}, 2),
        ({"since": "2026-01-11"}, 3),
        ({"before": "2026-01-01"}, 3),
        ({}, 0),
    ):
        warnings: list[tuple[str, str]] = []
        records = list_snapshots(source, warning_callback=lambda c, m: warnings.append((c, m)), **kwargs)
        assert _amounts(records) == {2: ["-43.20"], 3: []}.get(expected, ["-43.20", "-5.00", "-7.00", "6.00"])
        assert [code for code, _ in warnings] == [UNDATED] * bool(expected)
        assert all(message.startswith(f"{expected} charge(s) or refund(s)") for _, message in warnings)

    code, out, err = _run_main(["list", "--html-dir", str(tmp_path), "--since", "2026-01-10"], capfdbinary)
    assert (code, out.count(b"\n"), err.count("\n")) == (0, 2, 1)
    assert err.startswith(f"warning [{UNDATED}]: 2 charge(s) or refund(s)")
    assert OLD not in err


# ---------------------------------------------------------------------------
# Browser mode
# ---------------------------------------------------------------------------


def test_general_list_is_read_last_when_every_order_has_its_own_page(tmp_path: Path) -> None:
    own_page = _tx_html([_row("January 11, 2026", order_id=R1)])
    run = Run(tmp_path, STEPS, pages={U_R1: LINKED, U_TX_R1: own_page})
    assert run.error is None
    assert run.urls == [U_MAIN, U_DIGITAL, U_R1, U_TX_R1, U_TX]
    assert run.scrolls == 2
    assert run.warnings == []
    assert run.charges == ["-43.20", "-7.00"]  # the shared charge once, and one of an order that was not opened


def test_general_list_is_read_when_no_order_is_in_the_range(tmp_path: Path) -> None:
    run = Run(tmp_path, STEPS, pages={U_MAIN: MAIN_EMPTY})
    assert run.error is None
    assert run.urls == [U_MAIN, U_DIGITAL, U_TX]
    assert run.scrolls == 2
    assert run.progress == [1, 2, 3, 4, 5]
    assert [r.kind for r in run.records] == ["charge", "charge"]

    short = Run(tmp_path, STEPS[:1], pages={U_MAIN: MAIN_EMPTY})
    assert short.warnings == [WARNING]


def test_older_order_is_not_opened() -> None:
    t = _transport({U_MAIN: MAIN_ONE, U_TX: _tx_html([_row("January 20, 2026", order_id=R1)])})  # U_R1 has no route
    records, warnings = _list(t, since="2026-01-12")
    assert t.visited_urls == [U_MAIN, U_DIGITAL, U_TX]
    assert ([r.kind for r in records], warnings) == (["charge"], [])


def test_charge_of_a_skipped_order_is_listed_by_its_date() -> None:
    skipped = "D01-2222222-2222222"
    t = _transport(
        {
            U_DIGITAL: _list_page(_card(skipped, link=None)),
            U_TX: _tx_html([_row("January 23, 2026", "-$10.90", order_id=skipped)]),
        }
    )
    records, warnings = _list(t)
    assert (_order_ids(records), _amounts(records)) == ([], ["-10.90"])
    assert [code for code, _ in warnings] == ["digital_orders_skipped"]


@pytest.mark.parametrize("hrefs", [("",), ("?ref_=a",), ("?ref_=a", "?ref_=b"), ("", "?ref_=a"), ("?ref_=a", None)])
def test_general_list_is_read_once_whatever_the_orders_link_to(hrefs: tuple[str | None, ...]) -> None:
    ids = [f"111-000000{n}-0000001" for n in range(1, len(hrefs) + 1)]
    pages = {U_MAIN: _history(*ids), U_TX: _tx_html([_row("January 11, 2026", order_id=R1), *ROWS_1[1:]])}
    for order_id, href in zip(ids, hrefs):
        url = U_R1.replace(R1, order_id)
        pages[url] = _details(order_id, tx_href=None if href is None else f"/cpe/yourpayments/transactions{href}")
        pages[f"{U_TX}{href or ''}"] = pages[U_TX]
    t = _transport(pages)
    records, _warnings = _list(t, since="2026-01-05")
    assert len([url for url in t.visited_urls if url.startswith(U_TX)]) == 1
    assert _amounts(records) == ["-43.20", "-7.00"]


def test_page_limit_just_before_the_general_list_ends_the_run() -> None:
    routes = {U_MAIN: MAIN_ONE, U_R1: LINKED, U_TX_R1: _tx_html([_row("January 11, 2026", order_id=R1)])}
    with pytest.raises(BrowserFetchError) as exc_info:
        _list(_transport(routes), max_pages=4)
    assert exc_info.value.code == "page_limit_exceeded"
    records, _warnings = _list(_transport(routes), max_pages=5)
    assert _order_ids(records) == [R1]


def test_other_runs_load_the_same_pages_as_before() -> None:
    routes = {
        U_MAIN: MAIN_ONE,
        U_DIGITAL: _list_page(selected="year-2026", years=(2026,)),
        U_R1: LINKED,
        U_TX_R1: _tx_html([_row("January 11, 2026", order_id=R1)]),
    }
    for before in (None, "2026-02-01"):
        t = _transport(routes)
        _list(t, since=None, before=before)
        assert t.visited_urls == [U_MAIN, U_DIGITAL, U_R1, U_TX_R1]

    t = _transport(routes)
    with _fast_fetcher(t) as fetcher:
        get_order_snapshots(fetcher, R1)
        assert t.visited_urls == [U_R1, U_TX_R1]
        t.visited_urls.clear()
        day = _dt.date(2026, 1, 10)
        assert fetcher.fetch_list_pages(since=day, before=day) == ()
    assert t.visited_urls == []


U_REF = f"{U_TX}?ref_=od"
REACHES_BACK = _tx_html([_row("January 11, 2026", order_id=R1), _row("January 2, 2026", "-$9.00")])


def _two_orders(first_href: str, second_href: str | None) -> dict[str, str]:
    second = R1.replace("0000001-", "0000002-")
    links = [f"/cpe/yourpayments/transactions{href}" if href is not None else None for href in (first_href, second_href)]
    return {
        U_MAIN: _history(R1, second),
        U_R1: _details(tx_href=links[0]),
        U_R1.replace(R1, second): _details(second, tx_href=links[1]),
    }


def test_link_that_turns_out_to_be_for_one_order_is_read_besides_the_general_list() -> None:
    # The address names no order, so only the page tells. Its March refund is not on the general list here.
    u_opaque = f"{U_TX}?filter=related"
    own_page = _tx_html([_row("March 2, 2026", "+$4.00", order_id=R1)])
    routes = {
        U_MAIN: MAIN_ONE,
        U_R1: _details(tx_href="/cpe/yourpayments/transactions?filter=related"),
        u_opaque: (U_TX_R1, own_page),
        U_TX: _tx_html([_row("January 20, 2026", "-$7.00")]),
    }
    t = _transport(routes)
    records, warnings = _list(t, before="2026-02-01")
    assert t.visited_urls == [U_MAIN, U_DIGITAL, U_R1, u_opaque, U_TX]
    assert (_amounts(records), warnings) == (["-7.00", "4.00"], [])


def test_general_list_already_loaded_through_an_order_needs_no_extra_page(tmp_path: Path) -> None:
    pages = {**_two_orders(f"?orderId={R1}", "?ref_=od"), U_TX_R1: REACHES_BACK, U_REF: REACHES_BACK}
    run = Run(tmp_path, None, pages=pages, redirects={U_TX_R1: U_REF}, max_pages=5)
    assert (run.error, run.urls[-1], run.warnings) == (None, U_TX_R1, [])
    assert run.charges == ["-43.20"]


def test_scrolled_rows_are_kept_when_the_list_was_loaded_before_at_its_final_address(tmp_path: Path) -> None:
    pages = {U_R1: LINKED, U_TX_R1: STEPS[0]["html"]}
    run = Run(tmp_path, STEPS, pages=pages, redirects={U_TX_R1: U_REF, U_TX: U_REF})
    assert (run.error, run.scrolls, run.warnings) == (None, 2, [])
    assert run.charges == ["-43.20", "-7.00"]


def test_a_general_address_that_leads_to_one_order_gives_a_warning() -> None:
    own_page = _tx_html([_row("January 20, 2026", order_id=R1)])
    records, warnings = _list(_transport({U_TX: (U_TX_R1, own_page)}))
    assert _amounts(records) == ["-43.20"]
    assert [code for code, _ in warnings] == [WARNING]


def test_a_paged_general_list_that_another_link_led_to_is_complete() -> None:
    u_next = f"{U_TX}?page=2"
    link = f'<ul class="a-pagination"><li class="a-last"><a href="{u_next}">Next</a></li></ul>'
    routes = {
        U_MAIN: MAIN_ONE,
        U_R1: LINKED,
        U_TX_R1: (U_TX, _tx_html([_row("January 11, 2026", order_id=R1)], link)),
        u_next: _tx_html([_row("January 2, 2026", "-$9.00")]),
    }
    t = _transport(routes)
    records, warnings = _list(t, since="2026-01-05")
    assert t.visited_urls[-2:] == [U_TX_R1, u_next]
    assert (_amounts(records), warnings) == (["-43.20"], [])


@pytest.mark.parametrize("control", ['<a href="/cpe/yourpayments/transactions?page=3">Next</a>', "<button>Next</button>"])
def test_a_paged_general_list_is_read_only_back_to_since(control: str) -> None:
    def _paged(row: str, control: str) -> str:
        return _tx_html([row], f'<ul class="a-pagination"><li class="a-last">{control}</li></ul>')

    u_next = f"{U_TX}?page=2"
    routes = {
        U_TX: _paged(_row("January 11, 2026"), f'<a href="{u_next}">Next</a>'),
        u_next: _paged(_row("January 4, 2026", "-$9.00"), control),  # page 3 has no route
    }
    t = _transport(routes)
    records, warnings = _list(t, since="2026-01-05")
    assert t.visited_urls == [U_MAIN, U_DIGITAL, U_TX, u_next]
    assert (_amounts(records), warnings) == (["-43.20"], [])


@pytest.mark.parametrize("hrefs", [("?ref_=od", "?filter=related"), ("?filter=related", "?ref_=od")])
def test_every_link_that_may_be_for_one_order_is_opened(hrefs: tuple[str, str]) -> None:
    own_page = _tx_html([_row("March 2, 2026", "+$4.00", order_id=R1)])
    routes = {**_two_orders(*hrefs), f"{U_TX}?filter=related": (U_TX_R1, own_page), U_REF: REACHES_BACK}
    t = _transport(routes)
    records, warnings = _list(t, since="2026-01-05", before="2026-02-01")
    assert t.visited_urls[-2:] == [f"{U_TX}?filter=related", U_REF]
    assert (_amounts(records), warnings) == (["-43.20", "4.00"], [])


@pytest.mark.parametrize("final", [U_TX, U_REF])
def test_a_link_that_led_to_the_whole_general_list_is_enough(final: str) -> None:
    control = f'<ul class="a-pagination"><li class="a-last"><a href="{U_TX}?page=2">Next</a></li></ul>'
    listed = REACHES_BACK.replace("</body>", f"{control}</body>")  # page 2 has no route
    t = _transport({U_MAIN: MAIN_ONE, U_R1: LINKED, U_TX_R1: (final, listed)})
    records, warnings = _list(t, since="2026-01-05", max_pages=4)
    assert t.visited_urls == [U_MAIN, U_DIGITAL, U_R1, U_TX_R1]
    assert (_amounts(records), warnings) == (["-43.20"], [])


@pytest.mark.parametrize(
    "own_page",
    [EMPTY_TX, _tx_html([_row("January 11, 2026", order_id=R1)]), _tx_html([_row("January 11, 2026"), _row("January 2, 2026")])],
    ids=["empty", "own-row", "reaches-back"],
)
def test_an_address_that_may_be_for_one_order_never_replaces_the_general_list(own_page: str) -> None:
    href = "/cpe/yourpayments/transactions?filter=related"
    routes = {
        U_MAIN: MAIN_ONE,
        U_R1: _details(tx_href=href),
        f"{BASE}{href}": own_page,
        U_TX: _tx_html([_row("January 20, 2026", "-$7.00")]),
    }
    t = _transport(routes)
    records, _warnings = _list(t, since="2026-01-05")
    assert t.visited_urls[-2:] == [f"{BASE}{href}", U_TX]
    assert "-7.00" in _amounts(records)


def _titled(rows: list[str]) -> dict[str, Any]:
    html = _tx_html(rows).replace("<body>", "<body><h1>Related Transactions</h1>")
    return {"html": html, "rows": len(rows)}


def test_a_general_list_that_names_one_order_at_first_is_scrolled(tmp_path: Path) -> None:
    first = [_row("January 20, 2026", "-$7.00")]
    steps = [_titled(first), _titled([*first, _row("January 11, 2026", "-$6.00")]), STEPS[2]]
    run = Run(tmp_path, steps, pages={U_MAIN: MAIN_EMPTY})
    assert (run.error, run.scrolls, run.warnings) == (None, 2, [])

    stuck = Run(tmp_path, steps[:1], pages={U_MAIN: MAIN_EMPTY})
    assert (stuck.error, stuck.warnings, stuck.charges) == (None, [WARNING], ["-7.00"])


def test_a_linked_general_list_that_names_one_order_is_not_loaded_twice() -> None:
    listed = _titled([_row("January 11, 2026", order_id=R1), _row("January 2, 2026", order_id=R1)])["html"]
    routes = {U_MAIN: MAIN_ONE, U_R1: _details(tx_href="/cpe/yourpayments/transactions?ref_=od"), U_REF: listed}
    t = _transport(routes)
    _list(t, since="2026-01-05", max_pages=4)
    assert t.visited_urls[-1] == U_REF


def test_a_general_address_that_leads_to_one_order_is_followed_by_the_default_one() -> None:
    routes = {
        **_two_orders("?ref_=od", None),
        U_REF: (U_TX_R1, _tx_html([_row("January 11, 2026", order_id=R1)])),
        U_TX: _tx_html([_row("January 20, 2026", "-$7.00"), _row("January 2, 2026", "-$9.00")]),
    }
    t = _transport(routes)
    records, warnings = _list(t, since="2026-01-05")
    assert t.visited_urls[-2:] == [U_REF, U_TX]
    assert (_amounts(records), warnings) == (["-43.20", "-7.00"], [])


def _table_page(status: str, rows: list[tuple[str, str]], extra: str = "") -> str:
    body = "".join(
        f'<tr class="transaction-row"><td class="tx-date">{date}</td><td class="tx-tender">Visa ending in 4242</td>'
        f'<td class="tx-orders">Order #{OLD}</td><td class="tx-amount">{amount}</td></tr>'
        for date, amount in rows
    )
    return (
        '<html lang="en"><head><title>Your Payments - Transactions</title></head><body><main class="transactions-container">'
        f'<h1>Transactions</h1><section data-status="{status.lower()}"><h2>{status}</h2><table class="transactions"><tbody>'
        f"{body}</tbody></table></section>{extra}</main></body></html>"
    )


def test_a_dated_pending_row_does_not_end_the_general_list() -> None:
    u_next = f"{U_TX}?page=2"
    link = f'<ul class="a-pagination"><li class="a-last"><a href="{u_next}">Next</a></li></ul>'
    routes = {
        U_TX: _table_page("Pending", [("January 9, 2026", "-$5.00")], link),
        u_next: _table_page("Completed", [("January 11, 2026", "-$6.00"), ("January 10, 2026", "+$4.00")]),
    }
    records, warnings = _list(_transport(routes), since="2026-01-10")
    assert (_amounts(records), warnings) == (["-6.00", "4.00"], [])


def test_a_general_address_that_leads_to_a_page_headed_for_one_order_gives_a_warning(tmp_path: Path) -> None:
    u_other = f"{U_TX}?filter=related"
    for date in ("January 20, 2026", "January 2, 2026"):
        step = _titled([_row(date, order_id=R1)])
        step["html"] = step["html"].replace("Related Transactions", f"Related Transactions for Order # {R1}")
        run = Run(tmp_path, [step], pages={U_MAIN: MAIN_EMPTY}, redirects={U_TX: u_other})
        assert (run.error, run.scrolls, run.warnings) == (None, 0, [WARNING])


def test_general_addresses_that_lead_to_different_orders_are_all_opened() -> None:
    second = R1.replace("0000001-", "0000002-")
    routes = {
        **_two_orders("?ref_=a", "?ref_=b"),
        f"{U_TX}?ref_=a": (U_TX_R1, _tx_html([_row("January 11, 2026", order_id=R1)])),
        f"{U_TX}?ref_=b": (f"{U_TX}?orderId={second}", _tx_html([_row("March 1, 2026", "+$2.00", order_id=second)])),
        U_TX: _tx_html([_row("January 20, 2026", "-$7.00")]),
    }
    records, warnings = _list(_transport(routes), since="2026-01-05", before="2026-02-01")
    assert (_amounts(records), warnings) == (["-43.20", "-7.00", "2.00"], [])
