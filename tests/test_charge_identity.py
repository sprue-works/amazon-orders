"""One record and one ID per charge, also when Amazon changes its date (#49). Synthetic pages only."""

from __future__ import annotations

from collections.abc import Callable
import datetime as _dt
import itertools
import os
from pathlib import Path

import pytest
from test_fetch import MockBrowserTransport, _fast_fetcher

from amazon_orders.contract import ChargeData, RefundData, SnapshotRecord
from amazon_orders.fetch import FetchedPage
from amazon_orders.html import parse_page, parse_pages
from amazon_orders.query import list_snapshots
from amazon_orders.sources import LocalHtmlSource, PageDocument

ORDER = "111-0000001-0000001"
OTHER = "111-0000002-0000002"
VISA = "Visa ending in 4444"
MASTERCARD = "Mastercard ending in 3333"

T1 = "2026-03-15T12:00:00Z"
T2 = "2026-03-15T12:00:20Z"
T3 = "2026-03-17T12:00:00Z"

Row = str
Read = Callable[..., list[SnapshotRecord]]


def _row(
    day: int | None,
    status: str = "Completed",
    *,
    amount: str = "-$10.00",
    card: str = VISA,
    orders: str = ORDER,
    tx_id: str = "",
) -> Row:
    """One transaction dated `day` of March 2026."""
    date = "" if day is None else f"2026-03-{day:02d}"
    attr = f' data-transaction-id="{tx_id}"' if tx_id else ""
    return (
        f'<tr class="transaction-row"{attr}><td class="tx-date">{date}</td><td class="tx-status">{status}</td>'
        f'<td class="tx-tender">{card}</td><td class="tx-orders">{orders}</td><td class="tx-amount">{amount}</td></tr>'
    )


def _tx_html(rows: list[Row], *, next_page: str = "") -> str:
    empty = "" if rows else "<p>0 transactions</p>"
    return (
        '<!DOCTYPE html><html lang="en"><head><title>Your Payments - Transactions</title></head><body>'
        '<main class="transactions-container"><h1>Related Transactions</h1>'
        f'<table class="transactions"><tbody>{"".join(rows)}</tbody></table>{empty}{next_page}</main></body></html>'
    )


def _order_html(order_id: str, *, link: bool) -> str:
    tx_link = f'<a href="/cpe/yourpayments/transactions?orderId={order_id}">Transactions</a>' if link else ""
    return (
        '<!DOCTYPE html><html lang="en"><head><title>Order Details</title></head><body>'
        '<main id="orderDetails" class="order-details"><h1>Order Details</h1><div class="order-header">'
        '<span class="order-date">Ordered on March 1, 2026</span>'
        f'<span class="order-id">Order # {order_id}</span></div>'
        '<div class="order-item"><a class="item-title" href="/dp/B000SYN001">Example Item</a>'
        f'<span class="item-qty">Qty: 1</span><span class="unit-price">$10.00</span></div>{tx_link}</main></body></html>'
    )


def _transactions(records: tuple[SnapshotRecord, ...]) -> list[SnapshotRecord]:
    return [r for r in records if r.kind != "order"]


def _read_in_browser(
    own: list[Row], general: list[Row], *, own_at: str = T1, general_at: str = T2, controls: str = ""
) -> list[SnapshotRecord]:
    """List two orders: one links to its own transactions page, the other needs the general list."""
    base = "https://www.amazon.com"
    cards = "".join(
        '<article class="order-card"><div class="order-header"><span class="order-date">Order Placed: March 1, 2026'
        f'</span><span class="order-id">Order # {oid}</span></div></article>'
        for oid in (ORDER, OTHER)
    )
    pages = {
        f"{base}/your-orders/orders": (
            '<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>'
            f'<main id="ordersContainer" class="order-history">{cards}</main></body></html>',
            T1,
        ),
        f"{base}/gp/your-account/order-details?orderID={ORDER}": (_order_html(ORDER, link=True), T1),
        f"{base}/gp/your-account/order-details?orderID={OTHER}": (_order_html(OTHER, link=False), T1),
        f"{base}/cpe/yourpayments/transactions?orderId={ORDER}": (_tx_html(own, next_page=controls), own_at),
        f"{base}/cpe/yourpayments/transactions": (_tx_html(general, next_page=controls), general_at),
    }
    transport = MockBrowserTransport(
        {url: FetchedPage(url=url, html=html, observed_at=at) for url, (html, at) in pages.items()}
    )
    with _fast_fetcher(transport) as fetcher:
        return _transactions(list_snapshots(fetcher, since="2026-03-01", before="2026-04-01"))


@pytest.fixture(params=["saved", "saved-reversed", "browser"])
def read(request: pytest.FixtureRequest, tmp_path: Path) -> Read:
    """Read an order's own transactions page and the general list, and return the charges and refunds."""
    if request.param == "browser":
        return _read_in_browser

    def _read_saved(
        own: list[Row], general: list[Row], *, own_at: str = T1, general_at: str = T2
    ) -> list[SnapshotRecord]:
        files = [
            ("order.html", _order_html(ORDER, link=True), T1),
            ("other.html", _order_html(OTHER, link=False), T1),
            ("own.html", _tx_html(own), own_at),
            ("list.html", _tx_html(general), general_at),
        ]
        paths = []
        for name, html, at in files:
            path = tmp_path / name
            path.write_text(html, encoding="utf-8")
            seconds = _dt.datetime.fromisoformat(at).timestamp()
            os.utime(path, (seconds, seconds))
            paths.append(path)
        if request.param == "saved-reversed":
            paths.reverse()
        return _transactions(list_snapshots(LocalHtmlSource(paths), since="2026-03-01", before="2026-04-01"))

    return _read_saved


def _parse(*pages: list[Row], next_pages: tuple[str, ...] = ()) -> list[SnapshotRecord]:
    """Combine any number of saved pages, and check that their order does not matter."""
    docs = [
        PageDocument(html=_tx_html(rows, next_page=controls), observed_at=T1)
        for rows, controls in itertools.zip_longest(pages, next_pages, fillvalue="")
    ]
    first, *rest = [parse_pages(order) for order in itertools.permutations(docs)]
    assert all(records == first for records in rest)
    return list(first)


def _seen(records: list[SnapshotRecord]) -> list[tuple[int | None, str]]:
    out: list[tuple[int | None, str]] = []
    for r in records:
        assert isinstance(r.data, (ChargeData, RefundData))
        out.append((r.data.date.day if r.data.date else None, r.data.status))
    return out


def _id_by_day(records: list[SnapshotRecord]) -> dict[int | None, str]:
    return {day: r.id for r, (day, _status) in zip(records, _seen(records), strict=True)}


# --- One record per charge -------------------------------------------------


@pytest.mark.parametrize("amount", ["-$10.00", "+$10.00"])
def test_one_charge_dated_a_day_apart_on_two_pages_is_one_record(read: Read, amount: str) -> None:
    records = read([_row(10, amount=amount)], [_row(11, amount=amount)])
    assert _seen(records) == [(11, "completed")]
    assert records[0].kind == ("charge" if amount.startswith("-") else "refund")


def test_pending_on_one_page_and_completed_on_the_other_is_one_charge(read: Read) -> None:
    assert _seen(read([_row(5, "Pending")], [_row(13)])) == [(13, "completed")]


@pytest.mark.parametrize(("last_day", "expected"), [(15, 1), (16, 2)])
def test_dates_up_to_14_days_apart_are_one_charge(read: Read, last_day: int, expected: int) -> None:
    assert len(read([_row(1)], [_row(last_day)])) == expected


@pytest.mark.parametrize(
    ("own_days", "list_days", "expected"),
    [
        ((10, 20), (10, 21), [10, 21]),
        ((10, 12), (11, 13), [11, 13]),
        ((10, 11), (11, 12), [11, 12]),
        ((10, 10), (11, 11), [11, 11]),
        ((10, 10), (10, 11), [10, 11]),
        ((5, 5), (13, 13), [13, 13]),
        ((5, 6), (13, 14), [13, 14]),
    ],
)
def test_two_equal_charges_on_both_pages_stay_two(
    read: Read, own_days: tuple[int, int], list_days: tuple[int, int], expected: list[int]
) -> None:
    records = read([_row(d) for d in own_days], [_row(d) for d in list_days])
    assert [day for day, _ in _seen(records)] == expected
    assert len({r.id for r in records}) == 2


def test_one_row_against_two_is_two_charges_and_the_closest_date_pairs(read: Read) -> None:
    assert _seen(read([_row(10, "Pending")], [_row(12), _row(20)], own_at=T3)) == [
        (10, "pending"),
        (20, "completed"),
    ]
    assert _seen(read([_row(18, "Pending"), _row(5, "Pending")], [_row(20)])) == [
        (5, "pending"),
        (20, "completed"),
    ]


def test_equal_charges_that_both_moved_far_can_leave_one_charge_twice(read: Read) -> None:
    """A known limit: the 10th and 11th are closest and pair, and the 1st and 21st are then too far apart."""
    assert [day for day, _ in _seen(read([_row(1), _row(11)], [_row(10), _row(21)]))] == [1, 10, 21]


def test_equal_charges_on_one_page_stay_two(read: Read) -> None:
    assert len(read([], [_row(10), _row(11)])) == 2


def test_equal_charges_on_consecutive_pages_of_one_list_stay_two() -> None:
    base = "https://www.amazon.com"
    first = _tx_html([_row(11)], next_page='<a rel="next" href="/cpe/yourpayments/transactions?page=2">Next page</a>')
    pages = {
        f"{base}/gp/your-account/order-details?orderID={ORDER}": _order_html(ORDER, link=False),
        f"{base}/cpe/yourpayments/transactions": first,
        f"{base}/cpe/yourpayments/transactions?page=2": _tx_html([_row(10)]),
    }
    transport = MockBrowserTransport(
        {url: FetchedPage(url=url, html=html, observed_at=T1) for url, html in pages.items()}
    )
    with _fast_fetcher(transport) as fetcher:
        docs = fetcher.fetch_order_pages(ORDER)
    assert _seen(_transactions(parse_pages(docs))) == [(10, "completed"), (11, "completed")]
    # A saved copy of the same charges, read after them, adds nothing.
    saved = PageDocument(html=_tx_html([_row(12), _row(11)]), observed_at=T3)
    assert _seen(_transactions(parse_pages([*docs, saved]))) == [(11, "completed"), (12, "completed")]


NEXT = '<a rel="next" href="/cpe/yourpayments/transactions?page=2">Next page</a>'
PREVIOUS = '<a href="/cpe/yourpayments/transactions">Previous</a>'


@pytest.mark.parametrize(
    ("own_controls", "list_controls", "expected"),
    [(NEXT, PREVIOUS, [10, 11]), (NEXT, "", [11]), ("", NEXT, [11]), ("", "", [11])],
)
def test_only_saved_pages_that_can_be_parts_of_one_list_keep_moved_dates_apart(
    own_controls: str, list_controls: str, expected: list[int]
) -> None:
    records = _parse([_row(10)], [_row(11)], next_pages=(own_controls, list_controls))
    assert [day for day, _ in _seen(records)] == expected


def test_a_third_page_does_not_join_two_parts_of_one_list() -> None:
    assert [day for day, _ in _seen(_parse([_row(10)], [_row(10)], [_row(11)], next_pages=(NEXT, "", PREVIOUS)))] == [10, 11]


def test_two_saved_pages_with_list_controls_still_pair_the_same_date() -> None:
    assert len(_parse([_row(10)], [_row(10)], next_pages=(NEXT, PREVIOUS))) == 1


def test_two_browser_lists_with_list_controls_still_pair_moved_dates() -> None:
    """The order's own page and the general list in one browser run, both with a page control."""
    assert parse_page(PageDocument(html=_tx_html([_row(10)], next_page=PREVIOUS), observed_at=T1)).has_pagination
    assert _seen(_read_in_browser([_row(10)], [_row(11)], controls=PREVIOUS)) == [(11, "completed")]


@pytest.mark.parametrize(
    "other",
    [
        _row(11, amount="-$10.01"),
        _row(11, amount="+$10.00"),
        _row(11, amount="-€10.00"),
        _row(11, card="Mastercard ending in 4444"),
        _row(11, card="Visa ending in 5555"),
        _row(11, card="Gift card"),
        _row(11, orders=OTHER),
        _row(None),
    ],
    ids=["amount", "refund", "currency", "network", "last4", "payment-type", "order", "no-date"],
)
def test_different_rows_stay_two(read: Read, other: Row) -> None:
    assert len(read([_row(10)], [other])) == 2


def test_one_of_two_equal_charges_on_each_page_counts_as_one(read: Read) -> None:
    """A known limit: nothing shows that these are two charges."""
    assert len(read([_row(5)], [_row(12)])) == 1


def test_a_row_without_an_order_stays_apart_when_its_date_differs() -> None:
    assert len(_parse([_row(10)], [_row(11, orders="")])) == 2


@pytest.mark.parametrize("partial", ["", "Visa", "Card ending in 4444"])
@pytest.mark.parametrize("day", [10, 11])
def test_a_missing_card_is_no_conflict_and_the_known_card_is_kept(read: Read, partial: str, day: int) -> None:
    for own, general in ((VISA, partial), (partial, VISA)):
        (record,) = read([_row(10, card=own)], [_row(day, card=general)])
        assert isinstance(record.data, ChargeData) and record.data.tender is not None
        assert (record.data.tender.network, record.data.tender.last4) == ("Visa", "4444")


@pytest.mark.parametrize(
    ("card", "expected"), [("Visa", ("card", "Visa", None)), ("Gift card", ("gift_card", None, None))]
)
def test_the_same_incomplete_payment_method_on_both_pages_stays_as_it_is(
    read: Read, card: str, expected: tuple[str, str | None, str | None]
) -> None:
    (record,) = read([_row(10, card=card)], [_row(11, card=card)])
    assert isinstance(record.data, ChargeData) and record.data.tender is not None
    tender = record.data.tender
    assert (tender.type, tender.network, tender.last4) == expected


def test_rows_that_share_one_of_two_orders_are_one_charge(read: Read) -> None:
    (record,) = read([_row(10)], [_row(11, orders=f"{ORDER}, {OTHER}")])
    assert record.data.links.orders is not None
    assert [link.order_id for link in record.data.links.orders] == [ORDER, OTHER]


def test_a_merged_charge_names_the_orders_of_both_rows() -> None:
    third = "111-0000003-0000003"
    (record,) = _parse([_row(10, orders=f"{ORDER}, {OTHER}")], [_row(11, orders=f"{ORDER}, {third}")])
    assert [link.order_id for link in record.data.links.orders or ()] == [ORDER, OTHER, third]


def test_equally_close_rows_pair_with_the_same_orders() -> None:
    both = f"{ORDER}, {OTHER}"
    records = _parse([_row(10)], [_row(9, orders=both), _row(11)])
    assert [(day, len(r.data.links.orders or ())) for r, (day, _) in zip(records, _seen(records), strict=True)] == [
        (9, 2),
        (11, 1),
    ]


def test_the_newest_reading_gives_status_and_date(read: Read) -> None:
    assert _seen(read([_row(5, "Pending")], [_row(13)], own_at=T3)) == [(5, "pending")]


@pytest.mark.parametrize(
    ("rows", "expected"),
    [
        ((_row(13, "Pending"), _row(5)), (5, "completed")),
        ((_row(5), _row(13)), (13, "completed")),
        ((_row(5, "Failed"), _row(13, "Pending")), (13, "pending")),
        ((_row(5, "Cancelled"), _row(13, "Pending")), (13, "pending")),
        ((_row(5, "Pending"), _row(13, "Failed")), (13, "failed")),
        ((_row(13, "Pending", orders=f"{ORDER}, {OTHER}"), _row(5)), (5, "completed")),
        ((_row(5, orders=f"{ORDER}, {OTHER}"), _row(13)), (13, "completed")),
    ],
)
def test_pages_read_at_the_same_time_prefer_completed_then_the_later_date(
    rows: tuple[Row, Row], expected: tuple[int, str]
) -> None:
    assert _seen(_parse([rows[0]], [rows[1]])) == [expected]


@pytest.mark.parametrize(
    ("days", "expected"),
    [((10, 11, 12), [12]), ((1, 8, 15), [15]), ((1, 11, 21), [11, 21]), ((1, 12, 21), [1, 21])],
)
def test_all_rows_of_one_charge_on_three_pages_lie_within_14_days(
    days: tuple[int, int, int], expected: list[int]
) -> None:
    assert [day for day, _ in _seen(_parse(*[[_row(day)] for day in days]))] == expected


def test_a_row_without_a_card_never_joins_two_cards() -> None:
    assert len(_parse([_row(10)], [_row(11, card="")], [_row(12, card=MASTERCARD)])) == 2
    assert len(_parse([_row(10, card="")], [_row(11)], [_row(12, card=MASTERCARD)])) == 2


def test_pages_that_differ_only_in_a_card_do_not_make_the_page_order_matter() -> None:
    third = "111-0000003-0000003"
    _parse(
        [_row(10, orders=f"{ORDER}, {OTHER}"), _row(10, orders=f"{ORDER}, {third}")],
        [_row(10), _row(11, orders=OTHER)],
        [_row(10), _row(11, orders=OTHER, card=MASTERCARD)],
    )


def test_page_controls_do_not_make_the_page_order_matter() -> None:
    third = "111-0000003-0000003"
    _parse(
        [_row(10, orders=f"{ORDER}, {OTHER}"), _row(10, orders=f"{ORDER}, {third}")],
        [_row(10)],
        [_row(10)],
        [_row(11, orders=OTHER)],
        next_pages=("", "", NEXT, PREVIOUS),
    )
    _parse([_row(9)], [_row(9)], [_row(9), _row(9)], [_row(9), _row(10)], next_pages=("", NEXT, "", NEXT))


@pytest.mark.parametrize("missing_day", [10, 11])
def test_a_row_without_a_card_leaves_the_known_card_its_only_match(read: Read, missing_day: int) -> None:
    records = read([_row(10), _row(10, card=MASTERCARD)], [_row(missing_day, card=""), _row(11, card=MASTERCARD)])
    assert [r.data.tender and r.data.tender.network for r in records].count("Visa") == 1
    assert [r.data.tender and r.data.tender.network for r in records].count("Mastercard") == 1
    assert len(records) == 2


def test_same_date_rows_on_three_pages_stay_together_so_that_two_charges_stay_two() -> None:
    assert _seen(_parse([_row(10), _row(11)], [_row(11), _row(11)], [_row(10), _row(11)])) == [
        (11, "completed"),
        (11, "completed"),
    ]


def test_more_readings_of_one_charge_do_not_take_the_match_of_another() -> None:
    records = _parse(
        [_row(10), _row(10, card=MASTERCARD)],
        [_row(11, card=""), _row(12)],
        [_row(14, card=MASTERCARD)],
        [_row(16, card=MASTERCARD)],
    )
    assert [(day, r.data.tender and r.data.tender.network) for r, (day, _) in zip(records, _seen(records), strict=True)] == [
        (12, "Visa"),
        (16, "Mastercard"),
    ]


def test_a_charge_that_moved_twice_pairs_by_its_closest_date() -> None:
    pages = [[_row(1), _row(10)], [_row(3)], [_row(6)]]
    docs = [PageDocument(html=_tx_html(rows), observed_at=at) for rows, at in zip(pages, (T1, T2, T3), strict=True)]
    assert [day for day, _ in _seen(list(parse_pages(docs)))] == [6, 10]


def test_a_same_date_match_wins_for_a_referenced_charge_that_moved() -> None:
    pages = [
        [_row(1, "Pending", tx_id="TX-SYN-1")],
        [_row(10, tx_id="TX-SYN-1"), _row(11)],
        [_row(10, "Pending", card="")],
    ]
    docs = [PageDocument(html=_tx_html(rows), observed_at=at) for rows, at in zip(pages, (T1, T2, T3), strict=True)]
    assert _seen(list(parse_pages(docs))) == [(10, "pending"), (11, "completed")]


def test_two_spellings_of_one_time_count_as_the_same_time(read: Read) -> None:
    records = read([_row(10, "Pending")], [_row(11)], own_at=T1, general_at=T1.replace("Z", ".000Z"))
    assert _seen(records) == [(11, "completed")]


@pytest.mark.parametrize(
    ("amount", "expected"),
    [("-$10.00", [("TX-SYN-1", "-11.00"), (None, "-10.00")]), ("-$11.00", [("TX-SYN-1", "-11.00")])],
)
def test_a_referenced_charge_whose_amount_changed_pairs_by_its_newest_amount(
    amount: str, expected: list[tuple[str | None, str]]
) -> None:
    pages = [
        [_row(10, "Pending", tx_id="TX-SYN-1")],
        [_row(11, amount="-$11.00", tx_id="TX-SYN-1")],
        [_row(12, amount=amount)],
    ]
    records = parse_pages(
        PageDocument(html=_tx_html(rows), observed_at=at) for rows, at in zip(pages, (T1, T2, T3), strict=True)
    )
    assert [(r.source_id, str(r.data.amount.amount)) for r in records] == expected


def test_a_referenced_charge_with_two_cards_never_mixes_them() -> None:
    old = PageDocument(html=_tx_html([_row(10, tx_id="TX-SYN-1")]), observed_at=T1)
    new = PageDocument(html=_tx_html([_row(10, tx_id="TX-SYN-1", card="Mastercard")]), observed_at=T2)
    (record,) = parse_pages([old, new])
    assert record.data.tender is not None
    assert (record.data.tender.network, record.data.tender.last4) == ("Mastercard", None)


def test_amazons_own_reference_still_decides() -> None:
    assert len(_parse([_row(10, tx_id="TX-SYN-1")], [_row(11, tx_id="TX-SYN-2")])) == 2
    (record,) = _parse([_row(10, tx_id="TX-SYN-1")], [_row(11)])
    assert record.source_id == "TX-SYN-1"


# --- Stable IDs ------------------------------------------------------------


@pytest.mark.parametrize("amount", ["-$10.00", "+$10.00"])
def test_id_stays_when_a_pending_charge_completes_with_a_new_date(read: Read, amount: str) -> None:
    (pending,) = read([_row(5, "Pending", amount=amount)], [_row(5, "Pending", amount=amount)])
    (completed,) = read([_row(13, amount=amount)], [_row(13, amount=amount)])
    (moved,) = read([_row(5, "Pending", amount=amount)], [_row(13, amount=amount)])
    (undated,) = read([], [_row(None, amount=amount)])
    assert pending.id == completed.id == moved.id == undated.id


def test_a_later_equal_charge_does_not_change_the_id_of_an_earlier_one(read: Read) -> None:
    (alone,) = read([], [_row(10)])
    ids = _id_by_day(read([], [_row(None), _row(20), _row(10), _row(25, "Pending")]))
    assert ids[10] == alone.id
    assert len(set(ids.values())) == 4
    without_undated = _id_by_day(read([], [_row(20), _row(10), _row(25, "Pending")]))
    assert without_undated == {day: ids[day] for day in (10, 20, 25)}


def test_a_failed_charge_keeps_its_id_when_an_equal_one_on_the_same_day_completes(read: Read) -> None:
    before, after = (
        {status: r.id for r, (_, status) in zip(records, _seen(records), strict=True)}
        for records in (read([], [_row(10, "Failed"), _row(10, retry)]) for retry in ("Pending", "Completed"))
    )
    assert (after["failed"], after["completed"]) == (before["failed"], before["pending"])


def test_ids_of_different_charges_differ_in_one_run_and_in_separate_runs() -> None:
    rows = [
        _row(10),
        _row(10, amount="-$10.01"),
        _row(10, amount="-€10.00"),
        _row(10, card=""),
        _row(10, card="Gift card"),
        _row(10, card="Mastercard ending in 4444"),
        _row(10, card="Visa ending in 5555"),
        _row(10, orders=OTHER),
        _row(10, orders=f"{ORDER}, {OTHER}"),
        _row(10, orders=""),
        _row(10, amount="+$10.00"),
    ]
    together = {r.id for r in _parse(rows)}
    assert len(together) == len(rows)
    assert {_parse([row])[0].id for row in rows} == together
    # The prefix also tells a charge from a refund, so compare the rest.
    assert len({record_id.split("_")[1] for record_id in together}) == len(rows)


def test_ids_without_an_order_or_from_amazons_reference_are_unchanged() -> None:
    """These values were read from the version before #49."""
    records = _parse(
        [_row(10, orders=""), _row(10, orders=""), _row(None, orders="", amount="-$7.00"), _row(10, tx_id="TX-SYN-1")]
    )
    assert sorted(r.id for r in records) == [
        "chg_33859038e6f1ed36",
        "chg_4474ae02375c8655",
        "chg_a7baf181a5575f6f",
        "chg_afeeb5809c929a50",
    ]
