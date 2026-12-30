"""Issue #38: digital and subscription orders, and warnings for orders that are left out (synthetic data only)."""

from __future__ import annotations

import datetime as _dt
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from amazon_orders.contract import OrderData, SnapshotRecord
from amazon_orders.fetch import BrowserFetchError, FetchedPage
from amazon_orders.fetch.cdp import _needs_hydration_wait
from amazon_orders.fetch.errors import AmazonObjectionError
from amazon_orders.fetch.urls import is_recognized_page_url, resolve_allowlisted_link, validate_amazon_url
from amazon_orders.html import parse_pages
from amazon_orders.html.parsers import parse_page
from amazon_orders.query import list_snapshots
from amazon_orders.sanitize import sanitize_html
from amazon_orders.sources import LocalHtmlSource, PageDocument

from test_fetch import (
    FakeLoopbackCdpServer,
    MockBrowserTransport,
    OBS_T1,
    _fast_fetcher,
    _fixture_html,
)

BASE = "https://www.amazon.com"
U_MAIN = f"{BASE}/your-orders/orders"
U_DIGITAL = f"{BASE}/your-orders/orders?orderFilter=digital"
U_DIGITAL_2026 = f"{U_MAIN}?timeFilter=year-2026&orderFilter=digital"
U_DIGITAL_2025 = f"{U_MAIN}?timeFilter=year-2025&orderFilter=digital"
U_TX = f"{BASE}/cpe/yourpayments/transactions"
D1 = "D01-1111111-1111111"
D2 = "D01-2222222-2222222"
R1 = "111-0000001-0000001"

SUBSCRIPTION_DATE = """
  <div><span>Subscription charged on</span></div>
  <div><span>January 23, 2026 <i class="a-icon a-icon-text-separator"></i></span></div>"""

EMPTY_TX = """<html><head><title>Your Payments - Transactions</title></head><body>
<main class="transactions-container"><h1>Related Transactions</h1><p>0 transactions</p></main></body></html>"""


def _summary(rows: list[tuple[str, str]]) -> str:
    return "<ul>" + "".join(
        f"""<li><div class="a-row od-line-item-row">
        <div class="od-line-item-row-label"><span>{label}</span></div>
        <div class="od-line-item-row-content"><span>{amount}</span></div></div></li>"""
        for label, amount in rows
    ) + "</ul>"


SUBSCRIPTION_ROWS = [
    ("Item(s) Subtotal:", "$10.00"),
    ("Total Before Tax:", "$10.00"),
    ("Tax Collected:", "$0.90"),
    ("Total for this Order:", "$10.90"),
]


def _order_page(
    order_id: str = D1,
    *,
    date_html: str = SUBSCRIPTION_DATE,
    rows: list[tuple[str, str]] = SUBSCRIPTION_ROWS,
    extra: str = "",
) -> str:
    return f"""<!DOCTYPE html><html lang="en-us"><head><title>Order Details</title></head><body>
    <div id="orderDetails"><h1>Order Details</h1>
      <div class="a-row"><div class="a-column a-span9">{date_html}
        <div><span>Order #</span></div>
        <div><span>{order_id}</span></div>
      </div></div>
      <div id="od-subtotals">{_summary(rows)}</div>{extra}
    </div></body></html>"""


def _card(
    order_id: str,
    *,
    date: str | None = "January 23, 2026",
    link: str | None = "details",
    label: str = "Subscription charged on",
) -> str:
    """One card of the Digital Orders list, as described in the issue."""

    def _item(label: str, value: str) -> str:
        return f"""<li class="order-header__header-list-item">
          <div class="a-row a-size-mini"><span class="a-color-secondary a-text-caps">{label}</span></div>
          <div class="a-row"><span class="a-size-base a-color-secondary aok-break-word">{value}</span></div></li>"""

    href = _details_url(order_id).replace("&", "&amp;") if link == "details" else link
    link_html = f'<a href="{href}">View order details</a>' if href else ""
    return f"""<div class="order-card js-order-card"><div class="a-box-group"><div class="a-box order-header">
      <ul class="order-header__header-list">{_item(label, date) if date else ""}{_item("Total", "$10.90")}
      <li class="order-header__header-list-item"><div class="yohtmlc-order-id"><span>Order #</span>
        <span dir="ltr">{order_id}</span></div></li>
      <li class="order-header__header-list-item yohtmlc-order-level-connections">{link_html}
        <a href="{BASE}/gp/css/summary/print.html?orderID={order_id}&amp;ref=ppx_example_351">View invoice</a></li>
      </ul></div><div class="a-box"><a href="/dp/B000SUB001">Example Plan</a></div></div></div>"""


def _list_page(*cards: str, selected: str = "months-3", years: tuple[int, ...] = (2026, 2025), extra: str = "") -> str:
    options = "".join(
        f'<option value="{value}"{" selected" if value == selected else ""}>{value}</option>'
        for value in ("last30", "months-3", *(f"year-{y}" for y in years))
    )
    body = "".join(cards) or "<p>0 orders placed</p>"
    return f"""<!DOCTYPE html><html lang="en-us"><head><title>Your Orders</title></head><body>
    <h1>Your Orders</h1><select id="time-filter">{options}</select>{body}{extra}</body></html>"""


MAIN_EMPTY = """<html lang="en-us"><head><title>Your Orders</title></head><body>
<main id="ordersContainer" class="order-history"><p>0 orders</p></main></body></html>"""
MAIN_ONE = f"""<html lang="en-us"><head><title>Your Orders</title></head><body>
<main id="ordersContainer" class="order-history"><article class="order-card"><div class="order-header">
<span class="order-date">Order Placed: January 10, 2026</span><span class="order-total">Total: $43.20</span>
<span class="order-id">Order # {R1}</span></div></article></main></body></html>"""
U_R1 = f"{BASE}/gp/your-account/order-details?orderID={R1}"


def _details_url(order_id: str) -> str:
    return f"{BASE}/gp/css/order-details?orderID={order_id}&ref=ppx_example_351"


def _transport(routes: dict[str, Any]) -> MockBrowserTransport:
    """Each route is HTML, `(final_url, html)` for a redirect, or an exception to raise."""
    pages: dict[str, FetchedPage | Exception] = {}
    for url, route in {U_MAIN: MAIN_EMPTY, U_TX: EMPTY_TX, **routes}.items():
        if isinstance(route, Exception):
            pages[url] = route
        else:
            final, html = route if isinstance(route, tuple) else (url, route)
            pages[url] = FetchedPage(url=final, html=html, observed_at=OBS_T1)
    return MockBrowserTransport(pages)


def _list(
    transport: MockBrowserTransport, *, since: str | None = "2026-01-01", before: str | None = None, **kwargs: Any
) -> tuple[tuple[SnapshotRecord, ...], list[tuple[str, str]]]:
    warnings: list[tuple[str, str]] = []

    def _warn(code: str, message: str) -> None:
        warnings.append((code, message))

    with _fast_fetcher(transport, warning_callback=_warn, **kwargs) as fetcher:
        records = list_snapshots(fetcher, since=since, before=before, warning_callback=_warn)
    return records, warnings


def _order_ids(records: tuple[SnapshotRecord, ...]) -> list[str]:
    return sorted(r.id for r in records if r.kind == "order")


def _parse_one(html: str) -> OrderData:
    (record,) = parse_pages([PageDocument(html=html, observed_at=OBS_T1)])
    assert isinstance(record.data, OrderData)
    return record.data


# ---------------------------------------------------------------------------
# Order pages, list cards and the sanitizer
# ---------------------------------------------------------------------------


def test_subscription_page_has_date_and_complete_summary() -> None:
    data = _parse_one(_order_page())
    assert data.placed == _dt.date(2026, 1, 23)
    assert [(a.type, a.amount.amount) for a in data.adjustments or ()] == [("tax", Decimal("0.90"))]
    assert data.coverage.adjustments is not None and data.coverage.adjustments.state == "complete"
    assert data.coverage.totals is not None and data.coverage.totals.state == "complete"
    totals = {t.label: (t.value.amount, t.basis) for t in data.totals or ()}
    assert totals["Total for this Order"] == (Decimal("10.90"), "before_tenders")


def test_total_for_this_order_that_does_not_add_up_is_partial() -> None:
    data = _parse_one(_order_page(rows=[*SUBSCRIPTION_ROWS[:-1], ("Total for this Order:", "$12.00")]))
    assert data.coverage.adjustments is not None and data.coverage.adjustments.state == "partial"


def test_total_for_this_order_after_a_gift_card_is_the_remaining_amount() -> None:
    rows = [*SUBSCRIPTION_ROWS[:-1], ("Gift Card Amount:", "-$4.00"), ("Total for this Order:", "$6.90")]
    data = _parse_one(_order_page(rows=rows))
    total = next(t for t in data.totals or () if t.label == "Total for this Order")
    assert total.basis == "remaining_due"
    assert data.coverage.totals is not None and data.coverage.totals.state == "complete"


@pytest.mark.parametrize(
    "date_html",
    [
        "<div><span>Subscription charged on January 23, 2026</span></div>",
        "<div><span>Subscription charged on: January 23, 2026</span></div>",
        "<div><span>Subscription charged on</span> <span>January 23, 2026</span></div>",
        "<span>Subscription charged on</span><span>January 23, 2026</span>",
    ],
)
def test_subscription_date_layouts_on_pages_and_cards(date_html: str) -> None:
    assert _parse_one(_order_page(date_html=date_html)).placed == _dt.date(2026, 1, 23)
    card = _card(D1, date=None).replace("header-list\">", f'header-list"><li>{date_html}</li>', 1)
    assert _parse_one(_list_page(card)).placed == _dt.date(2026, 1, 23)


@pytest.mark.parametrize(
    "date_html",
    [
        "<div><span>Next subscription charged on February 23, 2026</span></div>",
        "<div>Next <span>subscription charged on</span> <span>February 23, 2026</span></div>",
        "<div><span>Next</span><span>Subscription charged on</span><span>February 23, 2026</span></div>",
        "<div><span>Next</span><span><span>Subscription charged on</span><span>February 23, 2026</span></span></div>",
        "<div>Previous</div><div><span>Subscription charged on</span> <span>December 23, 2025</span></div>",
        "<div><span>Subscription charged on</span></div><div><span>Renews February 23, 2026</span></div>",
        "<div><span>Subscription charged on a later date. Renews February 23, 2026</span></div>",
    ],
)
def test_other_dates_near_the_subscription_label_are_not_used(date_html: str) -> None:
    assert _parse_one(_order_page(date_html=date_html)).placed is None


@pytest.mark.parametrize(
    "other",
    [
        "<p>Subscription first ordered on January 23, 2025</p>",
        "<div><span>Order placed</span></div><div><span>January 23, 2025</span></div>",
        '<span class="order-date">January 23, 2025</span>',
    ],
)
def test_subscription_charge_date_outranks_other_dates(other: str) -> None:
    for date_html in (other + SUBSCRIPTION_DATE, SUBSCRIPTION_DATE + other):
        assert _parse_one(_order_page(date_html=date_html)).placed == _dt.date(2026, 1, 23)


def test_subscription_charge_date_outranks_other_dates_across_the_page_and_the_card() -> None:
    first_ordered = "<p>Subscription first ordered on January 23, 2025</p>"
    outside = _order_page(date_html=first_ordered).replace(
        '<div id="orderDetails">', f'<div>{SUBSCRIPTION_DATE}</div><div id="orderDetails">'
    )
    assert _parse_one(outside).placed == _dt.date(2026, 1, 23)
    t = _transport({U_DIGITAL: _list_page(_card(D1)), _details_url(D1): _order_page(date_html=first_ordered)})
    records, warnings = _list(t, before="2026-02-01")
    assert [r.data.placed for r in records if isinstance(r.data, OrderData)] == [_dt.date(2026, 1, 23)]
    assert warnings == []


def test_sanitizer_keeps_subscription_labels() -> None:
    clean = sanitize_html(_order_page()).html
    for label in ("Subscription charged on", "Tax Collected:", "Total for this Order:"):
        assert f"<span>{label}</span>" in clean
    data = _parse_one(clean)
    assert data.placed == _dt.date(2026, 1, 23)
    assert data.coverage.totals is not None and data.coverage.totals.state == "complete"
    one_node = sanitize_html("<p>Subscription charged on January 23, 2026</p>").html
    assert "Subscription charged on January 23, 2026" in one_node
    assert "charged" not in sanitize_html("<p>Subscription charged on Morgan's card</p>").html


@pytest.mark.parametrize("label", ["Subscription charged on", "Order Placed"])
def test_digital_list_card_fields(label: str) -> None:
    data = _parse_one(_list_page(_card(D1, label=label)))
    assert data.placed == _dt.date(2026, 1, 23)
    assert [t.value.amount for t in data.totals or ()] == [Decimal("10.90")]


def test_css_order_details_address_has_the_usual_strict_checks() -> None:
    for good in (_details_url(D1), f"{BASE}/gp/css/order-details/ref=abc?orderID={D1}"):
        assert validate_amazon_url(good, marketplace="www.amazon.com", allowed_kinds=("order_details",)) == good
        assert is_recognized_page_url(good, marketplace="www.amazon.com")
    for bad in (
        f"http://www.amazon.com/gp/css/order-details?orderID={D1}",
        f"https://www.amazon.com.evil.example/gp/css/order-details?orderID={D1}",
        f"{BASE}/gp/css/order-details/edit?orderID={D1}",
        f"{BASE}/gp/css/order-details-x?orderID={D1}",
        f"{BASE}/gp/css/../css/order-details?orderID={D1}",
    ):
        with pytest.raises(BrowserFetchError):
            validate_amazon_url(bad, marketplace="www.amazon.com", allowed_kinds=("order_details",))
    # A link for another order is never used.
    assert resolve_allowlisted_link(
        _details_url(D2), base_url=U_DIGITAL, marketplace="www.amazon.com",
        allowed_kinds=("order_details",), expected_order_id=D1,
    ) is None


def test_css_order_details_link_counts_as_a_transaction_order_link_and_is_kept_by_the_sanitizer() -> None:
    page = _fixture_html("related_transactions_multi_group.html").replace(
        f"Order #{R1}", f'<a href="/gp/css/order-details?orderID={R1}">Order</a>'
    )
    (row,) = parse_page(PageDocument(html=page, observed_at=OBS_T1)).transactions
    assert [link.order_id for link in row.order_links] == [R1]
    assert 'href="/gp/css/order-details"' in sanitize_html(f'<a href="{_details_url(D1)}">View order details</a>').html
    loading = f'<div id="cpefront-mpo-widget"><a href="{_details_url(D1)}"><div>Loading...</div></a></div>'
    assert _needs_hydration_wait(loading) is True
    ready = loading.replace("Loading...", "Visa</div><div>-$3.00")
    assert _needs_hydration_wait(ready) is False


@pytest.mark.parametrize("path", ["order-details-promo", "order-details/edit", "order-details"])
def test_css_order_details_link_without_an_order_id_is_not_a_payment(path: str) -> None:
    promo = (
        f'<div id="cpefront-mpo-widget"><a href="/gp/css/{path}"><div>Jan 23, 2026</div>'
        "<div>Promotional credit</div><div>Prime Visa</div><div>+$5.00</div></a>{}</div>"
    )
    assert _needs_hydration_wait(promo.format("")) is True
    charge = f'<a href="{_details_url(D1)}"><div>Jan 23, 2026</div><div>Prime Visa</div><div>-$10.90</div></a>'
    page = "<html><head><title>Your Payments - Transactions</title></head><body>" + promo.format(charge) + "</body></html>"
    rows = parse_page(PageDocument(html=page, observed_at=OBS_T1)).transactions
    assert [row.kind for row in rows] == ["charge"]


# ---------------------------------------------------------------------------
# Live source: reading the Digital Orders list
# ---------------------------------------------------------------------------


def test_list_reads_the_main_list_then_the_digital_list() -> None:
    t = _transport(
        {
            U_MAIN: MAIN_ONE,
            U_DIGITAL: _list_page(_card(D1)),
            U_R1: _fixture_html("order_details_standard.html"),
            _details_url(D1): _order_page(),
        }
    )
    progress: list[int] = []
    records, warnings = _list(t, progress_callback=lambda loaded, _limit: progress.append(loaded))
    assert t.visited_urls == [U_MAIN, U_DIGITAL, U_R1, _details_url(D1), U_TX]
    assert progress == [1, 2, 3, 4, 5]
    assert _order_ids(records) == [R1, D1]
    assert warnings == []


def test_order_in_both_lists_is_opened_and_reported_once() -> None:
    t = _transport({U_MAIN: _list_page(_card(D1)), U_DIGITAL: _list_page(_card(D1)), _details_url(D1): _order_page()})
    records, warnings = _list(t)
    assert t.visited_urls == [U_MAIN, U_DIGITAL, _details_url(D1), U_TX]
    assert _order_ids(records) == [D1]
    assert warnings == []


def _invoice_url(order_id: str) -> str:
    return f"{BASE}/gp/css/summary/print.html?orderID={order_id}"


def _order_page_with_invoice(order_id: str) -> str:
    return _order_page(order_id, extra=f'<a href="{_invoice_url(order_id)}">View or Print invoice</a>')


@pytest.mark.parametrize("on_main_list", [False, True])
def test_digital_order_invoice_is_not_opened(on_main_list: bool) -> None:
    cards = _list_page(_card(D1))
    t = _transport(
        {
            (U_MAIN if on_main_list else U_DIGITAL): cards,
            (U_DIGITAL if on_main_list else U_MAIN): _list_page(),
            _details_url(D1): _order_page_with_invoice(D1),
        }
    )
    records, warnings = _list(t)
    assert t.visited_urls == [U_MAIN, U_DIGITAL, _details_url(D1), U_TX]
    (order,) = [r.data for r in records if isinstance(r.data, OrderData)]
    assert order.placed == _dt.date(2026, 1, 23)
    assert order.coverage.totals is not None and order.coverage.totals.state == "complete"
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "complete"
    assert warnings == []


def test_other_invoices_are_still_opened() -> None:
    page = _order_page_with_invoice(R1)
    invoice = _order_page(R1).replace("Order Details", "Printable Invoice").replace("orderDetails", "printable-invoice")
    t = _transport(
        {
            U_MAIN: _list_page(_card(R1)),
            U_DIGITAL: _list_page(),
            _details_url(R1): page,
            _invoice_url(R1): invoice,
        }
    )
    records, warnings = _list(t)
    assert t.visited_urls == [U_MAIN, U_DIGITAL, _details_url(R1), _invoice_url(R1), U_TX]
    assert _order_ids(records) == [R1]
    assert warnings == []

    # `get` still opens the invoice of a digital order.
    url = f"{BASE}/gp/your-account/order-details?orderID={D1}"
    t = _transport({url: _order_page_with_invoice(D1), _invoice_url(D1): invoice.replace(R1, D1)})
    with _fast_fetcher(t) as fetcher:
        fetcher.fetch_order_pages(D1)
    assert t.visited_urls == [url, _invoice_url(D1), U_TX]


def test_digital_list_uses_years_dates_and_paging_of_the_range() -> None:
    p2 = f"{U_DIGITAL_2025}&startIndex=10"
    next_link = '<ul class="a-pagination"><li class="a-last"><a href="/your-orders/orders?timeFilter=year-2025&amp;orderFilter=digital&amp;startIndex=10">Next</a></li></ul>'
    t = _transport(
        {
            U_DIGITAL: _list_page(_card("D01-3333333-3333333")),  # January 2026: outside the range
            U_DIGITAL_2025: _list_page(_card(D1, date="June 23, 2025"), selected="year-2025", extra=next_link),
            p2: _list_page(_card(D2, date="May 23, 2025"), selected="year-2025"),
            _details_url(D1): _order_page(D1, date_html="<div><span>Subscription charged on June 23, 2025</span></div>"),
            _details_url(D2): _order_page(D2, date_html="<div><span>Subscription charged on May 23, 2025</span></div>"),
        }
    )
    records, warnings = _list(t, since="2025-02-01", before="2025-12-01")
    assert t.visited_urls == [U_MAIN, U_DIGITAL, U_DIGITAL_2025, p2, _details_url(D1), _details_url(D2), U_TX]
    assert _order_ids(records) == [D1, D2]
    assert warnings == []


def test_preselected_digital_year_outside_the_range_is_not_paged() -> None:
    next_link = '<a rel="next" href="/your-orders/orders?orderFilter=digital&amp;startIndex=10">Next</a>'
    t = _transport(
        {
            U_DIGITAL: _list_page(_card(D1), selected="year-2026", extra=next_link),
            U_DIGITAL_2025: _list_page(_card(D2, date="May 23, 2025"), selected="year-2025"),
            _details_url(D2): _order_page(D2, date_html="<div><span>Subscription charged on May 23, 2025</span></div>"),
        }
    )
    records, warnings = _list(t, since="2025-01-01", before="2026-01-01")
    assert t.visited_urls == [U_MAIN, U_DIGITAL, U_DIGITAL_2025, _details_url(D2), U_TX]
    assert _order_ids(records) == [D2]
    assert warnings == []


def test_empty_digital_list_gives_no_warning() -> None:
    t = _transport({U_DIGITAL: _list_page()})
    assert _list(t) == ((), [])
    assert t.visited_urls == [U_MAIN, U_DIGITAL, U_TX]


def test_get_never_opens_the_digital_list() -> None:
    url = f"{BASE}/gp/your-account/order-details?orderID={D1}"
    t = _transport({url: _order_page()})
    with _fast_fetcher(t) as fetcher:
        fetcher.fetch_order_pages(D1)
        fetcher.fetch_pages(order_ids=[D1])
    assert set(t.visited_urls) == {url, U_TX}


# ---------------------------------------------------------------------------
# Live source: digital orders that cannot be opened
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("link", [None, "/dp/B000SUB001", f"/your-orders/order-details?orderID={D1}", "/your-orders/order-details"])
@pytest.mark.parametrize("since", [None, "2026-01-01"])
def test_digital_order_without_a_usable_link_is_left_out_and_counted(link: str | None, since: str | None) -> None:
    t = _transport(
        {
            U_DIGITAL: _list_page(_card(D1), _card(D2, link=link), years=()) if since else
            _list_page(_card(D1), _card(D2, link=link), selected="year-2026", years=(2026,)),
            _details_url(D1): _order_page(),
        }
    )
    records, warnings = _list(t, since=since)
    assert t.visited_urls == [U_MAIN, U_DIGITAL, _details_url(D1), U_TX]
    assert _order_ids(records) == [D1]
    assert [code for code, _ in warnings] == ["digital_orders_skipped"]
    assert warnings[0][1].startswith("1 digital order(s)")
    assert D2 not in warnings[0][1]


def test_digital_order_without_a_link_outside_the_range_is_not_counted() -> None:
    t = _transport({U_DIGITAL: _list_page(_card(D1, date="January 2, 2026", link=None))})
    assert _list(t, since="2026-01-10") == ((), [])


def test_undated_unlinked_digital_order_is_counted_once() -> None:
    t = _transport({U_DIGITAL: _list_page(_card(D1, date=None, link=None))})
    records, warnings = _list(t)
    assert records == ()
    assert [code for code, _ in warnings] == ["digital_orders_skipped"]


def test_digital_order_on_the_main_list_without_a_link_is_never_guessed() -> None:
    main = _list_page(_card(D1, link=None))
    t = _transport({U_MAIN: main, U_DIGITAL: _list_page()})
    records, warnings = _list(t)
    assert t.visited_urls == [U_MAIN, U_DIGITAL, U_TX]
    assert records == ()
    assert [code for code, _ in warnings] == ["digital_orders_skipped"]

    # The digital list can still supply the link.
    t = _transport({U_MAIN: main, U_DIGITAL: _list_page(_card(D1)), _details_url(D1): _order_page()})
    records, warnings = _list(t)
    assert _order_ids(records) == [D1]
    assert warnings == []


@pytest.mark.parametrize("link", ["details", None])
@pytest.mark.parametrize("main_date", ["January 10, 2026", None])
def test_digital_card_outside_the_range_still_prevents_a_built_address(link: str | None, main_date: str | None) -> None:
    other = "111-5555555-5555555"
    t = _transport(
        {
            U_MAIN: _list_page(_card(other, date=main_date, link=None)),
            U_DIGITAL: _list_page(_card(other, date="February 10, 2026", link=link), _card(D2, date="February 10, 2026")),
            _details_url(other): _order_page(other, date_html="<p>Subscription charged on February 10, 2026</p>"),
        }
    )
    records, warnings = _list(t, before="2026-02-01")
    assert t.visited_urls == [U_MAIN, U_DIGITAL, *([_details_url(other)] if link else []), U_TX]
    assert records == ()
    assert [code for code, _ in warnings] == ([] if link else ["digital_orders_skipped"])


@pytest.mark.parametrize("link", ["details", None])
def test_order_on_both_lists_is_only_opened_through_a_card_link(link: str | None) -> None:
    other = "111-5555555-5555555"
    t = _transport(
        {
            U_MAIN: _list_page(_card(other, link=None)),
            U_DIGITAL: _list_page(_card(other, link=link)),
            _details_url(other): _order_page(other),
        }
    )
    records, warnings = _list(t)
    assert t.visited_urls == [U_MAIN, U_DIGITAL, *([_details_url(other)] if link else []), U_TX]
    assert _order_ids(records) == ([other] if link else [])
    assert [code for code, _ in warnings] == ([] if link else ["digital_orders_skipped"])


@pytest.mark.parametrize(
    "route",
    [
        "<html><head><title>Order Details</title></head><body><p>New layout</p></body></html>",
        _order_page(D2),
        (U_MAIN, MAIN_EMPTY),
    ],
    ids=["layout", "other-order", "redirect-to-list"],
)
def test_unreadable_digital_order_page_does_not_lose_the_other_orders(route: Any) -> None:
    t = _transport(
        {
            U_MAIN: MAIN_ONE,
            U_DIGITAL: _list_page(_card(D1)),
            U_R1: _fixture_html("order_details_standard.html"),
            _details_url(D1): route,
        }
    )
    progress: list[int] = []
    records, warnings = _list(t, progress_callback=lambda loaded, _limit: progress.append(loaded))
    assert _order_ids(records) == [R1]
    assert [code for code, _ in warnings] == ["digital_orders_skipped"]
    assert progress == [1, 2, 3, 4, 5]


@pytest.mark.parametrize("digital_cards", [[_card(D1)], []], ids=["both-lists", "main-list-only"])
def test_unreadable_digital_order_on_the_main_list_is_also_skipped(digital_cards: list[str]) -> None:
    t = _transport(
        {
            U_MAIN: _list_page(_card(D1), _card(D2)),
            U_DIGITAL: _list_page(*digital_cards),
            _details_url(D1): "<html><head><title>Order Details</title></head><body><p>New layout</p></body></html>",
            _details_url(D2): _order_page(D2),
        }
    )
    records, warnings = _list(t)
    assert _order_ids(records) == [D2]
    assert [code for code, _ in warnings] == ["digital_orders_skipped"]


# ---------------------------------------------------------------------------
# Live source: a digital list that cannot be trusted
# ---------------------------------------------------------------------------

_UNSUPPORTED_NEXT = '<ul class="a-pagination"><li class="a-last"><button>Next</button></li></ul>'


@pytest.mark.parametrize(
    "route",
    [
        "<html><head><title>Your Orders</title></head><body><p>New layout</p></body></html>",
        "<html><head><title>Something else</title></head><body><p>New layout</p></body></html>",
        _list_page(_card(D1), selected="year-2026").replace("year-2026", "archived"),
        (U_MAIN, MAIN_ONE),
        (f"{BASE}/your-orders/orders?orderFilter=all", _list_page(_card(D1))),
        (U_TX, EMPTY_TX),
    ],
    ids=["no-cards", "no-view", "unknown-menu", "main-list", "other-filter", "transactions"],
)
def test_unreadable_digital_list_keeps_the_main_orders_and_warns(route: Any) -> None:
    t = _transport({U_MAIN: MAIN_ONE, U_DIGITAL: route, U_R1: _fixture_html("order_details_standard.html")})
    for since in ("2026-01-01", None):
        progress: list[int] = []
        records, warnings = _list(t, since=since, progress_callback=lambda loaded, _limit: progress.append(loaded))
        assert _order_ids(records) == [R1]
        assert [code for code, _ in warnings] == ["digital_orders_incomplete"]
        assert progress == [1, 2, 3, 4]


_WRONG_CARD = _card("111-7777777-7777777", date="March 3, 2025")


@pytest.mark.parametrize(
    "route",
    [
        (U_DIGITAL, _list_page()),
        (U_DIGITAL_2025, _list_page(_WRONG_CARD)),
        (U_DIGITAL_2026, _list_page(_WRONG_CARD, selected="year-2025")),
        (f"{U_MAIN}?timeFilter=year-2025", _list_page(_WRONG_CARD, selected="year-2025")),
        (U_DIGITAL, f"<html><head><title>Your Orders</title></head><body>{_WRONG_CARD}</body></html>"),
        (f"{U_DIGITAL}&ref_=x", f"<html lang='en'><head><title>Your Orders</title></head><body>{_WRONG_CARD}</body></html>"),
    ],
    ids=["first-page", "menu-not-applied", "other-year", "main-list", "first-page-no-menu", "nothing-confirms-year"],
)
def test_digital_year_that_is_not_applied_is_not_read(route: Any) -> None:
    t = _transport({U_DIGITAL: _list_page(years=(2025,)), U_DIGITAL_2025: route})
    for since in ("2025-01-01", None):
        t.visited_urls.clear()
        records, warnings = _list(t, since=since)
        assert t.visited_urls == [U_MAIN, U_DIGITAL, U_DIGITAL_2025, *([U_TX] if since else [])]
        assert records == ()
        assert [code for code, _ in warnings] == ["digital_orders_incomplete"]


@pytest.mark.parametrize("selected", ["months-3", "year-2026"])
@pytest.mark.parametrize("page_2_selected", ["year-2025", "same"])
def test_every_page_of_the_first_digital_view_keeps_its_time_range(selected: str, page_2_selected: str) -> None:
    same = page_2_selected == "same"
    u_next = f"{U_DIGITAL}&startIndex=10"
    next_link = '<a rel="next" href="/your-orders/orders?orderFilter=digital&amp;startIndex=10">Next</a>'
    t = _transport(
        {
            U_DIGITAL: _list_page(_card(D1), selected=selected, extra=next_link),
            u_next: _list_page(_card(D2), selected=selected if same else page_2_selected),
            _details_url(D1): _order_page(D1),
            _details_url(D2): _order_page(D2),
        }
    )
    records, warnings = _list(t)
    assert _order_ids(records) == ([D1, D2] if same else [D1])
    assert [code for code, _ in warnings] == ([] if same else ["digital_orders_incomplete"])


@pytest.mark.parametrize(
    "extra",
    [
        _UNSUPPORTED_NEXT,
        '<a rel="next" href="/your-orders/orders?startIndex=10">Next</a>',
        '<a rel="next" href="?orderFilter=digital&amp;timeFilter=year-2025&amp;startIndex=10">Next</a>',
    ],
    ids=["button", "leaves-the-digital-list", "other-time-range"],
)
def test_digital_orders_already_read_are_kept_when_paging_stops(extra: str) -> None:
    t = _transport({U_DIGITAL: _list_page(_card(D1), extra=extra), _details_url(D1): _order_page()})
    records, warnings = _list(t)
    assert t.visited_urls == [U_MAIN, U_DIGITAL, _details_url(D1), U_TX]
    assert _order_ids(records) == [D1]
    assert [code for code, _ in warnings] == ["digital_orders_incomplete"]


@pytest.mark.parametrize(
    ("route", "code", "cooldown"),
    [
        (AmazonObjectionError("http_429", "HTTP 429"), "http_429", True),
        (AmazonObjectionError("http_503", "HTTP 503"), "http_503", True),
        (
            '<html><head><title>Amazon</title></head><body><form action="/checkpoint/validate"></form></body></html>',
            "captcha_detected",
            True,
        ),
        ((f"{BASE}/gp/unknown-page", "<html><body><p>Hello</p></body></html>"), "unrecognized_redirect", True),
        ((f"{BASE}/ap/signin", "<html><body>Sign in</body></html>"), "auth_required", False),
        (BrowserFetchError("navigation_timeout", "Timed out."), "navigation_timeout", False),
    ],
)
@pytest.mark.parametrize("where", ["list", "order"])
def test_objections_and_sign_in_still_end_the_run(
    tmp_path: Path, route: Any, code: str, cooldown: bool, where: str
) -> None:
    path = tmp_path / "cooldown.json"
    routes = {U_DIGITAL: route} if where == "list" else {U_DIGITAL: _list_page(_card(D1)), _details_url(D1): route}
    with pytest.raises(BrowserFetchError) as exc:
        _list(_transport(routes), cooldown_path=path)
    assert exc.value.code == code
    assert path.exists() is cooldown


def test_page_limit_reached_in_the_digital_list_ends_the_run() -> None:
    with pytest.raises(BrowserFetchError) as exc:
        _list(_transport({U_DIGITAL: _list_page()}), max_pages=1)
    assert exc.value.code == "page_limit_exceeded"


# ---------------------------------------------------------------------------
# Undated orders and the CLI
# ---------------------------------------------------------------------------


def _write_saved(tmp_path: Path) -> Path:
    saved = tmp_path / "saved"
    saved.mkdir()
    (saved / "dated.html").write_text(_order_page(D1), encoding="utf-8")
    (saved / "undated.html").write_text(_order_page(D2, date_html=""), encoding="utf-8")
    return saved


def test_undated_orders_dropped_by_a_date_range_are_counted(tmp_path: Path) -> None:
    source = LocalHtmlSource(_write_saved(tmp_path))
    for kwargs, expected in (
        ({"since": "2026-01-01"}, ["undated_orders"]),
        ({"before": "2025-01-01"}, ["undated_orders"]),
        ({}, []),
    ):
        warnings: list[tuple[str, str]] = []
        list_snapshots(source, warning_callback=lambda c, m: warnings.append((c, m)), **kwargs)
        assert [code for code, _ in warnings] == expected
        assert all(message.startswith("1 order(s)") and D2 not in message for _, message in warnings)


def _run_main(argv: list[str], capfdbinary: pytest.CaptureFixture[bytes]) -> tuple[int, bytes, str]:
    import amazon_orders.cli as cli_mod

    with pytest.raises(SystemExit) as exit_info:
        cli_mod.main(argv)
    captured = capfdbinary.readouterr()
    return exit_info.value.code or 0, captured.out, captured.err.decode("utf-8")  # type: ignore[return-value]


def test_cli_warns_once_about_undated_saved_orders(tmp_path: Path, capfdbinary: pytest.CaptureFixture[bytes]) -> None:
    saved = _write_saved(tmp_path)
    code, out, err = _run_main(["list", "--html-dir", str(saved), "--since", "2026-01-01"], capfdbinary)
    assert code == 0
    assert D1.encode() in out and D2.encode() not in out
    assert err.startswith("warning [undated_orders]: 1 order(s)")
    assert err.count("\n") == 1
    assert D2 not in err and "undated.html" not in err

    code, _out, err = _run_main(["list", "--html-dir", str(saved)], capfdbinary)
    assert (code, err) == (0, "")


def test_cli_live_list_prints_digital_warnings(
    capfdbinary: pytest.CaptureFixture[bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    import amazon_orders.cli as cli_mod

    class _NoSleepFetcher(cli_mod.BrowserPageFetcher):  # type: ignore[name-defined, misc]
        def __init__(self, **kwargs: Any) -> None:
            super().__init__(sleeper=lambda _seconds: None, **kwargs)

    monkeypatch.setattr(cli_mod, "BrowserPageFetcher", _NoSleepFetcher)
    digital = _list_page(_card(D1), _card(D2, link=None), extra=_UNSUPPORTED_NEXT, selected="year-2026", years=(2026,))
    pages = {
        U_MAIN: (U_MAIN, MAIN_EMPTY),
        U_DIGITAL: (U_DIGITAL, digital),
        _details_url(D1): (_details_url(D1), _order_page()),
        U_TX: (U_TX, EMPTY_TX),
    }
    with FakeLoopbackCdpServer(pages) as server:
        code, out, err = _run_main(["list", "--cdp-url", server.cdp_url], capfdbinary)
    assert code == 0
    assert D1.encode() in out and D2.encode() not in out
    lines = err.splitlines()
    assert lines[:4] == [f"fetched page {n}/60" for n in range(1, 5)]
    assert [line.split(":")[0] for line in lines[4:]] == [
        "warning [digital_orders_incomplete]",
        "warning [digital_orders_skipped]",
    ]
    assert D2 not in err
