"""Offline tests for pluggable PageFetcher/LocalHtmlSource and stateless Amazon HTML parser."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import datetime as _dt
from decimal import Decimal
import json
from pathlib import Path
import subprocess
import sys
import traceback

from bs4 import BeautifulSoup, Tag
import pytest

from amazon_orders.contract import (
    ChargeData,
    OrderData,
    RefundData,
    SnapshotRecord,
    create_contract_validator,
    serialize_jsonl,
)
from amazon_orders.html import (
    HtmlParseError,
    combine_views,
    detect_view,
    parse_page,
    parse_pages,
)
from amazon_orders.sources import (
    LocalHtmlSource,
    PageDocument,
    PageFetcher,
    PageSourceError,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "html"
OBS_T1 = "2026-01-10T14:00:00Z"
OBS_T2 = "2026-01-12T09:30:00Z"
OBS_T3 = "2026-01-15T18:00:00Z"


def _doc(filename: str, *, observed_at: str = OBS_T1, view_hint=None) -> PageDocument:
    html = (FIXTURES_DIR / filename).read_text(encoding="utf-8")
    return PageDocument(
        html=html,
        observed_at=observed_at,
        view_hint=view_hint,
        source_label=f"fixture:{filename}",
    )


def _assert_contract_valid(records: Sequence[SnapshotRecord], *, source: str = "amazon") -> str:
    stream = serialize_jsonl(records)
    validator = create_contract_validator()
    result = validator.validate_stream(stream, expect_source=source)
    assert result.ok, f"Contract validation failed: {result.errors}"
    return stream


# ---------------------------------------------------------------------------
# 1. Pluggable PageFetcher & LocalHtmlSource Tests
# ---------------------------------------------------------------------------


def test_local_html_source_protocol_files_dirs_and_deterministic_order(tmp_path: Path) -> None:
    sub = tmp_path / "captures"
    sub.mkdir()
    # Write out of alphabetical order; include non-HTML file that should be ignored in dir scan
    (sub / "b_tx.html").write_text(
        (FIXTURES_DIR / "related_transactions_multi_group.html").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (sub / "a_details.html").write_text(
        (FIXTURES_DIR / "order_details_standard.html").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (sub / "notes.txt").write_text("ignored text file", encoding="utf-8")

    # UTF-8 BOM file in nested subdir
    nested = sub / "nested"
    nested.mkdir()
    (nested / "c_digital.htm").write_bytes(
        b"\xef\xbb\xbf" + (FIXTURES_DIR / "order_details_digital.html").read_bytes()
    )

    src = LocalHtmlSource(sub, observed_at=OBS_T1)
    assert isinstance(src, PageFetcher)

    docs = src.fetch_pages()
    assert len(docs) == 2
    assert [d.source_label for d in docs] == ["page-001", "page-002"]
    assert "Order Details" in docs[0].html
    assert "Related Transactions" in docs[1].html
    # Raw filesystem path must NOT appear in source_label or repr
    for d in docs:
        assert str(tmp_path) not in (d.source_label or "")
        assert "Order Details" not in repr(d)
        assert "Related Transactions" not in repr(d)
        assert "html_length=" in repr(d)

    # Recursive scan picks up UTF-8 BOM .htm deterministically
    rec_src = LocalHtmlSource(sub, observed_at=OBS_T1, recursive=True)
    rec_docs = rec_src.fetch_pages()
    assert len(rec_docs) == 3
    assert "Digital Order Summary" in rec_docs[2].html

    # Order-ID and list-page filtering on LocalHtmlSource
    filtered = rec_src.fetch_order_pages("D01-0000005-0000004")
    assert len(filtered) == 1
    assert "Digital Order Summary" in filtered[0].html

    multi_filtered = rec_src.fetch_pages(order_ids=["111-0000001-0000001"])
    assert len(multi_filtered) == 2

    empty_filtered = rec_src.fetch_pages(order_ids=[])
    assert empty_filtered == ()

    list_docs = rec_src.fetch_list_pages(
        since=_dt.date(2026, 1, 1),
        before=_dt.date(2026, 12, 31),
    )
    assert len(list_docs) == 1
    assert "Related Transactions" in list_docs[0].html

    # Date window outside 2026 excludes 2026 captures cleanly
    assert rec_src.fetch_list_pages(since=_dt.date(2030, 1, 1)) == ()
    assert rec_src.fetch_pages(since=_dt.date(2030, 1, 1)) == ()

    # parse_pages accepts PageFetcher directly
    records = parse_pages(rec_src)
    _assert_contract_valid(records)
    assert len([r for r in records if r.kind == "order"]) == 2
    assert len([r for r in records if r.kind == "charge"]) == 1


def test_custom_browser_like_page_fetcher_plugs_into_parse_pages() -> None:
    class FakeBrowserPageFetcher:
        def fetch_pages(
            self,
            *,
            order_ids: Sequence[str] | None = None,
            since: _dt.date | None = None,
            before: _dt.date | None = None,
        ) -> tuple[PageDocument, ...]:
            return (
                _doc("order_details_digital.html", observed_at=OBS_T1),
            )

        def fetch_order_pages(self, order_id: str) -> tuple[PageDocument, ...]:
            return (_doc("order_details_digital.html", observed_at=OBS_T1),)

        def fetch_list_pages(
            self,
            *,
            since: _dt.date | None = None,
            before: _dt.date | None = None,
        ) -> tuple[PageDocument, ...]:
            return (_doc("order_history_multi.html", observed_at=OBS_T1),)

    fetcher = FakeBrowserPageFetcher()
    assert isinstance(fetcher, PageFetcher)
    records = parse_pages(fetcher)
    _assert_contract_valid(records)
    assert len(records) == 1
    assert records[0].id == "D01-0000005-0000004"


def test_local_html_source_redacted_errors_symlinks_encoding_and_bounds(tmp_path: Path) -> None:
    secret_dir = tmp_path / "SECRET_USER_PATH_CANARY_9911"
    secret_dir.mkdir()

    # 1. Missing path never leaks raw path in message or traceback
    missing = secret_dir / "SECRET_MISSING_FILE_9911.html"
    with pytest.raises(PageSourceError) as exc_info:
        LocalHtmlSource(missing).fetch_pages()
    assert exc_info.value.code == "path_not_found"
    assert exc_info.value.__cause__ is None
    formatted = "".join(traceback.format_exception(exc_info.value))
    assert "SECRET_USER_PATH_CANARY_9911" not in formatted
    assert "SECRET_MISSING_FILE_9911" not in formatted

    # 2. Invalid UTF-8 bytes fail closed without leaking raw bytes or filename
    bad_utf8 = secret_dir / "SECRET_BAD_UTF8.html"
    bad_utf8.write_bytes(b"<html><body>\xff\xfeSECRET_RAW_BYTES_77</body></html>")
    with pytest.raises(PageSourceError) as exc_info:
        LocalHtmlSource(bad_utf8).fetch_pages()
    assert exc_info.value.code == "decode_failed"
    formatted = "".join(traceback.format_exception(exc_info.value))
    assert "SECRET_BAD_UTF8" not in formatted
    assert "SECRET_RAW_BYTES_77" not in formatted

    # 3. NUL bytes fail closed
    nul_file = secret_dir / "nul.html"
    nul_file.write_bytes(b"<html>\x00<body>hi</body></html>")
    with pytest.raises(PageSourceError) as exc_info:
        LocalHtmlSource(nul_file).fetch_pages()
    assert exc_info.value.code == "decode_failed"

    # 4. Non-HTML file rejected when passed explicitly
    txt_file = secret_dir / "SECRET_NOTES.txt"
    txt_file.write_text("hello", encoding="utf-8")
    with pytest.raises(PageSourceError) as exc_info:
        LocalHtmlSource(txt_file).fetch_pages()
    assert exc_info.value.code == "unsupported_file_type"
    assert "SECRET_NOTES" not in str(exc_info.value)

    # 5. File size limit enforced
    valid_html = secret_dir / "small.html"
    valid_html.write_text("<html><body>" + ("x" * 200) + "</body></html>", encoding="utf-8")
    with pytest.raises(PageSourceError) as exc_info:
        LocalHtmlSource(valid_html, max_file_bytes=50).fetch_pages()
    assert exc_info.value.code == "file_too_large"

    # 6. Symlinks rejected by default, allowed explicitly
    link_file = secret_dir / "SECRET_LINK.html"
    link_file.symlink_to(valid_html)
    with pytest.raises(PageSourceError) as exc_info:
        LocalHtmlSource(link_file).fetch_pages()
    assert exc_info.value.code == "symlink_not_allowed"
    assert "SECRET_LINK" not in str(exc_info.value)

    # Directory containing symlinked .html file also fails closed when allow_symlinks=False
    sym_dir = tmp_path / "sym_dir"
    sym_dir.mkdir()
    (sym_dir / "linked.html").symlink_to(valid_html)
    with pytest.raises(PageSourceError) as exc_info:
        LocalHtmlSource(sym_dir).fetch_pages()
    assert exc_info.value.code == "symlink_not_allowed"

    # Allowed when allow_symlinks=True
    docs = LocalHtmlSource(link_file, observed_at=OBS_T1, allow_symlinks=True).fetch_pages()
    assert len(docs) == 1

    # 7. Cyclic directory symlink safely avoided when allow_symlinks=True and recursive=True
    cyc_dir = tmp_path / "cyc_dir"
    cyc_dir.mkdir()
    (cyc_dir / "ok.html").write_text("<html><body>ok</body></html>", encoding="utf-8")
    (cyc_dir / "loop").symlink_to(cyc_dir)
    cyc_docs = LocalHtmlSource(
        cyc_dir, observed_at=OBS_T1, recursive=True, allow_symlinks=True
    ).fetch_pages()
    assert len(cyc_docs) == 1

    # 8. Filter and PageDocument validation
    with pytest.raises(PageSourceError) as exc_info:
        LocalHtmlSource(valid_html).fetch_list_pages(
            since=_dt.date(2026, 5, 1),
            before=_dt.date(2026, 4, 1),
        )
    assert exc_info.value.code == "invalid_filter"

    with pytest.raises(PageSourceError):
        LocalHtmlSource(valid_html).fetch_list_pages(
            since=_dt.datetime(2026, 5, 1, tzinfo=_dt.timezone.utc),  # type: ignore[arg-type]
        )

    with pytest.raises(PageSourceError):
        PageDocument(html="<html/>", observed_at="2026-01-10T14:00:00+00:00")

    aware = _dt.datetime(2026, 1, 10, 9, 0, 0, tzinfo=_dt.timezone(_dt.timedelta(hours=-5)))
    doc = PageDocument(html="<html/>", observed_at=aware)  # type: ignore[arg-type]
    assert doc.observed_at == "2026-01-10T14:00:00Z"


# ---------------------------------------------------------------------------
# 2. View Detection & Individual Extraction Tests
# ---------------------------------------------------------------------------


def test_detect_view_all_supported_views() -> None:
    assert detect_view((FIXTURES_DIR / "order_details_standard.html").read_text()) == "order_details"
    assert detect_view((FIXTURES_DIR / "printable_invoice_standard.html").read_text()) == "printable_invoice"
    assert detect_view((FIXTURES_DIR / "order_history_multi.html").read_text()) == "order_history"
    assert detect_view((FIXTURES_DIR / "related_transactions_multi_group.html").read_text()) == "related_transactions"
    assert detect_view((FIXTURES_DIR / "order_details_digital.html").read_text()) == "digital_order_details"
    assert detect_view((FIXTURES_DIR / "grocery_order_fresh.html").read_text()) == "grocery_order_details"


def test_multi_delivery_group_single_debit() -> None:
    records = parse_pages(
        [
            _doc("order_details_standard.html", observed_at=OBS_T1),
            _doc("related_transactions_multi_group.html", observed_at=OBS_T2),
        ]
    )
    _assert_contract_valid(records)

    orders = [r for r in records if r.kind == "order"]
    charges = [r for r in records if r.kind == "charge"]
    refunds = [r for r in records if r.kind == "refund"]

    assert len(orders) == 1
    assert len(charges) == 1
    assert len(refunds) == 0

    order = orders[0]
    assert order.id == "111-0000001-0000001"
    assert order.source_id == "111-0000001-0000001"
    assert order.observed_at == OBS_T2
    assert isinstance(order.data, OrderData)
    assert order.data.placed == _dt.date(2026, 1, 10)
    assert order.data.status == "delivered"
    assert order.data.merchant is not None
    assert order.data.merchant.name == "Example Marketplace"
    assert order.data.lines is not None and len(order.data.lines) == 3
    assert [ln.product_ids[0].value for ln in order.data.lines if ln.product_ids] == [
        "B000FIX01A",
        "B000FIX01B",
        "B000FIX01C",
    ]
    assert order.data.delivery_groups is not None and len(order.data.delivery_groups) == 3
    assert order.data.planned_tenders is not None and len(order.data.planned_tenders) == 1
    assert order.data.planned_tenders[0].network == "Visa"
    assert order.data.planned_tenders[0].last4 == "1111"
    assert order.data.planned_tenders[0].amount is None
    assert order.data.coverage.planned_tenders.state == "partial"
    assert order.data.coverage.payments.state == "complete"
    assert order.data.coverage.payments.view == "related_transactions"

    charge = charges[0]
    assert isinstance(charge.data, ChargeData)
    assert charge.data.status == "completed"
    assert charge.data.date == _dt.date(2026, 1, 11)
    assert charge.data.amount.amount == Decimal("-43.20")
    assert charge.data.tender is not None
    assert charge.data.tender.network == "Visa"
    assert charge.data.tender.last4 == "1111"
    assert charge.data.links.orders is not None and len(charge.data.links.orders) == 1
    assert charge.data.links.orders[0].order_id == "111-0000001-0000001"
    assert charge.data.links.orders[0].state == "confirmed"
    assert charge.data.links.orders[0].amount is None
    assert charge.data.links.lines is None
    assert charge.data.links.delivery_groups is None


def test_subscribe_and_save_order_details() -> None:
    records = parse_pages([_doc("order_details_subscribe_and_save.html", observed_at=OBS_T1)])
    _assert_contract_valid(records)
    assert len(records) == 1

    order = records[0]
    assert isinstance(order.data, OrderData)
    assert order.data.status == "ordered"
    assert order.data.delivery_groups is None
    assert order.data.coverage.delivery_groups is not None
    assert order.data.coverage.delivery_groups.state == "unknown"
    assert order.data.coverage.payments.state == "unknown"
    assert order.data.adjustments is not None
    adj_by_type = {a.type: a.amount.amount for a in order.data.adjustments}
    assert adj_by_type["subscribe_and_save_discount"] == Decimal("-2.00")
    assert adj_by_type["tax"] == Decimal("1.44")

    assert order.data.totals is not None
    totals_by_label = {t.label: t for t in order.data.totals}
    assert totals_by_label["Item(s) Subtotal"].basis == "before_tenders"
    assert totals_by_label["Grand Total"].value.amount == Decimal("19.44")
    assert totals_by_label["Grand Total"].basis == "unknown"
    assert order.extensions is not None
    assert order.extensions["amazon"]["subscribe_and_save"] is True


def test_2026_subscription_saving_label_reconciles_to_grand_total() -> None:
    rows = "".join(
        f"""<li><div class="a-row od-line-item-row">
        <div class="od-line-item-row-label"><span>{label}:</span></div>
        <div class="od-line-item-row-content"><span>{amount}</span></div></div></li>"""
        for label, amount in (
            ("Item(s) Subtotal", "$20.00"),
            ("Shipping &amp; Handling", "$0.00"),
            ("Your Coupon Savings", "-$0.50"),
            ("Subscription saving", "-$1.00"),
            ("Total before tax", "$18.50"),
            ("Estimated tax to be collected", "$1.50"),
            ("Grand Total", "$20.00"),
        )
    )
    doc = PageDocument(
        html=f"""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000061-0000061</span>
        <div id="od-subtotals"><ul>{rows}</ul></div>
        <div class="order-item"><a class="item-title" href="/dp/B000SUB001">Item</a><span class="unit-price">$20.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    records = parse_pages([doc])
    _assert_contract_valid(records)
    order = records[0]
    assert isinstance(order.data, OrderData)
    adjustments = order.data.adjustments or ()
    assert [(a.type, a.amount.amount) for a in adjustments] == [
        ("shipping", Decimal("0.00")),
        ("coupon", Decimal("-0.50")),
        ("subscribe_and_save_discount", Decimal("-1.00")),
        ("tax", Decimal("1.50")),
    ]
    assert Decimal("20.00") + sum(a.amount.amount for a in adjustments) == Decimal("20.00")
    assert order.data.coverage.adjustments is not None
    assert order.data.coverage.adjustments.state == "complete"
    assert order.data.coverage.totals is not None
    assert order.data.coverage.totals.state == "complete"
    assert order.extensions is not None
    assert order.extensions["amazon"]["subscribe_and_save"] is True


def _summary_page(rows: list[tuple[str, str]], *, invoice: bool = False, colon: str = ":") -> PageDocument:
    body = "".join(
        f'<div class="summary-row"><span class="summary-label">{label}{colon}</span>'
        f'<span class="summary-value">{amount}</span></div>'
        for label, amount in rows
    )
    root = (
        '<div id="orderDetails"><h1>Order Summary</h1><span class="printOD-hide-print">Print</span>'
        if invoice
        else '<div id="orderDetails" class="order-details"><h1>Order Details</h1>'
    )
    return PageDocument(
        html=f"""<html><body>{root}<span class="order-id">111-0000064-0000064</span>
        <div id="od-subtotals" class="order-summary">{body}</div></div></body></html>""",
        observed_at=OBS_T1,
    )


@pytest.mark.parametrize(
    "label", ["Refund Amount", "Gift Cards", "Visa ending in 1234", "Total Savings", "Mystery"]
)
def test_unrecognized_negative_rows_that_are_not_discounts_are_not_adjustments(label: str) -> None:
    order = parse_pages(
        [_summary_page([("Item(s) Subtotal", "$10.00"), (label, "-$1.00"), ("Grand Total", "$9.00")])]
    )[0]
    assert isinstance(order.data, OrderData)
    assert not order.data.adjustments
    assert order.data.coverage.adjustments is not None
    assert order.data.coverage.adjustments.state == "partial"


def test_unrelated_subscription_discount_is_not_subscribe_and_save() -> None:
    order = parse_pages(
        [
            _summary_page(
                [
                    ("Item(s) Subtotal", "$10.00"),
                    ("Prime subscription discount", "-$1.00"),
                    ("Grand Total", "$9.00"),
                ]
            )
        ]
    )[0]
    assert isinstance(order.data, OrderData)
    assert [a.type for a in order.data.adjustments or ()] == ["discount"]
    assert "subscribe_and_save" not in ((order.extensions or {}).get("amazon") or {})


@pytest.mark.parametrize("deduction_on_invoice", [False, True])
@pytest.mark.parametrize(
    ("label", "adj_type"),
    [("Prime Savings", "other"), ("Subscription saving", "subscribe_and_save_discount")],
)
def test_view_missing_a_deduction_never_hides_it(
    label: str, adj_type: str, deduction_on_invoice: bool
) -> None:
    full = [("Item(s) Subtotal", "$10.00"), (label, "-$1.00"), ("Grand Total", "$9.00")]
    sparse = [full[0], full[2]]
    pages = [
        _summary_page(sparse if deduction_on_invoice else full),
        _summary_page(full if deduction_on_invoice else sparse, invoice=True),
    ]
    for docs in (pages, pages[::-1]):
        order = parse_pages(docs)[0]
        assert isinstance(order.data, OrderData)
        assert [(a.type, a.amount.amount) for a in order.data.adjustments or ()] == [
            (adj_type, Decimal("-1.00"))
        ]
        assert order.data.coverage.adjustments is not None
        assert order.data.coverage.adjustments.state == ("partial" if adj_type == "other" else "complete")


_SUB, _GRAND = ("Item(s) Subtotal", "$10.00"), ("Grand Total", "$9.00")
_PRIME = ("Prime Savings", "-$1.00")


@pytest.mark.parametrize("deduction_on_invoice", [False, True])
@pytest.mark.parametrize(
    "other_view",
    [
        [_SUB, ("Shipping", "$0.00"), ("Tax", "$0.00"), _GRAND],
        [("Gross Total", "$9.00"), _GRAND],
        [("Tax", "$0.00"), _GRAND],
    ],
)
def test_unbalanced_or_sparse_view_never_hides_unfamiliar_discount(
    other_view: list[tuple[str, str]], deduction_on_invoice: bool
) -> None:
    full = [_SUB, _PRIME, _GRAND]
    order = parse_pages(
        [
            _summary_page(other_view if deduction_on_invoice else full),
            _summary_page(full if deduction_on_invoice else other_view, invoice=True),
        ]
    )[0]
    assert isinstance(order.data, OrderData)
    assert [(a.type, a.amount.amount) for a in order.data.adjustments or ()] == [("other", Decimal("-1.00"))]
    assert order.data.coverage.adjustments is not None
    assert order.data.coverage.adjustments.state == "partial"


def test_stale_invoice_with_more_rows_does_not_replace_newer_discount() -> None:
    stale = _summary_page(
        [_SUB, ("Shipping", "$0.00"), ("Prime Savings", "-$2.00"), ("Grand Total", "$8.00")], invoice=True
    )
    newer = PageDocument(html=_summary_page([_SUB, _PRIME, _GRAND]).html, observed_at=OBS_T2)
    order = parse_pages([stale, newer])[0]
    assert isinstance(order.data, OrderData)
    assert [a.amount.amount for a in order.data.adjustments or ()] == [Decimal("-1.00")]
    assert [t.value.amount for t in order.data.totals or () if t.label == "Grand Total"] == [Decimal("9.00")]


@pytest.mark.parametrize(
    "rows",
    [
        [_SUB, ("Order Total Before Tax", "$10.00"), ("Tax", "$1.00"), ("Grand Total", "$11.00")],
        [_SUB, ("Item(s) Subtotal", "$5.00"), ("Grand Total", "$15.00")],
        [_SUB, ("Gift Card", "-$4.00"), ("Grand Total", "$6.00")],
    ],
)
def test_balanced_summaries_keep_complete_coverage(rows: list[tuple[str, str]]) -> None:
    order = parse_pages([_summary_page(rows)])[0]
    assert isinstance(order.data, OrderData)
    assert order.data.coverage.adjustments is not None and order.data.coverage.totals is not None
    assert order.data.coverage.adjustments.state == "complete"
    assert order.data.coverage.totals.state == "complete"


def _merge_stale_invoice_with_newer_details(
    invoice: list[tuple[str, str]], details: list[tuple[str, str]]
) -> OrderData:
    newer = PageDocument(html=_summary_page(details).html, observed_at=OBS_T2)
    order = parse_pages([_summary_page(invoice, invoice=True), newer])[0]
    assert isinstance(order.data, OrderData)
    return order.data


def test_newer_amount_due_keeps_its_own_coupon() -> None:
    data = _merge_stale_invoice_with_newer_details(
        [("Item(s) Subtotal", "$20.00"), ("Coupon", "-$2.00"), ("Grand Total", "$18.00")],
        [("Item(s) Subtotal", "$20.00"), ("Coupon", "-$3.00"), ("Amount Due", "$17.00")],
    )
    assert [a.amount.amount for a in data.adjustments or ()] == [Decimal("-3.00")]
    assert Decimal("17.00") in [t.value.amount for t in data.totals or ()]
    assert data.coverage.adjustments is not None and data.coverage.adjustments.state == "complete"


def test_one_shipment_subtotal_cannot_mask_a_missing_discount() -> None:
    subs = [("Item(s) Subtotal", "$20.00"), ("Item(s) Subtotal", "$2.00")]
    data = _merge_stale_invoice_with_newer_details(
        [*subs, ("Grand Total", "$20.00")],
        [*subs, ("Prime Savings", "-$2.00"), ("Grand Total", "$20.00")],
    )
    assert [(a.type, a.amount.amount) for a in data.adjustments or ()] == [("other", Decimal("-2.00"))]
    assert data.coverage.adjustments is not None and data.coverage.adjustments.state == "partial"


def test_stale_gross_only_invoice_does_not_replace_newer_total() -> None:
    data = _merge_stale_invoice_with_newer_details(
        [("Gross Total", "$17.00"), ("Grand Total", "$17.00")],
        [("Item(s) Subtotal", "$20.00"), ("Prime Savings", "-$2.00"), ("Grand Total", "$18.00")],
    )
    assert [t.value.amount for t in data.totals or () if t.label == "Grand Total"] == [Decimal("18.00")]


def test_aggregate_savings_row_is_not_double_counted() -> None:
    order = parse_pages(
        [
            _summary_page(
                [
                    ("Item(s) Subtotal", "$20.00"),
                    ("Coupon", "-$2.00"),
                    ("Your Savings", "-$2.00"),
                    ("Grand Total", "$18.00"),
                ]
            )
        ]
    )[0]
    assert isinstance(order.data, OrderData)
    assert [(a.type, a.amount.amount) for a in order.data.adjustments or ()] == [("coupon", Decimal("-2.00"))]


_FEE_EXAMPLE = [
    ("Item(s) Subtotal:", "$20.00"),
    ("Shipping &amp; Handling:", "$0.00"),
    ("Subscribe &amp; Save:", "-$1.00"),
    ("XX Bottle Deposit Fee", "$0.50"),
    ("Sweetened Beverage Surcharge (Local)", "$0.75"),
    ("Total before tax:", "$20.25"),
    ("Estimated tax to be collected:", "$1.50"),
    ("Grand Total:", "$21.75"),
]


def _summary_order(rows: list[tuple[str, str]], *, invoice: bool = False, colon: str = ":") -> OrderData:
    records = parse_pages([_summary_page(rows, invoice=invoice, colon=colon)])
    _assert_contract_valid(records)
    assert isinstance(records[0].data, OrderData)
    return records[0].data


def _summary_states(order: OrderData) -> tuple[str, str]:
    assert order.coverage.adjustments is not None and order.coverage.totals is not None
    return order.coverage.adjustments.state, order.coverage.totals.state


@pytest.mark.parametrize("invoice", [False, True])
def test_bottle_deposit_and_beverage_surcharge_are_fees(invoice: bool) -> None:
    order = _summary_order(_FEE_EXAMPLE, invoice=invoice, colon="")
    assert _amounts(order) == [
        ("shipping", Decimal("0.00")),
        ("subscribe_and_save_discount", Decimal("-1.00")),
        ("fee", Decimal("0.50")),
        ("fee", Decimal("0.75")),
        ("tax", Decimal("1.50")),
    ]
    assert _summary_states(order) == ("complete", "complete")


@pytest.mark.parametrize(
    "label",
    [
        "XX Bottle Deposit Fee",
        "Bottle Deposit Fee",
        "Bottle Deposit",
        "bottle deposit fee (local)",
        "XX BOTTLE DEPOSIT",
        "Sweetened Beverage Surcharge",
        "XX Sweetened Beverage Surcharge (Local)",
        "BEVERAGE SURCHARGE",
        "Sweetened Beverage Surcharge (<span>Local</span>)",
    ],
)
@pytest.mark.parametrize("colon", ["", ":", " :"])
def test_fee_label_variants_count_toward_the_total(label: str, colon: str) -> None:
    order = _summary_order([_SUB, (label, "$0.50"), ("Tax", "$0.25"), ("Grand Total", "$10.75")], colon=colon)
    assert _amounts(order) == [("fee", Decimal("0.50")), ("tax", Decimal("0.25"))]
    assert _summary_states(order) == ("complete", "complete")


def test_fee_is_part_of_the_basis_check() -> None:
    order = _summary_order([_SUB, ("Bottle Deposit Fee", "$0.50"), ("Grand Total", "$10.50")])
    assert [t.basis for t in order.totals or () if t.label == "Grand Total"] == ["before_tenders"]


def test_fee_that_does_not_add_up_stays_partial() -> None:
    order = _summary_order([_SUB, ("Bottle Deposit Fee", "$0.50"), ("Grand Total", "$11.00")])
    assert _amounts(order) == [("fee", Decimal("0.50"))]
    assert _summary_states(order) == ("partial", "partial")


@pytest.mark.parametrize("amount", ["-$0.50", "$0.00"])
@pytest.mark.parametrize("label", ["Bottle Deposit Fee", "Mystery Charge"])
def test_fee_and_unfamiliar_rows_without_a_positive_amount_stay_unreported(label: str, amount: str) -> None:
    order = _summary_order([_SUB, (label, amount), ("Grand Total", "$10.00")])
    assert _amounts(order) == []
    assert _summary_states(order) == ("partial", "partial")


@pytest.mark.parametrize(
    "label", ["Mystery Charge", "Gift Wrap", "Bottle Deposit Fee and Handling", "Pickup point service"]
)
@pytest.mark.parametrize("grand_total", ["$12.00", "$13.00"])
def test_unfamiliar_charge_is_other_and_stays_partial(label: str, grand_total: str) -> None:
    order = _summary_order([_SUB, (label, "$2.00"), ("Grand Total", grand_total)])
    assert _amounts(order) == [("other", Decimal("2.00"))]
    assert _summary_states(order) == ("partial", "partial")
    assert [t.basis for t in order.totals or () if t.label == "Grand Total"] == ["unknown"]


@pytest.mark.parametrize(
    "label",
    [
        "Total Charges",
        "Totals",
        "Sub-total of fees",
        "Refund Amount",
        "Refunds",
        "Available balance",
        "Payment",
        "Payments received",
        "Amount paid",
        "Store Card",
        "Gift Cards",
        "Giftcard",
        "Visa ending in 1234",
        "Mastercard",
        "Points",
        "Your Savings",
        "Prime Savings",
        "You saved",
        "Special Offers",
        "Deal of the day",
        "Rebate",
        "Markdown",
        "Promotional credit",
        "10% off",
        "Price reduction",
        "Price drop",
        "Cash-back",
        "Prime saves you",
        "Prepayment",
        "Amount prepaid",
        "Amount charged",
        "PayPal",
        "SNAP EBT",
        "Refunding to original method",
        "Reimbursement",
        "Returned items",
        "Chargeback",
        "Direct Debit",
        "Amount debited",
        "Bank Transfer",
        "Cash on Delivery",
        "Repayment",
        "Overpayment",
        "Amount payable",
        "Amount billed",
        "Installment",
        "SNAP benefits",
        "Affirm",
        "Price dropped by",
        "Price adjustment",
        "5% back",
        "Cash\u2011back",
        "Fee waiver",
        "Deduction",
        "Credited",
        "Due today",
        "Amount financed",
        "Amount collected",
        "Grandtotal",
        "Point(s) redeemed",
        "Instant reduction",
        "5% less",
    ],
)
def test_positive_totals_tenders_and_savings_are_never_charges(label: str) -> None:
    order = _summary_order([_SUB, (label, "$5.00"), ("Grand Total", "$15.00")])
    assert not {"other", "fee"} & {t for t, _ in _amounts(order)}


@pytest.mark.parametrize("label", ["Mystery", "Bottle Deposit Fee"])
def test_row_marked_as_a_total_is_never_a_charge(label: str) -> None:
    page = _summary_page([_SUB, (label, "$5.00"), ("Grand Total", "$15.00")])
    marked = page.html.replace(
        f'<div class="summary-row"><span class="summary-label">{label}',
        f'<div class="summary-row" data-total-basis="refund_total"><span class="summary-label">{label}',
    )
    assert marked != page.html
    order = parse_pages([PageDocument(html=marked, observed_at=OBS_T1)])[0]
    assert isinstance(order.data, OrderData)
    assert _amounts(order.data) == []
    assert _summary_states(order.data) == ("partial", "partial")


@pytest.mark.parametrize(
    "unfamiliar",
    [
        [("Fees and deposits", "$0.50")],
        # These cancel out, so the numbers add up with or without them.
        [("Mystery Charge", "$1.00"), ("Prime Savings", "-$1.00")],
        [("Import Charge", "€3.00")],
    ],
)
def test_unfamiliar_charges_are_dropped_when_recognized_rows_explain_the_total(
    unfamiliar: list[tuple[str, str]],
) -> None:
    order = _summary_order([_SUB, ("Bottle Deposit Fee", "$0.50"), *unfamiliar, ("Grand Total", "$10.50")])
    assert _amounts(order) == [("fee", Decimal("0.50"))]
    assert _summary_states(order) == ("partial", "partial")


@pytest.mark.parametrize(
    ("rows", "expected"),
    [
        (
            [("Bottle Deposit Fee", "$1.00"), ("Prime Savings", "-$2.00"), ("Gift Card", "-$2.00"), _GRAND],
            [("fee", Decimal("1.00")), ("other", Decimal("-2.00"))],
        ),
        (
            [("Prime Savings", "-$1.00"), ("Regular Price", "$25.00"), ("Gift Card", "-$1.00"), _GRAND],
            [("other", Decimal("-1.00"))],
        ),
    ],
)
def test_discount_equal_to_the_gift_card_is_kept(
    rows: list[tuple[str, str]], expected: list[tuple[str, Decimal]]
) -> None:
    # The total matches with or without the gift card, so dropping the discount would add up too.
    assert _amounts(_summary_order([_SUB, *rows])) == expected


@pytest.mark.parametrize("reverse", [False, True])
def test_unfamiliar_charge_that_does_not_add_up_never_hides_a_discount(reverse: bool) -> None:
    rows = [_SUB, _PRIME, ("Regular Price", "$25.00"), _GRAND]
    assert _amounts(_summary_order(rows, invoice=True)) == [("other", Decimal("-1.00"))]
    pages = [_summary_page(rows, invoice=True), _summary_page([_SUB, ("Tax", "TBD"), _GRAND])]
    order = parse_pages(pages[::-1] if reverse else pages)[0]
    assert isinstance(order.data, OrderData)
    assert _amounts(order.data) == [("other", Decimal("-1.00"))]


def test_replacement_status_link_never_fabricates_refund_vs_issued_refund() -> None:
    # Replacement order alone MUST emit 0 refunds even though it has /spr/returns/status link
    replace_only = parse_pages([_doc("order_details_replacement_link.html", observed_at=OBS_T1)])
    _assert_contract_valid(replace_only)
    assert [r.kind for r in replace_only] == ["order"]
    assert replace_only[0].data.status == "replacement_issued"

    # Full scenario: replacement order + refunded order + related transactions
    records = parse_pages(
        [
            _doc("order_details_replacement_link.html", observed_at=OBS_T1),
            _doc("order_details_refunded.html", observed_at=OBS_T1),
            _doc("related_transactions_replacement_vs_refund.html", observed_at=OBS_T2),
        ]
    )
    _assert_contract_valid(records)
    orders = {r.id: r for r in records if r.kind == "order"}
    charges = [r for r in records if r.kind == "charge"]
    refunds = [r for r in records if r.kind == "refund"]

    assert len(orders) == 2
    assert len(charges) == 2
    assert len(refunds) == 1

    refunded_order = orders["111-0000003-0000002"]
    assert isinstance(refunded_order.data, OrderData)
    assert refunded_order.data.totals is not None
    assert any(t.basis == "refund_total" and t.value.amount == Decimal("48.00") for t in refunded_order.data.totals)

    refund = refunds[0]
    assert isinstance(refund.data, RefundData)
    assert refund.data.amount.amount == Decimal("48.00")
    assert refund.data.links.orders is not None
    assert [ol.order_id for ol in refund.data.links.orders] == ["111-0000003-0000002"]
    assert refund.data.links.charges is None
    assert refund.data.links.lines is None
    assert refund.data.links.delivery_groups is None


def test_twin_same_day_debits_preserved_and_partial_gift_card_coverage() -> None:
    records = parse_pages(
        [
            _doc("order_details_twin_debits.html", observed_at=OBS_T1),
            _doc("related_transactions_twin_debits.html", observed_at=OBS_T2),
        ]
    )
    _assert_contract_valid(records)

    orders = [r for r in records if r.kind == "order"]
    charges = [r for r in records if r.kind == "charge"]
    refunds = [r for r in records if r.kind == "refund"]

    assert len(orders) == 1
    assert len(charges) == 2  # Both identical same-day -$10.00 debits survive!
    assert charges[0].id != charges[1].id
    assert all(
        isinstance(c.data, ChargeData)
        and c.data.amount.amount == Decimal("-10.00")
        and c.data.date == _dt.date(2026, 2, 2)
        for c in charges
    )

    assert len(refunds) == 1
    assert isinstance(refunds[0].data, RefundData)
    assert refunds[0].data.status == "pending"
    assert refunds[0].data.amount.amount == Decimal("10.00")
    assert refunds[0].data.links.charges is None

    order = orders[0]
    assert isinstance(order.data, OrderData)
    # Partial gift card coverage preserved because related_transactions directs users elsewhere
    assert order.data.coverage.payments.state == "partial"
    assert order.data.coverage.payments.view == "related_transactions"

    # Gift card is a planned tender (NOT an adjustment!), and Remaining Balance cites pt_gift
    assert order.data.planned_tenders is not None
    tenders_by_type = {t.type: t for t in order.data.planned_tenders}
    assert tenders_by_type["gift_card"].amount is not None
    assert tenders_by_type["gift_card"].amount.amount == Decimal("10.00")
    assert tenders_by_type["card"].amount is None
    assert order.data.totals is not None
    rem = next(t for t in order.data.totals if t.basis == "remaining_due")
    assert rem.value.amount == Decimal("20.00")
    assert rem.applied_tender_ids == (tenders_by_type["gift_card"].id,)

    # Feeding a duplicate capture of the same transactions page remains idempotent (still 2 charges!)
    dup_records = parse_pages(
        [
            _doc("order_details_twin_debits.html", observed_at=OBS_T1),
            _doc("related_transactions_twin_debits.html", observed_at=OBS_T2),
            _doc("related_transactions_twin_debits.html", observed_at=OBS_T3),
        ]
    )
    _assert_contract_valid(dup_records)
    assert len([r for r in dup_records if r.kind == "charge"]) == 2
    assert len([r for r in dup_records if r.kind == "refund"]) == 1


def test_shared_multi_order_charge_emitted_once_and_unrelated_same_day_charges_stay_distinct() -> None:
    # Single transactions capture + duplicate capture of the same shared charge
    records = parse_pages(
        [
            _doc("order_details_shared_a.html", observed_at=OBS_T1),
            _doc("order_details_shared_b.html", observed_at=OBS_T1),
            _doc("related_transactions_shared_charge.html", observed_at=OBS_T2),
            _doc("related_transactions_shared_charge.html", observed_at=OBS_T3),
        ]
    )
    _assert_contract_valid(records)

    orders = [r for r in records if r.kind == "order"]
    charges = [r for r in records if r.kind == "charge"]
    assert len(orders) == 2
    assert len(charges) == 1  # Shared charge emitted ONCE!

    charge = charges[0]
    assert isinstance(charge.data, ChargeData)
    assert charge.data.amount.amount == Decimal("-30.00")
    assert charge.data.links.orders is not None
    link_map = {ol.order_id: ol.amount.amount if ol.amount else None for ol in charge.data.links.orders}
    assert link_map == {
        "111-0000012-0000001": Decimal("12.00"),
        "111-0000012-0000002": Decimal("18.00"),
    }
    assert charge.data.links.lines is None
    assert charge.data.links.delivery_groups is None

    # Unrelated orders on separate transactions pages with identical amount/date/card MUST NOT merge
    tx_a = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <table class="transactions"><tbody><tr class="transaction-row">
          <td class="tx-date">2026-03-11</td><td class="tx-status">Completed</td>
          <td class="tx-tender">Visa ending in 8222</td><td class="tx-orders">111-0000012-0000001</td>
          <td class="tx-amount">-$10.00</td>
        </tr></tbody></table></main></body></html>""",
        observed_at=OBS_T2,
        source_label="tx-a",
    )
    tx_b = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <table class="transactions"><tbody><tr class="transaction-row">
          <td class="tx-date">2026-03-11</td><td class="tx-status">Completed</td>
          <td class="tx-tender">Visa ending in 8222</td><td class="tx-orders">111-0000012-0000002</td>
          <td class="tx-amount">-$10.00</td>
        </tr></tbody></table></main></body></html>""",
        observed_at=OBS_T2,
        source_label="tx-b",
    )
    separate = parse_pages([tx_a, tx_b])
    _assert_contract_valid(separate)
    assert len(separate) == 2


def test_digital_order_preserves_empty_delivery_groups_vs_null() -> None:
    records = parse_pages([_doc("order_details_digital.html", observed_at=OBS_T1)])
    stream = _assert_contract_valid(records)
    assert len(records) == 1

    order = records[0]
    assert isinstance(order.data, OrderData)
    assert order.data.status == "fulfilled_digital"
    assert order.data.delivery_groups == ()
    assert order.data.coverage.delivery_groups is not None
    assert order.data.coverage.delivery_groups.state == "complete"
    assert order.data.coverage.delivery_groups.view == "digital_order_details"

    wire = json.loads(stream.strip())
    assert wire["data"]["delivery_groups"] == []


def test_changing_quantities_repeated_asin_preserved() -> None:
    records = parse_pages([_doc("order_details_changing_quantities.html", observed_at=OBS_T1)])
    _assert_contract_valid(records)
    assert len(records) == 1

    order = records[0]
    assert isinstance(order.data, OrderData)
    assert order.data.status == "partially_cancelled"
    assert order.data.lines is not None and len(order.data.lines) == 2
    assert (order.data.lines[0].quantity, order.data.lines[0].cancelled_quantity) == (3, 1)
    assert (order.data.lines[1].quantity, order.data.lines[1].cancelled_quantity) == (2, 0)
    assert order.data.lines[0].product_ids == order.data.lines[1].product_ids


def _fresh_soup() -> BeautifulSoup:
    return BeautifulSoup((FIXTURES_DIR / "grocery_order_fresh.html").read_text(encoding="utf-8"), "html.parser")


def _fresh_order(page: BeautifulSoup | str, *, observed_at: str = OBS_T1) -> OrderData:
    records = parse_pages([PageDocument(html=str(page), observed_at=observed_at)])
    _assert_contract_valid(records)
    assert len(records) == 1  # No invented charges!
    assert records[0].id == "111-0000007-0000007"
    assert records[0].extensions is None
    assert isinstance(records[0].data, OrderData)
    return records[0].data


def _fresh_row_cells(soup: BeautifulSoup, row: int = 1) -> list[Tag]:
    """Return the image, title, quantity, weight and total cells of a Fresh item row."""
    row_el = soup.find(id=f"synthetic-row-{row}")
    assert isinstance(row_el, Tag)
    return row_el.select("[role='gridcell']")


def _fresh_summary_value(soup: BeautifulSoup, label: str) -> Tag:
    dt = next(d for d in soup.select("#order-summary dt") if d.get_text(strip=True) == label)
    dd = dt.find_next("dd")
    assert isinstance(dd, Tag)
    return dd


def _amounts(order: OrderData) -> list[tuple[str, Decimal]]:
    return [(a.type, a.amount.amount) for a in order.adjustments or ()]


def test_fresh_order_lines_fees_tip_and_totals() -> None:
    order = _fresh_order(_fresh_soup())
    assert (order.placed, order.status, order.currency) == (_dt.date(2026, 2, 15), "delivered", "USD")
    assert [
        (ln.title, ln.product_ids[0].value if ln.product_ids else None, ln.quantity, ln.extended_price.amount)
        for ln in order.lines or ()
        if ln.extended_price is not None
    ] == [
        ("Organic Oat Milk, 64 fl oz", "B000FRS001", 4, Decimal("12.00")),
        ("Sourdough Bread Loaf", "B000FRS002", 2, Decimal("7.98")),
        ("Baby Spinach, 5 oz", "B000FRS003", 1, Decimal("5.49")),
        ("Sparkling Water, 12 pack", "B000FRS004", 2, Decimal("6.00")),
    ]
    assert all(ln.unit_price is None for ln in order.lines or ())
    assert _amounts(order) == [("shipping", Decimal("0.00")), ("tax", Decimal("1.26")), ("tip", Decimal("5.00"))]
    assert [(t.label, t.value.amount) for t in order.totals or ()] == [
        ("Item(s) Subtotal", Decimal("31.47")),
        ("Total before tax", Decimal("31.47")),
        ("Grand Total", Decimal("37.73")),
    ]
    assert (order.totals or ())[-1].basis == "before_tenders"
    assert order.coverage.lines.state == "complete"
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "complete"
    assert order.coverage.totals is not None and order.coverage.totals.state == "complete"
    assert order.delivery_groups is None and order.planned_tenders is None


@pytest.mark.parametrize("placement", ["moved", "display_none_sections", "display_none_wrapper"])
def test_fresh_sections_are_read_wherever_the_page_puts_them(placement: str) -> None:
    soup = _fresh_soup()
    line_items, summary = soup.find(id="line-items"), soup.find(id="order-summary")
    assert isinstance(line_items, Tag) and isinstance(summary, Tag)
    if placement == "moved":
        soup.find(id="ufpo-od-actionable-widget-container").append(line_items.extract())
        soup.find(id="ufpo-od-readonly-widget-container").append(summary.extract())
    elif placement == "display_none_sections":
        soup.find(id="item-list-page")["style"] = "display: none"
        summary["style"] = "display: none"
    else:
        summary.parent["style"] = "display: none"
    assert _fresh_order(soup) == _fresh_order(_fresh_soup())


@pytest.mark.parametrize(
    ("status_text", "expected"),
    [("Arriving February 16", "arriving"), ("Out for delivery", "out_for_delivery"), (None, "unknown")],
)
def test_fresh_status_never_comes_from_progress_steps(status_text: str | None, expected: str) -> None:
    soup = _fresh_soup()
    status = soup.find(id="ufpo-order-status-secondary")
    assert isinstance(status, Tag)
    if status_text is None:
        status.decompose()
    else:
        status.string = status_text
    assert _fresh_order(soup).status == expected


def _new_fresh_soup() -> BeautifulSoup:
    """The newer page: status in the main heading, a hint below it, and a tip that can still be changed."""
    html = (FIXTURES_DIR / "grocery_order_fresh_editable_tip.html").read_text(encoding="utf-8")
    return BeautifulSoup(html, "html.parser")


def test_new_fresh_page_reads_heading_status_and_editable_tip() -> None:
    order = _fresh_order(_new_fresh_soup())
    assert order.status == "delivered"
    assert _amounts(order) == [
        ("shipping", Decimal("1.00")),
        ("discount", Decimal("-2.00")),
        ("tip", Decimal("3.00")),
    ]
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "complete"
    assert order.coverage.lines.state == "complete"


@pytest.mark.parametrize(
    ("heading", "below", "expected"),
    [
        ("Arriving today", "Be sure to chill any perishables.", "arriving"),
        ("Out for delivery", "Arriving by 9 PM", "out_for_delivery"),
        ("Your order", "Delivered March 3", "delivered"),
        ("Thank you", "Be sure to chill any perishables.", "unknown"),
        (None, "Delivered March 3", "delivered"),
        ("Cancelled", None, "cancelled"),
    ],
)
def test_fresh_status_prefers_a_recognized_heading(heading: str | None, below: str | None, expected: str) -> None:
    soup = _new_fresh_soup()
    for el_id, text in (("ufpo-order-status-primary", heading), ("ufpo-order-status-secondary", below)):
        el = soup.find(id=el_id)
        if text is None:
            el.decompose()
        else:
            el.string = text
    assert _fresh_order(soup).status == expected


@pytest.mark.parametrize(
    "decoy",
    [
        '<div class="a-alert">{}</div>',
        '<div class="hide">{}</div>',
        '<div style="display:none">{}</div>',
        '<div class="a-carousel-card">{}</div>',
        '<div role="table">{}</div>',
    ],
)
@pytest.mark.parametrize("page", [_fresh_soup, _new_fresh_soup])
def test_fresh_heading_decoys_never_supply_the_status(decoy: str, page: Callable[[], BeautifulSoup]) -> None:
    soup = page()
    soup.body.insert(0, _fragment(decoy.format('<h1 id="ufpo-order-status-primary">Cancelled</h1>')))
    heading = soup.select("#ufpo-order-status-primary")[-1]
    heading.append(_fragment(decoy.format("Refunded")))
    assert _fresh_order(soup) == _fresh_order(page())


def test_hidden_copy_inside_the_fresh_heading_is_ignored() -> None:
    soup = _new_fresh_soup()
    heading = soup.find(id="ufpo-order-status-primary")
    heading.append(_fragment('<span class="hide" id="ufpo-order-status-primary">Cancelled</span>'))
    assert _fresh_order(soup) == _fresh_order(_new_fresh_soup())


@pytest.mark.parametrize("copy", ["", "Your order", "Delivered March 3"])
def test_second_fresh_heading_without_another_status_changes_nothing(copy: str) -> None:
    soup = _new_fresh_soup()
    soup.body.append(_fragment(f'<h2 id="ufpo-order-status-primary">{copy}</h2>'))
    assert _fresh_order(soup).status == "delivered"


def test_progress_steps_inside_the_fresh_heading_are_ignored() -> None:
    soup = _new_fresh_soup()
    heading = soup.find(id="ufpo-order-status-primary")
    heading.string = "Arriving today"
    heading.append(soup.select_one("ul.ufpo-progress-tracker").extract())
    assert _fresh_order(soup).status == "arriving"


def test_conflicting_fresh_headings_give_no_status() -> None:
    soup = _new_fresh_soup()
    soup.find(id="ufpo-order-status-secondary").string = "Delivered March 3"
    soup.body.append(_fragment('<h1 id="ufpo-order-status-primary">Cancelled</h1>'))
    assert _fresh_order(soup).status == "unknown"


@pytest.mark.parametrize(
    "cell",
    [
        '<dt><span id="ufpo-tip-label">Driver tip: <a href="#">Edit</a></span></dt>',
        '<dt><span id="ufpo-tip-label">Driver tip:</span><button>Edit</button></dt>',
        '<dt><span id="ufpo-tip-label">Driver tip:</span><span class="a-button"><input type="submit">'
        '<span class="a-button-text">Edit</span></span></dt>',
        '<dt><span id="ufpo-tip-label">Driver tip:</span></dt><span><a href="#">Edit</a></span>',
        '<dt><span id="ufpo-tip-label">Driver tip:</span> <span role="link">Change</span> <span role="button">Close</span></dt>',
        '<dt><button>Edit</button><span id="ufpo-tip-label">Driver tip:</span></dt>',
        '<dt><!-- tip row --><span>Driver tip:</span> <a href="#">Edit</a></dt>',
        '<dt><span>Driver tip:</span> <a href="#">Edit</a><script>var a=1</script></dt>',
        '<dt><a href="#">Driver tip:</a></dt>',
        '<dt><a href="#">Driver tip:</a> <a href="#">Edit</a></dt>',
    ],
)
def test_fresh_tip_is_read_wherever_the_edit_control_is(cell: str) -> None:
    soup = _new_fresh_soup()
    _set(soup.find(id="ufpo-tip-label").find_parent("div"), cell)
    order = _fresh_order(soup)
    assert ("tip", Decimal("3.00")) in _amounts(order)
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "complete"


@pytest.mark.parametrize("label", ["Service tip: <a href='#'>Edit</a>", "Driver tip support: <a href='#'>Edit</a>", "Driver tip: <span>Pending</span>", "Driver tip: Edit", "Delivery Fee: <a href='#'>Edit</a>"])
def test_other_fresh_labels_stay_unrecognized(label: str) -> None:
    soup = _new_fresh_soup()
    _set(soup.find(id="ufpo-tip-label").find_parent("dt"), label)
    order = _fresh_order(soup)
    assert ("other", Decimal("3.00")) in _amounts(order)
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "partial"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Arriving Friday", "arriving"),
        ("Now arriving March 9", "arriving"),
        ("Preparing for shipment, arriving Friday", "arriving"),
        ("Shipped, arriving Friday", "shipped"),
        ("In transit, arriving Friday", "shipped"),
        ("Out for delivery, arriving today", "out_for_delivery"),
        ("Not yet shipped, arriving Friday", "ordered"),
        ("Preparing for shipment", "ordered"),
    ],
)
def test_arriving_status_on_orders_and_delivery_groups(text: str, expected: str) -> None:
    head = '<h1>Order Details</h1><span class="order-id">111-0000031-0000031</span>'
    item = (
        '<div class="order-item"><a class="item-title" href="/dp/B000MUG001">Mug</a>'
        '<span class="unit-price">$12.00</span></div>'
    )
    bodies = {
        "order": f'<main id="orderDetails" class="order-details">{head}<p class="order-status">{text}</p>{item}</main>',
        "group": f'<main id="orderDetails" class="order-details">{head}<section class="shipment">'
        f'<h2 class="shipment-status">{text}</h2>{item}</section></main>',
        "list": f'<main class="order-history"><div class="order-card"><span class="order-id">111-0000031-0000031</span>'
        f'<span class="delivery-status">{text}</span>{item}</div></main>',
    }
    for name, body in bodies.items():
        page = PageDocument(html=f"<html><body>{body}</body></html>", observed_at=OBS_T1)
        order = parse_pages([page])[0].data
        assert isinstance(order, OrderData)
        assert order.status == expected, name
        if name == "group":
            assert [dg.status for dg in order.delivery_groups or ()] == [expected]


@pytest.mark.parametrize(
    ("other", "expected"),
    [("Preparing for shipment", "ordered"), ("Shipped", "arriving"), ("Delivered", "arriving")],
)
@pytest.mark.parametrize("reverse", [False, True])
def test_arriving_ranks_between_ordered_and_shipped(other: str, expected: str, reverse: bool) -> None:
    texts = ["Arriving Friday", other]
    groups = "".join(
        f'<section class="shipment"><h2 class="shipment-status">{text}</h2><div class="order-item">'
        f'<a class="item-title" href="/dp/B000MUG00{n}">Mug {n}</a><span class="unit-price">$12.00</span></div></section>'
        for n, text in enumerate(reversed(texts) if reverse else texts)
    )
    html = f"""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
    <span class="order-id">111-0000031-0000031</span>{groups}</main></body></html>"""
    order = parse_pages([PageDocument(html=html, observed_at=OBS_T1)])[0].data
    assert isinstance(order, OrderData)
    assert order.status == expected


def test_fresh_paid_delivery_fee_and_unresolvable_fee() -> None:
    soup = _fresh_soup()
    _fresh_summary_value(soup, "Delivery Fee:").string = "$9.95"
    _fresh_summary_value(soup, "Grand Total:").string = "$47.68"
    paid = _fresh_order(soup)
    assert _amounts(paid)[0] == ("shipping", Decimal("9.95"))
    assert paid.coverage.adjustments is not None and paid.coverage.adjustments.state == "complete"

    # Two amounts with no strike marker: neither may be guessed as the charged one.
    fee = _fresh_summary_value(soup, "Delivery Fee:")
    fee.string = "$9.95 $0.00"
    unclear = _fresh_order(soup)
    assert [t for t, _ in _amounts(unclear)] == ["tax", "tip"]
    assert unclear.coverage.adjustments is not None and unclear.coverage.adjustments.state == "partial"
    assert unclear.coverage.totals is not None and unclear.coverage.totals.state == "partial"


def test_fresh_tip_counts_toward_the_grand_total() -> None:
    soup = _fresh_soup()
    _fresh_summary_value(soup, "Driver tip:").string = "$6.00"
    order = _fresh_order(soup)
    assert ("tip", Decimal("6.00")) in _amounts(order)
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "partial"
    assert order.coverage.lines.state == "complete"


@pytest.mark.parametrize("change", ["count", "no_count", "bad_quantity", "line_total", "no_line_total", "subtotal", "row"])
def test_fresh_line_coverage_needs_matching_count_and_subtotal(change: str) -> None:
    soup = _fresh_soup()
    count = soup.find(id="ufpo-item-details-total-ordered-quantity")
    assert isinstance(count, Tag)
    if change == "count":
        count.string = "(10)"
    elif change == "no_count":
        count.decompose()
    elif change == "bad_quantity":
        _fresh_row_cells(soup)[2].string = "4 lb"
    elif change == "line_total":
        _fresh_row_cells(soup)[4].string = "$12.01"
    elif change == "no_line_total":
        _fresh_row_cells(soup)[4].string = "Pending"
    elif change == "subtotal":
        _fresh_summary_value(soup, "Item(s) Subtotal:").string = "$31.48"
    else:
        soup.find(id="synthetic-row-1").decompose()
    order = _fresh_order(soup)
    assert order.coverage.lines.state == "partial"
    assert len(order.lines or ()) == (3 if change == "row" else 4)
    if change == "bad_quantity":
        assert (order.lines or ())[0].quantity is None


def test_fresh_item_count_without_parentheses() -> None:
    soup = _fresh_soup()
    soup.find(id="ufpo-item-details-total-ordered-quantity").string = "9"
    assert _fresh_order(soup).coverage.lines.state == "complete"


def test_fresh_weight_is_never_a_quantity() -> None:
    soup = _fresh_soup()
    _fresh_row_cells(soup)[3].string = "7"
    order = _fresh_order(soup)
    first = (order.lines or ())[0]
    assert first.quantity == 4
    assert first.extended_price is not None and first.extended_price.amount == Decimal("12.00")
    assert order.coverage.lines.state == "partial"

    _fresh_row_cells(soup)[2].string = ""
    assert (_fresh_order(soup).lines or ())[0].quantity is None


def test_fresh_reordered_columns_are_not_read_by_position() -> None:
    soup = _fresh_soup()
    headers = soup.select("[role='columnheader']")
    headers[1].string, headers[3].string = "Total", "Quantity"
    order = _fresh_order(soup)
    assert order.lines == ()
    assert order.coverage.lines.state == "partial"


def test_fresh_struck_line_total_is_ignored() -> None:
    soup = _fresh_soup()
    cell = _fresh_row_cells(soup)[4]
    cell.clear()
    cell.append(BeautifulSoup('<s>$15.00</s> <span>$12.00</span>', "html.parser"))
    assert _fresh_order(soup).coverage.lines.state == "complete"


def test_fresh_layout_drift_fails_closed() -> None:
    soup = _fresh_soup()
    soup.select_one(".ufpo-item-list-table").decompose()
    soup.select_one("dl.ufpo-order-summary-list").decompose()
    with pytest.raises(HtmlParseError) as exc_info:
        parse_pages([PageDocument(html=str(soup), observed_at=OBS_T1)])
    assert exc_info.value.code == "layout_drift"


def test_fresh_detection_does_not_affect_regular_order_pages() -> None:
    # A Fresh "Buy again" widget on its own, or on a regular page, is not a Fresh order.
    widget = str(_fresh_soup().find(id="ufpo-repeat-items-widget"))
    regular = (FIXTURES_DIR / "order_details_standard.html").read_text(encoding="utf-8")
    assert detect_view(regular.replace("</body>", widget + "</body>")) == "order_details"
    assert detect_view(f"<html><head><title>Order Details</title></head><body>{widget}</body></html>") == "order_details"
    assert detect_view(str(_fresh_soup())) == "grocery_order_details"


def test_fresh_partial_lines_win_over_order_history_titles() -> None:
    soup = _fresh_soup()
    _fresh_row_cells(soup)[3].string = "2.1 lb"
    history = PageDocument(
        html="""<html><body><div class="order-history"><div class="order-card">
        <span class="order-date">Order placed February 15, 2026</span><span class="order-id">111-0000007-0000007</span>
        <span class="order-total">$37.73</span><a href="/dp/B000FRS001">Organic Oat Milk, 64 fl oz</a>
        </div></div></body></html>""",
        observed_at=OBS_T1,
    )
    records = parse_pages([history, PageDocument(html=str(soup), observed_at=OBS_T1)])
    _assert_contract_valid(records)
    data = records[0].data
    assert isinstance(data, OrderData)
    assert [ln.quantity for ln in data.lines or ()] == [4, 2, 1, 2]


def _fragment(html: str) -> BeautifulSoup:
    return BeautifulSoup(html, "html.parser")


def _set(el: Tag, html: str) -> None:
    el.clear()
    el.append(_fragment(html))


def _fresh_invoice() -> str:
    """Return a printable invoice for the Fresh order whose own line coverage is complete."""
    items = "".join(
        f'<div class="order-item"><a href="/dp/B000FRS00{i}">Item {i}</a><span class="qty">{q}</span></div>'
        for i, q in enumerate((4, 2, 1, 2), 1)
    )
    return (
        '<html lang="en-us"><body><div id="printable-invoice">'
        f'<span class="order-id">111-0000007-0000007</span>{items}</div></body></html>'
    )


def test_hidden_fresh_fragment_never_exposes_its_siblings() -> None:
    hidden = """<div hidden><div id="item-list-page"><div class="ufpo-item-list-table"></div></div>
    <span class="order-id">111-0000088-0000088</span></div>"""
    regular = (FIXTURES_DIR / "order_details_standard.html").read_text(encoding="utf-8")
    page = parse_page(PageDocument(html=regular.replace("<h1>", hidden + "<h1>", 1), observed_at=OBS_T1))
    assert page.orders[0].order_id == "111-0000001-0000001"

    soup = _fresh_soup()
    holder = soup.find(id="order-summary").parent
    holder["style"] = "display:none"
    holder.append(_fragment('<div id="ufpo-order-status-secondary">Cancelled</div>'))
    assert _fresh_order(soup) == _fresh_order(_fresh_soup())


@pytest.mark.parametrize("decoy", ["carousel_in_table", "alert_in_table", "summary_in_alert", "alert_in_summary"])
def test_fresh_decoys_inside_or_around_sections_supply_nothing(decoy: str) -> None:
    soup = _fresh_soup()
    rows = "<div role='row'>" + str(soup.find(id="synthetic-row-2")) + "</div>"
    rows = rows.replace("B000FRS002", "B000BUY009").replace("Sourdough Bread Loaf", "Decoy")
    table = soup.select_one(".ufpo-item-list-table")
    if decoy == "carousel_in_table":
        table.append(_fragment(f'<div id="ufpo-repeat-items-widget">{rows}</div>'))
    elif decoy == "alert_in_table":
        table.append(_fragment(f'<div class="a-box a-alert">{rows}</div><div role="table">{rows}</div>'))
    elif decoy == "summary_in_alert":
        soup.body.append(
            _fragment(
                """<div class="a-alert aok-hidden"><div id="order-summary"><span>Order #: 111-0000066-0000066</span>
                <dl class="ufpo-order-summary-list"><dt>Delivery Fee:</dt><dd>$6.00</dd></dl></div></div>"""
            )
        )
    else:
        soup.find(id="order-summary").insert(
            0,
            _fragment(
                """<div class="a-alert"><span class="order-id">Order #: 111-0000066-0000066</span>
                <span>Ordered March 1, 2026 1:00AM</span></div>"""
            ),
        )
    assert _fresh_order(soup) == _fresh_order(_fresh_soup())


def test_fresh_status_in_a_decoy_or_with_conflicts_is_not_used() -> None:
    cancelled = '<h4 id="ufpo-order-status-secondary">Cancelled</h4>'
    soup = _fresh_soup()
    soup.body.insert(0, _fragment(f'<div class="a-box a-alert">{cancelled}</div>'))
    assert _fresh_order(soup) == _fresh_order(_fresh_soup())

    soup = _fresh_soup()
    soup.body.append(_fragment(cancelled))
    assert _fresh_order(soup).status == "unknown"


def test_fresh_order_id_comes_only_from_the_summary() -> None:
    soup = _fresh_soup()
    soup.find(id="order-summary")["id"] = "summary-new"
    soup.find(id="ufpo-repeat-items-widget").append(_fragment('<span class="order-id">111-0000066-0000066</span>'))
    with pytest.raises(HtmlParseError) as exc_info:
        parse_pages([PageDocument(html=str(soup), observed_at=OBS_T1)])
    assert exc_info.value.code == "missing_order_id"


def test_fresh_duplicate_summary_is_read_once_and_conflicting_ones_never() -> None:
    soup = _fresh_soup()
    clone = _fragment(str(soup.find(id="order-summary")))
    soup.find(id="ufpo-od-readonly-widget-container").append(clone)
    assert _fresh_order(soup) == _fresh_order(_fresh_soup())

    _fresh_summary_value(soup, "Driver tip:").string = "$9.00"
    with pytest.raises(HtmlParseError):
        parse_pages([PageDocument(html=str(soup), observed_at=OBS_T1)])


def test_fresh_amount_split_across_elements_keeps_its_cents() -> None:
    soup = _fresh_soup()
    _set(_fresh_row_cells(soup)[4], "<span>$</span><span>12</span><span>.</span><span>00</span>")
    _set(_fresh_summary_value(soup, "Grand Total:"), "<span>$</span> <span>37</span><span>.</span><span>73</span>")
    assert _fresh_order(soup) == _fresh_order(_fresh_soup())


@pytest.mark.parametrize(
    "markup",
    ["$12<sup>00</sup>", "Refunded $12.00", "$12.00/lb", "$12.00 $12.00", "<s>$12.00</s>", "$12.00 <b>50</b>"],
)
def test_fresh_line_total_must_be_one_whole_amount(markup: str) -> None:
    soup = _fresh_soup()
    _set(_fresh_row_cells(soup)[4], markup)
    order = _fresh_order(soup)
    assert (order.lines or ())[0].extended_price is None
    assert order.coverage.lines.state == "partial"


@pytest.mark.parametrize(
    "markup",
    [
        '<span style="text-decoration: line-through">$9.95</span>',
        '<span style="text-decoration:line-through">$9.95</span> Waived',
        "<del>$9.95</del> FREE on orders over $35.00",
    ],
)
def test_fresh_unclear_fee_is_not_emitted(markup: str) -> None:
    soup = _fresh_soup()
    _set(_fresh_summary_value(soup, "Delivery Fee:"), markup)
    order = _fresh_order(soup)
    assert [t for t, _ in _amounts(order)] == ["tax", "tip"]
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "partial"


@pytest.mark.parametrize("invoice", [False, True])
@pytest.mark.parametrize("strike", ['class="a-text-strike"', 'style="text-decoration: line-through"'])
def test_struck_amounts_are_ignored_on_regular_pages(invoice: bool, strike: str) -> None:
    rows = [("Item(s) Subtotal", "$10.00"), ("Delivery Fee", f"<span {strike}>$9.95</span> $0.00"), ("Grand Total", "$10.00")]
    order = parse_pages([_summary_page(rows, invoice=invoice)])[0].data
    assert isinstance(order, OrderData)
    assert _amounts(order) == [("shipping", Decimal("0.00"))]
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "complete"


def test_fresh_linked_image_does_not_hide_the_title() -> None:
    soup = _fresh_soup()
    _fresh_row_cells(soup)[0].find("img").wrap(soup.new_tag("a", href="/gp/product/B000OTHER1"))
    assert _fresh_order(soup) == _fresh_order(_fresh_soup())


@pytest.mark.parametrize("problem", ["blank_title", "two_products", "missing_cell", "hidden_weight"])
def test_fresh_incomplete_row_makes_lines_partial(problem: str) -> None:
    soup = _fresh_soup()
    cells = _fresh_row_cells(soup)
    if problem == "blank_title":
        cells[1].find("span").string = ""
    elif problem == "two_products":
        cells[1].insert(0, _fragment('Substituted for <a href="/gp/product/B000OLD001">Original Milk</a>'))
    elif problem == "missing_cell":
        cells[2].decompose()
    else:
        _set(cells[3], '<span class="aok-hidden">2.1 lb</span>')
    order = _fresh_order(soup)
    assert order.coverage.lines.state == "partial"
    assert "Original Milk" not in {ln.title for ln in order.lines or ()}
    assert len(order.lines or ()) == (3 if problem == "missing_cell" else 4)


def test_fresh_table_without_readable_rows_is_partial_and_keeps_history_lines() -> None:
    soup = _fresh_soup()
    for row in soup.select("[id^='synthetic-row-']"):
        row.decompose()
    order = _fresh_order(soup)
    assert order.lines == () and order.coverage.lines.state == "partial"

    history = """<html><body><div class="order-history"><div class="order-card">
    <span class="order-id">111-0000007-0000007</span><span class="order-total">$37.73</span>
    <a href="/dp/B000FRS001">Organic Oat Milk, 64 fl oz</a></div></div></body></html>"""
    records = parse_pages([PageDocument(html=h, observed_at=OBS_T1) for h in (history, str(soup))])
    data = records[0].data
    assert isinstance(data, OrderData)
    assert [ln.title for ln in data.lines or ()] == ["Organic Oat Milk, 64 fl oz"]


@pytest.mark.parametrize("label", ["Gift Card Amount:", "Rewards Points:"])
def test_fresh_deduction_is_emitted_as_a_planned_tender(label: str) -> None:
    soup = _fresh_soup()
    grand = _fresh_summary_value(soup, "Grand Total:")
    grand.string = "$27.73"
    rows = soup.select_one("#order-summary dl")
    rows.append(_fragment(f"<div><div><dt>{label}</dt></div><div><dd>-$10.00</dd></div></div>"))
    order = _fresh_order(soup)
    assert [t.amount.amount for t in order.planned_tenders or () if t.amount] == [Decimal("10.00")]
    assert order.coverage.planned_tenders.state == "complete"
    final = (order.totals or ())[-1]
    assert final.basis == "remaining_due"
    assert final.applied_tender_ids == tuple(t.id for t in order.planned_tenders or ())
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "complete"


@pytest.mark.parametrize("reason", ["weight", "count", None])
def test_invoice_never_upgrades_partial_fresh_lines(reason: str | None) -> None:
    soup = _fresh_soup()
    if reason == "weight":
        _fresh_row_cells(soup)[3].string = "1.5 lb"
    elif reason == "count":
        soup.find(id="ufpo-item-details-total-ordered-quantity").string = "(10)"
    docs = [PageDocument(html=h, observed_at=OBS_T1) for h in (str(soup), _fresh_invoice())]
    for ordering in (docs, docs[::-1]):
        records = parse_pages(ordering)
        _assert_contract_valid(records)
        data = records[0].data
        assert isinstance(data, OrderData)
        assert data.coverage.lines.state == ("partial" if reason else "complete")


@pytest.mark.parametrize("root", ['class="wfm-order"', 'class="ufg-order"', 'data-component="grocery-order"'])
def test_known_grocery_containers_stay_unsupported(root: str) -> None:
    page = PageDocument(
        html=f"""<html lang="en-us"><head><title>Order Details</title></head><body><main {root}>
        <h1>Order Details</h1><span class="order-id">111-0000017-0000017</span>
        <div class="order-item"><a href="/dp/B000WFM001">Bananas 2.1 lb</a><span class="item-price">$1.24</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    record = parse_pages([page])[0]
    assert isinstance(record.data, OrderData) and record.data.lines is None
    assert record.extensions is not None and record.extensions["amazon"]["unsupported_layout"] == "grocery"


def test_unsupported_grocery_page_never_overrides_history() -> None:
    unsupported = """<html lang="en-us"><head><title>Whole Foods Order Details</title></head><body>
    <div>Order #: 111-0000007-0000007</div><div>Order placed: March 1, 2026</div></body></html>"""
    history = """<html><body><div class="order-history"><div class="order-card">
    <span>Order placed February 15, 2026</span><span class="order-id">111-0000007-0000007</span>
    <span class="order-total">CA$37.73</span><a href="/dp/B000FRS001">Oat Milk</a></div></div></body></html>"""
    docs = [PageDocument(html=unsupported, observed_at=OBS_T2), PageDocument(html=history, observed_at=OBS_T1)]
    record = parse_pages(docs)[0]
    assert isinstance(record.data, OrderData)
    assert (record.data.currency, record.data.placed) == ("CAD", _dt.date(2026, 2, 15))
    assert [ln.title for ln in record.data.lines or ()] == ["Oat Milk"]
    assert record.extensions is not None and record.extensions["amazon"]["unsupported_layout"] == "grocery"

    with_invoice = parse_pages([*docs, PageDocument(html=_fresh_invoice(), observed_at=OBS_T1)])[0]
    assert with_invoice.extensions is None


@pytest.mark.parametrize("has_own_id", [True, False])
@pytest.mark.parametrize("tag", ["table", "div role='table'"])
def test_fresh_order_id_never_comes_from_a_table_in_the_summary(has_own_id: bool, tag: str) -> None:
    soup = _fresh_soup()
    summary = soup.find(id="order-summary")
    if not has_own_id:
        next(s for s in summary.find_all("span") if "111-0000007-0000007" in s.get_text()).decompose()
    summary.insert(0, _fragment(f'<{tag}><span class="order-id">111-0000088-0000088</span></{tag.split()[0]}>'))
    if has_own_id:
        assert _fresh_order(soup) == _fresh_order(_fresh_soup())
        return
    with pytest.raises(HtmlParseError) as exc_info:
        parse_pages([PageDocument(html=str(soup), observed_at=OBS_T1)])
    assert exc_info.value.code == "missing_order_id"


def test_fresh_merged_snapshots_take_lines_from_the_newest() -> None:
    newer = _fresh_soup()
    cells = _fresh_row_cells(newer)
    cells[3].string, cells[4].string = "2.1 lb", "$13.00"
    _fresh_summary_value(newer, "Item(s) Subtotal:").string = "$32.47"
    _fresh_summary_value(newer, "Total before tax:").string = "$32.47"
    _fresh_summary_value(newer, "Grand Total:").string = "$38.73"
    docs = [PageDocument(html=str(_fresh_soup()), observed_at=OBS_T1), PageDocument(html=str(newer), observed_at=OBS_T2)]
    for ordering in (docs, docs[::-1]):
        data = parse_pages(ordering)[0].data
        assert isinstance(data, OrderData)
        first = (data.lines or ())[0]
        assert first.extended_price is not None and first.extended_price.amount == Decimal("13.00")
        assert data.coverage.lines.state == "partial"


def test_fresh_lines_are_not_complete_beside_another_snapshots_subtotal() -> None:
    newer = _fresh_soup()
    _fresh_row_cells(newer)[4].string = "$13.00"
    _fresh_summary_value(newer, "Item(s) Subtotal:").string = "$32.47"
    _fresh_summary_value(newer, "Grand Total:").string = "Pending"
    docs = [PageDocument(html=str(_fresh_soup()), observed_at=OBS_T1), PageDocument(html=str(newer), observed_at=OBS_T2)]
    data = parse_pages(docs)[0].data
    assert isinstance(data, OrderData) and data.totals is not None
    assert data.totals[0].value.amount == Decimal("31.47")
    assert data.coverage.lines.state == "partial"


@pytest.mark.parametrize(
    "markup",
    [
        'Replacement Milk<br>Substituted for <a href="/gp/product/B000OLD001">Original Milk</a>',
        '<a href="/gp/product/B000OLD001">Original Milk</a> <a href="/gp/product/B000OLD001">Original Milk</a>',
        '<a href="/gp/product/B000OLD001">Substituted for Original Milk</a>',
        '<a href="/gp/product/B000OLD001">Substitution for: Original Milk</a>',
        '<a href="/gp/product/B000OLD001">Replacement for Original Milk</a>',
        '<a href="/gp/product/B000OLD001">Replaced by Original Milk</a>',
        '<a href="/gp/product/B000OLD001"><span>Replaced</span> <span>with Original Milk</span></a>',
        "Original Milk",
    ],
)
def test_fresh_unclear_title_cell_names_no_product(markup: str) -> None:
    soup = _fresh_soup()
    _set(_fresh_row_cells(soup)[1], markup)
    order = _fresh_order(soup)
    first = (order.lines or ())[0]
    assert (first.title, first.product_ids) == (None, None)
    assert first.quantity == 4 and first.extended_price is not None
    assert order.coverage.lines.state == "partial"


@pytest.mark.parametrize(
    "title",
    ["Meal Replacement Shake, 12 pack", "Egg Substitute, 16 oz", "Replacement Filter for Pitcher", "Sugar Substitute for Baking"],
)
def test_fresh_product_names_with_substitution_words_stay_complete(title: str) -> None:
    soup = _fresh_soup()
    _fresh_row_cells(soup)[1].find("span").string = title
    order = _fresh_order(soup)
    first = (order.lines or ())[0]
    assert first.title == title and first.product_ids is not None
    assert order.coverage.lines.state == "complete"


@pytest.mark.parametrize("invoice", [False, True])
def test_split_amounts_keep_their_cents_on_regular_pages(invoice: bool) -> None:
    rows = [
        ("Item(s) Subtotal", "$10.00"),
        ("Delivery Fee", "<s>$9.95</s> $0<span>.</span>99"),
        ("Grand Total", "<span>USD</span> <span>10</span><span>.</span><span>99</span>"),
    ]
    order = parse_pages([_summary_page(rows, invoice=invoice)])[0].data
    assert isinstance(order, OrderData)
    assert _amounts(order) == [("shipping", Decimal("0.99"))]
    assert (order.totals or ())[-1].value.amount == Decimal("10.99")
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "complete"


@pytest.mark.parametrize(
    "amount",
    [
        "$0.00 $9.95",
        "$0<sup>00</sup>",
        "$1.00 CAD",
        "$1.00 (CAD)",
        "$1.00 (about C$)",
        "$1.00 <span>CAD</span> <a>Details</a>",
        "$1.00 Canadian dollars",
        "$1.00 (EUR 0,92)",
        "$1.00 per 2 lb",
        "$1.00/lb",
        "$1.00 -",
        "<span>$1.00</span><span>$1.00</span>",
        "Free with trial",
    ],
)
def test_unclear_amounts_on_regular_pages_emit_nothing(amount: str) -> None:
    rows = [("Item(s) Subtotal", "$10.00"), ("Delivery Fee", amount), ("Grand Total", "$10.00")]
    order = parse_pages([_summary_page(rows)])[0].data
    assert isinstance(order, OrderData)
    assert not order.adjustments
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "partial"


def test_split_amount_in_an_unstructured_summary_row_keeps_its_cents() -> None:
    page = _summary_page([("Item(s) Subtotal", "$10.00"), ("Grand Total", "$10.99")])
    html = page.html.replace("</div></div></body>", '<div class="a-row">Tax: $0<b>.</b>99</div></div></div></body>')
    order = parse_pages([PageDocument(html=html, observed_at=OBS_T1)])[0].data
    assert isinstance(order, OrderData)
    assert _amounts(order) == [("tax", Decimal("0.99"))]


@pytest.mark.parametrize("markup", ['<span class="a-alert">Cancelled</span>', "<table><tr><td>Cancelled</td></tr></table>"])
def test_fresh_status_ignores_nested_alerts_and_tables(markup: str) -> None:
    soup = _fresh_soup()
    soup.find(id="ufpo-order-status-secondary").append(_fragment(markup))
    assert _fresh_order(soup) == _fresh_order(_fresh_soup())


def test_fresh_page_without_readable_rows_keeps_the_unsupported_marker() -> None:
    soup = _fresh_soup()
    for row in soup.select("[id^='synthetic-row-']"):
        row.decompose()
    unsupported = """<html lang="en-us"><body><main class="wfm-order">
    <span class="order-id">111-0000007-0000007</span></main></body></html>"""
    record = parse_pages([PageDocument(html=h, observed_at=OBS_T1) for h in (str(soup), unsupported)])[0]
    assert record.extensions is not None and record.extensions["amazon"]["unsupported_layout"] == "grocery"


@pytest.mark.parametrize("invoice_lines", ["titles", "two_items"])
def test_invoice_never_replaces_partial_fresh_lines(invoice_lines: str) -> None:
    soup = _fresh_soup()
    _fresh_row_cells(soup)[3].string = "1.5 lb"
    titles = [_fresh_row_cells(soup, row)[1].get_text(strip=True) for row in (1, 2, 3, 4)]
    if invoice_lines == "titles":
        items = "".join(f'<div class="order-item"><span class="item-title">{t}</span></div>' for t in titles)
    else:
        items = "".join(
            f'<div class="order-item"><a href="/dp/B000FRS00{i}">{titles[i - 1]}</a><span class="qty">1</span>'
            '<span class="item-price">$3.00</span></div>'
            for i in (1, 2)
        )
    invoice = f"""<html lang="en-us"><body><div id="printable-invoice">
    <span class="order-id">111-0000007-0000007</span>{items}</div></body></html>"""
    alone = _fresh_order(soup)
    docs = [PageDocument(html=str(soup), observed_at=OBS_T1), PageDocument(html=invoice, observed_at=OBS_T2)]
    for ordering in (docs, docs[::-1]):
        records = parse_pages(ordering)
        _assert_contract_valid(records)
        data = records[0].data
        assert isinstance(data, OrderData)
        kept = [(ln.title, ln.product_ids, ln.quantity, ln.extended_price) for ln in data.lines or ()]
        assert kept == [(ln.title, ln.product_ids, ln.quantity, ln.extended_price) for ln in alone.lines or ()]
        assert data.coverage.lines == alone.coverage.lines


def test_hidden_weight_exception_does_not_reach_regular_pages() -> None:
    page = _summary_page([("Item(s) Subtotal", "$10.00"), ("Grand Total", "$10.00")])
    hidden = '<div class="ufpo-item-weight-column"><span class="order-id" hidden>111-0000088-0000088</span></div>'
    html = page.html.replace("<h1>", hidden + "<h1>", 1)
    assert parse_page(PageDocument(html=html, observed_at=OBS_T1)).orders[0].order_id == "111-0000064-0000064"


def test_fresh_row_inside_another_row_is_not_read() -> None:
    soup = _fresh_soup()
    soup.find(id="synthetic-row-1").wrap(soup.new_tag("div", attrs={"role": "row"}))
    order = _fresh_order(soup)
    assert len(order.lines or ()) == 3
    assert order.coverage.lines.state == "partial"


@pytest.mark.parametrize(
    "markup",
    [
        '<div class="a-alert-inline">2 lb</div>',
        "<table><tr><td>2 lb</td></tr></table>",
        '<div class="a-alert aok-hidden">2 lb</div>',
    ],
)
def test_fresh_weight_counts_wherever_it_sits_in_its_cell(markup: str) -> None:
    soup = _fresh_soup()
    _set(_fresh_row_cells(soup)[3], markup)
    order = _fresh_order(soup)
    assert len(order.lines or ()) == 4
    assert order.coverage.lines.state == "partial"


def test_fresh_summary_with_two_lists_emits_no_amounts() -> None:
    soup = _fresh_soup()
    rows = soup.select_one("dl.ufpo-order-summary-list")
    rows.insert_after(_fragment(str(rows)))
    order = _fresh_order(soup)
    assert not order.adjustments and not order.totals
    assert order.coverage.lines.state == "partial"


@pytest.mark.parametrize("placement", ["before_items", "last_in_body"])
def test_heading_only_address_box_does_not_remove_fresh_items(placement: str) -> None:
    soup = _fresh_soup()
    box = _fragment('<div id="delivery-destination"><h4>Delivery address</h4></div>')
    items = soup.find(id="line-items")
    if placement == "before_items":
        soup.find(id="ufpo-od-actionable-widget-container").append(box)
        soup.find(id="ufpo-od-actionable-widget-container").append(items.extract())
    else:
        soup.body.append(box)
    assert _fresh_order(soup) == _fresh_order(_fresh_soup())


@pytest.mark.parametrize(
    ("cell", "markup"),
    [
        (1, '<div class="a-box a-alert-inline"><div class="a-alert-content">Substituted with Store Milk</div></div>'),
        (1, '<span role="alert">Now <a href="/gp/product/B000NEW001">Store Milk</a></span>'),
        (1, "<table><tr><td>Substituted for Original Milk</td></tr></table>"),
        (0, "<span>Substituted</span>"),
        (2, '<span class="a-alert-inline">2 out of stock</span>'),
        (4, '<div class="a-alert">Refunded $3.00</div>'),
        (None, '<div class="a-row">Substituted with Store Milk</div>'),
    ],
)
def test_fresh_note_in_an_item_row_makes_lines_partial(cell: int | None, markup: str) -> None:
    soup = _fresh_soup()
    target = soup.find(id="synthetic-row-1") if cell is None else _fresh_row_cells(soup)[cell]
    target.append(_fragment(markup))
    order = _fresh_order(soup)
    first = (order.lines or ())[0]
    assert order.coverage.lines.state == "partial"
    assert (first.title, first.product_ids is None) == ((None, True) if cell == 1 else ("Organic Oat Milk, 64 fl oz", False))
    assert first.quantity == 4
    assert first.extended_price is not None and first.extended_price.amount == Decimal("12.00")


def test_fresh_hidden_alert_in_an_item_row_is_ignored() -> None:
    soup = _fresh_soup()
    _fresh_row_cells(soup)[1].append(_fragment('<div class="a-alert aok-hidden">Substituted with Store Milk</div>'))
    assert _fresh_order(soup) == _fresh_order(_fresh_soup())


@pytest.mark.parametrize("change", ["count", "weight"])
def test_equally_recent_fresh_pages_merge_the_same_in_any_order(change: str) -> None:
    changed = _fresh_soup()
    if change == "count":
        changed.find(id="ufpo-item-details-total-ordered-quantity").string = "(10)"
    else:
        _fresh_row_cells(changed)[3].string = "2 lb"
    docs = [PageDocument(html=str(page), observed_at=OBS_T1) for page in (_fresh_soup(), changed)]
    merged = [parse_pages(ordering)[0].data for ordering in (docs, docs[::-1])]
    assert merged[0] == merged[1]
    assert isinstance(merged[0], OrderData) and merged[0].coverage.lines.state == "partial"


@pytest.mark.parametrize("weight", ["", "2.1 lb"])
@pytest.mark.parametrize(
    "attrs", [{"hidden": ""}, {"aria-hidden": "true"}, {"style": "display:none"}, {"class": "ufpo-item-weight-column aok-hidden"}]
)
def test_fresh_hidden_weight_column_keeps_the_items(weight: str, attrs: dict[str, str]) -> None:
    soup = _fresh_soup()
    for cell in soup.select(".ufpo-item-weight-column"):
        cell.attrs.update(attrs)
    _fresh_row_cells(soup)[3].string = weight
    order = _fresh_order(soup)
    assert [ln.quantity for ln in order.lines or ()] == [4, 2, 1, 2]
    assert order.coverage.lines.state == ("partial" if weight else "complete")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ('<span class="summary-value">$0.00</span><span class="summary-value">$9.95</span>', None),
        ('<span class="summary-value">$0</span><span>.</span><span>99</span>', Decimal("0.99")),
        ('<span class="summary-value">$0.99</span><span>Details</span>', Decimal("0.99")),
        ('<span class="summary-value">$0.99</span><span>USD</span>', Decimal("0.99")),
        ('<span class="summary-value">$0.99</span><span>CAD</span>', None),
        ('<span class="summary-value">$0.99</span><span>(about C$)</span>', None),
    ],
)
def test_summary_amount_uses_every_value_element_in_its_row(value: str, expected: Decimal | None) -> None:
    page = _summary_page([("Item(s) Subtotal", "$10.00"), ("Delivery Fee", "@"), ("Grand Total", "$10.99")])
    html = page.html.replace('<span class="summary-value">@</span>', value)
    order = parse_pages([PageDocument(html=html, observed_at=OBS_T1)])[0].data
    assert isinstance(order, OrderData)
    assert _amounts(order) == ([("shipping", expected)] if expected is not None else [])
    assert order.coverage.adjustments is not None
    assert order.coverage.adjustments.state == ("complete" if expected is not None else "partial")


@pytest.mark.parametrize("amount", ["<span>USD</span> -1.00", "<span>USD</span> <span>-</span><span>1.00</span>", "\u200e-$1.00"])
def test_clear_signed_amounts_are_read_on_regular_pages(amount: str) -> None:
    rows = [("Item(s) Subtotal", "$10.00"), ("Promotion Applied", amount), ("Grand Total", "$9.00")]
    order = parse_pages([_summary_page(rows)])[0].data
    assert isinstance(order, OrderData)
    assert _amounts(order) == [("promotion", Decimal("-1.00"))]
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "complete"


def test_fresh_table_around_the_summary_list_or_status_supplies_nothing() -> None:
    soup = _fresh_soup()
    rows = soup.select_one("#order-summary dl")
    rows.replace_with(
        _fragment(f'<table><tr><td class="order-id">111-0000088-0000088</td><td>{rows}</td></tr></table>')
    )
    order = _fresh_order(soup)
    assert not order.totals and order.coverage.lines.state == "partial"

    soup = _fresh_soup()
    status = soup.find(id="ufpo-order-status-secondary")
    status.replace_with(_fragment('<table><tr><td id="ufpo-order-status-secondary">Cancelled</td></tr></table>'))
    assert _fresh_order(soup).status == "unknown"


def test_hidden_regular_container_does_not_stop_a_fresh_page() -> None:
    soup = _fresh_soup()
    soup.find(id="order-summary").parent["style"] = "display:none"
    soup.find(id="ufpo-od-main-section").append(_fragment('<div class="orders-list" hidden></div>'))
    assert _fresh_order(soup) == _fresh_order(_fresh_soup())


@pytest.mark.parametrize(
    "amount",
    ['$0.99 <a href="#">Details</a>', "$0.99 (includes import fees)", "$0.99 USD", "$0.99 (USD)", "<b>$0</b>.99 <i>What's this?</i>"],
)
def test_one_clear_amount_may_be_followed_by_a_note(amount: str) -> None:
    rows = [("Item(s) Subtotal", "$10.00"), ("Delivery Fee", amount), ("Grand Total", "$10.99")]
    order = parse_pages([_summary_page(rows)])[0].data
    assert isinstance(order, OrderData)
    assert _amounts(order) == [("shipping", Decimal("0.99"))]
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "complete"

    soup = _fresh_soup()
    _set(_fresh_summary_value(soup, "Delivery Fee:"), amount)
    assert ("shipping", Decimal("0.99")) in _amounts(_fresh_order(soup))


def test_fresh_summary_reads_plain_sibling_pairs_too() -> None:
    soup = _fresh_soup()
    rows = soup.select_one("#order-summary dl")
    pairs = "".join(f"{dt}{dt.find_next('dd')}" for dt in rows.select("dt"))
    _set(rows, pairs)
    assert _fresh_order(soup) == _fresh_order(_fresh_soup())


@pytest.mark.parametrize(
    "problem", ["no_value", "no_label", "two_labels", "value_first", "value_in_next_row", "nested_list", "other_amount",
                "value_in_other_list", "other_currency"]
)
def test_fresh_summary_row_is_never_matched_to_a_neighbor(problem: str) -> None:
    soup = _fresh_soup()
    fee_value = _fresh_summary_value(soup, "Delivery Fee:")
    fee_row = fee_value.parent.parent
    if problem == "no_value":
        fee_value.decompose()
    elif problem == "no_label":
        fee_row.select_one("dt").decompose()
    elif problem == "two_labels":
        fee_row.select_one("dt").insert_after(_fragment("<dt>Tax:</dt>"))
    elif problem == "value_first":
        fee_row.insert(0, fee_value.parent.extract())
    elif problem == "value_in_next_row":
        fee_row.insert_after(_fragment("<div></div>"))
        fee_row.find_next_sibling("div").append(fee_value.extract())
    elif problem == "nested_list":
        _set(fee_value, "<dl><dt>Tax:</dt><dd>$0.00</dd></dl>")
    elif problem == "value_in_other_list":
        fee_value.wrap(soup.new_tag("dl"))
    elif problem == "other_currency":
        fee_row.append(_fragment("<span>CAD</span>"))
    else:
        fee_row.append(_fragment("<div>$4.00</div>"))
    order = _fresh_order(soup)
    assert _amounts(order) == [("tax", Decimal("1.26")), ("tip", Decimal("5.00"))]
    assert [t.value.amount for t in order.totals or ()] == [Decimal("31.47"), Decimal("31.47"), Decimal("37.73")]
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "partial"
    assert order.coverage.totals is not None and order.coverage.totals.state == "partial"


def test_fresh_struck_amount_beside_the_value_is_ignored() -> None:
    soup = _fresh_soup()
    fee_value = _fresh_summary_value(soup, "Delivery Fee:")
    struck = fee_value.select_one(".a-text-strike").extract()
    fee_value.parent.append(struck)
    assert _fresh_order(soup) == _fresh_order(_fresh_soup())


@pytest.mark.parametrize("region", ["a-carousel", "a-alert"])
def test_fresh_item_list_in_another_region_supplies_no_lines(region: str) -> None:
    soup = _fresh_soup()
    items = soup.select_one("#item-list-page .ufpo-item-list-table")
    copy = _fragment(f'<div class="{region}">{items}</div>'.replace("Sourdough Bread Loaf", "Decoy"))
    items.insert_after(copy)
    assert _fresh_order(soup) == _fresh_order(_fresh_soup())

    items.decompose()
    order = _fresh_order(soup)
    assert not order.lines and order.coverage.lines.state != "complete"


def test_equally_recent_fresh_pages_keep_every_line() -> None:
    shorter = _fresh_soup()
    shorter.find(id="synthetic-row-1").decompose()
    docs = [PageDocument(html=str(page), observed_at=OBS_T1) for page in (_fresh_soup(), shorter)]
    merged = [parse_pages(ordering)[0].data for ordering in (docs, docs[::-1])]
    assert merged[0] == merged[1]
    assert isinstance(merged[0], OrderData)
    assert [ln.quantity for ln in merged[0].lines or ()] == [4, 2, 1, 2]
    assert merged[0].coverage.lines.state == "partial"


def test_unrecognized_grocery_layout_stays_explicitly_unsupported() -> None:
    page = PageDocument(
        html="""<html lang="en-us"><head><title>Whole Foods Market Order Details</title></head><body>
        <h1>Whole Foods Market</h1><div>Order #: 111-0000017-0000017</div><div>Order placed: February 15, 2026</div>
        <div class="item">Bananas 2.1 lb $1.24</div></body></html>""",
        observed_at=OBS_T1,
    )
    assert detect_view(page.html) == "grocery_order_details"
    records = parse_pages([page])
    _assert_contract_valid(records)
    assert len(records) == 1
    order = records[0]
    assert isinstance(order.data, OrderData)
    assert order.data.placed == _dt.date(2026, 2, 15)
    assert order.data.merchant is not None and order.data.merchant.name == "Whole Foods Market"
    assert order.data.lines is None and order.data.adjustments is None and order.data.totals is None
    assert order.data.coverage.lines.state == "unknown"
    assert order.extensions is not None
    assert order.extensions["amazon"]["unsupported_layout"] == "grocery"


def test_view_combining_precedence_and_order_independence() -> None:
    # Combine order_history (sparse), order_details (3 delivery groups, partial card tender),
    # and printable_invoice (complete priced card tender, no delivery groups) in multiple orders
    p_hist = parse_page(_doc("order_history_multi.html", observed_at=OBS_T1))
    p_det = parse_page(_doc("order_details_standard.html", observed_at=OBS_T2))
    p_inv = parse_page(_doc("printable_invoice_standard.html", observed_at=OBS_T2))

    rec_a = combine_views([p_hist, p_det, p_inv])
    rec_b = combine_views([p_inv, p_hist, p_det])
    rec_c = combine_views([p_det, p_inv, p_hist])

    stream_a = _assert_contract_valid(rec_a)
    assert stream_a == _assert_contract_valid(rec_b)
    assert stream_a == _assert_contract_valid(rec_c)

    orders = {r.id: r for r in rec_a if r.kind == "order"}
    assert set(orders.keys()) == {"111-0000001-0000001", "111-0000099-0000099"}

    merged = orders["111-0000001-0000001"]
    assert isinstance(merged.data, OrderData)
    # Lines & delivery groups come from order_details (higher precedence & richer)
    assert merged.data.lines is not None and len(merged.data.lines) == 3
    assert merged.data.coverage.lines.state == "complete"
    assert merged.data.coverage.lines.view == "order_details"
    assert merged.data.delivery_groups is not None and len(merged.data.delivery_groups) == 3
    assert merged.data.coverage.delivery_groups is not None
    assert merged.data.coverage.delivery_groups.view == "order_details"
    # Planned tenders upgraded to complete from printable_invoice (which shows $43.20 card amount!)
    assert merged.data.planned_tenders is not None and len(merged.data.planned_tenders) == 1
    assert merged.data.planned_tenders[0].amount is not None
    assert merged.data.planned_tenders[0].amount.amount == Decimal("43.20")
    assert merged.data.coverage.planned_tenders.state == "complete"
    assert merged.data.coverage.planned_tenders.view == "printable_invoice"

    # Second order only in order_history preserves partial coverage and unknown total basis
    hist_only = orders["111-0000099-0000099"]
    assert isinstance(hist_only.data, OrderData)
    assert hist_only.data.coverage.lines.state == "partial"
    assert hist_only.data.coverage.lines.view == "order_history"
    assert hist_only.data.delivery_groups is None
    assert hist_only.data.totals is not None
    assert hist_only.data.totals[0].basis == "unknown"

    # Printable invoice + order_history (without order_details) keeps delivered status from history
    inv_plus_hist = combine_views([p_inv, p_hist])
    _assert_contract_valid(inv_plus_hist)
    merged_ih = {r.id: r for r in inv_plus_hist}["111-0000001-0000001"]
    assert isinstance(merged_ih.data, OrderData)
    assert merged_ih.data.status == "delivered"
    assert merged_ih.data.coverage.lines.view == "printable_invoice"
    assert merged_ih.data.coverage.planned_tenders.state == "complete"


def test_gift_card_only_zero_remaining_and_href_order_id_and_tx_source_id_merge() -> None:
    gift_only_doc = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-date">Ordered on February 7, 2026</span>
        <span class="order-id">111-0000005-0000003</span>
        <div id="od-subtotals" class="order-summary">
          <div class="summary-row"><span class="summary-label">Item(s) Subtotal:</span><span class="summary-value">$25.00</span></div>
          <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$25.00</span></div>
          <div class="summary-row"><span class="summary-label">Gift Card Amount:</span><span class="summary-value">-$25.00</span></div>
          <div class="summary-row"><span class="summary-label">Remaining Balance:</span><span class="summary-value">$0.00</span></div>
        </div>
        <div class="order-item"><a class="item-title" href="/dp/B000GIFT01">Insulated Water Bottle</a><span class="unit-price">$25.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    tx_pending = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <table class="transactions"><tbody><tr class="transaction-row" data-transaction-id="TX-MERGE-1">
          <td class="tx-date">2026-02-07</td><td class="tx-status">Pending</td>
          <td class="tx-tender">Visa ending in 5555</td>
          <td><a href="/gp/your-account/order-details?orderID=111-0000005-0000003&amp;session-id=CANARY_SESS">View order</a></td>
          <td class="tx-amount">-$25.00</td>
        </tr></tbody></table></main></body></html>""",
        observed_at=OBS_T1,
    )
    tx_completed = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <table class="transactions"><tbody><tr class="transaction-row" data-transaction-id="TX-MERGE-1">
          <td class="tx-date">2026-02-08</td><td class="tx-status">Completed</td>
          <td class="tx-tender">Visa ending in 5555</td>
          <td><a href="/gp/your-account/order-details?orderID=111-0000005-0000003">View order</a></td>
          <td class="tx-amount">-$25.00</td>
        </tr></tbody></table></main></body></html>""",
        observed_at=OBS_T2,
    )

    records = parse_pages([gift_only_doc, tx_pending, tx_completed])
    stream = _assert_contract_valid(records)
    assert "CANARY_SESS" not in stream

    orders = [r for r in records if r.kind == "order"]
    charges = [r for r in records if r.kind == "charge"]
    assert len(orders) == 1
    assert len(charges) == 1
    assert isinstance(orders[0].data, OrderData)
    rem = next(t for t in (orders[0].data.totals or ()) if t.basis == "remaining_due")
    assert rem.value.amount == Decimal("0.00")
    assert rem.applied_tender_ids == ("pt_gift",)

    assert isinstance(charges[0].data, ChargeData)
    assert charges[0].source_id == "TX-MERGE-1"
    assert charges[0].data.status == "completed"
    assert charges[0].data.date == _dt.date(2026, 2, 8)
    assert charges[0].data.links.orders is not None
    assert charges[0].data.links.orders[0].order_id == "111-0000005-0000003"


# ---------------------------------------------------------------------------
# 3. Layout Drift, Malformed HTML, and Privacy Canary Redaction Tests
# ---------------------------------------------------------------------------


def test_layout_drift_and_malformed_html_fail_closed_with_redacted_errors() -> None:
    # Unrecognized layout must fail closed without echoing planted canary
    with pytest.raises(HtmlParseError) as exc_info:
        parse_pages([_doc("layout_drift_unrecognized.html")])
    assert exc_info.value.code == "unrecognized_layout"
    assert exc_info.value.__cause__ is None
    assert exc_info.value.__suppress_context__ is True
    tb_text = "".join(traceback.format_exception(exc_info.value))
    assert "CANARY_DRIFT_SECRET_TOKEN_998877" not in tb_text

    # Drifted order details without lines or totals must fail closed without echoing canary
    with pytest.raises(HtmlParseError) as exc_info:
        parse_pages([_doc("layout_drift_broken_details.html")])
    assert exc_info.value.code == "layout_drift"
    assert exc_info.value.__cause__ is None
    assert exc_info.value.__suppress_context__ is True
    tb_text = "".join(traceback.format_exception(exc_info.value))
    assert "CANARY_BROKEN_DETAILS_SECRET_554433" not in tb_text

    # Non-HTML plain text / empty HTML fail closed
    for bad_html in ("", "   \n  ", "plain text with CANARY_PLAIN_123"):
        with pytest.raises(HtmlParseError) as exc_info:
            parse_pages([PageDocument(html=bad_html, observed_at=OBS_T1)])
        assert exc_info.value.code == "malformed_html"
        assert "CANARY_PLAIN_123" not in str(exc_info.value)

    # Ambiguous unsigned transaction row fails closed
    unsigned_tx = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <table class="transactions"><tbody><tr class="transaction-row">
          <td class="tx-date">2026-03-11</td><td class="tx-orders">111-0000012-0000001</td>
          <td class="tx-amount">$19.99</td>
        </tr></tbody></table></main></body></html>""",
        observed_at=OBS_T2,
    )
    with pytest.raises(HtmlParseError) as exc_info:
        parse_pages([unsigned_tx])
    assert exc_info.value.code == "ambiguous_transaction_amount"

    # Cancelled qty > ordered qty fails closed
    bad_qty = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000012-0000001</span>
        <div class="order-item"><a class="item-title" href="/dp/B000QTY001">Widget</a>
        <span class="item-qty">Qty: 1</span><span class="cancelled-qty">3 cancelled</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    with pytest.raises(HtmlParseError) as exc_info:
        parse_pages([bad_qty])
    assert exc_info.value.code == "invalid_quantity"


def test_privacy_canaries_never_leak_into_snapshots_or_diagnostics() -> None:
    records = parse_pages([_doc("privacy_canaries_order_details.html", observed_at=OBS_T1)])
    stream = _assert_contract_valid(records)
    assert len(records) == 1

    order = records[0]
    assert isinstance(order.data, OrderData)
    assert order.data.lines is not None and len(order.data.lines) == 1
    assert order.data.lines[0].title == "Stainless Steel Travel Mug"
    assert order.data.lines[0].product_ids is not None
    assert order.data.lines[0].product_ids[0].value == "B000PRIV01"

    # Only the legitimate masked Visa ending in 4242 is kept; full PAN 4111-2222-3333-4444 is ignored!
    assert order.data.planned_tenders is not None and len(order.data.planned_tenders) == 1
    assert order.data.planned_tenders[0].network == "Visa"
    assert order.data.planned_tenders[0].last4 == "4242"

    canaries = (
        "CANARY_STYLE_SECRET_111",
        "CANARY_CSS_URL_222",
        "CANARY_SCRIPT_SESSION_333",
        "CANARY_COOKIE_444",
        "CANARY_TOKEN_555",
        "CANARY_HTML_COMMENT_666",
        "CANARY_HIDDEN_INPUT_777",
        "CANARY_PASSWORD_INPUT_888",
        "CANARY_RECIPIENT_NAME_999",
        "CANARY_STREET_ADDR_101",
        "CANARY_SHIP_NAME_202",
        "CANARY_AVENUE_303",
        "CANARY_BILLING_LANE_404",
        "CANARY_GIFT_MSG_505",
        "CANARY_GATE_CODE_606",
        "TBA-CANARY-TRACKING-707",
        "CANARY_HREF_QUERY_808",
        "CANARY_HREF_TOK_909",
        "4111-2222-3333-4444",
        "4111222233334444",
        "4444",
    )
    combined_output = stream + "\n" + repr(records)
    for canary in canaries:
        assert canary not in combined_output, f"Privacy canary leaked: {canary}"


def test_html_and_sources_libraries_are_independent_of_cyclopts_and_sqlite() -> None:
    code = (
        "import sys; "
        "sys.modules['cyclopts'] = None; "
        "sys.modules['sqlite3'] = None; "
        "import amazon_orders.sources as s; "
        "import amazon_orders.html as h; "
        "assert hasattr(s, 'PageFetcher') and hasattr(h, 'parse_pages')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"Unexpected import dependency: {proc.stderr}"


# ---------------------------------------------------------------------------
# 4. Round 1 Cross-Model Review Regression Tests
# ---------------------------------------------------------------------------


def test_round1_money_parsing_precision_currencies_and_context_independence() -> None:
    from decimal import localcontext
    import typing
    from amazon_orders.html.parsers import _has_explicit_sign, _parse_money

    # Literal import works with get_type_hints (L2 / L8)
    assert "return" in typing.get_type_hints(_has_explicit_sign)

    # Multi-digit, European, CAD, and prefixed-token money strings never truncate (H1 / L1)
    assert _parse_money("-$1234.56") == (Decimal("-1234.56"), "USD")
    assert _parse_money("-USD 1234.56") == (Decimal("-1234.56"), "USD")
    assert _parse_money("-€43,20") == (Decimal("-43.20"), "EUR")
    assert _parse_money("-€1.234,56") == (Decimal("-1234.56"), "EUR")
    assert _parse_money("CDN$ 12.99") == (Decimal("12.99"), "CAD")
    assert _parse_money("QTY 2 $12.00") == (Decimal("12.00"), "USD")
    # Scientific notation rejected rather than truncated to -1.25
    assert _parse_money("-$1.25e3") is None
    # Order ID in same string does NOT trigger PAN check
    assert _parse_money("Order 111-0000001-0000001 $43.20") == (Decimal("43.20"), "USD")

    # Ambient low Decimal precision (prec=3) and 34-digit fractional amounts stay exact
    long_frac = "-$0." + ("1" * 34)
    with localcontext() as ctx:
        ctx.prec = 3
        assert _parse_money("-$123.45") == (Decimal("-123.45"), "USD")
        assert _parse_money(long_frac) == (Decimal("-0." + ("1" * 34)), "USD")

    # Oversized 1200-digit amount fails closed with HtmlParseError (never raw ValidationError)
    huge_tx = PageDocument(
        html=f"""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <table class="transactions"><tbody><tr class="transaction-row">
          <td class="tx-date">2026-03-11</td><td class="tx-status">Completed</td>
          <td class="tx-orders">111-0000012-0000001</td>
          <td class="tx-amount">-${'1' * 1200}.00</td>
        </tr></tbody></table></main></body></html>""",
        observed_at=OBS_T2,
    )
    with pytest.raises(HtmlParseError):
        parse_pages([huge_tx])


def test_round1_transaction_fallback_url_params_and_allocation_safety() -> None:
    # H2: non-transaction rows (order total, return-status anchor) fail closed; nested allocation ignored
    for bad_row in (
        '<tr><td class="tx-type">Payment</td><td>Order total: $19.00</td></tr>',
        '<tr><td><a href="/spr/returns/status">View return/refund status +$19.00</a></td></tr>',
    ):
        doc = PageDocument(
            html=f'<html><body><main class="transactions-container"><h1>Related Transactions</h1>'
            f'<table class="transactions"><tbody>{bad_row}</tbody></table></main></body></html>',
            observed_at=OBS_T2,
        )
        with pytest.raises(HtmlParseError):
            parse_pages([doc])

    # Nested ($12.00) order allocation before actual -$30.00 amount emits -$30.00 (not -$12.00)
    # H3: session-id query param shaped like an order ID is NOT extracted; M1: "Order Total: $50.00" is NOT allocation
    tx_doc = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <table class="transactions"><tbody><tr class="transaction-row">
          <td class="tx-date">2026-03-11</td><td class="tx-status">Completed</td>
          <td>
            <span class="order-link">111-0000012-0000001 Order Total: $50.00</span>
            <a href="/gp/your-account/order-details?orderID=111-0000012-0000001&amp;session-id=111-9999999-9999999">Details</a>
          </td>
          <td>-$30.00</td>
        </tr></tbody></table></main></body></html>""",
        observed_at=OBS_T2,
    )
    recs = parse_pages([tx_doc])
    stream = _assert_contract_valid(recs)
    assert "111-9999999-9999999" not in stream
    assert len(recs) == 1
    assert isinstance(recs[0].data, ChargeData)
    assert recs[0].data.amount.amount == Decimal("-30.00")
    assert recs[0].data.links.orders is not None
    assert [(o.order_id, o.amount) for o in recs[0].data.links.orders] == [
        ("111-0000012-0000001", None)
    ]


def test_round1_privacy_hidden_underscores_dotted_pan_and_source_label() -> None:
    # M11 / L5: URL or path in source_label is rejected at boundary
    for bad_label in ("https://amazon.com/orders?session-id=SECRET", "/Users/alice/secret.html", "a b"):
        with pytest.raises(PageSourceError) as exc_info:
            PageDocument(html="<html/>", observed_at=OBS_T1, source_label=bad_label)
        assert exc_info.value.code == "invalid_document"

    # H4 / L6 / M10: hidden text in title, underscore containers, <b>Shipping Address:</b>,
    # dotted PAN, PAN in data-qty, superscript data-qty, and session-token in data-transaction-id
    doc = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000077-0000077</span>
        <div class="shipping_address"><p>CANARY_UNDERSCORE_ADDR</p></div>
        <div class="gift_message"><p>CANARY_UNDERSCORE_GIFT</p></div>
        <div><b>Shipping Address:</b><p>CANARY_BOLD_ADDR</p></div>
        <div id="od-subtotals" class="order-summary">
          <div class="summary-row"><span class="summary-label">Item(s) Subtotal:</span><span class="summary-value">$10.00</span></div>
          <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$10.00</span></div>
        </div>
        <div class="order-item" data-qty="4111222233334444">
          <a class="item-title" href="/dp/B000HID001">Clean Widget<span hidden>CANARY_HIDDEN_ATTR</span><span style="display:none">CANARY_STYLE_NONE</span></a>
          <span class="unit-price">$10.00</span>
        </div>
        <div class="order-item" data-qty="²">
          <a class="item-title" href="/dp/B000PAN002">4111.2222.3333.4444</a>
        </div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    tx_doc = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <table class="transactions"><tbody><tr class="transaction-row" data-transaction-id="session-token-CANARY99">
          <td class="tx-date">2026-03-11</td><td class="tx-status">Completed</td>
          <td class="tx-orders">111-0000077-0000077</td><td class="tx-amount">-$10.00</td>
        </tr></tbody></table></main></body></html>""",
        observed_at=OBS_T2,
    )
    recs = parse_pages([doc, tx_doc])
    stream = _assert_contract_valid(recs)
    for canary in (
        "CANARY_UNDERSCORE_ADDR",
        "CANARY_UNDERSCORE_GIFT",
        "CANARY_BOLD_ADDR",
        "CANARY_HIDDEN_ATTR",
        "CANARY_STYLE_NONE",
        "4111.2222.3333.4444",
        "4111222233334444",
        "CANARY99",
    ):
        assert canary not in stream
    order = next(r for r in recs if r.kind == "order")
    assert isinstance(order.data, OrderData)
    assert order.data.lines is not None
    assert order.data.lines[0].title == "Clean Widget"
    assert order.data.lines[0].quantity is None
    assert order.data.lines[1].title is None
    tx = next(r for r in recs if r.kind == "charge")
    assert tx.source_id is None


def test_round1_transaction_clustering_order_independence_twins_and_status_id_stability() -> None:
    def _tx_page(rows_html: str, *, obs: str = OBS_T1) -> PageDocument:
        return PageDocument(
            html=f'<html><body><main class="transactions-container"><h1>Related Transactions</h1>'
            f'<table class="transactions"><tbody>{rows_html}</tbody></table></main></body></html>',
            observed_at=obs,
        )

    # Claude H1: page 1 has two -$10.00 rows (order X and order Y); page 2 has only order Y -> 2 charges (NOT 3!)
    p_xy = _tx_page(
        '<tr class="transaction-row"><td class="tx-date">2026-02-02</td><td class="tx-status">Completed</td>'
        '<td class="tx-tender">Visa ending in 4444</td><td class="tx-orders">111-0000001-0000001</td><td class="tx-amount">-$10.00</td></tr>'
        '<tr class="transaction-row"><td class="tx-date">2026-02-02</td><td class="tx-status">Completed</td>'
        '<td class="tx-tender">Visa ending in 4444</td><td class="tx-orders">111-0000002-0000002</td><td class="tx-amount">-$10.00</td></tr>',
        obs=OBS_T1,
    )
    p_y = _tx_page(
        '<tr class="transaction-row"><td class="tx-date">2026-02-02</td><td class="tx-status">Completed</td>'
        '<td class="tx-tender">Visa ending in 4444</td><td class="tx-orders">111-0000002-0000002</td><td class="tx-amount">-$10.00</td></tr>',
        obs=OBS_T2,
    )
    r1 = parse_pages([p_xy, p_y])
    r2 = parse_pages([p_y, p_xy])
    assert len(r1) == 2
    assert _assert_contract_valid(r1) == _assert_contract_valid(r2)

    # GPT H5: [A], [B], [A+B] in any permutation emits 1 shared charge; reversed row order [A,B] vs [B,A] emits 2
    p_a = _tx_page(
        '<tr class="transaction-row"><td class="tx-date">2026-03-11</td><td class="tx-status">Completed</td>'
        '<td class="tx-tender">Visa ending in 8222</td><td class="tx-orders"><span class="order-link">111-0000012-0000001 ($20.00)</span></td>'
        '<td class="tx-amount">-$30</td></tr>',
        obs=OBS_T1,
    )
    p_b = _tx_page(
        '<tr class="transaction-row"><td class="tx-date">2026-03-11</td><td class="tx-status">Completed</td>'
        '<td class="tx-tender">Visa ending in 8222</td><td class="tx-orders"><span class="order-link">111-0000012-0000002 ($10.00)</span></td>'
        '<td class="tx-amount">-$30.00</td></tr>',
        obs=OBS_T1,
    )
    p_ab = _tx_page(
        '<tr class="transaction-row"><td class="tx-date">2026-03-11</td><td class="tx-status">Completed</td>'
        '<td class="tx-tender">Visa ending in 8222</td><td class="tx-orders">'
        '<span class="order-link">111-0000012-0000001 ($15.00)</span>, '
        '<span class="order-link">111-0000012-0000002 ($15.00)</span></td>'
        '<td class="tx-amount">-$30.00</td></tr>',
        obs=OBS_T3,
    )
    s_abc = _assert_contract_valid(parse_pages([p_a, p_b, p_ab]))
    s_cab = _assert_contract_valid(parse_pages([p_ab, p_a, p_b]))
    assert s_abc == s_cab
    merged_shared = parse_pages([p_a, p_b, p_ab])
    assert len(merged_shared) == 1
    assert isinstance(merged_shared[0].data, ChargeData)
    # Newer allocation ($15.00 at OBS_T3) beats older ($20.00 at OBS_T1) regardless of input order (GPT H6)
    allocs = {ol.order_id: ol.amount.amount for ol in (merged_shared[0].data.links.orders or ()) if ol.amount}
    assert allocs == {"111-0000012-0000001": Decimal("15.00"), "111-0000012-0000002": Decimal("15.00")}

    # Claude H2 & GPT H6: pending -> completed keeps same ID; same-page duplicate source_id deduplicates;
    # source_id on one capture + none on another merges cleanly
    p_pend = _tx_page(
        '<tr class="transaction-row"><td class="tx-date">2026-02-02</td><td class="tx-status">Pending</td>'
        '<td class="tx-tender">Visa ending in 4444</td><td class="tx-orders">111-0000001-0000001</td><td class="tx-amount">-$10.00</td></tr>',
        obs=OBS_T1,
    )
    p_comp = _tx_page(
        '<tr class="transaction-row"><td class="tx-date">2026-02-02</td><td class="tx-status">Completed</td>'
        '<td class="tx-tender">Visa ending in 4444</td><td class="tx-orders">111-0000001-0000001</td><td class="tx-amount">-$10.00</td></tr>',
        obs=OBS_T2,
    )
    only_pend = parse_pages([p_pend])
    only_comp = parse_pages([p_comp])
    both_pc = parse_pages([p_pend, p_comp])
    assert len(both_pc) == 1
    assert only_pend[0].id == only_comp[0].id == both_pc[0].id
    assert both_pc[0].data.status == "completed"

    dup_sid_same_page = _tx_page(
        '<tr class="transaction-row" data-transaction-id="TX-DUP-1"><td class="tx-date">2026-02-02</td>'
        '<td class="tx-status">Completed</td><td class="tx-orders">111-0000001-0000001</td><td class="tx-amount">-$10.00</td></tr>'
        '<tr class="transaction-row" data-transaction-id="TX-DUP-1"><td class="tx-date">2026-02-02</td>'
        '<td class="tx-status">Completed</td><td class="tx-orders">111-0000001-0000001</td><td class="tx-amount">-$10.00</td></tr>',
        obs=OBS_T2,
    )
    assert len(parse_pages([dup_sid_same_page])) == 1


def test_round1_planned_tenders_remapping_summary_basis_and_detection_fixes() -> None:
    # GPT H7: never parse card last4 or prose ("limit $500") as planned tender amount
    doc_h7 = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000021-0000021</span>
        <div id="paymentMethod" class="payment-method">
          <p class="planned-tender">Visa ending in 1111 $43.20</p>
          <p class="planned-tender">Mastercard ending in 2222, limit $500</p>
        </div>
        <div id="od-subtotals" class="order-summary">
          <div class="summary-row"><span class="summary-label">Item(s) Subtotal:</span><span class="summary-value">$43.20</span></div>
          <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$43.20</span></div>
        </div>
        <div class="order-item"><a class="item-title" href="/dp/B000TND001">Canvas 8 x 10</a><span class="unit-price">$43.20</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    recs_h7 = parse_pages([doc_h7])
    _assert_contract_valid(recs_h7)
    o7 = recs_h7[0].data
    assert isinstance(o7, OrderData)
    assert o7.planned_tenders is not None and len(o7.planned_tenders) == 2
    assert all(t.amount is None for t in o7.planned_tenders)
    assert o7.coverage.planned_tenders.state == "partial"
    # M7: "Canvas 8 x 10" does NOT invent quantity=10
    assert o7.lines is not None and o7.lines[0].quantity is None

    # GPT H8: card-only priced invoice preserves gift card from twin-debits order details
    inv_card_only = PageDocument(
        html="""<html><body class="printable-invoice"><main id="printable-invoice">
        <h1>Final Details for Order #111-0000004-0000004</h1>
        <p>Amazon.com order number: 111-0000004-0000004</p>
        <div class="order-item"><a class="item-title" href="/dp/B000FIX04A">USB-C Braided Cable 2m</a><span class="item-qty">Qty: 2</span><span class="unit-price">$15.00</span></div>
        <div class="payment-info"><p class="payment-row">Visa ending in 4444: $20.00</p></div>
        </main></body></html>""",
        observed_at=OBS_T2,
    )
    merged_h8 = parse_pages([_doc("order_details_twin_debits.html", observed_at=OBS_T1), inv_card_only])
    _assert_contract_valid(merged_h8)
    o8 = merged_h8[0].data
    assert isinstance(o8, OrderData)
    t_map = {t.type: t for t in (o8.planned_tenders or ())}
    assert "gift_card" in t_map and t_map["gift_card"].amount is not None
    assert t_map["gift_card"].amount.amount == Decimal("10.00")
    assert "card" in t_map and t_map["card"].amount is not None
    assert t_map["card"].amount.amount == Decimal("20.00")
    rem8 = next(t for t in (o8.totals or ()) if t.basis == "remaining_due")
    assert rem8.applied_tender_ids == (t_map["gift_card"].id,)

    # GPT H9 / Claude M2: delivery groups remap by ASIN/title rather than cross-wiring positional l1/l2!
    det_order = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000031-0000031</span>
        <div class="order-item"><a class="item-title" href="/dp/B000TOWEL1">Cotton Towel</a><span class="item-qty">Qty: 1</span><span class="unit-price">$15.00</span></div>
        <div class="order-item"><a class="item-title" href="/dp/B000MUG001">Ceramic Mug</a><span class="item-qty">Qty: 1</span><span class="unit-price">$12.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    inv_shipments = PageDocument(
        html="""<html><body class="printable-invoice"><main id="printable-invoice">
        <h1>Final Details for Order #111-0000031-0000031</h1>
        <section class="shipment"><h2 class="shipment-status">Delivered</h2>
          <div class="order-item"><a class="item-title" href="/dp/B000MUG001">Ceramic Mug</a><span class="item-qty">Qty: 1</span><span class="unit-price">$12.00</span></div>
        </section>
        <section class="shipment"><h2 class="shipment-status">Shipped</h2>
          <div class="order-item"><a class="item-title" href="/dp/B000TOWEL1">Cotton Towel</a><span class="item-qty">Qty: 1</span><span class="unit-price">$15.00</span></div>
        </section>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    merged_h9 = parse_pages([det_order, inv_shipments])
    _assert_contract_valid(merged_h9)
    o9 = merged_h9[0].data
    assert isinstance(o9, OrderData)
    lines_by_id = {ln.id: ln.title for ln in (o9.lines or ())}
    dg_by_status = {dg.status: [lines_by_id[gl.line_id] for gl in (dg.lines or ())] for dg in (o9.delivery_groups or ())}
    assert dg_by_status["delivered"] == ["Ceramic Mug"]
    assert dg_by_status["shipped"] == ["Cotton Towel"]

    # GPT H11 & Claude H3 & M3 & GPT M13: cross-currency gift card, unclassified negative row,
    # nested summary rows, and two distinct gift-card deductions
    doc_summary = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000041-0000041</span>
        <div id="od-subtotals" class="order-summary">
          <ul>
            <li><div class="summary-row"><span class="summary-label">Item(s) Subtotal:</span><span class="summary-value">$50.00</span></div></li>
            <li><div class="summary-row"><span class="summary-label">Prime Savings:</span><span class="summary-value">-$3.00</span></div></li>
            <li><div class="summary-row"><span class="summary-label">Gift Card:</span><span class="summary-value">-€10.00</span></div></li>
            <li><div class="summary-row"><span class="summary-label">Gift Card:</span><span class="summary-value">-$5.00</span></div></li>
            <li><div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$32.00</span></div></li>
          </ul>
        </div>
        <div class="order-item"><a class="item-title" href="/dp/B000SUM001">Item</a><span class="unit-price">$50.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    recs_sum = parse_pages([doc_summary])
    _assert_contract_valid(recs_sum)
    osum = recs_sum[0].data
    assert isinstance(osum, OrderData)
    assert osum.coverage.adjustments is not None and osum.coverage.adjustments.state == "partial"
    # The unrecognized deduction keeps its amount under a neutral type (raw label never emitted)
    assert [(a.type, a.amount.amount) for a in (osum.adjustments or ())] == [("other", Decimal("-3.00"))]
    assert "Prime Savings" not in recs_sum[0].model_dump_json()
    gt = next(t for t in (osum.totals or ()) if t.label == "Grand Total")
    assert gt.basis == "unknown"  # Unclassified row + cross-currency -> never guesses before_tenders/remaining_due
    assert osum.planned_tenders is not None and len(osum.planned_tenders) == 2

    # Claude M6 / GPT M4 / M3 / M6: promo text, pmts widget, secondary D01- ref, bounded empty-state, negated statuses
    promo_details = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000051-0000051</span>
        <span class="order-status">Not yet shipped</span>
        <div class="pmts-portal-component">Try your first Amazon Fresh order free! Related Digital Order: D01-0000009-0000009</div>
        <div id="od-subtotals" class="order-summary">
          <div class="a-row"><div>Item(s) Subtotal:</div><div>$20.00</div></div>
          <div class="a-row"><div>Grand Total:</div><div>$20.00</div></div>
        </div>
        <div class="order-item"><a href="/dp/B000PRM001"><img alt="thumb"/></a><a class="item-title" href="/dp/B000PRM001">Desk Mat</a><span class="unit-price">$20.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    assert detect_view(promo_details.html) == "order_details"
    recs_promo = parse_pages([promo_details])
    _assert_contract_valid(recs_promo)
    op = recs_promo[0].data
    assert isinstance(op, OrderData)
    assert op.status == "ordered"
    assert op.delivery_groups is None  # NOT misclassified as digital []!
    assert op.lines is not None and op.lines[0].title == "Desk Mat"

    # M3: "10 orders" and "20 transactions" fail closed (not empty!)
    with pytest.raises(HtmlParseError):
        parse_pages([PageDocument(html="<html><body><main class='order-history'><h1>Your Orders</h1><p>Showing 10 orders</p></main></body></html>", observed_at=OBS_T1)])
    with pytest.raises(HtmlParseError):
        parse_pages([PageDocument(html="<html><body><main class='transactions-container'><h1>Related Transactions</h1><p>Showing 20 transactions</p></main></body></html>", observed_at=OBS_T1)])

    # L1: leap second timestamp sorting (2016 leap second < 2026 normal timestamp) and 7-digit fraction
    from amazon_orders.html.combiner import _parse_utc_sort_key
    assert _parse_utc_sort_key("2016-12-31T23:59:60Z") < _parse_utc_sort_key("2026-01-01T00:00:00Z")
    assert _parse_utc_sort_key("2026-01-01T00:00:00.123456Z") < _parse_utc_sort_key("2026-01-01T00:00:00.1234567Z")

    # GPT M5 / Claude M4: equal-timestamp views are order-independent
    v1 = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000061-0000061</span>
        <div class="order-item"><a class="item-title" href="/dp/B000TIE001">Mug</a><span class="unit-price">$10.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    v2 = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000061-0000061</span>
        <div class="order-item"><a class="item-title" href="/dp/B000TIE002">Towel</a><span class="unit-price">$12.00</span></div>
        <div class="order-item"><a class="item-title" href="/dp/B000TIE003">Spatula</a><span class="unit-price">$13.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    assert _assert_contract_valid(parse_pages([v1, v2])) == _assert_contract_valid(parse_pages([v2, v1]))


def test_round1_local_source_bounds_booleans_surrogate_and_script_filtering(tmp_path: Path) -> None:
    # Surrogate path translates to redacted PageSourceError (L4)
    with pytest.raises(PageSourceError) as exc_info:
        LocalHtmlSource("bad_\ud800_path.html")
    assert exc_info.value.code == "invalid_paths"

    # Non-bool allow_symlinks / recursive rejected (H10)
    f1 = tmp_path / "a.html"
    f1.write_text((FIXTURES_DIR / "order_details_digital.html").read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(PageSourceError):
        LocalHtmlSource(f1, allow_symlinks="yes")  # type: ignore[arg-type]

    # Aggregate size and file-count bounds enforced (M14)
    f2 = tmp_path / "b.html"
    f2.write_text((FIXTURES_DIR / "order_details_standard.html").read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(PageSourceError) as exc_info:
        LocalHtmlSource([f1, f2], max_files=1).fetch_pages()
    assert exc_info.value.code == "file_count_exceeded"

    with pytest.raises(PageSourceError) as exc_info:
        LocalHtmlSource([f1, f2], max_total_bytes=1000).fetch_pages()
    assert exc_info.value.code == "total_size_exceeded"

    # Script-embedded order ID does NOT match fetch_order_pages (M12)
    f_script = tmp_path / "script_only.html"
    f_script.write_text(
        "<html><head><script>var oid = '111-7777777-7777777';</script></head>"
        "<body><main id='orderDetails' class='order-details'><h1>Order Details</h1>"
        "<span class='order-id'>111-0000001-0000001</span>"
        "<div class='order-item'><a class='item-title' href='/dp/B000SCR001'>Item</a><span class='unit-price'>$5.00</span></div>"
        "</main></body></html>",
        encoding="utf-8",
    )
    src = LocalHtmlSource(f_script, observed_at=OBS_T1)
    assert src.fetch_order_pages("111-7777777-7777777") == ()
    assert len(src.fetch_order_pages("111-0000001-0000001")) == 1


# ---------------------------------------------------------------------------
# 5. Round 2 Cross-Model Review Regression Tests
# ---------------------------------------------------------------------------


def test_round2_privacy_session_ids_spaced_pan_and_legitimate_cookie_titles() -> None:
    # GPT H1 / H2 / L1 / L2; Claude L4 / L6
    with pytest.raises(PageSourceError):
        PageDocument(html="<html/>", observed_at=OBS_T1, source_label="session-id:CANARY")

    # Session ID in tx row never becomes a confirmed order link; non-Amazon href host rejected
    tx_sess = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <table class="transactions"><tbody><tr class="transaction-row">
          <td class="tx-date">2026-03-11</td><td class="tx-status">Completed</td>
          <td><span>session-id=111-7777777-7777777</span>
              <a href="https://example.org/gp/your-account/order-details?orderID=111-8888888-8888888">Ext</a>
          </td>
          <td class="tx-amount">-$12.00</td>
        </tr></tbody></table></main></body></html>""",
        observed_at=OBS_T2,
    )
    recs = parse_pages([tx_sess])
    stream = _assert_contract_valid(recs)
    assert "111-7777777-7777777" not in stream
    assert "111-8888888-8888888" not in stream
    assert recs[0].data.links.orders is None

    # Spaced PAN, class="session-id", inline Gift Message / Shipping Address rejected;
    # legitimate "Holiday Cookie Sheet" and "Flat-Mains Power Adapter" preserved!
    det = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000081-0000081</span>
        <div class="a-hidden">CANARY_A_HIDDEN</div>
        <div class="aok-hidden">CANARY_AOK_HIDDEN</div>
        <div><span>Shipping Address</span></div><div><p>CANARY_SIBLING_ADDR</p></div>
        <div class="order-item"><a class="item-title" href="/dp/B000CK0001">Holiday Cookie Sheet</a><span class="unit-price">$14.00</span></div>
        <div class="order-item"><a class="item-title" href="/dp/B000FM0002">Flat-Mains Power Adapter</a><span class="unit-price">$16.00</span></div>
        <div class="order-item"><a class="item-title" href="/dp/B000PN0003">Mug 4111 - 2222 - 3333 - 4444</a></div>
        <div class="order-item"><a class="item-title" href="/dp/B000SS0004">Mug <span class="session-id">CANARY_SESS_SPAN</span></a></div>
        <div class="order-item"><a class="item-title" href="/dp/B000GM0005">Mug <b>Gift Message:</b> CANARY_INLINE_GIFT</a></div>
        <div class="order-item"><a class="item-title" href="/dp/B000SA0006">Mug <span>Shipping Address:</span> CANARY_INLINE_ADDR</a></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    det_recs = parse_pages([det])
    det_stream = _assert_contract_valid(det_recs)
    for canary in (
        "CANARY_A_HIDDEN",
        "CANARY_AOK_HIDDEN",
        "CANARY_SIBLING_ADDR",
        "4111 - 2222 - 3333 - 4444",
        "CANARY_SESS_SPAN",
        "CANARY_INLINE_GIFT",
        "CANARY_INLINE_ADDR",
    ):
        assert canary not in det_stream
    o = det_recs[0].data
    assert isinstance(o, OrderData) and o.lines is not None
    assert o.lines[0].title == "Holiday Cookie Sheet"
    assert o.lines[1].title == "Flat-Mains Power Adapter"
    assert o.lines[2].title is None
    assert o.lines[3].title == "Mug"
    assert o.lines[4].title is None
    assert o.lines[5].title is None


def test_round2_nested_selectors_order_id_placed_date_and_tx_row_validation() -> None:
    # Claude H1: nested transaction-row and delivery-group > shipment wrappers do NOT duplicate
    nested_tx = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <div class="apx-transactions-line-item-component-container">
          <div class="transaction-row">
            <span class="tx-date">2026-03-11</span><span class="tx-status">Completed</span>
            <span class="tx-orders">111-0000091-0000091</span><span class="tx-amount">-$30.00</span>
          </div>
        </div></main></body></html>""",
        observed_at=OBS_T2,
    )
    assert len(parse_pages([nested_tx])) == 1

    nested_dg = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <p>A replacement order 111-0000009-0000009 was created for a prior shipment.</p>
        <p>Return window closes 2026-02-09.</p>
        <span>Order # 111-0000002-0000002</span>
        <span>Ordered on January 10, 2026</span>
        <div class="delivery-group"><section class="shipment"><h2 class="shipment-status">Delivered</h2>
          <div class="order-item"><a class="item-title" href="/dp/B000MUG099">Ceramic Mug</a><span class="unit-price">$12.00</span></div>
        </section></div>
        <div class="cancelled-items">
          <div class="order-item"><a class="item-title" href="/dp/B000CUP099">Glass Cup</a><span class="item-qty">Qty: 3</span><span>Cancelled Qty: 1</span><span class="unit-price">$8.00</span></div>
        </div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    recs = parse_pages([nested_dg])
    _assert_contract_valid(recs)
    o = recs[0].data
    assert isinstance(o, OrderData)
    # Claude H2 & M2: exact labeled order ID & leaf placed date
    assert recs[0].id == "111-0000002-0000002"
    assert o.placed == _dt.date(2026, 1, 10)
    # Claude H1 & M1 & GPT M5 & M8: no duplicate Mug, standalone Glass Cup kept, dg partial, cancelled_qty=1 (not 3!)
    assert o.lines is not None and [ln.title for ln in o.lines] == ["Ceramic Mug", "Glass Cup"]
    assert (o.lines[1].quantity, o.lines[1].cancelled_quantity) == (3, 1)
    assert o.delivery_groups is not None and len(o.delivery_groups) == 1
    assert o.coverage.delivery_groups is not None and o.coverage.delivery_groups.state == "partial"

    # GPT H3: return-status row inside .transaction-row fails closed; .order-allocation td excluded from amount
    bad_return_tx = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <table class="transactions"><tbody><tr class="transaction-row">
          <td><a href="/spr/returns/status">View return/refund status</a></td><td>+$19.00</td>
        </tr></tbody></table></main></body></html>""",
        observed_at=OBS_T2,
    )
    with pytest.raises(HtmlParseError):
        parse_pages([bad_return_tx])

    alloc_before_amt = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <table class="transactions"><tbody><tr class="transaction-row">
          <td class="tx-date">2026-03-11</td><td class="tx-status">Completed</td>
          <td class="order-allocation">+$12.00</td>
          <td class="tx-orders">111-0000091-0000091</td>
          <td>-$30.00</td>
        </tr></tbody></table></main></body></html>""",
        observed_at=OBS_T2,
    )
    alloc_recs = parse_pages([alloc_before_amt])
    _assert_contract_valid(alloc_recs)
    assert len(alloc_recs) == 1
    assert alloc_recs[0].kind == "charge"
    assert alloc_recs[0].data.amount.amount == Decimal("-30.00")


def test_round2_combiner_precision_nulls_stable_ids_and_tender_multiplicity() -> None:
    from decimal import localcontext

    def _tx(rows_html: str, *, obs: str = OBS_T1) -> PageDocument:
        return PageDocument(
            html=f'<html><body><main class="transactions-container"><h1>Related Transactions</h1>'
            f'<table class="transactions"><tbody>{rows_html}</tbody></table></main></body></html>',
            observed_at=obs,
        )

    # GPT H4: Decimal canonicalization stays exact under ambient prec=3
    tx_45 = _tx(
        '<tr class="transaction-row"><td class="tx-date">2026-03-11</td><td class="tx-status">Completed</td>'
        '<td class="tx-orders">111-0000001-0000001</td><td class="tx-amount">-$123.45</td></tr>',
        obs=OBS_T1,
    )
    tx_46 = _tx(
        '<tr class="transaction-row"><td class="tx-date">2026-03-11</td><td class="tx-status">Completed</td>'
        '<td class="tx-orders">111-0000001-0000001</td><td class="tx-amount">-$123.46</td></tr>',
        obs=OBS_T2,
    )
    with localcontext() as ctx:
        ctx.prec = 3
        recs_prec = parse_pages([tx_45, tx_46])
    _assert_contract_valid(recs_prec)
    assert len(recs_prec) == 2

    # GPT H5: nullable date & tender never raise TypeError during sorting
    tx_dated = _tx(
        '<tr class="transaction-row"><td class="tx-date">2026-03-11</td><td class="tx-status">Completed</td>'
        '<td class="tx-tender">Visa ending in 4444</td><td class="tx-orders">111-0000001-0000001</td><td class="tx-amount">-$10.00</td></tr>'
        '<tr class="transaction-row"><td class="tx-status">Completed</td>'
        '<td class="tx-orders">111-0000001-0000001</td><td class="tx-amount">-$10.00</td></tr>',
        obs=OBS_T1,
    )
    recs_null = parse_pages([tx_dated])
    _assert_contract_valid(recs_null)
    assert len(recs_null) == 2

    # GPT H6 / Claude H3: separate vs combined unrelated orders keep identical stable charge IDs
    tx_a = _tx(
        '<tr class="transaction-row"><td class="tx-date">2026-01-02</td><td class="tx-status">Completed</td>'
        '<td class="tx-tender">Visa ending in 4444</td><td class="tx-orders">111-0000001-0000001</td><td class="tx-amount">-$10.00</td></tr>',
        obs=OBS_T1,
    )
    tx_b = _tx(
        '<tr class="transaction-row"><td class="tx-date">2026-01-02</td><td class="tx-status">Completed</td>'
        '<td class="tx-tender">Visa ending in 4444</td><td class="tx-orders">111-0000002-0000002</td><td class="tx-amount">-$10.00</td></tr>',
        obs=OBS_T1,
    )
    id_a_alone = parse_pages([tx_a])[0].id
    id_b_alone = parse_pages([tx_b])[0].id
    assert id_a_alone != id_b_alone
    both_ab = {r.data.links.orders[0].order_id: r.id for r in parse_pages([tx_a, tx_b])}
    assert both_ab["111-0000001-0000001"] == id_a_alone
    assert both_ab["111-0000002-0000002"] == id_b_alone

    # GPT H7: TX-001 Feb 7 + TX-001 Feb 8 + anonymous Feb 8 merges into 1 charge!
    sid_feb7 = _tx(
        '<tr class="transaction-row" data-transaction-id="TX-001"><td class="tx-date">2026-02-07</td>'
        '<td class="tx-status">Pending</td><td class="tx-orders">111-0000001-0000001</td><td class="tx-amount">-$15.00</td></tr>',
        obs=OBS_T1,
    )
    sid_feb8 = _tx(
        '<tr class="transaction-row" data-transaction-id="TX-001"><td class="tx-date">2026-02-08</td>'
        '<td class="tx-status">Completed</td><td class="tx-orders">111-0000001-0000001</td><td class="tx-amount">-$15.00</td></tr>',
        obs=OBS_T2,
    )
    anon_feb8 = _tx(
        '<tr class="transaction-row"><td class="tx-date">2026-02-08</td>'
        '<td class="tx-status">Completed</td><td class="tx-orders">111-0000001-0000001</td><td class="tx-amount">-$15.00</td></tr>',
        obs=OBS_T3,
    )
    recs_h7 = parse_pages([sid_feb7, sid_feb8, anon_feb8])
    _assert_contract_valid(recs_h7)
    assert len(recs_h7) == 1
    assert recs_h7[0].source_id == "TX-001"
    assert recs_h7[0].data.date == _dt.date(2026, 2, 8)

    # GPT H8: two equal -$10 gift cards stay distinct with distinct applied_tender_ids
    two_gifts = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000082-0000082</span>
        <div id="od-subtotals" class="order-summary">
          <div class="summary-row"><span class="summary-label">Total before gift cards:</span><span class="summary-value">$50.00</span></div>
          <div class="summary-row"><span class="summary-label">Gift Card:</span><span class="summary-value">-$10.00</span></div>
          <div class="summary-row"><span class="summary-label">Gift Card:</span><span class="summary-value">-$10.00</span></div>
          <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$30.00</span></div>
        </div>
        <div class="order-item"><a class="item-title" href="/dp/B000GFT082">Item</a><span class="unit-price">$50.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    rec_2g = parse_pages([two_gifts])
    _assert_contract_valid(rec_2g)
    o2g = rec_2g[0].data
    assert isinstance(o2g, OrderData)
    assert o2g.planned_tenders is not None and len(o2g.planned_tenders) == 2
    assert len({t.id for t in o2g.planned_tenders}) == 2
    rem2g = next(t for t in (o2g.totals or ()) if t.basis == "remaining_due")
    assert rem2g.applied_tender_ids == (o2g.planned_tenders[0].id, o2g.planned_tenders[1].id)

    # GPT H9: newer $10 gift card deduction supersedes older $5 deduction cleanly
    old_gc = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000083-0000083</span>
        <div id="od-subtotals" class="order-summary">
          <div class="summary-row"><span class="summary-label">Item(s) Subtotal:</span><span class="summary-value">$50.00</span></div>
          <div class="summary-row"><span class="summary-label">Gift Card:</span><span class="summary-value">-$5.00</span></div>
          <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$45.00</span></div>
        </div>
        <div class="order-item"><a class="item-title" href="/dp/B000GC0083">Item</a><span class="unit-price">$50.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    new_gc = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000083-0000083</span>
        <div id="od-subtotals" class="order-summary">
          <div class="summary-row"><span class="summary-label">Item(s) Subtotal:</span><span class="summary-value">$50.00</span></div>
          <div class="summary-row"><span class="summary-label">Gift Card:</span><span class="summary-value">-$10.00</span></div>
          <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$40.00</span></div>
        </div>
        <div class="order-item"><a class="item-title" href="/dp/B000GC0083">Item</a><span class="unit-price">$50.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T2,
    )
    rec_h9 = parse_pages([old_gc, new_gc])
    _assert_contract_valid(rec_h9)
    oh9 = rec_h9[0].data
    assert isinstance(oh9, OrderData)
    assert oh9.planned_tenders is not None and len(oh9.planned_tenders) == 1
    assert oh9.planned_tenders[0].amount is not None and oh9.planned_tenders[0].amount.amount == Decimal("10.00")


def test_round2_money_limits_statuses_remapping_pagination_and_fd_leak(tmp_path: Path) -> None:
    import os
    from amazon_orders.html.parsers import _normalize_order_status, _normalize_tx_status, _parse_money, _parse_tender_hint

    # GPT M1 & Claude L1 / L2: money edge cases
    assert _parse_money("Grand Total: 1e3 USD") is None
    assert _parse_money("1 234,56 €") == (Decimal("1234.56"), "EUR")
    assert _parse_money("+$-10.00") is None
    assert _parse_money("Total: $43.20.") == (Decimal("43.20"), "USD")
    assert _parse_money("charged $5.00, thanks") == (Decimal("5.00"), "USD")
    assert _parse_money("€1.234") == (Decimal("1234"), "EUR")

    # Claude M4: "each" / "Coach" / "Mastercard (attached)" never create bank_account
    assert _parse_tender_hint("Your card is charged when each shipment leaves") is None
    assert _parse_tender_hint("Coach Bag") is None
    mc = _parse_tender_hint("Mastercard ending in 1234 (attached)")
    assert mc is not None and mc.type == "card" and mc.network == "Mastercard" and mc.last4 == "1234"

    # GPT M7: negated statuses
    assert _normalize_tx_status("Not yet completed") == "unknown"
    assert _normalize_tx_status("Not charged") == "unknown"
    assert _normalize_order_status("Not yet delivered") == "ordered"
    assert _normalize_order_status("Not refunded") == "unknown"

    # GPT H10: credit limit never becomes planned contribution
    lim_doc = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000084-0000084</span>
        <div id="paymentMethod" class="payment-method">
          <p class="planned-tender">Mastercard ending in 2222, limit: $500</p>
          <p class="planned-tender">Visa ending in 1111, credit limit: <span class="amount">$500</span></p>
        </div>
        <div class="order-item"><a class="item-title" href="/dp/B000LM0084">Item</a><span class="unit-price">$10.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    lim_o = parse_pages([lim_doc])[0].data
    assert isinstance(lim_o, OrderData) and lim_o.planned_tenders is not None
    assert all(t.amount is None for t in lim_o.planned_tenders)

    # GPT M4 & M6 & H11 & M10 & Claude M6:
    # - Tax: TBD downgrades adjustments to partial & basis to unknown
    # - Nested <div data-view="related_transactions"> inside #orderDetails stays order_details
    # - Newer order_history "Delivered" updates older order_details "Shipped"
    det_sparse = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <div data-view="related_transactions"></div>
        <span class="order-id">111-0000085-0000085</span>
        <span class="order-status">Shipped</span>
        <div id="od-subtotals" class="order-summary">
          <div class="summary-row"><span class="summary-label">Item(s) Subtotal:</span><span class="summary-value">$50.00</span></div>
          <div class="summary-row"><span class="summary-label">Tax:</span><span class="summary-value">TBD</span></div>
          <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$50.00</span></div>
        </div>
        <div class="order-item"><a class="item-title" href="/dp/B000SP0085">Kettle</a></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    hist_newer = PageDocument(
        html="""<html><body><main id="ordersContainer" class="order-history"><h1>Your Orders</h1>
        <article class="order-card" data-order-id="111-0000085-0000085">
          <span class="delivery-status">Delivered</span>
          <span class="order-total">$50.00</span>
        </article></main></body></html>""",
        observed_at=OBS_T3,
    )
    assert detect_view(det_sparse.html) == "order_details"
    merged_m = parse_pages([det_sparse, hist_newer])
    _assert_contract_valid(merged_m)
    om = merged_m[0].data
    assert isinstance(om, OrderData)
    assert om.status == "delivered"
    assert om.coverage.adjustments is not None and om.coverage.adjustments.state == "partial"
    assert next(t for t in (om.totals or ()) if t.label == "Grand Total").basis == "unknown"

    # GPT M9: "Page 1 of 10" marks payments coverage partial
    paged_tx = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <p>Page 1 of 10</p>
        <table class="transactions"><tbody><tr class="transaction-row">
          <td class="tx-date">2026-01-11</td><td class="tx-status">Completed</td>
          <td class="tx-orders">111-0000001-0000001</td><td class="tx-amount">-$43.20</td>
        </tr></tbody></table></main></body></html>""",
        observed_at=OBS_T2,
    )
    paged_recs = parse_pages([_doc("order_details_standard.html", observed_at=OBS_T1), paged_tx])
    _assert_contract_valid(paged_recs)
    paged_order = next(r for r in paged_recs if r.kind == "order")
    assert isinstance(paged_order.data, OrderData)
    assert paged_order.data.coverage.payments.state == "partial"

    # GPT M12 / Claude H4 & M5 & GPT M11: zero FD leak on repeated dir scans, href-only filter works,
    # and layout-drift pages raise HtmlParseError even under date/list filters!
    d = tmp_path / "fd_check"
    d.mkdir()
    (d / "tx.html").write_text(
        """<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <table class="transactions"><tbody><tr class="transaction-row">
          <td class="tx-date">2026-01-11</td><td class="tx-status">Completed</td>
          <td><a href="/gp/your-account/order-details?orderID=111-0000001-0000001">Details</a></td>
          <td class="tx-amount">-$10.00</td>
        </tr></tbody></table></main></body></html>""",
        encoding="utf-8",
    )
    src = LocalHtmlSource(d, observed_at=OBS_T1)
    assert len(src.fetch_order_pages("111-0000001-0000001")) == 1
    fd_dir = Path("/dev/fd")
    if fd_dir.is_dir():
        before_fds = len(os.listdir(fd_dir))
        for _ in range(10):
            src.fetch_pages()
        after_fds = len(os.listdir(fd_dir))
        assert after_fds <= before_fds + 1

    drift_dir = tmp_path / "drift_check"
    drift_dir.mkdir()
    (drift_dir / "bad.html").write_text(
        (FIXTURES_DIR / "layout_drift_unrecognized.html").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    with pytest.raises(HtmlParseError):
        LocalHtmlSource(drift_dir, observed_at=OBS_T1).fetch_list_pages(since=_dt.date(2026, 1, 1))


# ---------------------------------------------------------------------------
# 6. Round 3 Cross-Model Review Regression Tests
# ---------------------------------------------------------------------------


def test_round3_privacy_tx_rows_allocations_hostnames_and_combiner_fixes(tmp_path: Path) -> None:
    from amazon_orders.html.parsers import _normalize_order_status, _parse_money

    # GPT H1 / H2 / M1 / M6 / M9 / L2
    assert _parse_money("Grand Total: €1 234") == (Decimal("1234"), "EUR")
    assert _parse_money("$1 234.56") == (Decimal("1234.56"), "USD")
    assert _parse_money("-+$10.00") is None
    assert _normalize_order_status("Not yet available", is_digital=True) == "unknown"
    assert _normalize_order_status("Replacement cancelled") == "cancelled"

    # Session-id parent with nested span, amazon.example.org rejected, empty tx-id doesn't steal "Completed",
    # allocation ancestor with .tx-amount skipped, tbody-less direct <tr> included, 4350-digit pagination safe
    tx_r3 = PageDocument(
        html=f"""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <p>Page 1 of {'9' * 4350}</p>
        <table class="transactions">
          <tr class="transaction-row">
            <td class="tx-date">2026-03-11</td>
            <td class="tx-id">Transaction ID:</td>
            <td class="tx-status">Completed</td>
            <td>session-id=<span>111-0000001-0000001</span>
                <a href="https://amazon.example.org/gp/your-account/order-details?orderID=111-0000002-0000002">Bad</a>
            </td>
            <td class="order-allocation"><span class="tx-amount">+$3.00</span></td>
            <td class="tx-amount">-$10.00</td>
          </tr>
          <tr>
            <td class="tx-date">2026-03-12</td>
            <td class="tx-status">Completed</td>
            <td class="tx-orders">111-0000003-0000003</td>
            <td>+$4.00</td>
          </tr>
        </table></main></body></html>""",
        observed_at=OBS_T2,
    )
    recs_r3 = parse_pages([tx_r3])
    stream_r3 = _assert_contract_valid(recs_r3)
    assert "111-0000001-0000001" not in stream_r3
    assert "111-0000002-0000002" not in stream_r3
    assert len(recs_r3) == 2
    chg = next(r for r in recs_r3 if r.kind == "charge")
    ref = next(r for r in recs_r3 if r.kind == "refund")
    assert chg.source_id is None
    assert chg.data.amount.amount == Decimal("-10.00")
    assert ref.data.amount.amount == Decimal("4.00")

    # GPT H3: wrapper around 2 explicit transaction rows yields 2 charges; <tr> wrapping .transaction-row yields 1
    wrapped_two = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <div class="apx-transactions-line-item-component-container">
          <div class="transaction-row"><span class="tx-date">2026-03-11</span><span class="tx-status">Completed</span><span class="tx-amount">-$5.00</span></div>
          <div class="transaction-row"><span class="tx-date">2026-03-11</span><span class="tx-status">Completed</span><span class="tx-amount">-$6.00</span></div>
        </div></main></body></html>""",
        observed_at=OBS_T2,
    )
    assert len(parse_pages([wrapped_two])) == 2

    tr_wrapping_div = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <table class="transactions"><tbody><tr><td><div class="transaction-row">
          <span class="tx-date">2026-03-11</span><span class="tx-status">Completed</span><span class="tx-amount">-$2.00</span>
        </div></td></tr></tbody></table></main></body></html>""",
        observed_at=OBS_T2,
    )
    assert len(parse_pages([tr_wrapping_div])) == 1

    # GPT H5: separate Order Total label cell and amount cell fails closed
    summary_tr = PageDocument(
        html="""<html><body><main class="transactions-container"><h1>Related Transactions</h1>
        <table class="transactions"><tbody><tr><td>Order Total</td><td>+$19.00</td></tr></tbody></table>
        </main></body></html>""",
        observed_at=OBS_T2,
    )
    with pytest.raises(HtmlParseError):
        parse_pages([summary_tr])

    # GPT H2 / H8 / M2 / M7 / M8: merchant Gift Message without colon, history card replacement ID,
    # Gift Card Balance rejected, Refund issued to Gift Card -> refund_total, empty Tax: -> partial,
    # Order placed: TBD doesn't steal Delivered date
    det_misc = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000095-0000095</span>
        <span class="merchant-name">Seller <b>Gift Message</b> GIFT_CANARY_95</span>
        <span>Order placed: TBD</span><span>Delivered January 7, 2026</span>
        <div id="paymentMethod" class="payment-method">
          <p class="planned-tender">Gift Card Balance: $250.00</p>
          <p class="planned-tender">Gift Card: $10.00</p>
          <p class="planned-tender">Gift Card: $10.00</p>
        </div>
        <div id="od-subtotals" class="order-summary">
          <div class="summary-row"><span class="summary-label">Item(s) Subtotal:</span><span class="summary-value">$50.00</span></div>
          <div class="summary-row"><span class="summary-label">Tax:</span><span class="summary-value"></span></div>
          <div class="summary-row"><span class="summary-label">Refund issued to Gift Card:</span><span class="summary-value">$15.00</span></div>
          <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$50.00</span></div>
        </div>
        <div class="order-item"><a class="item-title" href="/dp/B000R30095">Kettle</a><span class="unit-price">$50.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    recs_misc = parse_pages([det_misc])
    stream_misc = _assert_contract_valid(recs_misc)
    assert "GIFT_CANARY_95" not in stream_misc
    om = recs_misc[0].data
    assert isinstance(om, OrderData)
    assert om.merchant is None
    assert om.placed is None
    assert om.coverage.adjustments is not None and om.coverage.adjustments.state == "partial"
    assert any(t.basis == "refund_total" and t.value.amount == Decimal("15.00") for t in (om.totals or ()))
    # Two sibling Gift Card: $10.00 kept distinct; Gift Card Balance: $250.00 has amount=None (not $250!)
    assert om.planned_tenders is not None
    assert sum(1 for t in om.planned_tenders if t.amount is not None and t.amount.amount == Decimal("10.00")) == 2
    assert not any(t.amount is not None and t.amount.amount == Decimal("250.00") for t in om.planned_tenders)

    # GPT H8: history card picks labeled Order # over preceding "Replacement for ..."
    hist_rep = PageDocument(
        html="""<html><body><main id="ordersContainer" class="order-history"><h1>Your Orders</h1>
        <article class="order-card">
          <span>Replacement for 111-9999999-9999999</span>
          <span>Order # 111-0000001-0000001</span>
          <span class="order-total">$10.00</span>
        </article></main></body></html>""",
        observed_at=OBS_T1,
    )
    assert parse_pages([hist_rep])[0].id == "111-0000001-0000001"

    # GPT H7: 3-view tender merge (older $5, middle $10, newest unpriced) keeps only $10 (does NOT resurrect $5!)
    gc_5 = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000096-0000096</span>
        <div id="od-subtotals" class="order-summary">
          <div class="summary-row"><span class="summary-label">Item(s) Subtotal:</span><span class="summary-value">$50.00</span></div>
          <div class="summary-row"><span class="summary-label">Gift Card:</span><span class="summary-value">-$5.00</span></div>
          <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$45.00</span></div>
        </div>
        <div class="order-item"><a class="item-title" href="/dp/B000R30096">Item</a><span class="unit-price">$50.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    gc_10 = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000096-0000096</span>
        <div id="od-subtotals" class="order-summary">
          <div class="summary-row"><span class="summary-label">Item(s) Subtotal:</span><span class="summary-value">$50.00</span></div>
          <div class="summary-row"><span class="summary-label">Gift Card:</span><span class="summary-value">-$10.00</span></div>
          <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$40.00</span></div>
        </div>
        <div class="order-item"><a class="item-title" href="/dp/B000R30096">Item</a><span class="unit-price">$50.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T2,
    )
    gc_unpriced = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000096-0000096</span>
        <div id="paymentMethod" class="payment-method"><p class="planned-tender">Gift Card</p></div>
        <div class="order-item"><a class="item-title" href="/dp/B000R30096">Item</a><span class="unit-price">$50.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T3,
    )
    recs_3v = parse_pages([gc_5, gc_10, gc_unpriced])
    _assert_contract_valid(recs_3v)
    o3v = recs_3v[0].data
    assert isinstance(o3v, OrderData) and o3v.planned_tenders is not None
    assert len(o3v.planned_tenders) == 1
    assert o3v.planned_tenders[0].amount is not None and o3v.planned_tenders[0].amount.amount == Decimal("10.00")

    # Claude M1: fallback delivery_groups does NOT cross-wire shipment totals via stale dg_winner
    view_a = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000097-0000097</span>
        <div id="od-subtotals" class="order-summary">
          <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$47.00</span></div>
        </div>
        <section class="shipment"><h2 class="shipment-status">Delivered</h2>
          <div class="order-item"><a class="item-title" href="/dp/B000MUG097">Mug</a><span class="unit-price">$12.00</span></div>
        </section>
        <section class="shipment"><h2 class="shipment-status">Delivered</h2>
          <div class="order-item"><a class="item-title" href="/dp/B000TWL097">Towel</a><span class="unit-price">$15.00</span></div>
        </section>
        <div class="order-item"><a class="item-title" href="/dp/B000SPT097">Spatula</a><span class="unit-price">$20.00</span></div>
        </main></body></html>""",
        observed_at=OBS_T1,
    )
    view_b = PageDocument(
        html="""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000097-0000097</span>
        <div id="od-subtotals" class="order-summary">
          <div class="summary-row"><span class="summary-label">Item(s) Subtotal:</span><span class="summary-value">$47.00</span></div>
          <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$47.00</span></div>
        </div>
        <section class="shipment"><h2 class="shipment-status">Delivered</h2>
          <span class="shipment-total">$15.00</span>
          <div class="order-item"><a class="item-title" href="/dp/B000TWL097">Towel</a><span class="unit-price">$15.00</span></div>
        </section>
        <section class="shipment"><h2 class="shipment-status">Delivered</h2>
          <span class="shipment-total">$32.00</span>
          <div class="order-item"><a class="item-title" href="/dp/B000MUG097">Mug</a><span class="unit-price">$12.00</span></div>
          <div class="order-item"><a class="item-title" href="/dp/B000KTL097">Kettle</a><span class="unit-price">$20.00</span></div>
          <div class="order-item"><span class="empty-unparseable"></span></div>
        </section>
        </main></body></html>""",
        observed_at=OBS_T2,
    )
    recs_m1 = parse_pages([view_a, view_b])
    _assert_contract_valid(recs_m1)
    om1 = recs_m1[0].data
    assert isinstance(om1, OrderData)
    lmap = {ln.id: ln.title for ln in (om1.lines or ())}
    dg_titles = {dg.id: [lmap[gl.line_id] for gl in (dg.lines or ())] for dg in (om1.delivery_groups or ())}
    for tot in om1.totals or ():
        if tot.scope == "delivery_group" and tot.delivery_group_id is not None:
            # $15.00 shipment total MUST map to Towel (never Mug!)
            assert tot.value.amount == Decimal("15.00")
            assert dg_titles[tot.delivery_group_id] == ["Towel"]

    # Claude M3 & L5: undated page preserved in date filter; max_depth enforced cleanly
    undated_dir = tmp_path / "undated"
    undated_dir.mkdir()
    (undated_dir / "u.html").write_text(
        """<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000098-0000098</span>
        <div class="order-item"><a class="item-title" href="/dp/B000UND098">Item</a><span class="unit-price">$5.00</span></div>
        </main></body></html>""",
        encoding="utf-8",
    )
    assert len(LocalHtmlSource(undated_dir, observed_at=OBS_T1).fetch_pages(since=_dt.date(2026, 1, 1))) == 1

    deep = tmp_path / "deep"
    cur = deep
    for i in range(5):
        cur = cur / f"d{i}"
    cur.mkdir(parents=True)
    (cur / "leaf.html").write_text("<html><body>hi</body></html>", encoding="utf-8")
    with pytest.raises(PageSourceError) as exc_info:
        LocalHtmlSource(deep, recursive=True, max_depth=2).fetch_pages()
    assert exc_info.value.code == "max_depth_exceeded"


def test_2026_amazon_live_dom_layouts_order_details_invoice_history_and_payments_widget() -> None:
    """Verify real 2026 Amazon.com DOM patterns across order_history, order_details, invoice, and #cpefront-mpo-widget."""
    order_details_2026 = PageDocument(
        html="""<!DOCTYPE html>
<html lang="en-us"><head><title>Order Details</title></head>
<body><div id="orderDetails">
  <h1>Order Details</h1>
  <div class="a-column a-span9">
    <div></div>
    <div><span>Order Placed</span></div>
    <div><span>December 16, 2026 <i class="a-icon a-icon-text-separator"></i></span></div>
    <div><span>Order #</span></div>
    <div><span>111-2026001-0000001</span></div>
  </div>
  <div class="a-box-group">
    <div class="a-box"><div class="a-box-inner">
      <div><h5>Ship to</h5><ul><li>Jane Secret Canary</li><li>742 Evergreen Terrace</li></ul></div>
      <div>
        <h5>Payment Method</h5>
        <div class="a-section">
          <div id="upx-nextjs-scripts"></div>
          <div class="css-g5y9jx"><div dir="auto"><span>Prime Visa</span> <span>ending in 4242</span></div></div>
        </div>
      </div>
      <div id="od-subtotals">
        <h5>Order Summary</h5>
        <ul>
          <li><div class="a-row od-line-item-row">
            <div class="od-line-item-row-label"><span>Item(s) Subtotal:</span></div>
            <div class="od-line-item-row-content"><span>$8.99</span></div>
          </div></li>
          <li><div class="a-row od-line-item-row">
            <div class="od-line-item-row-label"><span>Shipping &amp; Handling:</span></div>
            <div class="od-line-item-row-content"><span>$0.00</span></div>
          </div></li>
          <li><div class="a-row od-line-item-row">
            <div class="od-line-item-row-label"><span>Total before tax:</span></div>
            <div class="od-line-item-row-content"><span>$8.99</span></div>
          </div></li>
          <li><div class="a-row od-line-item-row">
            <div class="od-line-item-row-label"><span>Estimated tax to be collected:</span></div>
            <div class="od-line-item-row-content"><span>$0.78</span></div>
          </div></li>
          <li><div class="a-row od-line-item-row">
            <div class="od-line-item-row-label"><span>Grand Total:</span></div>
            <div class="od-line-item-row-content"><span>$9.77</span></div>
          </div></li>
        </ul>
      </div>
    </div></div>
  </div>
  <div class="a-box-group">
    <div class="a-box"><div class="a-box-inner">
      <div class="a-row" id="shipment-top-row">
        <h4 class="od-status-message"><span>Delivered December 18</span></h4>
      </div>
      <div class="a-fixed-left-grid">
        <div class="a-col-left"><a href="/dp/B000SYN009"><img/></a><span class="product-image__qty">2</span></div>
        <div class="a-col-right">
          <div><a href="/dp/B000SYN009">Synthetic Cable Pack</a></div>
          <span class="a-size-small a-color-secondary">Sold by: Amazon.com Services, Inc</span>
          <span class="a-price a-text-price"><span class="a-offscreen">$8.99</span><span>$8.99</span></span>
        </div>
      </div>
    </div></div>
  </div>
</div></body></html>""",
        observed_at=OBS_T1,
    )

    invoice_2026 = PageDocument(
        html="""<!DOCTYPE html>
<html lang="en-us"><head><title>Order Details</title></head>
<body><div id="orderDetails">
  <h1>Order Summary</h1>
  <span class="a-button printOD-hide-print"><input type="submit"/><span class="a-button-text">Print this page</span></span>
  <div><span>Order Placed</span></div>
  <div><span>December 16, 2026</span></div>
  <div><span>Order #</span></div>
  <div><span>111-2026001-0000001</span></div>
  <div id="od-subtotals">
    <div class="od-line-item-row">
      <div class="od-line-item-row-label"><span>Grand Total:</span></div>
      <div class="od-line-item-row-content"><span>$9.77</span></div>
    </div>
  </div>
</div></body></html>""",
        observed_at=OBS_T2,
    )

    history_2026 = PageDocument(
        html="""<!DOCTYPE html>
<html lang="en-us"><head><title>Your Orders</title></head>
<body>
  <div class="order-card js-order-card">
    <div><span>Order Placed</span></div>
    <div><span>December 16, 2026</span></div>
    <div><span>Total</span></div>
    <div><span>$9.77</span></div>
    <div><span>Order #</span></div>
    <div><span>111-2026001-0000001</span></div>
  </div>
</body></html>""",
        observed_at=OBS_T1,
    )

    payments_widget_2026 = PageDocument(
        html="""<!DOCTYPE html>
<html lang="en-us"><head><title> Your Payments </title></head>
<body>
  <div id="portalWidgetSection"><div id="cpefront-mpo-widget">
    <div id="upx-nextjs-scripts"></div>
    <div dir="auto"><span>Gift card transactions are </span><a href="#" role="link"><span>viewed separately</span></a></div>
    <div id="transaction-search"><input type="text"/></div>
    <button role="button" type="button">All</button>
    <a class="css-g5y9jx" href="#" role="link">
      <div><div dir="auto"><span>Dec 18, 2026</span><div></div><span>Completed</span></div>
      <div dir="auto"><span>Prime Visa</span><div></div><span>•••• 4242</span></div>
      <div><div dir="auto">Order # 111-2026001-0000001</div></div></div>
      <div><div dir="auto">-$9.77</div><div dir="auto">Completed</div></div>
    </a>
    <a class="css-g5y9jx" href="#" role="link">
      <div><div dir="auto"><span>Dec 21, 2026</span><div></div><span>Completed</span></div>
      <div dir="auto"><span>Prime Visa</span><div></div><span>···· 4242</span></div>
      <div><div dir="auto">Order # 111-2026001-0000001</div></div></div>
      <div><div dir="auto">+$4.88</div><div dir="auto">Refunded</div></div>
    </a>
  </div></div>
</body></html>""",
        observed_at=OBS_T2,
    )

    assert detect_view(order_details_2026.html) == "order_details"
    assert detect_view(invoice_2026.html) == "printable_invoice"
    assert detect_view(history_2026.html) == "order_history"
    assert detect_view(payments_widget_2026.html) == "related_transactions"

    parsed_hist = parse_page(history_2026)
    assert len(parsed_hist.orders) == 1
    assert parsed_hist.orders[0].order_id == "111-2026001-0000001"
    assert parsed_hist.orders[0].placed == _dt.date(2026, 12, 16)
    assert parsed_hist.orders[0].totals is not None
    assert parsed_hist.orders[0].totals[0].value.amount == Decimal("9.77")

    parsed_det = parse_page(order_details_2026)
    assert len(parsed_det.orders) == 1
    det_o = parsed_det.orders[0]
    assert det_o.order_id == "111-2026001-0000001"
    assert det_o.placed == _dt.date(2026, 12, 16)
    assert det_o.status == "delivered"
    assert det_o.merchant is not None and det_o.merchant.name == "Amazon.com Services, Inc"
    assert det_o.lines is not None and len(det_o.lines) == 1
    assert det_o.lines[0].title == "Synthetic Cable Pack"
    assert det_o.lines[0].quantity == 2
    assert det_o.lines[0].unit_price is not None and det_o.lines[0].unit_price.amount == Decimal("8.99")
    assert det_o.planned_tenders is not None and len(det_o.planned_tenders) == 1
    assert det_o.planned_tenders[0].network == "Prime Visa"
    assert det_o.planned_tenders[0].last4 == "4242"

    parsed_tx = parse_page(payments_widget_2026)
    assert parsed_tx.payments_partial_coverage is True
    assert len(parsed_tx.transactions) == 2
    assert parsed_tx.transactions[0].kind == "charge"
    assert parsed_tx.transactions[0].status == "completed"
    assert parsed_tx.transactions[0].date == _dt.date(2026, 12, 18)
    assert parsed_tx.transactions[0].amount.amount == Decimal("-9.77")
    assert parsed_tx.transactions[0].tender is not None
    assert parsed_tx.transactions[0].tender.network == "Prime Visa"
    assert parsed_tx.transactions[0].tender.last4 == "4242"
    assert parsed_tx.transactions[1].kind == "refund"
    assert parsed_tx.transactions[1].status == "completed"
    assert parsed_tx.transactions[1].amount.amount == Decimal("4.88")
    assert parsed_tx.transactions[1].tender is not None
    assert parsed_tx.transactions[1].tender.last4 == "4242"

    records = parse_pages([history_2026, order_details_2026, invoice_2026, payments_widget_2026])
    _assert_contract_valid(records)
    raw_jsonl = serialize_jsonl(records)
    assert "Jane Secret Canary" not in raw_jsonl
    assert "Evergreen Terrace" not in raw_jsonl
    assert [r.kind for r in records] == ["order", "charge", "refund"]


def test_2026_dom_adversarial_regressions_fail_closed() -> None:
    """Regression suite covering cross-model adversarial review findings on 2026 DOM support."""
    # 1. GPT H1: Intervening session-id text breaks sibling order-ID extraction; replacement qualifier ignored
    with pytest.raises(HtmlParseError) as exc_sess:
        parse_page(
            PageDocument(
                html="""<html><body><div id="orderDetails"><h1>Order Details</h1>
                <div><span>Order #</span>session-id=<span>111-0000001-0000001</span></div>
                <div class="order-item"><a href="/dp/B000SYN001">Item</a><span class="unit-price">$5.00</span></div>
                </div></body></html>""",
                observed_at=OBS_T1,
            )
        )
    assert exc_sess.value.code == "missing_order_id"

    with pytest.raises(HtmlParseError) as exc_repl:
        parse_page(
            PageDocument(
                html="""<html><body><div class="order-card">
                <div>111-0000001-0000001</div>
                <div>Replacement <span>Order #</span><span>111-0000002-0000002</span></div>
                </div></body></html>""",
                observed_at=OBS_T1,
            )
        )
    assert exc_repl.value.code == "ambiguous_order_id"

    # 2. GPT M1: Intervening heading stops date & total sibling walk
    hist_heading = parse_page(
        PageDocument(
            html="""<html lang="en-us"><body><div class="order-card">
            <span class="order-id">111-0000001-0000001</span>
            <div>Order Placed</div><div></div><h5>Delivery Date</h5><div>December 12, 2026</div>
            <div>Total</div><div></div><h5>Discount</h5><div>$5.00</div>
            </div></body></html>""",
            observed_at=OBS_T1,
        )
    )
    assert hist_heading.orders[0].placed is None
    assert hist_heading.orders[0].totals is None

    # 3. GPT H2 + Claude H1 + Claude H2 + GPT M6 + Claude M3: Widget promo links rejected, return anchors fail closed,
    #    unsigned widget rows fail closed, and non-widget / prose statuses stay unknown
    with pytest.raises(HtmlParseError) as exc_promo:
        parse_page(
            PageDocument(
                html="""<html><head><title>Your Payments</title></head><body>
                <div id="cpefront-mpo-widget">
                  <a href="/promo"><span>Get a bonus</span><span>+$5.00</span></a>
                </div></body></html>""",
                observed_at=OBS_T1,
            )
        )
    assert exc_promo.value.code == "layout_drift"

    with pytest.raises(HtmlParseError) as exc_ret:
        parse_page(
            PageDocument(
                html="""<html><head><title>Your Payments</title></head><body>
                <div id="cpefront-mpo-widget">
                  <a href="/spr/returns/status"><span>View refund status</span>
                  <div>Order # 111-0000001-0000001</div><span>+$9.00</span></a>
                </div></body></html>""",
                observed_at=OBS_T1,
            )
        )
    assert exc_ret.value.code == "invalid_transaction_row"

    with pytest.raises(HtmlParseError) as exc_unsigned:
        parse_page(
            PageDocument(
                html="""<html><head><title>Your Payments</title></head><body>
                <div id="cpefront-mpo-widget">
                  <a href="#"><div>Dec 18, 2026</div><div>Prime Visa</div><div>Order # 111-0000001-0000001</div><div>-$9.77</div></a>
                  <a href="#"><div>Dec 19, 2026</div><div>Prime Visa</div><div>Order # 111-0000002-0000002</div><div>$5.00</div></a>
                </div></body></html>""",
                observed_at=OBS_T1,
            )
        )
    assert exc_unsigned.value.code == "ambiguous_transaction_amount"

    # GPT H3: Mixed-depth conflicting amounts fail closed
    with pytest.raises(HtmlParseError) as exc_mixed:
        parse_page(
            PageDocument(
                html="""<html><head><title>Your Payments</title></head><body>
                <div id="cpefront-mpo-widget">
                  <a href="#"><div>Order # 111-0000001-0000001</div><div>-$2.00</div>
                  <div><span>Completed</span><span>-$25.00</span></div></a>
                </div></body></html>""",
                observed_at=OBS_T1,
            )
        )
    assert exc_mixed.value.code == "ambiguous_transaction_amount"

    # Claude M3 + GPT M6: Classic row prose & widget prose do NOT fabricate completed status
    tx_prose = parse_page(
        PageDocument(
            html="""<html><head><title>Your Payments</title></head><body>
            <div id="cpefront-mpo-widget">
              <a href="#"><div>Dec 18, 2026</div><div>Paid membership</div><div>Order # 111-0000001-0000001</div><div>-$9.77</div></a>
            </div></body></html>""",
            observed_at=OBS_T1,
        )
    )
    assert tx_prose.transactions[0].status == "unknown"

    classic_prose = parse_page(
        PageDocument(
            html="""<html><body><table class="transactions">
            <tr class="transaction-row"><td>2026-01-05</td><td><span>Paid with Visa</span></td>
            <td>Order #111-0000001-0000001</td><td class="tx-amount">-$9.77</td></tr>
            </table></body></html>""",
            observed_at=OBS_T1,
        )
    )
    assert classic_prose.transactions[0].status == "unknown"

    # 4. GPT H4 + M5 + Claude M1: Contact info rejected, overlapping containers not duplicated, inline spans stay 1 tender
    det_pay = parse_page(
        PageDocument(
            html="""<html><body>
            <div id="orderDetails"><h1>Order Details</h1>
              <span class="order-id">111-0000001-0000001</span>
              <div class="payment-method"><h5>Payment Method</h5><div><span>Prime Visa</span><span> ending in 4242</span></div></div>
              <div class="order-item"><a href="/dp/B000SYN001">Item</a><span class="unit-price">$5.00</span></div>
            </div>
            <h5>Payment Method</h5><h5>Contact information</h5><div>Phone ending in 9876</div>
            </body></html>""",
            observed_at=OBS_T1,
        )
    )
    assert det_pay.orders[0].planned_tenders is not None
    assert len(det_pay.orders[0].planned_tenders) == 1
    assert det_pay.orders[0].planned_tenders[0].network == "Prime Visa"
    assert det_pay.orders[0].planned_tenders[0].last4 == "4242"

    det_phone = parse_page(
        PageDocument(
            html="""<html><body><div id="orderDetails"><h1>Order Details</h1>
              <span class="order-id">111-0000001-0000001</span>
              <h5>Payment Method</h5><h5>Contact information</h5><div>Phone ending in 9876</div>
              <div class="order-item"><a href="/dp/B000SYN001">Item</a><span class="unit-price">$5.00</span></div>
            </div></body></html>""",
            observed_at=OBS_T1,
        )
    )
    assert det_phone.orders[0].planned_tenders is None

    # 5. GPT M2 + Claude M2: Digital orderId detection, digital printable invoice, and scoped .printOD-hide-print
    assert detect_view(
        '<html><body><div id="orderDetails"><h1>Order Details</h1><span data-component="orderId">D01-0000001-0000001</span></div></body></html>'
    ) == "digital_order_details"
    assert detect_view(
        '<html><body><div id="orderDetails"><h1>Order Summary</h1><span class="printOD-hide-print">Print</span><span data-component="orderId">D01-0000001-0000001</span></div></body></html>'
    ) == "printable_invoice"
    assert detect_view(
        '<html><body><div id="orderDetails"><h1>Order Details</h1><span class="printOD-hide-print">Print</span><span class="order-id">111-0000001-0000001</span></div></body></html>'
    ) == "order_details"
    assert detect_view(
        '<html><body><div id="orderDetails"><h1>Order Details</h1><span class="order-id">111-0000001-0000001</span></div><span class="printOD-hide-print">Print</span></body></html>'
    ) == "order_details"

    # 6. GPT M3 + Claude H3 + GPT M4: Innermost shipments, upsell grids ignored, and strikethrough price ignored
    det_multi = parse_page(
        PageDocument(
            html="""<html><body><div id="orderDetails"><h1>Order Details</h1>
              <span class="order-id">111-0000001-0000001</span>
              <div class="a-box">
                <div class="a-box">
                  <div id="shipment-top-row"><h4 class="od-status-message">Delivered</h4></div>
                  <div class="a-fixed-left-grid">
                    <a href="/dp/B000ITEM01">Real Item 1</a>
                    <s class="a-price"><span class="a-offscreen">$99.00</span></s>
                    <span class="unit-price">$7.99</span>
                  </div>
                  <div class="a-carousel">
                    <h4>Customers also bought</h4>
                    <div class="a-fixed-left-grid"><a href="/dp/B000UPSEL1">Upsell Widget</a><span class="a-price">$19.00</span></div>
                  </div>
                </div>
                <div class="a-box">
                  <div id="shipment-top-row"><h4 class="od-status-message">Shipped</h4></div>
                  <div class="a-fixed-left-grid">
                    <a href="/dp/B000ITEM02">Real Item 2</a>
                    <span class="a-price"><span class="a-offscreen">$12.00</span></span>
                  </div>
                </div>
              </div>
              <div class="a-box">
                <h3>Buy it again</h3>
                <div class="a-fixed-left-grid"><a href="/dp/B000BUYAG1">Buy Again Soap</a><span class="a-price">$4.00</span></div>
              </div>
            </div></body></html>""",
            observed_at=OBS_T1,
        )
    )
    assert det_multi.orders[0].delivery_groups is not None
    assert len(det_multi.orders[0].delivery_groups) == 2
    assert [dg.status for dg in det_multi.orders[0].delivery_groups] == ["delivered", "shipped"]
    assert det_multi.orders[0].lines is not None
    assert [ln.title for ln in det_multi.orders[0].lines] == ["Real Item 1", "Real Item 2"]
    assert det_multi.orders[0].lines[0].unit_price is not None
    assert det_multi.orders[0].lines[0].unit_price.amount == Decimal("7.99")
    assert det_multi.orders[0].lines[1].unit_price is not None
    assert det_multi.orders[0].lines[1].unit_price.amount == Decimal("12.00")

    # 7. Round 2 regressions (GPT H1-H4, M1-M6 + Claude M1, L1-L2):
    # - Nested Replacement wrapper still rejected
    with pytest.raises(HtmlParseError) as exc_nested_repl:
        parse_page(
            PageDocument(
                html="""<html lang="en-us"><body><div class="order-card">
                <div>111-0000001-0000001</div>
                <div>Replacement <div><div>Order #</div><div>111-0000002-0000002</div></div></div>
                </div></body></html>""",
                observed_at=OBS_T1,
            )
        )
    assert exc_nested_repl.value.code == "ambiguous_order_id"

    # - Promo link containing date+card prose in same leaf does NOT fabricate refund
    with pytest.raises(HtmlParseError) as exc_promo_prose:
        parse_page(
            PageDocument(
                html="""<html><head><title>Your Payments</title></head><body>
                <div id="cpefront-mpo-widget">
                  <a href="/promo"><span>Apply for Prime Visa by December 31, 2026</span><span>+$50.00</span></a>
                </div></body></html>""",
                observed_at=OBS_T1,
            )
        )
    assert exc_promo_prose.value.code == "layout_drift"

    # - Empty inline span inside money cell preserves ambiguity & sign
    with pytest.raises(HtmlParseError) as exc_empty_span_amt:
        parse_page(
            PageDocument(
                html="""<html><body><table class="transactions">
                <tr class="transaction-row"><td>2026-01-05</td><td>Order #111-0000001-0000001</td>
                <td>-$25.00<span></span></td><td>-$2.00</td></tr>
                </table></body></html>""",
                observed_at=OBS_T1,
            )
        )
    assert exc_empty_span_amt.value.code == "ambiguous_transaction_amount"

    split_sign_tx = parse_page(
        PageDocument(
            html="""<html><body><table class="transactions">
            <tr class="transaction-row"><td>2026-01-05</td><td>Order #111-0000001-0000001</td>
            <td>-<span>$25.00</span></td></tr>
            </table></body></html>""",
            observed_at=OBS_T1,
        )
    )
    assert split_sign_tx.transactions[0].kind == "charge"
    assert split_sign_tx.transactions[0].amount.amount == Decimal("-25.00")

    # - Contact phone after card network does NOT become last4; Next.js <!--$--> comment skipped; <li><p> not doubled; <br> splits tenders
    det_r2_tenders = parse_page(
        PageDocument(
            html="""<html><body><div id="orderDetails"><h1>Order Details</h1>
              <span class="order-id">111-0000001-0000001</span>
              <div class="payment-method"><ul><li><p>Visa — contact phone ending in 9876</p></li></ul></div>
              <h5>Payment Method</h5><!--$--><div><span>Prime Visa</span> <span>ending in 4242</span><br/><span>Amazon Gift Card</span></div>
              <div class="order-item"><a href="/dp/B000SYN001">Item</a>
                <span class="a-color-price a-price a-text-strike">$99.00</span>
                <span class="unit-price">$7.99</span>
              </div>
            </div></body></html>""",
            observed_at=OBS_T1,
        )
    )
    tenders = det_r2_tenders.orders[0].planned_tenders or ()
    assert len(tenders) == 3
    assert tenders[0].network == "Visa" and tenders[0].last4 is None
    assert tenders[1].network == "Prime Visa" and tenders[1].last4 == "4242"
    assert tenders[2].type == "gift_card"
    assert det_r2_tenders.orders[0].lines is not None
    assert det_r2_tenders.orders[0].lines[0].unit_price is not None
    assert det_r2_tenders.orders[0].lines[0].unit_price.amount == Decimal("7.99")

    # - Physical .order-id is NOT flipped to digital by a later Related Order # D01-...
    assert detect_view(
        '<html><body><div id="orderDetails"><h1>Order Details</h1><span class="order-id">111-0000001-0000001</span><p>Related Order # D01-0000009-0000009</p></div></body></html>'
    ) == "order_details"

    # - Wrapper containing heading stops date/total walk
    hist_wrap_h = parse_page(
        PageDocument(
            html="""<html lang="en-us"><body><div class="order-card">
            <span class="order-id">111-0000001-0000001</span>
            <div>Order Placed</div><div><h5>Delivery Date</h5><span>December 12, 2026</span></div>
            <div>Total</div><div><h5>Discount</h5><span>$5.00</span></div>
            </div></body></html>""",
            observed_at=OBS_T1,
        )
    )
    assert hist_wrap_h.orders[0].placed is None
    assert hist_wrap_h.orders[0].totals is None

    # - Mixed classic + 2026 shipment + standalone Cancelled Items grid + trailing Buy-it-again heading preserved cleanly
    det_mixed = parse_page(
        PageDocument(
            html="""<html><body><div id="orderDetails"><h1>Order Details</h1>
              <span class="order-id">111-0000001-0000001</span>
              <section class="shipment"><h3>Delivered</h3>
                <div class="order-item"><a href="/dp/B000CLS001">Classic Item</a><span class="unit-price">$5.00</span></div>
              </section>
              <div class="a-box"><div class="a-box-inner">
                <div class="a-box"><div id="shipment-top-row"><h4 class="od-status-message">Shipped</h4></div></div>
                <div class="a-fixed-left-grid"><a href="/dp/B000MOD002">Modern Item</a><span class="a-price"><span class="a-offscreen">$6.00</span></span></div>
                <h3>Buy it again</h3>
                <div class="a-fixed-left-grid"><a href="/dp/B000UPS003">Upsell Item</a><span class="a-price"><span class="a-offscreen">$9.00</span></span></div>
              </div></div>
              <div class="a-box"><div class="a-box-inner">
                <h4>Cancelled Items</h4>
                <div class="a-fixed-left-grid"><a href="/dp/B000CAN004">Cancelled Thing</a><span class="a-price"><span class="a-offscreen">$4.00</span></span></div>
              </div></div>
              <div class="a-box"><div><h3>Buy it again</h3></div>
                <div class="a-fixed-left-grid"><a href="/dp/B000UPS005">Wrapped Upsell</a><span class="a-price"><span class="a-offscreen">$11.00</span></span></div>
              </div>
            </div></body></html>""",
            observed_at=OBS_T1,
        )
    )
    assert det_mixed.orders[0].delivery_groups is not None
    assert len(det_mixed.orders[0].delivery_groups) == 2
    assert det_mixed.orders[0].lines is not None
    assert [ln.title for ln in det_mixed.orders[0].lines] == [
        "Classic Item",
        "Modern Item",
        "Cancelled Thing",
    ]

    # 8. Round 3 regressions (Claude M1, L1-L2 + GPT H1-H5, M1-M3):
    # - Deeply nested Replacement (>4 wrappers) still blocked
    with pytest.raises(HtmlParseError) as exc_deep_repl:
        parse_page(
            PageDocument(
                html="""<html lang="en-us"><body><div class="order-card">
                <div>111-0000001-0000001</div>
                <div>Replacement <div><div><div><div><div>Order #</div><div>111-0000002-0000002</div></div></div></div></div></div>
                </div></body></html>""",
                observed_at=OBS_T1,
            )
        )
    assert exc_deep_repl.value.code == "ambiguous_order_id"

    # - Promo anchor with `Offer ends Dec 31, 2026` rejected; order-linked rows with `Promotion applied`,
    #   `Refund approved`, `/gp/css/summary/print.html`, and `<div>-$25.00<span></span></div>` ALL preserved!
    tx_r3 = parse_page(
        PageDocument(
            html="""<html><head><title>Your Payments</title></head><body>
            <div id="cpefront-mpo-widget">
              <a href="#"><span>Prime Visa</span><span>Offer ends Dec 31, 2026</span><span>+$50.00</span></a>
              <a href="#"><div>Order # 111-0000001-0000001</div><div>Promotion applied</div><div>Completed</div><div>-$12.00</div></a>
              <a href="/gp/css/summary/print.html?orderID=111-0000002-0000002"><div>Order # 111-0000002-0000002</div><div>Refund approved</div><div>+$19.00</div></a>
              <a href="#"><div>Order # 111-0000003-0000003</div><div>-$25.00<span></span></div></a>
            </div></body></html>""",
            observed_at=OBS_T1,
        )
    )
    assert [(t.kind, t.amount.amount) for t in tx_r3.transactions] == [
        ("charge", Decimal("-12.00")),
        ("refund", Decimal("19.00")),
        ("charge", Decimal("-25.00")),
    ]

    # - Contact phone div breaks card coalescing; `<br>`-separated tenders keep independent `.tender-amount`s;
    #   inner `<p>` inherits single-tender `<li>` sibling `.payment-amount`; nested `[data-a-strike="true"]` excluded
    det_r3 = parse_page(
        PageDocument(
            html="""<html><body><div id="orderDetails" data-order-id="111-0000001-0000001"><h1>Order Details</h1>
              <div>Related <div><div>Order #</div><div>D01-0000009-0000009</div></div></div>
              <h5>Payment Method</h5><div><div>Visa</div><div>Contact phone</div><div>ending in 9876</div></div>
              <div class="payment-method">
                <ul>
                  <li><p>Mastercard ending in 1111</p><span class="payment-amount">$10.00</span></li>
                  <li>Visa ending in 2222 <span class="tender-amount">$15.00</span><br/>Amazon Gift Card <span class="tender-amount">$5.00</span></li>
                </ul>
              </div>
              <section class="shipment"><h3>Delivered</h3>
                <div class="order-item"><a href="/dp/B000STRK01">Real Item</a>
                  <span data-a-strike="true"><span class="a-color-price">$99.00</span></span>
                  <span class="a-price"><span class="a-offscreen">$7.00</span></span>
                </div>
                <h3>Buy it again</h3>
                <div class="a-fixed-left-grid"><a href="/dp/B000UP0001">Direct Upsell</a><span class="a-price"><span class="a-offscreen">$18.00</span></span></div>
                <h4>Cancelled Items</h4>
                <div class="a-fixed-left-grid"><a href="/dp/B000CN0002">After Upsell Cancelled</a><span class="a-price"><span class="a-offscreen">$3.00</span></span></div>
              </section>
            </div></body></html>""",
            observed_at=OBS_T1,
        )
    )
    assert det_r3.view == "order_details"
    assert det_r3.orders[0].lines is not None
    assert [ln.title for ln in det_r3.orders[0].lines] == ["Real Item", "After Upsell Cancelled"]
    assert det_r3.orders[0].lines[0].unit_price is not None
    assert det_r3.orders[0].lines[0].unit_price.amount == Decimal("7.00")
    r3_tenders = det_r3.orders[0].planned_tenders or ()
    assert [(t.type, t.network, t.last4, t.amount.amount if t.amount else None) for t in r3_tenders] == [
        ("card", "Mastercard", "1111", Decimal("10.00")),
        ("card", "Visa", "2222", Decimal("15.00")),
        ("gift_card", None, None, Decimal("5.00")),
        ("card", "Visa", None, None),
    ]



# ---------------------------------------------------------------------------
# Transactions page that puts the date and status outside the row (#37)
# ---------------------------------------------------------------------------


def _group_header(text: str) -> str:
    return f'<div class="a-box a-box-title apx-transactions-sleeve-header-container"><span>{text}</span></div>'


def _group_box(*parts: str) -> str:
    return f'<div class="a-box"><div class="a-box-inner">{"".join(parts)}</div></div>'


def _group_date(text: str) -> str:
    return f'<div class="apx-transaction-date-container pmts-portal-component"><span>{text}</span></div>'


def _group_row(amount: str, *, order: str = "111-1111111-1111111", extra: str = "") -> str:
    return (
        '<div class="pmts-portal-component"><div class="apx-transactions-line-item-component-container">'
        f"<span>Prime Visa ending in 4242</span> <span>{amount}</span> "
        f'<a href="#">Order # {order}</a> <span>Example Store</span>{extra}</div></div>'
    )


def _widget_row(date: str, amount: str, status: str = "Charged") -> str:
    return (
        f'<a href="#" role="link"><div><span>{date}</span></div>'
        "<div><span>Prime Visa</span><div></div><span>•••• 4242</span></div>"
        f"<div>Order # 111-1111111-1111111</div><div>{amount}</div><div>{status}</div></a>"
    )


def _payments_page(*parts: str, observed_at: str = OBS_T1) -> PageDocument:
    return PageDocument(
        html=(
            '<html lang="en-us"><head><title>Your Payments</title></head><body>'
            f'<div id="cpefront-mpo-widget"><form>{"".join(parts)}</form></div></body></html>'
        ),
        observed_at=observed_at,
    )


def _dates_and_statuses(page: PageDocument) -> list[tuple[str | None, str]]:
    return [(t.date.isoformat() if t.date else None, t.status) for t in parse_page(page).transactions]


def test_grouped_rows_take_date_and_status_from_their_group() -> None:
    page = _payments_page(
        _group_header("In Progress"),
        _group_box(_group_date("January 12, 2026"), _group_row("-$5.00")),
        _group_header("Completed"),
        _group_box(
            _group_date("January 11, 2026"),
            _group_row("-$3.00"),
            _group_row("-$4.00"),
            _group_date("January 09, 2026"),
            _group_row("-$20.00"),
        ),
    )
    assert _dates_and_statuses(page) == [
        ("2026-01-12", "pending"),
        ("2026-01-11", "completed"),
        ("2026-01-11", "completed"),
        ("2026-01-09", "completed"),
    ]


@pytest.mark.parametrize(
    "second_group",
    [
        _group_header("Completed") + _group_box(_group_row("-$20.00")),
        _group_header("Completed") + _group_row("-$20.00"),
        _group_box(_group_row("-$20.00")),
        f'<div>{_group_header("Completed")}{_group_box(_group_row("-$20.00"))}</div>',
    ],
)
@pytest.mark.parametrize("wrap_first", [False, True])
def test_group_date_never_carries_into_another_group(second_group: str, wrap_first: bool) -> None:
    first = _group_header("Completed") + _group_box(_group_date("January 11, 2026"), _group_row("-$3.00"))
    if wrap_first:
        first = f"<div>{first}</div>"
    dates = [date for date, _ in _dates_and_statuses(_payments_page(first, second_group))]
    assert dates == ["2026-01-11", None]


def test_group_date_never_carries_past_a_header_in_one_flat_list() -> None:
    page = _payments_page(
        _group_header("Completed"),
        _group_date("January 11, 2026"),
        _group_row("-$3.00"),
        _group_header("Pending"),
        _group_row("-$20.00"),
    )
    assert _dates_and_statuses(page) == [("2026-01-11", "completed"), (None, "pending")]


def test_group_status_never_carries_out_of_a_wrapped_group() -> None:
    page = _payments_page(
        f'<div>{_group_header("Completed")}{_group_box(_group_date("January 11, 2026"), _group_row("-$3.00"))}</div>',
        f'<div>{_group_box(_group_date("January 10, 2026"), _group_row("-$20.00"))}</div>',
    )
    assert _dates_and_statuses(page) == [("2026-01-11", "completed"), ("2026-01-10", "unknown")]


@pytest.mark.parametrize("bad_date", ["", "Yesterday", "February 30, 2026", "January 1, 2026 to January 11, 2026"])
def test_unreadable_group_date_leaves_row_undated(bad_date: str) -> None:
    page = _payments_page(
        _group_header("Completed"),
        _group_box(
            _group_date("January 11, 2026"), _group_row("-$3.00"), _group_date(bad_date), _group_row("-$20.00")
        ),
    )
    assert _dates_and_statuses(page) == [("2026-01-11", "completed"), (None, "completed")]


@pytest.mark.parametrize(
    "header", ["Something new", "Not yet completed", "Unable to complete", "Not authorized", ""]
)
def test_unfamiliar_group_header_stays_unknown(header: str) -> None:
    page = _payments_page(
        _group_header("Completed"),
        _group_box(_group_date("January 11, 2026"), _group_row("-$3.00")),
        _group_header(header),
        _group_box(_group_date("January 10, 2026"), _group_row("-$20.00")),
    )
    assert _dates_and_statuses(page) == [("2026-01-11", "completed"), ("2026-01-10", "unknown")]


def test_group_header_is_nearer_than_an_outer_section_heading() -> None:
    page = _payments_page(
        "<section><h2>Completed</h2>",
        _group_header("Pending"),
        _group_box(_group_date("January 10, 2026"), _group_row("-$20.00")),
        "</section>",
    )
    assert _dates_and_statuses(page) == [("2026-01-10", "pending")]


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        ("<span>Jan 08, 2026</span>", ("2026-01-08", "completed")),
        ('<span class="tx-date">Jan 08, 2026</span>', ("2026-01-08", "completed")),
        ('<span class="tx-date">Yesterday</span>', (None, "completed")),
        ('<span class="tx-date"></span>', ("2026-01-11", "completed")),
        ('<span class="tx-status">Pending</span>', ("2026-01-11", "pending")),
        ('<span class="tx-status">On its way</span>', ("2026-01-11", "unknown")),
        ('<span class="tx-status"></span>', ("2026-01-11", "completed")),
        ("<span>Declined</span>", ("2026-01-11", "failed")),
        ("<span>Not completed</span>", ("2026-01-11", "unknown")),
        ("<span>Pending</span><span>Declined</span>", ("2026-01-11", "unknown")),
        ("<span>Pending<span></span></span>", ("2026-01-11", "pending")),
        ("<p>Pending</p>", ("2026-01-11", "pending")),
        ("<span>Not charged</span>", ("2026-01-11", "unknown")),
        ("<span>Not <b>charged</b></span>", ("2026-01-11", "unknown")),
        ("<span>Payment declined</span>", ("2026-01-11", "unknown")),
        ("<span>Status: Pending</span>", ("2026-01-11", "unknown")),
        ("<span>Status: Completed</span>", ("2026-01-11", "completed")),
        ('<span class="tx-date"></span><span>Jan 08, 2026</span>', ("2026-01-08", "completed")),
        ("<span>Jan 8</span>", (None, "completed")),
        ("<span>Jan 08 2026</span>", (None, "completed")),
        ("<span>8 January</span>", (None, "completed")),
        ("<span>Jan 8th</span>", (None, "completed")),
        ("<span>1/8</span>", (None, "completed")),
        ("<span>Transaction date: 01/08/26</span>", (None, "completed")),
        ("<span>08.01.26</span>", (None, "completed")),
        ("<span>In <b>Progress</b></span>", ("2026-01-11", "pending")),
        ("<span>Card could not be charged</span>", ("2026-01-11", "unknown")),
        ("<span>Unable to complete</span>", ("2026-01-11", "unknown")),
        ("<span>Can't be charged</span>", ("2026-01-11", "unknown")),
        ("<span>Charged, then declined</span>", ("2026-01-11", "unknown")),
        ("<span>Complete Foods 24-7</span>", ("2026-01-11", "completed")),
        ("<span>24/7 Market</span>", ("2026-01-11", "completed")),
        ("<span>Prime Visa (exp 04/27)</span>", ("2026-01-11", "completed")),
        ("<span>Transaction date: 01 / 08 / 26</span>", (None, "completed")),
        ("<span>08-Jan-26</span>", (None, "completed")),
        ("<span>Jan-08-2026</span>", (None, "completed")),
        ("<span>2026-1-8</span>", (None, "completed")),
        ("<span>2026-02-30</span>", (None, "completed")),
        ("<span>Status: In&nbsp;Progress</span>", ("2026-01-11", "unknown")),
        ("<span>Status: In <b>Progress</b></span>", ("2026-01-11", "unknown")),
        ("<span>In</span> <span>Progress</span>", ("2026-01-11", "unknown")),
        ("<span>No amount has been charged</span>", ("2026-01-11", "unknown")),
        ("<span>Payment has yet to be charged</span>", ("2026-01-11", "unknown")),
    ],
)
def test_date_or_status_inside_the_row_wins(extra: str, expected: tuple[str | None, str]) -> None:
    page = _payments_page(
        _group_header("Completed"), _group_box(_group_date("January 11, 2026"), _group_row("-$3.00", extra=extra))
    )
    assert _dates_and_statuses(page) == [expected]


def test_link_row_keeps_its_own_date_and_status_inside_a_group() -> None:
    page = _payments_page(
        _group_header("Completed"),
        _group_box(_group_date("January 11, 2026"), _widget_row("Jan 08, 2026", "-$3.00", "Pending")),
    )
    assert _dates_and_statuses(page) == [("2026-01-08", "pending")]


@pytest.mark.parametrize("grouped_first", [True, False])
@pytest.mark.parametrize("grouped_is_newer", [True, False])
def test_same_charges_on_both_transactions_pages_are_reported_once(
    grouped_first: bool, grouped_is_newer: bool
) -> None:
    grouped = _payments_page(
        _group_header("Completed"),
        _group_box(
            _group_date("January 11, 2026"),
            _group_row("-$3.00"),
            _group_date("January 10, 2026"),
            _group_row("-$20.00"),
        ),
        observed_at=OBS_T3 if grouped_is_newer else OBS_T1,
    )
    general = _payments_page(
        _widget_row("Jan 11, 2026", "-$3.00"), _widget_row("Jan 10, 2026", "-$20.00"), observed_at=OBS_T2
    )
    records = parse_pages([grouped, general] if grouped_first else [general, grouped])
    _assert_contract_valid(records)
    charges = [r.data for r in records if isinstance(r.data, ChargeData)]
    assert sorted((c.date.isoformat() if c.date else None, c.amount.amount, c.status) for c in charges) == [
        ("2026-01-10", Decimal("-20.00"), "completed"),
        ("2026-01-11", Decimal("-3.00"), "completed"),
    ]


@pytest.mark.parametrize("with_general_page", [False, True])
def test_identical_charges_under_one_group_date_stay_two(with_general_page: bool) -> None:
    pages = [
        _payments_page(
            _group_header("Completed"),
            _group_box(_group_date("January 11, 2026"), _group_row("-$3.00"), _group_row("-$3.00")),
        )
    ]
    if with_general_page:
        pages.append(_payments_page(*[_widget_row("Jan 11, 2026", "-$3.00")] * 2, observed_at=OBS_T2))
    charges = [r.data for r in parse_pages(pages) if isinstance(r.data, ChargeData)]
    assert [(c.date, c.amount.amount) for c in charges] == [(_dt.date(2026, 1, 11), Decimal("-3.00"))] * 2


@pytest.mark.parametrize(
    ("later_group", "expected"),
    [
        (_group_box(_group_row("-$20.00")), "unknown"),
        (_group_box("<h2>Pending</h2>", _group_row("-$20.00")), "pending"),
        (f"<section><h2>Pending</h2>{_group_row('-$20.00')}</section>", "pending"),
        (
            '<div class="a-box a-box-title"><span>Pending</span></div>' + _group_box(_group_row("-$20.00")),
            "unknown",
        ),
        (f'<div>{_group_header("Pending")}{_group_row("-$5.00")}</div>{_group_row("-$20.00")}', "unknown"),
    ],
)
def test_group_status_never_carries_past_the_next_box_or_group(later_group: str, expected: str) -> None:
    page = _payments_page(
        _group_header("Completed"),
        _group_box(_group_date("January 11, 2026"), _group_row("-$3.00")),
        later_group,
    )
    rows = _dates_and_statuses(page)
    assert rows[0] == ("2026-01-11", "completed")
    assert rows[-1] == (None, expected)


@pytest.mark.parametrize("attrs_and_heading", [("", "<h3>Pending</h3>"), (' data-status="pending"', "")])
def test_section_status_inside_the_group_is_nearer_than_its_header(attrs_and_heading: tuple[str, str]) -> None:
    attrs, heading = attrs_and_heading
    page = _payments_page(
        _group_header("Completed"),
        f'<div class="a-box"{attrs}>{heading}{_group_date("January 11, 2026")}{_group_row("-$3.00")}</div>',
    )
    assert _dates_and_statuses(page) == [("2026-01-11", "pending")]


@pytest.mark.parametrize("attrs_and_heading", [("", "<h3>Pending</h3>"), (' data-status="pending"', "")])
def test_row_status_wins_over_a_section_inside_the_group(attrs_and_heading: tuple[str, str]) -> None:
    attrs, heading = attrs_and_heading
    row = _group_row("-$3.00", extra="<span>Declined</span>")
    page = _payments_page(
        _group_header("Completed"),
        f'<div class="a-box"{attrs}>{heading}{_group_date("January 11, 2026")}{row}</div>',
    )
    assert _dates_and_statuses(page) == [("2026-01-11", "failed")]


def test_plain_box_title_ends_a_group_in_one_flat_list() -> None:
    page = _payments_page(
        _group_header("Completed"),
        _group_date("January 11, 2026"),
        _group_row("-$3.00"),
        '<div class="a-box-title"><span>Pending</span></div>',
        _group_row("-$20.00"),
    )
    assert _dates_and_statuses(page) == [("2026-01-11", "completed"), (None, "unknown")]


def test_data_status_on_a_grouped_row_wins_even_when_unfamiliar() -> None:
    row = _group_row("-$3.00").replace("component-container\">", "component-container\" data-status=\"On its way\">")
    page = _payments_page(_group_header("Completed"), _group_box(_group_date("January 11, 2026"), row))
    assert _dates_and_statuses(page) == [("2026-01-11", "unknown")]


@pytest.mark.parametrize("grouped_first", [True, False])
@pytest.mark.parametrize("order_text", ["113-2222222-2222222", "113-2222222-2222222, 113-3333333-3333333"])
@pytest.mark.parametrize("linked", [True, False])
def test_same_day_charges_for_different_orders_stay_two(grouped_first: bool, order_text: str, linked: bool) -> None:
    row = _group_row("-$3.00", order=order_text)
    if not linked:
        row = row.replace('<a href="#">', "").replace("</a>", "")
    grouped = _payments_page(_group_header("Completed"), _group_box(_group_date("January 11, 2026"), row))
    general = _payments_page(_widget_row("Jan 11, 2026", "-$3.00"), observed_at=OBS_T2)
    assert [ol.order_id for ol in parse_page(grouped).transactions[0].order_links] == order_text.split(", ")
    records = parse_pages([grouped, general] if grouped_first else [general, grouped])
    assert len([r for r in records if isinstance(r.data, ChargeData)]) == 2


def test_rows_on_a_page_without_group_blocks_are_unchanged() -> None:
    page = _payments_page(_group_box("January 11, 2026", _group_row("-$3.00", extra="<span>Charged</span>")))
    (row,) = parse_page(page).transactions
    assert (row.date, row.status, row.order_links) == (None, "unknown", ())


@pytest.mark.parametrize("grouped_first", [True, False])
@pytest.mark.parametrize(
    "order_text", ["112\u20112222222\u20112222222", "112-\u200b2222222-\u200b2222222", "(number hidden)"]
)
def test_grouped_row_with_an_unreadable_order_number_never_absorbs_another_charge(
    grouped_first: bool, order_text: str
) -> None:
    grouped = _payments_page(
        _group_header("Completed"), _group_box(_group_date("January 11, 2026"), _group_row("-$3.00", order=order_text))
    )
    general = _payments_page(_widget_row("Jan 11, 2026", "-$3.00"), observed_at=OBS_T2)
    records = parse_pages([grouped, general] if grouped_first else [general, grouped])
    assert len([r for r in records if isinstance(r.data, ChargeData)]) == 2


@pytest.mark.parametrize("quote", ["", '"', "'"])
def test_session_id_in_a_grouped_row_is_never_read_as_an_order_number(quote: str) -> None:
    row = _group_row("-$3.00", order="hidden", extra=f"<span>session-id={quote}133-1234567-1234567{quote}</span>")
    page = _payments_page(_group_header("Completed"), _group_box(_group_date("January 11, 2026"), row))
    assert parse_page(page).transactions[0].order_links == ()
