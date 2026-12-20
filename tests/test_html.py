"""Offline tests for pluggable PageFetcher/LocalHtmlSource and stateless Amazon HTML parser."""

from __future__ import annotations

from collections.abc import Sequence
import datetime as _dt
from decimal import Decimal
import json
from pathlib import Path
import subprocess
import sys
import traceback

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
    assert len(list_docs) == 3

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


def test_grocery_layout_represented_explicitly_with_unknown_coverage() -> None:
    records = parse_pages([_doc("grocery_order_fresh.html", observed_at=OBS_T1)])
    stream = _assert_contract_valid(records)
    assert len(records) == 1  # No invented charges!

    order = records[0]
    assert order.id == "111-0000007-0000007"
    assert isinstance(order.data, OrderData)
    assert order.data.lines is None
    assert order.data.delivery_groups is None
    assert order.data.adjustments is None
    assert order.data.planned_tenders is None
    assert order.data.coverage.lines.state == "unknown"
    assert order.data.coverage.payments.state == "unknown"
    assert order.data.coverage.planned_tenders.state == "unknown"
    assert order.data.merchant is not None and order.data.merchant.name == "Amazon Fresh"
    assert order.extensions is not None
    assert order.extensions["amazon"]["unsupported_layout"] == "grocery"

    wire = json.loads(stream.strip())
    assert wire["data"]["lines"] is None
    assert wire["data"]["coverage"]["lines"] == {"state": "unknown"}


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
