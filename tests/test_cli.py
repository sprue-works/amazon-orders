"""Executable unit and subprocess tests for the stateless `amazon-orders` CLI and query layer."""

from __future__ import annotations

from collections.abc import Sequence
import datetime as _dt
from decimal import Decimal
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tomllib
from typing import Any

import pytest

from amazon_orders.contract import (
    ChargeData,
    ChargeLink,
    ChargeLinks,
    CoverageEntry,
    MoneyCredit,
    MoneyDebit,
    OrderCoverage,
    OrderData,
    OrderLink,
    RefundData,
    RefundLinks,
    SnapshotRecord,
    create_contract_validator,
    serialize_jsonl,
)
from amazon_orders.html import HtmlParseError
from amazon_orders.query import (
    OrderNotFoundError,
    QueryArgumentError,
    QueryError,
    get_order_snapshots,
    list_snapshots,
    parse_query_date,
    validate_date_range,
    validate_order_id,
)
from amazon_orders.sources import LocalHtmlSource, PageDocument, PageFetcher, PageSourceError

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "html"
OBS_T1 = "2026-01-10T14:00:00Z"

UNDATED_ORDER_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Order Details</title></head>
<body>
  <main id="orderDetails" class="order-details">
    <h1>Order Details</h1>
    <div class="order-header">
      <span class="order-id">Order # 111-0000098-0000098</span>
      <span class="order-status">Delivered</span>
    </div>
    <div id="od-subtotals" class="order-summary">
      <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$5.00</span></div>
    </div>
    <div class="order-item">
      <a class="item-title" href="/dp/B000UND098">Undated Replacement Part</a>
      <span class="item-qty">Qty: 1</span>
      <span class="unit-price">$5.00</span>
    </div>
  </main>
</body>
</html>
"""

POST_WINDOW_TX_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Your Payments - Transactions</title></head>
<body>
  <main class="transactions-container">
    <h1>Related Transactions</h1>
    <section data-status="completed">
      <h2>Completed</h2>
      <table class="transactions">
        <tbody>
          <tr class="transaction-row">
            <td class="tx-date">March 25, 2026</td>
            <td class="tx-tender">Visa ending in 8222</td>
            <td class="tx-orders">Order #111-0000012-0000001</td>
            <td class="tx-amount">+$12.00</td>
          </tr>
        </tbody>
      </table>
    </section>
  </main>
</body>
</html>
"""


def _cli_cmd() -> list[str]:
    script_path = Path(sys.executable).parent / "amazon-orders"
    if script_path.is_file():
        return [str(script_path)]
    return [sys.executable, "-m", "amazon_orders.cli"]


def _validate_cmd() -> list[str]:
    script_path = Path(sys.executable).parent / "amazon-orders-validate"
    if script_path.is_file():
        return [str(script_path)]
    return [sys.executable, "-m", "amazon_orders.contract.cli"]


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"AMAZON_ORDERS_HTML_DIR", "AMAZON_ORDERS_CDP_URL"}
    }
    if extra:
        env.update(extra)
    return env


def _run_cli(
    *args: str,
    env: dict[str, str] | None = None,
    use_module: bool = False,
) -> subprocess.CompletedProcess[bytes]:
    cmd = ([sys.executable, "-m", "amazon_orders.cli"] if use_module else _cli_cmd()) + list(args)
    return subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=_clean_env(env),
        check=False,
    )


def _parse_jsonl_bytes(raw: bytes) -> list[dict[str, Any]]:
    assert not raw.startswith(b"\xef\xbb\xbf"), "stdout must not contain a UTF-8 BOM"
    assert b"\r\n" not in raw, "stdout must use LF line endings only"
    text = raw.decode("utf-8", errors="strict")
    if not text:
        return []
    assert text.endswith("\n"), "non-empty JSONL output must be LF-terminated"
    return [json.loads(line) for line in text.splitlines()]


def _doc(filename: str, *, observed_at: str = OBS_T1) -> PageDocument:
    return PageDocument(
        html=(FIXTURES_DIR / filename).read_text(encoding="utf-8"),
        observed_at=observed_at,
        source_label=f"fixture:{filename}",
    )


def _populate_full_capture_dir(target_dir: Path) -> Path:
    target_dir.mkdir(parents=True, exist_ok=True)
    fixtures = [
        "order_details_standard.html",
        "printable_invoice_standard.html",
        "related_transactions_multi_group.html",
        "order_details_refunded.html",
        "related_transactions_replacement_vs_refund.html",
        "order_details_shared_a.html",
        "order_details_shared_b.html",
        "related_transactions_shared_charge.html",
        "order_details_twin_debits.html",
        "related_transactions_twin_debits.html",
        "order_details_digital.html",
        "grocery_order_fresh.html",
    ]
    for name in fixtures:
        shutil.copy2(FIXTURES_DIR / name, target_dir / name)
    (target_dir / "order_details_undated.html").write_text(UNDATED_ORDER_HTML, encoding="utf-8")
    return target_dir


# ---------------------------------------------------------------------------
# 1. Pure Library Query Layer Tests (No Cyclopts Dependency)
# ---------------------------------------------------------------------------


def test_query_module_does_not_import_cyclopts() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; import amazon_orders.query as q; "
                "assert 'cyclopts' not in sys.modules; "
                "assert hasattr(q, 'get_order_snapshots') and hasattr(q, 'list_snapshots')"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_query_date_and_order_id_validation_redacted() -> None:
    assert validate_order_id(" 111-0000001-0000001 ") == "111-0000001-0000001"
    assert parse_query_date("2026-02-28") == _dt.date(2026, 2, 28)
    assert parse_query_date(_dt.date(2024, 2, 29)) == _dt.date(2024, 2, 29)
    assert validate_date_range("2026-01-01", "2026-01-02") == (
        _dt.date(2026, 1, 1),
        _dt.date(2026, 1, 2),
    )

    for bad_oid in (
        "",
        "   ",
        "\u00a0",
        "111\x00222",
        "111\n222",
        "111-0000001-0000001\n",
        "111-0000001-0000001\r",
        "\t111-0000001-0000001",
        "111\x7f222",
        "111\u0085222",
        "111\u2028222",
        "111\u202e222",
        "\ud800",
        123,
    ):  # type: ignore[arg-type]
        with pytest.raises(QueryArgumentError) as exc_info:
            validate_order_id(bad_oid)  # type: ignore[arg-type]
        assert exc_info.value.code == "invalid_order_id"

    for bad_date in (
        "2026-02-29",
        "2026-13-01",
        "2026-1-5",
        "2026-01-01T00:00:00Z",
        "CANARY_BAD_DATE_777",
        " 2026-01-01 ",
        "2026-01-01\n",
        "2026-01-01\x00",
        "\ud800",
        _dt.datetime(2026, 1, 1, tzinfo=_dt.timezone.utc),
        True,
        12345,
    ):
        with pytest.raises(QueryArgumentError) as exc_info:
            parse_query_date(bad_date, flag_name="--since")  # type: ignore[arg-type]
        assert exc_info.value.code == "invalid_date"
        assert "CANARY_BAD_DATE_777" not in str(exc_info.value)

    # Empty (since == before) and reversed (since > before) ranges rejected
    for since, before in (
        ("2026-03-10", "2026-03-10"),
        ("2026-03-11", "2026-03-10"),
    ):
        with pytest.raises(QueryArgumentError) as exc_info:
            validate_date_range(since, before)
        assert exc_info.value.code == "invalid_date_range"


def test_query_layer_with_custom_browser_page_fetcher() -> None:
    calls: list[tuple[str, Any]] = []

    class FakeBrowserPageFetcher:
        def fetch_pages(
            self,
            *,
            order_ids: Sequence[str] | None = None,
            since: _dt.date | None = None,
            before: _dt.date | None = None,
        ) -> tuple[PageDocument, ...]:
            calls.append(("fetch_pages", (order_ids, since, before)))
            return ()

        def fetch_order_pages(self, order_id: str) -> tuple[PageDocument, ...]:
            calls.append(("fetch_order_pages", order_id))
            return (
                _doc("order_details_shared_a.html"),
                _doc("related_transactions_shared_charge.html"),
            )

        def fetch_list_pages(
            self,
            *,
            since: _dt.date | None = None,
            before: _dt.date | None = None,
        ) -> tuple[PageDocument, ...]:
            calls.append(("fetch_list_pages", (since, before)))
            return (
                _doc("order_history_multi.html"),
                _doc("related_transactions_multi_group.html"),
            )

    fetcher = FakeBrowserPageFetcher()
    assert isinstance(fetcher, PageFetcher)

    # get_order_snapshots invokes fetch_order_pages
    got = get_order_snapshots(fetcher, "111-0000012-0000001")
    assert calls[-1] == ("fetch_order_pages", "111-0000012-0000001")
    assert [r.kind for r in got] == ["order", "charge"]
    assert got[0].id == "111-0000012-0000001"

    # list_snapshots invokes fetch_list_pages with parsed dates and enforces [since, before)
    listed = list_snapshots(fetcher, since="2026-01-10", before="2026-01-18")
    assert calls[-1] == (
        "fetch_list_pages",
        (_dt.date(2026, 1, 10), _dt.date(2026, 1, 18)),
    )
    order_ids = [r.id for r in listed if r.kind == "order"]
    assert order_ids == ["111-0000001-0000001"]
    assert len([r for r in listed if r.kind == "charge"]) == 1

    # Validation happens BEFORE calling fetcher
    call_count_before = len(calls)
    with pytest.raises(QueryArgumentError):
        list_snapshots(fetcher, since="2026-05-01", before="2026-05-01")
    assert len(calls) == call_count_before

    # Non-PageFetcher rejected cleanly
    with pytest.raises(QueryArgumentError) as exc_info:
        list_snapshots(object())  # type: ignore[arg-type]
    assert exc_info.value.code == "invalid_fetcher"

    # Custom fetcher returning non-PageDocument item raises redacted PageSourceError (not AttributeError)
    class BadItemFetcher:
        def fetch_pages(self, *, order_ids=None, since=None, before=None):
            return (object(),)  # type: ignore[return-value]

        def fetch_order_pages(self, order_id: str):
            return (object(),)  # type: ignore[return-value]

        def fetch_list_pages(self, *, since=None, before=None):
            return (object(),)  # type: ignore[return-value]

    with pytest.raises(PageSourceError) as bad_item_exc:
        get_order_snapshots(BadItemFetcher(), "111-0000001-0000001")  # type: ignore[arg-type]
    assert bad_item_exc.value.code == "invalid_document"

    # Custom browser fetcher returning an order in [since, before) + a connected payment dated AFTER before
    class PostWindowBrowserFetcher:
        def fetch_pages(self, *, order_ids=None, since=None, before=None):
            return ()

        def fetch_order_pages(self, order_id: str):
            return ()

        def fetch_list_pages(self, *, since=None, before=None):
            return (
                _doc("order_details_shared_a.html"),
                PageDocument(html=POST_WINDOW_TX_HTML, observed_at=OBS_T1, source_label="page-002"),
            )

    post_recs = list_snapshots(PostWindowBrowserFetcher(), since="2026-03-10", before="2026-03-11")
    assert [r.kind for r in post_recs] == ["order", "refund"]
    assert post_recs[0].id == "111-0000012-0000001"


def test_query_get_matches_source_id_and_refunds_linked_via_charge_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify source_id lookup and transitive refund->charge->order link selection."""
    order_rec = SnapshotRecord(
        v=1,
        source="amazon",
        kind="order",
        id="ord_internal_1",
        source_id="111-7777777-7777777",
        observed_at=OBS_T1,
        data=OrderData(
            placed=_dt.date(2026, 1, 15),
            status="delivered",
            currency="USD",
            lines=None,
            delivery_groups=None,
            adjustments=None,
            planned_tenders=None,
            totals=None,
            coverage=OrderCoverage(
                lines=CoverageEntry(state="unknown"),
                payments=CoverageEntry(state="unknown"),
                planned_tenders=CoverageEntry(state="unknown"),
            ),
        ),
    )
    charge_rec = SnapshotRecord(
        v=1,
        source="amazon",
        kind="charge",
        id="chg_linked_1",
        source_id=None,
        observed_at=OBS_T1,
        data=ChargeData(
            status="completed",
            date=_dt.date(2026, 1, 16),
            amount=MoneyDebit(amount=Decimal("-25.00"), currency="USD"),
            tender=None,
            view="related_transactions",
            links=ChargeLinks(
                orders=(
                    OrderLink(
                        order_id="ord_internal_1",
                        state="confirmed",
                        basis="related_transactions",
                    ),
                ),
                lines=None,
                delivery_groups=None,
            ),
        ),
    )
    refund_via_charge_only = SnapshotRecord(
        v=1,
        source="amazon",
        kind="refund",
        id="ref_via_chg_1",
        source_id=None,
        observed_at=OBS_T1,
        data=RefundData(
            status="completed",
            date=_dt.date(2026, 1, 20),
            amount=MoneyCredit(amount=Decimal("10.00"), currency="USD"),
            tender=None,
            view="related_transactions",
            links=RefundLinks(
                orders=None,
                lines=None,
                delivery_groups=None,
                charges=(
                    ChargeLink(
                        charge_id="chg_linked_1",
                        state="confirmed",
                        basis="related_transactions",
                    ),
                ),
            ),
        ),
    )

    class StubFetcher:
        def fetch_pages(self, *, order_ids=None, since=None, before=None):
            return (_doc("order_details_digital.html"),)

        def fetch_order_pages(self, order_id: str):
            return (_doc("order_details_digital.html"),)

        def fetch_list_pages(self, *, since=None, before=None):
            return (_doc("order_details_digital.html"),)

    monkeypatch.setattr(
        "amazon_orders.query.parse_pages",
        lambda docs, *, source="amazon": (order_rec, charge_rec, refund_via_charge_only),
    )

    got = get_order_snapshots(StubFetcher(), "111-7777777-7777777")
    assert [r.id for r in got] == ["ord_internal_1", "chg_linked_1", "ref_via_chg_1"]

    listed = list_snapshots(StubFetcher(), since="2026-01-15", before="2026-01-16")
    assert [r.id for r in listed] == ["ord_internal_1", "chg_linked_1", "ref_via_chg_1"]


def test_query_get_not_found_when_only_transaction_mentions_order() -> None:
    src = LocalHtmlSource(FIXTURES_DIR / "related_transactions_shared_charge.html", observed_at=OBS_T1)
    with pytest.raises(OrderNotFoundError) as exc_info:
        get_order_snapshots(src, "111-0000012-0000001")
    assert exc_info.value.code == "order_not_found"
    assert "111-0000012-0000001" not in str(exc_info.value)


# ---------------------------------------------------------------------------
# 2. Subprocess CLI Functional Tests (`get`, `list`, Boundaries, Deduplication)
# ---------------------------------------------------------------------------


def test_cli_list_all_fixtures_dedup_shared_charge_twin_debits_digital_grocery_and_pipeline(
    tmp_path: Path,
) -> None:
    capture_dir = _populate_full_capture_dir(tmp_path / "captures")

    proc = _run_cli("list", "--html-dir", str(capture_dir))
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    assert proc.stderr == b""

    records = _parse_jsonl_bytes(proc.stdout)
    orders = [r for r in records if r["kind"] == "order"]
    charges = [r for r in records if r["kind"] == "charge"]
    refunds = [r for r in records if r["kind"] == "refund"]

    order_ids = [r["id"] for r in orders]
    # Deterministic order: undated first (""), then chronological by placed date & id
    assert order_ids == [
        "111-0000098-0000098",  # placed: null
        "111-0000001-0000001",  # 2026-01-10 (standard + invoice merged)
        "111-0000003-0000002",  # 2026-01-22 (refunded)
        "111-0000004-0000004",  # 2026-02-01 (twin debits)
        "D01-0000005-0000004",  # 2026-02-08 (digital)
        "111-0000007-0000007",  # 2026-02-15 (grocery)
        "111-0000012-0000001",  # 2026-03-10 (shared A)
        "111-0000012-0000002",  # 2026-03-10 (shared B)
    ]

    # Shared charge linking both 111-0000012-0000001 and 111-0000012-0000002 emitted ONCE
    shared_charges = [
        c
        for c in charges
        if c["data"]["amount"]["amount"] == "-30.00"
        and {ol["order_id"] for ol in (c["data"]["links"]["orders"] or [])}
        == {"111-0000012-0000001", "111-0000012-0000002"}
    ]
    assert len(shared_charges) == 1

    # Twin -$10.00 debits on 111-0000004-0000004 BOTH preserved with distinct IDs
    twin_charges = [
        c
        for c in charges
        if any(ol["order_id"] == "111-0000004-0000004" for ol in (c["data"]["links"]["orders"] or []))
    ]
    assert len(twin_charges) == 2
    assert twin_charges[0]["id"] != twin_charges[1]["id"]

    # Digital and grocery orders present with expected contract fields
    digital = next(o for o in orders if o["id"] == "D01-0000005-0000004")
    assert digital["data"]["delivery_groups"] == []
    grocery = next(o for o in orders if o["id"] == "111-0000007-0000007")
    assert [ln["quantity"] for ln in grocery["data"]["lines"]] == [4, 2, 1, 2]
    assert "extensions" not in grocery

    # Real Unix pipeline: amazon-orders list ... | amazon-orders-validate --stream - --expect-source amazon
    val_proc = subprocess.run(
        _validate_cmd() + ["--stream", "-", "--expect-source", "amazon"],
        input=proc.stdout,
        capture_output=True,
        check=False,
    )
    assert val_proc.returncode == 0, val_proc.stderr.decode("utf-8", errors="replace")
    val_summary = json.loads(val_proc.stdout.decode("utf-8"))
    assert val_summary["ok"] is True
    assert val_summary["records_validated"] == len(records)
    assert len(refunds) >= 2


def test_cli_list_date_range_boundaries_post_window_payments_and_null_placed_exclusion(
    tmp_path: Path,
) -> None:
    capture_dir = _populate_full_capture_dir(tmp_path / "captures")
    # Add a refund dated March 25 for order 111-0000012-0000001 (placed March 10)
    (capture_dir / "post_window_tx.html").write_text(POST_WINDOW_TX_HTML, encoding="utf-8")

    # Half-open [2026-02-01, 2026-02-15):
    # - 2026-02-01 (twin debits) INCLUDED (inclusive since)
    # - 2026-02-08 (digital) INCLUDED
    # - 2026-02-15 (grocery) EXCLUDED (exclusive before)
    # - placed: null (undated) EXCLUDED when date filter is active
    proc = _run_cli(
        "list",
        "--since",
        "2026-02-01",
        "--before",
        "2026-02-15",
        "--html-dir",
        str(capture_dir),
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    assert proc.stderr.startswith(b"warning [undated_orders]: 1 order(s)")
    assert proc.stderr.count(b"\n") == 1
    recs = _parse_jsonl_bytes(proc.stdout)
    assert [r["id"] for r in recs if r["kind"] == "order"] == [
        "111-0000004-0000004",
        "D01-0000005-0000004",
    ]
    # Connected twin debits (Feb 2) and pending refund (Feb 14) included; unrelated tx excluded
    tx_order_ids = {
        ol["order_id"]
        for r in recs
        if r["kind"] in {"charge", "refund"}
        for ol in (r["data"]["links"]["orders"] or [])
    }
    assert tx_order_ids == {"111-0000004-0000004"}
    assert len([r for r in recs if r["kind"] == "charge"]) == 2
    assert len([r for r in recs if r["kind"] == "refund"]) == 1

    # Single-day window [2026-03-10, 2026-03-11):
    # Both shared orders placed 2026-03-10 included, PLUS shared charge dated 2026-03-11
    # (emitted ONCE) AND post-window refund dated 2026-03-25!
    proc_shared = _run_cli(
        "list",
        "--since",
        "2026-03-10",
        "--before",
        "2026-03-11",
        "--html-dir",
        str(capture_dir),
    )
    assert proc_shared.returncode == 0, proc_shared.stderr.decode("utf-8", errors="replace")
    shared_recs = _parse_jsonl_bytes(proc_shared.stdout)
    assert [r["id"] for r in shared_recs if r["kind"] == "order"] == [
        "111-0000012-0000001",
        "111-0000012-0000002",
    ]
    assert len([r for r in shared_recs if r["kind"] == "charge"]) == 1
    assert len([r for r in shared_recs if r["kind"] == "refund"]) == 1

    # --since only (no --before) excludes undated and earlier orders
    proc_since = _run_cli("list", "--since", "2026-02-15", "--html-dir", str(capture_dir))
    assert proc_since.returncode == 0
    assert [r["id"] for r in _parse_jsonl_bytes(proc_since.stdout) if r["kind"] == "order"] == [
        "111-0000007-0000007",
        "111-0000012-0000001",
        "111-0000012-0000002",
    ]

    # --before only (no --since) excludes undated and >= before orders
    proc_before = _run_cli("list", "--before", "2026-02-01", "--html-dir", str(capture_dir))
    assert proc_before.returncode == 0
    assert [r["id"] for r in _parse_jsonl_bytes(proc_before.stdout) if r["kind"] == "order"] == [
        "111-0000001-0000001",
        "111-0000003-0000002",
    ]

    # Empty date window match exits 0 with 0 bytes on stdout and validates cleanly via pipe
    proc_empty = _run_cli("list", "--since", "2030-01-01", "--html-dir", str(capture_dir))
    assert proc_empty.returncode == 0
    assert proc_empty.stdout == b""
    assert proc_empty.stderr.startswith(b"warning [undated_orders]: 1 order(s)")
    val_empty = subprocess.run(
        _validate_cmd() + ["--stream", "-", "--expect-source", "amazon"],
        input=proc_empty.stdout,
        capture_output=True,
        check=False,
    )
    assert val_empty.returncode == 0
    assert json.loads(val_empty.stdout.decode("utf-8"))["records_validated"] == 0


def test_cli_get_from_multiple_paths_env_var_and_validator_pipeline(tmp_path: Path) -> None:
    capture_dir = _populate_full_capture_dir(tmp_path / "captures")

    # 1. `get` with space-separated `--from PATH PATH ...`
    proc = _run_cli(
        "get",
        "111-0000001-0000001",
        "--from",
        str(FIXTURES_DIR / "order_history_multi.html"),
        str(FIXTURES_DIR / "order_details_standard.html"),
        str(FIXTURES_DIR / "related_transactions_multi_group.html"),
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    assert proc.stderr == b""
    recs = _parse_jsonl_bytes(proc.stdout)
    # Must exclude sibling order 111-0000099-0000099 from order_history_multi.html
    assert [r["id"] for r in recs if r["kind"] == "order"] == ["111-0000001-0000001"]
    assert len([r for r in recs if r["kind"] == "charge"]) == 1

    # Also verify `get` emits both connected charges AND refunds for a refunded order
    proc_refunded = _run_cli(
        "get",
        "111-0000003-0000002",
        "--from",
        str(FIXTURES_DIR / "order_details_refunded.html"),
        str(FIXTURES_DIR / "related_transactions_replacement_vs_refund.html"),
    )
    assert proc_refunded.returncode == 0
    recs_refunded = _parse_jsonl_bytes(proc_refunded.stdout)
    assert [r["kind"] for r in recs_refunded] == ["order", "charge", "refund"]
    assert recs_refunded[0]["id"] == "111-0000003-0000002"

    # Pipe `get` output directly into `amazon-orders-validate --stream -`
    val = subprocess.run(
        _validate_cmd() + ["--stream", "-", "--expect-source", "amazon"],
        input=proc.stdout,
        capture_output=True,
        check=False,
    )
    assert val.returncode == 0, val.stderr.decode("utf-8", errors="replace")
    assert json.loads(val.stdout.decode("utf-8"))["ok"] is True

    # 2. Repeated `--from` flags produce identical records
    proc_rep = _run_cli(
        "get",
        "111-0000012-0000001",
        "--from",
        str(FIXTURES_DIR / "order_details_shared_a.html"),
        "--from",
        str(FIXTURES_DIR / "order_details_shared_b.html"),
        "--from",
        str(FIXTURES_DIR / "related_transactions_shared_charge.html"),
    )
    assert proc_rep.returncode == 0
    recs_rep = _parse_jsonl_bytes(proc_rep.stdout)
    assert [r["kind"] for r in recs_rep] == ["order", "charge"]
    assert recs_rep[0]["id"] == "111-0000012-0000001"

    # 3. `AMAZON_ORDERS_HTML_DIR` environment variable works when neither --from nor --html-dir is passed
    proc_env = _run_cli(
        "get",
        "D01-0000005-0000004",
        env={"AMAZON_ORDERS_HTML_DIR": str(capture_dir)},
    )
    assert proc_env.returncode == 0
    recs_env = _parse_jsonl_bytes(proc_env.stdout)
    assert [r["id"] for r in recs_env] == ["D01-0000005-0000004"]

    # 4. Explicit `--from` overrides even a bad `AMAZON_ORDERS_HTML_DIR`
    proc_override = _run_cli(
        "get",
        "111-0000098-0000098",
        "--from",
        str(capture_dir / "order_details_undated.html"),
        env={"AMAZON_ORDERS_HTML_DIR": str(tmp_path / "does_not_exist")},
    )
    assert proc_override.returncode == 0
    recs_override = _parse_jsonl_bytes(proc_override.stdout)
    assert [r["id"] for r in recs_override] == ["111-0000098-0000098"]
    assert recs_override[0]["data"]["placed"] is None

    # 5. Explicit `--html-dir` overrides bad `AMAZON_ORDERS_HTML_DIR`
    proc_dir_override = _run_cli(
        "list",
        "--html-dir",
        str(capture_dir),
        env={"AMAZON_ORDERS_HTML_DIR": str(tmp_path / "does_not_exist")},
    )
    assert proc_dir_override.returncode == 0
    assert len(_parse_jsonl_bytes(proc_dir_override.stdout)) >= 7

    # 6. `python -m amazon_orders.cli` invocation also works identically
    proc_mod = _run_cli(
        "get",
        "D01-0000005-0000004",
        "--from",
        str(FIXTURES_DIR / "order_details_digital.html"),
        use_module=True,
    )
    assert proc_mod.returncode == 0
    assert [r["id"] for r in _parse_jsonl_bytes(proc_mod.stdout)] == ["D01-0000005-0000004"]


# ---------------------------------------------------------------------------
# 3. Exit Codes (0 / 1 / 2), Upfront Validation, & Zero Partial Stdout
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["unknown-cmd"],
        ["get"],
        ["get", "111-0000001-0000001"],
        ["get", "   ", "--from", str(FIXTURES_DIR / "order_details_standard.html")],
        ["get", "\u00a0", "--from", str(FIXTURES_DIR / "order_details_standard.html")],
        ["get", "111\u0085222", "--from", str(FIXTURES_DIR / "order_details_standard.html")],
        ["get", "111-0000001-0000001\n", "--from", str(FIXTURES_DIR / "order_details_standard.html")],
        ["get", "\t111-0000001-0000001", "--from", str(FIXTURES_DIR / "order_details_standard.html")],
        ["get", "111-0000001-0000001", "--from"],
        ["get", "-h", "--from", str(FIXTURES_DIR / "order_details_standard.html")],
        ["get", "111-0000001-0000001", "--help"],
        ["list", "--from", "--help"],
        ["list", "--since", "--version", "--from", str(FIXTURES_DIR / "order_details_standard.html")],
        ["list", "--help", "--from", str(FIXTURES_DIR / "order_details_standard.html")],
        ["list", "--help=1"],
        ["list", "--version=1"],
        [
            "get",
            "111-0000001-0000001",
            "--from",
            str(FIXTURES_DIR / "order_details_standard.html"),
            "--html-dir",
            str(FIXTURES_DIR),
        ],
        ["list"],
        ["list", "--from"],
        ["list", "--from", ""],
        ["list", "--html-dir", ""],
        ["list", "--since", "2026-02-29", "--from", str(FIXTURES_DIR / "order_details_standard.html")],
        ["list", "--before", "not-a-date", "--from", str(FIXTURES_DIR / "order_details_standard.html")],
        [
            "list",
            "--since",
            "2026-01-01T00:00:00Z",
            "--from",
            str(FIXTURES_DIR / "order_details_standard.html"),
        ],
        [
            "list",
            "--since",
            "2026-03-10",
            "--before",
            "2026-03-10",
            "--from",
            str(FIXTURES_DIR / "order_details_standard.html"),
        ],
        [
            "list",
            "--since",
            "2026-03-15",
            "--before",
            "2026-03-10",
            "--from",
            str(FIXTURES_DIR / "order_details_standard.html"),
        ],
        # Invalid date fails with exit 2 BEFORE touching a nonexistent path
        ["list", "--since", "2026-99-99", "--from", "/nonexistent/path/order.html"],
        ["list", "--unknown-flag", "value"],
        # Browser source flag & conflict validation (always exit 2 with zero stdout)
        ["list", "--source", "invalid"],
        ["get", "111-0000001-0000001", "--source", "invalid"],
        ["list", "--source", "browser", "--from", str(FIXTURES_DIR / "order_details_standard.html")],
        ["list", "--source", "browser", "--html-dir", str(FIXTURES_DIR)],
        ["list", "--from", str(FIXTURES_DIR / "order_details_standard.html"), "--cdp-url", "http://127.0.0.1:9222"],
        ["list", "--html-dir", str(FIXTURES_DIR), "--cdp-url", "http://127.0.0.1:9222"],
        ["list", "--source", "local", "--cdp-url", "http://127.0.0.1:9222"],
        ["list", "--source", "local", "--marketplace", "www.amazon.co.uk"],
        ["list", "--from", str(FIXTURES_DIR / "order_details_standard.html"), "--marketplace", "www.amazon.co.uk"],
        ["list", "--cdp-url", "http://example.com:9222"],
        ["list", "--cdp-url", "https://127.0.0.1:9222"],
        ["list", "--cdp-url", "http://user:pass@127.0.0.1:9222"],
        ["list", "--source", "browser", "--marketplace", "evil.example"],
        ["list", "--marketplace", "www.amazon.co.uk"],
        ["get", "not-an-amazon-order", "--source", "browser"],
        ["get", "111-0000001-0000001&evil=1", "--cdp-url", "http://127.0.0.1:9222"],
    ],
)
def test_cli_usage_and_argument_validation_errors_exit_2(argv: list[str]) -> None:
    proc = _run_cli(*argv)
    assert proc.returncode == 2, f"argv={argv} stderr={proc.stderr!r}"
    assert proc.stdout == b"", "must write zero bytes to stdout on usage error"
    stderr_text = proc.stderr.decode("utf-8")
    assert stderr_text.startswith("error [")
    assert "Traceback" not in stderr_text


def test_cli_whitespace_only_env_var_exits_2() -> None:
    proc = _run_cli("list", env={"AMAZON_ORDERS_HTML_DIR": "   "})
    assert proc.returncode == 2
    assert proc.stdout == b""
    assert "error [missing_input]" in proc.stderr.decode("utf-8")

    # Conflicting env vars without --source fail with exit 2
    proc_both = _run_cli(
        "list",
        env={
            "AMAZON_ORDERS_HTML_DIR": str(FIXTURES_DIR),
            "AMAZON_ORDERS_CDP_URL": "http://127.0.0.1:9222",
        },
    )
    assert proc_both.returncode == 2
    assert proc_both.stdout == b""
    assert "error [conflicting_sources]" in proc_both.stderr.decode("utf-8")

    # Non-loopback AMAZON_ORDERS_CDP_URL fails with exit 2 without echoing canary
    proc_bad_env = _run_cli(
        "list",
        env={"AMAZON_ORDERS_CDP_URL": "http://CANARY_REMOTE_CDP_999.example:9222"},
    )
    assert proc_bad_env.returncode == 2
    assert proc_bad_env.stdout == b""
    stderr_bad = proc_bad_env.stderr.decode("utf-8")
    assert "error [invalid_cdp_url]" in stderr_bad
    assert "CANARY_REMOTE_CDP_999" not in stderr_bad

    # Explicit --source local overrides conflicting AMAZON_ORDERS_CDP_URL
    proc_local_override = _run_cli(
        "list",
        "--source",
        "local",
        env={
            "AMAZON_ORDERS_HTML_DIR": str(FIXTURES_DIR / "order_details_digital.html"),
            "AMAZON_ORDERS_CDP_URL": "http://bad.example:9222",
        },
    )
    # LocalHtmlSource directories_only rejects a regular file -> exit 1 (proves local path was chosen, not CDP error 2!)
    assert proc_local_override.returncode == 1
    assert "error [not_directory]" in proc_local_override.stderr.decode("utf-8")


def test_cli_runtime_errors_exit_1_with_zero_stdout(tmp_path: Path) -> None:
    # 1. Missing order ID
    proc_missing_order = _run_cli(
        "get",
        "111-9999999-9999999",
        "--from",
        str(FIXTURES_DIR / "order_details_standard.html"),
    )
    assert proc_missing_order.returncode == 1
    assert proc_missing_order.stdout == b""
    assert "error [order_not_found]" in proc_missing_order.stderr.decode("utf-8")

    # 2. Non-existent --from path
    proc_no_file = _run_cli("list", "--from", str(tmp_path / "missing.html"))
    assert proc_no_file.returncode == 1
    assert proc_no_file.stdout == b""
    assert "error [path_not_found]" in proc_no_file.stderr.decode("utf-8")

    # 3. Non-existent --html-dir and AMAZON_ORDERS_HTML_DIR
    proc_no_dir = _run_cli("list", "--html-dir", str(tmp_path / "missing_dir"))
    assert proc_no_dir.returncode == 1
    assert proc_no_dir.stdout == b""
    assert "error [path_not_found]" in proc_no_dir.stderr.decode("utf-8")

    proc_no_env_dir = _run_cli("list", env={"AMAZON_ORDERS_HTML_DIR": str(tmp_path / "missing_env")})
    assert proc_no_env_dir.returncode == 1
    assert proc_no_env_dir.stdout == b""
    assert "error [path_not_found]" in proc_no_env_dir.stderr.decode("utf-8")

    # 4. --html-dir pointing to a regular file (must reject as not_directory)
    regular_file = tmp_path / "single.html"
    shutil.copy2(FIXTURES_DIR / "order_details_standard.html", regular_file)
    proc_file_as_dir = _run_cli("list", "--html-dir", str(regular_file))
    assert proc_file_as_dir.returncode == 1
    assert proc_file_as_dir.stdout == b""
    assert "error [not_directory]" in proc_file_as_dir.stderr.decode("utf-8")

    # 5. Symlinked --html-dir rejected by default
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    shutil.copy2(FIXTURES_DIR / "order_details_standard.html", real_dir / "a.html")
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    proc_sym_dir = _run_cli("list", "--html-dir", str(sym_dir))
    assert proc_sym_dir.returncode == 1
    assert proc_sym_dir.stdout == b""
    assert "error [symlink_not_allowed]" in proc_sym_dir.stderr.decode("utf-8")

    # 6. Mixed valid + drifted HTML fails closed with ZERO partial bytes on stdout
    proc_drift_list = _run_cli(
        "list",
        "--from",
        str(FIXTURES_DIR / "order_details_standard.html"),
        str(FIXTURES_DIR / "layout_drift_unrecognized.html"),
    )
    assert proc_drift_list.returncode == 1
    assert proc_drift_list.stdout == b""
    assert "error [" in proc_drift_list.stderr.decode("utf-8")

    # 7. Broken details drift on `get` fails closed with ZERO stdout
    proc_drift_get = _run_cli(
        "get",
        "111-0000088-0000088",
        "--from",
        str(FIXTURES_DIR / "layout_drift_broken_details.html"),
    )
    assert proc_drift_get.returncode == 1
    assert proc_drift_get.stdout == b""
    assert "error [" in proc_drift_get.stderr.decode("utf-8")

    # 8. Unreadable HTML file fails closed (skip if running as root where chmod 000 is readable)
    if os.geteuid() != 0:
        unreadable = tmp_path / "unreadable.html"
        unreadable.write_text("<html></html>", encoding="utf-8")
        unreadable.chmod(0)
        try:
            proc_perm = _run_cli("list", "--from", str(unreadable))
            assert proc_perm.returncode == 1
            assert proc_perm.stdout == b""
            assert "error [read_failed]" in proc_perm.stderr.decode("utf-8")
        finally:
            unreadable.chmod(stat.S_IRUSR | stat.S_IWUSR)


def test_cli_help_and_version_exit_0() -> None:
    for argv in (
        ["--help"],
        ["-h"],
        ["get", "--help"],
        ["get", "-h"],
        ["list", "--help"],
        ["list", "-h"],
        ["--version"],
    ):
        proc = _run_cli(*argv)
        assert proc.returncode == 0, f"argv={argv} stderr={proc.stderr!r}"
        assert proc.stderr == b""
        assert len(proc.stdout) > 0

    # `--help` after `--` is treated as a literal ORDER_ID (not intercepted as help)
    proc_after_dd = _run_cli(
        "get",
        "--from",
        str(FIXTURES_DIR / "order_details_standard.html"),
        "--",
        "--help",
    )
    assert proc_after_dd.returncode == 1
    assert proc_after_dd.stdout == b""
    assert "error [order_not_found]" in proc_after_dd.stderr.decode("utf-8")


# ---------------------------------------------------------------------------
# 4. Privacy Canary Redaction (HTML, Filenames, Env Vars, CLI Flags/Values)
# ---------------------------------------------------------------------------


def test_cli_warns_on_unrecognized_summary_deduction_without_leaking_label(tmp_path: Path) -> None:
    page = tmp_path / "order.html"
    page.write_text(
        """<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000062-0000062</span><span class="order-date">Ordered on January 5, 2026</span>
        <div id="od-subtotals" class="order-summary">
          <div class="summary-row"><span class="summary-label">Item(s) Subtotal:</span><span class="summary-value">$10.00</span></div>
          <div class="summary-row"><span class="summary-label">CANARY_LABEL Savings:</span><span class="summary-value">-$1.00</span></div>
          <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$9.00</span></div>
        </div>
        <div class="order-item"><a class="item-title" href="/dp/B000WRN001">Item</a><span class="unit-price">$10.00</span></div>
        </main></body></html>""",
        encoding="utf-8",
    )
    for args in (("list",), ("get", "111-0000062-0000062")):
        proc = _run_cli(*args, "--from", str(page))
        assert proc.returncode == 0, proc.stderr
        stderr = proc.stderr.decode("utf-8")
        assert stderr.startswith("warning [partial_adjustments]: 1 order(s)")
        assert stderr.count("\n") == 1
        assert "CANARY_LABEL" not in stderr + proc.stdout.decode("utf-8")
        assert "111-0000062-0000062" not in stderr
        assert _parse_jsonl_bytes(proc.stdout)[0]["data"]["adjustments"] == [
            {"type": "other", "amount": {"amount": "-1.00", "currency": "USD"}}
        ]


def _fee_page(path: Path, rows: list[tuple[str, str]]) -> Path:
    body = "".join(
        f'<div class="summary-row"><span class="summary-label">{label}</span>'
        f'<span class="summary-value">{amount}</span></div>'
        for label, amount in rows
    )
    path.write_text(
        f"""<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000065-0000065</span><span class="order-date">Ordered on January 5, 2026</span>
        <div id="od-subtotals" class="order-summary">{body}</div>
        <div class="order-item"><a class="item-title" href="/dp/B000WRN001">Item</a><span class="unit-price">$20.00</span></div>
        </main></body></html>""",
        encoding="utf-8",
    )
    return path


def test_cli_reports_fees_without_a_warning_or_their_labels(tmp_path: Path) -> None:
    page = _fee_page(
        tmp_path / "order.html",
        [
            ("Item(s) Subtotal:", "$20.00"),
            ("XX Bottle Deposit Fee", "$0.50"),
            ("Sweetened Beverage Surcharge (Local)", "$0.75"),
            ("Grand Total:", "$21.25"),
        ],
    )
    proc = _run_cli("list", "--from", str(page))
    assert (proc.returncode, proc.stderr) == (0, b"")
    assert _parse_jsonl_bytes(proc.stdout)[0]["data"]["adjustments"] == [
        {"type": "fee", "amount": {"amount": "0.50", "currency": "USD"}},
        {"type": "fee", "amount": {"amount": "0.75", "currency": "USD"}},
    ]
    stdout = proc.stdout.decode("utf-8").lower()
    assert not any(word in stdout for word in ("bottle", "deposit", "beverage", "surcharge"))


def test_cli_warns_on_unfamiliar_charge_without_leaking_label(tmp_path: Path) -> None:
    page = _fee_page(
        tmp_path / "order.html",
        [("Item(s) Subtotal:", "$20.00"), ("CANARY_LABEL charge", "$2.00"), ("Grand Total:", "$22.00")],
    )
    proc = _run_cli("list", "--from", str(page))
    assert proc.returncode == 0
    assert proc.stderr.startswith(b"warning [partial_adjustments]: 1 order(s)")
    assert b"CANARY_LABEL" not in proc.stderr + proc.stdout
    assert _parse_jsonl_bytes(proc.stdout)[0]["data"]["adjustments"] == [
        {"type": "other", "amount": {"amount": "2.00", "currency": "USD"}}
    ]


def test_cli_closed_stderr_does_not_fail_successful_warning_run(tmp_path: Path) -> None:
    page = tmp_path / "order.html"
    page.write_text(
        """<html><body><main id="orderDetails" class="order-details"><h1>Order Details</h1>
        <span class="order-id">111-0000063-0000063</span>
        <div id="od-subtotals" class="order-summary">
          <div class="summary-row"><span class="summary-label">Item(s) Subtotal:</span><span class="summary-value">$10.00</span></div>
          <div class="summary-row"><span class="summary-label">Grand Total:</span><span class="summary-value">$9.00</span></div>
        </div></main></body></html>""",
        encoding="utf-8",
    )
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "amazon_orders.cli", "get", "111-0000063-0000063", "--from", str(page)],
            stdout=subprocess.PIPE,
            stderr=write_fd,
            timeout=60,
        )
    finally:
        os.close(write_fd)
    assert proc.returncode == 0
    assert len(_parse_jsonl_bytes(proc.stdout)) == 1


def test_cli_privacy_canaries_never_leak_on_stdout_or_stderr(tmp_path: Path) -> None:
    # 1. HTML canaries on valid order details never leak to stdout or stderr
    html_canaries = [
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
        "4111-2222-3333-4444",
        "TBA-CANARY-TRACKING-707",
        "CANARY_HREF_QUERY_808",
        "CANARY_HREF_TOK_909",
    ]
    proc_priv = _run_cli(
        "get",
        "111-0000008-0000008",
        "--from",
        str(FIXTURES_DIR / "privacy_canaries_order_details.html"),
    )
    assert proc_priv.returncode == 0
    combined_priv = proc_priv.stdout.decode("utf-8") + proc_priv.stderr.decode("utf-8")
    for canary in html_canaries:
        assert canary not in combined_priv

    # 2. Layout drift HTML canaries never leak to stdout or stderr
    for args, canary in (
        (
            ["list", "--from", str(FIXTURES_DIR / "layout_drift_unrecognized.html")],
            "CANARY_DRIFT_SECRET_TOKEN_998877",
        ),
        (
            ["get", "111-0000088-0000088", "--from", str(FIXTURES_DIR / "layout_drift_broken_details.html")],
            "CANARY_BROKEN_DETAILS_SECRET_554433",
        ),
    ):
        proc = _run_cli(*args)
        assert proc.returncode == 1
        assert proc.stdout == b""
        stderr = proc.stderr.decode("utf-8")
        assert canary not in stderr
        assert "Traceback" not in stderr

    # 3. Canaries in filenames, directories, env vars, order IDs, date flags, unknown flags/commands
    canary_cases: list[tuple[list[str], dict[str, str] | None, str, int]] = [
        (
            ["list", "--from", str(tmp_path / "CANARY_PATH_111" / "CANARY_FILE_222.html")],
            None,
            "CANARY_PATH_111",
            1,
        ),
        (
            ["list", "--html-dir", str(tmp_path / "CANARY_HTML_DIR_333")],
            None,
            "CANARY_HTML_DIR_333",
            1,
        ),
        (
            ["list"],
            {"AMAZON_ORDERS_HTML_DIR": str(tmp_path / "CANARY_ENV_DIR_444")},
            "CANARY_ENV_DIR_444",
            1,
        ),
        (
            ["get", "CANARY_ORDER_ID_555", "--from", str(FIXTURES_DIR / "order_details_standard.html")],
            None,
            "CANARY_ORDER_ID_555",
            1,
        ),
        (
            ["list", "--since", "CANARY_DATE_666", "--from", str(FIXTURES_DIR / "order_details_standard.html")],
            None,
            "CANARY_DATE_666",
            2,
        ),
        (
            ["list", "--before", "CANARY_BEFORE_777", "--from", str(FIXTURES_DIR / "order_details_standard.html")],
            None,
            "CANARY_BEFORE_777",
            2,
        ),
        (
            ["--CANARY_UNKNOWN_FLAG_888"],
            None,
            "CANARY_UNKNOWN_FLAG_888",
            2,
        ),
        (
            ["CANARY_UNKNOWN_SUBCMD_999"],
            None,
            "CANARY_UNKNOWN_SUBCMD_999",
            2,
        ),
        (
            ["list", "--from", "-CANARY_HYPHEN_PATH_000.html"],
            None,
            "CANARY_HYPHEN_PATH_000",
            2,
        ),
    ]
    for argv, env, canary, expected_rc in canary_cases:
        proc = _run_cli(*argv, env=env)
        assert proc.returncode == expected_rc, f"argv={argv} rc={proc.returncode} stderr={proc.stderr!r}"
        assert proc.stdout == b""
        stderr = proc.stderr.decode("utf-8")
        assert canary not in stderr, f"Canary {canary} leaked in stderr: {stderr!r}"
        assert "Traceback" not in stderr


# ---------------------------------------------------------------------------
# 5. Packaging & Entry-Point Hygiene (Zero Node/npm, Zero SQLite)
# ---------------------------------------------------------------------------


def test_pyproject_script_entrypoint_and_zero_node_execution(tmp_path: Path) -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    scripts = pyproject["project"]["scripts"]
    assert scripts["amazon-orders"] == "amazon_orders.cli:main"

    # Unconditionally verify installed console scripts exist and execute with a real OS pipe
    bin_dir = Path(sys.executable).parent
    cli_bin = bin_dir / "amazon-orders"
    val_bin = bin_dir / "amazon-orders-validate"
    assert cli_bin.is_file(), f"expected installed script at {cli_bin}"
    assert val_bin.is_file(), f"expected installed script at {val_bin}"

    minimal_env = {"PATH": str(bin_dir)}
    p_prod = subprocess.Popen(
        [
            str(cli_bin),
            "list",
            "--from",
            str(FIXTURES_DIR / "order_details_standard.html"),
            str(FIXTURES_DIR / "related_transactions_multi_group.html"),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=minimal_env,
    )
    assert p_prod.stdout is not None
    p_cons = subprocess.Popen(
        [str(val_bin), "--stream", "-", "--expect-source", "amazon"],
        stdin=p_prod.stdout,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=minimal_env,
    )
    p_prod.stdout.close()
    cons_out, cons_err = p_cons.communicate()
    _, prod_err = p_prod.communicate()
    assert p_prod.returncode == 0, prod_err.decode("utf-8", errors="replace")
    assert prod_err == b""
    assert p_cons.returncode == 0, cons_err.decode("utf-8", errors="replace")
    summary = json.loads(cons_out.decode("utf-8"))
    assert summary["ok"] is True
    assert summary["records_validated"] == 2

    # Failing producer in a real OS pipe: producer exits 2, validator receives empty stream (rc 0),
    # and `set -o pipefail` propagates producer exit code 2.
    p_fail = subprocess.Popen(
        [
            str(cli_bin),
            "list",
            "--since",
            "bad-date",
            "--from",
            str(FIXTURES_DIR / "order_details_standard.html"),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=minimal_env,
    )
    assert p_fail.stdout is not None
    p_val_empty = subprocess.Popen(
        [str(val_bin), "--stream", "-", "--expect-source", "amazon"],
        stdin=p_fail.stdout,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=minimal_env,
    )
    p_fail.stdout.close()
    empty_out, _ = p_val_empty.communicate()
    _, fail_err = p_fail.communicate()
    assert p_fail.returncode == 2
    assert b"error [invalid_date]" in fail_err
    assert p_val_empty.returncode == 0
    assert json.loads(empty_out.decode("utf-8"))["records_validated"] == 0

    pipefail_proc = subprocess.run(
        [
            "bash",
            "-c",
            'set -o pipefail; "$1" list --since bad-date --from "$2" | "$3" --stream - --expect-source amazon',
            "_",
            str(cli_bin),
            str(FIXTURES_DIR / "order_details_standard.html"),
            str(val_bin),
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=_clean_env(),
        check=False,
    )
    assert pipefail_proc.returncode == 2


# ---------------------------------------------------------------------------
# 6. Round 1 Cross-Model Review Regressions
# ---------------------------------------------------------------------------


def test_r1_local_get_fails_on_drifted_sibling_and_matches_list_cross_order_tx(
    tmp_path: Path,
) -> None:
    # 1. Drifted file passed alongside a valid order fails `get` closed with zero stdout
    proc_drift = _run_cli(
        "get",
        "111-0000001-0000001",
        "--from",
        str(FIXTURES_DIR / "order_details_standard.html"),
        str(FIXTURES_DIR / "layout_drift_unrecognized.html"),
    )
    assert proc_drift.returncode == 1
    assert proc_drift.stdout == b""
    stderr_drift = proc_drift.stderr.decode("utf-8")
    assert stderr_drift.startswith("error [")
    assert "CANARY_DRIFT_SECRET_TOKEN_998877" not in stderr_drift

    # 2. Two transaction captures sharing an explicit transaction source_id where each
    #    capture references a different order must combine identically in `get` and `list`.
    tx_dir = tmp_path / "cross_tx"
    tx_dir.mkdir()
    shutil.copy2(FIXTURES_DIR / "order_details_shared_a.html", tx_dir / "a_order.html")
    shutil.copy2(FIXTURES_DIR / "order_details_shared_b.html", tx_dir / "b_order.html")
    tx_a = tx_dir / "c_tx_a.html"
    tx_b = tx_dir / "d_tx_b.html"
    tx_a.write_text(
        """<!DOCTYPE html><html><head><title>Your Payments - Transactions</title></head><body>
        <main class="transactions-container"><h1>Related Transactions</h1>
        <section data-status="pending"><h2>Pending</h2><table class="transactions"><tbody>
        <tr class="transaction-row" data-transaction-id="TX-SHARED-99">
          <td class="tx-date">March 11, 2026</td>
          <td class="tx-tender">Visa ending in 8222</td>
          <td class="tx-orders">Order #111-0000012-0000001</td>
          <td class="tx-amount">-$30.00</td>
        </tr></tbody></table></section></main></body></html>""",
        encoding="utf-8",
    )
    tx_b.write_text(
        """<!DOCTYPE html><html><head><title>Your Payments - Transactions</title></head><body>
        <main class="transactions-container"><h1>Related Transactions</h1>
        <section data-status="completed"><h2>Completed</h2><table class="transactions"><tbody>
        <tr class="transaction-row" data-transaction-id="TX-SHARED-99">
          <td class="tx-date">March 11, 2026</td>
          <td class="tx-tender">Visa ending in 8222</td>
          <td class="tx-orders">Order #111-0000012-0000002</td>
          <td class="tx-amount">-$30.00</td>
        </tr></tbody></table></section></main></body></html>""",
        encoding="utf-8",
    )
    # Give tx_b a newer mtime so completed status supersedes pending
    os.utime(tx_a, (1_773_200_000, 1_773_200_000))
    os.utime(tx_b, (1_773_300_000, 1_773_300_000))

    proc_list = _run_cli("list", "--html-dir", str(tx_dir))
    proc_get = _run_cli("get", "111-0000012-0000001", "--html-dir", str(tx_dir))
    assert proc_list.returncode == 0
    assert proc_get.returncode == 0
    list_charge = next(r for r in _parse_jsonl_bytes(proc_list.stdout) if r["kind"] == "charge")
    get_charge = next(r for r in _parse_jsonl_bytes(proc_get.stdout) if r["kind"] == "charge")
    assert get_charge == list_charge
    assert get_charge["data"]["status"] == "completed"
    assert sorted(ol["order_id"] for ol in get_charge["data"]["links"]["orders"]) == [
        "111-0000012-0000001",
        "111-0000012-0000002",
    ]


def test_r1_xml_prolog_warnings_never_leak_to_stderr(tmp_path: Path) -> None:
    xml_file = tmp_path / "xml_drift.html"
    xml_file.write_text('<?xml version="1.0"?><root>CANARY_XML_SECRET_42</root>', encoding="utf-8")

    proc = _run_cli("list", "--from", str(xml_file))
    assert proc.returncode == 1
    assert proc.stdout == b""
    stderr_text = proc.stderr.decode("utf-8")
    lines = stderr_text.splitlines()
    assert len(lines) == 1, f"expected single redacted error line, got: {stderr_text!r}"
    assert lines[0].startswith("error [unrecognized_layout]: ")
    for forbidden in (
        "XMLParsedAsHTMLWarning",
        "BeautifulSoup",
        "detectors.py",
        "CANARY_XML_SECRET_42",
        str(REPO_ROOT),
    ):
        assert forbidden not in stderr_text

    # Valid XHTML with XML prolog also emits clean stdout and empty stderr
    xhtml_file = tmp_path / "valid_xhtml.html"
    xhtml_file.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        + (FIXTURES_DIR / "order_details_digital.html").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    proc_ok = _run_cli("list", "--from", str(xhtml_file))
    assert proc_ok.returncode == 0
    assert proc_ok.stderr == b""
    assert [r["id"] for r in _parse_jsonl_bytes(proc_ok.stdout)] == ["D01-0000005-0000004"]


def test_r1_directories_only_enforced_at_open_time_against_dir_to_file_swap(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    with pytest.raises(PageSourceError) as cfg_exc:
        LocalHtmlSource(tmp_path, directories_only="yes")  # type: ignore[arg-type]
    assert cfg_exc.value.code == "invalid_config"

    target = tmp_path / "mutable_input"
    target.mkdir()
    src = LocalHtmlSource(target, directories_only=True, observed_at=OBS_T1)

    # 1. Swap the directory to a regular .html file before fetch_pages()
    target.rmdir()
    shutil.copy2(FIXTURES_DIR / "order_details_standard.html", target)

    with pytest.raises(PageSourceError) as exc_info:
        src.fetch_pages()
    assert exc_info.value.code == "not_directory"

    # 2. Simulate the exact lstat -> os.open race window: lstat reports a directory,
    #    then kernel O_DIRECTORY open encounters the regular file and fails with ENOTDIR.
    import amazon_orders.sources as sources_mod

    dir_stat = os.lstat(tmp_path)
    monkeypatch.setattr(sources_mod, "_lstat_safe", lambda _p, *, source_label: dir_stat)
    open_dir_raised: list[str] = []
    real_open_dir_fd = sources_mod._open_dir_fd

    def _spy_open_dir_fd(*args: Any, **kwargs: Any) -> int:
        try:
            return real_open_dir_fd(*args, **kwargs)
        except PageSourceError as exc:
            open_dir_raised.append(exc.code)
            raise

    monkeypatch.setattr(sources_mod, "_open_dir_fd", _spy_open_dir_fd)
    with pytest.raises(PageSourceError) as race_exc:
        src.fetch_pages()
    assert race_exc.value.code == "not_directory"
    assert open_dir_raised == ["not_directory"]


def test_r2_nonblocking_stdout_and_short_writes_handled_cleanly(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    # 1. Partial writes on stdout.buffer loop until the full payload is written
    import amazon_orders.cli as cli_mod

    written_chunks: list[bytes] = []

    class _ShortWriteBuffer:
        def write(self, data: memoryview | bytes) -> int:
            chunk = bytes(data[:17])
            written_chunks.append(chunk)
            return len(chunk)

        def flush(self) -> None:
            return None

    class _FakeStdout:
        buffer = _ShortWriteBuffer()

    records = list_snapshots(
        LocalHtmlSource(FIXTURES_DIR / "order_details_digital.html", observed_at=OBS_T1)
    )
    expected_bytes = serialize_jsonl(records).encode("utf-8")
    monkeypatch.setattr(cli_mod.sys, "stdout", _FakeStdout())
    cli_mod._write_stdout_jsonl(records)
    assert b"".join(written_chunks) == expected_bytes
    assert len(written_chunks) > 1

    # 2. Full non-blocking stdout pipe fails cleanly with exit 1 (both buffered & unbuffered),
    #    never silently exiting 0 or failing with exit 120 on interpreter shutdown.
    if hasattr(os, "set_blocking"):
        for buffered in (False, True):
            r_fd, w_fd = os.pipe()
            try:
                os.set_blocking(w_fd, False)
                # Fill pipe buffer completely so the next write returns EAGAIN / None
                block = b"x" * 4096
                while True:
                    try:
                        os.write(w_fd, block)
                    except BlockingIOError:
                        break

                run_env = _clean_env()
                if buffered:
                    run_env.pop("PYTHONUNBUFFERED", None)
                else:
                    run_env["PYTHONUNBUFFERED"] = "1"

                proc = subprocess.run(
                    _cli_cmd()
                    + [
                        "list",
                        "--from",
                        str(FIXTURES_DIR / "order_details_standard.html"),
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=w_fd,
                    stderr=subprocess.PIPE,
                    env=run_env,
                    check=False,
                )
                assert proc.returncode == 1, f"buffered={buffered} rc={proc.returncode} err={proc.stderr!r}"
                stderr_text = proc.stderr.decode("utf-8")
                assert stderr_text == "error [io_error]: Unable to write complete output to stdout.\n"
            finally:
                os.close(r_fd)
                os.close(w_fd)


def test_r1_broken_pipe_and_keyboard_interrupt_hygiene(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    # 1. Broken pipe exits 1 with clean empty stderr (no BrokenPipeError / Exception ignored)
    capture_dir = _populate_full_capture_dir(tmp_path / "captures")
    proc = subprocess.Popen(
        _cli_cmd() + ["list", "--html-dir", str(capture_dir)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_clean_env(),
    )
    assert proc.stdout is not None
    # Close downstream read end immediately to trigger BrokenPipeError on write
    proc.stdout.close()
    _, err = proc.communicate()
    assert proc.returncode == 1
    assert err == b""

    # 2. KeyboardInterrupt redirects stdout to /dev/null and exits 130 cleanly without traceback
    import amazon_orders.cli as cli_mod

    redirected: list[bool] = []
    monkeypatch.setattr(cli_mod, "_redirect_stdout_to_devnull", lambda: redirected.append(True))
    monkeypatch.setattr(cli_mod, "app", lambda _argv: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(SystemExit) as exit_info:
        cli_mod.main(["list", "--from", "dummy.html"])
    assert exit_info.value.code == 130
    assert redirected == [True]

    # 3. Subprocess SIGINT while stdout is blocked on a full pipe exits 130 (not 120) with empty stderr
    import signal
    import time

    r_fd, w_fd = os.pipe()
    try:
        os.set_blocking(w_fd, False)
        while True:
            try:
                os.write(w_fd, b"x" * 4096)
            except BlockingIOError:
                break
        os.set_blocking(w_fd, True)

        run_env = _clean_env()
        run_env.pop("PYTHONUNBUFFERED", None)
        proc_sig = subprocess.Popen(
            _cli_cmd() + ["list", "--html-dir", str(capture_dir)],
            stdin=subprocess.DEVNULL,
            stdout=w_fd,
            stderr=subprocess.PIPE,
            env=run_env,
        )
        os.close(w_fd)
        w_fd = -1
        # Wait briefly for child to block writing to the full pipe, then send SIGINT and close reader
        time.sleep(0.4)
        proc_sig.send_signal(signal.SIGINT)
        os.close(r_fd)
        r_fd = -1
        _, sig_err = proc_sig.communicate(timeout=5)
        assert proc_sig.returncode == 130, f"rc={proc_sig.returncode} err={sig_err!r}"
        assert sig_err == b""
    finally:
        if r_fd >= 0:
            os.close(r_fd)
        if w_fd >= 0:
            os.close(w_fd)


def test_cli_max_pages_flag_validation_and_forwarding() -> None:
    import amazon_orders.cli as cli_mod

    for bad_argv in (
        ["list", "--source", "browser", "--max-pages", "0"],
        ["list", "--source", "browser", "--max-pages", "-3"],
        ["list", "--source", "browser", "--max-pages", "abc"],
        ["list", "--source", "browser", "--max-pages", "1.6"],
        ["list", "--source", "browser", "--max-pages", "0.9"],
        ["list", "--source", "browser", "--max-pages", "5.0e1"],
        ["list", "--source", "browser", "--max-pages", "201"],
        ["list", "--source", "browser", "--max-pages", "10001"],
        ["list", "--from", "dummy.html", "--max-pages", "50"],
        ["list", "--source", "local", "--max-pages", "50"],
        ["list", "--max-pages", "50"],
        ["get", "111-0000001-0000001", "--source", "browser", "--max-pages", "0"],
        ["get", "111-0000001-0000001", "--source", "browser", "--max-pages", "2.3"],
        ["get", "111-0000001-0000001", "--source", "browser", "--max-pages", "201"],
    ):
        proc = _run_cli(*bad_argv)
        assert proc.returncode == 2, f"argv={bad_argv} rc={proc.returncode} err={proc.stderr!r}"
        assert proc.stdout == b""

    fetcher = cli_mod._validate_and_resolve_source(source="browser", max_pages="42")
    assert isinstance(fetcher, cli_mod.BrowserPageFetcher)
    assert fetcher._max_pages == 42
    fetcher.close()

    fetcher_cap = cli_mod._validate_and_resolve_source(source="browser", max_pages="200")
    assert isinstance(fetcher_cap, cli_mod.BrowserPageFetcher)
    assert fetcher_cap._max_pages == 200
    fetcher_cap.close()


def test_cli_delay_flag_validation_and_forwarding() -> None:
    import amazon_orders.cli as cli_mod

    for bad_argv in (
        ["list", "--source", "browser", "--delay", "0"],
        ["list", "--source", "browser", "--delay", "4"],
        ["list", "--source", "browser", "--delay", "4.99"],
        ["list", "--source", "browser", "--delay", "-5"],
        ["list", "--source", "browser", "--delay", "+5"],
        ["list", "--source", "browser", "--delay", "abc"],
        ["list", "--source", "browser", "--delay", "1e2"],
        ["list", "--source", "browser", "--delay", "nan"],
        ["list", "--source", "browser", "--delay", "inf"],
        ["list", "--source", "browser", "--delay", "3601"],
        ["list", "--from", "dummy.html", "--delay", "5"],
        ["list", "--source", "local", "--delay", "5"],
        ["list", "--delay", "5"],
        ["get", "111-0000001-0000001", "--source", "browser", "--delay", "4.9"],
        ["get", "111-0000001-0000001", "--source", "browser", "--no-cooldown"],
    ):
        proc = _run_cli(*bad_argv)
        assert proc.returncode == 2, f"argv={bad_argv} rc={proc.returncode} err={proc.stderr!r}"
        assert proc.stdout == b""

    fetcher_default = cli_mod._validate_and_resolve_source(source="browser")
    assert isinstance(fetcher_default, cli_mod.BrowserPageFetcher)
    assert fetcher_default._max_pages == 60
    assert fetcher_default._page_delay_seconds == 5.0
    fetcher_default.close()

    fetcher_custom = cli_mod._validate_and_resolve_source(source="browser", delay="12.5")
    assert isinstance(fetcher_custom, cli_mod.BrowserPageFetcher)
    assert fetcher_custom._page_delay_seconds == 12.5
    fetcher_custom.close()
