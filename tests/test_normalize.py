"""Unit, boundary, privacy, merge, continuity, and sequencing tests for amazon_orders.normalize."""

from __future__ import annotations

import datetime as dt
from decimal import Decimal
import json
import subprocess
import sys
import traceback
from types import MappingProxyType

import pytest

from amazon_orders.contract import (
    ContractError,
    canonical_json,
    create_contract_validator,
    parse_json_lines_strict,
    parse_json_strict,
)
from amazon_orders.fixtures import load_fixture_suite
from amazon_orders.normalize import (
    AllowedExtensions,
    AmazonExtension,
    ChargeLink,
    DeliveryGroup,
    DeliveryGroupLineRef,
    DeliveryGroupLink,
    EmptyStoreInitObservation,
    EntityRestorationObservation,
    EntityRetractionObservation,
    LineLink,
    LinkCorrectionObservation,
    Merchant,
    MoneyAdjustment,
    MoneyMagnitude,
    NormalizationEngine,
    NormalizationError,
    NormalizedChange,
    ObservedOrderInput,
    ObservedOrderLineInput,
    ObservedPaymentSummaryInput,
    ObservedTransactionInput,
    ObservedTransactionLinksInput,
    OrderAdjustment,
    OrderLinkInput,
    OrderSnapshotObservation,
    OrderTotal,
    PaymentEventsObservation,
    PlannedTender,
    ProductId,
    ReturnStatusObservation,
    SignedMoneyInput,
    SparseSummaryObservation,
    StreamSequencer,
    TenderHint,
    format_exact_decimal,
    format_redacted_pointer,
    parse_observation,
    redact_contract_errors,
)


def _base_meta(
    obs_id: str,
    *,
    source: str = "amazon",
    store_id: str = "test-store",
    view: str = "order_details",
    scope: str = "o1",
    observed_at: str = "2026-01-10T12:00:00Z",
    event_date: str | None = "2026-01-10",
    parser_version: str = "manual-v1",
    replay_id: str = "replay-1",
    completeness: str = "complete",
) -> dict[str, object]:
    return {
        "observation_id": obs_id,
        "source": source,
        "store_id": store_id,
        "view": view,
        "scope": scope,
        "observed_at": observed_at,
        "event_date": event_date,
        "parser_version": parser_version,
        "replay_id": replay_id,
        "completeness": completeness,
    }


def test_normalize_callable_in_python_without_cyclopts_or_sqlite() -> None:
    """Normalization boundary must not import Cyclopts or open/import SQLite."""
    code = """
import sys
from decimal import Decimal
from amazon_orders.normalize import (
    NormalizationEngine,
    OrderSnapshotObservation,
    ObservedOrderInput,
    ObservedOrderLineInput,
    MoneyMagnitude,
    OrderTotal,
    StreamSequencer,
)
engine = NormalizationEngine()
obs = OrderSnapshotObservation(
    observation_id="obs-iso-1",
    source="amazon",
    store_id="iso-store",
    view="order_details",
    scope="o1",
    observed_at="2026-01-01T00:00:00Z",
    event_date="2026-01-01",
    parser_version="manual-v1",
    replay_id="cap-iso-1",
    completeness="complete",
    orders=(
        ObservedOrderInput(
            local_id="o1",
            source_id="111-1111111-1111111",
            placed="2026-01-01",
            status="placed",
            currency="USD",
            lines=(
                ObservedOrderLineInput(
                    id="l1",
                    title="Notebook",
                    quantity=1,
                    unit_price=MoneyMagnitude(amount=Decimal("9.99"), currency="USD"),
                ),
            ),
            totals=(
                OrderTotal(
                    label="Grand Total",
                    value=MoneyMagnitude(amount=Decimal("9.99"), currency="USD"),
                    scope="order",
                    basis="before_tenders",
                ),
            ),
        ),
    ),
)
out = engine.ingest(obs)
assert out.effect == "emit"
seq = StreamSequencer()
batch = seq.sequence("amazon", "iso-store", out.changes)
assert len(batch.records) == 1
assert "cyclopts" not in sys.modules, "cyclopts was unexpectedly imported"
assert "sqlite3" not in sys.modules, "sqlite3 was unexpectedly imported"
"""
    proc = subprocess.run(
        [sys.executable, "-c", code],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"Isolation check failed: {proc.stderr}"


def test_allowlist_rejects_disallowed_fields_and_privacy_canaries_never_leak() -> None:
    """Every Case 08 privacy canary is stripped/rejected with strictly redacted diagnostics."""
    suite = load_fixture_suite()
    case08 = suite.get_case("08-privacy")
    canaries = case08.definition["privacy_canaries"]["forbidden_substrings"]
    raw_samples = case08.definition["privacy_canaries"]["raw_capture_samples"]

    engine = NormalizationEngine()

    hostile_inputs: list[object] = [
        # 1. Disallowed extra top-level field carrying raw capture samples
        {
            **_base_meta("obs-bad-extra", store_id="fix-08"),
            "kind": "order_snapshot",
            "orders": [
                {
                    "local_id": "o1",
                    "status": "shipped",
                    "currency": "USD",
                }
            ],
            "raw_html": raw_samples[0]["raw_text"],
            "session_headers": raw_samples[1]["raw_text"],
            "shipping_address": canaries[0],
        },
        # 2. Disallowed field whose KEY ITSELF is a privacy canary
        {
            **_base_meta("obs-bad-key", store_id="fix-08"),
            "kind": "order_snapshot",
            "orders": [
                {
                    "local_id": "o1",
                    "status": "shipped",
                    "currency": "USD",
                    canaries[3]: "x",
                    canaries[5]: "y",
                }
            ],
        },
        # 3. Malformed amount string carrying full PAN and cookie canary
        {
            **_base_meta("obs-bad-amount", store_id="fix-08"),
            "kind": "order_snapshot",
            "orders": [
                {
                    "local_id": "o1",
                    "status": "shipped",
                    "currency": "USD",
                    "totals": [
                        {
                            "label": "Grand Total",
                            "value": {
                                "amount": f"{canaries[2]} {canaries[5]}",
                                "currency": "USD",
                            },
                            "scope": "order",
                            "basis": "before_tenders",
                        }
                    ],
                }
            ],
        },
        # 4. Full card PAN passed in last4
        {
            **_base_meta("obs-bad-pan", store_id="fix-08"),
            "kind": "order_snapshot",
            "orders": [
                {
                    "local_id": "o1",
                    "status": "shipped",
                    "currency": "USD",
                    "planned_tenders": [
                        {
                            "id": "pt1",
                            "type": "card",
                            "network": "Visa",
                            "last4": canaries[1],
                            "amount": None,
                        }
                    ],
                }
            ],
        },
        # 5. Disallowed extension carrying address + PAN + session + raw HTML
        {
            **_base_meta("obs-bad-ext", store_id="fix-08"),
            "kind": "order_snapshot",
            "orders": [
                {
                    "local_id": "o1",
                    "status": "shipped",
                    "currency": "USD",
                    "extensions": {
                        "amazon": {"subscribe_and_save": False, "raw_blob": raw_samples[0]["raw_text"]},
                        canaries[4]: {"secret": canaries[0]},
                    },
                }
            ],
        },
        # 6. Raw JSON with duplicate key containing canary
        f'{{"{canaries[4]}": 1, "{canaries[4]}": 2}}',
        # 7. Malformed JSON syntax containing raw HTML & address
        f'{{"broken": "{canaries[0]} {canaries[6]}"',
        # 8. Invalid source namespace containing canary
        {
            **_base_meta("obs-bad-src", source=canaries[3], store_id="fix-08"),
            "kind": "empty_store_init",
        },
    ]

    for payload in hostile_inputs:
        with pytest.raises(NormalizationError) as exc_info:
            engine.ingest(payload)  # type: ignore[arg-type]
        err = exc_info.value
        assert err.issues, "Expected non-empty redacted DiagnosticIssue tuple"
        rendered_blobs = [str(err)] + [
            f"{issue.code} {issue.path} {issue.message}" for issue in err.issues
        ]
        for blob in rendered_blobs:
            low = blob.lower()
            compact = "".join(ch for ch in blob if ch not in " -")
            for canary in canaries:
                assert canary.lower() not in low, f"Canary leaked in diagnostic: {blob!r}"
                if canary.isdigit() and len(canary) >= 12:
                    assert canary not in compact, f"Compact PAN leaked in diagnostic: {blob!r}"

    # Engine must remain completely untouched after rejected inputs.
    assert engine.registered_stores() == ()


def test_exact_decimal_preservation_and_malformed_money_rejection() -> None:
    """Preserve exact Decimal scale through JSONL serialization and reject floats/bad money."""
    assert format_exact_decimal(Decimal("12.00")) == "12.00"
    assert format_exact_decimal(Decimal("0.00")) == "0.00"
    assert format_exact_decimal(Decimal("-43.20")) == "-43.20"
    assert format_exact_decimal(Decimal("0.000125")) == "0.000125"
    assert format_exact_decimal(Decimal("1234567890123456.7890")) == "1234567890123456.7890"

    engine = NormalizationEngine()
    obs = OrderSnapshotObservation(
        **_base_meta("obs-dec-1", store_id="dec-store"),
        orders=(
            ObservedOrderInput(
                local_id="o1",
                source_id="DEC-1",
                placed=dt.date(2026, 1, 10),
                status="ordered",
                currency="USD",
                lines=(
                    ObservedOrderLineInput(
                        id="l1",
                        title="Precision Widget",
                        quantity=2,
                        unit_price=MoneyMagnitude(amount=Decimal("0.000125"), currency="USD"),
                        extended_price=MoneyMagnitude(amount=Decimal("0.000250"), currency="USD"),
                    ),
                ),
                adjustments=(
                    OrderAdjustment(
                        type="rounding_adjustment",
                        amount=MoneyAdjustment(amount=Decimal("0.0000"), currency="USD"),
                    ),
                ),
                totals=(
                    OrderTotal(
                        label="Grand Total",
                        value=MoneyMagnitude(amount=Decimal("1234567890123456.7890"), currency="USD"),
                        scope="order",
                        basis="before_tenders",
                    ),
                ),
            ),
        ),
    )
    out = engine.ingest(obs)
    seq = StreamSequencer()
    batch = seq.sequence("amazon", "dec-store", out.changes)
    line = batch.records[0].to_jsonl_line()
    assert '"0.000125"' in line
    assert '"0.000250"' in line
    assert '"0.0000"' in line
    assert '"1234567890123456.7890"' in line

    validator = create_contract_validator()
    res = validator.validate_stream(
        batch.jsonl_bytes,
        stream_info=batch.stream_info.to_json_bytes(),
        expect_source="amazon",
        expect_store_id="dec-store",
    )
    assert res.ok, f"Emitted decimal record failed contract validation: {res.errors}"

    # Reject bad money forms in both Python dicts and raw JSON strings (including JSON float 18.0!).
    bad_amounts: list[object] = [
        "$18.00",
        "-0.00",
        "-0",
        "+18.00",
        "1e2",
        "01.00",
        "18.",
        ".50",
        18.0,
        18,
        True,
        Decimal("-0.00"),
        Decimal("NaN"),
        Decimal("Infinity"),
    ]
    for bad in bad_amounts:
        raw_dict = {
            **_base_meta("obs-bad-money", store_id="dec-store"),
            "kind": "order_snapshot",
            "orders": [
                {
                    "local_id": "o2",
                    "status": "placed",
                    "currency": "USD",
                    "totals": [
                        {
                            "label": "Grand Total",
                            "value": {"amount": bad, "currency": "USD"},
                            "scope": "order",
                            "basis": "before_tenders",
                        }
                    ],
                }
            ],
        }
        with pytest.raises(NormalizationError) as exc_info:
            engine.ingest(raw_dict)
        assert any(issue.code == "invalid_decimal" for issue in exc_info.value.issues)

    # Raw JSON float 18.0 must also be rejected (not coerced to Decimal by strict JSON parser).
    raw_json_float = json.dumps(
        {
            **_base_meta("obs-bad-json-float", store_id="dec-store"),
            "kind": "order_snapshot",
            "orders": [
                {
                    "local_id": "o2",
                    "status": "placed",
                    "currency": "USD",
                    "totals": [
                        {
                            "label": "Grand Total",
                            "value": {"amount": 18.0, "currency": "USD"},
                            "scope": "order",
                            "basis": "before_tenders",
                        }
                    ],
                }
            ],
        }
    )
    with pytest.raises(NormalizationError) as exc_info:
        engine.ingest(raw_json_float)
    assert any(issue.code == "invalid_decimal" for issue in exc_info.value.issues)

    # Reject invalid currency, negative zero adjustment, zero debit/credit, wrong sign tx_kind.
    with pytest.raises(NormalizationError):
        parse_observation(
            {
                **_base_meta("obs-bad-ccy"),
                "kind": "order_snapshot",
                "orders": [{"local_id": "o1", "status": "placed", "currency": "ZZZ"}],
            }
        )
    with pytest.raises(NormalizationError):
        parse_observation(
            {
                **_base_meta("obs-bad-sign"),
                "kind": "payment_events",
                "transactions": [
                    {
                        "tx_kind": "charge",
                        "status": "completed",
                        "amount": {"amount": "10.00", "currency": "USD"},
                    }
                ],
            }
        )
    with pytest.raises(NormalizationError):
        parse_observation(
            {
                **_base_meta("obs-zero-tx"),
                "kind": "payment_events",
                "transactions": [
                    {
                        "status": "completed",
                        "amount": {"amount": "0.00", "currency": "USD"},
                    }
                ],
            }
        )


def test_deterministic_merging_commutativity_and_noop_replay() -> None:
    """Earlier complete invoice + later sparse summary converge identically regardless of arrival order."""
    invoice = OrderSnapshotObservation(
        **_base_meta(
            "obs-invoice",
            view="printable_invoice",
            observed_at="2026-02-01T10:00:00Z",
            event_date="2026-02-01",
            replay_id="cap-invoice-1",
            completeness="complete",
        ),
        orders=(
            ObservedOrderInput(
                local_id="o1",
                source_id="111-1000001-1000001",
                placed="2026-02-01",
                status="placed",
                currency="USD",
                merchant=Merchant(name="Example Marketplace"),
                lines=(
                    ObservedOrderLineInput(
                        id="l1",
                        title="Desk Lamp",
                        quantity=1,
                        unit_price=MoneyMagnitude(amount=Decimal("20.00"), currency="USD"),
                        product_ids=(ProductId(namespace="amazon.asin", value="B000TEST01"),),
                    ),
                ),
                adjustments=(
                    OrderAdjustment(
                        type="tax",
                        amount=MoneyAdjustment(amount=Decimal("1.60"), currency="USD"),
                    ),
                ),
                planned_tenders=(
                    PlannedTender(id="pt1", type="card", network="Visa", last4="1234", amount=None),
                ),
                totals=(
                    OrderTotal(
                        label="Grand Total",
                        value=MoneyMagnitude(amount=Decimal("21.60"), currency="USD"),
                        scope="order",
                        basis="before_tenders",
                    ),
                ),
                adjustments_coverage="complete",
                totals_coverage="complete",
                planned_tenders_coverage="partial",
            ),
        ),
    )

    later_sparse_summary = SparseSummaryObservation(
        **_base_meta(
            "obs-summary-later",
            view="order_history",
            observed_at="2026-02-03T12:00:00Z",
            event_date=None,
            replay_id="cap-summary-1",
            completeness="partial",
        ),
        order=ObservedOrderInput(
            source_id="111-1000001-1000001",
            status="delivered",
            currency="USD",
            totals=(
                OrderTotal(
                    label="Total",
                    value=MoneyMagnitude(amount=Decimal("21.60"), currency="USD"),
                    scope="order",
                    basis="unknown",
                ),
            ),
        ),
    )

    # Order A: invoice first, then later sparse summary
    eng_a = NormalizationEngine()
    res_a1 = eng_a.ingest(invoice)
    res_a2 = eng_a.ingest(later_sparse_summary)
    assert res_a1.effect == "emit" and res_a1.changes[0].record.rev == 1
    assert res_a2.effect == "emit" and res_a2.changes[0].record.rev == 2

    # Order B: later sparse summary first, then earlier complete invoice
    eng_b = NormalizationEngine()
    res_b1 = eng_b.ingest(later_sparse_summary)
    res_b2 = eng_b.ingest(invoice)
    assert res_b1.effect == "emit" and res_b1.changes[0].record.rev == 1
    assert res_b2.effect == "emit" and res_b2.changes[0].record.rev == 2

    snap_a = eng_a.current_snapshot("amazon", "test-store", "order", "o1")
    snap_b = eng_b.current_snapshot("amazon", "test-store", "order", "o1")
    assert snap_a is not None and snap_b is not None
    # Both arrival orders converge to identical status ("delivered") AND complete invoice sections!
    assert snap_a.data == snap_b.data
    assert snap_a.data.status == "delivered"  # type: ignore[union-attr]
    assert snap_a.data.lines is not None and len(snap_a.data.lines) == 1  # type: ignore[union-attr]
    assert snap_a.data.adjustments is not None and len(snap_a.data.adjustments) == 1  # type: ignore[union-attr]
    assert snap_a.data.totals[0].basis == "before_tenders"  # type: ignore[union-attr,index]

    # Reparsing the Feb 1 invoice capture with a new parser_version preserves Feb 3's 'delivered'
    # status and produces NO new revision.
    reparse_unchanged = invoice.model_copy(
        update={
            "observation_id": "obs-invoice-reparse",
            "parser_version": "manual-v2",
        }
    )
    res_noop = eng_a.ingest(reparse_unchanged)
    assert res_noop.effect == "noop"
    assert res_noop.changes == ()
    assert eng_a.current_snapshot("amazon", "test-store", "order", "o1").rev == 2  # type: ignore[union-attr]

    # A later observation at Feb 5 carrying the same 'delivered' status and unchanged sections is also a no-op.
    later_same_obs = invoice.model_copy(
        update={
            "observation_id": "obs-invoice-later-same",
            "observed_at": "2026-02-05T12:00:00Z",
            "replay_id": "cap-invoice-2",
            "orders": (invoice.orders[0].model_copy(update={"status": "delivered"}),),
        }
    )
    res_later_noop = eng_a.ingest(later_same_obs)
    assert res_later_noop.effect == "noop"
    assert res_later_noop.changes == ()
    assert eng_a.current_snapshot("amazon", "test-store", "order", "o1").rev == 2  # type: ignore[union-attr]

    # Stale summary (earlier than delivered) produces NO new rev and does NOT regress status.
    stale_summary = later_sparse_summary.model_copy(
        update={
            "observation_id": "obs-stale",
            "observed_at": "2026-02-02T09:00:00Z",
            "replay_id": "cap-stale",
            "order": ObservedOrderInput(
                source_id="111-1000001-1000001",
                status="shipped",
            ),
        }
    )
    res_stale = eng_a.ingest(stale_summary)
    assert res_stale.effect == "noop"
    assert eng_a.current_snapshot("amazon", "test-store", "order", "o1").data.status == "delivered"  # type: ignore[union-attr]


def test_repeated_lines_identical_debits_and_ambiguous_continuity_review() -> None:
    """Preserve repeated lines & twin debits in one capture; hold ambiguous cross-capture rows for review."""
    engine = NormalizationEngine()

    # 1. Capture with two identical un-keyed lines (same ASIN, title, qty, price) -> both preserved!
    order_cap_1 = OrderSnapshotObservation(
        **_base_meta("obs-ord-1", replay_id="cap-ord-1"),
        orders=(
            ObservedOrderInput(
                local_id="o1",
                source_id="111-2000001-2000001",
                placed="2026-02-01",
                status="shipped",
                currency="USD",
                lines=(
                    ObservedOrderLineInput(
                        title="AA Battery Pack",
                        quantity=1,
                        unit_price=MoneyMagnitude(amount=Decimal("10.00"), currency="USD"),
                        product_ids=(ProductId(namespace="amazon.asin", value="B000TWIN01"),),
                    ),
                    ObservedOrderLineInput(
                        title="AA Battery Pack",
                        quantity=1,
                        unit_price=MoneyMagnitude(amount=Decimal("10.00"), currency="USD"),
                        product_ids=(ProductId(namespace="amazon.asin", value="B000TWIN01"),),
                    ),
                ),
            ),
        ),
    )
    out1 = engine.ingest(order_cap_1)
    assert out1.effect == "emit"
    order_lines = out1.changes[0].record.data.lines  # type: ignore[union-attr]
    assert order_lines is not None and len(order_lines) == 2
    assert order_lines[0].id == "l1" and order_lines[1].id == "l2"

    # Replaying the SAME capture (replay_id="cap-ord-1") is a clean no-op.
    out1_replay = engine.ingest(
        order_cap_1.model_copy(
            update={"observation_id": "obs-ord-1-replay", "observed_at": "2026-02-02T00:00:00Z"}
        )
    )
    assert out1_replay.effect == "noop"

    # A DIFFERENT capture with un-keyed lines must NOT match by ASIN or position; held for review!
    order_cap_2 = order_cap_1.model_copy(
        update={
            "observation_id": "obs-ord-2-ambig",
            "observed_at": "2026-02-02T12:00:00Z",
            "replay_id": "cap-ord-2",
        }
    )
    out_line_ambig = engine.ingest(order_cap_2)
    assert out_line_ambig.effect == "unresolved"
    assert out_line_ambig.changes == ()
    assert len(out_line_ambig.unresolved) == 1
    assert out_line_ambig.unresolved[0].reason == "ambiguous_line_continuity"
    assert out_line_ambig.unresolved[0].section == "lines"

    # 2. Single capture with two identical same-day debits (no source_id, no local_id) -> c1 & c2!
    twins_cap_1 = PaymentEventsObservation(
        **_base_meta(
            "obs-twins-1",
            view="related_transactions",
            observed_at="2026-02-02T18:00:00Z",
            event_date="2026-02-02",
            replay_id="cap-twin-1",
        ),
        transactions=(
            ObservedTransactionInput(
                capture_row_index=0,
                status="completed",
                date="2026-02-02",
                amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD"),
                tender=TenderHint(type="card", network="Visa", last4="4444"),
                links=ObservedTransactionLinksInput(
                    orders=(
                        OrderLinkInput(
                            order_source_id="111-2000001-2000001",
                            state="confirmed",
                            basis="related_transactions",
                        ),
                    )
                ),
            ),
            ObservedTransactionInput(
                capture_row_index=1,
                status="completed",
                date="2026-02-02",
                amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD"),
                tender=TenderHint(type="card", network="Visa", last4="4444"),
                links=ObservedTransactionLinksInput(
                    orders=(
                        OrderLinkInput(
                            order_source_id="111-2000001-2000001",
                            state="confirmed",
                            basis="related_transactions",
                        ),
                    )
                ),
            ),
        ),
    )
    out_twins = engine.ingest(twins_cap_1)
    assert out_twins.effect == "emit"
    assert [ch.record.id for ch in out_twins.changes] == ["c1", "c2"]
    assert all(ch.record.source_id is None for ch in out_twins.changes)

    # Reparsing the SAME capture (cap-twin-1) is a clean no-op (neither collapses nor duplicates).
    out_reparse = engine.ingest(
        twins_cap_1.model_copy(
            update={
                "observation_id": "obs-twins-reparse",
                "observed_at": "2026-02-03T09:00:00Z",
                "parser_version": "html-v2",
            }
        )
    )
    assert out_reparse.effect == "noop"
    assert out_reparse.changes == ()

    # A DIFFERENT capture (cap-twin-2) with un-keyed debit matching amount/date/last4/order:
    # MUST NOT merge by amount/date/suffix/position and MUST NOT emit speculative c3!
    twins_cap_2 = twins_cap_1.model_copy(
        update={
            "observation_id": "obs-twins-cap2",
            "observed_at": "2026-02-04T09:00:00Z",
            "replay_id": "cap-twin-2",
            "transactions": (twins_cap_1.transactions[0],),
        }
    )
    out_ambig = engine.ingest(twins_cap_2)
    assert out_ambig.effect == "unresolved"
    assert out_ambig.changes == ()
    assert len(out_ambig.unresolved) == 1
    assert out_ambig.unresolved[0].reason == "ambiguous_continuity"
    assert out_ambig.unresolved[0].candidate_entity_ids == ("c1", "c2")

    # Verify still only 2 active charges (c1, c2) and review summary surfaces both issues!
    active = engine.active_snapshots("amazon", "test-store")
    assert sorted(eid for kind, eid in active if kind == "charge") == ["c1", "c2"]
    review = engine.coverage_review("amazon", "test-store")
    assert review.needs_review is True
    assert len(review.unresolved_observations) == 2
    assert len(review.review_flags) == 2


def test_source_id_vs_local_id_conflicts_and_tombstone_restoration_invariants() -> None:
    """Enforce source_id vs local_id separation, explicit restoration, and no implicit resurrection."""
    engine = NormalizationEngine()

    engine.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-o1", scope="o1", replay_id="r-o1"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    source_id="EXT-1",
                    status="placed",
                    currency="USD",
                ),
            ),
        )
    )

    # Conflicting source_id for existing local_id fails atomically.
    with pytest.raises(NormalizationError) as exc_info:
        engine.ingest(
            OrderSnapshotObservation(
                **_base_meta("obs-conflict", scope="o1", replay_id="r-conflict"),
                orders=(
                    ObservedOrderInput(
                        local_id="o1",
                        source_id="EXT-DIFFERENT",
                        status="shipped",
                        currency="USD",
                    ),
                ),
            )
        )
    assert exc_info.value.issues[0].code == "ambiguous_entity_identity"

    # Retract o1 -> rev 2 tombstone (retracted=True, data=None)
    ret_out = engine.ingest(
        EntityRetractionObservation(
            **_base_meta("obs-ret", observed_at="2026-01-11T12:00:00Z", replay_id="r-ret"),
            target_kind="order",
            local_id="o1",
            reason="duplicate_entry",
        )
    )
    assert ret_out.effect == "emit"
    assert ret_out.changes[0].record.rev == 2
    assert ret_out.changes[0].record.retracted is True
    assert ret_out.changes[0].record.data is None

    # Newer non-restoration observation cannot implicitly resurrect o1 (Rule 5 derive-time tombstone rule)!
    imp_out = engine.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-implicit", observed_at="2026-01-12T12:00:00Z", replay_id="r-imp"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    source_id="EXT-1",
                    status="delivered",
                    currency="USD",
                ),
            ),
        )
    )
    assert imp_out.effect == "noop"
    retracted_snap = engine.current_snapshot("amazon", "test-store", "order", "o1")
    assert retracted_snap is not None
    assert retracted_snap.retracted is True
    assert retracted_snap.data is None

    # Stale replay on retracted entity is a safe no-op.
    stale_noop = engine.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-stale-ret", observed_at="2026-01-10T12:00:00Z", replay_id="r-o1"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    source_id="EXT-1",
                    status="placed",
                    currency="USD",
                ),
            ),
        )
    )
    assert stale_noop.effect == "noop"

    # Explicit restoration emits rev 3 with explicit retracted=False!
    restore_obs = EntityRestorationObservation(
        **_base_meta("obs-restore", observed_at="2026-01-13T12:00:00Z", replay_id="r-restore"),
        target_kind="order",
        local_id="o1",
        order=ObservedOrderInput(
            local_id="o1",
            source_id="EXT-1",
            placed="2026-01-10",
            status="delivered",
            currency="USD",
        ),
    )
    rest_out = engine.ingest(restore_obs)
    assert rest_out.effect == "emit"
    assert rest_out.changes[0].record.rev == 3
    assert rest_out.changes[0].record.retracted is False
    assert rest_out.changes[0].record.data is not None

    # Replaying the exact or semantically identical restoration observation is an idempotent no-op.
    assert engine.ingest(restore_obs).effect == "noop"
    assert (
        engine.ingest(
            restore_obs.model_copy(update={"observation_id": "obs-restore-2", "replay_id": "r-restore-2"})
        ).effect
        == "noop"
    )


def test_forward_reference_by_source_id_resolves_when_order_arrives() -> None:
    """A refund referencing order_source_id before the order exists binds to the same local_id on arrival."""
    engine = NormalizationEngine()

    out_ref = engine.ingest(
        PaymentEventsObservation(
            **_base_meta(
                "obs-ref-first",
                view="related_transactions",
                scope="r1",
                observed_at="2026-03-01T08:00:00Z",
                replay_id="cap-rf-1",
            ),
            transactions=(
                ObservedTransactionInput(
                    local_id="r1",
                    status="completed",
                    date="2026-03-01",
                    amount=SignedMoneyInput(amount=Decimal("15.00"), currency="USD"),
                    tender=TenderHint(type="card", network="Visa", last4="9999"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_source_id="111-9999999-9999999",
                                state="confirmed",
                                basis="related_transactions",
                            ),
                        )
                    ),
                ),
            ),
        )
    )
    assert out_ref.effect == "emit"
    bound_order_id = out_ref.changes[0].record.data.links.orders[0].order_id  # type: ignore[union-attr,index]
    review_before = engine.coverage_review("amazon", "test-store")
    assert len(review_before.unresolved_references) == 1
    assert review_before.unresolved_references[0].target_order_id == bound_order_id

    # Now the order arrives with only source_id -> binds to bound_order_id and resolves the reference!
    out_ord = engine.ingest(
        OrderSnapshotObservation(
            **_base_meta(
                "obs-ord-later",
                scope=bound_order_id,
                observed_at="2026-03-01T09:00:00Z",
                replay_id="cap-ord-later",
            ),
            orders=(
                ObservedOrderInput(
                    source_id="111-9999999-9999999",
                    placed="2026-02-28",
                    status="partially_refunded",
                    currency="USD",
                ),
            ),
        )
    )
    assert out_ord.changes[0].record.id == bound_order_id
    review_after = engine.coverage_review("amazon", "test-store")
    assert review_after.unresolved_references == ()


def test_empty_store_init_rejects_reused_or_nonempty_store() -> None:
    engine = NormalizationEngine()
    # Reusing replaced_store_id fails validation.
    with pytest.raises(NormalizationError) as exc_info:
        engine.ingest(
            {
                **_base_meta("obs-bad-init", store_id="store-old"),
                "kind": "empty_store_init",
                "replaced_store_id": "store-old",
            }
        )
    assert exc_info.value.issues[0].code == "reused_store_id"

    # Valid fresh empty store init succeeds as noop and registers store.
    ok_init = engine.ingest(
        EmptyStoreInitObservation(
            **_base_meta("obs-ok-init", store_id="store-new", scope="store-new"),
            replaced_store_id="store-old",
        )
    )
    assert ok_init.effect == "noop"
    assert ("amazon", "store-new") in engine.registered_stores()

    # After adding an order, empty_store_init on that non-empty store fails.
    engine.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-o1", store_id="store-new"),
            orders=(ObservedOrderInput(local_id="o1", status="placed", currency="USD"),),
        )
    )
    with pytest.raises(NormalizationError) as exc_info:
        engine.ingest(
            EmptyStoreInitObservation(
                **_base_meta("obs-reinit", store_id="store-new", scope="store-new", replay_id="r2"),
            )
        )
    assert exc_info.value.issues[0].code == "reused_store_id"


def test_total_scope_duplicate_tenders_timestamps_and_mixed_capture_ambiguity() -> None:
    """Verify OrderTotal scope/tender invariants, fractional/leap UTC timestamps, and mixed-capture ambiguity."""
    # OrderTotal scope invariants and duplicate applied_tender_ids
    with pytest.raises(NormalizationError) as exc_info:
        parse_observation(
            {
                **_base_meta("obs-bad-scope"),
                "kind": "order_snapshot",
                "orders": [
                    {
                        "local_id": "o1",
                        "status": "placed",
                        "currency": "USD",
                        "totals": [
                            {
                                "label": "Group Total",
                                "value": {"amount": "10.00", "currency": "USD"},
                                "scope": "delivery_group",
                                "basis": "before_tenders",
                            }
                        ],
                    }
                ],
            }
        )
    assert exc_info.value.issues[0].code == "invalid_delivery_group_scope"

    with pytest.raises(NormalizationError) as exc_info:
        parse_observation(
            {
                **_base_meta("obs-dup-tender"),
                "kind": "order_snapshot",
                "orders": [
                    {
                        "local_id": "o1",
                        "status": "placed",
                        "currency": "USD",
                        "totals": [
                            {
                                "label": "Remaining",
                                "value": {"amount": "10.00", "currency": "USD"},
                                "scope": "order",
                                "basis": "remaining_due",
                                "applied_tender_ids": ["pt_gift", "pt_gift"],
                            }
                        ],
                    }
                ],
            }
        )
    assert exc_info.value.issues[0].code == "duplicate_local_id"

    # Fractional UTC timestamp ordering (.5Z > .09Z) and valid/invalid leap seconds
    engine = NormalizationEngine()
    engine.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-ts-1", observed_at="2016-12-31T23:59:60Z", replay_id="ts-1"),
            orders=(ObservedOrderInput(local_id="o1", status="placed", currency="USD"),),
        )
    )
    engine.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-ts-2", observed_at="2026-01-01T12:00:00.5Z", replay_id="ts-2"),
            orders=(ObservedOrderInput(local_id="o1", status="delivered", currency="USD"),),
        )
    )
    # Earlier fractional timestamp (.09Z < .5Z) must be treated as stale no-op!
    stale_frac = engine.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-ts-3", observed_at="2026-01-01T12:00:00.09Z", replay_id="ts-3"),
            orders=(ObservedOrderInput(local_id="o1", status="shipped", currency="USD"),),
        )
    )
    assert stale_frac.effect == "noop"
    assert engine.current_snapshot("amazon", "test-store", "order", "o1").data.status == "delivered"  # type: ignore[union-attr]

    # Invalid historical leap-second date is rejected
    with pytest.raises(NormalizationError) as exc_info:
        parse_observation(
            {
                **_base_meta("obs-bad-leap", observed_at="2026-06-30T23:59:60Z"),
                "kind": "empty_store_init",
            }
        )
    assert exc_info.value.issues[0].code == "invalid_timestamp"

    # Mixed capture: Capture 1 creates c1 by source_id; Capture 2 updates c1 AND carries an un-keyed charge.
    # Un-keyed row must still be flagged ambiguous_continuity against c1 (origin_replay_id != cap-2)!
    engine2 = NormalizationEngine()
    engine2.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-m1", view="related_transactions", replay_id="cap-m1"),
            transactions=(
                ObservedTransactionInput(
                    source_id="TX-M1",
                    status="completed",
                    date="2026-01-10",
                    amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(OrderLinkInput(order_id="o1", state="confirmed", basis="related_transactions"),)
                    ),
                ),
            ),
        )
    )
    out_m2 = engine2.ingest(
        PaymentEventsObservation(
            **_base_meta(
                "obs-m2",
                view="related_transactions",
                observed_at="2026-01-11T12:00:00Z",
                replay_id="cap-m2",
            ),
            transactions=(
                ObservedTransactionInput(
                    source_id="TX-M1",
                    status="completed",
                    date="2026-01-10",
                    amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(OrderLinkInput(order_id="o1", state="confirmed", basis="related_transactions"),)
                    ),
                ),
                ObservedTransactionInput(
                    status="completed",
                    date="2026-01-10",
                    amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(OrderLinkInput(order_id="o1", state="confirmed", basis="related_transactions"),)
                    ),
                ),
            ),
        )
    )
    assert out_m2.effect == "unresolved"
    assert len(out_m2.unresolved) == 1
    assert out_m2.unresolved[0].candidate_entity_ids == ("c1",)

    # Conflicting replay of entity_restoration with same replay_id but altered amount is rejected!
    engine2.ingest(
        EntityRetractionObservation(
            **_base_meta("obs-ret-c1", observed_at="2026-01-12T12:00:00Z", replay_id="cap-ret"),
            target_kind="charge",
            local_id="c1",
        )
    )
    rest = EntityRestorationObservation(
        **_base_meta("obs-res-c1", observed_at="2026-01-13T12:00:00Z", replay_id="cap-res"),
        target_kind="charge",
        local_id="c1",
        transaction=ObservedTransactionInput(
            local_id="c1",
            source_id="TX-M1",
            status="completed",
            date="2026-01-10",
            amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD"),
            links=ObservedTransactionLinksInput(
                orders=(OrderLinkInput(order_id="o1", state="confirmed", basis="related_transactions"),)
            ),
        ),
    )
    assert engine2.ingest(rest).effect == "emit"
    assert engine2.ingest(rest).effect == "noop"
    # Equal-timestamp competing restoration uses deterministic tie-break (permutation-invariant!)
    conflicting_rest = rest.model_copy(
        update={
            "observation_id": "obs-res-c1-conflict",
            "transaction": rest.transaction.model_copy(  # type: ignore[union-attr]
                update={"amount": SignedMoneyInput(amount=Decimal("-99.00"), currency="USD")}
            ),
        }
    )
    e_ab, e_ba = NormalizationEngine(), NormalizationEngine()
    ret_obs = EntityRetractionObservation(
        **_base_meta("obs-ret-c1", observed_at="2026-01-12T12:00:00Z", replay_id="cap-ret"),
        target_kind="charge",
        local_id="c1",
    )
    for e, pair in ((e_ab, (rest, conflicting_rest)), (e_ba, (conflicting_rest, rest))):
        e.ingest(ret_obs)
        e.ingest(pair[0])
        e.ingest(pair[1])
    assert e_ab.derive_snapshot("amazon", "test-store", "charge", "c1") == e_ba.derive_snapshot(
        "amazon", "test-store", "charge", "c1"
    )


def test_self_review_regressions_pointers_coverage_provenance_restoration_and_ties() -> None:
    """Verify pointer redaction, container limits, coverage validation, provenance, restoration index, and tie-breaking."""
    # 1. Redacted pointer skips Pydantic tagged-union discriminator tag ("order_snapshot")
    with pytest.raises(NormalizationError) as exc_info:
        parse_observation(
            {
                **_base_meta("obs-ptr-1"),
                "kind": "order_snapshot",
                "orders": [{"local_id": "o1", "status": "placed", "currency": "XXX"}],
            }
        )
    assert exc_info.value.issues[0].code == "invalid_currency"
    assert exc_info.value.issues[0].path == "/orders/0/currency"

    # 2. MappingProxyType and nested tuples still trigger surrogate/NaN limits
    with pytest.raises(NormalizationError) as exc_info:
        parse_observation(
            MappingProxyType(
                {
                    **_base_meta("obs-proxy-1"),
                    "kind": "order_snapshot",
                    "orders": (
                        MappingProxyType(
                            {
                                "local_id": "o1",
                                "status": "placed\ud800",
                                "currency": "USD",
                            }
                        ),
                    ),
                }
            )
        )
    assert exc_info.value.issues[0].code == "invalid_string"

    # 3. Declaring complete/partial section coverage while omitting the section raises coverage_mismatch
    with pytest.raises(NormalizationError) as exc_info:
        parse_observation(
            {
                **_base_meta("obs-cov-omit"),
                "kind": "order_snapshot",
                "orders": [
                    {
                        "local_id": "o1",
                        "status": "placed",
                        "currency": "USD",
                        "totals_coverage": "complete",
                    }
                ],
            }
        )
    assert exc_info.value.issues[0].code == "coverage_mismatch"

    # 4. Explicit placed=None with non-null event_date keeps placed=None and placed_prov=None
    engine = NormalizationEngine()
    o_init = engine.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-pl-1", observed_at="2026-01-10T12:00:00Z", event_date="2026-01-10"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    source_id="SRC-O1",
                    placed=None,
                    status="placed",
                    currency="USD",
                ),
            ),
        )
    )
    assert o_init.changes[0].record.data.placed is None  # type: ignore[union-attr]
    # Older observation in the SAME (view, scope) slot is discarded as stale (Rule 2)
    o_stale_same = engine.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-pl-2-stale", observed_at="2026-01-09T12:00:00Z", replay_id="cap-2-stale"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    source_id="SRC-O1",
                    placed="2026-01-09",
                    status="placed",
                    currency="USD",
                ),
            ),
        )
    )
    assert o_stale_same.effect == "noop"
    # Earlier observation in a DIFFERENT view slot (order_history) fills missing placed date cleanly
    o_fill = engine.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-pl-2", view="order_history", observed_at="2026-01-09T12:00:00Z", replay_id="cap-2"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    source_id="SRC-O1",
                    placed="2026-01-09",
                    status="placed",
                    currency="USD",
                ),
            ),
        )
    )
    assert o_fill.effect == "emit"
    assert o_fill.changes[0].record.data.placed == "2026-01-09"  # type: ignore[union-attr]

    # 5. OrderLinkInput with conflicting order_id + order_source_id against existing order is rejected
    with pytest.raises(NormalizationError) as exc_info:
        engine.ingest(
            PaymentEventsObservation(
                **_base_meta("obs-bad-link", view="transactions_list", scope="tx-1"),
                transactions=(
                    ObservedTransactionInput(
                        local_id="c_bad",
                        status="completed",
                        amount=SignedMoneyInput(amount=Decimal("-5.00"), currency="USD"),
                        links=ObservedTransactionLinksInput(
                            orders=(
                                OrderLinkInput(
                                    order_id="o1",
                                    order_source_id="SRC-DIFFERENT",
                                    state="confirmed",
                                    basis="transactions_row",
                                ),
                            )
                        ),
                    ),
                ),
            )
        )
    assert exc_info.value.issues[0].code == "ambiguous_entity_identity"

    # 6. Restoration source_id collision & stale index cleanup
    engine.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-o2", observed_at="2026-01-10T12:00:00Z", scope="o2"),
            orders=(
                ObservedOrderInput(
                    local_id="o2",
                    source_id="SRC-O2",
                    status="placed",
                    currency="USD",
                ),
            ),
        )
    )
    engine.ingest(
        EntityRetractionObservation(
            **_base_meta("obs-ret-o1", observed_at="2026-01-11T12:00:00Z"),
            target_kind="order",
            local_id="o1",
        )
    )
    # Restoring o1 with o2's source_id must fail
    with pytest.raises(NormalizationError) as exc_info:
        engine.ingest(
            EntityRestorationObservation(
                **_base_meta("obs-res-o1-dup", observed_at="2026-01-12T12:00:00Z"),
                target_kind="order",
                local_id="o1",
                order=ObservedOrderInput(
                    local_id="o1",
                    source_id="SRC-O2",
                    status="placed",
                    currency="USD",
                ),
            )
        )
    assert exc_info.value.issues[0].code == "ambiguous_entity_identity"

    # Restoring o1 with a new source_id frees SRC-O1 from source_id_index
    res_o1 = engine.ingest(
        EntityRestorationObservation(
            **_base_meta("obs-res-o1-new", observed_at="2026-01-12T12:00:00Z", event_date="2026-01-10"),
            target_kind="order",
            local_id="o1",
            order=ObservedOrderInput(
                local_id="o1",
                source_id="SRC-O1-NEW",
                status="delivered",
                currency="USD",
            ),
        )
    )
    assert res_o1.effect == "emit"
    assert res_o1.changes[0].record.data.placed == "2026-01-10"  # type: ignore[union-attr]
    # A new order claiming freed SRC-O1 gets its own fresh local_id (not o1)
    o3 = engine.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-o3", observed_at="2026-01-13T12:00:00Z", scope="o3"),
            orders=(
                ObservedOrderInput(
                    source_id="SRC-O1",
                    status="placed",
                    currency="USD",
                ),
            ),
        )
    )
    assert o3.changes[0].record.id != "o1"

    # 7. Tied observed_at: partial payment update / sparse summary must not overwrite complete payment
    engine.ingest(
        PaymentEventsObservation(
            **_base_meta(
                "obs-pay-complete",
                view="transactions_list",
                scope="tx-tie",
                observed_at="2026-01-15T10:00:00Z",
                completeness="complete",
            ),
            transactions=(
                ObservedTransactionInput(
                    local_id="c_tie",
                    source_id="TX-TIE",
                    status="completed",
                    date="2026-01-15",
                    amount=SignedMoneyInput(amount=Decimal("-20.00"), currency="USD"),
                    tender=TenderHint(type="card"),
                ),
            ),
        )
    )
    tie_partial = engine.ingest(
        PaymentEventsObservation(
            **_base_meta(
                "obs-pay-partial-tie",
                view="summary",
                scope="tx-tie",
                observed_at="2026-01-15T10:00:00Z",
                completeness="partial",
                replay_id="cap-partial",
            ),
            transactions=(
                ObservedTransactionInput(
                    local_id="c_tie",
                    source_id="TX-TIE",
                    status="pending",
                    amount=SignedMoneyInput(amount=Decimal("-20.00"), currency="USD"),
                ),
            ),
        )
    )
    assert tie_partial.effect == "noop"
    snap = engine.current_snapshot("amazon", "test-store", "charge", "c_tie")
    assert snap is not None and snap.data.status == "completed"  # type: ignore[union-attr]

    # Fresher sparse summary fills missing tender last4 while preserving type & status
    fresher_sum = engine.ingest(
        SparseSummaryObservation(
            **_base_meta(
                "obs-pay-sum-fresh",
                view="summary",
                scope="tx-tie",
                observed_at="2026-01-16T10:00:00Z",
                completeness="partial",
                replay_id="cap-sum-fresh",
            ),
            payment=ObservedPaymentSummaryInput(
                target_kind="charge",
                local_id="c_tie",
                tender=TenderHint(type="card", network="Visa", last4="4242"),
            ),
        )
    )
    assert fresher_sum.effect == "emit"
    assert fresher_sum.changes[0].record.data.tender == TenderHint(  # type: ignore[union-attr]
        type="card", network="Visa", last4="4242"
    )


def test_round1_input_redaction_bytes_traceback_subclasses_strictbool_and_timestamps() -> None:
    """Cover Round 1 findings 1, 2, 3, 4, 19, and 21 (bytes, tracebacks, keys, subclasses, StrictBool, UTC bounds)."""
    suite = load_fixture_suite()
    canaries = suite.get_case("08-privacy").definition["privacy_canaries"]["forbidden_substrings"]

    # Finding 1: Valid UTF-8 JSON bytes, invalid UTF-8 bytes, and UTF-8 BOM bytes
    valid_payload = {
        **_base_meta("obs-bytes-ok", store_id="bytes-store"),
        "kind": "empty_store_init",
    }
    parsed_bytes = parse_observation(json.dumps(valid_payload).encode("utf-8"))
    assert parsed_bytes.observation_id == "obs-bytes-ok"

    with pytest.raises(NormalizationError) as exc_utf8:
        parse_observation(b"\xff\xfe\xfd")
    assert exc_utf8.value.__cause__ is None
    assert exc_utf8.value.__context__ is None
    assert exc_utf8.value.issues[0].code == "invalid_utf8"

    with pytest.raises(NormalizationError) as exc_bom:
        parse_observation(b"\xef\xbb\xbf" + json.dumps(valid_payload).encode("utf-8"))
    assert exc_bom.value.__cause__ is None
    assert exc_bom.value.__context__ is None
    assert exc_bom.value.issues[0].code in ("utf8_bom_forbidden", "utf8_bom")

    # Finding 2: Exception chaining (`__cause__` / `traceback.format_exception`) never leaks canaries
    chaining_payloads: list[object] = [
        f'{{"{canaries[4]}": 1, "{canaries[4]}": 2}}',
        f'{{"broken": "{canaries[0]} {canaries[6]}"',
        {
            **_base_meta("obs-chain-1"),
            "kind": "order_snapshot",
            "orders": [
                {
                    "local_id": "o1",
                    "status": "shipped",
                    "currency": canaries[2],
                }
            ],
        },
    ]
    for bad in chaining_payloads:
        with pytest.raises(NormalizationError) as exc_chain:
            parse_observation(bad)  # type: ignore[arg-type]
        err = exc_chain.value
        assert err.__cause__ is None
        assert err.__context__ is None
        tb_text = "".join(traceback.format_exception(type(err), err, err.__traceback__))
        for canary in canaries:
            assert canary.lower() not in tb_text.lower(), f"Canary leaked in traceback: {tb_text!r}"

    # Finding 3: Non-string mapping keys rejected; numeric non-array keys masked; superscripts safe
    with pytest.raises(NormalizationError) as exc_intkey:
        parse_observation({**_base_meta("obs-intkey"), "kind": "empty_store_init", 4111111111114242: "x"})  # type: ignore[dict-item]
    assert exc_intkey.value.issues[0].code == "invalid_key"
    assert "4111111111114242" not in str(exc_intkey.value)

    assert format_redacted_pointer((4111111111114242,)) == "/<redacted_key>"
    assert format_redacted_pointer(("orders", 0, "currency")) == "/orders/0/currency"
    assert format_redacted_pointer(("orders", 0, 4111111111114242)) == "/orders/0/<redacted_key>"
    sup_issues = redact_contract_errors(
        (ContractError(code="schema_validation_failed", message="bad", details={"instance_path": "/orders/²/currency"}),)
    )
    assert sup_issues[0].path == "/orders/<redacted_key>/currency"

    # Finding 4: Preconstructed model_copy bypasses and model subclasses are rejected + descriptive privacy guards
    valid_obs = OrderSnapshotObservation(
        **_base_meta("obs-valid-copy"),
        orders=(ObservedOrderInput(local_id="o1", status="placed", currency="USD"),),
    )
    tampered = valid_obs.model_copy(update={"source": "INVALID SOURCE!"})
    with pytest.raises(NormalizationError) as exc_tampered:
        parse_observation(tampered)
    assert exc_tampered.value.issues[0].code == "invalid_namespace"

    class EvilMerchant(Merchant):
        shipping_address: str = canaries[0]

    evil_obs = OrderSnapshotObservation(
        **_base_meta("obs-evil-sub"),
        orders=(
            ObservedOrderInput(
                local_id="o1",
                status="placed",
                currency="USD",
                merchant=EvilMerchant(name="Legit Shop"),
            ),
        ),
    )
    with pytest.raises(NormalizationError) as exc_sub:
        NormalizationEngine().ingest(evil_obs)
    assert exc_sub.value.issues[0].code == "disallowed_field"
    assert canaries[0] not in str(exc_sub.value)

    # Descriptive fields reject PANs, session cookies, and raw HTML while allowing valid order IDs and GTINs
    for bad_desc in (canaries[1], canaries[2], canaries[3], canaries[6]):
        with pytest.raises(NormalizationError) as exc_priv:
            parse_observation(
                {
                    **_base_meta("obs-priv-desc"),
                    "kind": "order_snapshot",
                    "orders": [
                        {
                            "local_id": "o1",
                            "status": "placed",
                            "currency": "USD",
                            "merchant": {"name": bad_desc},
                        }
                    ],
                }
            )
        assert exc_priv.value.issues[0].code == "disallowed_sensitive_content"
        assert bad_desc not in str(exc_priv.value)

    # Valid Amazon order source_id (17 digits 3-7-7) and 14-digit GTIN stay allowed
    ok_ids = parse_observation(
        {
            **_base_meta("obs-ok-gtin"),
            "kind": "order_snapshot",
            "orders": [
                {
                    "local_id": "o1",
                    "source_id": "111-0000008-0000008",
                    "status": "placed",
                    "currency": "USD",
                    "lines": [
                        {
                            "id": "l1",
                            "title": "Sample Notebook",
                            "quantity": 1,
                            "product_ids": [{"namespace": "gtin", "value": "00012345678905"}],
                        }
                    ],
                }
            ],
        }
    )
    assert ok_ids.kind == "order_snapshot"

    # Finding 19: StrictBool rejects string/int booleans
    with pytest.raises(NormalizationError) as exc_bool1:
        parse_observation(
            {
                **_base_meta("obs-lax-bool-1"),
                "kind": "order_snapshot",
                "orders": [
                    {
                        "local_id": "o1",
                        "status": "placed",
                        "currency": "USD",
                        "explicit_correction": "true",
                    }
                ],
            }
        )
    assert exc_bool1.value.issues[0].code == "invalid_boolean"

    with pytest.raises(NormalizationError) as exc_bool2:
        parse_observation(
            {
                **_base_meta("obs-lax-bool-2"),
                "kind": "order_snapshot",
                "orders": [
                    {
                        "local_id": "o1",
                        "status": "placed",
                        "currency": "USD",
                        "extensions": {"amazon": {"subscribe_and_save": 1}},
                    }
                ],
            }
        )
    assert exc_bool2.value.issues[0].code == "invalid_boolean"

    # Finding 21: UTC boundary leap-second 9999-12-31T23:59:60Z and datetime.min offset overflow
    obs_max_leap = parse_observation(
        {
            **_base_meta("obs-max-leap", observed_at="9999-12-31T23:59:60Z"),
            "kind": "empty_store_init",
        }
    )
    assert obs_max_leap.observed_at == "9999-12-31T23:59:60Z"

    with pytest.raises(NormalizationError) as exc_ovf:
        parse_observation(
            {
                **_base_meta(
                    "obs-min-ovf",
                    observed_at=dt.datetime.min.replace(tzinfo=dt.timezone(dt.timedelta(hours=2))),  # type: ignore[arg-type]
                ),
                "kind": "empty_store_init",
            }
        )
    assert exc_ovf.value.issues[0].code == "invalid_timestamp"


def test_round1_engine_merges_provenance_lifecycle_replays_continuity_and_atomicity() -> None:
    """Cover Round 1 findings 5-18 and 20 in NormalizationEngine and StreamSequencer."""
    # Finding 5: Bidirectional forward-reference reservations
    eng5 = NormalizationEngine()
    eng5.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-f5-1", view="related_transactions", scope="tx-1"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_source_id="SRC-A", state="confirmed", basis="related_transactions"
                            ),
                            OrderLinkInput(
                                order_id="o_custom",
                                order_source_id="SRC-C",
                                state="confirmed",
                                basis="related_transactions",
                            ),
                        )
                    ),
                ),
            ),
        )
    )
    # o1 was reserved for SRC-A -> claiming o1 with SRC-B or no source_id fails!
    with pytest.raises(NormalizationError) as exc_f5a:
        eng5.ingest(
            OrderSnapshotObservation(
                **_base_meta("obs-f5-bad-b"),
                orders=(ObservedOrderInput(local_id="o1", source_id="SRC-B", status="placed", currency="USD"),),
            )
        )
    assert exc_f5a.value.issues[0].code == "ambiguous_entity_identity"
    with pytest.raises(NormalizationError) as exc_f5b:
        eng5.ingest(
            OrderSnapshotObservation(
                **_base_meta("obs-f5-bad-none"),
                orders=(ObservedOrderInput(local_id="o1", status="placed", currency="USD"),),
            )
        )
    assert exc_f5b.value.issues[0].code == "ambiguous_entity_identity"
    # SRC-C resolves cleanly to reserved local_id "o_custom"
    out_c = eng5.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-f5-ok-c"),
            orders=(ObservedOrderInput(source_id="SRC-C", status="placed", currency="USD"),),
        )
    )
    assert out_c.changes[0].record.id == "o_custom"

    # Finding 6: Sparser view candidate links do not downgrade richer view confirmed links & amounts
    eng6 = NormalizationEngine()
    eng6.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-f6-1", view="printable_invoice", observed_at="2026-01-10T10:00:00Z", replay_id="cap-6-1"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-30.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_id="o1",
                                state="confirmed",
                                basis="invoice",
                                amount=MoneyMagnitude(amount=Decimal("12.00"), currency="USD"),
                            ),
                        )
                    ),
                ),
            ),
        )
    )
    out_f6 = eng6.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-f6-2", view="order_history", observed_at="2026-01-11T10:00:00Z", replay_id="cap-6-2"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-30.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(order_id="o1", state="candidate", basis="heuristic", amount=None),
                        )
                    ),
                ),
            ),
        )
    )
    assert out_f6.effect == "noop"
    c1_snap = eng6.current_snapshot("amazon", "test-store", "charge", "c1")
    assert c1_snap is not None
    assert c1_snap.data.links.orders[0].state == "confirmed"  # type: ignore[union-attr,index]
    assert c1_snap.data.links.orders[0].amount == MoneyMagnitude(amount=Decimal("12.00"), currency="USD")  # type: ignore[union-attr,index]

    # Finding 7: Partial/different-scope section merges + explicit_correction cross-section pruning
    eng7 = NormalizationEngine()
    eng7.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-f7-1", observed_at="2026-01-10T10:00:00Z", scope="s-p1", completeness="partial", replay_id="cap-7-1"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    lines=(ObservedOrderLineInput(id="l1", title="Item 1", quantity=1),),
                    delivery_groups=(
                        DeliveryGroup(id="dg1", status="shipped", lines=(DeliveryGroupLineRef(line_id="l1", quantity=1),)),
                    ),
                    adjustments=(
                        OrderAdjustment(type="tax", amount=MoneyAdjustment(amount=Decimal("1.00"), currency="USD"), line_id="l1"),
                    ),
                    lines_coverage="partial",
                    delivery_groups_coverage="partial",
                    adjustments_coverage="partial",
                ),
            ),
        )
    )
    out_f7_merge = eng7.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-f7-2", observed_at="2026-01-11T10:00:00Z", scope="s-p2", completeness="partial", replay_id="cap-7-2"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    lines=(ObservedOrderLineInput(id="l2", title="Item 2", quantity=1),),
                    delivery_groups=(
                        DeliveryGroup(id="dg2", status="delivered", lines=(DeliveryGroupLineRef(line_id="l2", quantity=1),)),
                    ),
                    adjustments=(
                        OrderAdjustment(type="tax", amount=MoneyAdjustment(amount=Decimal("2.00"), currency="USD"), line_id="l2"),
                    ),
                    lines_coverage="partial",
                    delivery_groups_coverage="partial",
                    adjustments_coverage="partial",
                ),
            ),
        )
    )
    assert out_f7_merge.effect == "emit"
    merged_order = out_f7_merge.changes[0].record.data
    assert [ln.id for ln in merged_order.lines] == ["l1", "l2"]  # type: ignore[union-attr]
    assert [dg.id for dg in merged_order.delivery_groups] == ["dg1", "dg2"]  # type: ignore[union-attr]
    assert len(merged_order.adjustments) == 2  # type: ignore[union-attr]

    # explicit_correction removing l2 prunes dangling l2 refs from unmodified delivery_groups & adjustments
    out_f7_prune = eng7.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-f7-3", observed_at="2026-01-12T10:00:00Z", replay_id="cap-7-3"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    lines=(ObservedOrderLineInput(id="l1", title="Item 1", quantity=1),),
                    lines_coverage="complete",
                    explicit_correction=True,
                ),
            ),
        )
    )
    assert out_f7_prune.effect == "emit"
    assert any(f.reason == "pruned_dependent_references" for f in out_f7_prune.review_flags)
    assert [ln.id for ln in out_f7_prune.changes[0].record.data.lines] == ["l1"]  # type: ignore[union-attr]
    assert len(out_f7_prune.changes[0].record.data.adjustments) == 1  # type: ignore[union-attr]

    # Finding 8: Semantic no-ops commit fresher provenance & line_source_id_map
    eng8 = NormalizationEngine()
    eng8.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-f8-1", observed_at="2026-01-10T10:00:00Z", replay_id="cap-8-1"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    lines=(ObservedOrderLineInput(id="l1", title="Widget", quantity=1),),
                ),
            ),
        )
    )
    noop_refresh = eng8.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-f8-2", observed_at="2026-01-12T10:00:00Z", replay_id="cap-8-2"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    lines=(ObservedOrderLineInput(id="l1", source_id="LINE-SRC-1", title="Widget", quantity=1),),
                ),
            ),
        )
    )
    assert noop_refresh.effect == "noop"
    # Public observed_at stays T1, but slot freshness is T3 so T2 stale status is ignored!
    stale_mid = eng8.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-f8-3", observed_at="2026-01-11T10:00:00Z", replay_id="cap-8-3"),
            orders=(ObservedOrderInput(local_id="o1", status="shipped", currency="USD"),),
        )
    )
    assert stale_mid.effect == "noop"
    # And LINE-SRC-1 committed during noop resolves directly to l1!
    by_line_src = eng8.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-f8-4", observed_at="2026-01-13T10:00:00Z", replay_id="cap-8-4"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    lines=(ObservedOrderLineInput(source_id="LINE-SRC-1", title="Widget Updated", quantity=1),),
                ),
            ),
        )
    )
    assert by_line_src.effect == "emit"
    assert by_line_src.changes[0].record.data.lines[0].id == "l1"  # type: ignore[union-attr,index]
    assert by_line_src.changes[0].record.data.lines[0].title == "Widget Updated"  # type: ignore[union-attr,index]

    # Finding 9 & 16 & 17: Independent per-field payment provenance, sparse source_id enrichment, event_date updates
    eng9 = NormalizationEngine()
    eng9.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-f9-1", observed_at="2026-01-10T10:00:00Z", event_date=None, replay_id="cap-9-1"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="pending",
                    amount=SignedMoneyInput(amount=Decimal("-15.00"), currency="USD"),
                ),
            ),
        )
    )
    # T3 sparse summary updates ONLY tender + enriches source_id
    out_sum = eng9.ingest(
        SparseSummaryObservation(
            **_base_meta("obs-f9-2", observed_at="2026-01-12T10:00:00Z", event_date=None, completeness="partial", replay_id="cap-9-2"),
            payment=ObservedPaymentSummaryInput(
                target_kind="charge",
                local_id="c1",
                source_id="TX-ENRICHED-9",
                tender=TenderHint(type="card", network="Visa", last4="9999"),
            ),
        )
    )
    assert out_sum.effect == "emit"
    assert out_sum.changes[0].record.source_id == "TX-ENRICHED-9"
    # T2 capture (older than T3 tender!) updates status & fills date via envelope event_date using ONLY source_id!
    out_mid = eng9.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-f9-3", observed_at="2026-01-11T10:00:00Z", event_date="2026-01-11", replay_id="cap-9-3"),
            transactions=(
                ObservedTransactionInput(
                    source_id="TX-ENRICHED-9",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-15.00"), currency="USD"),
                ),
            ),
        )
    )
    assert out_mid.effect == "emit"
    assert out_mid.changes[0].record.id == "c1"
    assert out_mid.changes[0].record.data.status == "completed"  # type: ignore[union-attr]
    assert out_mid.changes[0].record.data.date == "2026-01-11"  # type: ignore[union-attr]
    assert out_mid.changes[0].record.data.tender == TenderHint(type="card", network="Visa", last4="9999")  # type: ignore[union-attr]

    # Finding 10 & 20: Historical lifecycle replays are safe no-ops + identical post-restoration snapshot is noop
    eng10 = NormalizationEngine()
    tx_init = PaymentEventsObservation(
        **_base_meta("obs-f10-1", observed_at="2026-01-10T10:00:00Z", replay_id="cap-10-init"),
        transactions=(
            ObservedTransactionInput(
                local_id="c1",
                source_id="TX-OLD",
                status="completed",
                date="2026-01-10",
                amount=SignedMoneyInput(amount=Decimal("-25.00"), currency="USD"),
            ),
        ),
    )
    ret_obs = EntityRetractionObservation(
        **_base_meta("obs-f10-2", observed_at="2026-01-11T10:00:00Z", replay_id="cap-10-ret"),
        target_kind="charge",
        local_id="c1",
    )
    res_obs = EntityRestorationObservation(
        **_base_meta("obs-f10-3", observed_at="2026-01-12T10:00:00Z", replay_id="cap-10-res"),
        target_kind="charge",
        local_id="c1",
        transaction=ObservedTransactionInput(
            local_id="c1",
            source_id="TX-NEW",
            status="completed",
            date="2026-01-10",
            amount=SignedMoneyInput(amount=Decimal("-25.00"), currency="USD"),
        ),
    )
    assert eng10.ingest(tx_init).effect == "emit"
    assert eng10.ingest(ret_obs).effect == "emit"
    assert eng10.ingest(res_obs).effect == "emit"
    # Replaying historical retraction MUST NOT undo restoration; replaying TX-OLD MUST NOT mint duplicate!
    assert eng10.ingest(ret_obs).effect == "noop"
    assert eng10.ingest(tx_init).effect == "noop"
    assert eng10.ingest(res_obs).effect == "noop"
    assert list(eng10.active_snapshots("amazon", "test-store").keys()) == [("charge", "c1")]
    # Finding 20: Identical post-restoration snapshot emits noop (not rev 4)
    post_res_same = eng10.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-f10-same", observed_at="2026-01-13T10:00:00Z", replay_id="cap-10-same"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    source_id="TX-NEW",
                    status="completed",
                    date="2026-01-10",
                    amount=SignedMoneyInput(amount=Decimal("-25.00"), currency="USD"),
                ),
            ),
        )
    )
    assert post_res_same.effect == "noop"
    # Retract c1 again and verify historical link_correction <= retracted_at is noop while newer raises!
    eng10.ingest(
        EntityRetractionObservation(
            **_base_meta("obs-f10-ret2", observed_at="2026-01-15T10:00:00Z", replay_id="cap-10-ret2"),
            target_kind="charge",
            local_id="c1",
        )
    )
    stale_lc = eng10.ingest(
        LinkCorrectionObservation(
            **_base_meta("obs-f10-lc-old", observed_at="2026-01-14T10:00:00Z", replay_id="cap-10-lc-old"),
            target_kind="charge",
            local_id="c1",
            orders=(),
        )
    )
    assert stale_lc.effect == "noop"
    new_lc = eng10.ingest(
        LinkCorrectionObservation(
            **_base_meta("obs-f10-lc-new", observed_at="2026-01-16T10:00:00Z", replay_id="cap-10-lc-new"),
            target_kind="charge",
            local_id="c1",
            orders=(),
        )
    )
    assert new_lc.effect == "noop"
    assert eng10.current_snapshot("amazon", "test-store", "charge", "c1").retracted is True  # type: ignore[union-attr]

    # Finding 11: Ambiguity detection via links.lines and links.delivery_groups across scopes
    eng11 = NormalizationEngine()
    eng11.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-f11-1", scope="scope-A", replay_id="cap-11-1"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(OrderLinkInput(order_id="o1", state="confirmed", basis="tx"),)
                    ),
                ),
            ),
        )
    )
    amb_line = eng11.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-f11-2", scope="scope-B", replay_id="cap-11-2"),
            transactions=(
                ObservedTransactionInput(
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        lines=(LineLink(order_id="o1", line_id="l1", state="confirmed", basis="tx"),)
                    ),
                ),
            ),
        )
    )
    assert amb_line.effect == "unresolved"
    assert amb_line.unresolved[0].candidate_entity_ids == ("c1",)
    amb_dg = eng11.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-f11-3", scope="scope-C", replay_id="cap-11-3"),
            transactions=(
                ObservedTransactionInput(
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        delivery_groups=(
                            DeliveryGroupLink(order_id="o1", delivery_group_id="dg1", state="confirmed", basis="tx"),
                        )
                    ),
                ),
            ),
        )
    )
    assert amb_dg.effect == "unresolved"
    assert amb_dg.unresolved[0].candidate_entity_ids == ("c1",)

    # Finding 12 & 13 & 18: Reserve explicit IDs before minting, bidirectional line IDs + restoration, Decimal scale
    eng12 = NormalizationEngine()
    out_resv = eng12.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-f12-1", observed_at="2026-01-10T10:00:00Z", replay_id="cap-12-1"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    lines=(
                        ObservedOrderLineInput(title="Anon First", quantity=1, unit_price=MoneyMagnitude(amount="1.0", currency="USD")),
                        ObservedOrderLineInput(id="l1", source_id="LS-1", title="Explicit l1", quantity=1),
                    ),
                ),
            ),
        )
    )
    assert [ln.id for ln in out_resv.changes[0].record.data.lines] == ["l2", "l1"]  # type: ignore[union-attr]

    # Finding 12 for payments: anonymous row 0 skips explicit c1 appearing at row 1
    out_pay_resv = eng12.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-f12-pay", scope="pay-resv", replay_id="cap-12-pay"),
            transactions=(
                ObservedTransactionInput(status="completed", amount=SignedMoneyInput(amount=Decimal("-5.00"), currency="USD")),
                ObservedTransactionInput(local_id="c1", status="completed", amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD")),
            ),
        )
    )
    assert [ch.record.id for ch in out_pay_resv.changes] == ["c2", "c1"]

    # Finding 18: Decimal scale correction "1.0" -> "1.00" emits a revision!
    out_scale = eng12.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-f18-scale", observed_at="2026-01-10T10:00:00Z", replay_id="cap-12-scale"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    lines=(
                        ObservedOrderLineInput(id="l2", title="Anon First", quantity=1, unit_price=MoneyMagnitude(amount="1.00", currency="USD")),
                        ObservedOrderLineInput(id="l1", source_id="LS-1", title="Explicit l1", quantity=1),
                    ),
                ),
            ),
        )
    )
    assert out_scale.effect == "emit"
    assert out_scale.changes[0].record.with_seq(1).to_public_dict()["data"]["lines"][0]["unit_price"]["amount"] == "1.00"

    # Finding 13: Bidirectional line identity conflict + restoration preserves line maps
    with pytest.raises(NormalizationError) as exc_line_conf:
        eng12.ingest(
            OrderSnapshotObservation(
                **_base_meta("obs-f13-conf", observed_at="2026-01-11T10:00:00Z", replay_id="cap-13-conf"),
                orders=(
                    ObservedOrderInput(
                        local_id="o1",
                        lines=(ObservedOrderLineInput(id="l1", source_id="LS-CONFLICT", title="X", quantity=1),),
                    ),
                ),
            )
        )
    assert exc_line_conf.value.issues[0].code == "ambiguous_entity_identity"

    eng12.ingest(
        EntityRetractionObservation(
            **_base_meta("obs-f13-ret", observed_at="2026-01-12T10:00:00Z", replay_id="cap-13-ret"),
            target_kind="order",
            local_id="o1",
        )
    )
    eng12.ingest(
        EntityRestorationObservation(
            **_base_meta("obs-f13-res", observed_at="2026-01-13T10:00:00Z", replay_id="cap-13-res"),
            target_kind="order",
            local_id="o1",
            order=ObservedOrderInput(
                local_id="o1",
                status="placed",
                currency="USD",
                lines=(ObservedOrderLineInput(source_id="LS-1", title="Restored l1", quantity=1),),
            ),
        )
    )
    restored_o1 = eng12.current_snapshot("amazon", "test-store", "order", "o1")
    assert restored_o1 is not None
    assert restored_o1.data.lines[0].id == "l1"  # type: ignore[union-attr,index]

    # Finding 14: ingest_batch is atomic across multiple streams
    eng14 = NormalizationEngine()
    with pytest.raises(NormalizationError):
        eng14.ingest_batch(
            [
                OrderSnapshotObservation(
                    **_base_meta("obs-b1", store_id="store-a"),
                    orders=(ObservedOrderInput(local_id="o1", status="placed", currency="USD"),),
                ),
                OrderSnapshotObservation(
                    **_base_meta("obs-b2", store_id="store-b"),
                    orders=(ObservedOrderInput(local_id="o1", status="placed", currency="USD"),),
                ),
                {"kind": "order_snapshot", "bad": "fail"},
            ]
        )
    assert eng14.registered_stores() == ()

    # Finding 15: StreamSequencer rejects duplicate/non-monotonic revisions atomically
    seq = StreamSequencer()
    out_s1 = eng14.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-seq-1", store_id="seq-store"),
            orders=(ObservedOrderInput(local_id="o1", status="placed", currency="USD"),),
        )
    )
    batch1 = seq.sequence("amazon", "seq-store", out_s1.changes)
    assert batch1.stream_info.high_water == 1
    with pytest.raises(NormalizationError) as exc_seq:
        seq.sequence("amazon", "seq-store", out_s1.changes)
    assert exc_seq.value.issues[0].code == "non_monotonic_revision"
    assert seq.stream_info("amazon", "seq-store").high_water == 1
    assert len(seq.records("amazon", "seq-store")) == 1


def test_round2_privacy_canaries_containers_and_clean_exception_context() -> None:
    """Cover Round 2 findings: all 7 privacy canaries, iterator containers, and __context__ clearing."""
    suite = load_fixture_suite()
    canaries = suite.get_case("08-privacy").definition["privacy_canaries"]["forbidden_substrings"]
    assert len(canaries) == 7

    # Rule 7 safety net: structured sensitive classes (street address, grouped/unbroken PAN,
    # cookie/session header, raw HTML) are rejected across descriptive & identifier fields,
    # while extra="forbid" is the primary guarantee blocking all un-allowlisted raw fields.
    safety_net_canaries = (
        canaries[0],  # street address
        canaries[1],  # grouped PAN
        canaries[2],  # unbroken PAN
        canaries[3],  # session-token=... header
        canaries[6],  # raw HTML fragment
    )
    for canary in safety_net_canaries:
        with pytest.raises(NormalizationError) as exc_m:
            parse_observation(
                {
                    **_base_meta("obs-r2-canary-m"),
                    "kind": "order_snapshot",
                    "orders": [
                        {
                            "local_id": "o1",
                            "status": "placed",
                            "currency": "USD",
                            "merchant": {"name": canary},
                        }
                    ],
                }
            )
        assert exc_m.value.issues[0].code == "disallowed_sensitive_content"
        assert exc_m.value.__cause__ is None
        assert exc_m.value.__context__ is None
        assert canary.lower() not in str(exc_m.value).lower()

        with pytest.raises(NormalizationError) as exc_t:
            parse_observation(
                {
                    **_base_meta("obs-r2-canary-t"),
                    "kind": "order_snapshot",
                    "orders": [
                        {
                            "local_id": "o1",
                            "status": "placed",
                            "currency": "USD",
                            "lines": [{"id": "l1", "title": canary, "quantity": 1}],
                        }
                    ],
                }
            )
        assert exc_t.value.issues[0].code == "disallowed_sensitive_content"
        assert canary.lower() not in str(exc_t.value).lower()

        with pytest.raises(NormalizationError) as exc_id:
            parse_observation(
                {
                    **_base_meta("obs-r2-canary-id"),
                    "kind": "order_snapshot",
                    "orders": [{"local_id": "o1", "source_id": canary, "status": "placed", "currency": "USD"}],
                }
            )
        assert exc_id.value.issues[0].code == "disallowed_sensitive_content"
        assert canary.lower() not in str(exc_id.value).lower()

    # Primary guarantee: ALL 7 canaries in un-allowlisted raw fields are rejected by extra="forbid"
    for canary in canaries:
        with pytest.raises(NormalizationError) as exc_extra:
            parse_observation(
                {
                    **_base_meta("obs-r2-extra"),
                    "kind": "order_snapshot",
                    "raw_blob": canary,
                    "orders": [{"local_id": "o1", "status": "placed", "currency": "USD"}],
                }
            )
        assert exc_extra.value.issues[0].code == "disallowed_field"
        assert canary.lower() not in str(exc_extra.value).lower()

    # Valid Amazon 3-7-7 order refs and 14-digit GTINs remain accepted
    ok_gtin = parse_observation(
        {
            **_base_meta("obs-r2-ok-gtin"),
            "kind": "order_snapshot",
            "orders": [
                {
                    "local_id": "o1",
                    "source_id": "111-4111111-1111111",
                    "status": "placed",
                    "currency": "USD",
                    "lines": [
                        {
                            "id": "l1",
                            "title": "Sample Desk Lamp",
                            "quantity": 1,
                            "product_ids": [{"namespace": "gtin", "value": "00012345678905"}],
                        }
                    ],
                }
            ],
        }
    )
    assert ok_gtin.kind == "order_snapshot"

    # GPT #6: Iterator / set containers containing tampered models are rejected before Pydantic
    good_order = ObservedOrderInput(local_id="o1", status="placed", currency="USD")
    tampered_merchant = Merchant(name="Safe").model_copy(update={"name": canaries[1]})
    tampered_order = good_order.model_copy(update={"merchant": tampered_merchant})
    with pytest.raises(NormalizationError) as exc_iter:
        parse_observation(
            {
                **_base_meta("obs-r2-iter"),
                "kind": "order_snapshot",
                "orders": iter([tampered_order]),
            }
        )
    assert exc_iter.value.issues[0].code == "invalid_object"
    assert exc_iter.value.__cause__ is None
    assert exc_iter.value.__context__ is None

    # GPT #14 + Claude #5: Engine-level ValidationError also clears both __cause__ and __context__
    eng_ctx = NormalizationEngine()
    eng_ctx.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r2-ctx-1", observed_at="2026-01-10T10:00:00Z", scope="ctx-1", completeness="partial", replay_id="cap-ctx-1"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    lines=(ObservedOrderLineInput(id="l1", title="Item", quantity=1),),
                    lines_coverage="partial",
                ),
            ),
        )
    )
    with pytest.raises(NormalizationError) as exc_eng_val:
        eng_ctx.ingest(
            OrderSnapshotObservation(
                **_base_meta("obs-r2-ctx-2", observed_at="2026-01-11T10:00:00Z", scope="ctx-2", completeness="partial", replay_id="cap-ctx-2"),
                orders=(
                    ObservedOrderInput(
                        local_id="o1",
                        lines=(ObservedOrderLineInput(id="l1", cancelled_quantity=3),),
                        lines_coverage="partial",
                    ),
                ),
            )
        )
    assert exc_eng_val.value.__cause__ is None
    assert exc_eng_val.value.__context__ is None


def test_round2_links_promotion_withdrawal_replay_and_lifecycle_ordering() -> None:
    """Cover Round 2 findings GPT #1, #2, #3, #4 (Claude #1), and #7."""
    # GPT #1: Candidate allocation share & line quantity do NOT become confirmed without confirmed evidence
    eng1 = NormalizationEngine()
    eng1.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r2-1a", observed_at="2026-01-10T10:00:00Z", replay_id="cap-r2-1a"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-25.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_id="o1",
                                state="candidate",
                                basis="heuristic",
                                amount=MoneyMagnitude(amount=Decimal("12.00"), currency="USD"),
                            ),
                        ),
                        lines=(
                            LineLink(
                                order_id="o1",
                                line_id="l1",
                                state="candidate",
                                basis="heuristic",
                                amount=MoneyMagnitude(amount=Decimal("12.00"), currency="USD"),
                                quantity=2,
                            ),
                        ),
                    ),
                ),
            ),
        )
    )
    out_promo = eng1.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r2-1b", observed_at="2026-01-11T10:00:00Z", replay_id="cap-r2-1b"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-25.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(OrderLinkInput(order_id="o1", state="confirmed", basis="invoice", amount=None),),
                        lines=(LineLink(order_id="o1", line_id="l1", state="confirmed", basis="invoice", amount=None, quantity=None),),
                    ),
                ),
            ),
        )
    )
    assert out_promo.effect == "emit"
    promoted_links = out_promo.changes[0].record.data.links  # type: ignore[union-attr]
    assert promoted_links.orders[0].state == "confirmed"
    assert promoted_links.orders[0].amount is None
    assert promoted_links.lines[0].state == "confirmed"
    assert promoted_links.lines[0].amount is None
    assert promoted_links.lines[0].quantity is None

    # GPT #2: Stale unseen T2 observations must NOT resurrect links withdrawn at T3
    eng2 = NormalizationEngine()
    eng2.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r2-2a", observed_at="2026-01-10T10:00:00Z", replay_id="cap-r2-2a"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-20.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(order_id="o1", state="confirmed", basis="invoice"),
                            OrderLinkInput(order_id="o2", state="confirmed", basis="invoice"),
                        )
                    ),
                ),
            ),
        )
    )
    # T3 withdraw o1 (leaving nonempty [o2])
    eng2.ingest(
        LinkCorrectionObservation(
            **_base_meta("obs-r2-2b", observed_at="2026-01-12T10:00:00Z", replay_id="cap-r2-2b"),
            target_kind="charge",
            local_id="c1",
            orders=(OrderLinkInput(order_id="o2", state="confirmed", basis="invoice"),),
        )
    )
    # Unseen T2 capture still referencing [o1, o2] must NOT resurrect o1!
    out_stale_partial = eng2.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r2-2c", observed_at="2026-01-11T10:00:00Z", replay_id="cap-r2-2c"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-20.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(order_id="o1", state="confirmed", basis="invoice"),
                            OrderLinkInput(order_id="o2", state="confirmed", basis="invoice"),
                        )
                    ),
                ),
            ),
        )
    )
    assert out_stale_partial.effect == "noop"
    c1_2 = eng2.current_snapshot("amazon", "test-store", "charge", "c1")
    assert c1_2 is not None
    assert [lnk.order_id for lnk in c1_2.data.links.orders] == ["o2"]  # type: ignore[union-attr]

    # T4 withdraw ALL order links (orders=())
    eng2.ingest(
        LinkCorrectionObservation(
            **_base_meta("obs-r2-2d", observed_at="2026-01-14T10:00:00Z", replay_id="cap-r2-2d"),
            target_kind="charge",
            local_id="c1",
            orders=(),
        )
    )
    # Unseen T2.5 capture must NOT resurrect empty withdrawn orders!
    out_stale_empty = eng2.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r2-2e", observed_at="2026-01-13T10:00:00Z", replay_id="cap-r2-2e"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-20.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(OrderLinkInput(order_id="o2", state="confirmed", basis="invoice"),)
                    ),
                ),
            ),
        )
    )
    assert out_stale_empty.effect == "noop"
    c1_2b = eng2.current_snapshot("amazon", "test-store", "charge", "c1")
    assert c1_2b is not None
    assert c1_2b.data.links.orders == ()  # type: ignore[union-attr]

    # GPT #3: Reparsing original capture with later observed_at after retraction + restoration under NEW source_id
    eng3 = NormalizationEngine()
    out_3a = eng3.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r2-3a", observed_at="2026-01-10T10:00:00Z", scope="s3", replay_id="cap-r2-3"),
            transactions=(
                ObservedTransactionInput(
                    source_id="OLD",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-18.00"), currency="USD"),
                ),
            ),
        )
    )
    cid3 = out_3a.changes[0].record.id
    eng3.ingest(
        EntityRetractionObservation(
            **_base_meta("obs-r2-3b", observed_at="2026-01-11T10:00:00Z", scope="s3", replay_id="cap-r2-3-ret"),
            target_kind="charge",
            local_id=cid3,
        )
    )
    eng3.ingest(
        EntityRestorationObservation(
            **_base_meta("obs-r2-3c", observed_at="2026-01-12T10:00:00Z", scope="s3", replay_id="cap-r2-3-res"),
            target_kind="charge",
            local_id=cid3,
            transaction=ObservedTransactionInput(
                local_id=cid3,
                source_id="NEW",
                status="completed",
                amount=SignedMoneyInput(amount=Decimal("-18.00"), currency="USD"),
            ),
        )
    )
    # Reparse original capture cap-r2-3 with OLD source_id and LATER observed_at (T4 > T3)
    out_3d = eng3.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r2-3d", observed_at="2026-01-13T10:00:00Z", scope="s3", replay_id="cap-r2-3"),
            transactions=(
                ObservedTransactionInput(
                    source_id="OLD",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-18.00"), currency="USD"),
                ),
            ),
        )
    )
    assert out_3d.effect == "noop"
    active_3 = eng3.active_snapshots("amazon", "test-store")
    assert list(active_3.keys()) == [("charge", cid3)]
    assert active_3[("charge", cid3)].source_id == "NEW"

    # GPT #4 + Claude #1: Local-only forward references block auto-minting across AND within captures
    eng4 = NormalizationEngine()
    # Same-capture forward ref: anonymous charge at index 0, refund referencing c1 & o1 at index 1
    out_4a = eng4.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r2-4a", observed_at="2026-01-10T10:00:00Z", scope="s4a", replay_id="cap-r2-4a"),
            transactions=(
                ObservedTransactionInput(
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD"),
                ),
                ObservedTransactionInput(
                    local_id="r1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("5.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(OrderLinkInput(order_id="o1", state="confirmed", basis="invoice"),),
                        charges=(ChargeLink(charge_id="c1", state="confirmed", basis="invoice"),),
                    ),
                ),
            ),
        )
    )
    assert out_4a.changes[0].record.id != "c1"
    # Subsequent unrelated anonymous order must NOT mint o1
    out_4b = eng4.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r2-4b", observed_at="2026-01-11T10:00:00Z", scope="s4b", replay_id="cap-r2-4b"),
            orders=(ObservedOrderInput(source_id="SRC-UNRELATED-4", status="placed", currency="USD"),),
        )
    )
    assert out_4b.changes[0].record.id != "o1"
    rev4 = eng4.coverage_review("amazon", "test-store")
    unresolved_targets = {(u.link_type, u.target_order_id, u.target_charge_id) for u in rev4.unresolved_references}
    assert ("order", "o1", None) in unresolved_targets
    assert ("charge", None, "c1") in unresolved_targets

    # GPT #7: Out-of-order link correction and out-of-order restoration cannot undo newer lifecycle state
    eng7 = NormalizationEngine()
    eng7.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r2-7a", observed_at="2026-01-10T10:00:00Z", replay_id="cap-r2-7a"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-30.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(OrderLinkInput(order_id="o1", state="confirmed", basis="invoice"),)
                    ),
                ),
            ),
        )
    )
    # T3 link correction moves link to o3
    eng7.ingest(
        LinkCorrectionObservation(
            **_base_meta("obs-r2-7b", observed_at="2026-01-13T10:00:00Z", replay_id="cap-r2-7b"),
            target_kind="charge",
            local_id="c1",
            orders=(OrderLinkInput(order_id="o3", state="confirmed", basis="manual"),),
        )
    )
    # Unseen older T2 link correction must NOT overwrite T3!
    out_old_corr = eng7.ingest(
        LinkCorrectionObservation(
            **_base_meta("obs-r2-7c", observed_at="2026-01-12T10:00:00Z", replay_id="cap-r2-7c"),
            target_kind="charge",
            local_id="c1",
            orders=(OrderLinkInput(order_id="o2", state="confirmed", basis="manual"),),
        )
    )
    assert out_old_corr.effect == "noop"
    snap7 = eng7.current_snapshot("amazon", "test-store", "charge", "c1")
    assert snap7 is not None
    assert [lnk.order_id for lnk in snap7.data.links.orders] == ["o3"]  # type: ignore[union-attr]

    # Retract at T5, then unseen historical restoration dated T4 (< T5) must NOT reactivate!
    eng7.ingest(
        EntityRetractionObservation(
            **_base_meta("obs-r2-7d", observed_at="2026-01-15T10:00:00Z", replay_id="cap-r2-7d"),
            target_kind="charge",
            local_id="c1",
        )
    )
    out_old_res = eng7.ingest(
        EntityRestorationObservation(
            **_base_meta("obs-r2-7e", observed_at="2026-01-14T10:00:00Z", replay_id="cap-r2-7e"),
            target_kind="charge",
            local_id="c1",
            transaction=ObservedTransactionInput(
                local_id="c1",
                status="completed",
                amount=SignedMoneyInput(amount=Decimal("-30.00"), currency="USD"),
            ),
        )
    )
    assert out_old_res.effect == "noop"
    snap7_ret = eng7.current_snapshot("amazon", "test-store", "charge", "c1")
    assert snap7_ret is not None and snap7_ret.retracted is True


def test_round2_commutativity_multisets_tender_provenance_and_sequencer_guards() -> None:
    """Cover Round 2 findings GPT #8, #9, #10, #11, #12, #13 and Claude #2, #3."""
    # GPT #8: Different-scope partial+partial order lines merge commutatively regardless of arrival order
    p_t1 = OrderSnapshotObservation(
        **_base_meta("obs-r2-8a", observed_at="2026-01-10T10:00:00Z", scope="o1-part-1", completeness="partial", replay_id="cap-8a"),
        orders=(
            ObservedOrderInput(
                local_id="o1",
                status="placed",
                currency="USD",
                lines=(ObservedOrderLineInput(id="l1", title="First", quantity=1),),
                lines_coverage="partial",
            ),
        ),
    )
    p_t2 = OrderSnapshotObservation(
        **_base_meta("obs-r2-8b", observed_at="2026-01-11T10:00:00Z", scope="o1-part-2", completeness="partial", replay_id="cap-8b"),
        orders=(
            ObservedOrderInput(
                local_id="o1",
                status="placed",
                currency="USD",
                lines=(ObservedOrderLineInput(id="l2", title="Second", quantity=2),),
                lines_coverage="partial",
            ),
        ),
    )
    eng_fwd = NormalizationEngine()
    eng_fwd.ingest(p_t1)
    eng_fwd.ingest(p_t2)
    eng_rev = NormalizationEngine()
    eng_rev.ingest(p_t2)
    eng_rev.ingest(p_t1)
    snap_fwd = eng_fwd.derive_snapshot("amazon", "test-store", "order", "o1")
    snap_rev = eng_rev.derive_snapshot("amazon", "test-store", "order", "o1")
    assert snap_fwd is not None and snap_rev is not None
    assert snap_fwd.with_seq(1).to_public_dict() == snap_rev.with_seq(1).to_public_dict()
    assert [ln.id for ln in snap_fwd.data.lines] == ["l1", "l2"]  # type: ignore[union-attr]

    # GPT #9 + Claude #2, #3: Different-scope line merge preserves fresher fields & is commutative
    scope_a_t3 = OrderSnapshotObservation(
        **_base_meta("obs-r2-9a", observed_at="2026-01-13T10:00:00Z", scope="scope-a", view="order_details", completeness="complete", replay_id="cap-9a"),
        orders=(
            ObservedOrderInput(
                local_id="o1",
                status="shipped",
                currency="USD",
                lines=(ObservedOrderLineInput(id="l1", quantity=2),),
                lines_coverage="complete",
            ),
        ),
    )
    scope_b_t1 = OrderSnapshotObservation(
        **_base_meta("obs-r2-9b", observed_at="2026-01-11T10:00:00Z", scope="scope-b", view="order_history", completeness="partial", replay_id="cap-9b"),
        orders=(
            ObservedOrderInput(
                local_id="o1",
                status="placed",
                currency="USD",
                lines=(ObservedOrderLineInput(id="l1", title="Widget", quantity=1),),
                lines_coverage="partial",
            ),
        ),
    )
    e9_ab = NormalizationEngine()
    e9_ab.ingest(scope_a_t3)
    e9_ab.ingest(scope_b_t1)
    e9_ba = NormalizationEngine()
    e9_ba.ingest(scope_b_t1)
    e9_ba.ingest(scope_a_t3)
    s9_ab = e9_ab.current_snapshot("amazon", "test-store", "order", "o1")
    s9_ba = e9_ba.current_snapshot("amazon", "test-store", "order", "o1")
    assert s9_ab is not None and s9_ba is not None
    assert e9_ab.derive_snapshot("amazon", "test-store", "order", "o1") == e9_ba.derive_snapshot("amazon", "test-store", "order", "o1")
    assert s9_ab.data.to_public_dict() == s9_ba.data.to_public_dict()  # type: ignore[union-attr]
    assert s9_ab.data.lines[0].quantity == 2  # type: ignore[union-attr,index]
    assert s9_ab.data.coverage.lines.state == "complete"  # type: ignore[union-attr]
    assert s9_ab.data.coverage.lines.observed_at == "2026-01-13T10:00:00Z"  # type: ignore[union-attr]

    # GPT #10: Tied timestamps with equal completeness & parser_version resolve commutatively
    tie_a = OrderSnapshotObservation(
        **_base_meta("obs-r2-10a", observed_at="2026-01-10T10:00:00Z", scope="o1", completeness="complete", parser_version="p1", replay_id="cap-10a"),
        orders=(
            ObservedOrderInput(
                local_id="o1",
                status="placed",
                currency="USD",
                totals=(OrderTotal(label="Grand Total", value=MoneyMagnitude(amount=Decimal("10.00"), currency="USD"), scope="order", basis="before_tenders"),),
            ),
        ),
    )
    tie_b = OrderSnapshotObservation(
        **_base_meta("obs-r2-10b", observed_at="2026-01-10T10:00:00Z", scope="o1", completeness="complete", parser_version="p1", replay_id="cap-10b"),
        orders=(
            ObservedOrderInput(
                local_id="o1",
                status="shipped",
                currency="USD",
                totals=(OrderTotal(label="Grand Total", value=MoneyMagnitude(amount=Decimal("20.00"), currency="USD"), scope="order", basis="before_tenders"),),
            ),
        ),
    )
    e10_ab = NormalizationEngine()
    e10_ab.ingest(tie_a)
    e10_ab.ingest(tie_b)
    e10_ba = NormalizationEngine()
    e10_ba.ingest(tie_b)
    e10_ba.ingest(tie_a)
    s10_ab = e10_ab.current_snapshot("amazon", "test-store", "order", "o1")
    s10_ba = e10_ba.current_snapshot("amazon", "test-store", "order", "o1")
    assert s10_ab is not None and s10_ba is not None
    assert s10_ab.data.to_public_dict() == s10_ba.data.to_public_dict()  # type: ignore[union-attr]

    # GPT #11: Partial financial merges preserve repeated discounts and multi-currency totals
    eng11 = NormalizationEngine()
    eng11.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r2-11a", observed_at="2026-01-10T10:00:00Z", scope="s-11a", completeness="partial", replay_id="cap-11a"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    adjustments=(
                        OrderAdjustment(type="discount", amount=MoneyAdjustment(amount=Decimal("-5.00"), currency="USD")),
                        OrderAdjustment(type="discount", amount=MoneyAdjustment(amount=Decimal("-3.00"), currency="USD")),
                    ),
                    totals=(
                        OrderTotal(label="Grand Total", value=MoneyMagnitude(amount=Decimal("50.00"), currency="USD"), scope="order", basis="before_tenders"),
                        OrderTotal(label="Grand Total", value=MoneyMagnitude(amount=Decimal("45.00"), currency="EUR"), scope="order", basis="before_tenders"),
                    ),
                    adjustments_coverage="partial",
                    totals_coverage="partial",
                ),
            ),
        )
    )
    eng11.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r2-11b", observed_at="2026-01-11T10:00:00Z", scope="s-11b", completeness="partial", replay_id="cap-11b"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    adjustments=(
                        OrderAdjustment(type="tax", amount=MoneyAdjustment(amount=Decimal("4.00"), currency="USD")),
                    ),
                    totals=(
                        OrderTotal(label="Subtotal", value=MoneyMagnitude(amount=Decimal("46.00"), currency="USD"), scope="order", basis="before_tenders"),
                    ),
                    adjustments_coverage="partial",
                    totals_coverage="partial",
                ),
            ),
        )
    )
    s11 = eng11.current_snapshot("amazon", "test-store", "order", "o1")
    assert s11 is not None
    assert len(s11.data.adjustments) == 3  # type: ignore[union-attr]
    assert len(s11.data.totals) == 3  # type: ignore[union-attr]

    # GPT #12: Payment tender subfields track provenance independently (type, network, last4)
    eng12 = NormalizationEngine()
    eng12.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r2-12a", observed_at="2026-01-10T10:00:00Z", replay_id="cap-12a"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-15.00"), currency="USD"),
                    tender=TenderHint(type="card", last4="1111"),
                ),
            ),
        )
    )
    # T3 observes only card type -> must NOT advance last4 provenance to T3
    eng12.ingest(
        SparseSummaryObservation(
            **_base_meta("obs-r2-12b", observed_at="2026-01-12T10:00:00Z", completeness="partial", replay_id="cap-12b"),
            payment=ObservedPaymentSummaryInput(
                target_kind="charge",
                local_id="c1",
                tender=TenderHint(type="card"),
            ),
        )
    )
    # T2 explicitly observes last4="2222" -> must update last4 from "1111" to "2222"!
    out_12c = eng12.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r2-12c", observed_at="2026-01-11T10:00:00Z", replay_id="cap-12c"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-15.00"), currency="USD"),
                    tender=TenderHint(type="card", last4="2222"),
                ),
            ),
        )
    )
    assert out_12c.effect == "emit"
    assert out_12c.changes[0].record.data.tender.last4 == "2222"  # type: ignore[union-attr]

    # GPT #13: StreamSequencer rejects implicit restoration (tombstone -> active record with retracted=None)
    eng13 = NormalizationEngine()
    seq13 = StreamSequencer()
    o_init = eng13.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r2-13a", store_id="seq-imp", observed_at="2026-01-10T10:00:00Z", replay_id="cap-13a"),
            orders=(ObservedOrderInput(local_id="o1", status="placed", currency="USD"),),
        )
    )
    seq13.sequence("amazon", "seq-imp", o_init.changes)
    o_ret = eng13.ingest(
        EntityRetractionObservation(
            **_base_meta("obs-r2-13b", store_id="seq-imp", observed_at="2026-01-11T10:00:00Z", replay_id="cap-13b"),
            target_kind="order",
            local_id="o1",
        )
    )
    seq13.sequence("amazon", "seq-imp", o_ret.changes)
    assert seq13.stream_info("amazon", "seq-imp").high_water == 2
    bad_implicit = NormalizedChange(
        record=o_init.changes[0].record.model_copy(update={"rev": 3, "retracted": None}),
        observation_id="obs-bad-imp",
        replay_id="cap-bad-imp",
    )
    with pytest.raises(NormalizationError) as exc_imp:
        seq13.sequence("amazon", "seq-imp", (bad_implicit,))
    assert exc_imp.value.issues[0].code == "implicit_restoration"
    assert seq13.stream_info("amazon", "seq-imp").high_water == 2
    assert len(seq13.records("amazon", "seq-imp")) == 2


def test_round3_lifecycle_replays_links_scopes_totals_and_privacy() -> None:
    """Cover every verified Round 3 finding from Claude Opus 5.5 and GPT-6.3 Astra."""
    suite = load_fixture_suite()
    canaries = suite.get_case("08-privacy").definition["privacy_canaries"]["forbidden_substrings"]

    # Claude H1: Explicit correction clearing order/line/payment fields resists unseen older observations
    eng_h1 = NormalizationEngine()
    eng_h1.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r3-h1-1", observed_at="2026-01-10T10:00:00Z", replay_id="cap-h1-1"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    merchant=Merchant(name="Wrong Seller"),
                    lines=(ObservedOrderLineInput(id="l1", title="Wrong Title", quantity=1),),
                ),
            ),
        )
    )
    eng_h1.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r3-h1-2", observed_at="2026-01-12T10:00:00Z", replay_id="cap-h1-2"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    merchant=None,
                    lines=(ObservedOrderLineInput(id="l1", title=None, quantity=1),),
                    explicit_correction=True,
                ),
            ),
        )
    )
    out_h1_old = eng_h1.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r3-h1-3", observed_at="2026-01-11T10:00:00Z", replay_id="cap-h1-3"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    merchant=Merchant(name="Wrong Seller"),
                    lines=(ObservedOrderLineInput(id="l1", title="Wrong Title", quantity=1),),
                    lines_coverage="partial",
                ),
            ),
        )
    )
    assert out_h1_old.effect == "noop"
    s_h1 = eng_h1.current_snapshot("amazon", "test-store", "order", "o1")
    assert s_h1 is not None
    assert s_h1.data.merchant is None  # type: ignore[union-attr]
    assert s_h1.data.lines[0].title is None  # type: ignore[union-attr,index]

    # GPT #1: Reparsing an unchanged historical capture at a later observed_at must NOT regress state
    eng_g1 = NormalizationEngine()
    cap_pending = PaymentEventsObservation(
        **_base_meta("obs-r3-g1-1", observed_at="2026-01-10T10:00:00Z", replay_id="cap-g1-pending"),
        transactions=(
            ObservedTransactionInput(
                local_id="c1",
                status="pending",
                amount=SignedMoneyInput(amount=Decimal("-40.00"), currency="USD"),
                links=ObservedTransactionLinksInput(
                    orders=(OrderLinkInput(order_id="o1", state="confirmed", basis="invoice"),)
                ),
            ),
        ),
    )
    eng_g1.ingest(cap_pending)
    eng_g1.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r3-g1-2", observed_at="2026-01-11T10:00:00Z", replay_id="cap-g1-final"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-32.00"), currency="USD"),
                ),
            ),
        )
    )
    eng_g1.ingest(
        LinkCorrectionObservation(
            **_base_meta("obs-r3-g1-3", observed_at="2026-01-12T10:00:00Z", replay_id="cap-g1-withdraw"),
            target_kind="charge",
            local_id="c1",
            orders=(),
        )
    )
    # Reparse unchanged historical capture preserving its capture time (T10 < T11) -> safe noop!
    out_g1_reparse = eng_g1.ingest(
        cap_pending.model_copy(
            update={"observation_id": "obs-r3-g1-reparse", "parser_version": "p2"}
        )
    )
    assert out_g1_reparse.effect == "noop"
    c1_g1 = eng_g1.current_snapshot("amazon", "test-store", "charge", "c1")
    assert c1_g1 is not None
    assert c1_g1.data.status == "completed"  # type: ignore[union-attr]
    assert c1_g1.data.amount.amount == Decimal("-32.00")  # type: ignore[union-attr]
    assert c1_g1.data.links.orders == ()  # type: ignore[union-attr]

    # GPT #2: Reparsing A's old capture cannot overwrite B after source_id reuse
    eng_g2 = NormalizationEngine()
    out_a = eng_g2.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r3-g2-a1", observed_at="2026-01-10T10:00:00Z", scope="s2", replay_id="cap-a"),
            transactions=(
                ObservedTransactionInput(
                    source_id="SRC-REUSED",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-12.00"), currency="USD"),
                ),
            ),
        )
    )
    id_a = out_a.changes[0].record.id
    eng_g2.ingest(
        EntityRetractionObservation(
            **_base_meta("obs-r3-g2-a2", observed_at="2026-01-11T10:00:00Z", scope="s2", replay_id="cap-a-ret"),
            target_kind="charge",
            local_id=id_a,
        )
    )
    eng_g2.ingest(
        EntityRestorationObservation(
            **_base_meta("obs-r3-g2-a3", observed_at="2026-01-12T10:00:00Z", scope="s2", replay_id="cap-a-res"),
            target_kind="charge",
            local_id=id_a,
            transaction=ObservedTransactionInput(
                local_id=id_a,
                source_id="SRC-NEW",
                status="completed",
                amount=SignedMoneyInput(amount=Decimal("-12.00"), currency="USD"),
            ),
        )
    )
    out_b = eng_g2.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r3-g2-b1", observed_at="2026-01-13T10:00:00Z", scope="s2", replay_id="cap-b"),
            transactions=(
                ObservedTransactionInput(
                    source_id="SRC-REUSED",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-30.00"), currency="USD"),
                ),
            ),
        )
    )
    id_b = out_b.changes[0].record.id
    assert id_b != id_a
    # Reparse cap-a preserving its capture time (T10) -> routed to A (pre-restoration), MUST NOT touch B!
    out_a_reparse = eng_g2.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r3-g2-a4", observed_at="2026-01-10T10:00:00Z", parser_version="p2", scope="s2", replay_id="cap-a"),
            transactions=(
                ObservedTransactionInput(
                    source_id="SRC-REUSED",
                    status="pending",
                    amount=SignedMoneyInput(amount=Decimal("-12.00"), currency="USD"),
                ),
            ),
        )
    )
    assert out_a_reparse.effect == "noop"
    snap_b = eng_g2.current_snapshot("amazon", "test-store", "charge", id_b)
    assert snap_b is not None
    assert snap_b.data.amount.amount == Decimal("-30.00")  # type: ignore[union-attr]
    assert snap_b.data.status == "completed"  # type: ignore[union-attr]

    # GPT #3 + Claude M1 + Claude M2: Tied/stale evidence cannot undo explicit link corrections,
    # and tied-timestamp ordinary link merges are 100% commutative.
    eng_g3 = NormalizationEngine()
    eng_g3.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r3-g3-1", observed_at="2026-01-10T10:00:00Z", replay_id="cap-g3-1"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-25.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(order_id="o1", state="confirmed", basis="invoice", amount=MoneyMagnitude(amount=Decimal("10.00"), currency="USD")),
                            OrderLinkInput(order_id="o2", state="confirmed", basis="invoice", amount=MoneyMagnitude(amount=Decimal("15.00"), currency="USD")),
                        )
                    ),
                ),
            ),
        )
    )
    # T12 correction withdraws o1, clears o2 amount, demotes o2 to candidate
    eng_g3.ingest(
        LinkCorrectionObservation(
            **_base_meta("obs-r3-g3-2", observed_at="2026-01-12T10:00:00Z", parser_version="p1", replay_id="cap-g3-2"),
            target_kind="charge",
            local_id="c1",
            orders=(OrderLinkInput(order_id="o2", state="candidate", basis="manual", amount=None),),
        )
    )
    # Tied T12 ordinary observation (even with higher parser_version="p9") must NOT resurrect o1, amount, or confirmed state!
    out_g3_tied = eng_g3.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r3-g3-3", observed_at="2026-01-12T10:00:00Z", parser_version="p9", replay_id="cap-g3-3"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-25.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(order_id="o1", state="confirmed", basis="invoice", amount=MoneyMagnitude(amount=Decimal("10.00"), currency="USD")),
                            OrderLinkInput(order_id="o2", state="confirmed", basis="invoice", amount=MoneyMagnitude(amount=Decimal("15.00"), currency="USD")),
                        )
                    ),
                ),
            ),
        )
    )
    assert out_g3_tied.effect == "noop"
    c1_g3 = eng_g3.current_snapshot("amazon", "test-store", "charge", "c1")
    assert c1_g3 is not None
    assert [(l.order_id, l.state, l.amount) for l in c1_g3.data.links.orders] == [("o2", "candidate", None)]  # type: ignore[union-attr]

    # Claude M2: Tied ordinary link merges are commutative
    obs_x = PaymentEventsObservation(
        **_base_meta("obs-r3-m2-x", observed_at="2026-01-10T10:00:00Z", replay_id="cap-m2-x"),
        transactions=(
            ObservedTransactionInput(
                local_id="c1",
                status="completed",
                amount=SignedMoneyInput(amount=Decimal("-20.00"), currency="USD"),
                links=ObservedTransactionLinksInput(
                    orders=(OrderLinkInput(order_id="o1", state="confirmed", basis="invoice"),)
                ),
            ),
        ),
    )
    obs_y = PaymentEventsObservation(
        **_base_meta("obs-r3-m2-y", observed_at="2026-01-10T10:00:00Z", replay_id="cap-m2-y"),
        transactions=(
            ObservedTransactionInput(
                local_id="c1",
                status="completed",
                amount=SignedMoneyInput(amount=Decimal("-20.00"), currency="USD"),
                links=ObservedTransactionLinksInput(
                    orders=(
                        OrderLinkInput(order_id="o2", state="confirmed", basis="invoice"),
                        OrderLinkInput(order_id="o1", state="confirmed", basis="statement"),
                    )
                ),
            ),
        ),
    )
    em2_xy, em2_yx = NormalizationEngine(), NormalizationEngine()
    em2_xy.ingest(obs_x)
    em2_xy.ingest(obs_y)
    em2_yx.ingest(obs_y)
    em2_yx.ingest(obs_x)
    assert em2_xy.current_snapshot("amazon", "test-store", "charge", "c1").data.to_public_dict() == (  # type: ignore[union-attr]
        em2_yx.current_snapshot("amazon", "test-store", "charge", "c1").data.to_public_dict()  # type: ignore[union-attr]
    )

    # GPT #4 + Claude M3 + Claude L1: Street address rejected on source_id & multi-order local_id;
    # real EAN-13/JAN barcodes starting with 4 accepted; generic session/cookie tokens rejected cleanly.
    addr_canary = canaries[0]
    for bad_field in ("source_id", "local_id"):
        with pytest.raises(NormalizationError) as exc_addr:
            NormalizationEngine().ingest(
                {
                    **_base_meta("obs-r3-addr"),
                    "kind": "order_snapshot",
                    "orders": [
                        {bad_field: addr_canary, "status": "placed", "currency": "USD"},
                        {"local_id": "o2", "status": "placed", "currency": "USD"},
                    ],
                }
            )
        assert exc_addr.value.issues[0].code == "disallowed_sensitive_content"
        assert addr_canary.lower() not in str(exc_addr.value).lower()
        assert exc_addr.value.__context__ is None

    # German & Japanese EAN-13/JAN barcodes starting with 4 + normal cookie/session product titles stay allowed
    ean_obs = parse_observation(
        {
            **_base_meta("obs-r3-ean13"),
            "kind": "order_snapshot",
            "orders": [
                {
                    "local_id": "o1",
                    "status": "placed",
                    "currency": "USD",
                    "lines": [
                        {
                            "id": "l1",
                            "title": "Chocolate Chip Cookie Mix",
                            "quantity": 1,
                            "product_ids": [{"namespace": "gtin", "value": "4006381333931"}],
                        },
                        {
                            "id": "l2",
                            "title": "Session IPA 12-Pack",
                            "quantity": 1,
                            "product_ids": [{"namespace": "gtin", "value": "4901234567894"}],
                        },
                    ],
                }
            ],
        }
    )
    assert ean_obs.kind == "order_snapshot"

    # Structured Cookie/Session headers are rejected by the safety net; benign identifiers pass
    for hdr_tok in ("Cookie: session_id=abc123", "session-token=xyz987", "Set-Cookie: sid=12345"):
        with pytest.raises(NormalizationError) as exc_tok:
            parse_observation(
                {
                    **_base_meta("obs-r3-tok"),
                    "kind": "order_snapshot",
                    "orders": [{"local_id": "o1", "source_id": hdr_tok, "status": "placed", "currency": "USD"}],
                }
            )
        assert exc_tok.value.issues[0].code == "disallowed_sensitive_content"

    # GPT #5: Forward-referenced line_id is reserved against anonymous line minting
    eng_g5 = NormalizationEngine()
    eng_g5.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r3-g5-1", observed_at="2026-01-10T10:00:00Z", replay_id="cap-g5-1"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(
                        lines=(LineLink(order_id="o1", line_id="l1", state="confirmed", basis="invoice"),)
                    ),
                ),
            ),
        )
    )
    out_g5_o = eng_g5.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r3-g5-2", observed_at="2026-01-11T10:00:00Z", replay_id="cap-g5-2"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    lines=(ObservedOrderLineInput(title="Unrelated Anonymous Item", quantity=1),),
                ),
            ),
        )
    )
    assert out_g5_o.changes[0].record.data.lines[0].id != "l1"  # type: ignore[union-attr,index]
    rev_g5 = eng_g5.coverage_review("amazon", "test-store")
    assert any(u.link_type == "line" and u.target_line_id == "l1" for u in rev_g5.unresolved_references)

    # GPT #6: Repeated same-label USD totals & multi-scope partial merge
    eng_g6a = NormalizationEngine()
    eng_g6a.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r3-g6a-1", observed_at="2026-01-10T10:00:00Z", scope="s-a", completeness="partial", replay_id="cap-g6a-1"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    totals=(
                        OrderTotal(label="Grand Total", value=MoneyMagnitude(amount=Decimal("10.00"), currency="USD"), scope="order", basis="before_tenders"),
                        OrderTotal(label="Grand Total", value=MoneyMagnitude(amount=Decimal("20.00"), currency="USD"), scope="order", basis="before_tenders"),
                    ),
                    totals_coverage="partial",
                ),
            ),
        )
    )
    eng_g6a.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r3-g6a-2", observed_at="2026-01-11T10:00:00Z", scope="s-b", completeness="partial", replay_id="cap-g6a-2"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    totals=(
                        OrderTotal(label="Grand Total", value=MoneyMagnitude(amount=Decimal("20.00"), currency="USD"), scope="order", basis="before_tenders"),
                    ),
                    totals_coverage="partial",
                ),
            ),
        )
    )
    s_g6a = eng_g6a.current_snapshot("amazon", "test-store", "order", "o1")
    assert sorted(t.value.amount for t in s_g6a.data.totals) == [Decimal("10.00"), Decimal("20.00")]  # type: ignore[union-attr]

    eng_g6b = NormalizationEngine()
    eng_g6b.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r3-g6b-1", observed_at="2026-01-10T10:00:00Z", scope="s-gt", completeness="partial", replay_id="cap-g6b-1"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    totals=(OrderTotal(label="Grand Total", value=MoneyMagnitude(amount=Decimal("10.00"), currency="USD"), scope="order", basis="before_tenders"),),
                    totals_coverage="partial",
                ),
            ),
        )
    )
    eng_g6b.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r3-g6b-3", observed_at="2026-01-12T10:00:00Z", scope="s-tax", completeness="partial", replay_id="cap-g6b-3"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    totals=(OrderTotal(label="Tax", value=MoneyMagnitude(amount=Decimal("3.00"), currency="USD"), scope="order", basis="before_tenders"),),
                    totals_coverage="partial",
                ),
            ),
        )
    )
    eng_g6b.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r3-g6b-2", observed_at="2026-01-11T10:00:00Z", scope="s-gt", completeness="partial", replay_id="cap-g6b-2"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    totals=(OrderTotal(label="Grand Total", value=MoneyMagnitude(amount=Decimal("12.00"), currency="USD"), scope="order", basis="before_tenders"),),
                    totals_coverage="partial",
                ),
            ),
        )
    )
    s_g6b = eng_g6b.current_snapshot("amazon", "test-store", "order", "o1")
    totals_map = {t.label: t.value.amount for t in s_g6b.data.totals}  # type: ignore[union-attr]
    assert totals_map == {"Grand Total": Decimal("12.00"), "Tax": Decimal("3.00")}

    # GPT #7: 3-observation multi-scope permutation invariance (newer complete slot wins deterministically)
    obs_sa = OrderSnapshotObservation(
        **_base_meta("obs-r3-g7-a", observed_at="2026-01-10T10:00:00Z", scope="scope-A", completeness="complete", replay_id="cap-g7-a"),
        orders=(ObservedOrderInput(local_id="o1", status="placed", currency="USD", lines=(ObservedOrderLineInput(id="la", title="A", quantity=1),), lines_coverage="complete"),),
    )
    obs_sb1 = OrderSnapshotObservation(
        **_base_meta("obs-r3-g7-b1", observed_at="2026-01-11T10:00:00Z", scope="scope-B", completeness="partial", replay_id="cap-g7-b1"),
        orders=(ObservedOrderInput(local_id="o1", status="placed", currency="USD", lines=(ObservedOrderLineInput(id="lb", title="B", quantity=1),), lines_coverage="partial"),),
    )
    obs_sb2 = OrderSnapshotObservation(
        **_base_meta("obs-r3-g7-b2", observed_at="2026-01-12T10:00:00Z", scope="scope-B", completeness="complete", replay_id="cap-g7-b2"),
        orders=(ObservedOrderInput(local_id="o1", status="placed", currency="USD", lines=(ObservedOrderLineInput(id="lb", title="B", quantity=1),), lines_coverage="complete"),),
    )
    e7_1, e7_2 = NormalizationEngine(), NormalizationEngine()
    for o in (obs_sa, obs_sb1, obs_sb2):
        e7_1.ingest(o)
    for o in (obs_sb1, obs_sb2, obs_sa):
        e7_2.ingest(o)
    assert e7_1.derive_snapshot("amazon", "test-store", "order", "o1") == e7_2.derive_snapshot("amazon", "test-store", "order", "o1")
    d7_1 = e7_1.derive_snapshot("amazon", "test-store", "order", "o1").data.to_public_dict()  # type: ignore[union-attr]
    assert [ln["id"] for ln in d7_1["lines"]] == ["lb"]
    assert d7_1["coverage"]["lines"]["state"] == "complete"
    assert d7_1["coverage"]["lines"]["scope"] == "scope-B"

    # GPT #8: Tied complete line observations resolve deterministically in both arrival orders
    obs_t1 = OrderSnapshotObservation(
        **_base_meta("obs-r3-g8-1", observed_at="2026-01-10T10:00:00Z", scope="o1", completeness="complete", replay_id="cap-g8-1"),
        orders=(ObservedOrderInput(local_id="o1", status="placed", currency="USD", lines=(ObservedOrderLineInput(id="l1", title="Widget"),), lines_coverage="complete"),),
    )
    obs_t2 = OrderSnapshotObservation(
        **_base_meta("obs-r3-g8-2", observed_at="2026-01-10T10:00:00Z", scope="o1", completeness="complete", replay_id="cap-g8-2"),
        orders=(ObservedOrderInput(local_id="o1", status="placed", currency="USD", lines=(ObservedOrderLineInput(id="l1", quantity=2),), lines_coverage="complete"),),
    )
    e8_1, e8_2 = NormalizationEngine(), NormalizationEngine()
    e8_1.ingest(obs_t1)
    e8_1.ingest(obs_t2)
    e8_2.ingest(obs_t2)
    e8_2.ingest(obs_t1)
    assert e8_1.derive_snapshot("amazon", "test-store", "order", "o1") == e8_2.derive_snapshot("amazon", "test-store", "order", "o1")

    # GPT #9, #10 & Claude L2: Pre-restoration payment observations, repeated retractions, older restoration noop
    eng_lc = NormalizationEngine()
    eng_lc.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r3-lc-1", observed_at="2026-01-10T10:00:00Z", replay_id="cap-lc-1"),
            transactions=(ObservedTransactionInput(local_id="c1", status="completed", amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD")),),
        )
    )
    eng_lc.ingest(EntityRetractionObservation(**_base_meta("obs-r3-lc-ret1", observed_at="2026-01-13T10:00:00Z", replay_id="cap-lc-ret1"), target_kind="charge", local_id="c1"))
    # Repeated retraction at T15 advances retracted_at to T15
    eng_lc.ingest(EntityRetractionObservation(**_base_meta("obs-r3-lc-ret2", observed_at="2026-01-15T10:00:00Z", replay_id="cap-lc-ret2"), target_kind="charge", local_id="c1"))
    # Unseen restoration at T14 (< T15) must NOT reactivate!
    out_lc_oldres = eng_lc.ingest(
        EntityRestorationObservation(
            **_base_meta("obs-r3-lc-res14", observed_at="2026-01-14T10:00:00Z", replay_id="cap-lc-res14"),
            target_kind="charge",
            local_id="c1",
            transaction=ObservedTransactionInput(local_id="c1", status="completed", amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD")),
        )
    )
    assert out_lc_oldres.effect == "noop"
    assert eng_lc.current_snapshot("amazon", "test-store", "charge", "c1").retracted is True  # type: ignore[union-attr]

    # Restore at T16 WITHOUT links
    eng_lc.ingest(
        EntityRestorationObservation(
            **_base_meta("obs-r3-lc-res16", observed_at="2026-01-16T10:00:00Z", replay_id="cap-lc-res16"),
            target_kind="charge",
            local_id="c1",
            transaction=ObservedTransactionInput(local_id="c1", status="completed", amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD")),
        )
    )
    # Unseen pre-restoration T12 payment observation must NOT repopulate links!
    out_lc_pre = eng_lc.ingest(
        PaymentEventsObservation(
            **_base_meta("obs-r3-lc-pre12", observed_at="2026-01-12T10:00:00Z", replay_id="cap-lc-pre12"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c1",
                    status="completed",
                    amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD"),
                    links=ObservedTransactionLinksInput(orders=(OrderLinkInput(order_id="o1", state="confirmed", basis="invoice"),)),
                ),
            ),
        )
    )
    assert out_lc_pre.effect == "noop"
    assert eng_lc.current_snapshot("amazon", "test-store", "charge", "c1").data.links.orders is None  # type: ignore[union-attr]

    # Claude L2: Unseen older restoration at T14 arriving while active after T16 restoration is safe noop
    out_lc_older_active = eng_lc.ingest(
        EntityRestorationObservation(
            **_base_meta("obs-r3-lc-res14b", observed_at="2026-01-14T12:00:00Z", replay_id="cap-lc-res14b"),
            target_kind="charge",
            local_id="c1",
            transaction=ObservedTransactionInput(local_id="c1", status="completed", amount=SignedMoneyInput(amount=Decimal("-10.00"), currency="USD")),
        )
    )
    assert out_lc_older_active.effect == "noop"

    # GPT #11: Planned-tender merge never combines incompatible funding types
    eng_g11 = NormalizationEngine()
    eng_g11.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r3-g11-1", observed_at="2026-01-10T10:00:00Z", scope="s-pt1", completeness="partial", replay_id="cap-g11-1"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    planned_tenders=(
                        PlannedTender(id="pt1", type="card", network="Visa", last4="4242", amount=MoneyMagnitude(amount=Decimal("12.00"), currency="USD")),
                    ),
                    planned_tenders_coverage="partial",
                ),
            ),
        )
    )
    eng_g11.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-r3-g11-2", observed_at="2026-01-11T10:00:00Z", scope="s-pt2", completeness="partial", replay_id="cap-g11-2"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    planned_tenders=(PlannedTender(id="pt1", type="gift_card", amount=None),),
                    planned_tenders_coverage="partial",
                ),
            ),
        )
    )
    pt1 = eng_g11.current_snapshot("amazon", "test-store", "order", "o1").data.planned_tenders[0]  # type: ignore[union-attr,index]
    assert pt1.type == "gift_card"
    assert pt1.network is None
    assert pt1.last4 is None
    assert pt1.amount is None


def test_slot_engine_stale_ingest_replay_view_precedence_and_line_reappearance() -> None:
    """Verify core slot-engine invariants: stale ingest, unchanged replay, view precedence, line lifecycle, and PAN safety net."""
    # 1. Stale-ingest test: older capture arriving after newer capture for the same slot changes nothing.
    eng_stale = NormalizationEngine()
    newer = OrderSnapshotObservation(
        **_base_meta("obs-new", observed_at="2026-01-12T10:00:00Z", view="order_details", scope="o1", replay_id="cap-new"),
        orders=(
            ObservedOrderInput(
                local_id="o1",
                status="delivered",
                currency="USD",
                lines=(ObservedOrderLineInput(id="l1", title="Desk Lamp", quantity=1),),
                lines_coverage="complete",
            ),
        ),
    )
    older = OrderSnapshotObservation(
        **_base_meta("obs-old", observed_at="2026-01-10T10:00:00Z", view="order_details", scope="o1", replay_id="cap-old"),
        orders=(
            ObservedOrderInput(
                local_id="o1",
                status="placed",
                currency="USD",
                lines=(ObservedOrderLineInput(id="l1", title="Old Title", quantity=2),),
                lines_coverage="complete",
            ),
        ),
    )
    assert eng_stale.ingest(newer).effect == "emit"
    before_derived = eng_stale.derive_snapshots("amazon", "test-store")
    stale_out = eng_stale.ingest(older)
    assert stale_out.effect == "noop"
    assert stale_out.changes == ()
    assert eng_stale.derive_snapshots("amazon", "test-store") == before_derived

    # 2. Replay test: re-ingesting the same observations (exact or semantically unchanged later capture) emits zero revisions.
    assert eng_stale.ingest(newer).effect == "noop"
    same_sem_later = newer.model_copy(
        update={
            "observation_id": "obs-new-replay",
            "observed_at": "2026-01-15T10:00:00Z",
            "replay_id": "cap-new-2",
        }
    )
    assert eng_stale.ingest(same_sem_later).effect == "noop"
    assert eng_stale.current_snapshot("amazon", "test-store", "order", "o1").rev == 1  # type: ignore[union-attr]

    # 3. View precedence test: later sparser order_history summary writes to its own slot and never overwrites
    #    earlier richer printable_invoice lines/totals/tenders, while advancing order status.
    eng_vp = NormalizationEngine()
    invoice_obs = OrderSnapshotObservation(
        **_base_meta("obs-inv", observed_at="2026-01-10T10:00:00Z", view="printable_invoice", scope="o1", replay_id="cap-inv"),
        orders=(
            ObservedOrderInput(
                local_id="o1",
                placed="2026-01-10",
                status="placed",
                currency="USD",
                merchant=Merchant(name="Example Marketplace"),
                lines=(
                    ObservedOrderLineInput(id="l1", title="Ceramic Mug", quantity=2, unit_price=MoneyMagnitude(amount=Decimal("10.00"), currency="USD")),
                ),
                totals=(
                    OrderTotal(label="Grand Total", value=MoneyMagnitude(amount=Decimal("20.00"), currency="USD"), scope="order", basis="before_tenders"),
                ),
                lines_coverage="complete",
                totals_coverage="complete",
            ),
        ),
    )
    summary_obs = SparseSummaryObservation(
        **_base_meta("obs-hist", observed_at="2026-01-14T10:00:00Z", view="order_history", scope="o1", replay_id="cap-hist"),
        order=ObservedOrderInput(
            local_id="o1",
            status="delivered",
            currency="USD",
            totals=(
                OrderTotal(label="Grand Total", value=MoneyMagnitude(amount=Decimal("99.99"), currency="USD"), scope="order", basis="unknown"),
            ),
            totals_coverage="complete",
        ),
    )
    eng_vp.ingest(invoice_obs)
    out_vp = eng_vp.ingest(summary_obs)
    assert out_vp.effect == "emit"
    vp_snap = eng_vp.derive_snapshot("amazon", "test-store", "order", "o1")
    assert vp_snap is not None
    assert vp_snap.data.status == "delivered"  # type: ignore[union-attr]
    assert len(vp_snap.data.lines) == 1  # type: ignore[union-attr,arg-type]
    assert vp_snap.data.totals[0].value.amount == Decimal("20.00")  # type: ignore[union-attr,index]
    # Reversed ingestion order yields byte-identical derived snapshot!
    eng_vp_rev = NormalizationEngine()
    eng_vp_rev.ingest(summary_obs)
    eng_vp_rev.ingest(invoice_obs)
    assert eng_vp_rev.derive_snapshot("amazon", "test-store", "order", "o1") == vp_snap

    # 4. Line disappearance and reappearance + omission never retracts entity (Rule 5).
    eng_line = NormalizationEngine()
    eng_line.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-ln-1", observed_at="2026-01-10T10:00:00Z", scope="o1", replay_id="cap-ln-1"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    lines=(
                        ObservedOrderLineInput(id="l1", title="Item A", quantity=1),
                        ObservedOrderLineInput(id="l2", title="Item B", quantity=1),
                    ),
                    lines_coverage="complete",
                ),
            ),
        )
    )
    # Newer complete capture omitting l2 removes l2 (rev 2)
    out_drop = eng_line.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-ln-2", observed_at="2026-01-11T10:00:00Z", scope="o1", replay_id="cap-ln-2"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    lines=(ObservedOrderLineInput(id="l1", title="Item A", quantity=1),),
                    lines_coverage="complete",
                ),
            ),
        )
    )
    assert out_drop.effect == "emit"
    assert [ln.id for ln in out_drop.changes[0].record.data.lines] == ["l1"]  # type: ignore[union-attr]
    # Later complete capture restoring l2 brings l2 back (rev 3)
    out_back = eng_line.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-ln-3", observed_at="2026-01-12T10:00:00Z", scope="o1", replay_id="cap-ln-3"),
            orders=(
                ObservedOrderInput(
                    local_id="o1",
                    status="placed",
                    currency="USD",
                    lines=(
                        ObservedOrderLineInput(id="l1", title="Item A", quantity=1),
                        ObservedOrderLineInput(id="l2", title="Item B", quantity=1),
                    ),
                    lines_coverage="complete",
                ),
            ),
        )
    )
    assert out_back.effect == "emit"
    assert [ln.id for ln in out_back.changes[0].record.data.lines] == ["l1", "l2"]  # type: ignore[union-attr]
    # Omitting o1 from a later multi-order capture NEVER retracts o1!
    eng_line.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-ln-omit", observed_at="2026-01-13T10:00:00Z", scope="page-1", replay_id="cap-ln-4"),
            orders=(ObservedOrderInput(local_id="o2", status="placed", currency="USD"),),
        )
    )
    o1_still = eng_line.derive_snapshot("amazon", "test-store", "order", "o1")
    assert o1_still is not None and o1_still.retracted is not True

    # 5. Privacy safety net: 13-digit Visa PAN rejected everywhere, EAN-13 barcode allowed on ProductId,
    #    benign cookie/session product titles allowed.
    with pytest.raises(NormalizationError) as exc_visa13:
        parse_observation(
            {
                **_base_meta("obs-visa-13"),
                "kind": "order_snapshot",
                "orders": [{"local_id": "o1", "source_id": "4111111111111", "status": "placed", "currency": "USD"}],
            }
        )
    assert exc_visa13.value.issues[0].code == "disallowed_sensitive_content"
    assert "4111111111111" not in str(exc_visa13.value)

    ok_benign = parse_observation(
        {
            **_base_meta("obs-benign-cookie"),
            "kind": "order_snapshot",
            "orders": [
                {
                    "local_id": "o1",
                    "source_id": "order_session_2024",
                    "status": "placed",
                    "currency": "USD",
                    "lines": [
                        {
                            "id": "l1",
                            "title": "Hot_Cookie_Mold",
                            "quantity": 1,
                            "product_ids": [{"namespace": "ean13", "value": "4006381333931"}],
                        }
                    ],
                }
            ],
        }
    )
    assert ok_benign.kind == "order_snapshot"
