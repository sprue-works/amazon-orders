"""Unit, boundary, privacy, merge, continuity, and sequencing tests for amazon_orders.normalize."""

from __future__ import annotations

import datetime as dt
from decimal import Decimal
import json
import subprocess
import sys
from types import MappingProxyType

import pytest

from amazon_orders.contract import (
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
    EmptyStoreInitObservation,
    EntityRestorationObservation,
    EntityRetractionObservation,
    LinkCorrectionObservation,
    Merchant,
    MoneyAdjustment,
    MoneyMagnitude,
    NormalizationEngine,
    NormalizationError,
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
    parse_observation,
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

    # Newer non-restoration observation cannot implicitly resurrect o1!
    with pytest.raises(NormalizationError) as exc_info:
        engine.ingest(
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
    assert exc_info.value.issues[0].code == "entity_retracted"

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

    # Replaying the exact restoration observation is an idempotent no-op.
    assert engine.ingest(restore_obs).effect == "noop"

    # Restoring an active entity with a new replay_id is rejected as entity_not_retracted.
    with pytest.raises(NormalizationError) as exc_info:
        engine.ingest(restore_obs.model_copy(update={"observation_id": "obs-restore-2", "replay_id": "r-restore-2"}))
    assert exc_info.value.issues[0].code == "entity_not_retracted"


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
    conflicting_rest = rest.model_copy(
        update={
            "observation_id": "obs-res-c1-conflict",
            "transaction": rest.transaction.model_copy(  # type: ignore[union-attr]
                update={"amount": SignedMoneyInput(amount=Decimal("-99.00"), currency="USD")}
            ),
        }
    )
    with pytest.raises(NormalizationError) as exc_info:
        engine2.ingest(conflicting_rest)
    assert exc_info.value.issues[0].code == "entity_not_retracted"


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
    # Earlier observation with placed="2026-01-09" fills the missing placed date cleanly
    o_fill = engine.ingest(
        OrderSnapshotObservation(
            **_base_meta("obs-pl-2", observed_at="2026-01-09T12:00:00Z", replay_id="cap-2"),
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
