"""End-to-end verification of NormalizationEngine against all 15 offline v1 fixture cases."""

from __future__ import annotations

from decimal import Decimal
import json
from pathlib import Path
from typing import Any

import pytest

from amazon_orders.contract import (
    canonical_json,
    create_contract_validator,
    parse_json_lines_strict,
    parse_json_strict,
)
from amazon_orders.fixtures import FixtureCase, load_fixture_suite
from amazon_orders.fixtures.suite import (
    _derive_link_reconsideration,
    _evaluate_assertion,
    _snapshot_state_from_records,
)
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
    ManualObservation,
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
)


def _record_to_order_input(
    rec: dict[str, Any],
    *,
    explicit_correction: bool = False,
) -> ObservedOrderInput:
    """Build an allowlisted ObservedOrderInput from a fixture order record's data."""
    data = rec["data"]
    cov = data["coverage"]
    kwargs: dict[str, Any] = {
        "local_id": rec["id"],
        "source_id": rec["source_id"],
        "placed": data["placed"],
        "status": data["status"],
        "currency": data["currency"],
        "explicit_correction": explicit_correction,
    }
    if "merchant" in data and data["merchant"] is not None:
        kwargs["merchant"] = Merchant(name=data["merchant"]["name"])
    if data["lines"] is not None:
        lines_list: list[ObservedOrderLineInput] = []
        for ln in data["lines"]:
            ln_kw: dict[str, Any] = {
                "id": ln["id"],
                "title": ln["title"],
                "quantity": ln["quantity"],
            }
            if "cancelled_quantity" in ln and ln["cancelled_quantity"] is not None:
                ln_kw["cancelled_quantity"] = ln["cancelled_quantity"]
            if "unit_price" in ln and ln["unit_price"] is not None:
                ln_kw["unit_price"] = MoneyMagnitude(
                    amount=Decimal(ln["unit_price"]["amount"]),
                    currency=ln["unit_price"]["currency"],
                )
            if "extended_price" in ln and ln["extended_price"] is not None:
                ln_kw["extended_price"] = MoneyMagnitude(
                    amount=Decimal(ln["extended_price"]["amount"]),
                    currency=ln["extended_price"]["currency"],
                )
            if "product_ids" in ln and ln["product_ids"] is not None:
                ln_kw["product_ids"] = tuple(
                    ProductId(namespace=p["namespace"], value=p["value"])
                    for p in ln["product_ids"]
                )
            lines_list.append(ObservedOrderLineInput(**ln_kw))
        kwargs["lines"] = tuple(lines_list)
        kwargs["lines_coverage"] = cov["lines"]["state"]
        kwargs["section_scope"] = cov["lines"]["scope"]
    else:
        kwargs["lines"] = None
        kwargs["lines_coverage"] = "unknown"

    if data["delivery_groups"] is not None:
        kwargs["delivery_groups"] = tuple(
            DeliveryGroup(
                id=g["id"],
                status=g["status"],
                lines=(
                    None
                    if g["lines"] is None
                    else tuple(
                        DeliveryGroupLineRef(line_id=r["line_id"], quantity=r["quantity"])
                        for r in g["lines"]
                    )
                ),
            )
            for g in data["delivery_groups"]
        )
    else:
        kwargs["delivery_groups"] = None
    if "delivery_groups" in cov:
        kwargs["delivery_groups_coverage"] = cov["delivery_groups"]["state"]

    if data["adjustments"] is not None:
        kwargs["adjustments"] = tuple(
            OrderAdjustment(
                type=a["type"],
                amount=MoneyAdjustment(
                    amount=Decimal(a["amount"]["amount"]),
                    currency=a["amount"]["currency"],
                ),
                line_id=a.get("line_id"),
                delivery_group_id=a.get("delivery_group_id"),
            )
            for a in data["adjustments"]
        )
    else:
        kwargs["adjustments"] = None
    if "adjustments" in cov:
        kwargs["adjustments_coverage"] = cov["adjustments"]["state"]

    if data["planned_tenders"] is not None:
        kwargs["planned_tenders"] = tuple(
            PlannedTender(
                id=pt["id"],
                type=pt["type"],
                network=pt.get("network"),
                last4=pt.get("last4"),
                amount=(
                    None
                    if pt["amount"] is None
                    else MoneyMagnitude(
                        amount=Decimal(pt["amount"]["amount"]),
                        currency=pt["amount"]["currency"],
                    )
                ),
            )
            for pt in data["planned_tenders"]
        )
        kwargs["planned_tenders_coverage"] = cov["planned_tenders"]["state"]
    else:
        kwargs["planned_tenders"] = None
        kwargs["planned_tenders_coverage"] = "unknown"

    if data["totals"] is not None:
        tot_list: list[OrderTotal] = []
        for t in data["totals"]:
            t_kw: dict[str, Any] = {
                "label": t["label"],
                "value": MoneyMagnitude(
                    amount=Decimal(t["value"]["amount"]),
                    currency=t["value"]["currency"],
                ),
                "scope": t["scope"],
                "basis": t["basis"],
            }
            if "delivery_group_id" in t:
                t_kw["delivery_group_id"] = t["delivery_group_id"]
            if "applied_tender_ids" in t:
                t_kw["applied_tender_ids"] = (
                    None if t["applied_tender_ids"] is None else tuple(t["applied_tender_ids"])
                )
            tot_list.append(OrderTotal(**t_kw))
        kwargs["totals"] = tuple(tot_list)
    else:
        kwargs["totals"] = None
    if "totals" in cov:
        kwargs["totals_coverage"] = cov["totals"]["state"]
        if "section_scope" not in kwargs and cov["totals"]["state"] != "unknown":
            kwargs["section_scope"] = cov["totals"]["scope"]

    if "extensions" in rec and rec["extensions"] is not None:
        amz = rec["extensions"].get("amazon")
        if isinstance(amz, dict):
            kwargs["extensions"] = AllowedExtensions(
                amazon=AmazonExtension(subscribe_and_save=amz.get("subscribe_and_save"))
            )
    return ObservedOrderInput(**kwargs)


def _record_to_tx_input(
    rec: dict[str, Any],
    *,
    capture_row_index: int | None = None,
    use_local_id: bool = True,
    explicit_correction: bool = False,
) -> ObservedTransactionInput:
    """Build an allowlisted ObservedTransactionInput from a fixture charge/refund record."""
    data = rec["data"]
    links = data["links"]
    orders_links = (
        None
        if links["orders"] is None
        else tuple(
            OrderLinkInput(
                order_id=lnk["order_id"],
                state=lnk["state"],
                basis=lnk["basis"],
                amount=(
                    None
                    if lnk.get("amount") is None
                    else MoneyMagnitude(
                        amount=Decimal(lnk["amount"]["amount"]),
                        currency=lnk["amount"]["currency"],
                    )
                ),
            )
            for lnk in links["orders"]
        )
    )
    links_kw: dict[str, Any] = {
        "orders": orders_links,
        "lines": links["lines"],
        "delivery_groups": links["delivery_groups"],
    }
    if rec["kind"] == "refund":
        links_kw["charges"] = (
            None
            if links["charges"] is None
            else tuple(
                ChargeLink(
                    charge_id=lnk["charge_id"],
                    state=lnk["state"],
                    basis=lnk["basis"],
                    amount=(
                        None
                        if lnk.get("amount") is None
                        else MoneyMagnitude(
                            amount=Decimal(lnk["amount"]["amount"]),
                            currency=lnk["amount"]["currency"],
                        )
                    ),
                )
                for lnk in links["charges"]
            )
        )

    tender = (
        None
        if data["tender"] is None
        else TenderHint(
            type=data["tender"]["type"],
            network=data["tender"].get("network"),
            last4=data["tender"].get("last4"),
        )
    )
    return ObservedTransactionInput(
        tx_kind=rec["kind"],
        local_id=rec["id"] if use_local_id else None,
        source_id=rec["source_id"],
        capture_row_index=capture_row_index,
        status=data["status"],
        date=data["date"],
        amount=SignedMoneyInput(
            amount=Decimal(data["amount"]["amount"]),
            currency=data["amount"]["currency"],
        ),
        tender=tender,
        links=ObservedTransactionLinksInput(**links_kw),
        explicit_correction=explicit_correction,
    )


def _load_expected_records_by_stream(case: FixtureCase) -> dict[str, dict[int, dict[str, Any]]]:
    out: dict[str, dict[int, dict[str, Any]]] = {}
    for spec in case.definition["streams"]:
        raw = (case.case_dir / spec["stream_file"]).read_bytes()
        parsed = parse_json_lines_strict(raw)
        assert parsed.ok, f"Fixture stream invalid for {case.id}/{spec['name']}: {parsed.errors}"
        out[spec["name"]] = {pl.record["seq"]: pl.record for pl in parsed.records}
    return out


def _build_observations_for_case(case: FixtureCase) -> list[tuple[dict[str, Any], ManualObservation | dict[str, Any]]]:
    """Translate every observation step in `case.json` into a strict ManualObservation (or raw bad dict)."""
    expected_by_stream = _load_expected_records_by_stream(case)
    built: list[tuple[dict[str, Any], ManualObservation | dict[str, Any]]] = []

    for obs_def in case.definition["observations"]:
        obs_id = obs_def["observation_id"]
        stream_name = obs_def["stream"]
        kind = obs_def["kind"]
        seqs = obs_def["produces_seqs"]
        payload = obs_def["payload"]
        stream_records = expected_by_stream[stream_name]

        # Capture/replay identity: use capture_id / replayed_capture_id when present, else observation_id.
        replay_id = str(
            payload.get("replayed_capture_id")
            or payload.get("capture_id")
            or obs_id
        )
        base = {
            "observation_id": obs_id,
            "source": obs_def["source"],
            "store_id": obs_def["store_id"],
            "view": obs_def["view"],
            "scope": obs_def["scope"],
            "observed_at": obs_def["observed_at"],
            "parser_version": "fixture-normalizer-v1",
            "replay_id": replay_id,
            "completeness": obs_def["completeness"],
        }

        if kind == "malformed_input":
            # Case 07 malformed money observation: pass raw dict with malformed money to verify rejection!
            raw_bad = {
                **base,
                "kind": "order_snapshot",
                "orders": [
                    {
                        "local_id": obs_def["scope"],
                        "status": "placed",
                        "currency": "USD",
                        "totals": [
                            {
                                "label": "Grand Total",
                                "value": {"amount": payload["bad_amounts"][0], "currency": "USD"},
                                "scope": "order",
                                "basis": "before_tenders",
                            }
                        ],
                    }
                ],
            }
            built.append((obs_def, raw_bad))
            continue

        if kind == "empty_store_init":
            built.append(
                (
                    obs_def,
                    EmptyStoreInitObservation(
                        **base,
                        replaced_store_id=payload.get("replaced_store_id"),
                    ),
                )
            )
            continue

        if kind == "return_status":
            built.append(
                (
                    obs_def,
                    ReturnStatusObservation(
                        **base,
                        order_local_id=obs_def["scope"],
                        order_source_id=payload.get("order_ref"),
                        resolution=payload.get("resolution", "replacement"),
                        has_refund_status_link=bool(payload.get("has_refund_status_link", False)),
                        visible_credit_rows=(),
                    ),
                )
            )
            continue

        if kind == "order_snapshot":
            order_inputs = tuple(
                _record_to_order_input(stream_records[s])
                for s in seqs
            )
            ev_date = order_inputs[0].placed if len(order_inputs) == 1 else None
            built.append(
                (
                    obs_def,
                    OrderSnapshotObservation(
                        **base,
                        event_date=ev_date,
                        orders=order_inputs,
                    ),
                )
            )
            continue

        if kind == "sparse_summary":
            if "charge_id" in payload:
                # Case 14: sparse payment summary omitting links preserves confirmed links.
                built.append(
                    (
                        obs_def,
                        SparseSummaryObservation(
                            **base,
                            payment=ObservedPaymentSummaryInput(
                                target_kind="charge",
                                local_id=payload["charge_id"],
                                amount=SignedMoneyInput(
                                    amount=Decimal(payload["amount"]),
                                    currency="USD",
                                ),
                            ),
                        ),
                    )
                )
            else:
                # Cases 04 & 07: stale sparse order_history summary.
                tot_tuple = (
                    (
                        OrderTotal(
                            label="Grand Total",
                            value=MoneyMagnitude(
                                amount=Decimal(payload["grand_total"]),
                                currency="USD",
                            ),
                            scope="order",
                            basis="unknown",
                        ),
                    )
                    if "grand_total" in payload
                    else None
                )
                ord_kw: dict[str, Any] = {
                    "source_id": payload.get("order_ref"),
                    "status": payload.get("status"),
                }
                if tot_tuple is not None:
                    ord_kw["totals"] = tot_tuple
                built.append(
                    (
                        obs_def,
                        SparseSummaryObservation(
                            **base,
                            order=ObservedOrderInput(**ord_kw),
                        ),
                    )
                )
            continue

        if kind == "payment_events":
            if not seqs:
                if obs_id == "obs-02-no-tx":
                    # Case 02: zero visible transactions.
                    built.append((obs_def, PaymentEventsObservation(**base, transactions=())))
                elif obs_id == "obs-03-replay":
                    # Case 03: replay completed debit (seq 4) and credit (seq 5).
                    txs = (
                        _record_to_tx_input(stream_records[4]),
                        _record_to_tx_input(stream_records[5]),
                    )
                    built.append((obs_def, PaymentEventsObservation(**base, transactions=txs)))
                elif obs_id == "obs-04-reparse-replay":
                    # Case 04: reparse same twin-charge capture (cap-twin-1) with NO local_id/source_id!
                    txs = (
                        _record_to_tx_input(stream_records[2], capture_row_index=0, use_local_id=False),
                        _record_to_tx_input(stream_records[3], capture_row_index=1, use_local_id=False),
                    )
                    built.append(
                        (
                            obs_def,
                            PaymentEventsObservation(
                                **{**base, "parser_version": "fixture-normalizer-v2"},
                                transactions=txs,
                            ),
                        )
                    )
                else:
                    raise AssertionError(f"Unhandled noop payment_events observation {obs_id}")
                continue

            if obs_id == "obs-04-twin-charges":
                # Case 04: two identical same-day debits in ONE capture with NO local_id and NO source_id!
                txs = (
                    _record_to_tx_input(stream_records[2], capture_row_index=0, use_local_id=False),
                    _record_to_tx_input(stream_records[3], capture_row_index=1, use_local_id=False),
                )
            elif obs_id in ("obs-06-pending-charge", "obs-06-charge-posted"):
                # Case 06: continuity proven strictly by source_id ("TX-FIX06-01") with NO local_id!
                txs = tuple(
                    _record_to_tx_input(stream_records[s], use_local_id=False)
                    for s in seqs
                )
            elif obs_id == "obs-13-amount-correction":
                # Case 13 rev 3: corrective amount update preserving existing confirmed links!
                rec = stream_records[seqs[0]]
                txs = (
                    ObservedTransactionInput(
                        tx_kind="refund",
                        local_id=rec["id"],
                        source_id=rec["source_id"],
                        status=rec["data"]["status"],
                        date=rec["data"]["date"],
                        amount=SignedMoneyInput(
                            amount=Decimal(rec["data"]["amount"]["amount"]),
                            currency=rec["data"]["amount"]["currency"],
                        ),
                        tender=TenderHint(
                            type=rec["data"]["tender"]["type"],
                            network=rec["data"]["tender"].get("network"),
                            last4=rec["data"]["tender"].get("last4"),
                        ),
                        explicit_correction=True,
                    ),
                )
            else:
                txs = tuple(_record_to_tx_input(stream_records[s]) for s in seqs)

            ev_date = txs[0].date if len(txs) == 1 else None
            built.append((obs_def, PaymentEventsObservation(**base, event_date=ev_date, transactions=txs)))
            continue

        if kind == "link_correction":
            rec = stream_records[seqs[0]]
            links = rec["data"]["links"]
            lc_kw: dict[str, Any] = {
                **base,
                "target_kind": rec["kind"],
                "local_id": rec["id"],
                "source_id": rec["source_id"],
            }
            if links["orders"] is not None:
                lc_kw["orders"] = tuple(
                    OrderLinkInput(
                        order_id=lnk["order_id"],
                        state=lnk["state"],
                        basis=lnk["basis"],
                        amount=(
                            None
                            if lnk.get("amount") is None
                            else MoneyMagnitude(
                                amount=Decimal(lnk["amount"]["amount"]),
                                currency=lnk["amount"]["currency"],
                            )
                        ),
                    )
                    for lnk in links["orders"]
                )
            if rec["kind"] == "refund" and links["charges"] is not None:
                lc_kw["charges"] = tuple(
                    ChargeLink(
                        charge_id=lnk["charge_id"],
                        state=lnk["state"],
                        basis=lnk["basis"],
                        amount=(
                            None
                            if lnk.get("amount") is None
                            else MoneyMagnitude(
                                amount=Decimal(lnk["amount"]["amount"]),
                                currency=lnk["amount"]["currency"],
                            )
                        ),
                    )
                    for lnk in links["charges"]
                )
            built.append((obs_def, LinkCorrectionObservation(**lc_kw)))
            continue

        if kind == "entity_retraction":
            rec = stream_records[seqs[0]]
            built.append(
                (
                    obs_def,
                    EntityRetractionObservation(
                        **base,
                        target_kind=rec["kind"],
                        local_id=rec["id"],
                        source_id=rec["source_id"],
                    ),
                )
            )
            continue

        if kind == "entity_restoration":
            rec = stream_records[seqs[0]]
            built.append(
                (
                    obs_def,
                    EntityRestorationObservation(
                        **base,
                        target_kind=rec["kind"],
                        local_id=rec["id"],
                        source_id=rec["source_id"],
                        transaction=_record_to_tx_input(rec, explicit_correction=True),
                    ),
                )
            )
            continue

        raise AssertionError(f"Unsupported fixture observation kind {kind!r}")

    return built


def _normalize_optional_null_link_amounts(record: dict[str, Any]) -> dict[str, Any]:
    """Normalize omitted optional `amount` on link entries to explicit `null` for semantic comparison."""
    copied = json.loads(json.dumps(record))
    data = copied.get("data")
    if isinstance(data, dict) and isinstance(data.get("links"), dict):
        for section in ("orders", "lines", "delivery_groups", "charges"):
            entries = data["links"].get(section)
            if isinstance(entries, list):
                for entry in entries:
                    if isinstance(entry, dict) and "amount" not in entry:
                        entry["amount"] = None
    return copied


SUITE = load_fixture_suite()


@pytest.mark.parametrize("case", SUITE.cases, ids=[c.id for c in SUITE.cases])
def test_normalizer_passes_every_v1_fixture_case_end_to_end(case: FixtureCase) -> None:
    """Drive NormalizationEngine + StreamSequencer through every observation of all 15 fixture cases."""
    engine = NormalizationEngine(validate_emitted=True)
    sequencer = StreamSequencer()
    validator = create_contract_validator()

    stream_specs = {spec["name"]: spec for spec in case.definition["streams"]}
    for spec in case.definition["streams"]:
        sequencer.register_store(spec["source"], spec["store_id"])

    obs_sequence = _build_observations_for_case(case)
    all_changes_by_stream: dict[str, list[NormalizedChange]] = {name: [] for name in stream_specs}

    for obs_def, obs_input in obs_sequence:
        expected_effect = obs_def["expected_effect"]
        stream_name = obs_def["stream"]
        spec = stream_specs[stream_name]

        if expected_effect == "reject":
            with pytest.raises(NormalizationError) as exc_info:
                engine.ingest(obs_input)
            assert exc_info.value.issues
            continue

        outcome = engine.ingest(obs_input)
        assert outcome.effect == expected_effect, (
            f"{case.id}/{obs_def['observation_id']}: expected {expected_effect}, got {outcome.effect}"
        )
        batch = sequencer.sequence(spec["source"], spec["store_id"], outcome.changes)
        actual_seqs = [rec.seq for rec in batch.records]
        assert actual_seqs == obs_def["produces_seqs"], (
            f"{case.id}/{obs_def['observation_id']}: expected seqs {obs_def['produces_seqs']}, got {actual_seqs}"
        )
        all_changes_by_stream[stream_name].extend(outcome.changes)

    # Validate every emitted stream against the published JSON Schemas + ContractValidator + fixture assertions!
    active_by_stream: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
    retracted_by_stream: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
    stream_texts: dict[str, tuple[str, str]] = {}
    parsed_records_by_stream: dict[str, list[dict[str, Any]]] = {}
    stream_info_by_stream: dict[str, dict[str, Any]] = {}

    for stream_name, spec in stream_specs.items():
        emitted_jsonl = sequencer.full_stream_jsonl(spec["source"], spec["store_id"])
        emitted_info = sequencer.stream_info(spec["source"], spec["store_id"])
        emitted_info_bytes = emitted_info.to_json_bytes()

        # 1. Validate with ContractValidator (Draft 2020-12 + semantic + replay session checks)
        val_res = validator.validate_stream(
            emitted_jsonl,
            stream_info=emitted_info_bytes,
            expect_source=spec["source"],
            expect_store_id=spec["store_id"],
        )
        assert val_res.ok, f"{case.id}/{stream_name} failed ContractValidator: {val_res.errors}"
        assert val_res.applied == spec["expected_applied"]
        assert val_res.noops == spec["expected_noops"]
        assert list(val_res.unresolved_references) == spec["expected_unresolved_references"]

        # 2. Compare emitted stream-info and every emitted record against expected fixture stream!
        expected_info = parse_json_strict(
            (case.case_dir / spec["stream_info_file"]).read_text(encoding="utf-8")
        ).value
        assert emitted_info.to_public_dict() == expected_info

        expected_parsed = parse_json_lines_strict((case.case_dir / spec["stream_file"]).read_bytes())
        emitted_parsed = parse_json_lines_strict(emitted_jsonl)
        assert emitted_parsed.ok
        assert len(emitted_parsed.records) == len(expected_parsed.records)
        for em_line, exp_line in zip(emitted_parsed.records, expected_parsed.records, strict=True):
            assert canonical_json(_normalize_optional_null_link_amounts(em_line.record)) == canonical_json(
                _normalize_optional_null_link_amounts(exp_line.record)
            ), (
                f"{case.id}/{stream_name} seq {exp_line.record['seq']} mismatch:\n"
                f"  emitted : {em_line.record}\n"
                f"  expected: {exp_line.record}"
            )

        records_list = [pl.record for pl in emitted_parsed.records]
        active, retracted = _snapshot_state_from_records(records_list)
        active_by_stream[stream_name] = active
        retracted_by_stream[stream_name] = retracted
        stream_texts[stream_name] = (
            emitted_jsonl.decode("utf-8"),
            emitted_info_bytes.decode("utf-8"),
        )
        parsed_records_by_stream[stream_name] = records_list
        stream_info_by_stream[stream_name] = emitted_info.to_public_dict()

        # 3. Verify intermediate_checks against emitted prefix!
        for check in spec.get("intermediate_checks", []):
            after_seq = check["after_seq"]
            prefix_records = [r for r in records_list if r["seq"] <= after_seq]
            prefix_jsonl = "".join(
                json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n"
                for r in prefix_records
            ).encode("utf-8")
            prefix_res = validator.validate_stream(
                prefix_jsonl,
                expect_source=spec["source"],
                expect_store_id=spec["store_id"],
            )
            assert prefix_res.ok
            if "expected_unresolved_references" in check:
                assert list(prefix_res.unresolved_references) == check["expected_unresolved_references"]
            prefix_active, prefix_retracted = _snapshot_state_from_records(prefix_records)
            for entity_assertion in check.get("entity_assertions", []):
                errs = _evaluate_assertion(
                    entity_assertion,
                    active_by_stream={stream_name: prefix_active},
                    retracted_by_stream={stream_name: prefix_retracted},
                    case=case,
                    stream_texts=stream_texts,
                    parsed_records_by_stream={stream_name: prefix_records},
                    stream_info_by_stream=stream_info_by_stream,
                )
                assert errs == [], f"{case.id} intermediate check failed: {errs}"

        # 4. Verify engine's in-memory active/retracted snapshots match emitted stream state!
        eng_active = engine.active_snapshots(spec["source"], spec["store_id"])
        eng_retracted = engine.retracted_snapshots(spec["source"], spec["store_id"])
        assert set(eng_active.keys()) == set(active.keys())
        assert set(eng_retracted.keys()) == set(retracted.keys())

    # 5. Evaluate every declarative must_stay_unknown assertion against emitted streams!
    for assertion in case.definition["assertions"]["must_stay_unknown"]:
        errs = _evaluate_assertion(
            assertion,
            active_by_stream=active_by_stream,
            retracted_by_stream=retracted_by_stream,
            case=case,
            stream_texts=stream_texts,
            parsed_records_by_stream=parsed_records_by_stream,
            stream_info_by_stream=stream_info_by_stream,
        )
        assert errs == [], f"{case.id} assertion {assertion['id']} failed: {errs}"

    # 6. Verify expected active/retracted snapshots and reconsidered_order_ids / reconsidered_charge_ids!
    assert case.expected_snapshots is not None
    for sname, snap_stream in case.expected_snapshots["streams"].items():
        expected_active_by_key = {
            f"{rec['kind']}:{rec['id']}": _normalize_optional_null_link_amounts(rec)
            for rec in snap_stream["active"]
        }
        actual_active_by_key = {
            f"{k[0]}:{k[1]}": _normalize_optional_null_link_amounts(rec)
            for k, rec in active_by_stream[sname].items()
        }
        assert canonical_json(actual_active_by_key) == canonical_json(expected_active_by_key), (
            f"{case.id}/{sname}: active snapshots mismatch"
        )
        expected_retracted_by_key = {
            f"{rec['kind']}:{rec['id']}": rec for rec in snap_stream["retracted"]
        }
        actual_retracted_by_key = {
            f"{k[0]}:{k[1]}": rec for k, rec in retracted_by_stream[sname].items()
        }
        assert canonical_json(actual_retracted_by_key) == canonical_json(expected_retracted_by_key), (
            f"{case.id}/{sname}: retracted snapshots mismatch"
        )

        expected_reconsidered_orders = set(snap_stream.get("reconsidered_order_ids", []))
        expected_reconsidered_charges = set(snap_stream.get("reconsidered_charge_ids", []))
        emitted_reconsidered_orders: set[str] = set()
        emitted_reconsidered_charges: set[str] = set()
        for ch in all_changes_by_stream[sname]:
            emitted_reconsidered_orders.update(ch.reconsidered_order_ids)
            emitted_reconsidered_charges.update(ch.reconsidered_charge_ids)
        assert emitted_reconsidered_orders == expected_reconsidered_orders, (
            f"{case.id}/{sname}: reconsidered_order_ids {emitted_reconsidered_orders} "
            f"!= expected {expected_reconsidered_orders}"
        )
        assert emitted_reconsidered_charges == expected_reconsidered_charges, (
            f"{case.id}/{sname}: reconsidered_charge_ids {emitted_reconsidered_charges} "
            f"!= expected {expected_reconsidered_charges}"
        )
