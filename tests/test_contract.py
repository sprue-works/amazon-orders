"""Executable tests for the stateless v1 snapshot contract, Pydantic models, validator, and CLI."""

from __future__ import annotations

import copy
import datetime as dt
from decimal import Decimal
import json
from pathlib import Path
import pickle
import subprocess
import sys
import tomllib
from typing import Any

from pydantic import ValidationError as PydanticValidationError
import pytest

from amazon_orders.contract import (
    ChargeData,
    ChargeLink,
    ChargeLinks,
    CoverageEntry,
    DeliveryGroup,
    DeliveryGroupLine,
    DeliveryGroupLink,
    LineLink,
    MAX_DECIMAL_DIGITS,
    MAX_INTEGER_BITS,
    MAX_JSON_DEPTH,
    MAX_JSON_NODES,
    Merchant,
    MoneyAdjustment,
    MoneyCredit,
    MoneyDebit,
    MoneyMagnitude,
    OrderAdjustment,
    OrderCoverage,
    OrderData,
    OrderLine,
    OrderLink,
    OrderTotal,
    PlannedTender,
    ProductId,
    RefundData,
    RefundLinks,
    SnapshotRecord,
    TenderHint,
    canonical_json,
    create_contract_validator,
    decode_utf8_strict,
    format_model_validation_error,
    parse_json_lines_strict,
    parse_json_strict,
    serialize_jsonl,
    validate_record_semantics,
)
import amazon_orders.contract.models as models_mod

REPO_ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = create_contract_validator()

_UNSET = object()


def make_order(
    overrides: dict[str, Any] | None = None,
    *,
    data_overrides: dict[str, Any] | None | object = _UNSET,
) -> dict[str, Any]:
    base: dict[str, Any] = {
        "v": 1,
        "source": "amazon",
        "kind": "order",
        "id": "o1",
        "source_id": "DEMO-1",
        "observed_at": "2026-01-01T12:00:00Z",
        "data": {
            "placed": "2026-01-01",
            "status": "placed",
            "currency": "USD",
            "lines": [
                {
                    "id": "l1",
                    "title": "Sample notebook",
                    "quantity": 2,
                    "unit_price": {"amount": "6.00", "currency": "USD"},
                    "product_ids": [{"namespace": "amazon.asin", "value": "B000DEMO01"}],
                }
            ],
            "delivery_groups": None,
            "adjustments": [],
            "planned_tenders": None,
            "totals": [
                {
                    "label": "Grand Total",
                    "value": {"amount": "12.00", "currency": "USD"},
                    "scope": "order",
                    "basis": "unknown",
                }
            ],
            "coverage": {
                "lines": {
                    "view": "details",
                    "scope": "o1",
                    "state": "complete",
                    "observed_at": "2026-01-01T12:00:00Z",
                },
                "payments": {"state": "unknown"},
                "planned_tenders": {"state": "unknown"},
            },
            "merchant": {"name": "Example Retailer"},
        },
    }
    rec = copy.deepcopy(base)
    if overrides:
        rec.update(overrides)
    if data_overrides is None:
        rec["data"] = None
    elif isinstance(data_overrides, dict):
        assert isinstance(rec["data"], dict)
        rec["data"].update(data_overrides)
    return rec


def make_charge(
    overrides: dict[str, Any] | None = None,
    *,
    data_overrides: dict[str, Any] | None | object = _UNSET,
) -> dict[str, Any]:
    base: dict[str, Any] = {
        "v": 1,
        "source": "amazon",
        "kind": "charge",
        "id": "c1",
        "source_id": None,
        "observed_at": "2026-01-03T12:00:00Z",
        "data": {
            "status": "completed",
            "date": "2026-01-02",
            "amount": {"amount": "-12.00", "currency": "USD"},
            "tender": {"type": "card", "network": "Visa", "last4": "1234"},
            "view": "related_transactions",
            "links": {
                "orders": [
                    {"order_id": "o1", "state": "confirmed", "basis": "related_transactions"}
                ],
                "lines": None,
                "delivery_groups": None,
            },
        },
    }
    rec = copy.deepcopy(base)
    if overrides:
        rec.update(overrides)
    if data_overrides is None:
        rec["data"] = None
    elif isinstance(data_overrides, dict):
        assert isinstance(rec["data"], dict)
        rec["data"].update(data_overrides)
    return rec


def make_refund(
    overrides: dict[str, Any] | None = None,
    *,
    data_overrides: dict[str, Any] | None | object = _UNSET,
) -> dict[str, Any]:
    base: dict[str, Any] = {
        "v": 1,
        "source": "amazon",
        "kind": "refund",
        "id": "r1",
        "source_id": None,
        "observed_at": "2026-02-01T12:00:00Z",
        "data": {
            "status": "completed",
            "date": "2026-01-30",
            "amount": {"amount": "6.00", "currency": "USD"},
            "tender": {"type": "card"},
            "view": "related_transactions",
            "links": {
                "orders": [
                    {"order_id": "o1", "state": "confirmed", "basis": "related_transactions"}
                ],
                "lines": None,
                "delivery_groups": None,
                "charges": None,
            },
        },
    }
    rec = copy.deepcopy(base)
    if overrides:
        rec.update(overrides)
    if data_overrides is None:
        rec["data"] = None
    elif isinstance(data_overrides, dict):
        assert isinstance(rec["data"], dict)
        rec["data"].update(data_overrides)
    return rec


def to_jsonl(records: list[dict[str, Any]]) -> str:
    return "\n".join(json.dumps(r) for r in records) + "\n"


# ---------------------------------------------------------------------------
# 1. Schema compilation, packaging, and reference artifact
# ---------------------------------------------------------------------------


def test_draft_2020_12_schema_compiles_with_format_assertions() -> None:
    compiled = create_contract_validator()
    assert compiled.orders_schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert set(compiled.orders_schema["required"]) == {
        "v",
        "source",
        "kind",
        "id",
        "source_id",
        "observed_at",
        "data",
    }
    for removed in ("store_id", "seq", "rev", "retracted"):
        assert compiled.orders_schema["properties"][removed] == {"not": {}}
        assert removed not in compiled.orders_schema["required"]

    # Format assertions actively reject impossible dates and bad timestamps.
    assert compiled.validate_record_schema(make_order(data_overrides={"placed": "2026-02-30"})).ok is False
    assert compiled.validate_record_schema(make_order(data_overrides={"placed": "20260101"})).ok is False
    assert compiled.validate_record_schema(make_order({"observed_at": "2026-02-30T12:00:00Z"})).ok is False
    assert compiled.validate_record_schema(make_order({"observed_at": "2026-01-01T12:00:00+00:00"})).ok is False
    assert compiled.validate_record_schema(make_order({"observed_at": "2026-01-01T12:00:00z"})).ok is False
    # ECMA `$` anchor rejects trailing newline in pattern-matched strings.
    assert compiled.validate_record_schema(make_order({"observed_at": "2026-01-01T12:00:00Z\n"})).ok is False
    assert compiled.validate_record_schema(make_order({"source": "amazon\n"})).ok is False


def test_leap_second_timestamps_accepted_and_invalid_ones_rejected() -> None:
    # Historical IERS Bulletin C leap second.
    assert VALIDATOR.validate_record(make_order({"observed_at": "2016-12-31T23:59:60Z"})).ok is True
    # Future post-2026 UTC month-end leap second.
    assert VALIDATOR.validate_record(make_order({"observed_at": "2027-06-30T23:59:60Z"})).ok is True
    # Non-leap-second historical date rejected.
    assert VALIDATOR.validate_record(make_order({"observed_at": "2026-01-15T23:59:60Z"})).ok is False
    # Non-23:59 minute rejected.
    assert VALIDATOR.validate_record(make_order({"observed_at": "2016-12-31T22:59:60Z"})).ok is False


def test_removed_stream_info_artifacts_and_wheel_force_include() -> None:
    assert not (REPO_ROOT / "schemas" / "stream-info-v1.schema.json").exists()
    assert not (REPO_ROOT / "examples" / "reference-stream-info.json").exists()

    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    force_include = pyproject["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    assert "schemas/orders-v1.schema.json" in force_include
    assert "schemas/stream-info-v1.schema.json" not in force_include


def test_reference_stream_validates_and_round_trips_through_models() -> None:
    stream_bytes = (REPO_ROOT / "examples" / "reference-stream.jsonl").read_bytes()

    res = VALIDATOR.validate_stream(stream_bytes, expect_source="amazon")
    assert res.ok is True, res.errors
    assert res.record_count == 3
    assert res.unresolved_references == ()

    parsed = parse_json_lines_strict(stream_bytes)
    assert parsed.ok is True
    models = [SnapshotRecord.model_validate(item.record) for item in parsed.records]
    for item, model in zip(parsed.records, models, strict=True):
        assert canonical_json(model.to_public_dict()) == canonical_json(item.record)

    re_emitted = serialize_jsonl(models)
    res2 = VALIDATOR.validate_stream(re_emitted, expect_source="amazon")
    assert res2.ok is True, res2.errors
    assert res2.record_count == 3


# ---------------------------------------------------------------------------
# 2. Wire framing, JSON strictness, and resource bounds
# ---------------------------------------------------------------------------


def test_wire_framing_rejects_bom_crlf_blank_partial_non_object_and_dup_keys() -> None:
    good_line = json.dumps(make_order())

    assert VALIDATOR.validate_stream(b"\xef\xbb\xbf" + (good_line + "\n").encode("utf-8")).errors[0].code == "utf8_bom"
    assert VALIDATOR.validate_stream("\ufeff" + good_line + "\n").errors[0].code == "utf8_bom"
    assert VALIDATOR.validate_stream(good_line + "\r\n").errors[0].code == "crlf_line_ending"
    assert VALIDATOR.validate_stream(good_line + "\n\n").errors[0].code == "blank_line"
    assert VALIDATOR.validate_stream(good_line).errors[0].code == "partial_final_record"
    assert VALIDATOR.validate_stream("[1,2,3]\n").errors[0].code == "non_object_line"
    assert VALIDATOR.validate_stream(b"\xff\xfe\n").errors[0].code == "invalid_utf8"
    assert VALIDATOR.validate_stream('{"v":1,"v":1}\n').errors[0].code == "duplicate_key"
    assert VALIDATOR.validate_stream('{"a":1,"\\u0061":2}\n').errors[0].code == "duplicate_key"
    assert parse_json_strict('{"x": NaN}').error is not None
    assert parse_json_strict('{"x": Infinity}').error is not None

    ok, _, err = decode_utf8_strict("hello\ud800world")
    assert ok is False and err is not None and err.code == "invalid_utf8"


def test_empty_snapshot_stream_is_valid() -> None:
    res = VALIDATOR.validate_stream(b"")
    assert res.ok is True
    assert res.record_count == 0
    assert res.unresolved_references == ()

    res_expected = VALIDATOR.validate_stream(b"", expect_source="amazon")
    assert res_expected.ok is True
    assert res_expected.record_count == 0


def test_resource_limits_depth_nodes_and_integer_bits() -> None:
    # Excessive nesting depth.
    deep: Any = {}
    cur = deep
    for _ in range(MAX_JSON_DEPTH + 2):
        nxt: dict[str, Any] = {}
        cur["a"] = nxt
        cur = nxt
    rec = make_order({"extensions": {"test": deep}})
    res = VALIDATOR.validate_record(rec)
    assert res.ok is False
    assert res.errors[0].code == "nesting_depth_exceeded"

    # Excessive node count.
    big_list = [1] * (MAX_JSON_NODES + 5)
    rec_nodes = make_order({"extensions": {"test": {"items": big_list}}})
    res_nodes = VALIDATOR.validate_record(rec_nodes)
    assert res_nodes.ok is False
    assert res_nodes.errors[0].code == "node_limit_exceeded"

    # Integer magnitude exceeding MAX_INTEGER_BITS (both Python int and Decimal exponent).
    huge_int_rec = make_order({"extensions": {"test": {"n": 1 << MAX_INTEGER_BITS}}})
    res_int = VALIDATOR.validate_record(huge_int_rec)
    assert res_int.ok is False
    assert res_int.errors[0].code == "malformed_json"

    parsed_sci = parse_json_strict('{"n": 1e5000}')
    assert parsed_sci.ok is False
    assert parsed_sci.error is not None and parsed_sci.error.code == "malformed_json"


# ---------------------------------------------------------------------------
# 3. Domain schema and single-record semantic validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_amount",
    ["-1.00", "-0", "-0.00", "01.00", "+1.00", "1.", ".50", "1e2", "$12.00", " 12.00", 12.0],
)
def test_magnitude_rejects_invalid_amounts(bad_amount: Any) -> None:
    rec = make_order()
    rec["data"]["totals"][0]["value"]["amount"] = bad_amount
    assert VALIDATOR.validate_record(rec).ok is False


def test_zero_dollar_magnitude_and_adjustment_allowed_but_not_negative_zero() -> None:
    rec = make_order()
    rec["data"]["totals"][0]["value"]["amount"] = "0.00"
    rec["data"]["adjustments"] = [{"type": "promo", "amount": {"amount": "0.00", "currency": "USD"}}]
    assert VALIDATOR.validate_record(rec).ok is True

    rec_neg_zero = copy.deepcopy(rec)
    rec_neg_zero["data"]["adjustments"][0]["amount"]["amount"] = "-0.00"
    assert VALIDATOR.validate_record(rec_neg_zero).ok is False


def test_charge_debit_and_refund_credit_signs() -> None:
    for bad in ("0.00", "12.00", "-0.00"):
        c = make_charge()
        c["data"]["amount"]["amount"] = bad
        assert VALIDATOR.validate_record(c).ok is False

    for bad in ("0.00", "-6.00", "-0.00"):
        r = make_refund()
        r["data"]["amount"]["amount"] = bad
        assert VALIDATOR.validate_record(r).ok is False


def test_iso_4217_currency_membership() -> None:
    for ok_code in ("USD", "EUR", "GBP", "JPY", "CAD", "XAU"):
        rec = make_order()
        rec["data"]["currency"] = ok_code
        assert VALIDATOR.validate_record(rec).ok is True

    for bad_code in ("ZZZ", "XXX", "XTS", "HRK", "ANG", "BGN"):
        rec = make_order()
        rec["data"]["currency"] = bad_code
        res = VALIDATOR.validate_record(rec)
        assert res.ok is False
        assert res.errors[0].code == "unknown_currency"


def test_null_data_or_legacy_stateful_fields_rejected_in_stateless_v1() -> None:
    tombstone = make_order({"retracted": True}, data_overrides=None)
    assert VALIDATOR.validate_record(tombstone).ok is False

    for legacy_key, legacy_val in (
        ("store_id", "demo"),
        ("seq", 1),
        ("rev", 1),
        ("retracted", False),
        ("retracted", True),
    ):
        legacy_res = VALIDATOR.validate_record(make_order({legacy_key: legacy_val}))
        assert legacy_res.ok is False
        assert legacy_res.errors[0].details["instance_path"] == f"/{legacy_key}"

    # Unknown coverage entry must forbid provenance fields on the wire as well as in models.
    bad_unknown_cov = make_order()
    bad_unknown_cov["data"]["coverage"]["payments"] = {
        "state": "unknown",
        "observed_at": "not a date",
        "scope": 6,
    }
    cov_res = VALIDATOR.validate_record(bad_unknown_cov)
    assert cov_res.ok is False
    cov_paths = {e.details["instance_path"] for e in cov_res.errors}
    assert "/data/coverage/payments/scope" in cov_paths
    assert "/data/coverage/payments/observed_at" in cov_paths
    with pytest.raises(PydanticValidationError):
        SnapshotRecord.model_validate(bad_unknown_cov)


def test_charge_forbids_charges_link_and_order_total_scope_rules() -> None:
    bad_charge = make_charge()
    bad_charge["data"]["links"]["charges"] = None
    assert VALIDATOR.validate_record(bad_charge).ok is False

    bad_order_total = make_order()
    bad_order_total["data"]["totals"][0]["delivery_group_id"] = "dg1"
    assert VALIDATOR.validate_record(bad_order_total).ok is False

    bad_group_total = make_order()
    bad_group_total["data"]["totals"][0]["scope"] = "delivery_group"
    assert VALIDATOR.validate_record(bad_group_total).ok is False


def test_single_record_semantic_checks() -> None:
    # Duplicate line ID.
    rec_dup_line = make_order()
    rec_dup_line["data"]["lines"].append(copy.deepcopy(rec_dup_line["data"]["lines"][0]))
    assert VALIDATOR.validate_record(rec_dup_line).errors[0].code == "duplicate_line_id"

    # cancelled_quantity > quantity.
    rec_cancel = make_order()
    rec_cancel["data"]["lines"][0]["cancelled_quantity"] = 3
    assert VALIDATOR.validate_record(rec_cancel).errors[0].code == "cancelled_exceeds_ordered"

    # Dangling line ref in delivery_groups.
    rec_bad_line_ref = make_order()
    rec_bad_line_ref["data"]["delivery_groups"] = [
        {"id": "dg1", "status": "shipped", "lines": [{"line_id": "missing", "quantity": 1}]}
    ]
    assert VALIDATOR.validate_record(rec_bad_line_ref).errors[0].code == "unknown_line_ref"

    # Dangling delivery_group ref in adjustments.
    rec_bad_adj = make_order()
    rec_bad_adj["data"]["adjustments"] = [
        {"type": "shipping", "amount": {"amount": "5.00", "currency": "USD"}, "delivery_group_id": "dg_x"}
    ]
    assert VALIDATOR.validate_record(rec_bad_adj).errors[0].code == "unknown_delivery_group_ref"

    # Dangling applied_tender_ids in totals.
    rec_bad_tender = make_order()
    rec_bad_tender["data"]["totals"][0]["applied_tender_ids"] = ["pt_missing"]
    assert VALIDATOR.validate_record(rec_bad_tender).errors[0].code == "unknown_planned_tender_ref"

    # Optional coverage mismatch.
    rec_cov = make_order()
    rec_cov["data"]["coverage"]["delivery_groups"] = {
        "state": "complete",
        "scope": "o1",
        "view": "details",
        "observed_at": "2026-01-01T12:00:00Z",
    }
    assert VALIDATOR.validate_record(rec_cov).errors[0].code == "coverage_mismatch"

    # Unsupported version directly via validate_record_semantics and validate_record.
    assert validate_record_semantics(make_order({"v": 2}))[0].code == "unsupported_version"
    assert VALIDATOR.validate_record(make_order({"v": 2})).errors[0].code == "unsupported_version"


# ---------------------------------------------------------------------------
# 4. Snapshot-set validation (duplicate entity, source scoping, cross-refs)
# ---------------------------------------------------------------------------


def test_snapshot_set_rejects_duplicate_entity_within_same_source() -> None:
    stream = to_jsonl([make_order(), make_order()])
    res = VALIDATOR.validate_stream(stream)
    assert res.ok is False
    assert res.errors[0].code == "duplicate_entity"
    assert res.errors[0].line == 2
    assert res.errors[0].details["first_line"] == 1


def test_snapshot_set_isolates_sources_and_allows_forward_references() -> None:
    # Charge arrives before order in amazon; receipts reuses identical IDs o1/c1.
    amazon_c = make_charge()
    amazon_o = make_order()
    receipts_c = make_charge({"source": "receipts"})
    receipts_o = make_order({"source": "receipts"})

    res = VALIDATOR.validate_stream(to_jsonl([amazon_c, amazon_o, receipts_c, receipts_o]))
    assert res.ok is True, res.errors
    assert res.record_count == 4
    assert res.unresolved_references == ()

    # Cross-source link must NOT resolve across different sources.
    cross_res = VALIDATOR.validate_stream(to_jsonl([amazon_o, receipts_c]))
    assert cross_res.ok is True
    assert len(cross_res.unresolved_references) == 1
    assert cross_res.unresolved_references[0]["source"] == "receipts"
    assert cross_res.unresolved_references[0]["target_order_id"] == "o1"


def test_snapshot_set_reports_all_unresolved_link_types() -> None:
    o1 = make_order()
    r1 = make_refund()
    r1["data"]["links"] = {
        "orders": [{"order_id": "o_missing", "state": "candidate", "basis": "heuristic"}],
        "lines": [{"order_id": "o1", "line_id": "l_missing", "state": "confirmed", "basis": "view"}],
        "delivery_groups": [
            {"order_id": "o1", "delivery_group_id": "dg_missing", "state": "confirmed", "basis": "view"}
        ],
        "charges": [{"charge_id": "c_missing", "state": "confirmed", "basis": "view"}],
    }
    res = VALIDATOR.validate_snapshots([o1, r1])
    assert res.ok is True
    types = {entry["link_type"] for entry in res.unresolved_references}
    assert types == {"order", "line", "delivery_group", "charge"}


def test_snapshot_set_enforces_expect_source() -> None:
    res = VALIDATOR.validate_stream(to_jsonl([make_order()]), expect_source="receipts")
    assert res.ok is False
    assert res.errors[0].code == "source_mismatch"


# ---------------------------------------------------------------------------
# 5. Shared strict Pydantic v2 domain models
# ---------------------------------------------------------------------------


def test_pydantic_models_preserve_decimal_scale_and_forbid_floats() -> None:
    m1 = MoneyMagnitude(amount=Decimal("12.00"), currency="USD")
    assert m1.to_public_dict() == {"amount": "12.00", "currency": "USD"}
    assert m1.model_dump(mode="json") == {"amount": "12.00", "currency": "USD"}

    m_small = MoneyMagnitude(amount=Decimal("0.0000001"), currency="USD")
    assert m_small.to_public_dict()["amount"] == "0.0000001"

    m_zero = MoneyMagnitude(amount="0.000", currency="USD")
    assert m_zero.to_public_dict()["amount"] == "0.000"

    adj = MoneyAdjustment(amount=Decimal("-2.50"), currency="USD")
    assert adj.to_public_dict()["amount"] == "-2.50"

    debit = MoneyDebit(amount=Decimal("-43.20"), currency="USD")
    assert debit.to_public_dict()["amount"] == "-43.20"

    credit = MoneyCredit(amount=Decimal("6.00"), currency="USD")
    assert credit.to_public_dict()["amount"] == "6.00"

    # Floats, ints, bools, negative zero, scientific strings, and wrong signs are all rejected.
    with pytest.raises(PydanticValidationError):
        MoneyMagnitude(amount=12.0, currency="USD")  # type: ignore[arg-type]
    with pytest.raises(PydanticValidationError):
        MoneyMagnitude(amount=12, currency="USD")  # type: ignore[arg-type]
    with pytest.raises(PydanticValidationError):
        MoneyMagnitude(amount=True, currency="USD")  # type: ignore[arg-type]
    with pytest.raises(PydanticValidationError):
        MoneyMagnitude(amount=Decimal("-0.00"), currency="USD")
    with pytest.raises(PydanticValidationError):
        MoneyMagnitude(amount="1e2", currency="USD")
    with pytest.raises(PydanticValidationError):
        MoneyMagnitude(amount="01.00", currency="USD")
    with pytest.raises(PydanticValidationError):
        MoneyDebit(amount="0.00", currency="USD")
    with pytest.raises(PydanticValidationError):
        MoneyDebit(amount="1.00", currency="USD")
    with pytest.raises(PydanticValidationError):
        MoneyCredit(amount="0.00", currency="USD")
    with pytest.raises(PydanticValidationError):
        MoneyCredit(amount="-1.00", currency="USD")
    with pytest.raises(PydanticValidationError):
        MoneyMagnitude(amount="1.00", currency="ZZZ")


def test_pydantic_models_build_full_snapshot_set_and_validate() -> None:
    obs_dt = dt.datetime(2026, 3, 1, 12, 30, 0, tzinfo=dt.timezone.utc)
    order_rec = SnapshotRecord(
        v=1,
        source="amazon",
        kind="order",
        id="o1",
        source_id="111-0000001-0000001",
        observed_at=obs_dt,  # type: ignore[arg-type]
        data=OrderData(
            placed=dt.date(2026, 3, 1),
            status="delivered",
            currency="USD",
            lines=[
                OrderLine(
                    id="l1",
                    title="Notebook",
                    quantity=2,
                    cancelled_quantity=0,
                    unit_price=MoneyMagnitude(amount=Decimal("6.00"), currency="USD"),
                    extended_price=MoneyMagnitude(amount=Decimal("12.00"), currency="USD"),
                    product_ids=[ProductId(namespace="amazon.asin", value="B000DEMO01")],
                )
            ],
            delivery_groups=[
                DeliveryGroup(
                    id="dg1",
                    status="delivered",
                    lines=[DeliveryGroupLine(line_id="l1", quantity=2)],
                )
            ],
            adjustments=[
                OrderAdjustment(
                    type="tax",
                    amount=MoneyAdjustment(amount=Decimal("0.96"), currency="USD"),
                    delivery_group_id="dg1",
                )
            ],
            planned_tenders=[
                PlannedTender(
                    id="pt1",
                    type="card",
                    network="Visa",
                    last4="4242",
                    amount=None,
                )
            ],
            totals=[
                OrderTotal(
                    label="Grand Total",
                    value=MoneyMagnitude(amount=Decimal("12.96"), currency="USD"),
                    scope="order",
                    basis="before_tenders",
                )
            ],
            coverage=OrderCoverage(
                lines=CoverageEntry(state="complete", scope="o1", view="details", observed_at=obs_dt),  # type: ignore[arg-type]
                delivery_groups=CoverageEntry(state="complete", scope="o1", view="details", observed_at=obs_dt),  # type: ignore[arg-type]
                adjustments=CoverageEntry(state="complete", scope="o1", view="details", observed_at=obs_dt),  # type: ignore[arg-type]
                totals=CoverageEntry(state="complete", scope="o1", view="details", observed_at=obs_dt),  # type: ignore[arg-type]
                planned_tenders=CoverageEntry(state="partial", scope="o1", view="details", observed_at=obs_dt),  # type: ignore[arg-type]
                payments=CoverageEntry(state="unknown"),
            ),
            merchant=Merchant(name="Example Marketplace"),
        ),
        extensions={"amazon": {"subscribe_and_save": False}},
    )

    charge_rec = SnapshotRecord(
        v=1,
        source="amazon",
        kind="charge",
        id="c1",
        source_id=None,
        observed_at="2026-03-02T12:00:00Z",
        data=ChargeData(
            status="completed",
            date=dt.date(2026, 3, 2),
            amount=MoneyDebit(amount=Decimal("-12.96"), currency="USD"),
            tender=TenderHint(type="card", network="Visa", last4="4242"),
            view="related_transactions",
            links=ChargeLinks(
                orders=[OrderLink(order_id="o1", state="confirmed", basis="related_transactions")],
                lines=[LineLink(order_id="o1", line_id="l1", state="confirmed", basis="related_transactions", quantity=2)],
                delivery_groups=[
                    DeliveryGroupLink(order_id="o1", delivery_group_id="dg1", state="confirmed", basis="related_transactions")
                ],
            ),
        ),
    )

    refund_rec = SnapshotRecord(
        v=1,
        source="amazon",
        kind="refund",
        id="r1",
        source_id=None,
        observed_at="2016-12-31T23:59:60Z",  # Leap second round-trip check.
        data=RefundData(
            status="completed",
            date="2026-03-10",  # type: ignore[arg-type]
            amount=MoneyCredit(amount=Decimal("6.00"), currency="USD"),
            tender=TenderHint(type="card"),
            view="related_transactions",
            links=RefundLinks(
                orders=[OrderLink(order_id="o1", state="confirmed", basis="related_transactions", amount=None)],
                lines=None,
                delivery_groups=None,
                charges=[ChargeLink(charge_id="c1", state="confirmed", basis="related_transactions")],
            ),
        ),
    )

    # Validate directly via validate_snapshots and via serialized JSONL wire bytes.
    snap_res = VALIDATOR.validate_snapshots([order_rec, charge_rec, refund_rec], expect_source="amazon")
    assert snap_res.ok is True, snap_res.errors
    assert snap_res.record_count == 3
    assert snap_res.unresolved_references == ()

    wire = serialize_jsonl([order_rec, charge_rec, refund_rec])
    wire_res = VALIDATOR.validate_stream(wire, expect_source="amazon")
    assert wire_res.ok is True, wire_res.errors
    assert wire_res.record_count == 3

    # Verify optional non-nullable None fields are omitted and required nullable fields are present.
    c_dict = charge_rec.to_public_dict()
    assert "extensions" not in c_dict
    assert c_dict["source_id"] is None
    assert "amount" not in c_dict["data"]["links"]["orders"][0]

    r_dict = refund_rec.to_public_dict()
    assert "network" not in r_dict["data"]["tender"]
    assert "last4" not in r_dict["data"]["tender"]
    assert r_dict["data"]["links"]["orders"][0]["amount"] is None

    # Pydantic model_dump and model_dump_json also produce schema-valid output.
    for rec in (order_rec, charge_rec, refund_rec):
        assert VALIDATOR.validate_record(rec.model_dump()).ok is True
        assert VALIDATOR.validate_record(rec.model_dump(mode="json")).ok is True
        assert VALIDATOR.validate_record(json.loads(rec.model_dump_json())).ok is True

    # Frozen immutability.
    with pytest.raises(PydanticValidationError):
        order_rec.id = "o2"  # type: ignore[misc]


def test_pydantic_models_enforce_strictness_and_semantic_invariants() -> None:
    # Extra fields forbidden.
    with pytest.raises(PydanticValidationError):
        Merchant(name="Shop", extra_field="nope")  # type: ignore[call-arg]

    # StrictInt rejects bool and float.
    with pytest.raises(PydanticValidationError):
        OrderLine(id="l1", title="Item", quantity=True)  # type: ignore[arg-type]
    with pytest.raises(PydanticValidationError):
        OrderLine(id="l1", title="Item", quantity=1.0)  # type: ignore[arg-type]

    # cancelled_quantity > quantity rejected.
    with pytest.raises(PydanticValidationError):
        OrderLine(id="l1", title="Item", quantity=1, cancelled_quantity=2)

    # datetime rejected for date field; naive datetime rejected for observed_at.
    with pytest.raises(PydanticValidationError):
        ChargeData(
            status="completed",
            date=dt.datetime(2026, 1, 1, 12, 0, tzinfo=dt.timezone.utc),  # type: ignore[arg-type]
            amount=MoneyDebit(amount="-1.00", currency="USD"),
            tender=None,
            view="tx",
            links=ChargeLinks(orders=None, lines=None, delivery_groups=None),
        )
    with pytest.raises(PydanticValidationError):
        CoverageEntry(
            state="complete",
            scope="o1",
            view="details",
            observed_at=dt.datetime(2026, 1, 1, 12, 0),  # type: ignore[arg-type]
        )

    # Kind/data mismatch and float inside extensions rejected.
    with pytest.raises(PydanticValidationError):
        SnapshotRecord(
            v=1,
            source="amazon",
            kind="charge",
            id="c1",
            source_id=None,
            observed_at="2026-01-01T12:00:00Z",
            data=OrderData.model_validate(make_order()["data"]),
        )
    with pytest.raises(PydanticValidationError):
        bad_ext = make_order({"extensions": {"amazon": {"score": 0.5}}})
        SnapshotRecord.model_validate(bad_ext)


def test_round1_and_round2_regressions_sealed_models_privacy_bounds_and_serialization() -> None:
    # N1: StrictBool is not exported from models.
    assert "StrictBool" not in models_mod.__all__

    # Round 1 H1 + Round 2 H1: Contract models are sealed against external subclassing.
    with pytest.raises(TypeError, match="cannot subclass sealed contract model"):
        class InternalTender(TenderHint):  # pragma: no cover - must fail at class creation
            last4: str = "4111111111114242"

    # Round 2 L3: Unvalidated nested instances (model_construct) are rejected via revalidate_instances.
    smuggled_line = OrderLine.model_construct(id="", title="Bad", quantity=-5)
    with pytest.raises(PydanticValidationError):
        OrderData(
            placed=dt.date(2026, 1, 1),
            status="placed",
            currency="USD",
            lines=[smuggled_line],
            delivery_groups=None,
            adjustments=[],
            planned_tenders=None,
            totals=[],
            coverage=OrderCoverage(
                lines=CoverageEntry(
                    state="complete",
                    scope="o1",
                    view="details",
                    observed_at="2026-01-01T12:00:00Z",
                ),
                payments=CoverageEntry(state="unknown"),
                planned_tenders=CoverageEntry(state="unknown"),
            ),
        )

    # Round 2 M1: Unexpected key canaries never leak in str(exc), exc.json(), or format_model_validation_error.
    key_canary = "CANARY_SYNTH_SESS_99887766"
    for bad_payload in (
        {**make_order(), key_canary: "secret"},
        make_order(data_overrides={key_canary: "secret"}),
    ):
        with pytest.raises(PydanticValidationError) as key_exc:
            SnapshotRecord.model_validate(bad_payload)
        assert key_canary not in str(key_exc.value)
        assert key_canary not in key_exc.value.json(include_input=False)
        formatted = format_model_validation_error(key_exc.value)
        assert key_canary not in formatted
        assert "secret" not in formatted

    # Round 2 M2: model_dump and model_dump_json honor caller include/exclude filters.
    ref_order = SnapshotRecord.model_validate(
        make_order({"extensions": {"amazon": {"subscribe_and_save": False}}})
    )
    dumped_no_ext = ref_order.model_dump(exclude={"extensions"})
    assert "extensions" not in dumped_no_ext
    assert "extensions" not in json.loads(ref_order.model_dump_json(exclude={"extensions"}))
    dumped_no_merchant = ref_order.model_dump(exclude={"data": {"merchant"}})
    assert "merchant" not in dumped_no_merchant["data"]
    assert ref_order.model_dump(include={"v", "id"}) == {"v": 1, "id": "o1"}

    # Round 2 L1 (Claude): Records with extensions are immutable, picklable, deep-copyable, and hashable.
    rec_with_ext = SnapshotRecord.model_validate(
        make_order({"extensions": {"amazon": {"flag": True, "tags": ["a"]}}})
    )
    assert rec_with_ext.extensions is not None
    with pytest.raises(TypeError):
        rec_with_ext.extensions["Bad Key"] = {"score": 1}  # type: ignore[index]
    with pytest.raises(TypeError):
        rec_with_ext.extensions["amazon"]["score"] = 1  # type: ignore[index]
    assert isinstance(rec_with_ext.extensions["amazon"]["tags"], tuple)
    assert copy.deepcopy(rec_with_ext) == rec_with_ext
    assert pickle.loads(pickle.dumps(rec_with_ext)) == rec_with_ext
    assert rec_with_ext.model_copy(deep=True) == rec_with_ext
    assert isinstance(hash(rec_with_ext), int)
    # Reusing already-frozen extensions on a new SnapshotRecord works cleanly.
    reused = SnapshotRecord.model_validate({**make_order(), "extensions": rec_with_ext.extensions})
    assert VALIDATOR.validate_record(reused.to_public_dict()).ok is True
    # model_validate_json round-trips cleanly from to_jsonl_line().
    assert SnapshotRecord.model_validate_json(rec_with_ext.to_jsonl_line()) == rec_with_ext

    # Round 2 L1 (GPT) / L2 (Claude): Raw Decimal in extensions is rejected for cross-API type consistency.
    with pytest.raises(PydanticValidationError):
        SnapshotRecord.model_validate(
            make_order({"extensions": {"amazon": {"ratio": Decimal("0.125")}}})
        )

    # Round 1 M1: Cyclic and huge shared-reference extensions fail fast without hanging.
    cyclic: dict[str, Any] = {}
    cyclic["self"] = cyclic
    with pytest.raises(PydanticValidationError):
        SnapshotRecord.model_validate(make_order({"extensions": {"amazon": cyclic}}))

    shared: Any = {"leaf": 1}
    for _ in range(25):
        shared = [shared, shared]
    with pytest.raises(PydanticValidationError):
        SnapshotRecord.model_validate(make_order({"extensions": {"amazon": {"dag": shared}}}))

    # Round 2 M3: Shared ProductId references exceeding MAX_JSON_NODES fail without materializing dicts.
    shared_pid = ProductId(namespace="amazon.asin", value="B000DEMO01")
    shared_lines = [
        OrderLine(id=f"l{i}", title="Item", quantity=1, product_ids=[shared_pid] * 300)
        for i in range(150)
    ]
    with pytest.raises(PydanticValidationError, match="node count exceeds"):
        SnapshotRecord(
            v=1,
            source="amazon",
            kind="order",
            id="o_big",
            source_id=None,
            observed_at="2026-01-01T12:00:00Z",
            data=OrderData(
                placed=dt.date(2026, 1, 1),
                status="placed",
                currency="USD",
                lines=shared_lines,
                delivery_groups=None,
                adjustments=[],
                planned_tenders=None,
                totals=[],
                coverage=OrderCoverage(
                    lines=CoverageEntry(
                        state="complete",
                        scope="o_big",
                        view="details",
                        observed_at="2026-01-01T12:00:00Z",
                    ),
                    payments=CoverageEntry(state="unknown"),
                    planned_tenders=CoverageEntry(state="unknown"),
                ),
            ),
        )

    # Round 2 L4 (GPT) / N6 (Claude): Extreme aware datetime UTC overflow raises ValidationError.
    extreme_min = dt.datetime.min.replace(tzinfo=dt.timezone(dt.timedelta(hours=2)))
    extreme_max = dt.datetime.max.replace(tzinfo=dt.timezone(dt.timedelta(hours=-2)))
    for extreme_dt in (extreme_min, extreme_max):
        with pytest.raises(PydanticValidationError):
            CoverageEntry(
                state="complete",
                scope="o1",
                view="details",
                observed_at=extreme_dt,  # type: ignore[arg-type]
            )

    # Round 1 M4: Aggregate record depth and multi-namespace node limits fail at construction time.
    nested_127: dict[str, Any] = {}
    cur = nested_127
    for _ in range(MAX_JSON_DEPTH - 2):
        nxt: dict[str, Any] = {}
        cur["k"] = nxt
        cur = nxt
    with pytest.raises(PydanticValidationError):
        SnapshotRecord.model_validate(make_order({"extensions": {"amazon": nested_127}}))

    half_nodes = (MAX_JSON_NODES // 2) + 100
    with pytest.raises(PydanticValidationError):
        SnapshotRecord.model_validate(
            make_order(
                {
                    "extensions": {
                        "ext.one": {"a": [1] * half_nodes},
                        "ext.two": {"b": [1] * half_nodes},
                    }
                }
            )
        )

    # Claude M1: Missing v/source_id and explicit None on omit-only fields are rejected.
    no_v = make_order()
    del no_v["v"]
    with pytest.raises(PydanticValidationError):
        SnapshotRecord.model_validate(no_v)

    no_source_id = make_order()
    del no_source_id["source_id"]
    with pytest.raises(PydanticValidationError):
        SnapshotRecord.model_validate(no_source_id)

    for bad_null_rec in (
        make_order({"extensions": None}),
        make_order(data_overrides={"merchant": None}),
    ):
        with pytest.raises(PydanticValidationError):
            SnapshotRecord.model_validate(bad_null_rec)
        assert VALIDATOR.validate_record(bad_null_rec).ok is False

    bad_total_null_dg = make_order()
    bad_total_null_dg["data"]["totals"][0]["delivery_group_id"] = None
    with pytest.raises(PydanticValidationError):
        SnapshotRecord.model_validate(bad_total_null_dg)
    assert VALIDATOR.validate_record(bad_total_null_dg).ok is False

    # Claude L1: Pydantic error hides raw input and preserves ("data", ...) location prefix.
    canary = "CANARY_SECRET_MERCHANT_9988"
    bad_order = make_order(data_overrides={"merchant": {"name": canary}, "placed": "2026-02-30"})
    with pytest.raises(PydanticValidationError) as exc_info:
        SnapshotRecord.model_validate(bad_order)
    assert canary not in str(exc_info.value)
    assert canary not in format_model_validation_error(exc_info.value)
    assert any(err["loc"][:2] == ("data", "placed") for err in exc_info.value.errors())

    # GPT L1: Rendered fixed-point Decimal bound (1,000 digits) round-trips cleanly.
    max_int = Decimal(f"1E+{MAX_DECIMAL_DIGITS - 1}")
    ok_big = MoneyMagnitude(amount=max_int, currency="USD")
    assert MoneyMagnitude.model_validate(ok_big.to_public_dict()) == ok_big

    max_frac = Decimal(f"1E-{MAX_DECIMAL_DIGITS - 1}")
    ok_small = MoneyMagnitude(amount=max_frac, currency="USD")
    assert MoneyMagnitude.model_validate(ok_small.to_public_dict()) == ok_small

    with pytest.raises(PydanticValidationError):
        MoneyMagnitude(amount=Decimal(f"1E+{MAX_DECIMAL_DIGITS}"), currency="USD")
    with pytest.raises(PydanticValidationError):
        MoneyMagnitude(amount=Decimal(f"1E-{MAX_DECIMAL_DIGITS}"), currency="USD")

    # H2: Validator and CLI diagnostics never leak arbitrary IDs/keys on duplicate/mismatch errors.
    pan = "4111-1111-1111-4242"
    dup_entity_stream = to_jsonl([make_order({"id": pan}), make_order({"id": pan})])
    dup_res = VALIDATOR.validate_stream(dup_entity_stream)
    assert dup_res.ok is False and dup_res.errors[0].code == "duplicate_entity"
    assert pan not in dup_res.errors[0].message
    assert pan not in json.dumps(dup_res.errors[0].details)

    dup_key_stream = f'{{"{pan}":1,"{pan}":2}}\n'
    dup_key_res = VALIDATOR.validate_stream(dup_key_stream)
    assert dup_key_res.ok is False and dup_key_res.errors[0].code == "duplicate_key"
    assert pan not in dup_key_res.errors[0].message
    assert pan not in json.dumps(dup_key_res.errors[0].details)

    for raw_stream in (dup_entity_stream.encode("utf-8"), dup_key_stream.encode("utf-8")):
        proc = subprocess.run(
            [sys.executable, "-m", "amazon_orders.contract.cli", "--stream", "-"],
            input=raw_stream,
            capture_output=True,
            check=False,
        )
        assert proc.returncode != 0
        assert pan.encode("utf-8") not in proc.stderr
        assert pan.encode("utf-8") not in proc.stdout


def test_round3_regressions_nested_extension_filters_large_ints_and_partial_construct() -> None:
    # GPT R3 M1: Nested extension include/exclude filters are honored by model_dump & model_dump_json.
    rec = SnapshotRecord.model_validate(
        make_order({"extensions": {"foo": {"secret": "CANARY", "b": 2}}})
    )
    dumped_excl = rec.model_dump(exclude={"extensions": {"foo": {"secret"}}})
    assert dumped_excl["extensions"] == {"foo": {"b": 2}}
    json_incl = json.loads(rec.model_dump_json(include={"extensions": {"foo": {"b"}}}))
    assert json_incl == {"extensions": {"foo": {"b": 2}}}

    # GPT R3 M2: Large extension integers (> 10**20) stay exact integers in to_jsonl_line() and round-trip.
    big_int = 10**21 + 1
    rec_big = SnapshotRecord.model_validate(
        make_order({"extensions": {"amazon": {"counter": big_int}}})
    )
    line = rec_big.to_jsonl_line()
    assert str(big_int) in line
    assert "e+" not in line
    assert SnapshotRecord.model_validate_json(line) == rec_big

    # GPT R3 L1 / Claude R3 L2: Partial model_construct raises ValidationError (never AttributeError).
    partial_money = MoneyDebit.model_construct(amount=Decimal("-1.00"))
    with pytest.raises(PydanticValidationError):
        SnapshotRecord.model_validate(
            {
                **make_charge(),
                "data": {**make_charge()["data"], "amount": partial_money},
            }
        )

    # GPT R3 L2: Explicit null on omit-only field via model_construct is rejected on nested revalidation.
    null_last4_tender = TenderHint.model_construct(
        _fields_set={"type", "last4"},
        type="card",
        last4=None,
    )
    with pytest.raises(PydanticValidationError):
        SnapshotRecord.model_validate(
            {
                **make_charge(),
                "data": {**make_charge()["data"], "tender": null_last4_tender},
            }
        )

    # Claude R3 N2: Seal cannot be bypassed even by spoofing __module__.
    with pytest.raises(TypeError, match="cannot subclass sealed contract model"):
        type(
            "SpoofedTender",
            (TenderHint,),
            {"__module__": "amazon_orders.contract.models"},
        )


# ---------------------------------------------------------------------------
# 6. CLI (file mode, schema-only mode, stdin '-', and error handling)
# ---------------------------------------------------------------------------


def test_cli_schema_only_file_stdin_and_errors() -> None:
    # Schema-only mode.
    schema_proc = subprocess.run(
        [sys.executable, "-m", "amazon_orders.contract.cli"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert schema_proc.returncode == 0
    assert schema_proc.stderr == ""
    assert json.loads(schema_proc.stdout) == {
        "ok": True,
        "schemas_compiled": ["orders-v1.schema.json"],
    }

    # --expect-source without --stream fails loudly.
    bad_args = subprocess.run(
        [sys.executable, "-m", "amazon_orders.contract.cli", "--expect-source", "amazon"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_args.returncode != 0
    assert bad_args.stdout == ""
    assert "invalid_arguments" in bad_args.stderr

    # File mode on reference stream.
    ref_path = REPO_ROOT / "examples" / "reference-stream.jsonl"
    file_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "amazon_orders.contract.cli",
            "--stream",
            str(ref_path),
            "--expect-source",
            "amazon",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert file_proc.returncode == 0, file_proc.stderr
    assert file_proc.stderr == ""
    assert json.loads(file_proc.stdout) == {
        "ok": True,
        "schemas_compiled": ["orders-v1.schema.json"],
        "records_validated": 3,
        "unresolved_references": 0,
    }

    # Stdin '-' mode (valid).
    stdin_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "amazon_orders.contract.cli",
            "--stream",
            "-",
            "--expect-source",
            "amazon",
        ],
        input=ref_path.read_bytes(),
        capture_output=True,
        check=False,
    )
    assert stdin_proc.returncode == 0, stdin_proc.stderr.decode("utf-8")
    assert stdin_proc.stderr == b""
    assert json.loads(stdin_proc.stdout.decode("utf-8"))["records_validated"] == 3

    # Stdin '-' mode (source mismatch fails).
    stdin_mismatch = subprocess.run(
        [
            sys.executable,
            "-m",
            "amazon_orders.contract.cli",
            "--stream",
            "-",
            "--expect-source",
            "receipts",
        ],
        input=ref_path.read_bytes(),
        capture_output=True,
        check=False,
    )
    assert stdin_mismatch.returncode != 0
    assert stdin_mismatch.stdout == b""
    assert b"source_mismatch" in stdin_mismatch.stderr

    # Stdin '-' mode (empty 0-byte snapshot succeeds).
    stdin_empty = subprocess.run(
        [sys.executable, "-m", "amazon_orders.contract.cli", "--stream", "-"],
        input=b"",
        capture_output=True,
        check=False,
    )
    assert stdin_empty.returncode == 0
    assert json.loads(stdin_empty.stdout.decode("utf-8"))["records_validated"] == 0
