"""Executable positive, negative, wire-framing, semantic, and replay contract tests."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

from amazon_orders.contract import (
    canonical_json,
    create_contract_validator,
    parse_json_lines_strict,
    parse_json_strict,
)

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
        "store_id": "demo",
        "seq": 1,
        "kind": "order",
        "id": "o1",
        "rev": 1,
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
        "store_id": "demo",
        "seq": 2,
        "kind": "charge",
        "id": "c1",
        "rev": 1,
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
        "store_id": "demo",
        "seq": 3,
        "kind": "refund",
        "id": "r1",
        "rev": 1,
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
# 1. Schema compilation and reference artifacts
# ---------------------------------------------------------------------------


def test_draft_2020_12_schemas_compile_with_format_assertions() -> None:
    compiled = create_contract_validator()
    assert compiled.orders_schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert compiled.stream_info_schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"

    # Confirm date and date-time format assertions are actively enforced.
    assert compiled.validate_record_schema(make_order(data_overrides={"placed": "2026-02-30"})).ok is False
    assert compiled.validate_record_schema(make_order(data_overrides={"placed": "20260101"})).ok is False
    assert compiled.validate_record_schema(make_order({"observed_at": "2026-02-30T12:00:00Z"})).ok is False


def test_reference_stream_and_matching_stream_info_pass_offline_validation() -> None:
    stream_bytes = (REPO_ROOT / "examples" / "reference-stream.jsonl").read_bytes()
    info_bytes = (REPO_ROOT / "examples" / "reference-stream-info.json").read_bytes()

    res = VALIDATOR.validate_stream(
        stream_bytes,
        stream_info=info_bytes,
        expect_source="amazon",
        expect_store_id="demo",
        after_seq=0,
    )
    assert res.ok is True, res.errors
    assert res.applied == 3
    assert res.noops == 0
    assert res.unresolved_references == ()


def test_offline_cli_validates_reference_stream_and_rejects_mismatches() -> None:
    stream_path = str(REPO_ROOT / "examples" / "reference-stream.jsonl")
    info_path = str(REPO_ROOT / "examples" / "reference-stream-info.json")

    ok_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "amazon_orders.contract.cli",
            "--stream",
            stream_path,
            "--stream-info",
            info_path,
            "--expect-source",
            "amazon",
            "--expect-store-id",
            "demo",
            "--after-seq",
            "0",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stderr
    parsed = json.loads(ok_proc.stdout)
    assert parsed["ok"] is True
    assert parsed["records_applied"] == 3

    bad_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "amazon_orders.contract.cli",
            "--stream",
            stream_path,
            "--stream-info",
            info_path,
            "--expect-store-id",
            "wrong-store",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 1
    assert "store_id_mismatch" in bad_proc.stderr


# ---------------------------------------------------------------------------
# 2. Positive contract tests
# ---------------------------------------------------------------------------


def test_accepts_rich_order_with_delivery_groups_adjustments_tenders_and_group_total() -> None:
    order = make_order(
        {
            "extensions": {
                "amazon": {"subscribe_and_save": True},
                "custom.v1_meta": {"note": "synthetic"},
            }
        },
        data_overrides={
            "placed": "2026-01-10",
            "status": "partially_shipped",
            "currency": "USD",
            "lines": [
                {
                    "id": "l1",
                    "title": "Notebook",
                    "quantity": 3,
                    "cancelled_quantity": 1,
                    "unit_price": {"amount": "10.00", "currency": "USD"},
                    "extended_price": {"amount": "20.00", "currency": "USD"},
                    "product_ids": [
                        {"namespace": "amazon.asin", "value": "B000DEMO01"},
                        {"namespace": "gtin", "value": "0012345678905"},
                        {"namespace": "merchant.sku", "value": "00042"},
                    ],
                },
                {
                    "id": "l2",
                    "title": None,
                    "quantity": None,
                    "cancelled_quantity": None,
                    "unit_price": None,
                    "extended_price": {"amount": "30.00", "currency": "USD"},
                    "product_ids": None,
                },
            ],
            "delivery_groups": [
                {
                    "id": "g1",
                    "status": "delivered",
                    "lines": [
                        {"line_id": "l1", "quantity": 2},
                        {"line_id": "l2", "quantity": None},
                    ],
                }
            ],
            "adjustments": [
                {
                    "type": "subscribe_and_save",
                    "amount": {"amount": "-2.00", "currency": "USD"},
                    "line_id": "l1",
                },
                {
                    "type": "tax",
                    "amount": {"amount": "2.00", "currency": "USD"},
                    "delivery_group_id": "g1",
                },
                {
                    "type": "shipping",
                    "amount": {"amount": "0.00", "currency": "USD"},
                },
            ],
            "planned_tenders": [
                {"id": "pt_gift", "type": "gift_card", "amount": {"amount": "20.00", "currency": "USD"}},
                {"id": "pt_rewards", "type": "rewards", "amount": {"amount": "5.00", "currency": "USD"}},
                {
                    "id": "pt_card",
                    "type": "card",
                    "network": "Visa",
                    "last4": "4242",
                    "amount": {"amount": "25.00", "currency": "USD"},
                },
            ],
            "totals": [
                {
                    "label": "Order Total",
                    "value": {"amount": "50.00", "currency": "USD"},
                    "scope": "order",
                    "basis": "before_tenders",
                },
                {
                    "label": "Remaining Due",
                    "value": {"amount": "25.00", "currency": "USD"},
                    "scope": "order",
                    "basis": "remaining_due",
                    "applied_tender_ids": ["pt_gift", "pt_rewards"],
                },
                {
                    "label": "Shipment 1 Total",
                    "value": {"amount": "50.00", "currency": "USD"},
                    "scope": "delivery_group",
                    "delivery_group_id": "g1",
                    "basis": "before_tenders",
                },
                {
                    "label": "Refund Total",
                    "value": {"amount": "10.00", "currency": "USD"},
                    "scope": "order",
                    "basis": "refund_total",
                },
            ],
            "coverage": {
                "lines": {"state": "complete", "scope": "o1", "view": "invoice", "observed_at": "2026-01-10T15:00:00Z"},
                "payments": {"state": "partial", "scope": "o1", "view": "invoice", "observed_at": "2026-01-10T15:00:00Z"},
                "planned_tenders": {"state": "complete", "scope": "o1", "view": "invoice", "observed_at": "2026-01-10T15:00:00Z"},
                "delivery_groups": {"state": "complete", "scope": "o1", "view": "details", "observed_at": "2026-01-10T15:00:00Z"},
                "adjustments": {"state": "complete", "scope": "o1", "view": "invoice", "observed_at": "2026-01-10T15:00:00Z"},
                "totals": {"state": "complete", "scope": "o1", "view": "invoice", "observed_at": "2026-01-10T15:00:00Z"},
            },
        },
    )
    res = VALIDATOR.validate_record(order)
    assert res.ok is True, res.errors


def test_accepts_sparse_receipt_zero_dollar_unknown_funding_and_confirmed_empty() -> None:
    sparse_receipt = make_order(
        {"source": "receipts", "source_id": None},
        data_overrides={
            "placed": None,
            "status": "captured",
            "currency": "EUR",
            "merchant": {"name": "Corner Bookshop"},
            "lines": None,
            "delivery_groups": None,
            "adjustments": None,
            "planned_tenders": None,
            "totals": [
                {
                    "label": "Total",
                    "value": {"amount": "25.00", "currency": "EUR"},
                    "scope": "order",
                    "basis": "remaining_due",
                    "applied_tender_ids": None,
                }
            ],
            "coverage": {
                "lines": {"state": "unknown"},
                "payments": {"state": "unknown"},
                "planned_tenders": {"state": "unknown"},
            },
        },
    )
    assert VALIDATOR.validate_record(sparse_receipt).ok is True

    zero_order = make_order(
        data_overrides={
            "lines": [
                {
                    "id": "l1",
                    "title": "Free digital booklet",
                    "quantity": 1,
                    "unit_price": {"amount": "0", "currency": "USD"},
                    "extended_price": {"amount": "0.00", "currency": "USD"},
                }
            ],
            "totals": [
                {
                    "label": "Grand Total",
                    "value": {"amount": "0.00", "currency": "USD"},
                    "scope": "order",
                    "basis": "before_tenders",
                }
            ],
        }
    )
    assert VALIDATOR.validate_record(zero_order).ok is True

    confirmed_empty = make_order(
        data_overrides={
            "lines": [],
            "delivery_groups": [],
            "adjustments": [],
            "planned_tenders": [],
            "totals": [],
            "coverage": {
                "lines": {"state": "complete", "scope": "o1", "view": "details", "observed_at": "2026-01-01T12:00:00Z"},
                "payments": {"state": "unknown"},
                "planned_tenders": {"state": "complete", "scope": "o1", "view": "details", "observed_at": "2026-01-01T12:00:00Z"},
                "delivery_groups": {"state": "complete", "scope": "o1", "view": "details", "observed_at": "2026-01-01T12:00:00Z"},
                "adjustments": {"state": "complete", "scope": "o1", "view": "details", "observed_at": "2026-01-01T12:00:00Z"},
                "totals": {"state": "complete", "scope": "o1", "view": "details", "observed_at": "2026-01-01T12:00:00Z"},
            },
        }
    )
    assert VALIDATOR.validate_record(confirmed_empty).ok is True


def test_accepts_shared_charge_candidate_links_refund_with_parents_tombstones_and_additive_fields() -> None:
    shared_charge = make_charge(
        {"future_envelope_field": "ignored-by-v1-consumers"},
        data_overrides={
            "status": "pending",
            "date": None,
            "amount": {"amount": "-30.00", "currency": "USD"},
            "tender": None,
            "view": "related_transactions",
            "future_data_field": 42,
            "links": {
                "orders": [
                    {
                        "order_id": "oA",
                        "state": "confirmed",
                        "basis": "invoice",
                        "amount": {"amount": "12.00", "currency": "USD"},
                    },
                    {
                        "order_id": "oB",
                        "state": "candidate",
                        "basis": "amount_hint",
                        "amount": None,
                    },
                ],
                "lines": [
                    {
                        "order_id": "oA",
                        "line_id": "l1",
                        "state": "confirmed",
                        "basis": "invoice",
                        "quantity": 1,
                        "amount": {"amount": "12.00", "currency": "USD"},
                    }
                ],
                "delivery_groups": [
                    {
                        "order_id": "oA",
                        "delivery_group_id": "g1",
                        "state": "candidate",
                        "basis": "shipment_timing",
                        "amount": None,
                    }
                ],
            },
        },
    )
    assert VALIDATOR.validate_record(shared_charge).ok is True

    refund_with_parents = make_refund(
        data_overrides={
            "status": "unknown",
            "date": None,
            "amount": {"amount": "0.01", "currency": "USD"},
            "tender": None,
            "view": "returns",
            "links": {
                "orders": [],
                "lines": [],
                "delivery_groups": [],
                "charges": [
                    {
                        "charge_id": "c1",
                        "state": "confirmed",
                        "basis": "related_transactions",
                        "amount": {"amount": "0.01", "currency": "USD"},
                    },
                    {
                        "charge_id": "c2",
                        "state": "candidate",
                        "basis": "same_day_match",
                        "amount": None,
                    },
                ],
            },
        }
    )
    assert VALIDATOR.validate_record(refund_with_parents).ok is True

    for kind in ("order", "charge", "refund"):
        tombstone = {
            "v": 1,
            "source": "amazon",
            "store_id": "demo",
            "seq": 10,
            "kind": kind,
            "id": f"{kind}-1",
            "rev": 2,
            "source_id": None,
            "observed_at": "2026-01-05T00:00:00Z",
            "retracted": True,
            "data": None,
        }
        assert VALIDATOR.validate_record(tombstone).ok is True

    stream_info = {
        "v": 1,
        "source": "amazon",
        "store_id": "demo",
        "high_water": 0,
        "future_info_field": True,
    }
    assert VALIDATOR.validate_stream_info(stream_info).ok is True


# ---------------------------------------------------------------------------
# 3. Negative schema tests (versions, amounts, formats, totals, links, envelope)
# ---------------------------------------------------------------------------


def test_rejects_incompatible_versions_on_records_and_stream_info() -> None:
    for bad_v in (0, 2, "1", None, True):
        rec = make_order({"v": bad_v})
        res = VALIDATOR.validate_record(rec)
        assert res.ok is False, f"expected version {bad_v!r} to fail"
        assert any(e.code == "unsupported_version" for e in res.errors)

        info_res = VALIDATOR.validate_stream_info(
            {"v": bad_v, "source": "amazon", "store_id": "demo", "high_water": 0}
        )
        assert info_res.ok is False

    missing_v = make_order()
    del missing_v["v"]
    assert VALIDATOR.validate_record(missing_v).ok is False


def test_rejects_invalid_amounts_across_magnitude_adjustment_debit_and_credit() -> None:
    invalid_magnitudes: list[Any] = [
        "-1.00", "-0", "-0.00", "+12.00", "01.00", "12.", ".50", "1e2", "1E2", "12.00 ", "", 12.0
    ]
    for amt in invalid_magnitudes:
        rec = make_order(
            data_overrides={
                "totals": [
                    {
                        "label": "Total",
                        "value": {"amount": amt, "currency": "USD"},
                        "scope": "order",
                        "basis": "unknown",
                    }
                ]
            }
        )
        assert VALIDATOR.validate_record(rec).ok is False, f"invalid magnitude {amt!r} should fail"

    invalid_adjustments: list[Any] = ["-0", "-0.00", "+2.00", "-01.00", "1e2", 2.0, ""]
    for amt in invalid_adjustments:
        rec = make_order(
            data_overrides={
                "adjustments": [{"type": "discount", "amount": {"amount": amt, "currency": "USD"}}]
            }
        )
        assert VALIDATOR.validate_record(rec).ok is False, f"invalid adjustment {amt!r} should fail"

    invalid_debits: list[Any] = ["0", "0.00", "-0", "-0.00", "12.00", "+12.00", "-01.00", "-1e2", -12.0]
    for amt in invalid_debits:
        rec = make_charge(data_overrides={"amount": {"amount": amt, "currency": "USD"}})
        assert VALIDATOR.validate_record(rec).ok is False, f"invalid debit {amt!r} should fail"

    invalid_credits: list[Any] = ["0", "0.00", "-0", "-0.00", "-6.00", "+6.00", "01.00", "6e0", 6.0]
    for amt in invalid_credits:
        rec = make_refund(data_overrides={"amount": {"amount": amt, "currency": "USD"}})
        assert VALIDATOR.validate_record(rec).ok is False, f"invalid credit {amt!r} should fail"


def test_rejects_invalid_currencies_syntax_and_iso_4217_membership() -> None:
    for bad_syntax in ("usd", "US", "USDD", "123", ""):
        rec = make_order(data_overrides={"currency": bad_syntax})
        assert VALIDATOR.validate_record_schema(rec).ok is False

    # Syntactically valid 3 uppercase letters, but not an active ISO 4217 code.
    unknown_currency_order = make_order(
        data_overrides={
            "currency": "ZZZ",
            "lines": [
                {
                    "id": "l1",
                    "title": "Item",
                    "quantity": 1,
                    "unit_price": {"amount": "5.00", "currency": "ZZZ"},
                }
            ],
            "totals": [
                {
                    "label": "Total",
                    "value": {"amount": "5.00", "currency": "ZZZ"},
                    "scope": "order",
                    "basis": "unknown",
                }
            ],
        }
    )
    assert VALIDATOR.validate_record_schema(unknown_currency_order).ok is True
    sem_res = VALIDATOR.validate_record(unknown_currency_order)
    assert sem_res.ok is False
    assert all(e.code == "unknown_currency" for e in sem_res.errors)

    unknown_currency_charge = make_charge(
        data_overrides={"amount": {"amount": "-5.00", "currency": "AAA"}}
    )
    charge_res = VALIDATOR.validate_record(unknown_currency_charge)
    assert charge_res.ok is False
    assert charge_res.errors[0].code == "unknown_currency"


def test_rejects_invalid_namespaces_identifiers_dates_timestamps_and_counters() -> None:
    cases: list[tuple[str, dict[str, Any]]] = [
        ("uppercase source", make_order({"source": "Amazon"})),
        ("digit-leading source", make_order({"source": "1amazon"})),
        ("double-dot source", make_order({"source": "amazon..us"})),
        ("empty store_id", make_order({"store_id": ""})),
        ("seq 0", make_order({"seq": 0})),
        ("seq float", make_order({"seq": 1.5})),
        ("seq above MAX_SAFE_INTEGER", make_order({"seq": 9007199254740992})),
        ("rev 0", make_order({"rev": 0})),
        ("empty id", make_order({"id": ""})),
        ("empty source_id", make_order({"source_id": ""})),
        ("invalid kind", make_order({"kind": "shipment"})),
        ("non-UTC +00:00", make_order({"observed_at": "2026-01-01T12:00:00+00:00"})),
        ("non-UTC offset", make_order({"observed_at": "2026-01-01T12:00:00-08:00"})),
        ("lowercase z", make_order({"observed_at": "2026-01-01T12:00:00z"})),
        ("trailing newline in source", make_order({"source": "amazon\n"})),
        ("trailing newline in observed_at", make_order({"observed_at": "2026-01-01T12:00:00Z\n"})),
        ("trailing newline in placed date", make_order(data_overrides={"placed": "2026-01-01\n"})),
        (
            "trailing newline in amount",
            make_order(
                data_overrides={
                    "totals": [
                        {
                            "label": "Total",
                            "value": {"amount": "12.00\n", "currency": "USD"},
                            "scope": "order",
                            "basis": "unknown",
                        }
                    ]
                }
            ),
        ),
        ("invalid leap day date", make_order(data_overrides={"placed": "2026-02-29"})),
        ("timestamp in date field", make_order(data_overrides={"placed": "2026-01-01T12:00:00Z"})),
        (
            "invalid product_id namespace",
            make_order(
                data_overrides={
                    "lines": [
                        {
                            "id": "l1",
                            "title": "X",
                            "quantity": 1,
                            "product_ids": [{"namespace": "Amazon.ASIN", "value": "B1"}],
                        }
                    ]
                }
            ),
        ),
        ("invalid extensions key", make_order({"extensions": {"BadKey": {}}})),
        ("non-object extensions value", make_order({"extensions": {"amazon": "not-an-object"}})),
        ("bad last4", make_charge(data_overrides={"tender": {"type": "card", "last4": "123"}})),
        ("invalid charge status", make_charge(data_overrides={"status": "posted"})),
        ("invalid refund status", make_refund(data_overrides={"status": "issued"})),
    ]

    for label, rec in cases:
        assert VALIDATOR.validate_record(rec).ok is False, f"expected {label!r} to be rejected"


def test_requires_delivery_group_id_only_for_delivery_group_scoped_totals() -> None:
    order_scope_with_group_id = make_order(
        data_overrides={
            "totals": [
                {
                    "label": "Grand Total",
                    "value": {"amount": "12.00", "currency": "USD"},
                    "scope": "order",
                    "delivery_group_id": "g1",
                    "basis": "unknown",
                }
            ]
        }
    )
    assert VALIDATOR.validate_record(order_scope_with_group_id).ok is False

    order_scope_with_null_group_id = make_order(
        data_overrides={
            "totals": [
                {
                    "label": "Grand Total",
                    "value": {"amount": "12.00", "currency": "USD"},
                    "scope": "order",
                    "delivery_group_id": None,
                    "basis": "unknown",
                }
            ]
        }
    )
    assert VALIDATOR.validate_record(order_scope_with_null_group_id).ok is False

    group_scope_missing_group_id = make_order(
        data_overrides={
            "delivery_groups": [{"id": "g1", "status": "shipped", "lines": []}],
            "totals": [
                {
                    "label": "Group Total",
                    "value": {"amount": "12.00", "currency": "USD"},
                    "scope": "delivery_group",
                    "basis": "unknown",
                }
            ],
        }
    )
    assert VALIDATOR.validate_record(group_scope_missing_group_id).ok is False

    group_scope_empty_group_id = make_order(
        data_overrides={
            "delivery_groups": [{"id": "g1", "status": "shipped", "lines": []}],
            "totals": [
                {
                    "label": "Group Total",
                    "value": {"amount": "12.00", "currency": "USD"},
                    "scope": "delivery_group",
                    "delivery_group_id": "",
                    "basis": "unknown",
                }
            ],
        }
    )
    assert VALIDATOR.validate_record(group_scope_empty_group_id).ok is False


def test_enforces_coverage_coupling_and_malformed_link_tombstone_rejections() -> None:
    invalid_cases: list[tuple[str, dict[str, Any]]] = [
        # Coverage coupling
        (
            "null lines with complete coverage",
            make_order(
                data_overrides={
                    "lines": None,
                    "coverage": {
                        "lines": {"state": "complete", "scope": "o1", "view": "details", "observed_at": "2026-01-01T12:00:00Z"},
                        "payments": {"state": "unknown"},
                        "planned_tenders": {"state": "unknown"},
                    },
                }
            ),
        ),
        (
            "empty lines with unknown coverage",
            make_order(
                data_overrides={
                    "lines": [],
                    "coverage": {
                        "lines": {"state": "unknown"},
                        "payments": {"state": "unknown"},
                        "planned_tenders": {"state": "unknown"},
                    },
                }
            ),
        ),
        (
            "null planned_tenders with partial coverage",
            make_order(
                data_overrides={
                    "planned_tenders": None,
                    "coverage": {
                        "lines": {"state": "complete", "scope": "o1", "view": "details", "observed_at": "2026-01-01T12:00:00Z"},
                        "payments": {"state": "unknown"},
                        "planned_tenders": {"state": "partial", "scope": "o1", "view": "details", "observed_at": "2026-01-01T12:00:00Z"},
                    },
                }
            ),
        ),
        (
            "empty planned_tenders with unknown coverage",
            make_order(
                data_overrides={
                    "planned_tenders": [],
                    "coverage": {
                        "lines": {"state": "complete", "scope": "o1", "view": "details", "observed_at": "2026-01-01T12:00:00Z"},
                        "payments": {"state": "unknown"},
                        "planned_tenders": {"state": "unknown"},
                    },
                }
            ),
        ),
        (
            "complete coverage missing provenance",
            make_order(
                data_overrides={
                    "coverage": {
                        "lines": {"state": "complete"},
                        "payments": {"state": "unknown"},
                        "planned_tenders": {"state": "unknown"},
                    }
                }
            ),
        ),
        # Malformed links
        (
            "charge with links.charges array",
            make_charge(
                data_overrides={
                    "links": {
                        "orders": None,
                        "lines": None,
                        "delivery_groups": None,
                        "charges": [],
                    }
                }
            ),
        ),
        (
            "charge with links.charges null",
            make_charge(
                data_overrides={
                    "links": {
                        "orders": None,
                        "lines": None,
                        "delivery_groups": None,
                        "charges": None,
                    }
                }
            ),
        ),
        (
            "refund missing links.charges",
            make_refund(
                data_overrides={
                    "links": {
                        "orders": None,
                        "lines": None,
                        "delivery_groups": None,
                    }
                }
            ),
        ),
        (
            "line link missing order_id",
            make_charge(
                data_overrides={
                    "links": {
                        "orders": None,
                        "lines": [{"line_id": "l1", "state": "confirmed", "basis": "invoice"}],
                        "delivery_groups": None,
                    }
                }
            ),
        ),
        (
            "delivery_group link missing order_id",
            make_charge(
                data_overrides={
                    "links": {
                        "orders": None,
                        "lines": None,
                        "delivery_groups": [{"delivery_group_id": "g1", "state": "confirmed", "basis": "invoice"}],
                    }
                }
            ),
        ),
        (
            "invalid link state",
            make_charge(
                data_overrides={
                    "links": {
                        "orders": [{"order_id": "o1", "state": "inferred", "basis": "guess"}],
                        "lines": None,
                        "delivery_groups": None,
                    }
                }
            ),
        ),
        (
            "negative link amount",
            make_charge(
                data_overrides={
                    "links": {
                        "orders": [
                            {
                                "order_id": "o1",
                                "state": "confirmed",
                                "basis": "invoice",
                                "amount": {"amount": "-5.00", "currency": "USD"},
                            }
                        ],
                        "lines": None,
                        "delivery_groups": None,
                    }
                }
            ),
        ),
        (
            "line link quantity 0",
            make_charge(
                data_overrides={
                    "links": {
                        "orders": None,
                        "lines": [
                            {
                                "order_id": "o1",
                                "line_id": "l1",
                                "state": "confirmed",
                                "basis": "invoice",
                                "quantity": 0,
                            }
                        ],
                        "delivery_groups": None,
                    }
                }
            ),
        ),
        # Tombstone envelope violations
        ("retracted true with non-null data", make_order({"retracted": True})),
        ("retracted false with null data", make_order({"retracted": False}, data_overrides=None)),
        ("omitted retracted with null data", make_order(data_overrides=None)),
    ]

    for label, rec in invalid_cases:
        assert VALIDATOR.validate_record(rec).ok is False, f"expected {label!r} to be rejected"


# ---------------------------------------------------------------------------
# 4. Wire framing and strict JSON parsing
# ---------------------------------------------------------------------------


def test_rejects_wire_framing_violations_and_stream_info_on_record_channel() -> None:
    valid_line = json.dumps(make_order())

    assert parse_json_lines_strict(f"{valid_line}\n\n").errors[0].code == "blank_line"
    assert parse_json_lines_strict(valid_line).errors[0].code == "partial_final_record"
    assert parse_json_lines_strict(f"{valid_line}\r\n").errors[0].code == "crlf_line_ending"
    assert (
        parse_json_lines_strict(f"{valid_line[:1]}\r{valid_line[1:]}\n").errors[0].code
        == "crlf_line_ending"
    )
    assert parse_json_lines_strict(b"\xff\xfe\x0a").errors[0].code == "invalid_utf8"
    assert (
        parse_json_lines_strict(b"\xef\xbb\xbf" + f"{valid_line}\n".encode("utf-8")).errors[0].code
        == "utf8_bom"
    )
    assert parse_json_lines_strict("{not-json\n").errors[0].code == "malformed_json"
    assert parse_json_lines_strict("[1,2,3]\n").errors[0].code == "non_object_line"

    # Duplicate keys: top-level, nested, Unicode escape equivalent, and non-standard constants
    assert parse_json_strict('{"a":1,"a":2}').error.code == "duplicate_key"  # type: ignore[union-attr]
    assert parse_json_strict('{"a":{"x":1,"y":2,"x":3}}').error.code == "duplicate_key"  # type: ignore[union-attr]
    assert parse_json_strict('{"a":1,"\\u0061":2}').error.code == "duplicate_key"  # type: ignore[union-attr]
    assert parse_json_strict('{"x":NaN}').error.code == "malformed_json"  # type: ignore[union-attr]
    assert parse_json_strict('{"x":Infinity}').error.code == "malformed_json"  # type: ignore[union-attr]
    assert parse_json_strict('{"__proto__":1,"path":"a\\\\b"}').ok is True
    assert parse_json_strict('{"__proto__":1,"__proto__":2}').error.code == "duplicate_key"  # type: ignore[union-attr]

    # stream-info mixed into JSONL record stream is rejected
    mixed = f"{valid_line}\n{json.dumps({'v': 1, 'source': 'amazon', 'store_id': 'demo', 'high_water': 1})}\n"
    mixed_res = VALIDATOR.validate_stream(mixed)
    assert mixed_res.ok is False
    assert mixed_res.errors[0].line == 2


# ---------------------------------------------------------------------------
# 5. Semantic checks beyond JSON Schema (single-record)
# ---------------------------------------------------------------------------


def test_rejects_duplicate_local_ids_cancelled_gt_ordered_broken_refs_and_optional_coverage_mismatch() -> None:
    dup_line = make_order(
        data_overrides={
            "lines": [
                {"id": "l1", "title": "A", "quantity": 1},
                {"id": "l1", "title": "B", "quantity": 1},
            ]
        }
    )
    assert VALIDATOR.validate_record(dup_line).errors[0].code == "duplicate_line_id"

    dup_group = make_order(
        data_overrides={
            "delivery_groups": [
                {"id": "g1", "status": "shipped", "lines": []},
                {"id": "g1", "status": "pending", "lines": []},
            ]
        }
    )
    assert VALIDATOR.validate_record(dup_group).errors[0].code == "duplicate_delivery_group_id"

    dup_planned = make_order(
        data_overrides={
            "planned_tenders": [
                {"id": "pt1", "type": "gift_card", "amount": {"amount": "5.00", "currency": "USD"}},
                {"id": "pt1", "type": "card", "amount": None},
            ],
            "coverage": {
                "lines": {"state": "complete", "scope": "o1", "view": "details", "observed_at": "2026-01-01T12:00:00Z"},
                "payments": {"state": "unknown"},
                "planned_tenders": {"state": "complete", "scope": "o1", "view": "details", "observed_at": "2026-01-01T12:00:00Z"},
            },
        }
    )
    assert VALIDATOR.validate_record(dup_planned).errors[0].code == "duplicate_planned_tender_id"

    over_cancelled = make_order(
        data_overrides={
            "lines": [{"id": "l1", "title": "Item", "quantity": 2, "cancelled_quantity": 3}]
        }
    )
    assert VALIDATOR.validate_record(over_cancelled).errors[0].code == "cancelled_exceeds_ordered"

    bad_group_line_ref = make_order(
        data_overrides={
            "delivery_groups": [{"id": "g1", "status": "shipped", "lines": [{"line_id": "missing", "quantity": 1}]}]
        }
    )
    assert VALIDATOR.validate_record(bad_group_line_ref).errors[0].code == "unknown_line_ref"

    bad_adj_line_ref = make_order(
        data_overrides={
            "adjustments": [{"type": "discount", "amount": {"amount": "-1.00", "currency": "USD"}, "line_id": "missing"}]
        }
    )
    assert VALIDATOR.validate_record(bad_adj_line_ref).errors[0].code == "unknown_line_ref"

    bad_adj_group_ref = make_order(
        data_overrides={
            "adjustments": [{"type": "shipping", "amount": {"amount": "5.00", "currency": "USD"}, "delivery_group_id": "g9"}]
        }
    )
    assert VALIDATOR.validate_record(bad_adj_group_ref).errors[0].code == "unknown_delivery_group_ref"

    bad_total_group_ref = make_order(
        data_overrides={
            "delivery_groups": [{"id": "g1", "status": "shipped", "lines": []}],
            "totals": [
                {
                    "label": "Group Total",
                    "value": {"amount": "12.00", "currency": "USD"},
                    "scope": "delivery_group",
                    "delivery_group_id": "g9",
                    "basis": "before_tenders",
                }
            ],
        }
    )
    assert VALIDATOR.validate_record(bad_total_group_ref).errors[0].code == "unknown_delivery_group_ref"

    bad_applied_tender_ref = make_order(
        data_overrides={
            "totals": [
                {
                    "label": "Remaining Due",
                    "value": {"amount": "10.00", "currency": "USD"},
                    "scope": "order",
                    "basis": "remaining_due",
                    "applied_tender_ids": ["pt_missing"],
                }
            ]
        }
    )
    assert VALIDATOR.validate_record(bad_applied_tender_ref).errors[0].code == "unknown_planned_tender_ref"

    bad_optional_coverage = make_order(
        data_overrides={
            "delivery_groups": None,
            "coverage": {
                "lines": {"state": "complete", "scope": "o1", "view": "details", "observed_at": "2026-01-01T12:00:00Z"},
                "payments": {"state": "unknown"},
                "planned_tenders": {"state": "unknown"},
                "delivery_groups": {"state": "complete", "scope": "o1", "view": "details", "observed_at": "2026-01-01T12:00:00Z"},
            },
        }
    )
    assert VALIDATOR.validate_record(bad_optional_coverage).errors[0].code == "coverage_mismatch"


# ---------------------------------------------------------------------------
# 6. Stream identity, cursors, and all 7+ cross-record replay scenarios
# ---------------------------------------------------------------------------


def test_enforces_stream_identity_and_cursor_validation_even_on_empty_streams() -> None:
    empty_info = {"v": 1, "source": "amazon", "store_id": "store-new", "high_water": 0}

    ok_empty = VALIDATOR.validate_stream(
        "",
        stream_info=empty_info,
        expect_source="amazon",
        expect_store_id="store-new",
        after_seq=0,
    )
    assert ok_empty.ok is True
    assert ok_empty.applied == 0

    # Replacement store rejects old store_id even at seq 0
    wrong_store = VALIDATOR.validate_stream(
        "",
        stream_info=empty_info,
        expect_source="amazon",
        expect_store_id="store-old",
        after_seq=0,
    )
    assert wrong_store.ok is False
    assert wrong_store.errors[0].code == "store_id_mismatch"

    # Future cursor rejected
    future_cursor = VALIDATOR.validate_stream(
        "",
        stream_info=empty_info,
        expect_source="amazon",
        expect_store_id="store-new",
        after_seq=1,
    )
    assert future_cursor.ok is False
    assert future_cursor.errors[0].code == "future_cursor"

    # Expired cursor rejected
    expired_cursor = VALIDATOR.validate_stream_info(
        {"v": 1, "source": "amazon", "store_id": "store-new", "high_water": 50},
        after_seq=5,
        min_available_seq=20,
    )
    assert expired_cursor.ok is False
    assert expired_cursor.errors[0].code == "expired_cursor"

    # Record exceeding high_water rejected
    exceeds_high_water = VALIDATOR.validate_stream(
        to_jsonl([make_order({"seq": 4})]),
        stream_info={"v": 1, "source": "amazon", "store_id": "demo", "high_water": 3},
    )
    assert exceeds_high_water.ok is False
    assert exceeds_high_water.errors[0].code == "seq_exceeds_high_water"

    # Invalid stream-info fields rejected
    for bad_info in (
        {"v": 1, "source": "amazon", "store_id": "demo", "high_water": -1},
        {"v": 1, "source": "amazon", "store_id": "demo", "high_water": 1.5},
        {"v": 1, "source": "Amazon", "store_id": "demo", "high_water": 0},
        {"v": 1, "source": "amazon", "store_id": "", "high_water": 0},
        {"v": 1, "source": "amazon", "high_water": 0},
    ):
        assert VALIDATOR.validate_stream_info(bad_info).ok is False

    # Invalid after_seq rejected even without stream-info (including bool)
    for bad_after in (-1, True):
        bad_cursor = VALIDATOR.validate_stream("", after_seq=bad_after)  # type: ignore[arg-type]
        assert bad_cursor.ok is False
        assert bad_cursor.errors[0].code == "invalid_cursor"

    # Record not strictly after after_seq rejected
    not_after_cursor = VALIDATOR.validate_stream(
        to_jsonl([make_order({"seq": 2})]),
        stream_info={"v": 1, "source": "amazon", "store_id": "demo", "high_water": 3},
        after_seq=2,
    )
    assert not_after_cursor.ok is False
    assert not_after_cursor.errors[0].code == "seq_not_after_cursor"


def test_sequence_scenario_1_exact_duplicate_replay_ignoring_key_order_is_noop() -> None:
    o1 = make_order({"seq": 1, "rev": 1})
    o1_reordered = {
        "data": dict(reversed(list(o1["data"].items()))),
        "observed_at": o1["observed_at"],
        "source_id": o1["source_id"],
        "rev": o1["rev"],
        "id": o1["id"],
        "kind": o1["kind"],
        "seq": o1["seq"],
        "store_id": o1["store_id"],
        "source": o1["source"],
        "v": o1["v"],
    }
    assert canonical_json(o1) == canonical_json(o1_reordered)

    res = VALIDATOR.validate_stream(to_jsonl([o1, o1_reordered]))
    assert res.ok is True
    assert res.applied == 1
    assert res.noops == 1


def test_sequence_scenario_2_distinct_sources_with_colliding_ids_stay_independent() -> None:
    amazon_order = make_order({"source": "amazon", "store_id": "shared", "seq": 1, "id": "o1", "rev": 1})
    receipt_order = make_order(
        {"source": "receipts", "store_id": "shared", "seq": 1, "id": "o1", "rev": 1, "source_id": None},
        data_overrides={
            "merchant": {"name": "Other Merchant"},
            "lines": [
                {
                    "id": "l1",
                    "title": "Local item",
                    "quantity": 1,
                    "product_ids": [{"namespace": "gtin", "value": "0001234567890"}],
                }
            ],
        },
    )
    res = VALIDATOR.validate_stream(to_jsonl([amazon_order, receipt_order]))
    assert res.ok is True, res.errors
    assert res.applied == 2
    assert len(res.streams) == 2


def test_sequence_scenario_3_retraction_tombstone_and_explicit_restoration_with_gaps() -> None:
    active = make_order({"seq": 1, "rev": 1})
    tombstone = {
        "v": 1,
        "source": "amazon",
        "store_id": "demo",
        "seq": 5,
        "kind": "order",
        "id": "o1",
        "rev": 2,
        "source_id": "DEMO-1",
        "observed_at": "2026-01-02T12:00:00Z",
        "retracted": True,
        "data": None,
    }
    restored = make_order(
        {
            "seq": 12,
            "rev": 3,
            "observed_at": "2026-01-03T12:00:00Z",
            "retracted": False,
        }
    )

    res = VALIDATOR.validate_stream(to_jsonl([active, tombstone, restored]))
    assert res.ok is True, res.errors
    assert res.applied == 3
    assert len(res.streams[0]["active_entities"]) == 1
    assert res.streams[0]["active_entities"][0]["rev"] == 3
    assert len(res.streams[0]["retracted_entities"]) == 0


def test_sequence_scenario_4_rejects_conflicting_content_on_same_seq_or_reassigned_rev() -> None:
    o1 = make_order({"seq": 1, "rev": 1})
    o1_modified_same_seq = make_order({"seq": 1, "rev": 1}, data_overrides={"status": "cancelled"})
    res_same_seq = VALIDATOR.validate_stream(to_jsonl([o1, o1_modified_same_seq]))
    assert res_same_seq.ok is False
    assert res_same_seq.errors[0].code == "conflicting_seq"

    # Previous rev assigned to a new seq with identical content
    o1_reassigned_rev = make_order({"seq": 2, "rev": 1})
    res_reassigned = VALIDATOR.validate_stream(to_jsonl([o1, o1_reassigned_rev]))
    assert res_reassigned.ok is False
    assert res_reassigned.errors[0].code == "duplicate_rev_new_seq"

    # Previous rev assigned to a new seq with conflicting content
    o1_conflicting_rev = make_order({"seq": 2, "rev": 1}, data_overrides={"status": "cancelled"})
    res_conflicting_rev = VALIDATOR.validate_stream(to_jsonl([o1, o1_conflicting_rev]))
    assert res_conflicting_rev.ok is False
    assert res_conflicting_rev.errors[0].code == "conflicting_rev"


def test_sequence_scenario_5_rejects_stale_revisions_for_entity() -> None:
    rev2 = make_order({"seq": 1, "rev": 2})
    rev1 = make_order({"seq": 2, "rev": 1})
    res = VALIDATOR.validate_stream(to_jsonl([rev2, rev1]))
    assert res.ok is False
    assert res.errors[0].code == "stale_rev"


def test_sequence_scenario_6_rejects_implicit_restoration_without_explicit_retracted_false() -> None:
    active = make_order({"seq": 1, "rev": 1})
    tombstone = {
        "v": 1,
        "source": "amazon",
        "store_id": "demo",
        "seq": 2,
        "kind": "order",
        "id": "o1",
        "rev": 2,
        "source_id": "DEMO-1",
        "observed_at": "2026-01-02T12:00:00Z",
        "retracted": True,
        "data": None,
    }
    implicit_restore = make_order({"seq": 3, "rev": 3, "observed_at": "2026-01-03T12:00:00Z"})
    assert "retracted" not in implicit_restore

    res = VALIDATOR.validate_stream(to_jsonl([active, tombstone, implicit_restore]))
    assert res.ok is False
    assert res.errors[0].code == "implicit_restoration"


def test_sequence_scenario_7_rejects_out_of_order_delivery_of_unseen_lower_seq() -> None:
    seq2 = make_charge({"seq": 2, "rev": 1})
    seq1 = make_order({"seq": 1, "rev": 1})
    res = VALIDATOR.validate_stream(to_jsonl([seq2, seq1]))
    assert res.ok is False
    assert res.errors[0].code == "out_of_order_seq"


def test_allows_forward_references_refund_first_and_resolves_once_targets_arrive() -> None:
    refund_first = make_refund(
        {"seq": 1, "rev": 1},
        data_overrides={
            "links": {
                "orders": [{"order_id": "o1", "state": "confirmed", "basis": "returns"}],
                "lines": None,
                "delivery_groups": None,
                "charges": [{"charge_id": "c1", "state": "confirmed", "basis": "returns"}],
            }
        },
    )

    partial_res = VALIDATOR.validate_stream(to_jsonl([refund_first]))
    assert partial_res.ok is True
    assert len(partial_res.unresolved_references) == 2

    full_res = VALIDATOR.validate_stream(
        to_jsonl([refund_first, make_order({"seq": 2, "rev": 1}), make_charge({"seq": 3, "rev": 1})])
    )
    assert full_res.ok is True
    assert full_res.unresolved_references == ()
