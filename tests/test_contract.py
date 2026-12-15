"""Executable positive, negative, wire-framing, semantic, and replay contract tests."""

from __future__ import annotations

import copy
import decimal
from decimal import Decimal
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib
from types import MappingProxyType
from typing import Any

import pytest

from amazon_orders.contract import (
    ContractValidationError,
    JsonLinesParseResult,
    JsonParseResult,
    MAX_INTEGER_BITS,
    MAX_JSON_DEPTH,
    MAX_JSON_NODES,
    MAX_SAFE_INTEGER,
    canonical_json,
    create_contract_validator,
    decode_utf8_strict,
    parse_json_lines_strict,
    parse_json_strict,
    validate_record_semantics,
)
import amazon_orders.contract.validator as validator_mod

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


def write_jsonl(path: Path, text: str) -> Path:
    """Write a UTF-8 JSON Lines fixture with explicit LF endings on every platform."""
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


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


# ---------------------------------------------------------------------------
# 7. Hardening regressions (exact numbers, session isolation, cursors, CLI, wheel fallback)
# ---------------------------------------------------------------------------


def test_preserves_exact_json_numbers_canonicalizes_equivalent_forms_and_rejects_overflow() -> None:
    # Large float precision loss does not erase replay conflicts
    o1_line = json.dumps(make_order({"seq": 1, "rev": 1})).replace(
        '"status": "placed"',
        '"status": "placed", "ext_num": 9007199254740992.0',
    )
    o2_line = json.dumps(make_order({"seq": 1, "rev": 1})).replace(
        '"status": "placed"',
        '"status": "placed", "ext_num": 9007199254740993.0',
    )
    conflict = VALIDATOR.validate_stream(f"{o1_line}\n{o2_line}\n")
    assert conflict.ok is False
    assert conflict.errors[0].code == "conflicting_seq"

    # Near-1 float version is not rounded to v: 1
    bad_v_line = json.dumps(make_order()).replace('"v": 1', '"v": 1.00000000000000001', 1)
    bad_v = VALIDATOR.validate_stream(f"{bad_v_line}\n")
    assert bad_v.ok is False
    assert bad_v.errors[0].code == "unsupported_version"

    # Large finite exponent (1e400) does not become Infinity; extreme overflow rejected
    big1 = json.dumps(make_order({"seq": 1, "rev": 1})).replace(
        '"status": "placed"',
        '"status": "placed", "ext_big": 1e400',
    )
    big2 = json.dumps(make_order({"seq": 1, "rev": 1})).replace(
        '"status": "placed"',
        '"status": "placed", "ext_big": 1e401',
    )
    assert VALIDATOR.validate_stream(f"{big1}\n").ok is True
    big_conflict = VALIDATOR.validate_stream(f"{big1}\n{big2}\n")
    assert big_conflict.ok is False
    assert big_conflict.errors[0].code == "conflicting_seq"

    extreme = parse_json_strict('{"x": 1e99999999999999999999}')
    assert extreme.ok is False
    assert extreme.error is not None
    assert extreme.error.code == "malformed_json"

    # Direct Python non-finite floats rejected
    inf_order = make_order(data_overrides={"ext_inf": float("inf")})
    nan_order = make_order(data_overrides={"ext_nan": float("nan")})
    assert VALIDATOR.validate_record(inf_order).errors[0].code == "malformed_json"
    assert VALIDATOR.validate_record(nan_order).errors[0].code == "malformed_json"

    # Equivalent JSON numbers replay as no-op and preserve type distinctions
    assert canonical_json({"a": 1, "b": 0, "c": 100}) == canonical_json(
        {"a": Decimal("1.0"), "b": -0.0, "c": Decimal("1e2")}
    )
    assert canonical_json({"a": 1}) != canonical_json({"a": "1"})
    assert canonical_json({"a": 1}) != canonical_json({"a": True})

    q_int_line = json.dumps(make_order({"seq": 1, "rev": 1}))
    q_float_line = q_int_line.replace('"quantity": 2', '"quantity": 2.0').replace('"seq": 1', '"seq": 1.0', 1)
    equiv = VALIDATOR.validate_stream(f"{q_int_line}\n{q_float_line}\n")
    assert equiv.ok is True, equiv.errors
    assert equiv.applied == 1
    assert equiv.noops == 1


def test_enforces_cancelled_quantity_bounds_for_integral_float_and_decimal_inputs() -> None:
    float_qty = make_order(
        data_overrides={"lines": [{"id": "l1", "title": "Item", "quantity": 1.0, "cancelled_quantity": 2}]}
    )
    assert VALIDATOR.validate_record(float_qty).errors[0].code == "cancelled_exceeds_ordered"

    float_cancelled = make_order(
        data_overrides={"lines": [{"id": "l1", "title": "Item", "quantity": 2, "cancelled_quantity": 3.0}]}
    )
    assert VALIDATOR.validate_record(float_cancelled).errors[0].code == "cancelled_exceeds_ordered"

    json_line = json.dumps(
        make_order(data_overrides={"lines": [{"id": "l1", "title": "Item", "quantity": 1, "cancelled_quantity": 2}]})
    ).replace('"quantity": 1', '"quantity": 1.0')
    res = VALIDATOR.validate_stream(f"{json_line}\n")
    assert res.ok is False
    assert res.errors[0].code == "cancelled_exceeds_ordered"


def test_rejected_records_never_create_phantom_entities_and_snapshots_resist_caller_mutation() -> None:
    session = VALIDATOR.create_stream_session()
    o_a = make_order({"seq": 2, "id": "o-a", "rev": 1})
    o_b_ooo = make_order({"seq": 1, "id": "o-b", "rev": 1})
    o_c_conflict = make_order({"seq": 2, "id": "o-c", "rev": 1})

    assert session.ingest(o_a).ok is True
    assert session.ingest(o_b_ooo).errors[0].code == "out_of_order_seq"
    assert session.ingest(o_c_conflict).errors[0].code == "conflicting_seq"

    summary = session.snapshot_summary()
    assert len(summary) == 1
    assert summary[0]["active_entities"] == [{"kind": "order", "id": "o-a", "rev": 1}]
    assert summary[0]["retracted_entities"] == []

    # Mutating caller dict after ingestion must not alter stored cross-reference state
    charge = make_charge(
        {"seq": 3, "id": "c-mut", "rev": 1},
        data_overrides={
            "links": {
                "orders": [{"order_id": "o-missing", "state": "confirmed", "basis": "invoice"}],
                "lines": None,
                "delivery_groups": None,
            }
        },
    )
    assert session.ingest(charge).ok is True
    assert len(session.inspect_cross_references()) == 1
    charge["data"]["links"]["orders"].clear()
    assert len(session.inspect_cross_references()) == 1


def test_stream_session_validates_metadata_and_cursors_eagerly_and_bootstrap_truncation_fails() -> None:
    # Bootstrap cursor 0 fails when history is truncated (min_available_seq > 1), succeeds at 1
    truncated = VALIDATOR.validate_stream_info(
        {"v": 1, "source": "amazon", "store_id": "demo", "high_water": 50},
        after_seq=0,
        min_available_seq=20,
    )
    assert truncated.ok is False
    assert truncated.errors[0].code == "expired_cursor"

    untruncated = VALIDATOR.validate_stream_info(
        {"v": 1, "source": "amazon", "store_id": "demo", "high_water": 50},
        after_seq=0,
        min_available_seq=1,
    )
    assert untruncated.ok is True

    # Invalid min_available_seq values rejected
    for bad_min in (0, -5, True):
        bad = VALIDATOR.validate_stream_info(
            {"v": 1, "source": "amazon", "store_id": "demo", "high_water": 50},
            after_seq=0,
            min_available_seq=bad_min,  # type: ignore[arg-type]
        )
        assert bad.ok is False
        assert bad.errors[0].code == "invalid_cursor"

    # StreamSession rejects bad version, missing high_water, conflicting expectations, and bad cursors
    with pytest.raises(ContractValidationError) as exc_v:
        VALIDATOR.create_stream_session(
            stream_info={"v": 2, "source": "amazon", "store_id": "demo", "high_water": 3}
        )
    assert exc_v.value.errors[0].code == "unsupported_version"

    with pytest.raises(ContractValidationError) as exc_hw:
        VALIDATOR.create_stream_session(stream_info={"v": 1, "source": "amazon", "store_id": "demo"})
    assert exc_hw.value.errors[0].code == "schema_validation_failed"

    with pytest.raises(ContractValidationError) as exc_src:
        VALIDATOR.create_stream_session(
            expect_source="amazon",
            stream_info={"v": 1, "source": "other", "store_id": "demo", "high_water": 3},
        )
    assert exc_src.value.errors[0].code == "source_mismatch"

    with pytest.raises(ContractValidationError) as exc_exp:
        VALIDATOR.create_stream_session(
            stream_info={"v": 1, "source": "amazon", "store_id": "demo", "high_water": 50},
            after_seq=0,
            min_available_seq=20,
        )
    assert exc_exp.value.errors[0].code == "expired_cursor"

    # Empty stream with identity expectations and no stream_info fails closed
    unverified = VALIDATOR.validate_stream(
        b"",
        expect_source="amazon",
        expect_store_id="wrong-store",
        after_seq=0,
    )
    assert unverified.ok is False
    assert unverified.errors[0].code == "unverified_stream_identity"


def test_currency_snapshot_rejects_withdrawn_codes_and_accepts_active_codes() -> None:
    for withdrawn in ("HRK", "SLL", "ZWL", "ANG", "CUC", "BGN"):
        rec = make_order(data_overrides={"currency": withdrawn})
        res = VALIDATOR.validate_record(rec)
        assert res.ok is False, f"expected withdrawn currency {withdrawn} to be rejected"
        assert res.errors[0].code == "unknown_currency"

    for active in ("EUR", "SLE", "ZWG", "XCG", "VED", "XAD"):
        rec = make_order(data_overrides={"currency": active})
        res = VALIDATOR.validate_record(rec)
        assert res.ok is True, f"expected active currency {active} to be accepted: {res.errors}"


def test_rfc3339_supports_valid_leap_seconds_and_leap_days() -> None:
    leap_sec = make_order({"observed_at": "2016-12-31T23:59:60Z"})
    assert VALIDATOR.validate_record(leap_sec).ok is True

    leap_sec_frac = make_order({"observed_at": "2016-12-31T23:59:60.500Z"})
    assert VALIDATOR.validate_record(leap_sec_frac).ok is True

    bad_leap_sec = make_order({"observed_at": "2016-12-31T12:34:60Z"})
    assert VALIDATOR.validate_record(bad_leap_sec).ok is False

    bad_leap_date = make_order({"observed_at": "2026-02-29T23:59:60Z"})
    assert VALIDATOR.validate_record(bad_leap_date).ok is False

    leap_day = make_order({"observed_at": "2024-02-29T00:00:00Z"}, data_overrides={"placed": "2024-02-29"})
    assert VALIDATOR.validate_record(leap_day).ok is True


def test_rejects_deeply_nested_json_and_unpaired_surrogates_without_crashing() -> None:
    # Extreme nesting returns structured error instead of RecursionError
    huge_nested = ("[" * 5000) + ("]" * 5000)
    parsed_huge = parse_json_strict(huge_nested)
    assert parsed_huge.ok is False
    assert parsed_huge.error is not None
    assert parsed_huge.error.code == "nesting_depth_exceeded"

    # Moderate nesting exceeding MAX_JSON_DEPTH under extensions
    nested_ext: dict[str, Any] = {}
    cur = nested_ext
    for _ in range(200):
        nxt: dict[str, Any] = {}
        cur["a"] = nxt
        cur = nxt
    deep_order = make_order({"extensions": {"deep": nested_ext}})
    res_deep = VALIDATOR.validate_record(deep_order)
    assert res_deep.ok is False
    assert res_deep.errors[0].code == "nesting_depth_exceeded"

    # Unpaired UTF-16 surrogates in Python str and escaped JSON strings
    ok_sur, _, err_sur = decode_utf8_strict('{"title":"\ud800"}\n')
    assert ok_sur is False
    assert err_sur is not None
    assert err_sur.code == "invalid_utf8"

    escaped_sur = json.dumps(make_order()).replace("Sample notebook", "Bad \\ud800 title")
    # json.dumps escaped the backslash, so restore a single JSON \ud800 escape
    escaped_sur = escaped_sur.replace("Bad \\\\ud800 title", "Bad \\ud800 title")
    res_sur = VALIDATOR.validate_stream(f"{escaped_sur}\n")
    assert res_sur.ok is False
    assert res_sur.errors[0].code == "invalid_utf8"


def test_cli_reports_line_numbers_enforces_unverified_identity_and_handles_deep_nesting(
    tmp_path: Path,
) -> None:
    # Line number included in stderr for semantic failure on line 2
    stream_file = write_jsonl(
        tmp_path / "bad-line2.jsonl",
        to_jsonl(
            [
                make_order({"seq": 1, "id": "o1", "rev": 1}),
                make_order({"seq": 2, "id": "o2", "rev": 1}, data_overrides={"currency": "HRK"}),
            ]
        ),
    )
    assert b"\r" not in stream_file.read_bytes()
    proc_line = subprocess.run(
        [sys.executable, "-m", "amazon_orders.contract.cli", "--stream", str(stream_file)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_line.returncode == 1
    assert "unknown_currency" in proc_line.stderr
    assert "(line 2)" in proc_line.stderr

    # CLI with --expect-source and no --stream / --stream-info fails closed
    proc_unverified = subprocess.run(
        [
            sys.executable,
            "-m",
            "amazon_orders.contract.cli",
            "--expect-source",
            "amazon",
            "--expect-store-id",
            "demo",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_unverified.returncode == 1
    assert "unverified_stream_identity" in proc_unverified.stderr

    # CLI --min-available-seq catches truncated bootstrap cursor 0
    info_file = tmp_path / "info.json"
    info_file.write_text(
        json.dumps({"v": 1, "source": "amazon", "store_id": "demo", "high_water": 50}),
        encoding="utf-8",
        newline="\n",
    )
    proc_trunc = subprocess.run(
        [
            sys.executable,
            "-m",
            "amazon_orders.contract.cli",
            "--stream-info",
            str(info_file),
            "--after-seq",
            "0",
            "--min-available-seq",
            "20",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_trunc.returncode == 1
    assert "expired_cursor" in proc_trunc.stderr

    # CLI returns structured error (no Python traceback) on deeply nested JSON
    nested_file = write_jsonl(tmp_path / "deep.jsonl", ("[" * 5000) + ("]" * 5000) + "\n")
    assert b"\r" not in nested_file.read_bytes()
    proc_deep = subprocess.run(
        [sys.executable, "-m", "amazon_orders.contract.cli", "--stream", str(nested_file)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_deep.returncode == 1
    assert "nesting_depth_exceeded" in proc_deep.stderr
    assert "Traceback" not in proc_deep.stderr


def test_bundled_wheel_schema_fallback_and_force_include_mapping(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    force_include = pyproject["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    assert force_include["schemas/orders-v1.schema.json"] == "amazon_orders/contract/_schemas/orders-v1.schema.json"
    assert (
        force_include["schemas/stream-info-v1.schema.json"]
        == "amazon_orders/contract/_schemas/stream-info-v1.schema.json"
    )

    bundled_dir = tmp_path / "_schemas"
    bundled_dir.mkdir()
    shutil.copy2(REPO_ROOT / "schemas" / "orders-v1.schema.json", bundled_dir / "orders-v1.schema.json")
    shutil.copy2(REPO_ROOT / "schemas" / "stream-info-v1.schema.json", bundled_dir / "stream-info-v1.schema.json")

    monkeypatch.setattr(validator_mod, "_REPO_SCHEMA_DIR", tmp_path / "nonexistent-schemas")
    monkeypatch.setattr(validator_mod, "_BUNDLED_SCHEMA_DIR", bundled_dir)

    fallback_validator = create_contract_validator()
    res = fallback_validator.validate_stream(
        (REPO_ROOT / "examples" / "reference-stream.jsonl").read_bytes(),
        stream_info=(REPO_ROOT / "examples" / "reference-stream-info.json").read_bytes(),
        expect_source="amazon",
        expect_store_id="demo",
    )
    assert res.ok is True, res.errors
    assert res.applied == 3


def test_round2_hardening_leap_seconds_exact_floats_units_types_depth_pointers_and_cursors() -> None:
    # 1. Leap-second date and separator strictness
    assert VALIDATOR.validate_record(make_order({"observed_at": "2016-12-31T23:59:60Z"})).ok is True
    assert VALIDATOR.validate_record(make_order({"observed_at": "2015-06-30T23:59:60Z"})).ok is True
    for bad_leap in (
        "2016-12-31 23:59:60Z",
        "2016-12-31t23:59:60Z",
        "2016-12-31T23:59:60z",
        "2026-01-15T23:59:60Z",
        "2026-01-31T23:59:60Z",
    ):
        assert VALIDATOR.validate_record(make_order({"observed_at": bad_leap})).ok is False, bad_leap

    # 2. Exact integral float canonicalization (2**63 vs 9223372036854776000)
    session_flt = VALIDATOR.create_stream_session()
    rec_f63 = make_order({"seq": 1, "rev": 1}, data_overrides={"big_num": float(2**63)})
    rec_i63 = make_order({"seq": 1, "rev": 1}, data_overrides={"big_num": 2**63})
    rec_rounded = make_order({"seq": 1, "rev": 1}, data_overrides={"big_num": 9223372036854776000})
    assert session_flt.ingest(rec_f63).status == "applied"
    assert session_flt.ingest(rec_i63).status == "noop"
    assert session_flt.ingest(rec_rounded).errors[0].code == "conflicting_seq"

    # 3. ISO 4217 active unit/fund/metal codes accepted; sentinels still rejected
    for unit_code in ("CLF", "BOV", "CHE", "CHW", "COU", "MXV", "USN", "UYI", "UYW", "XUA", "XAU", "XAG"):
        assert VALIDATOR.validate_record(make_order(data_overrides={"currency": unit_code})).ok is True, unit_code
    for sentinel in ("XXX", "XTS"):
        assert VALIDATOR.validate_record(make_order(data_overrides={"currency": sentinel})).errors[0].code == "unknown_currency"

    # 4. Non-JSON Python values and non-string keys rejected before canonicalization; MappingProxyType cloned safely
    for bad_rec in (
        make_order(data_overrides={"future": {1, 2}}),
        make_order(data_overrides={"future": b"raw"}),
        make_order(data_overrides={"future": (1, 2)}),
        make_order(data_overrides={"future": {1: "x"}}),
    ):
        res_bad = VALIDATOR.validate_record(bad_rec)
        assert res_bad.ok is False
        assert res_bad.errors[0].code == "invalid_json_value"

    session_proxy = VALIDATOR.create_stream_session()
    proxy_rec = make_order({"seq": 1, "rev": 1}, data_overrides={"ro": MappingProxyType({"x": 1})})
    assert session_proxy.ingest(proxy_rec).status == "applied"
    assert session_proxy.ingest(proxy_rec).status == "noop"

    # 5. Direct validate_record_semantics handles unvalidated non-string ref values without TypeError
    sem_errs = validate_record_semantics(
        {
            "v": 1,
            "kind": "order",
            "data": {
                "lines": [],
                "adjustments": [{"type": "x", "amount": {}, "line_id": ["l1"], "delivery_group_id": {"g": 1}}],
                "totals": [{"scope": "delivery_group", "delivery_group_id": ["g1"], "applied_tender_ids": [["pt1"]]}],
            },
        }
    )
    assert [e.code for e in sem_errs] == [
        "unknown_line_ref",
        "unknown_delivery_group_ref",
        "unknown_delivery_group_ref",
        "unknown_planned_tender_ref",
    ]

    # 6. RFC 6901 root JSON Pointer is "" (empty string), not "/"
    missing_v = make_order()
    del missing_v["v"]
    res_root = VALIDATOR.validate_record(missing_v)
    assert res_root.ok is False
    assert res_root.errors[0].details["instance_path"] == ""

    # 7. Exact container nesting depth boundary (128 accepted, 129 rejected for both empty and scalar-containing)
    def nest(levels: int, leaf: Any) -> Any:
        val = leaf
        for _ in range(levels):
            val = [val]
        return val

    # Note: top-level array is itself depth 1; nest(127, []) has 128 nested lists, nest(128, 1) has 128 nested lists
    assert parse_json_strict(json.dumps(nest(MAX_JSON_DEPTH - 1, []))).ok is True
    assert parse_json_strict(json.dumps(nest(MAX_JSON_DEPTH, 1))).ok is True
    assert parse_json_strict(json.dumps(nest(MAX_JSON_DEPTH, []))).error.code == "nesting_depth_exceeded"  # type: ignore[union-attr]
    assert parse_json_strict(json.dumps(nest(MAX_JSON_DEPTH + 1, 1))).error.code == "nesting_depth_exceeded"  # type: ignore[union-attr]

    # 8. Partial final record carries accurate 1-based line number
    line1 = json.dumps(make_order({"seq": 1, "id": "o1"}))
    line2 = json.dumps(make_order({"seq": 2, "id": "o2"}))
    partial = parse_json_lines_strict(f"{line1}\n{line2}")
    assert partial.ok is False
    assert partial.errors[0].code == "partial_final_record"
    assert partial.errors[0].line == 2

    # 9. Inconsistent min_available_seq > high_water + 1 and empty-stream future cursor without stream-info
    inconsistent = VALIDATOR.validate_stream_info(
        {"v": 1, "source": "amazon", "store_id": "demo", "high_water": 10},
        min_available_seq=12,
    )
    assert inconsistent.ok is False
    assert inconsistent.errors[0].code == "invalid_cursor"

    unverified_cur = VALIDATOR.validate_stream(b"", after_seq=999999)
    assert unverified_cur.ok is False
    assert unverified_cur.errors[0].code == "unverified_cursor"


def test_round3_hardening_cursor_stream_binding_retention_floor_exact_floats_schema_redaction_and_framing(
    tmp_path: Path,
) -> None:
    # 1. Single cursor binds to one stream identity and rejects records from a second store/source
    store_a = make_order({"source": "amazon", "store_id": "store-a", "seq": 11, "id": "o1", "rev": 1})
    store_b = make_order({"source": "amazon", "store_id": "store-b", "seq": 12, "id": "o2", "rev": 1})
    mixed_cur = VALIDATOR.validate_stream(to_jsonl([store_a, store_b]), after_seq=10)
    assert mixed_cur.ok is False
    assert mixed_cur.errors[0].code == "store_id_mismatch"

    # 2. min_available_seq enforces retention floor even when after_seq is omitted
    below_floor = VALIDATOR.validate_stream(
        to_jsonl([make_order({"seq": 1, "rev": 1})]),
        stream_info={"v": 1, "source": "amazon", "store_id": "demo", "high_water": 50},
        min_available_seq=20,
    )
    assert below_floor.ok is False
    assert below_floor.errors[0].code == "seq_below_min_available"

    at_floor = VALIDATOR.validate_stream(
        to_jsonl([make_order({"seq": 20, "rev": 1})]),
        stream_info={"v": 1, "source": "amazon", "store_id": "demo", "high_water": 50},
        min_available_seq=20,
    )
    assert at_floor.ok is True, at_floor.errors

    # 3. Exact float canonicalization is consistent for both integral and non-integral floats
    session_exact = VALIDATOR.create_stream_session()
    f_01 = make_order({"seq": 1, "rev": 1}, data_overrides={"x": 0.1})
    d_exact_01 = make_order({"seq": 1, "rev": 1}, data_overrides={"x": Decimal.from_float(0.1)})
    d_decimal_01 = make_order({"seq": 1, "rev": 1}, data_overrides={"x": Decimal("0.1")})
    assert session_exact.ingest(f_01).status == "applied"
    assert session_exact.ingest(d_exact_01).status == "noop"
    assert session_exact.ingest(d_decimal_01).errors[0].code == "conflicting_seq"

    # 4. Schema errors descend past root oneOf and never echo private/unrelated record values
    bad_amt = make_order(
        data_overrides={
            "private_note": "TOP_SECRET_NEVER_PRINT_ME",
            "lines": [
                {
                    "id": "l1",
                    "title": "Sample notebook",
                    "quantity": 1,
                    "unit_price": {"amount": "1.", "currency": "USD"},
                }
            ],
        }
    )
    res_amt = VALIDATOR.validate_record(bad_amt)
    assert res_amt.ok is False
    assert res_amt.errors[0].details["instance_path"] == "/data/lines/0/unit_price/amount"
    assert "TOP_SECRET_NEVER_PRINT_ME" not in res_amt.errors[0].message

    bad_amt_file = write_jsonl(tmp_path / "bad-amt.jsonl", to_jsonl([bad_amt]))
    assert b"\r" not in bad_amt_file.read_bytes()
    proc_amt = subprocess.run(
        [sys.executable, "-m", "amazon_orders.contract.cli", "--stream", str(bad_amt_file)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_amt.returncode == 1
    assert "/data/lines/0/unit_price/amount" in proc_amt.stderr
    assert "TOP_SECRET_NEVER_PRINT_ME" not in proc_amt.stderr

    # 5. Public canonical_json rejects cyclic containers cleanly without infinite looping
    cyclic: list[Any] = []
    cyclic.append(cyclic)
    with pytest.raises(ValueError, match="nesting depth"):
        canonical_json(cyclic)

    # 6. Oversized Python ints and deeply nested unvalidated values return structured errors without ValueError/RecursionError
    sem_huge = validate_record_semantics({"v": 10**5000})
    assert sem_huge[0].code == "unsupported_version"

    deep_bad_v: Any = 1
    for _ in range(2000):
        deep_bad_v = [deep_bad_v]
    sem_deep = validate_record_semantics({"v": deep_bad_v})
    assert sem_deep[0].code == "unsupported_version"

    huge_seq = VALIDATOR.validate_record(make_order({"seq": 10**5000}))
    assert huge_seq.ok is False
    assert huge_seq.errors[0].code == "malformed_json"

    # 7. Invalid UTF-8 bytes carry accurate 1-based physical line number; earlier line errors precede partial_final_record
    bad_utf8 = parse_json_lines_strict(b"{}\n\xff\n")
    assert bad_utf8.ok is False
    assert bad_utf8.errors[0].code == "invalid_utf8"
    assert bad_utf8.errors[0].line == 2

    earlier_bad = parse_json_lines_strict('not json\n{"v":1')
    assert earlier_bad.ok is False
    assert earlier_bad.errors[0].code == "malformed_json"
    assert earlier_bad.errors[0].line == 1


def test_round4_hardening_oneof_discriminators_decimal_context_dag_prefix_and_exports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Root oneOf keeps active order branch (never suggests tombstone) and deduplicates missing coverage
    no_cov = make_order()
    del no_cov["data"]["coverage"]
    res_no_cov = VALIDATOR.validate_record(no_cov)
    assert res_no_cov.ok is False
    assert all("retracted" not in e.message for e in res_no_cov.errors)
    assert any("coverage" in e.message for e in res_no_cov.errors)
    assert sum(1 for e in res_no_cov.errors if e.message == "/data: missing required property 'coverage'") == 1

    # 2. Nested oneOf for coverage state and total scope selects the discriminator-matched branch
    bad_cov = make_order()
    bad_cov["data"]["coverage"]["lines"] = {"state": "complete"}
    res_cov = VALIDATOR.validate_record(bad_cov)
    assert res_cov.ok is False
    assert all("unknown" not in e.message for e in res_cov.errors)
    assert any("scope" in e.message and "view" in e.message and "observed_at" in e.message for e in res_cov.errors)

    bad_total = make_order(
        data_overrides={
            "totals": [
                {
                    "label": "Group Total",
                    "value": {"amount": "12.00", "currency": "USD"},
                    "scope": "delivery_group",
                    "basis": "before_tenders",
                }
            ]
        }
    )
    res_tot = VALIDATOR.validate_record(bad_total)
    assert res_tot.ok is False
    assert any("delivery_group_id" in e.message for e in res_tot.errors)
    assert all("must equal 'order'" not in e.message for e in res_tot.errors)

    # 3. Direct validate_record_semantics handles oversized cancelled_quantity without ValueError
    huge_cancel = validate_record_semantics(
        {"v": 1, "kind": "order", "data": {"lines": [{"id": "l1", "quantity": 1, "cancelled_quantity": 10**5000}]}}
    )
    assert huge_cancel[0].code == "cancelled_exceeds_ordered"
    assert "<int:" in huge_cancel[0].message

    # 4. Exact float canonicalization does not trip FloatOperation trap or mutate caller decimal flags
    with decimal.localcontext() as ctx:
        ctx.traps[decimal.FloatOperation] = True
        ctx.flags[decimal.FloatOperation] = False
        encoded = canonical_json({"x": 0.1})
        assert encoded.startswith('{"x":0.10000000000000000555')
        assert ctx.flags[decimal.FloatOperation] is False

    # 5. validate_stream reports earlier schema/semantic failure before later partial_final_record
    prefix_fail = VALIDATOR.validate_stream('{}\n{"v":1')
    assert prefix_fail.ok is False
    assert prefix_fail.errors[0].code == "schema_validation_failed"
    assert prefix_fail.errors[0].line == 1

    # 6. Boolean false subschema reports "property is not allowed" and non-null keyword
    bad_charge = make_charge()
    bad_charge["data"]["links"]["charges"] = []
    res_false = VALIDATOR.validate_record(bad_charge)
    assert res_false.ok is False
    assert res_false.errors[0].details["keyword"] == "false"
    assert "property is not allowed" in res_false.errors[0].message

    # 7. Extension keys with newlines are redacted in human-facing diagnostic message while preserving machine pointer
    bad_ext = make_order({"extensions": {"PRIVATE_NOTE\nother": "not-an-object"}})
    res_ext = VALIDATOR.validate_record(bad_ext)
    assert res_ext.ok is False
    assert any(e.details["instance_path"] == "/extensions/PRIVATE_NOTE\nother" for e in res_ext.errors)
    assert all("PRIVATE_NOTE" not in e.message and "\n" not in e.message for e in res_ext.errors)

    # 8. Stream-info decode/parse errors carry document="stream-info" attribution
    bom_info = VALIDATOR.validate_stream(b"", stream_info=b"\xef\xbb\xbf{}")
    assert bom_info.ok is False
    assert bom_info.errors[0].code == "utf8_bom"
    assert bom_info.errors[0].details.get("document") == "stream-info"
    assert bom_info.errors[0].message.startswith("stream-info:")

    # 9. Shared-reference DAG hits MAX_JSON_NODES cleanly without exponential hang
    dag: Any = []
    for _ in range(30):
        dag = [dag, dag]
    res_dag = VALIDATOR.validate_record(make_order(data_overrides={"dag": dag}))
    assert res_dag.ok is False
    assert res_dag.errors[0].code == "node_limit_exceeded"
    assert MAX_JSON_NODES == 100_000

    # 10. Default schema dir requires BOTH schema files before preferring repo dir; result types exported
    partial_repo = tmp_path / "partial_schemas"
    partial_repo.mkdir()
    shutil.copy2(REPO_ROOT / "schemas" / "orders-v1.schema.json", partial_repo / "orders-v1.schema.json")
    bundled_dir = tmp_path / "bundled_schemas"
    bundled_dir.mkdir()
    shutil.copy2(REPO_ROOT / "schemas" / "orders-v1.schema.json", bundled_dir / "orders-v1.schema.json")
    shutil.copy2(REPO_ROOT / "schemas" / "stream-info-v1.schema.json", bundled_dir / "stream-info-v1.schema.json")
    monkeypatch.setattr(validator_mod, "_REPO_SCHEMA_DIR", partial_repo)
    monkeypatch.setattr(validator_mod, "_BUNDLED_SCHEMA_DIR", bundled_dir)
    assert validator_mod._default_schema_dir() == bundled_dir

    assert isinstance(parse_json_strict("{}"), JsonParseResult)
    assert isinstance(parse_json_lines_strict(""), JsonLinesParseResult)


def test_round5_held_fixes_bundled_priority_stream_info_tags_incremental_utf8_discriminators_and_escaping(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Bundled _schemas takes priority over _REPO_SCHEMA_DIR even when another project has both schema files
    other_repo = tmp_path / "other_project_schemas"
    other_repo.mkdir()
    shutil.copy2(REPO_ROOT / "schemas" / "orders-v1.schema.json", other_repo / "orders-v1.schema.json")
    shutil.copy2(REPO_ROOT / "schemas" / "stream-info-v1.schema.json", other_repo / "stream-info-v1.schema.json")
    bundled = tmp_path / "bundled_schemas"
    bundled.mkdir()
    shutil.copy2(REPO_ROOT / "schemas" / "orders-v1.schema.json", bundled / "orders-v1.schema.json")
    shutil.copy2(REPO_ROOT / "schemas" / "stream-info-v1.schema.json", bundled / "stream-info-v1.schema.json")

    monkeypatch.setattr(validator_mod, "_REPO_SCHEMA_DIR", other_repo)
    monkeypatch.setattr(validator_mod, "_BUNDLED_SCHEMA_DIR", bundled)
    assert validator_mod._default_schema_dir() == bundled

    # When bundled does not exist (editable checkout), falls back to _REPO_SCHEMA_DIR
    monkeypatch.setattr(validator_mod, "_BUNDLED_SCHEMA_DIR", tmp_path / "missing_bundled")
    assert validator_mod._default_schema_dir() == other_repo

    # 2. stream-info schema, identity, and cursor errors carry document="stream-info" and prefix
    bad_info_v = VALIDATOR.validate_stream(
        b"",
        stream_info=b'{"v":2,"source":"amazon","store_id":"demo","high_water":0}',
    )
    assert bad_info_v.ok is False
    assert bad_info_v.errors[0].code == "unsupported_version"
    assert bad_info_v.errors[0].details.get("document") == "stream-info"
    assert bad_info_v.errors[0].message.startswith("stream-info:")

    bad_info_src = VALIDATOR.validate_stream(
        b"",
        stream_info={"v": 1, "source": "other", "store_id": "demo", "high_water": 0},
        expect_source="amazon",
    )
    assert bad_info_src.ok is False
    assert bad_info_src.errors[0].code == "source_mismatch"
    assert bad_info_src.errors[0].details.get("document") == "stream-info"
    assert bad_info_src.errors[0].message.startswith("stream-info")

    # 3. Incremental per-line UTF-8 decoding validates prefix lines before reporting later line invalid_utf8
    prefix_bad_utf8 = VALIDATOR.validate_stream(b"{}\n\xff\n")
    assert prefix_bad_utf8.ok is False
    assert prefix_bad_utf8.errors[0].code == "schema_validation_failed"
    assert prefix_bad_utf8.errors[0].line == 1

    valid_rec_bytes = (json.dumps(make_order({"seq": 1, "rev": 1})) + "\n").encode("utf-8")
    valid_prefix_bad_utf8 = VALIDATOR.validate_stream(valid_rec_bytes + b"\xff\n")
    assert valid_prefix_bad_utf8.ok is False
    assert valid_prefix_bad_utf8.applied == 1
    assert len(valid_prefix_bad_utf8.streams) == 1
    assert valid_prefix_bad_utf8.errors[0].code == "invalid_utf8"
    assert valid_prefix_bad_utf8.errors[0].line == 2

    prefix_bad_surrogate_str = VALIDATOR.validate_stream('{}\n{"title":"\ud800"}\n')
    assert prefix_bad_surrogate_str.ok is False
    assert prefix_bad_surrogate_str.errors[0].code == "schema_validation_failed"
    assert prefix_bad_surrogate_str.errors[0].line == 1

    # 4. Per-oneOf discriminator selection: empty coverage scope, bad total scope, and bad kind
    empty_cov_scope = make_order()
    empty_cov_scope["data"]["coverage"]["lines"]["scope"] = ""
    res_cov_scope = VALIDATOR.validate_record(empty_cov_scope)
    assert res_cov_scope.ok is False
    assert any(e.details["instance_path"] == "/data/coverage/lines/scope" for e in res_cov_scope.errors)
    assert all("unknown" not in e.message for e in res_cov_scope.errors)

    bad_total_scope = make_order(
        data_overrides={
            "totals": [
                {
                    "label": "Grand Total",
                    "value": {"amount": "12.00", "currency": "USD"},
                    "scope": "Order",
                    "basis": "before_tenders",
                }
            ]
        }
    )
    res_tot_scope = VALIDATOR.validate_record(bad_total_scope)
    assert res_tot_scope.ok is False
    assert any(e.details["instance_path"] == "/data/totals/0/scope" for e in res_tot_scope.errors)
    assert all("delivery_group_id" not in e.message for e in res_tot_scope.errors)

    bad_kind = make_order({"kind": "Order"})
    res_bad_kind = VALIDATOR.validate_record(bad_kind)
    assert res_bad_kind.ok is False
    assert any(e.details["instance_path"] == "/kind" for e in res_bad_kind.errors)
    assert all("retracted" not in e.message for e in res_bad_kind.errors)

    # 5. Wide cyclic Python list hits MAX_JSON_NODES before scheduling excessive pending frames
    wide_cyclic: list[Any] = [0] * (MAX_JSON_NODES - 1)
    wide_cyclic.append(wide_cyclic)
    res_wide = VALIDATOR.validate_record(make_order(data_overrides={"wide": wide_cyclic}))
    assert res_wide.ok is False
    assert res_wide.errors[0].code == "node_limit_exceeded"

    # 6. Direct validate_record_semantics catches oversized integral Decimal cancelled_quantity
    huge_dec_cancel = validate_record_semantics(
        {
            "v": 1,
            "kind": "order",
            "data": {"lines": [{"id": "l1", "quantity": 1, "cancelled_quantity": Decimal("1e4001")}]},
        }
    )
    assert huge_dec_cancel[0].code == "cancelled_exceeds_ordered"

    # 7. Replay and revision diagnostics JSON-escape opaque store_id and entity id containing newlines
    nl_o1 = make_order({"store_id": "store\n1", "id": "ord\n1", "seq": 1, "rev": 1})
    nl_o1_conflict = make_order(
        {"store_id": "store\n1", "id": "ord\n1", "seq": 1, "rev": 1},
        data_overrides={"status": "cancelled"},
    )
    res_nl_seq = VALIDATOR.validate_stream(to_jsonl([nl_o1, nl_o1_conflict]))
    assert res_nl_seq.ok is False
    assert res_nl_seq.errors[0].code == "conflicting_seq"
    assert "\n" not in res_nl_seq.errors[0].message

    nl_o1_dup_rev = make_order({"store_id": "store\n1", "id": "ord\n1", "seq": 2, "rev": 1})
    res_nl_rev = VALIDATOR.validate_stream(to_jsonl([nl_o1, nl_o1_dup_rev]))
    assert res_nl_rev.ok is False
    assert res_nl_rev.errors[0].code == "duplicate_rev_new_seq"
    assert "\n" not in res_nl_rev.errors[0].message

    # 8. CLI malformed JSON on line 3 reports (line 3) and (column ...) without misleading "line 1"
    malformed_file = write_jsonl(
        tmp_path / "bad-line3.jsonl",
        to_jsonl([make_order({"seq": 1, "id": "o1"}), make_order({"seq": 2, "id": "o2"})]) + '{"a":}\n',
    )
    assert b"\r" not in malformed_file.read_bytes()
    proc_mal = subprocess.run(
        [sys.executable, "-m", "amazon_orders.contract.cli", "--stream", str(malformed_file)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_mal.returncode == 1
    assert "(line 3)" in proc_mal.stderr
    assert "column 6" in proc_mal.stderr
    assert "line 1" not in proc_mal.stderr


def test_integral_decimal_magnitude_bound_matches_14000_bit_int_limit() -> None:
    assert MAX_INTEGER_BITS == 14_000
    max_allowed_int = (1 << 14_000) - 1
    min_rejected_int = 1 << 14_000
    max_allowed_str = str(max_allowed_int)
    min_rejected_str = str(min_rejected_int)

    # Exact 14,000-bit boundary and signed exponents that MUST pass
    allowed_values: list[Any] = [
        max_allowed_int,
        -max_allowed_int,
        Decimal(max_allowed_str),
        Decimal(f"-{max_allowed_str}"),
        Decimal(f"{max_allowed_str}.0"),
        Decimal(f"-{max_allowed_str}.000"),
        Decimal("1e4214"),
        Decimal("-1e4214"),
        Decimal("100e-2"),
        Decimal("0e1000000000"),
        Decimal("-0e1000000000"),
        Decimal("0e-1000000000"),
        Decimal("1e-1000000000"),
        Decimal("-1e-1000000000"),
        Decimal("1.5e-5000"),
    ]
    for val in allowed_values:
        order = make_order(data_overrides={"extra_num": val})
        res = VALIDATOR.validate_record(order)
        assert res.ok is True, f"Expected value {val!r} to pass, got {res.errors}"
        assert isinstance(canonical_json(order), str)

    # Wire JSON inputs at/below the boundary and large negative exponents MUST pass
    for raw_token in (
        f"{max_allowed_str}.0",
        f"-{max_allowed_str}.0",
        "1e4214",
        "-1e4214",
        "1e-1000000000",
        "-1e-1000000000",
        "0e1000000000",
    ):
        parsed = parse_json_strict(f'{{"x": {raw_token}}}')
        assert parsed.ok is True, f"Expected JSON token {raw_token} to pass, got {parsed.error}"

    # Exact 14,001-bit boundary and huge positive integral exponents MUST fail without expanding
    rejected_values: list[Any] = [
        min_rejected_int,
        -min_rejected_int,
        Decimal(min_rejected_str),
        Decimal(f"-{min_rejected_str}"),
        Decimal(f"{min_rejected_str}.0"),
        Decimal(f"-{min_rejected_str}.000"),
        Decimal("1e4215"),
        Decimal("-1e4215"),
        Decimal("1e5000"),
        Decimal("-1e5000"),
        Decimal("1.5e5000"),
        Decimal("1e1000000000"),
        Decimal("-1e1000000000"),
        Decimal("1.000e1000000000"),
        Decimal("1" + "0" * 5000 + "e-100"),
    ]
    for val in rejected_values:
        order = make_order(data_overrides={"extra_num": val})
        res = VALIDATOR.validate_record(order)
        assert res.ok is False, f"Expected value {val!r} to be rejected"
        assert res.errors[0].code == "malformed_json"
        assert "14000 bits" in res.errors[0].message
        with pytest.raises(ValueError, match="14000 bits"):
            canonical_json(order)

    # Wire JSON scientific-notation integral values exceeding 14,000 bits MUST fail
    for raw_token in (
        f"{min_rejected_str}.0",
        f"-{min_rejected_str}.0",
        "1e4215",
        "-1e4215",
        "1e5000",
        "-1e5000",
        "1.5e5000",
        "1e1000000000",
        "-1e1000000000",
    ):
        parsed = parse_json_strict(f'{{"x": {raw_token}}}')
        assert parsed.ok is False, f"Expected JSON token {raw_token} to be rejected"
        assert parsed.error is not None
        assert parsed.error.code == "malformed_json"

    # End-to-end JSONL stream with scientific-notation 1e5000 in an additive field
    base_json = json.dumps(make_order(), separators=(",", ":"))
    stream_line = base_json[:-1] + ',"extra":1e5000}\n'
    stream_res = VALIDATOR.validate_stream(stream_line)
    assert stream_res.ok is False
    assert stream_res.errors[0].code == "malformed_json"

    # Under a lowered CPython int_max_str_digits limit:
    # - plain JSON integer tokens exceeding the decimal-digit limit fail in json.loads as malformed_json
    # - integral Decimal values (.0 / e0) never hit int_max_str_digits (bounded only by MAX_INTEGER_BITS)
    # - direct Python ints exceeding the lowered decimal-digit limit report malformed_json if formatted during schema validation
    prev_limit = sys.get_int_max_str_digits()
    try:
        sys.set_int_max_str_digits(640)

        plain_641 = parse_json_strict('{"x": ' + ("9" * 641) + "}")
        assert plain_641.ok is False
        assert plain_641.error is not None
        assert plain_641.error.code == "malformed_json"

        for suffix in (".0", "e0"):
            dec_641_token = ("9" * 641) + suffix
            parsed_dec = parse_json_strict(f'{{"x": {dec_641_token}}}')
            assert parsed_dec.ok is True, parsed_dec.error

            info_bad_v = VALIDATOR.validate_stream_info(
                {
                    "v": Decimal(dec_641_token),
                    "source": "amazon",
                    "store_id": "demo",
                    "high_water": 0,
                }
            )
            assert info_bad_v.ok is False
            assert info_bad_v.errors[0].code == "unsupported_version"

            rec_bad_v = VALIDATOR.validate_record(make_order({"v": Decimal(dec_641_token)}))
            assert rec_bad_v.ok is False
            assert rec_bad_v.errors[0].code == "unsupported_version"

        ext_ok = VALIDATOR.validate_record(make_order({"extensions": {"ns": {"x": 10**700}}}))
        assert ext_ok.ok is True, ext_ok.errors

        ext_bad = VALIDATOR.validate_record(make_order({"extensions": {"ns": 10**700}}))
        assert ext_bad.ok is False
        assert ext_bad.errors[0].code == "malformed_json"
    finally:
        sys.set_int_max_str_digits(prev_limit)


def test_discriminator_fallback_reports_actual_invalid_discriminator_and_all_allowed_values() -> None:
    # 1. Active order with invalid kind AND explicit retracted=false reports /kind, never retracted=True
    bad_kind_explicit_false = make_order({"kind": "Order", "retracted": False})
    res_kind_false = VALIDATOR.validate_record(bad_kind_explicit_false)
    assert res_kind_false.ok is False
    assert len(res_kind_false.errors) == 1
    assert res_kind_false.errors[0].details["instance_path"] == "/kind"
    assert "['order', 'charge', 'refund']" in res_kind_false.errors[0].message
    assert all("retracted" not in e.message for e in res_kind_false.errors)

    # 2. Active order with invalid kind and omitted retracted also reports combined allowed kinds
    bad_kind_omitted = make_order({"kind": "Order"})
    res_kind_omitted = VALIDATOR.validate_record(bad_kind_omitted)
    assert res_kind_omitted.ok is False
    assert len(res_kind_omitted.errors) == 1
    assert res_kind_omitted.errors[0].details["instance_path"] == "/kind"
    assert "['order', 'charge', 'refund']" in res_kind_omitted.errors[0].message
    assert all("retracted" not in e.message for e in res_kind_omitted.errors)

    # 3. Missing kind with retracted=false reports missing kind, never retracted=True
    missing_kind_false = make_order({"retracted": False})
    del missing_kind_false["kind"]
    res_missing_kind = VALIDATOR.validate_record(missing_kind_false)
    assert res_missing_kind.ok is False
    assert any("kind" in e.message for e in res_missing_kind.errors)
    assert all("retracted" not in e.message for e in res_missing_kind.errors)

    # 4. Valid kind with non-boolean retracted=0 (must not confuse 0 with False) reports /retracted, not /kind
    bad_retracted_int = make_order({"kind": "order", "retracted": 0})
    res_bad_retracted = VALIDATOR.validate_record(bad_retracted_int)
    assert res_bad_retracted.ok is False
    assert any(e.details["instance_path"] == "/retracted" for e in res_bad_retracted.errors)
    assert all(e.details["instance_path"] != "/kind" for e in res_bad_retracted.errors)

    # 5. Coverage entry with wrong-case state reports all allowed states, not only 'unknown'
    bad_cov_state = make_order()
    bad_cov_state["data"]["coverage"]["lines"]["state"] = "Complete"
    res_cov_state = VALIDATOR.validate_record(bad_cov_state)
    assert res_cov_state.ok is False
    assert all(e.details["instance_path"] == "/data/coverage/lines/state" for e in res_cov_state.errors)
    assert any("['unknown', 'partial', 'complete']" in e.message for e in res_cov_state.errors)
    assert all("value must equal 'unknown'" not in e.message for e in res_cov_state.errors)

    bad_cov_payments = make_order()
    bad_cov_payments["data"]["coverage"]["payments"]["state"] = "Complete"
    res_cov_payments = VALIDATOR.validate_record(bad_cov_payments)
    assert res_cov_payments.ok is False
    assert len(res_cov_payments.errors) == 1
    assert res_cov_payments.errors[0].details["instance_path"] == "/data/coverage/payments/state"
    assert "['unknown', 'partial', 'complete']" in res_cov_payments.errors[0].message

    # 6. Totals entry with wrong-case scope reports all allowed scopes, not only 'order'
    bad_tot_scope = make_order()
    bad_tot_scope["data"]["totals"][0]["scope"] = "Order"
    res_tot_scope = VALIDATOR.validate_record(bad_tot_scope)
    assert res_tot_scope.ok is False
    assert len(res_tot_scope.errors) == 1
    assert res_tot_scope.errors[0].details["instance_path"] == "/data/totals/0/scope"
    assert "['order', 'delivery_group']" in res_tot_scope.errors[0].message


def test_multiline_stream_info_preserves_line_and_column_while_jsonl_uses_stream_line(
    tmp_path: Path,
) -> None:
    multiline_bad_info = (
        "{\n"
        '  "v": 1,\n'
        '  "source": "amazon",\n'
        '  "store_id": ,\n'
        '  "high_water": 0\n'
        "}\n"
    )

    # Direct parse_json_strict preserves both physical line and column by default
    direct = parse_json_strict(multiline_bad_info)
    assert direct.ok is False
    assert direct.error is not None
    assert direct.error.code == "malformed_json"
    assert direct.error.line == 4
    assert direct.error.details == {"line": 4, "column": 15}
    assert "(line 4, column 15)" in direct.error.message

    # Explicit include_line=False omits per-record line number while preserving column
    single_line = parse_json_strict('{"a":}', include_line=False)
    assert single_line.ok is False
    assert single_line.error is not None
    assert single_line.error.line is None
    assert single_line.error.details == {"column": 6}
    assert "(column 6)" in single_line.error.message
    assert "line 1" not in single_line.error.message

    # Multiline stream-info syntax error in validate_stream preserves physical line and column
    stream_res = VALIDATOR.validate_stream(b"", stream_info=multiline_bad_info.encode("utf-8"))
    assert stream_res.ok is False
    assert len(stream_res.errors) == 1
    info_err = stream_res.errors[0]
    assert info_err.code == "malformed_json"
    assert info_err.line == 4
    assert info_err.details == {"line": 4, "column": 15, "document": "stream-info"}
    assert info_err.message.startswith("stream-info:")
    assert "(line 4, column 15)" in info_err.message

    # CRLF multiline stream-info also reports physical line and column accurately
    crlf_bad_info = multiline_bad_info.replace("\n", "\r\n").encode("utf-8")
    crlf_res = VALIDATOR.validate_stream(b"", stream_info=crlf_bad_info)
    assert crlf_res.ok is False
    assert crlf_res.errors[0].line == 4
    assert crlf_res.errors[0].details["column"] == 15

    # CLI output for multiline stream-info reports line and column without duplicating (line 4)
    bad_info_file = tmp_path / "bad-info.json"
    bad_info_file.write_text(multiline_bad_info, encoding="utf-8", newline="\n")
    proc_info = subprocess.run(
        [sys.executable, "-m", "amazon_orders.contract.cli", "--stream-info", str(bad_info_file)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_info.returncode == 1
    assert "error [malformed_json]: stream-info:" in proc_info.stderr
    assert "(line 4, column 15)" in proc_info.stderr
    assert "(line 4):" not in proc_info.stderr

    # CLI output for invalid UTF-8 on line 2 of stream-info keeps "stream-info: Line 2:" without duplicating (line 2)
    bad_utf8_info_file = tmp_path / "bad-utf8-info.json"
    bad_utf8_info_file.write_bytes(b'{"v":1}\n\xff')
    proc_utf8_info = subprocess.run(
        [sys.executable, "-m", "amazon_orders.contract.cli", "--stream-info", str(bad_utf8_info_file)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_utf8_info.returncode == 1
    assert "error [invalid_utf8]: stream-info: Line 2:" in proc_utf8_info.stderr
    assert "(line 2):" not in proc_utf8_info.stderr

    # JSON Lines syntax error on line 3 reports actual stream line 3 without redundant line 1
    jsonl_text = (
        to_jsonl([make_order({"seq": 1, "id": "o1"}), make_order({"seq": 2, "id": "o2"})])
        + '{"a":}\n'
    )
    jsonl_res = VALIDATOR.validate_stream(jsonl_text)
    assert jsonl_res.ok is False
    jsonl_err = jsonl_res.errors[0]
    assert jsonl_err.code == "malformed_json"
    assert jsonl_err.line == 3
    assert jsonl_err.details == {"line": 3, "column": 6}
    assert "(column 6)" in jsonl_err.message
    assert "line 1" not in jsonl_err.message

    # CLI line formatting is not fooled by opaque store_id containing "Line 2:" or "(line 2, column 1)"
    tricky_stream = write_jsonl(
        tmp_path / "tricky-store-id.jsonl",
        to_jsonl(
            [
                make_order({"seq": 1, "id": "o1", "store_id": "demo"}),
                make_order({"seq": 2, "id": "o2", "store_id": "Line 2: fake (line 2, column 1)"}),
            ]
        ),
    )
    proc_tricky = subprocess.run(
        [
            sys.executable,
            "-m",
            "amazon_orders.contract.cli",
            "--stream",
            str(tricky_stream),
            "--expect-store-id",
            "demo",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_tricky.returncode == 1
    assert "error [store_id_mismatch] (line 2):" in proc_tricky.stderr


def test_stream_info_channel_substitution_restricted_to_bom_and_preserves_opaque_store_id() -> None:
    # UTF-8 BOM on stream-info (bytes and str) rewrites channel name to "stream-info JSON"
    for bom_payload in (b"\xef\xbb\xbf{}", "\ufeff{}"):
        bom_res = VALIDATOR.validate_stream(b"", stream_info=bom_payload)
        assert bom_res.ok is False
        assert bom_res.errors[0].code == "utf8_bom"
        assert bom_res.errors[0].details.get("document") == "stream-info"
        assert "stream-info JSON" in bom_res.errors[0].message
        assert "JSON Lines channel" not in bom_res.errors[0].message

    # Opaque store_id containing literal "JSON Lines channel" survives unchanged (actual and expected)
    opaque_store = "opaque JSON Lines channel store"
    actual_mismatch = VALIDATOR.validate_stream(
        b"",
        stream_info={"v": 1, "source": "amazon", "store_id": opaque_store, "high_water": 0},
        expect_store_id="demo",
    )
    assert actual_mismatch.ok is False
    err_actual = actual_mismatch.errors[0]
    assert err_actual.code == "store_id_mismatch"
    assert err_actual.details.get("document") == "stream-info"
    assert err_actual.details["actual"] == opaque_store
    assert json.dumps(opaque_store) in err_actual.message
    assert "stream-info JSON" not in err_actual.message

    expected_mismatch = VALIDATOR.validate_stream(
        b"",
        stream_info={"v": 1, "source": "amazon", "store_id": "demo", "high_water": 0},
        expect_store_id=opaque_store,
    )
    assert expected_mismatch.ok is False
    err_expected = expected_mismatch.errors[0]
    assert err_expected.code == "store_id_mismatch"
    assert err_expected.details.get("document") == "stream-info"
    assert err_expected.details["expected"] == opaque_store
    assert json.dumps(opaque_store) in err_expected.message
    assert "stream-info JSON" not in err_expected.message

    # Duplicate key named "JSON Lines channel" in stream-info also survives unchanged
    dup_key_res = VALIDATOR.validate_stream(
        b"",
        stream_info=b'{"JSON Lines channel": 1, "JSON Lines channel": 2}',
    )
    assert dup_key_res.ok is False
    assert dup_key_res.errors[0].code == "duplicate_key"
    assert dup_key_res.errors[0].details.get("document") == "stream-info"
    assert '"JSON Lines channel"' in dup_key_res.errors[0].message
    assert "stream-info JSON" not in dup_key_res.errors[0].message


def test_cursor_argument_attribution_vs_stream_info_schema_identity_and_high_water_errors(
    tmp_path: Path,
) -> None:
    valid_info = {"v": 1, "source": "amazon", "store_id": "demo", "high_water": 50}

    # 1. Pure caller cursor argument errors remain untagged even when stream_info is present
    for bad_after in (-1, True, MAX_SAFE_INTEGER + 1):
        res = VALIDATOR.validate_stream(b"", stream_info=valid_info, after_seq=bad_after)  # type: ignore[arg-type]
        assert res.ok is False
        err = res.errors[0]
        assert err.code == "invalid_cursor"
        assert "document" not in err.details
        assert not err.message.startswith("stream-info")

    for bad_min in (0, -5, True, MAX_SAFE_INTEGER + 1):
        res = VALIDATOR.validate_stream(b"", stream_info=valid_info, min_available_seq=bad_min)  # type: ignore[arg-type]
        assert res.ok is False
        err = res.errors[0]
        assert err.code == "invalid_cursor"
        assert "document" not in err.details
        assert not err.message.startswith("stream-info")

    # Out-of-band retention expiry compares caller arguments (after_seq vs min_available_seq)
    expired = VALIDATOR.validate_stream(
        b"",
        stream_info=valid_info,
        after_seq=5,
        min_available_seq=20,
    )
    assert expired.ok is False
    assert expired.errors[0].code == "expired_cursor"
    assert "document" not in expired.errors[0].details
    assert not expired.errors[0].message.startswith("stream-info")

    # CLI reflects caller attribution for --after-seq -1 even when --stream-info is supplied
    info_file = tmp_path / "valid-info.json"
    info_file.write_text(json.dumps(valid_info) + "\n", encoding="utf-8", newline="\n")
    proc_bad_cur = subprocess.run(
        [
            sys.executable,
            "-m",
            "amazon_orders.contract.cli",
            "--stream-info",
            str(info_file),
            "--after-seq",
            "-1",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad_cur.returncode == 1
    assert "error [invalid_cursor]: Cursor after_seq" in proc_bad_cur.stderr
    assert "stream-info:" not in proc_bad_cur.stderr

    # 2. Metadata schema, identity, and high_water-relative errors keep stream-info attribution
    bad_schema = VALIDATOR.validate_stream(
        b"",
        stream_info={"v": 1, "source": "amazon", "store_id": "demo", "high_water": -1},
    )
    assert bad_schema.ok is False
    assert bad_schema.errors[0].code == "schema_validation_failed"
    assert bad_schema.errors[0].details.get("document") == "stream-info"
    assert bad_schema.errors[0].message.startswith("stream-info:")

    bad_identity = VALIDATOR.validate_stream(
        b"",
        stream_info=valid_info,
        expect_source="receipts",
        expect_store_id="other",
    )
    assert bad_identity.ok is False
    assert [e.code for e in bad_identity.errors] == ["source_mismatch", "store_id_mismatch"]
    for err in bad_identity.errors:
        assert err.details.get("document") == "stream-info"
        assert err.message.startswith("stream-info")

    future_cur = VALIDATOR.validate_stream(b"", stream_info=valid_info, after_seq=51)
    assert future_cur.ok is False
    assert future_cur.errors[0].code == "future_cursor"
    assert future_cur.errors[0].details.get("document") == "stream-info"
    assert future_cur.errors[0].details.get("high_water") == 50
    assert future_cur.errors[0].message.startswith("stream-info:")

    high_min = VALIDATOR.validate_stream(b"", stream_info=valid_info, min_available_seq=52)
    assert high_min.ok is False
    assert high_min.errors[0].code == "invalid_cursor"
    assert high_min.errors[0].details.get("document") == "stream-info"
    assert high_min.errors[0].details.get("high_water") == 50
    assert high_min.errors[0].message.startswith("stream-info:")

    # 3. Combined call tags identity + high_water-relative errors while leaving caller cursor error untagged
    mixed = VALIDATOR.validate_stream(
        b"",
        stream_info=valid_info,
        expect_source="other",
        min_available_seq=52,
        after_seq=-1,
    )
    assert mixed.ok is False
    assert len(mixed.errors) == 3
    src_err, min_hw_err, after_arg_err = mixed.errors
    assert src_err.code == "source_mismatch"
    assert src_err.details.get("document") == "stream-info"
    assert min_hw_err.code == "invalid_cursor"
    assert min_hw_err.details.get("document") == "stream-info"
    assert min_hw_err.details.get("high_water") == 50
    assert min_hw_err.message.startswith("stream-info:")
    assert after_arg_err.code == "invalid_cursor"
    assert "document" not in after_arg_err.details
    assert not after_arg_err.message.startswith("stream-info")


def test_jsonl_fixture_writes_explicit_lf_bytes_and_cli_rejects_intentional_crlf(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Verify write_jsonl explicitly requests newline="\n" so Windows never translates LF to CRLF
    recorded_newlines: list[str | None] = []
    orig_write_text = Path.write_text

    def spy_write_text(
        self: Path,
        data: str,
        encoding: str | None = None,
        errors: str | None = None,
        newline: str | None = None,
    ) -> int:
        recorded_newlines.append(newline)
        return orig_write_text(self, data, encoding=encoding, errors=errors, newline=newline)

    monkeypatch.setattr(Path, "write_text", spy_write_text)

    payload = to_jsonl(
        [
            make_order({"seq": 1, "id": "o1", "rev": 1}),
            make_charge({"seq": 2, "id": "c1", "rev": 1}),
        ]
    )
    lf_file = write_jsonl(tmp_path / "portable-lf.jsonl", payload)
    assert recorded_newlines == ["\n"]

    lf_bytes = lf_file.read_bytes()
    assert lf_bytes == payload.encode("utf-8")
    assert b"\r" not in lf_bytes
    assert lf_bytes.count(b"\n") == 2
    assert lf_bytes.endswith(b"\n")

    proc_ok = subprocess.run(
        [sys.executable, "-m", "amazon_orders.contract.cli", "--stream", str(lf_file)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, proc_ok.stderr

    # Intentional CRLF fixture written as raw bytes is still rejected by CLI with crlf_line_ending
    crlf_bytes = payload.replace("\n", "\r\n").encode("utf-8")
    crlf_file = tmp_path / "intentional-crlf.jsonl"
    crlf_file.write_bytes(crlf_bytes)
    assert b"\r\n" in crlf_file.read_bytes()

    proc_crlf = subprocess.run(
        [sys.executable, "-m", "amazon_orders.contract.cli", "--stream", str(crlf_file)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_crlf.returncode == 1
    assert "crlf_line_ending" in proc_crlf.stderr
