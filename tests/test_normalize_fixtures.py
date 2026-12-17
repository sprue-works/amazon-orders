"""End-to-end tests driving all 15 fixtures/v1 lifecycle cases through NormalizationEngine.

Observations are constructed from each case's `case.json` observation entries plus explicit
adapter details for narrative/capture fields that `case.json` summarizes concisely (such as line
titles, merchant names, card hints, and fixture-aligned local IDs where exact byte-level
comparison against `expected-stream.jsonl` requires matching IDs). Neither
`expected-stream*.jsonl` nor `expected-snapshots.json` is ever read at runtime when building
inputs — they are used strictly for post-normalization assertions, and a separate test below
exercises pure auto-minted / `source_id`-driven normalization with zero hardcoded local IDs.
"""

from __future__ import annotations

from decimal import Decimal
import json
import random
from typing import Any

import pytest

from amazon_orders.contract import (
    canonical_json,
    create_contract_validator,
    parse_json_lines_strict,
    parse_json_strict,
)
from amazon_orders.fixtures import FixtureCase, load_fixture_suite
from amazon_orders.fixtures.suite import _evaluate_assertion, _snapshot_state_from_records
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


def _m(amount: str, currency: str = "USD") -> MoneyMagnitude:
    return MoneyMagnitude(amount=amount, currency=currency)


def _adj(adj_type: str, amount: str, currency: str = "USD") -> OrderAdjustment:
    return OrderAdjustment(type=adj_type, amount=MoneyAdjustment(amount=amount, currency=currency))


def _sm(amount: str, currency: str = "USD") -> SignedMoneyInput:
    return SignedMoneyInput(amount=amount, currency=currency)


def _tender(raw: dict[str, Any] | None) -> TenderHint | None:
    if raw is None:
        return None
    return TenderHint(
        type=raw["type"],
        network=raw.get("network"),
        last4=raw.get("last4"),
    )


def _env(obs: dict[str, Any], *, replay_id: str | None = None, event_date: str | None = None) -> dict[str, Any]:
    return {
        "observation_id": obs["observation_id"],
        "source": obs["source"],
        "store_id": obs["store_id"],
        "view": obs["view"],
        "scope": obs["scope"],
        "observed_at": obs["observed_at"],
        "event_date": event_date,
        "parser_version": "fixture-normalizer-v1",
        "replay_id": replay_id or obs["observation_id"],
        "completeness": obs["completeness"],
    }


def _build_observation_from_case_json(
    case_id: str,
    obs: dict[str, Any],
    prior_captures: dict[str, Any],
) -> Any:
    """Translate one `case.json` observation entry into a typed ManualObservation (or hostile dict)."""
    oid = obs["observation_id"]
    p = obs["payload"]

    # --- Case 01: Delivery groups ---
    if oid == "obs-01-details":
        asins = {"l1": "B000FIX01A", "l2": "B000FIX01B", "l3": "B000FIX01C"}
        ccy = p["currency"]
        lines = tuple(
            ObservedOrderLineInput(
                id=ln["id"],
                title=ln["title"],
                quantity=ln["quantity"],
                unit_price=_m(ln["unit_price"], ccy),
                extended_price=_m(ln["unit_price"], ccy),
                product_ids=(ProductId(namespace="amazon.asin", value=asins[ln["id"]]),),
            )
            for ln in p["lines"]
        )
        dgs = tuple(
            DeliveryGroup(
                id=dg_id,
                status=p["status"],
                lines=(DeliveryGroupLineRef(line_id=p["lines"][idx]["id"], quantity=1),),
            )
            for idx, dg_id in enumerate(p["delivery_groups"])
        )
        mt = p["masked_tender"]
        return OrderSnapshotObservation(
            **_env(obs, event_date=p["placed"]),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed=p["placed"],
                    status=p["status"],
                    currency=ccy,
                    merchant=Merchant(name="Example Marketplace"),
                    lines=lines,
                    delivery_groups=dgs,
                    adjustments=(_adj("tax", p["tax"], ccy),),
                    planned_tenders=(
                        PlannedTender(
                            id="pt1",
                            type=mt["type"],
                            network=mt.get("network"),
                            last4=mt.get("last4"),
                            amount=None,
                        ),
                    ),
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m(p["grand_total"], ccy),
                            scope="order",
                            basis=p["total_basis"],
                        ),
                    ),
                    lines_coverage="complete",
                    delivery_groups_coverage="complete",
                    adjustments_coverage="complete",
                    totals_coverage="complete",
                    planned_tenders_coverage="partial",
                ),
            ),
        )

    if oid == "obs-01-tx":
        txs = tuple(
            ObservedTransactionInput(
                status=tx["status"],
                date=tx["date"],
                amount=_sm(tx["amount"], tx["currency"]),
                tender=_tender(tx.get("tender")),
                links=ObservedTransactionLinksInput(
                    orders=(
                        OrderLinkInput(
                            order_source_id=tx["order_ref"],
                            state="confirmed",
                            basis=obs["view"],
                            amount=None,
                        ),
                    )
                ),
            )
            for tx in p["transactions"]
        )
        return PaymentEventsObservation(**_env(obs), transactions=txs)

    # --- Case 02: Subscription ---
    if oid == "obs-02-details":
        mt = p["masked_tender"]
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-01-15"),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed="2026-01-15",
                    status="ordered",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title="Whole Bean Coffee 12oz",
                            quantity=1,
                            unit_price=_m(p["subtotal"]),
                            extended_price=_m(p["subtotal"]),
                            product_ids=(ProductId(namespace="amazon.asin", value="B000FIX02A"),),
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(
                        _adj("subscribe_and_save_discount", p["discount"]),
                        _adj("tax", p["tax"]),
                    ),
                    planned_tenders=(
                        PlannedTender(
                            id="pt1",
                            type=mt["type"],
                            network=mt.get("network"),
                            last4=mt.get("last4"),
                            amount=None,
                        ),
                    ),
                    totals=(
                        OrderTotal(
                            label="Item(s) Subtotal",
                            value=_m(p["subtotal"]),
                            scope="order",
                            basis="before_tenders",
                        ),
                        OrderTotal(
                            label="Grand Total",
                            value=_m(p["grand_total"]),
                            scope="order",
                            basis="unknown",
                        ),
                    ),
                    lines_coverage="complete",
                    delivery_groups_coverage="unknown",
                    adjustments_coverage="complete",
                    totals_coverage="complete",
                    planned_tenders_coverage="partial",
                    extensions=AllowedExtensions(
                        amazon=AmazonExtension(subscribe_and_save=p["subscribe_and_save"])
                    ),
                ),
            ),
        )

    if oid == "obs-02-no-tx":
        return PaymentEventsObservation(**_env(obs), transactions=())

    # --- Case 03: Replacement vs refund ---
    if oid == "obs-03-replace-order":
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-01-20"),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed="2026-01-20",
                    status="replacement_issued",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title="LED Desk Lamp",
                            quantity=1,
                            unit_price=_m(p["grand_total"]),
                            product_ids=(ProductId(namespace="amazon.asin", value="B000FIX03A"),),
                        ),
                    ),
                    delivery_groups=(
                        DeliveryGroup(
                            id="dg1",
                            status="delivered",
                            lines=(DeliveryGroupLineRef(line_id="l1", quantity=1),),
                        ),
                    ),
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m(p["grand_total"]),
                            scope="order",
                            basis="before_tenders",
                        ),
                    ),
                    lines_coverage="complete",
                    delivery_groups_coverage="complete",
                ),
            ),
        )

    if oid == "obs-03-replace-charge":
        return PaymentEventsObservation(
            **_env(obs, event_date="2026-01-20"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c_replace",
                    status="completed",
                    date="2026-01-20",
                    amount=_sm(p["amount"]),
                    tender=TenderHint(type="card", network="Visa", last4="3333"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_source_id=p["order_ref"],
                                state="confirmed",
                                basis=obs["view"],
                                amount=None,
                            ),
                        )
                    ),
                ),
            ),
        )

    if oid == "obs-03-replace-status-link":
        return ReturnStatusObservation(
            **_env(obs),
            order_source_id=p["order_ref"],
            resolution=p["resolution"],
            has_refund_status_link=p["has_refund_status_link"],
            visible_credit_rows=(),
        )

    if oid == "obs-03-refund-order":
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-01-22"),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed="2026-01-22",
                    status="refunded",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title="Portable Bluetooth Speaker",
                            quantity=1,
                            unit_price=_m(p["grand_total"]),
                            product_ids=(ProductId(namespace="amazon.asin", value="B000FIX03B"),),
                        ),
                    ),
                    delivery_groups=(
                        DeliveryGroup(
                            id="dg1",
                            status="returned",
                            lines=(DeliveryGroupLineRef(line_id="l1", quantity=1),),
                        ),
                    ),
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m(p["grand_total"]),
                            scope="order",
                            basis="before_tenders",
                        ),
                        OrderTotal(
                            label="Refund Total",
                            value=_m(p["refund_total"]),
                            scope="order",
                            basis="refund_total",
                        ),
                    ),
                    lines_coverage="complete",
                    delivery_groups_coverage="complete",
                    totals_coverage="complete",
                ),
            ),
        )

    if oid == "obs-03-refund-charge":
        tx = ObservedTransactionInput(
            local_id="c_refund",
            status="completed",
            date="2026-01-22",
            amount=_sm(p["amount"]),
            tender=TenderHint(type="card", network="Visa", last4="3333"),
            links=ObservedTransactionLinksInput(
                orders=(
                    OrderLinkInput(
                        order_source_id=p["order_ref"],
                        state="confirmed",
                        basis=obs["view"],
                        amount=None,
                    ),
                )
            ),
        )
        prior_captures["obs-03-refund-charge"] = tx
        return PaymentEventsObservation(**_env(obs, event_date="2026-01-22"), transactions=(tx,))

    if oid == "obs-03-refund-credit":
        tx = ObservedTransactionInput(
            local_id="r_refund",
            status="completed",
            date="2026-01-29",
            amount=_sm(p["amount"]),
            tender=TenderHint(type="card", network="Visa", last4="3333"),
            links=ObservedTransactionLinksInput(
                orders=(
                    OrderLinkInput(
                        order_source_id=p["order_ref"],
                        state="confirmed",
                        basis=obs["view"],
                        amount=None,
                    ),
                )
            ),
        )
        prior_captures["obs-03-refund-credit"] = tx
        return PaymentEventsObservation(**_env(obs, event_date="2026-01-29"), transactions=(tx,))

    if oid == "obs-03-replay":
        replayed_txs: list[ObservedTransactionInput] = []
        for raw_amount in p["amounts"]:
            is_debit = raw_amount.startswith("-")
            replayed_txs.append(
                ObservedTransactionInput(
                    local_id="c_refund" if is_debit else "r_refund",
                    status="completed",
                    date="2026-01-22" if is_debit else "2026-01-29",
                    amount=_sm(raw_amount),
                    tender=TenderHint(type="card", network="Visa", last4="3333"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_source_id=p["replayed_order_ref"],
                                state="confirmed",
                                basis=obs["view"],
                                amount=None,
                            ),
                        )
                    ),
                )
            )
        return PaymentEventsObservation(
            **_env(obs, replay_id="cap-03-replay"),
            transactions=tuple(replayed_txs),
        )

    # --- Case 04: Ambiguous twins ---
    if oid == "obs-04-details":
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-02-01"),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed="2026-02-01",
                    status="shipped",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title="USB-C Braided Cable 2m",
                            quantity=p["quantity"],
                            unit_price=_m(p["unit_price"]),
                            extended_price=_m("30.00"),
                            product_ids=(ProductId(namespace="amazon.asin", value="B000FIX04A"),),
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=(
                        PlannedTender(id="pt_gift", type="gift_card", amount=_m(p["gift_funding"])),
                        PlannedTender(
                            id="pt_card", type="card", network="Visa", last4="4444", amount=None
                        ),
                    ),
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m("30.00"),
                            scope="order",
                            basis="before_tenders",
                        ),
                        OrderTotal(
                            label="Remaining Balance",
                            value=_m(p["remaining_due"]),
                            scope="order",
                            basis="remaining_due",
                            applied_tender_ids=("pt_gift",),
                        ),
                    ),
                    lines_coverage="complete",
                    totals_coverage="complete",
                    planned_tenders_coverage="partial",
                ),
            ),
        )

    if oid == "obs-04-twin-charges":
        txs = tuple(
            ObservedTransactionInput(
                capture_row_index=row["row_index"],
                status=row["status"],
                date=row["date"],
                amount=_sm(row["amount"], row["currency"]),
                tender=_tender(row.get("tender")),
                links=ObservedTransactionLinksInput(
                    orders=(
                        OrderLinkInput(
                            order_id=obs["scope"],
                            state="confirmed",
                            basis=obs["view"],
                            amount=None,
                        ),
                    )
                ),
            )
            for row in p["transactions"]
        )
        prior_captures[p["capture_id"]] = txs
        return PaymentEventsObservation(
            **_env(obs, replay_id=p["capture_id"]),
            transactions=txs,
        )

    if oid == "obs-04-reparse-replay":
        cap_id = p["replayed_capture_id"]
        return PaymentEventsObservation(
            **_env(obs, replay_id=cap_id),
            transactions=prior_captures[cap_id],
        )

    if oid == "obs-04-stale-summary":
        return SparseSummaryObservation(
            **_env(obs),
            order=ObservedOrderInput(
                local_id=obs["scope"],
                source_id=p["order_ref"],
                status=p["status"],
                currency="USD",
                totals=(
                    OrderTotal(
                        label="Grand Total",
                        value=_m(p["grand_total"]),
                        scope="order",
                        basis="unknown",
                    ),
                ),
            ),
        )

    if oid == "obs-04-late-refund":
        txs = tuple(
            ObservedTransactionInput(
                status=row["status"],
                date=row["date"],
                amount=_sm(row["amount"], row["currency"]),
                tender=_tender(row.get("tender")),
                links=ObservedTransactionLinksInput(
                    orders=(
                        OrderLinkInput(
                            order_source_id=row["order_ref"],
                            state="confirmed",
                            basis=obs["view"],
                            amount=None,
                        ),
                    )
                ),
            )
            for row in p["transactions"]
        )
        return PaymentEventsObservation(**_env(obs), transactions=txs)

    # --- Case 05: Mixed coverage ---
    if oid == "obs-05-multi-orders":
        refs = p["order_refs"]
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-02-05"),
            orders=(
                ObservedOrderInput(
                    local_id="o_multi_1",
                    source_id=refs[0],
                    placed="2026-02-05",
                    status="shipped",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1", title="Graph Paper Pad", quantity=1, unit_price=_m("20.00")
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m("20.00"),
                            scope="order",
                            basis="before_tenders",
                        ),
                    ),
                    lines_coverage="complete",
                ),
                ObservedOrderInput(
                    local_id="o_multi_2",
                    source_id=refs[1],
                    placed="2026-02-05",
                    status="shipped",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title="Mechanical Pencil Pack",
                            quantity=1,
                            unit_price=_m("25.00"),
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m("25.00"),
                            scope="order",
                            basis="before_tenders",
                        ),
                    ),
                    lines_coverage="complete",
                ),
            ),
        )

    if oid == "obs-05-multi-debit":
        return PaymentEventsObservation(
            **_env(obs, event_date="2026-02-06"),
            transactions=(
                ObservedTransactionInput(
                    local_id="c_multi",
                    status="completed",
                    date="2026-02-06",
                    amount=_sm(p["amount"]),
                    tender=TenderHint(type="card", network="Visa", last4="5555"),
                    links=ObservedTransactionLinksInput(
                        orders=tuple(
                            OrderLinkInput(
                                order_source_id=ref,
                                state="confirmed",
                                basis=obs["view"],
                                amount=None,
                            )
                            for ref in p["order_refs"]
                        )
                    ),
                ),
            ),
        )

    if oid == "obs-05-gift-only":
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-02-07"),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed="2026-02-07",
                    status="delivered",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title="Insulated Water Bottle",
                            quantity=1,
                            unit_price=_m(p["gift_card"]),
                        ),
                    ),
                    delivery_groups=(
                        DeliveryGroup(
                            id="dg1",
                            status="delivered",
                            lines=(DeliveryGroupLineRef(line_id="l1", quantity=1),),
                        ),
                    ),
                    adjustments=(),
                    planned_tenders=(
                        PlannedTender(id="pt_gift", type="gift_card", amount=_m(p["gift_card"])),
                    ),
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m(p["gift_card"]),
                            scope="order",
                            basis="before_tenders",
                        ),
                        OrderTotal(
                            label="Remaining Balance",
                            value=_m(p["remaining_due"]),
                            scope="order",
                            basis="remaining_due",
                            applied_tender_ids=("pt_gift",),
                        ),
                    ),
                    lines_coverage="complete",
                    delivery_groups_coverage="complete",
                    totals_coverage="complete",
                    planned_tenders_coverage="complete",
                ),
            ),
        )

    if oid == "obs-05-digital":
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-02-08"),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed="2026-02-08",
                    status="fulfilled_digital",
                    currency="USD",
                    merchant=Merchant(name="Example Digital Store"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title="Field Guide to Offline Contracts (eBook)",
                            quantity=1,
                            unit_price=_m("9.99"),
                            product_ids=(ProductId(namespace="amazon.asin", value="B000FIX05D"),),
                        ),
                    ),
                    delivery_groups=tuple(p["delivery_groups"]),
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Order Total",
                            value=_m("9.99"),
                            scope="order",
                            basis="before_tenders",
                        ),
                    ),
                    lines_coverage="complete",
                    delivery_groups_coverage="complete",
                ),
            ),
        )

    if oid == "obs-05-funding-explicit":
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-02-09"),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed="2026-02-09",
                    status="ordered",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1", title="Cast Iron Skillet", quantity=1, unit_price=_m(p["gross"])
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=(
                        PlannedTender(id="pt_gift", type="gift_card", amount=_m(p["gift"])),
                        PlannedTender(
                            id="pt_rewards", type="rewards_points", amount=_m(p["rewards"])
                        ),
                        PlannedTender(
                            id="pt_card",
                            type="card",
                            network="Visa",
                            last4="5555",
                            amount=_m(p["explicit_card"]),
                        ),
                    ),
                    totals=(
                        OrderTotal(
                            label="Gross Total",
                            value=_m(p["gross"]),
                            scope="order",
                            basis="before_tenders",
                        ),
                        OrderTotal(
                            label="Remaining Due",
                            value=_m(p["remaining_due"]),
                            scope="order",
                            basis="remaining_due",
                            applied_tender_ids=("pt_gift", "pt_rewards"),
                        ),
                    ),
                    lines_coverage="complete",
                    totals_coverage="complete",
                    planned_tenders_coverage="complete",
                ),
            ),
        )

    if oid == "obs-05-funding-unknown":
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-02-09"),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed="2026-02-09",
                    status="ordered",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1", title="Kitchen Scale", quantity=1, unit_price=_m("50.00")
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Remaining Balance",
                            value=_m(p["remaining_due"]),
                            scope="order",
                            basis="remaining_due",
                            applied_tender_ids=None,
                        ),
                    ),
                    lines_coverage="complete",
                    totals_coverage="partial",
                ),
            ),
        )

    if oid == "obs-05-funding-partial":
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-02-09"),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed="2026-02-09",
                    status="ordered",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1", title="Pour-Over Kettle", quantity=1, unit_price=_m(p["gross"])
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=(
                        PlannedTender(id="pt_gift", type="gift_card", amount=_m(p["gift"])),
                        PlannedTender(
                            id="pt_card",
                            type="card",
                            network="Visa",
                            last4="5555",
                            amount=p["card_amount"],
                        ),
                    ),
                    totals=(
                        OrderTotal(
                            label="Gross Total",
                            value=_m(p["gross"]),
                            scope="order",
                            basis="before_tenders",
                        ),
                        OrderTotal(
                            label="Remaining Due",
                            value=_m(p["remaining_due"]),
                            scope="order",
                            basis="remaining_due",
                            applied_tender_ids=("pt_gift",),
                        ),
                    ),
                    lines_coverage="complete",
                    totals_coverage="complete",
                    planned_tenders_coverage="partial",
                ),
            ),
        )

    # --- Case 06: Changing quantities ---
    if oid == "obs-06-initial-order":
        lines = tuple(
            ObservedOrderLineInput(
                id=ln["id"],
                title="AA Alkaline Battery 8-Pack",
                quantity=ln["qty"],
                cancelled_quantity=0,
                unit_price=_m("8.00"),
                extended_price=_m(f"{8 * ln['qty']}.00"),
                product_ids=(ProductId(namespace="amazon.asin", value=ln["asin"]),),
            )
            for ln in p["lines"]
        )
        prior_captures["obs-06-lines"] = p["lines"]
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-02-10"),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed="2026-02-10",
                    status="ordered",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=lines,
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m("40.00"),
                            scope="order",
                            basis="before_tenders",
                        ),
                    ),
                    lines_coverage="complete",
                    totals_coverage="complete",
                ),
            ),
        )

    if oid == "obs-06-pending-charge":
        return PaymentEventsObservation(
            **_env(obs, event_date="2026-02-10"),
            transactions=(
                ObservedTransactionInput(
                    source_id=p["tx_id"],
                    status=p["status"],
                    date="2026-02-10",
                    amount=_sm(p["amount"]),
                    tender=TenderHint(type="card", network="Visa", last4="6666"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_id=obs["scope"],
                                state="confirmed",
                                basis=obs["view"],
                                amount=None,
                            ),
                        )
                    ),
                ),
            ),
        )

    if oid == "obs-06-partial-cancel":
        lines = tuple(
            ObservedOrderLineInput(
                id=ln["id"],
                title="AA Alkaline Battery 8-Pack",
                quantity=ln["qty"],
                cancelled_quantity=p["l1_cancelled"] if ln["id"] == "l1" else 0,
                unit_price=_m("8.00"),
                extended_price=_m(
                    f"{8 * (ln['qty'] - (p['l1_cancelled'] if ln['id'] == 'l1' else 0))}.00"
                ),
                product_ids=(ProductId(namespace="amazon.asin", value=ln["asin"]),),
            )
            for ln in prior_captures["obs-06-lines"]
        )
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-02-10"),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed="2026-02-10",
                    status="partially_cancelled",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=lines,
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m(p["grand_total"]),
                            scope="order",
                            basis="before_tenders",
                        ),
                    ),
                    lines_coverage="complete",
                    totals_coverage="complete",
                ),
            ),
        )

    if oid == "obs-06-charge-posted":
        return PaymentEventsObservation(
            **_env(obs, event_date="2026-02-12"),
            transactions=(
                ObservedTransactionInput(
                    source_id=p["tx_id"],
                    status=p["status"],
                    date="2026-02-12",
                    amount=_sm(p["amount"]),
                    tender=TenderHint(type="card", network="Visa", last4="6666"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_id=obs["scope"],
                                state="confirmed",
                                basis=obs["view"],
                                amount=None,
                            ),
                        )
                    ),
                ),
            ),
        )

    # --- Case 07: Recovery ---
    if oid == "obs-07-o1-placed":
        l1 = ObservedOrderLineInput(id="l1", title="Paper Clips Box", quantity=2, unit_price=_m("12.00"))
        prior_captures["obs-07-o1-lines"] = (l1,)
        prior_captures["obs-07-o1-meta"] = {
            "placed": p["placed"],
            "currency": p["currency"],
            "grand_total": p["grand_total"],
            "total_basis": p["total_basis"],
        }
        return OrderSnapshotObservation(
            **_env(obs, event_date=p["placed"]),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed=p["placed"],
                    status=p["status"],
                    currency=p["currency"],
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(l1,),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m(p["grand_total"], p["currency"]),
                            scope="order",
                            basis=p["total_basis"],
                        ),
                    ),
                    lines_coverage="complete",
                ),
            ),
        )

    if oid == "obs-07-c1-debit":
        txs = tuple(
            ObservedTransactionInput(
                status=row["status"],
                date=row["date"],
                amount=_sm(row["amount"], row["currency"]),
                tender=_tender(row.get("tender")),
                links=ObservedTransactionLinksInput(
                    orders=(
                        OrderLinkInput(
                            order_source_id=row["order_ref"],
                            state="confirmed",
                            basis=obs["view"],
                            amount=None,
                        ),
                    )
                ),
            )
            for row in p["transactions"]
        )
        return PaymentEventsObservation(**_env(obs), transactions=txs)

    if oid == "obs-07-o2-placed":
        return OrderSnapshotObservation(
            **_env(obs, event_date=p["placed"]),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed=p["placed"],
                    status=p["status"],
                    currency=p["currency"],
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title="Sticky Notes Pack",
                            quantity=1,
                            unit_price=_m(p["grand_total"], p["currency"]),
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m(p["grand_total"], p["currency"]),
                            scope="order",
                            basis=p["total_basis"],
                        ),
                    ),
                    lines_coverage="complete",
                ),
            ),
        )

    if oid == "obs-07-o1-delivered":
        m = prior_captures["obs-07-o1-meta"]
        return OrderSnapshotObservation(
            **_env(obs, event_date=m["placed"]),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed=m["placed"],
                    status=p["status"],
                    currency=m["currency"],
                    merchant=Merchant(name="Example Marketplace"),
                    lines=prior_captures["obs-07-o1-lines"],
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m(m["grand_total"], m["currency"]),
                            scope="order",
                            basis=m["total_basis"],
                        ),
                    ),
                    lines_coverage="complete",
                ),
            ),
        )

    if oid == "obs-07-out-of-order-stale":
        return SparseSummaryObservation(
            **_env(obs),
            order=ObservedOrderInput(source_id=p["order_ref"], status=p["status"]),
        )

    if oid == "obs-07-malformed-money":
        assert len(p["bad_amounts"]) >= 3
        hostile_items: list[Any] = []
        for idx, bad_amount in enumerate(p["bad_amounts"]):
            # parse_json_strict loads JSON float `18.0` as Decimal; test the raw JSON float as authored.
            raw_amt: Any = float(bad_amount) if isinstance(bad_amount, Decimal) else bad_amount
            payload_dict = {
                **_env(obs),
                "observation_id": f"{oid}-{idx}",
                "kind": "order_snapshot",
                "orders": [
                    {
                        "local_id": obs["scope"],
                        "status": "placed",
                        "currency": "USD",
                        "totals": [
                            {
                                "label": "Grand Total",
                                "value": {"amount": raw_amt, "currency": "USD"},
                                "scope": "order",
                                "basis": "before_tenders",
                            }
                        ],
                    }
                ],
            }
            hostile_items.append(payload_dict)
            if isinstance(raw_amt, float):
                hostile_items.append(json.dumps(payload_dict))
        return hostile_items

    if oid == "obs-07-manual-refresh-late-refund":
        return PaymentEventsObservation(
            **_env(obs, event_date="2026-03-19"),
            transactions=(
                ObservedTransactionInput(
                    status="completed",
                    date="2026-03-19",
                    amount=_sm(p["amount"]),
                    tender=TenderHint(type="card", network="Visa", last4="7777"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_source_id=p["order_ref"],
                                state="confirmed",
                                basis=obs["view"],
                                amount=None,
                            ),
                        )
                    ),
                ),
            ),
        )

    # --- Case 08: Privacy ---
    if oid == "obs-08-sanitized-order":
        mt = p["masked_tender"]
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-03-03"),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id=p["order_ref"],
                    placed="2026-03-03",
                    status="shipped",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title="Archival Folder Pack",
                            quantity=1,
                            unit_price=_m(p["grand_total"]),
                            product_ids=(ProductId(namespace="amazon.asin", value="B000FIX08A"),),
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=(
                        PlannedTender(
                            id="pt1",
                            type=mt["type"],
                            network=mt.get("network"),
                            last4=mt.get("last4"),
                            amount=None,
                        ),
                    ),
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m(p["grand_total"]),
                            scope="order",
                            basis="before_tenders",
                        ),
                    ),
                    lines_coverage="complete",
                    planned_tenders_coverage="partial",
                ),
            ),
        )

    if oid == "obs-08-sanitized-charge":
        return PaymentEventsObservation(
            **_env(obs, event_date="2026-03-04"),
            transactions=(
                ObservedTransactionInput(
                    status="completed",
                    date="2026-03-04",
                    amount=_sm(p["amount"]),
                    tender=_tender(p["masked_tender"]),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_source_id=p["order_ref"],
                                state="confirmed",
                                basis=obs["view"],
                                amount=None,
                            ),
                        )
                    ),
                ),
            ),
        )

    # --- Case 09: Portability (omits optional `amount` on order links!) ---
    if oid == "obs-09-amazon-ref-order":
        return OrderSnapshotObservation(
            **_env(obs, event_date=p["placed"]),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id="DEMO-1",
                    placed=p["placed"],
                    status=p["status"],
                    currency="USD",
                    merchant=Merchant(name="Example Retailer"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title="Sample notebook",
                            quantity=2,
                            unit_price=_m("6.00"),
                            product_ids=(ProductId(namespace="amazon.asin", value="B000DEMO01"),),
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m(p["grand_total"]),
                            scope="order",
                            basis="unknown",
                        ),
                    ),
                    lines_coverage="complete",
                    extensions=AllowedExtensions(amazon=AmazonExtension(subscribe_and_save=False)),
                ),
            ),
        )

    if oid == "obs-09-receipts-order":
        return OrderSnapshotObservation(
            **_env(obs, event_date=p["placed"]),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    source_id="DEMO-1",
                    placed=p["placed"],
                    status=p["status"],
                    currency="USD",
                    merchant=Merchant(name=p["merchant"]),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title="Sample notebook",
                            quantity=2,
                            unit_price=_m("6.00"),
                            product_ids=(ProductId(namespace="gtin", value=p["gtin"]),),
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m(p["grand_total"]),
                            scope="order",
                            basis="unknown",
                        ),
                    ),
                    lines_coverage="complete",
                ),
            ),
        )

    if oid in (
        "obs-09-amazon-ref-charge",
        "obs-09-amazon-ref-refund",
        "obs-09-receipts-charge",
        "obs-09-receipts-refund",
    ):
        txs = tuple(
            ObservedTransactionInput(
                status=row["status"],
                date=row["date"],
                amount=_sm(row["amount"]),
                tender=TenderHint(type="card"),
                links=ObservedTransactionLinksInput(
                    orders=(
                        # Intentionally omit `amount` (not None) to verify optional field omission!
                        OrderLinkInput(
                            order_id=obs["scope"],
                            state="confirmed",
                            basis=obs["view"],
                        ),
                    )
                ),
            )
            for row in p["transactions"]
        )
        return PaymentEventsObservation(**_env(obs), transactions=txs)

    # --- Case 10: Sparse receipt ---
    if oid in ("obs-10-sparse-receipt", "obs-10-other-source"):
        return OrderSnapshotObservation(
            **_env(obs, event_date=p["placed"]),
            orders=(
                ObservedOrderInput(
                    local_id=p["local_id"],
                    placed=p["placed"],
                    status="recorded",
                    currency="USD",
                    merchant=Merchant(name=p["merchant"]),
                    lines=None,
                    delivery_groups=None,
                    adjustments=None,
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Total",
                            value=_m(p["total"]),
                            scope="order",
                            basis="unknown",
                        ),
                    ),
                    lines_coverage="unknown",
                    delivery_groups_coverage="unknown",
                    adjustments_coverage="unknown",
                    totals_coverage="partial",
                ),
            ),
        )

    # --- Case 11: Late correction ---
    if oid == "obs-11-orders":
        items = {
            "oA": ("111-0000011-0000001", "Item A"),
            "oB": ("111-0000011-0000002", "Item B"),
            "oC": ("111-0000011-0000003", "Item C"),
        }
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-03-06"),
            orders=tuple(
                ObservedOrderInput(
                    local_id=ord_id,
                    source_id=items[ord_id][0],
                    placed="2026-03-06",
                    status="shipped",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title=items[ord_id][1],
                            quantity=1,
                            unit_price=_m(p["amount"]),
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m(p["amount"]),
                            scope="order",
                            basis="before_tenders",
                        ),
                    ),
                    lines_coverage="complete",
                )
                for ord_id in p["orders"]
            ),
        )

    if oid == "obs-11-cand-a":
        return PaymentEventsObservation(
            **_env(obs, event_date=p["date"]),
            transactions=(
                ObservedTransactionInput(
                    local_id=p["charge_id"],
                    status=p["status"],
                    date=p["date"],
                    amount=_sm(p["amount"], p["currency"]),
                    tender=_tender(p["tender"]),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_id=p["order_id"],
                                state=p["state"],
                                basis=p["basis"],
                                amount=None,
                            ),
                        )
                    ),
                ),
            ),
        )

    if oid in ("obs-11-confirm-b", "obs-11-correct-c"):
        return LinkCorrectionObservation(
            **_env(obs),
            target_kind="charge",
            local_id=p["charge_id"],
            orders=(
                OrderLinkInput(
                    order_id=p["order_id"],
                    state=p["state"],
                    basis=p["basis"],
                    amount=None,
                ),
            ),
        )

    # --- Case 12: Shared charge ---
    if oid == "obs-12-orders":
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-03-10"),
            orders=(
                ObservedOrderInput(
                    local_id="oA",
                    source_id="111-0000012-0000001",
                    placed="2026-03-10",
                    status="shipped",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id=p["oA_line"],
                            title="Pocket Notebook A",
                            quantity=1,
                            unit_price=_m("12.00"),
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m("12.00"),
                            scope="order",
                            basis="before_tenders",
                        ),
                    ),
                    lines_coverage="complete",
                ),
                ObservedOrderInput(
                    local_id="oB",
                    source_id="111-0000012-0000002",
                    placed="2026-03-10",
                    status="shipped",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id=p["oB_line"],
                            title="Desk Organizer B",
                            quantity=1,
                            unit_price=_m("18.00"),
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m("18.00"),
                            scope="order",
                            basis="before_tenders",
                        ),
                    ),
                    lines_coverage="complete",
                ),
            ),
        )

    if oid == "obs-12-shared-partial":
        return PaymentEventsObservation(
            **_env(obs, event_date="2026-03-11"),
            transactions=(
                ObservedTransactionInput(
                    local_id=obs["scope"],
                    status="completed",
                    date="2026-03-11",
                    amount=_sm(p["amount"]),
                    tender=TenderHint(type="card", network="Visa", last4="8222"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_id="oA",
                                state="confirmed",
                                basis=obs["view"],
                                amount=_m(p["oA_share"]) if p["oA_share"] is not None else None,
                            ),
                            OrderLinkInput(
                                order_id="oB",
                                state="confirmed",
                                basis=obs["view"],
                                amount=_m(p["oB_share"]) if p["oB_share"] is not None else None,
                            ),
                        )
                    ),
                ),
            ),
        )

    if oid == "obs-12-shared-confirmed":
        return LinkCorrectionObservation(
            **_env(obs),
            target_kind="charge",
            local_id=obs["scope"],
            orders=(
                OrderLinkInput(
                    order_id="oA",
                    state="confirmed",
                    basis=obs["view"],
                    amount=_m(p["oA_share"]),
                ),
                OrderLinkInput(
                    order_id="oB",
                    state="confirmed",
                    basis=obs["view"],
                    amount=_m(p["oB_share"]),
                ),
            ),
        )

    # --- Case 13: Refund first ---
    if oid == "obs-13-refund-early":
        return PaymentEventsObservation(
            **_env(obs, event_date="2026-03-14"),
            transactions=(
                ObservedTransactionInput(
                    local_id=p["refund_id"],
                    status="completed",
                    date="2026-03-14",
                    amount=_sm(p["amount"]),
                    tender=TenderHint(type="card", network="Visa", last4="8333"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_id=p["order_id"],
                                state="confirmed",
                                basis=obs["view"],
                                amount=None,
                            ),
                        )
                    ),
                ),
            ),
        )

    if oid == "obs-13-parent-order":
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-03-01"),
            orders=(
                ObservedOrderInput(
                    local_id=p["order_id"],
                    source_id="111-0000013-0000013",
                    placed="2026-03-01",
                    status="partially_refunded",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title="Desk Mat",
                            quantity=1,
                            unit_price=_m(p["grand_total"]),
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m(p["grand_total"]),
                            scope="order",
                            basis="before_tenders",
                        ),
                    ),
                    lines_coverage="complete",
                ),
            ),
        )

    if oid == "obs-13-parent-charge":
        return PaymentEventsObservation(
            **_env(obs, event_date="2026-03-02"),
            transactions=(
                ObservedTransactionInput(
                    local_id=p["charge_id"],
                    status="completed",
                    date="2026-03-02",
                    amount=_sm(p["amount"]),
                    tender=TenderHint(type="card", network="Visa", last4="8333"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_id="o1",
                                state="confirmed",
                                basis=obs["view"],
                                amount=None,
                            ),
                        )
                    ),
                ),
            ),
        )

    if oid == "obs-13-confirm-charge-link":
        return LinkCorrectionObservation(
            **_env(obs),
            target_kind="refund",
            local_id=p["refund_id"],
            charges=(
                ChargeLink(
                    charge_id=p["charge_id"],
                    state=p["state"],
                    basis=obs["view"],
                    amount=None,
                ),
            ),
        )

    if oid == "obs-13-amount-correction":
        return PaymentEventsObservation(
            **_env(obs),
            transactions=(
                ObservedTransactionInput(
                    local_id=p["refund_id"],
                    status="completed",
                    amount=_sm(p["corrected_amount"]),
                    explicit_correction=True,
                ),
            ),
        )

    # --- Case 14: Restoration ---
    if oid == "obs-14-order":
        return OrderSnapshotObservation(
            **_env(obs, event_date="2026-03-17"),
            orders=(
                ObservedOrderInput(
                    local_id=p["order_id"],
                    source_id="111-0000014-0000014",
                    placed="2026-03-17",
                    status="shipped",
                    currency="USD",
                    merchant=Merchant(name="Example Marketplace"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title="Desk Clock",
                            quantity=1,
                            unit_price=_m(p["grand_total"]),
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Grand Total",
                            value=_m(p["grand_total"]),
                            scope="order",
                            basis="before_tenders",
                        ),
                    ),
                    lines_coverage="complete",
                ),
            ),
        )

    if oid == "obs-14-charge-linked":
        initial_order_links = (
            OrderLinkInput(
                order_id=p["order_id"],
                state=p["state"],
                basis=obs["view"],
                amount=None,
            ),
        )
        prior_captures["obs-14-order-links"] = initial_order_links
        return PaymentEventsObservation(
            **_env(obs, event_date=p["date"]),
            transactions=(
                ObservedTransactionInput(
                    local_id=p["charge_id"],
                    status=p["status"],
                    date=p["date"],
                    amount=_sm(p["amount"], p["currency"]),
                    tender=_tender(p["tender"]),
                    links=ObservedTransactionLinksInput(orders=initial_order_links),
                ),
            ),
        )

    if oid == "obs-14-sparse-preserves-link":
        assert p.get("links_observed") is False
        return SparseSummaryObservation(
            **_env(obs),
            payment=ObservedPaymentSummaryInput(
                target_kind="charge",
                local_id=p["charge_id"],
                amount=_sm(p["amount"]),
            ),
        )

    if oid == "obs-14-explicit-withdraw":
        withdrawn = set(p["withdrawn_links"])
        assert withdrawn
        remaining_links = tuple(
            lnk
            for lnk in prior_captures["obs-14-order-links"]
            if lnk.order_id not in withdrawn
        )
        return LinkCorrectionObservation(
            **_env(obs),
            target_kind="charge",
            local_id=p["charge_id"],
            orders=remaining_links,
        )

    if oid == "obs-14-tombstone":
        assert p["retracted"] is True
        return EntityRetractionObservation(
            **_env(obs),
            target_kind="charge",
            local_id=p["charge_id"],
        )

    if oid == "obs-14-restore":
        assert p["retracted"] is False
        return EntityRestorationObservation(
            **_env(obs, event_date=p["date"]),
            target_kind="charge",
            local_id=p["charge_id"],
            transaction=ObservedTransactionInput(
                local_id=p["charge_id"],
                status=p["status"],
                date=p["date"],
                amount=_sm(p["amount"], p["currency"]),
                tender=_tender(p["tender"]),
                links=ObservedTransactionLinksInput(
                    orders=(
                        OrderLinkInput(
                            order_id=p["order_id"],
                            state=p["state"],
                            basis=obs["view"],
                            amount=None,
                        ),
                    )
                ),
                explicit_correction=True,
            ),
        )

    # --- Case 15: Empty replacement stream ---
    if oid == "obs-15-init-empty-replacement":
        return EmptyStoreInitObservation(
            **_env(obs),
            replaced_store_id=p["replaced_store_id"],
        )

    if oid == "obs-15-independent-receipts-order":
        return OrderSnapshotObservation(
            **_env(obs, event_date=p["placed"]),
            orders=(
                ObservedOrderInput(
                    local_id=obs["scope"],
                    placed=p["placed"],
                    status=p["status"],
                    currency="USD",
                    merchant=Merchant(name="City Bookshop"),
                    lines=(
                        ObservedOrderLineInput(
                            id="l1",
                            title="Hardcover Novel",
                            quantity=1,
                            unit_price=_m(p["total"]),
                        ),
                    ),
                    delivery_groups=None,
                    adjustments=(),
                    planned_tenders=None,
                    totals=(
                        OrderTotal(
                            label="Total",
                            value=_m(p["total"]),
                            scope="order",
                            basis="before_tenders",
                        ),
                    ),
                    lines_coverage="complete",
                ),
            ),
        )

    if oid == "obs-15-independent-receipts-charge":
        txs = tuple(
            ObservedTransactionInput(
                status=row["status"],
                date=row["date"],
                amount=_sm(row["amount"]),
                tender=TenderHint(type="card", network="Mastercard", last4="9555"),
                links=ObservedTransactionLinksInput(
                    orders=(
                        OrderLinkInput(
                            order_id=obs["scope"],
                            state="confirmed",
                            basis=obs["view"],
                            amount=None,
                        ),
                    )
                ),
            )
            for row in p["transactions"]
        )
        return PaymentEventsObservation(**_env(obs), transactions=txs)

    raise AssertionError(f"Unhandled fixture observation {case_id}/{oid}")


def _build_observations_for_case(case: FixtureCase) -> list[tuple[dict[str, Any], Any]]:
    """Build all manual observations strictly from `case.json` without touching expected outputs."""
    prior_captures: dict[str, Any] = {}
    return [
        (obs_def, _build_observation_from_case_json(case.id, obs_def, prior_captures))
        for obs_def in case.definition["observations"]
    ]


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
            payloads = obs_input if isinstance(obs_input, list) else [obs_input]
            before_active = {
                k: canonical_json(v.with_seq(1).to_public_dict())
                for k, v in engine.active_snapshots(spec["source"], spec["store_id"]).items()
            }
            for bad_item in payloads:
                with pytest.raises(NormalizationError) as exc_info:
                    engine.ingest(bad_item)
                assert exc_info.value.issues
                assert exc_info.value.__cause__ is None
                assert exc_info.value.__context__ is None
            after_active = {
                k: canonical_json(v.with_seq(1).to_public_dict())
                for k, v in engine.active_snapshots(spec["source"], spec["store_id"]).items()
            }
            assert after_active == before_active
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

        # 2. Exact byte-level canonical comparison (preserving omitted vs explicit null link amounts!)
        expected_info = parse_json_strict(
            (case.case_dir / spec["stream_info_file"]).read_text(encoding="utf-8")
        ).value
        assert emitted_info.to_public_dict() == expected_info

        expected_parsed = parse_json_lines_strict((case.case_dir / spec["stream_file"]).read_bytes())
        emitted_parsed = parse_json_lines_strict(emitted_jsonl)
        assert emitted_parsed.ok
        assert len(emitted_parsed.records) == len(expected_parsed.records)
        for em_line, exp_line in zip(emitted_parsed.records, expected_parsed.records, strict=True):
            assert canonical_json(em_line.record) == canonical_json(exp_line.record), (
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

        # 4. Verify engine's in-memory active/retracted snapshots match emitted stream state completely,
        # and verify retained sanitized observations contain zero privacy canaries!
        eng_active = engine.active_snapshots(spec["source"], spec["store_id"])
        eng_retracted = engine.retracted_snapshots(spec["source"], spec["store_id"])
        assert set(eng_active.keys()) == set(active.keys())
        assert set(eng_retracted.keys()) == set(retracted.keys())
        for ent_key, exp_rec in active.items():
            eng_dict = eng_active[ent_key].with_seq(exp_rec["seq"]).to_public_dict()
            assert canonical_json(eng_dict) == canonical_json(exp_rec), (
                f"{case.id}/{stream_name}: engine active snapshot mismatch for {ent_key}"
            )
        for ent_key, exp_rec in retracted.items():
            eng_dict = eng_retracted[ent_key].with_seq(exp_rec["seq"]).to_public_dict()
            assert canonical_json(eng_dict) == canonical_json(exp_rec), (
                f"{case.id}/{stream_name}: engine retracted snapshot mismatch for {ent_key}"
            )
        privacy_cfg = case.definition.get("privacy_canaries")
        if privacy_cfg:
            retained_obs_blob = json.dumps(
                [
                    o.model_dump(mode="json")
                    for o in engine.sanitized_observations(spec["source"], spec["store_id"])
                ],
                ensure_ascii=False,
            )
            for forbidden in privacy_cfg["forbidden_substrings"]:
                assert forbidden not in retained_obs_blob, (
                    f"{case.id}/{stream_name}: privacy canary leaked into retained observations"
                )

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
            f"{rec['kind']}:{rec['id']}": rec for rec in snap_stream["active"]
        }
        actual_active_by_key = {
            f"{k[0]}:{k[1]}": rec for k, rec in active_by_stream[sname].items()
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


def test_fixture_lifecycle_without_hardcoded_local_ids() -> None:
    """Drive core fixture scenarios using only source_ids and auto-minted local IDs."""
    engine = NormalizationEngine(validate_emitted=True)
    sequencer = StreamSequencer()
    validator = create_contract_validator()
    source, store_id = "amazon", "auto-mint-e2e"
    sequencer.register_store(source, store_id)

    # 1. Case 13 style: refund arrives BEFORE order, referencing order only by order_source_id
    out1 = engine.ingest(
        PaymentEventsObservation(
            observation_id="obs-auto-1",
            source=source,
            store_id=store_id,
            view="related_transactions",
            scope="ord-ref-13",
            observed_at="2026-04-01T10:00:00Z",
            parser_version="auto-v1",
            replay_id="cap-auto-1",
            completeness="complete",
            transactions=(
                ObservedTransactionInput(
                    source_id="TX-REF-13",
                    status="completed",
                    date="2026-04-01",
                    amount=_sm("19.99"),
                    links=ObservedTransactionLinksInput(
                        orders=(
                            OrderLinkInput(
                                order_source_id="111-1300001-0000001",
                                state="confirmed",
                                basis="related_transactions",
                            ),
                        )
                    ),
                ),
            ),
        )
    )
    assert out1.effect == "emit"
    minted_refund_id = out1.changes[0].record.id
    reserved_order_id = out1.changes[0].record.data.links.orders[0].order_id  # type: ignore[union-attr]
    sequencer.sequence(source, store_id, out1.changes)
    assert engine.coverage_review(source, store_id).unresolved_references

    # 2. Order arrives later with only source_id -> binds to reserved_order_id and resolves reference
    out2 = engine.ingest(
        OrderSnapshotObservation(
            observation_id="obs-auto-2",
            source=source,
            store_id=store_id,
            view="order_details",
            scope="ord-ref-13",
            observed_at="2026-04-02T10:00:00Z",
            parser_version="auto-v1",
            replay_id="cap-auto-2",
            completeness="complete",
            orders=(
                ObservedOrderInput(
                    source_id="111-1300001-0000001",
                    status="delivered",
                    currency="USD",
                    lines=(
                        ObservedOrderLineInput(title="Twin Widget", quantity=1, unit_price=_m("9.99")),
                        ObservedOrderLineInput(title="Twin Widget", quantity=1, unit_price=_m("9.99")),
                    ),
                ),
            ),
        )
    )
    assert out2.effect == "emit"
    assert out2.changes[0].record.id == reserved_order_id
    assert len(out2.changes[0].record.data.lines) == 2  # type: ignore[union-attr,arg-type]
    sequencer.sequence(source, store_id, out2.changes)
    assert engine.coverage_review(source, store_id).unresolved_references == ()

    # 3. Case 04 style: two identical debits in one capture without local_ids stay distinct
    out3 = engine.ingest(
        PaymentEventsObservation(
            observation_id="obs-auto-3",
            source=source,
            store_id=store_id,
            view="related_transactions",
            scope="twins-scope",
            observed_at="2026-04-03T10:00:00Z",
            parser_version="auto-v1",
            replay_id="cap-twins",
            completeness="complete",
            transactions=(
                ObservedTransactionInput(status="completed", date="2026-04-03", amount=_sm("-15.00")),
                ObservedTransactionInput(status="completed", date="2026-04-03", amount=_sm("-15.00")),
            ),
        )
    )
    assert out3.effect == "emit"
    assert len(out3.changes) == 2
    assert out3.changes[0].record.id != out3.changes[1].record.id
    sequencer.sequence(source, store_id, out3.changes)

    # 4. Exact replay of twin capture emits zero changes
    out4 = engine.ingest(
        PaymentEventsObservation(
            observation_id="obs-auto-3-replay",
            source=source,
            store_id=store_id,
            view="related_transactions",
            scope="twins-scope",
            observed_at="2026-04-03T10:00:00Z",
            parser_version="auto-v1",
            replay_id="cap-twins",
            completeness="complete",
            transactions=(
                ObservedTransactionInput(status="completed", date="2026-04-03", amount=_sm("-15.00")),
                ObservedTransactionInput(status="completed", date="2026-04-03", amount=_sm("-15.00")),
            ),
        )
    )
    assert out4.effect == "noop"
    assert minted_refund_id.startswith("r")

    val = validator.validate_stream(
        sequencer.full_stream_jsonl(source, store_id),
        stream_info=sequencer.stream_info(source, store_id).to_json_bytes(),
        expect_source=source,
        expect_store_id=store_id,
    )
    assert val.ok, val.errors


def _canonical_derived_map(engine: NormalizationEngine, source: str, store_id: str) -> dict[str, str]:
    derived = engine.derive_snapshots(source, store_id)
    return {
        f"{kind}:{eid}": canonical_json(rec.with_seq(1).to_public_dict())
        for (kind, eid), rec in sorted(derived.items())
    }


@pytest.mark.parametrize("case", SUITE.cases, ids=[c.id for c in SUITE.cases])
def test_fixture_case_permutations_produce_byte_identical_snapshots(case: FixtureCase) -> None:
    """Ingesting any seeded permutation of a fixture case yields byte-identical derived snapshots."""
    stream_specs = {spec["name"]: spec for spec in case.definition["streams"]}
    obs_sequence = [
        (obs_def, obs_input)
        for obs_def, obs_input in _build_observations_for_case(case)
        if obs_def["expected_effect"] != "reject"
    ]

    # Reference run in chronological fixture order.
    ref_engine = NormalizationEngine(validate_emitted=True)
    for _, obs_input in obs_sequence:
        ref_engine.ingest(obs_input)
    ref_derived = {
        sname: _canonical_derived_map(ref_engine, spec["source"], spec["store_id"])
        for sname, spec in stream_specs.items()
    }

    validator = create_contract_validator()
    for seed in (7, 19, 42, 101, 2026):
        shuffled = list(obs_sequence)
        random.Random(seed).shuffle(shuffled)

        perm_engine = NormalizationEngine(validate_emitted=True)
        sequencer = StreamSequencer()
        for spec in stream_specs.values():
            sequencer.register_store(spec["source"], spec["store_id"])

        for obs_def, obs_input in shuffled:
            spec = stream_specs[obs_def["stream"]]
            outcome = perm_engine.ingest(obs_input)
            sequencer.sequence(spec["source"], spec["store_id"], outcome.changes)

        for sname, spec in stream_specs.items():
            perm_derived = _canonical_derived_map(perm_engine, spec["source"], spec["store_id"])
            assert perm_derived == ref_derived[sname], (
                f"{case.id}/{sname} seed={seed}: derived snapshots differ under permutation:\n"
                f"  perm: {perm_derived}\n"
                f"  ref : {ref_derived[sname]}"
            )
            val = validator.validate_stream(
                sequencer.full_stream_jsonl(spec["source"], spec["store_id"]),
                stream_info=sequencer.stream_info(spec["source"], spec["store_id"]).to_json_bytes(),
                expect_source=spec["source"],
                expect_store_id=spec["store_id"],
            )
            assert val.ok, f"{case.id}/{sname} seed={seed} failed ContractValidator: {val.errors}"
