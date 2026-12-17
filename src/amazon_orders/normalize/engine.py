"""Slot-based in-memory normalization engine and atomic StreamSequencer for v1 records.

Design: "Latest capture per slot, then derive"
==============================================

1. **State is a set of slots (no observation history is used for derivation).**
   Within each isolated ``(source, store_id)`` stream:
   - Order slots are keyed by ``(order_id, channel, view, scope)`` where ``channel`` is
     ``"snapshot"`` (ordinary order capture), ``"summary"`` (sparse order summary), or
     ``"correction"`` (order capture with ``explicit_correction=True``).
   - Payment slots are keyed by ``(kind, payment_id, channel, view, scope)`` where ``kind`` is
     ``"charge"`` or ``"refund"`` and ``channel`` is ``"snapshot"``, ``"summary"``,
     ``"correction"``, or ``"link_correction"``.
   - Lifecycle slots hold at most one latest ``retraction`` slot and one latest ``restoration``
     slot per ``(kind, entity_id)``.

2. **Ingest is a capture-time slot overwrite, never arrival-order dependent.**
   Every slot carries a strict total freshness key:
   ``(utc_datetime_sort_key(observed_at), parser_version, replay_id, canonical_payload)``.
   An incoming capture overwrites its slot iff its freshness key is strictly greater than the
   slot's current freshness key; older or identical captures are discarded.

3. **Public snapshots are a pure function of the current slots.**
   ``derive_snapshot`` / ``derive_snapshots`` recompute every entity purely from current slots
   without mutating prior snapshots. Ingesting any permutation of the same observations yields
   identical slots and byte-identical derived snapshots.

4. **Section-level view precedence is a fixed, documented table applied at derive time.**
   ``ORDER_SECTION_VIEW_PRECEDENCE`` and ``PAYMENT_SECTION_VIEW_PRECEDENCE`` rank views per
   section. Sparser views write only to their own ``(view, scope)`` / ``"summary"`` slots, so a
   later summary never overwrites an earlier richer invoice or detail slot.

5. **Tombstones and restoration are an explicit derive-time rule.**
   - *Omission never retracts an entity* (v1 contract §6): a newer capture of ``(view, scope)``
     that omits an order or payment does not emit a tombstone.
   - *Line disappearance and reappearance*: a newer complete capture of the same ``(view, scope)``
     overwrites that order's slot, so omitted lines disappear from the derived snapshot (emitting
     a new revision) and reappear if a later capture of that slot restores them.
   - *Explicit retraction and restoration*: ``EntityRetractionObservation`` writes to the entity's
     ``retraction`` slot and ``EntityRestorationObservation`` writes to its ``restoration`` slot.
     At derive time, if ``retraction`` is newer than ``restoration`` (or no restoration exists),
     the entity derives as a tombstone (``retracted=True, data=None``) and ordinary captures
     never implicitly resurrect it. If ``restoration`` is newer, the entity derives as active
     from ``restoration.observed_at`` onward (ignoring pre-restoration ordinary/correction slots)
     with ``retracted=False`` whenever a retraction exists or the last emitted record was a
     tombstone.
   - *Ambiguous continuity*: unkeyed cross-capture rows are never heuristically matched by
     amount, date, suffix, ASIN, or position; they stay unresolved and exposed via
     ``coverage_review()``.

6. **Unchanged replays emit no new public revision.**
   After updating slots, affected entities are re-derived and compared against their last
   emitted record ignoring envelope/coverage ``observed_at`` and ``retracted: false``. A new
   revision (``rev + 1``) is emitted only when the semantic snapshot changes.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
import copy
from dataclasses import dataclass, field
from decimal import Decimal
import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from amazon_orders.contract import ContractValidator, create_contract_validator

from .errors import NormalizationError, redact_contract_errors, redact_pydantic_error, single_issue_error
from .inputs import (
    EmptyStoreInitObservation,
    EntityRestorationObservation,
    EntityRetractionObservation,
    LinkCorrectionObservation,
    ManualObservation,
    ObservedOrderInput,
    ObservedOrderLineInput,
    ObservedPaymentSummaryInput,
    ObservedTransactionInput,
    ObservedTransactionLinksInput,
    OrderLinkInput,
    OrderSnapshotObservation,
    PaymentEventsObservation,
    ReturnStatusObservation,
    SparseSummaryObservation,
    parse_observation,
)
from .types import (
    AllowedExtensions,
    ChargeData,
    ChargeLink,
    ChargeLinks,
    CoverageEntry,
    CoverageState,
    DeliveryGroup,
    DeliveryGroupLink,
    EntityKind,
    LineLink,
    OrderAdjustment,
    OrderCoverage,
    OrderData,
    OrderLine,
    OrderLink,
    OrderTotal,
    PendingRecord,
    PlannedTender,
    PublicRecord,
    RefundData,
    RefundLinks,
    StreamInfoRecord,
    TenderHint,
    TransactionStatus,
    utc_datetime_sort_key,
)

# ---------------------------------------------------------------------------
# Fixed, documented section-level view precedence tables (Rule 4)
# ---------------------------------------------------------------------------

_ORDER_RICH_VIEWS: dict[str, int] = {
    "printable_invoice": 50,
    "order_details": 40,
    "details": 40,
    "digital_order_details": 35,
    "manual_receipt_entry": 30,
    "receipt_manual": 30,
    "order_history": 15,
    "alert_summary": 10,
}

ORDER_SECTION_VIEW_PRECEDENCE: dict[str, dict[str, int]] = {
    "status": {
        **_ORDER_RICH_VIEWS,
        "order_details": 40,
        "details": 40,
        "printable_invoice": 35,
        "order_history": 30,
        "returns_refunds": 25,
        "alert_summary": 20,
    },
    "placed": {**_ORDER_RICH_VIEWS, "order_history": 25, "alert_summary": 20},
    "currency": {**_ORDER_RICH_VIEWS, "order_history": 25, "alert_summary": 20},
    "merchant": {**_ORDER_RICH_VIEWS, "order_history": 20, "alert_summary": 15},
    "extensions": {**_ORDER_RICH_VIEWS, "order_details": 45, "details": 45, "printable_invoice": 40, "order_history": 20, "alert_summary": 15},
    "lines": dict(_ORDER_RICH_VIEWS),
    "delivery_groups": {**_ORDER_RICH_VIEWS, "order_details": 50, "details": 50, "printable_invoice": 40},
    "adjustments": dict(_ORDER_RICH_VIEWS),
    "planned_tenders": dict(_ORDER_RICH_VIEWS),
    "totals": dict(_ORDER_RICH_VIEWS),
    "payments_coverage": {**_ORDER_RICH_VIEWS, "related_transactions": 50, "payment_detail": 45, "printable_invoice": 35},
}

_PAYMENT_BASE_VIEWS: dict[str, int] = {
    "payment_detail": 50,
    "related_transactions": 45,
    "printable_invoice": 40,
    "receipt_manual": 35,
    "order_details": 30,
    "order_history": 15,
}

PAYMENT_SECTION_VIEW_PRECEDENCE: dict[str, dict[str, int]] = {
    "status": dict(_PAYMENT_BASE_VIEWS),
    "amount": dict(_PAYMENT_BASE_VIEWS),
    "date": dict(_PAYMENT_BASE_VIEWS),
    "tender": dict(_PAYMENT_BASE_VIEWS),
    "extensions": dict(_PAYMENT_BASE_VIEWS),
    "links": {**_PAYMENT_BASE_VIEWS, "printable_invoice": 50, "payment_detail": 45, "related_transactions": 40, "order_details": 35, "receipt_manual": 30},
}

_COVERAGE_RANK: dict[CoverageState, int] = {"unknown": 0, "partial": 1, "complete": 2}
_KIND_PREFIX: dict[EntityKind, str] = {"order": "o", "charge": "c", "refund": "r"}

_FreshnessKey = tuple[tuple[int, int, int, int, int, int, Decimal], str, str, str]
_OrderSlotChannel = Literal["snapshot", "summary", "correction"]
_PaymentSlotChannel = Literal["snapshot", "summary", "correction", "link_correction"]


# ---------------------------------------------------------------------------
# Public result & review models
# ---------------------------------------------------------------------------


class _StrictResultModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class NormalizedChange(_StrictResultModel):
    record: PendingRecord
    observation_id: str
    replay_id: str
    reconsidered_order_ids: tuple[str, ...] = ()
    reconsidered_charge_ids: tuple[str, ...] = ()

    def with_seq(self, seq: int) -> PublicRecord:
        return self.record.with_seq(seq)


class UnresolvedObservation(_StrictResultModel):
    observation_id: str
    replay_id: str
    source: str
    store_id: str
    view: str
    scope: str
    observed_at: str
    parser_version: str
    entity_kind: EntityKind
    section: str
    reason: Literal["ambiguous_continuity", "ambiguous_line_continuity"]
    candidate_entity_ids: tuple[str, ...]


class UnresolvedReference(_StrictResultModel):
    source: str
    store_id: str
    from_kind: Literal["charge", "refund"]
    from_id: str
    link_type: Literal["order", "line", "delivery_group", "charge"]
    target_order_id: str | None = None
    target_line_id: str | None = None
    target_delivery_group_id: str | None = None
    target_charge_id: str | None = None
    state: Literal["confirmed", "candidate"]


class CandidateLinkReview(_StrictResultModel):
    source: str
    store_id: str
    from_kind: Literal["charge", "refund"]
    from_id: str
    link_section: Literal["orders", "lines", "delivery_groups", "charges"]
    target_id: str
    basis: str


class ReviewFlag(_StrictResultModel):
    source: str
    store_id: str
    scope: str
    section: str
    reason: str
    observation_id: str
    candidate_entity_ids: tuple[str, ...] = ()


class StreamReviewSummary(_StrictResultModel):
    source: str
    store_id: str
    order_coverage: dict[str, OrderCoverage]
    unresolved_observations: tuple[UnresolvedObservation, ...]
    unresolved_references: tuple[UnresolvedReference, ...]
    candidate_links: tuple[CandidateLinkReview, ...]
    review_flags: tuple[ReviewFlag, ...]

    @property
    def needs_review(self) -> bool:
        return bool(
            self.unresolved_observations
            or self.unresolved_references
            or self.candidate_links
            or self.review_flags
        )


class NormalizationOutcome(_StrictResultModel):
    observation_id: str
    replay_id: str
    source: str
    store_id: str
    effect: Literal["emit", "noop", "unresolved"]
    changes: tuple[NormalizedChange, ...] = ()
    unresolved: tuple[UnresolvedObservation, ...] = ()
    review_flags: tuple[ReviewFlag, ...] = ()
    sanitized_observation: ManualObservation


class BatchNormalizationOutcome(_StrictResultModel):
    outcomes: tuple[NormalizationOutcome, ...]
    changes: tuple[NormalizedChange, ...]
    unresolved: tuple[UnresolvedObservation, ...]
    review_flags: tuple[ReviewFlag, ...]


class SequencedBatch(_StrictResultModel):
    source: str
    store_id: str
    records: tuple[PublicRecord, ...]
    jsonl_bytes: bytes
    stream_info: StreamInfoRecord


# ---------------------------------------------------------------------------
# Internal slot state (no observation history kept for derivation)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _OrderSlot:
    freshness_key: _FreshnessKey
    observed_at: str
    event_date: str | None
    view: str
    scope: str
    channel: _OrderSlotChannel
    completeness: CoverageState
    parser_version: str
    replay_id: str
    source_id: str | None
    payload: ObservedOrderInput
    resolved_line_inputs: tuple[tuple[str, ObservedOrderLineInput], ...] | None


@dataclass(frozen=True)
class _PaymentSlot:
    freshness_key: _FreshnessKey
    observed_at: str
    event_date: str | None
    view: str
    scope: str
    channel: _PaymentSlotChannel
    completeness: CoverageState
    parser_version: str
    replay_id: str
    source_id: str | None
    status: TransactionStatus | None
    date: str | None
    amount_obj: Any
    tender: TenderHint | None
    links_in: ObservedTransactionLinksInput | None
    extensions: AllowedExtensions | None
    update_view: bool
    fields_set: frozenset[str]
    link_fields_set: frozenset[str]


@dataclass(frozen=True)
class _LifecycleSlot:
    freshness_key: _FreshnessKey
    observed_at: str
    action: Literal["retract", "restore"]
    source_id: str | None
    source_id_explicit: bool
    order_slot: _OrderSlot | None = None
    payment_slot: _PaymentSlot | None = None


@dataclass
class _StreamState:
    source: str
    store_id: str
    order_slots: dict[tuple[str, _OrderSlotChannel, str, str], _OrderSlot] = field(default_factory=dict)
    payment_slots: dict[tuple[Literal["charge", "refund"], str, _PaymentSlotChannel, str, str], _PaymentSlot] = field(default_factory=dict)
    retraction_slots: dict[tuple[EntityKind, str], _LifecycleSlot] = field(default_factory=dict)
    restoration_slots: dict[tuple[EntityKind, str], _LifecycleSlot] = field(default_factory=dict)
    source_id_to_local: dict[tuple[EntityKind, str], str] = field(default_factory=dict)
    local_to_source_id: dict[tuple[EntityKind, str], str] = field(default_factory=dict)
    provisional_order_refs: set[str] = field(default_factory=set)
    referenced_local_ids: dict[EntityKind, set[str]] = field(default_factory=lambda: {"order": set(), "charge": set(), "refund": set()})
    referenced_line_ids: dict[str, set[str]] = field(default_factory=dict)
    capture_row_index: dict[tuple[str, EntityKind, str, int], str] = field(default_factory=dict)
    capture_source_entity: dict[tuple[str, EntityKind, str, str], str] = field(default_factory=dict)
    local_id_counters: dict[EntityKind, int] = field(default_factory=lambda: {"order": 0, "charge": 0, "refund": 0})
    line_source_id_map: dict[str, dict[str, str]] = field(default_factory=dict)
    line_id_to_source_id: dict[str, dict[str, str]] = field(default_factory=dict)
    line_capture_map: dict[str, dict[tuple[str, int], str]] = field(default_factory=dict)
    line_replay_ids: dict[str, set[str]] = field(default_factory=dict)
    line_counters: dict[str, int] = field(default_factory=dict)
    last_emitted: dict[tuple[EntityKind, str], PendingRecord] = field(default_factory=dict)
    entity_revs: dict[tuple[EntityKind, str], int] = field(default_factory=dict)
    sanitized_observations: list[ManualObservation] = field(default_factory=list)
    unresolved_observations: list[UnresolvedObservation] = field(default_factory=list)
    review_flags: list[ReviewFlag] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Pure deterministic helpers
# ---------------------------------------------------------------------------


def _canonical_json_value(value: Any) -> str:
    if hasattr(value, "to_public_dict"):
        obj = value.to_public_dict()
    elif isinstance(value, BaseModel):
        obj = value.model_dump(mode="json")
    elif isinstance(value, tuple):
        obj = [
            x.to_public_dict() if hasattr(x, "to_public_dict") else (x.model_dump(mode="json") if isinstance(x, BaseModel) else x)
            for x in value
        ]
    else:
        obj = value
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _freshness_key(obs: ManualObservation, payload: Any) -> _FreshnessKey:
    return (utc_datetime_sort_key(obs.observed_at), obs.parser_version, obs.replay_id, _canonical_json_value(payload))


def _put_slot(slots: dict[Any, Any], key: Any, incoming: Any) -> bool:
    existing = slots.get(key)
    if existing is None or incoming.freshness_key > existing.freshness_key:
        slots[key] = incoming
        return True
    return False


def _order_view_rank(section: str, view: str, channel: _OrderSlotChannel) -> int:
    base = ORDER_SECTION_VIEW_PRECEDENCE.get(section, {}).get(view, 25 if channel != "summary" else 15)
    return base - (5 if channel == "summary" else 0)


def _payment_view_rank(section: str, view: str, channel: _PaymentSlotChannel) -> int:
    base = PAYMENT_SECTION_VIEW_PRECEDENCE.get(section, {}).get(view, 30 if channel != "summary" else 15)
    return base - (5 if channel == "summary" else 0)


def _make_coverage(state: CoverageState, *, scope: str, view: str, observed_at: str) -> CoverageEntry:
    return CoverageEntry(state="unknown") if state == "unknown" else CoverageEntry(state=state, scope=scope, view=view, observed_at=observed_at)


def _slot_sec_cov(slot: _OrderSlot, section: str, value: Any, explicit_cov: CoverageState | None) -> CoverageEntry:
    if value is None:
        return CoverageEntry(state="unknown")
    if explicit_cov is not None:
        state = explicit_cov
    elif section == "planned_tenders" and any(pt.amount is None for pt in value):
        state = "partial"
    else:
        state = "partial" if slot.completeness == "unknown" else slot.completeness
    return _make_coverage(state, scope=slot.scope, view=slot.view, observed_at=slot.observed_at)


def _strip_observed_at_for_fingerprint(record: PendingRecord) -> str:
    raw = record.with_seq(1).to_public_dict()
    for k in ("seq", "rev", "observed_at"):
        raw.pop(k, None)
    if raw.get("retracted") is False:
        raw.pop("retracted", None)
    if isinstance(raw.get("data"), dict) and isinstance(raw["data"].get("coverage"), dict):
        cov = copy.deepcopy(raw["data"]["coverage"])
        for entry in cov.values():
            if isinstance(entry, dict):
                entry.pop("observed_at", None)
        raw["data"] = {**raw["data"], "coverage": cov}
    return json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _extract_links_ids(record: PendingRecord | None) -> tuple[str | None, frozenset[str], frozenset[str]]:
    if record is None or record.retracted is True or not isinstance(record.data, (ChargeData, RefundData)):
        return None, frozenset(), frozenset()
    links = record.data.links
    canon = json.dumps(links.to_public_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    charges = links.linked_charge_ids() if isinstance(links, RefundLinks) else frozenset()
    return canon, links.linked_order_ids(), charges


# ---------------------------------------------------------------------------
# Identity & reservation helpers
# ---------------------------------------------------------------------------


def _entity_has_slots(stream: _StreamState, kind: EntityKind, local_id: str) -> bool:
    if (kind, local_id) in stream.retraction_slots or (kind, local_id) in stream.restoration_slots:
        return True
    if kind == "order":
        return any(k[0] == local_id for k in stream.order_slots)
    return any(k[0] == kind and k[1] == local_id for k in stream.payment_slots)


def _bind_source_id(stream: _StreamState, kind: EntityKind, local_id: str, source_id: str, *, provisional: bool = False) -> None:
    stream.source_id_to_local[(kind, source_id)] = local_id
    stream.local_to_source_id[(kind, local_id)] = source_id
    if kind == "order":
        (stream.provisional_order_refs.add if provisional else stream.provisional_order_refs.discard)(local_id)


def _unbind_source_id(stream: _StreamState, kind: EntityKind, local_id: str, old_source_id: str | None) -> None:
    if old_source_id is not None and stream.source_id_to_local.get((kind, old_source_id)) == local_id:
        del stream.source_id_to_local[(kind, old_source_id)]
    if old_source_id is not None and stream.local_to_source_id.get((kind, local_id)) == old_source_id:
        del stream.local_to_source_id[(kind, local_id)]


def _mint_local_id(stream: _StreamState, kind: EntityKind, *, extra_reserved: set[str] | frozenset[str] = frozenset()) -> str:
    prefix = _KIND_PREFIX[kind]
    used = (
        set(extra_reserved)
        | set(stream.referenced_local_ids[kind])
        | {lid for (k, _), lid in stream.source_id_to_local.items() if k == kind}
        | {lid for (k, lid) in stream.local_to_source_id if k == kind}
        | {lid for (k, lid) in stream.retraction_slots if k == kind}
        | {lid for (k, lid) in stream.restoration_slots if k == kind}
        | ({k[0] for k in stream.order_slots} if kind == "order" else {k[1] for k in stream.payment_slots if k[0] == kind})
    )
    while True:
        stream.local_id_counters[kind] += 1
        candidate = f"{prefix}{stream.local_id_counters[kind]}"
        if candidate not in used:
            return candidate


def _mint_line_id(stream: _StreamState, order_id: str, used_ids: set[str]) -> str:
    counter = stream.line_counters.get(order_id, 0)
    while True:
        counter += 1
        candidate = f"l{counter}"
        if candidate not in used_ids:
            stream.line_counters[order_id] = counter
            used_ids.add(candidate)
            return candidate


def _record_links_referenced_ids(stream: _StreamState, links_in: ObservedTransactionLinksInput | None) -> None:
    if links_in is None:
        return
    for olnk in links_in.orders or ():
        if olnk.order_id is not None:
            stream.referenced_local_ids["order"].add(olnk.order_id)
            if olnk.order_source_id is not None:
                by_src = stream.source_id_to_local.get(("order", olnk.order_source_id))
                if by_src is not None and by_src != olnk.order_id and by_src not in stream.provisional_order_refs:
                    raise single_issue_error("ambiguous_entity_identity")
                cur_src = stream.local_to_source_id.get(("order", olnk.order_id))
                if cur_src is not None and cur_src != olnk.order_source_id:
                    raise single_issue_error("ambiguous_entity_identity")
                _bind_source_id(stream, "order", olnk.order_id, olnk.order_source_id, provisional=False)
        elif olnk.order_source_id is not None and ("order", olnk.order_source_id) not in stream.source_id_to_local:
            prov_id = _mint_local_id(stream, "order")
            _bind_source_id(stream, "order", prov_id, olnk.order_source_id, provisional=True)
            stream.referenced_local_ids["order"].add(prov_id)
    for llnk in links_in.lines or ():
        stream.referenced_local_ids["order"].add(llnk.order_id)
        stream.referenced_line_ids.setdefault(llnk.order_id, set()).add(llnk.line_id)
    for dlnk in links_in.delivery_groups or ():
        stream.referenced_local_ids["order"].add(dlnk.order_id)
    for clnk in links_in.charges or ():
        stream.referenced_local_ids["charge"].add(clnk.charge_id)


def _resolve_order_id_for_ingest(
    stream: _StreamState,
    *,
    local_id: str | None,
    source_id: str | None,
    extra_reserved: set[str] | frozenset[str] = frozenset(),
    provisional_if_minted: bool = False,
) -> tuple[str, set[tuple[Literal["charge", "refund"], str]]]:
    recheck_payments: set[tuple[Literal["charge", "refund"], str]] = set()
    by_src = stream.source_id_to_local.get(("order", source_id)) if source_id is not None else None

    if local_id is not None and source_id is not None:
        cur_src = stream.local_to_source_id.get(("order", local_id))
        if cur_src is not None and cur_src != source_id:
            raise single_issue_error("ambiguous_entity_identity")
        if by_src is not None and by_src != local_id:
            if by_src in stream.provisional_order_refs and ("order", by_src) not in stream.last_emitted:
                _unbind_source_id(stream, "order", by_src, source_id)
                stream.provisional_order_refs.discard(by_src)
                stream.referenced_local_ids["order"].discard(by_src)
                # Re-key any unemitted summary slots held under the provisional ID.
                for sk in [k for k in stream.order_slots if k[0] == by_src]:
                    stream.order_slots[(local_id, sk[1], sk[2], sk[3])] = stream.order_slots.pop(sk)
                _bind_source_id(stream, "order", local_id, source_id, provisional=False)
                for (p_kind, p_id, _, _, _), pslot in stream.payment_slots.items():
                    if pslot.links_in and pslot.links_in.orders and any(lnk.order_source_id == source_id for lnk in pslot.links_in.orders):
                        recheck_payments.add((p_kind, p_id))
                return local_id, recheck_payments
            raise single_issue_error("ambiguous_entity_identity")
        _bind_source_id(stream, "order", local_id, source_id, provisional=False)
        return local_id, recheck_payments

    if source_id is not None:
        if by_src is not None:
            if not provisional_if_minted:
                stream.provisional_order_refs.discard(by_src)
            return by_src, recheck_payments
        minted = _mint_local_id(stream, "order", extra_reserved=extra_reserved)
        _bind_source_id(stream, "order", minted, source_id, provisional=provisional_if_minted)
        return minted, recheck_payments

    assert local_id is not None
    if stream.local_to_source_id.get(("order", local_id)) is not None and not _entity_has_slots(stream, "order", local_id):
        raise single_issue_error("ambiguous_entity_identity")
    return local_id, recheck_payments


def _resolve_order_link_at_derive(stream: _StreamState, link_in: OrderLinkInput) -> OrderLink:
    order_id = link_in.order_id if link_in.order_id is not None else stream.source_id_to_local[("order", link_in.order_source_id or "")]
    kwargs: dict[str, Any] = {"order_id": order_id, "state": link_in.state, "basis": link_in.basis}
    if "amount" in link_in.model_fields_set:
        kwargs["amount"] = link_in.amount
    return OrderLink(**kwargs)


# ---------------------------------------------------------------------------
# Pure slot derivation functions (Rules 3, 4, 5)
# ---------------------------------------------------------------------------


def _build_order_line(line_id: str, **vals: Any) -> OrderLine:
    val_err: NormalizationError | None = None
    try:
        return OrderLine(id=line_id, **vals)
    except ValidationError as exc:
        val_err = NormalizationError(redact_pydantic_error(exc))
    raise val_err


def _merge_line_from_slots(
    slots_asc: list[_OrderSlot],
    *,
    line_id: str,
    corr_line: ObservedOrderLineInput | None = None,
    corr_ts: Any = None,
) -> OrderLine:
    vals: dict[str, Any] = {k: None for k in ("title", "quantity", "cancelled_quantity", "unit_price", "extended_price", "product_ids")}
    for slot in slots_asc:
        for lid, ln in slot.resolved_line_inputs or ():
            if lid == line_id:
                for fname in vals:
                    if fname in ln.model_fields_set and getattr(ln, fname) is not None:
                        vals[fname] = getattr(ln, fname)
    if corr_line is not None:
        for fname in vals:
            if fname not in corr_line.model_fields_set:
                continue
            has_newer = any(
                (corr_ts is None or utc_datetime_sort_key(s.observed_at) > corr_ts)
                and any(lid == line_id and fname in ln.model_fields_set and getattr(ln, fname) is not None for lid, ln in (s.resolved_line_inputs or ()))
                for s in slots_asc
            )
            if not has_newer:
                vals[fname] = getattr(corr_line, fname)
    return _build_order_line(line_id, **vals)


def _derive_order_scalar(slots: list[_OrderSlot], field_name: str, *, by_time_first: bool = False) -> Any:
    corrs = [s for s in slots if s.channel == "correction" and field_name in s.payload.model_fields_set]
    latest_c = max(corrs, key=lambda s: s.freshness_key) if corrs else None
    c_ts = utc_datetime_sort_key(latest_c.observed_at) if latest_c is not None else None
    cands: list[tuple[Any, _OrderSlot]] = []
    for s in slots:
        if s.channel == "correction" or (c_ts is not None and utc_datetime_sort_key(s.observed_at) <= c_ts):
            continue
        val = getattr(s.payload, field_name) if field_name in s.payload.model_fields_set else (s.event_date if field_name == "placed" else None)
        if val is not None:
            cands.append((val, s))
    if not cands:
        return getattr(latest_c.payload, field_name) if latest_c is not None else None
    return max(
        cands,
        key=lambda item: (
            (utc_datetime_sort_key(item[1].observed_at), _order_view_rank(field_name, item[1].view, item[1].channel), _COVERAGE_RANK[item[1].completeness], item[1].freshness_key)
            if by_time_first
            else (_order_view_rank(field_name, item[1].view, item[1].channel), _COVERAGE_RANK[item[1].completeness], item[1].freshness_key)
        ),
    )[0]


def _derive_order_lines(slots: list[_OrderSlot]) -> tuple[tuple[OrderLine, ...] | None, CoverageEntry, _OrderSlot | None]:
    corrs = [s for s in slots if s.channel == "correction" and "lines" in s.payload.model_fields_set]
    latest_c = max(corrs, key=lambda s: s.freshness_key) if corrs else None
    c_ts = utc_datetime_sort_key(latest_c.observed_at) if latest_c is not None else None
    ord_slots = [s for s in slots if s.channel != "correction" and s.resolved_line_inputs is not None and (c_ts is None or utc_datetime_sort_key(s.observed_at) > c_ts)]

    if latest_c is not None and not ord_slots:
        if latest_c.resolved_line_inputs is None:
            return None, CoverageEntry(state="unknown"), latest_c
        all_ord_asc = sorted(
            [s for s in slots if s.channel != "correction" and s.resolved_line_inputs is not None],
            key=lambda s: (_order_view_rank("lines", s.view, s.channel), s.freshness_key),
        )
        derived = tuple(_merge_line_from_slots(all_ord_asc, line_id=lid, corr_line=ln, corr_ts=c_ts) for lid, ln in latest_c.resolved_line_inputs)
        return derived, _slot_sec_cov(latest_c, "lines", derived, latest_c.payload.lines_coverage), latest_c

    if not ord_slots:
        return None, CoverageEntry(state="unknown"), None

    completes = [
        (s, cov)
        for s in ord_slots
        if (cov := _slot_sec_cov(s, "lines", s.resolved_line_inputs, s.payload.lines_coverage)).state == "complete"
    ]
    if completes:
        win, win_cov = max(completes, key=lambda pair: (_order_view_rank("lines", pair[0].view, pair[0].channel), pair[0].freshness_key))
        derived = tuple(
            _build_order_line(
                lid,
                title=ln.title,
                quantity=ln.quantity,
                cancelled_quantity=ln.cancelled_quantity,
                unit_price=ln.unit_price,
                extended_price=ln.extended_price,
                product_ids=ln.product_ids,
            )
            for lid, ln in (win.resolved_line_inputs or ())
        )
        return derived, win_cov, win

    partial_asc = sorted(ord_slots, key=lambda s: (_order_view_rank("lines", s.view, s.channel), s.freshness_key))
    ordered_lids = (
        [lid for lid, _ in (partial_asc[0].resolved_line_inputs or ())]
        if len(partial_asc) == 1
        else sorted({lid for s in partial_asc for lid, _ in (s.resolved_line_inputs or ())})
    )
    derived = tuple(_merge_line_from_slots(partial_asc, line_id=lid) for lid in ordered_lids)
    win_cov_s = max(partial_asc, key=lambda s: (utc_datetime_sort_key(s.observed_at), _order_view_rank("lines", s.view, s.channel), s.freshness_key))
    return derived, _make_coverage("partial", scope=win_cov_s.scope, view=win_cov_s.view, observed_at=win_cov_s.observed_at), (partial_asc[0] if len(partial_asc) == 1 else None)


def _derive_order_section(
    slots: list[_OrderSlot],
    attr: Literal["delivery_groups", "adjustments", "planned_tenders", "totals"],
    *,
    always_in_cov: bool,
) -> tuple[Any, CoverageEntry, bool, _OrderSlot | None]:
    cov_field = f"{attr}_coverage"
    include_cov = always_in_cov or any(cov_field in s.payload.model_fields_set for s in slots)
    corrs = [s for s in slots if s.channel == "correction" and attr in s.payload.model_fields_set]
    latest_c = max(corrs, key=lambda s: s.freshness_key) if corrs else None
    c_ts = utc_datetime_sort_key(latest_c.observed_at) if latest_c is not None else None
    ord_slots = [s for s in slots if s.channel != "correction" and getattr(s.payload, attr) is not None and (c_ts is None or utc_datetime_sort_key(s.observed_at) > c_ts)]

    if latest_c is not None and not ord_slots:
        val = getattr(latest_c.payload, attr)
        return val, _slot_sec_cov(latest_c, attr, val, getattr(latest_c.payload, cov_field)), include_cov, latest_c
    if not ord_slots:
        return None, CoverageEntry(state="unknown"), include_cov, None

    completes = [
        (s, cov)
        for s in ord_slots
        if (cov := _slot_sec_cov(s, attr, getattr(s.payload, attr), getattr(s.payload, cov_field))).state == "complete"
    ]
    if completes:
        win, win_cov = max(completes, key=lambda pair: (_order_view_rank(attr, pair[0].view, pair[0].channel), pair[0].freshness_key))
        return getattr(win.payload, attr), win_cov, include_cov, win

    partial_asc = sorted(ord_slots, key=lambda s: (_order_view_rank(attr, s.view, s.channel), s.freshness_key))
    if len(partial_asc) == 1:
        only = partial_asc[0]
        val = getattr(only.payload, attr)
        return val, _slot_sec_cov(only, attr, val, getattr(only.payload, cov_field)), include_cov, only

    if attr == "delivery_groups":
        by_dg: dict[str, DeliveryGroup] = {}
        for s in partial_asc:
            for g in s.payload.delivery_groups or ():
                cur = by_dg.get(g.id)
                by_dg[g.id] = g if cur is None else DeliveryGroup(id=g.id, status=g.status, lines=g.lines if g.lines is not None else cur.lines)
        merged: Any = tuple(by_dg[k] for k in sorted(by_dg))
    elif attr == "planned_tenders":
        by_pt: dict[str, PlannedTender] = {}
        for s in partial_asc:
            for pt in s.payload.planned_tenders or ():
                cur = by_pt.get(pt.id)
                by_pt[pt.id] = (
                    pt
                    if (cur is None or cur.type != pt.type)
                    else PlannedTender(
                        id=pt.id,
                        type=pt.type,
                        amount=pt.amount if pt.amount is not None else cur.amount,
                        network=pt.network if pt.network is not None else cur.network,
                        last4=pt.last4 if pt.last4 is not None else cur.last4,
                    )
                )
        merged = tuple(by_pt[k] for k in sorted(by_pt))
    elif attr == "adjustments":
        max_c: dict[str, int] = {}
        sample: dict[str, OrderAdjustment] = {}
        for s in partial_asc:
            sc: dict[str, int] = {}
            for a in s.payload.adjustments or ():
                k = _canonical_json_value(a)
                sc[k] = sc.get(k, 0) + 1
                sample[k] = a
            for k, n in sc.items():
                max_c[k] = max(max_c.get(k, 0), n)
        merged = tuple(a for k in sorted(sample) for a in ([sample[k]] * max_c[k]))
    else:
        groups: dict[tuple[str, str, str | None, str, str], list[OrderTotal]] = {}
        for s in partial_asc:
            sg: dict[tuple[str, str, str | None, str, str], list[OrderTotal]] = {}
            for t in s.payload.totals or ():
                sg.setdefault((t.label, t.scope, t.delivery_group_id, t.basis, t.value.currency), []).append(t)
            for gk, tlist in sg.items():
                cur = groups.get(gk)
                if cur is None or len(tlist) >= len(cur):
                    groups[gk] = list(tlist)
                else:
                    cc: dict[str, int] = {}
                    ci: dict[str, int] = {}
                    samp: dict[str, OrderTotal] = {}
                    for t in cur:
                        tk = _canonical_json_value(t)
                        cc[tk] = cc.get(tk, 0) + 1
                        samp[tk] = t
                    for t in tlist:
                        tk = _canonical_json_value(t)
                        ci[tk] = ci.get(tk, 0) + 1
                        samp[tk] = t
                    groups[gk] = [t for tk in sorted(samp) for t in ([samp[tk]] * max(cc.get(tk, 0), ci.get(tk, 0)))]
        merged = tuple(sorted((t for tl in groups.values() for t in tl), key=_canonical_json_value))

    win_cov_s = max(partial_asc, key=lambda s: (utc_datetime_sort_key(s.observed_at), _order_view_rank(attr, s.view, s.channel), s.freshness_key))
    return merged, _make_coverage("partial", scope=win_cov_s.scope, view=win_cov_s.view, observed_at=win_cov_s.observed_at), include_cov, None


def _prune_cross_slot_order_refs(
    stream: _StreamState,
    local_id: str,
    obs_id: str,
    lines: tuple[OrderLine, ...] | None,
    lines_src: _OrderSlot | None,
    dgs: tuple[DeliveryGroup, ...] | None,
    dg_src: _OrderSlot | None,
    adjs: tuple[OrderAdjustment, ...] | None,
    adj_src: _OrderSlot | None,
    pts: tuple[PlannedTender, ...] | None,
    pt_src: _OrderSlot | None,
    tots: tuple[OrderTotal, ...] | None,
    tot_src: _OrderSlot | None,
) -> tuple[tuple[DeliveryGroup, ...] | None, tuple[OrderAdjustment, ...] | None, tuple[OrderTotal, ...] | None, list[ReviewFlag]]:
    flags: list[ReviewFlag] = []
    line_ids = {ln.id for ln in (lines or ())}
    if dgs is not None and (dg_src is None or dg_src is not lines_src):
        pruned_dg: list[DeliveryGroup] = []
        changed = False
        for g in dgs:
            if g.lines is None:
                pruned_dg.append(g)
                continue
            kept = tuple(r for r in g.lines if r.line_id in line_ids)
            changed |= len(kept) != len(g.lines)
            pruned_dg.append(DeliveryGroup(id=g.id, status=g.status, lines=kept))
        if changed:
            dgs = tuple(pruned_dg)
            flags.append(ReviewFlag(source=stream.source, store_id=stream.store_id, scope=local_id, section="delivery_groups", reason="pruned_dependent_references", observation_id=obs_id, candidate_entity_ids=(local_id,)))

    dg_ids = {g.id for g in (dgs or ())}
    if adjs is not None:
        orig_len = len(adjs)
        if adj_src is None or adj_src is not lines_src:
            adjs = tuple(a for a in adjs if a.line_id is None or a.line_id in line_ids)
        if adj_src is None or adj_src is not dg_src:
            adjs = tuple(a for a in adjs if a.delivery_group_id is None or a.delivery_group_id in dg_ids)
        if len(adjs) != orig_len:
            flags.append(ReviewFlag(source=stream.source, store_id=stream.store_id, scope=local_id, section="adjustments", reason="pruned_dependent_references", observation_id=obs_id, candidate_entity_ids=(local_id,)))

    pt_ids = {pt.id for pt in (pts or ())}
    if tots is not None:
        changed_t = False
        if tot_src is None or tot_src is not dg_src:
            kept_t = tuple(t for t in tots if t.scope != "delivery_group" or t.delivery_group_id in dg_ids)
            changed_t |= len(kept_t) != len(tots)
            tots = kept_t
        if tot_src is None or tot_src is not pt_src:
            rebuilt: list[OrderTotal] = []
            for t in tots:
                if t.applied_tender_ids is None:
                    rebuilt.append(t)
                    continue
                kept_tids = tuple(tid for tid in t.applied_tender_ids if tid in pt_ids)
                if len(kept_tids) != len(t.applied_tender_ids):
                    changed_t = True
                    rebuilt.append(OrderTotal(label=t.label, value=t.value, scope=t.scope, basis=t.basis, delivery_group_id=t.delivery_group_id, applied_tender_ids=kept_tids or None))
                else:
                    rebuilt.append(t)
            tots = tuple(rebuilt)
        if changed_t:
            flags.append(ReviewFlag(source=stream.source, store_id=stream.store_id, scope=local_id, section="totals", reason="pruned_dependent_references", observation_id=obs_id, candidate_entity_ids=(local_id,)))
    return dgs, adjs, tots, flags


def _derive_order(stream: _StreamState, local_id: str, *, obs_id_for_flags: str = "") -> tuple[PendingRecord | None, list[ReviewFlag]]:
    retraction = stream.retraction_slots.get(("order", local_id))
    restoration = stream.restoration_slots.get(("order", local_id))

    if retraction is not None and (restoration is None or retraction.freshness_key > restoration.freshness_key):
        return PendingRecord(source=stream.source, store_id=stream.store_id, kind="order", id=local_id, rev=1, source_id=stream.local_to_source_id.get(("order", local_id)), observed_at=retraction.observed_at, retracted=True, data=None, extensions=None), []

    is_restored = restoration is not None and (retraction is None or restoration.freshness_key > retraction.freshness_key)
    min_ts = utc_datetime_sort_key(restoration.observed_at) if is_restored and restoration is not None else None
    slots = [s for (oid, _, _, _), s in stream.order_slots.items() if oid == local_id and (min_ts is None or utc_datetime_sort_key(s.observed_at) >= min_ts)]
    if is_restored and restoration is not None and restoration.order_slot is not None:
        slots = [restoration.order_slot, *slots]
    if not slots:
        return None, []

    status = _derive_order_scalar(slots, "status", by_time_first=True)
    currency = _derive_order_scalar(slots, "currency")
    if status is None or currency is None:
        return None, []

    lines, lines_cov, lines_src = _derive_order_lines(slots)
    dgs, dg_cov, dg_in, dg_src = _derive_order_section(slots, "delivery_groups", always_in_cov=False)
    adjs, adj_cov, adj_in, adj_src = _derive_order_section(slots, "adjustments", always_in_cov=False)
    pts, pt_cov, _, pt_src = _derive_order_section(slots, "planned_tenders", always_in_cov=True)
    tots, tot_cov, tot_in, tot_src = _derive_order_section(slots, "totals", always_in_cov=False)
    dgs, adjs, tots, flags = _prune_cross_slot_order_refs(stream, local_id, obs_id_for_flags, lines, lines_src, dgs, dg_src, adjs, adj_src, pts, pt_src, tots, tot_src)

    pc_slots = [s for s in slots if s.payload.payments_coverage is not None]
    if pc_slots:
        win_pc = max(pc_slots, key=lambda s: (_COVERAGE_RANK[s.payload.payments_coverage or "unknown"], _order_view_rank("payments_coverage", s.view, s.channel), s.freshness_key))
        payments_cov = _make_coverage(win_pc.payload.payments_coverage or "unknown", scope=win_pc.scope, view=win_pc.view, observed_at=win_pc.observed_at)
    else:
        payments_cov = CoverageEntry(state="unknown")

    latest = max(slots, key=lambda s: s.freshness_key)
    explicit_ret = False if (is_restored and retraction is not None) else None
    val_err: NormalizationError | None = None
    try:
        data = OrderData(
            placed=_derive_order_scalar(slots, "placed"),
            status=status,
            currency=currency,
            lines=lines,
            delivery_groups=dgs,
            adjustments=adjs,
            planned_tenders=pts,
            totals=tots,
            coverage=OrderCoverage(
                lines=lines_cov,
                payments=payments_cov,
                planned_tenders=pt_cov,
                delivery_groups=dg_cov if dg_in else None,
                adjustments=adj_cov if adj_in else None,
                totals=tot_cov if tot_in else None,
            ),
            merchant=_derive_order_scalar(slots, "merchant"),
        )
        return PendingRecord(
            source=stream.source,
            store_id=stream.store_id,
            kind="order",
            id=local_id,
            rev=1,
            source_id=stream.local_to_source_id.get(("order", local_id)),
            observed_at=latest.observed_at,
            retracted=explicit_ret,
            data=data,
            extensions=_derive_order_scalar(slots, "extensions"),
        ), flags
    except ValidationError as exc:
        val_err = NormalizationError(redact_pydantic_error(exc))
    raise val_err


def _merge_link_tuples(tuples_asc: list[tuple[Any, ...]], *, key_fn: Any) -> tuple[Any, ...]:
    by_key: dict[Any, Any] = {}
    for entries in tuples_asc:
        for inc in entries:
            k = key_fn(inc)
            cur = by_key.get(k)
            if cur is None:
                by_key[k] = inc
                continue
            if cur.state == "confirmed" and inc.state == "candidate":
                continue
            promote = cur.state == "candidate" and inc.state == "confirmed"
            merged_state = "confirmed" if (cur.state == "confirmed" or inc.state == "confirmed") else "candidate"
            has_amt = ("amount" in inc.model_fields_set or inc.amount is not None) if promote else (
                "amount" in cur.model_fields_set or "amount" in inc.model_fields_set or cur.amount is not None or inc.amount is not None
            )
            merged_amt = inc.amount if promote else (inc.amount if inc.amount is not None else cur.amount)
            kwargs: dict[str, Any] = {"state": merged_state, "basis": inc.basis}
            if has_amt:
                kwargs["amount"] = merged_amt
            if isinstance(cur, OrderLink):
                by_key[k] = OrderLink(order_id=cur.order_id, **kwargs)
            elif isinstance(cur, LineLink):
                if promote:
                    if "quantity" in inc.model_fields_set or inc.quantity is not None:
                        kwargs["quantity"] = inc.quantity
                elif "quantity" in cur.model_fields_set or "quantity" in inc.model_fields_set or cur.quantity is not None or inc.quantity is not None:
                    kwargs["quantity"] = inc.quantity if inc.quantity is not None else cur.quantity
                by_key[k] = LineLink(order_id=cur.order_id, line_id=cur.line_id, **kwargs)
            elif isinstance(cur, DeliveryGroupLink):
                by_key[k] = DeliveryGroupLink(order_id=cur.order_id, delivery_group_id=cur.delivery_group_id, **kwargs)
            elif isinstance(cur, ChargeLink):
                by_key[k] = ChargeLink(charge_id=cur.charge_id, **kwargs)
    return tuple(by_key[k] for k in sorted(by_key))


def _derive_payment_links(
    stream: _StreamState,
    slots: list[_PaymentSlot],
    sec: Literal["orders", "lines", "delivery_groups", "charges"],
    key_fn: Any,
) -> tuple[Any, ...] | None:
    corrs = [s for s in slots if s.channel in ("link_correction", "correction") and sec in s.link_fields_set]
    latest_c = max(corrs, key=lambda s: s.freshness_key) if corrs else None
    c_ts = utc_datetime_sort_key(latest_c.observed_at) if latest_c is not None else None

    def _extract(s: _PaymentSlot) -> tuple[Any, ...] | None:
        raw = getattr(s.links_in, sec) if s.links_in is not None else None
        if raw is None:
            return None
        return tuple(_resolve_order_link_at_derive(stream, lnk) for lnk in raw) if sec == "orders" else raw

    ord_slots = [
        s
        for s in slots
        if s.channel in ("snapshot", "summary")
        and sec in s.link_fields_set
        and s.links_in is not None
        and getattr(s.links_in, sec) is not None
        and (c_ts is None or utc_datetime_sort_key(s.observed_at) > c_ts)
    ]
    if latest_c is not None and not ord_slots:
        return _extract(latest_c)
    if not ord_slots:
        return None
    if len(ord_slots) == 1:
        return _extract(ord_slots[0])

    ord_asc = sorted(ord_slots, key=lambda s: (_payment_view_rank("links", s.view, s.channel), s.freshness_key))
    resolved = [r for s in ord_asc if (r := _extract(s)) is not None]
    non_empty = [t for t in resolved if len(t) > 0]
    if not non_empty:
        return () if resolved else None
    return non_empty[0] if len(non_empty) == 1 else _merge_link_tuples(non_empty, key_fn=key_fn)


def _derive_payment(stream: _StreamState, kind: Literal["charge", "refund"], local_id: str) -> PendingRecord | None:
    retraction = stream.retraction_slots.get((kind, local_id))
    restoration = stream.restoration_slots.get((kind, local_id))

    if retraction is not None and (restoration is None or retraction.freshness_key > restoration.freshness_key):
        return PendingRecord(source=stream.source, store_id=stream.store_id, kind=kind, id=local_id, rev=1, source_id=stream.local_to_source_id.get((kind, local_id)), observed_at=retraction.observed_at, retracted=True, data=None, extensions=None)

    is_restored = restoration is not None and (retraction is None or restoration.freshness_key > retraction.freshness_key)
    min_ts = utc_datetime_sort_key(restoration.observed_at) if is_restored and restoration is not None else None
    slots = [s for (pk, pid, _, _, _), s in stream.payment_slots.items() if pk == kind and pid == local_id and (min_ts is None or utc_datetime_sort_key(s.observed_at) >= min_ts)]
    if is_restored and restoration is not None and restoration.payment_slot is not None:
        slots = [restoration.payment_slot, *slots]
    if not slots:
        return None

    def _rank_pay(sec: str, s: _PaymentSlot, *, by_time_first: bool = False) -> Any:
        if by_time_first:
            return (utc_datetime_sort_key(s.observed_at), _payment_view_rank(sec, s.view, s.channel), _COVERAGE_RANK[s.completeness], s.freshness_key)
        return (_payment_view_rank(sec, s.view, s.channel), _COVERAGE_RANK[s.completeness], s.freshness_key)

    def _pick(field_name: str, *, by_time_first: bool = False) -> Any:
        corrs = [s for s in slots if s.channel == "correction" and field_name in s.fields_set]
        latest_c = max(corrs, key=lambda s: s.freshness_key) if corrs else None
        c_ts = utc_datetime_sort_key(latest_c.observed_at) if latest_c is not None else None
        cands: list[tuple[Any, _PaymentSlot]] = []
        for s in slots:
            if s.channel in ("correction", "link_correction") or (c_ts is not None and utc_datetime_sort_key(s.observed_at) <= c_ts):
                continue
            val = getattr(s, field_name)
            if field_name == "date" and val is None and "date" not in s.fields_set:
                val = s.event_date
            if val is not None:
                cands.append((val, s))
        if not cands:
            return getattr(latest_c, field_name) if latest_c is not None else None
        if field_name == "status":
            non_unk = [(v, s) for v, s in cands if v != "unknown"]
            if non_unk:
                cands = non_unk
        sec = "amount" if field_name == "amount_obj" else field_name
        return max(cands, key=lambda item: _rank_pay(sec, item[1], by_time_first=by_time_first))[0]

    status, amount_obj = _pick("status", by_time_first=True), _pick("amount_obj", by_time_first=True)
    if status is None or amount_obj is None:
        return None

    # Independent tender type / network / last4 selection without cross-type bleed.
    t_corrs = [s for s in slots if s.channel == "correction" and "tender" in s.fields_set]
    latest_tc = max(t_corrs, key=lambda s: s.freshness_key) if t_corrs else None
    tc_ts = utc_datetime_sort_key(latest_tc.observed_at) if latest_tc is not None else None
    ord_t = [s for s in slots if s.channel in ("snapshot", "summary") and s.tender is not None and (tc_ts is None or utc_datetime_sort_key(s.observed_at) > tc_ts)]
    if not ord_t:
        tender = latest_tc.tender if latest_tc is not None else None
    else:
        win_type = max(ord_t, key=lambda s: _rank_pay("tender", s)).tender.type  # type: ignore[union-attr]
        same_t = [s for s in ord_t if s.tender is not None and s.tender.type == win_type]
        if latest_tc is not None and latest_tc.tender is not None and latest_tc.tender.type == win_type:
            same_t.append(latest_tc)
        nets = [s for s in same_t if s.tender is not None and s.tender.network is not None]
        l4s = [s for s in same_t if s.tender is not None and s.tender.last4 is not None]
        tender = TenderHint(
            type=win_type,
            network=max(nets, key=lambda s: _rank_pay("tender", s)).tender.network if nets else None,  # type: ignore[union-attr]
            last4=max(l4s, key=lambda s: _rank_pay("tender", s)).tender.last4 if l4s else None,  # type: ignore[union-attr]
        )

    view_slots = [s for s in slots if s.update_view] or slots
    win_view = max(view_slots, key=lambda s: (_payment_view_rank("links", s.view, s.channel), utc_datetime_sort_key(s.observed_at), s.freshness_key)).view
    o_lnks = _derive_payment_links(stream, slots, "orders", lambda x: x.order_id)
    l_lnks = _derive_payment_links(stream, slots, "lines", lambda x: (x.order_id, x.line_id))
    d_lnks = _derive_payment_links(stream, slots, "delivery_groups", lambda x: (x.order_id, x.delivery_group_id))
    data: ChargeData | RefundData = (
        ChargeData(status=status, date=_pick("date"), amount=amount_obj, tender=tender, view=win_view, links=ChargeLinks(orders=o_lnks, lines=l_lnks, delivery_groups=d_lnks))
        if kind == "charge"
        else RefundData(status=status, date=_pick("date"), amount=amount_obj, tender=tender, view=win_view, links=RefundLinks(orders=o_lnks, lines=l_lnks, delivery_groups=d_lnks, charges=_derive_payment_links(stream, slots, "charges", lambda x: x.charge_id)))
    )
    latest = max(slots, key=lambda s: s.freshness_key)
    explicit_ret = False if (is_restored and retraction is not None) else None
    val_err: NormalizationError | None = None
    try:
        return PendingRecord(
            source=stream.source,
            store_id=stream.store_id,
            kind=kind,
            id=local_id,
            rev=1,
            source_id=stream.local_to_source_id.get((kind, local_id)),
            observed_at=latest.observed_at,
            retracted=explicit_ret,
            data=data,
            extensions=_pick("extensions"),
        )
    except ValidationError as exc:
        val_err = NormalizationError(redact_pydantic_error(exc))
    raise val_err


# ---------------------------------------------------------------------------
# NormalizationEngine
# ---------------------------------------------------------------------------


class NormalizationEngine:
    """Slot-based in-memory boundary deriving revision-safe v1 snapshots from manual observations."""

    def __init__(self, *, validate_emitted: bool = True, validator: ContractValidator | None = None) -> None:
        self._validate_emitted = validate_emitted
        self._validator = validator if validator is not None else (create_contract_validator() if validate_emitted else None)
        self._streams: dict[tuple[str, str], _StreamState] = {}

    def _validate_candidate(self, record: PendingRecord) -> None:
        if not self._validate_emitted or self._validator is None:
            return
        res = self._validator.validate_record(record.with_seq(1).to_public_dict())
        if not res.ok:
            raise NormalizationError(redact_contract_errors(res.errors))

    def _resolve_order_lines_for_slot(
        self,
        stream: _StreamState,
        obs: ManualObservation,
        order_id: str,
        incoming_lines: tuple[ObservedOrderLineInput, ...],
        *,
        explicit_correction: bool,
        unresolved: list[UnresolvedObservation],
        review_flags: list[ReviewFlag],
    ) -> tuple[tuple[str, ObservedOrderLineInput], ...] | None:
        l_src = stream.line_source_id_map.setdefault(order_id, {})
        l_id = stream.line_id_to_source_id.setdefault(order_id, {})
        l_cap = stream.line_capture_map.setdefault(order_id, {})
        l_reps = stream.line_replay_ids.setdefault(order_id, set())

        has_existing = any(k[0] == order_id and s.resolved_line_inputs for k, s in stream.order_slots.items())
        if has_existing and obs.replay_id not in l_reps and not explicit_correction:
            for idx, ln in enumerate(incoming_lines):
                row_idx = ln.capture_row_index if ln.capture_row_index is not None else idx
                if ln.id is None and ln.source_id is None and (obs.replay_id, row_idx) not in l_cap:
                    unresolved.append(UnresolvedObservation(observation_id=obs.observation_id, replay_id=obs.replay_id, source=stream.source, store_id=stream.store_id, view=obs.view, scope=obs.scope, observed_at=obs.observed_at, parser_version=obs.parser_version, entity_kind="order", section="lines", reason="ambiguous_line_continuity", candidate_entity_ids=(order_id,)))
                    review_flags.append(ReviewFlag(source=stream.source, store_id=stream.store_id, scope=obs.scope, section="lines", reason="ambiguous_line_continuity", observation_id=obs.observation_id, candidate_entity_ids=(order_id,)))
                    return None

        used = set(l_src.values()) | set(l_cap.values()) | set(stream.referenced_line_ids.get(order_id, set()))
        for k, s in stream.order_slots.items():
            if k[0] == order_id and s.resolved_line_inputs:
                used.update(lid for lid, _ in s.resolved_line_inputs)
        for ln in incoming_lines:
            if ln.id is not None:
                used.add(ln.id)
            elif ln.source_id is not None and ln.source_id in l_src:
                used.add(l_src[ln.source_id])

        resolved: list[tuple[str, ObservedOrderLineInput]] = []
        seen: set[str] = set()
        for idx, ln in enumerate(incoming_lines):
            row_idx = ln.capture_row_index if ln.capture_row_index is not None else idx
            if ln.id is not None:
                if ln.source_id is not None and ((ln.source_id in l_src and l_src[ln.source_id] != ln.id) or (ln.id in l_id and l_id[ln.id] != ln.source_id)):
                    raise single_issue_error("ambiguous_entity_identity")
                line_id = ln.id
                if ln.source_id is not None:
                    l_src[ln.source_id] = line_id
                    l_id[line_id] = ln.source_id
            elif ln.source_id is not None:
                line_id = l_src.get(ln.source_id) or _mint_line_id(stream, order_id, used)
                l_src[ln.source_id] = line_id
                l_id[line_id] = ln.source_id
            else:
                line_id = l_cap.get((obs.replay_id, row_idx)) or _mint_line_id(stream, order_id, used)
                l_cap[(obs.replay_id, row_idx)] = line_id
                l_reps.add(obs.replay_id)
            if line_id in seen:
                raise single_issue_error("duplicate_local_id", "/lines")
            seen.add(line_id)
            used.add(line_id)
            resolved.append((line_id, ln))
        return tuple(resolved)

    def _find_ambiguous_payment_candidates(
        self,
        stream: _StreamState,
        *,
        kind: Literal["charge", "refund"],
        scope: str,
        replay_id: str,
        linked_order_ids: frozenset[str],
        pre_existing_replays: Mapping[tuple[Literal["charge", "refund"], str], set[str]],
    ) -> tuple[str, ...]:
        candidates: set[str] = set()
        for (p_kind, p_id, _, _, p_scope), slot in stream.payment_slots.items():
            if p_kind != kind:
                continue
            ret, res = stream.retraction_slots.get((kind, p_id)), stream.restoration_slots.get((kind, p_id))
            if ret is not None and (res is None or ret.freshness_key > res.freshness_key):
                continue
            prior_replays = pre_existing_replays.get((kind, p_id), set())
            if not prior_replays and slot.replay_id == replay_id:
                continue
            if prior_replays and prior_replays == {replay_id}:
                continue
            existing_orders: set[str] = set()
            if slot.links_in is not None:
                for olnk in slot.links_in.orders or ():
                    if olnk.order_id is not None:
                        existing_orders.add(olnk.order_id)
                    elif olnk.order_source_id is not None and (oid := stream.source_id_to_local.get(("order", olnk.order_source_id))):
                        existing_orders.add(oid)
                existing_orders.update(ll.order_id for ll in (slot.links_in.lines or ()))
                existing_orders.update(dl.order_id for dl in (slot.links_in.delivery_groups or ()))
            if p_scope == scope or bool(linked_order_ids and (linked_order_ids & existing_orders)):
                candidates.add(p_id)
        return tuple(sorted(candidates))

    def _emit_if_changed(
        self,
        stream: _StreamState,
        ent_key: tuple[EntityKind, str],
        obs: ManualObservation,
        changes: list[NormalizedChange],
        review_flags: list[ReviewFlag],
    ) -> None:
        kind, local_id = ent_key
        if kind == "order":
            derived, d_flags = _derive_order(stream, local_id, obs_id_for_flags=obs.observation_id)
            review_flags.extend(d_flags)
        else:
            derived = _derive_payment(stream, kind, local_id)
        if derived is None:
            return
        prev = stream.last_emitted.get(ent_key)
        if prev is not None and _strip_observed_at_for_fingerprint(derived) == _strip_observed_at_for_fingerprint(prev):
            return

        next_rev = stream.entity_revs.get(ent_key, 0) + 1
        emitted = derived.model_copy(update={"rev": next_rev})
        self._validate_candidate(emitted)

        prev_lc, prev_o, prev_c = _extract_links_ids(prev)
        new_lc, new_o, new_c = _extract_links_ids(emitted)
        if emitted.retracted is True:
            rec_o, rec_c = tuple(sorted(prev_o)), tuple(sorted(prev_c))
        elif prev is not None and prev.retracted is True:
            rec_o, rec_c = tuple(sorted(new_o)), tuple(sorted(new_c))
        elif prev is not None and new_lc != prev_lc:
            rec_o, rec_c = tuple(sorted(prev_o | new_o)), tuple(sorted(prev_c | new_c))
        else:
            rec_o, rec_c = (), ()

        stream.entity_revs[ent_key] = next_rev
        stream.last_emitted[ent_key] = emitted
        changes.append(NormalizedChange(record=emitted, observation_id=obs.observation_id, replay_id=obs.replay_id, reconsidered_order_ids=rec_o, reconsidered_charge_ids=rec_c))

    def _resolve_payment_id(
        self,
        stream: _StreamState,
        obs: ManualObservation,
        *,
        kind: Literal["charge", "refund"],
        local_id: str | None,
        source_id: str | None,
        extra_reserved: set[str] | frozenset[str] = frozenset(),
    ) -> str | None:
        by_src = stream.source_id_to_local.get((kind, source_id)) if source_id is not None else None
        if local_id is not None and source_id is not None:
            hist = stream.capture_source_entity.get((obs.replay_id, kind, obs.scope, source_id))
            restoration = stream.restoration_slots.get((kind, local_id))
            is_pre_restore = restoration is not None and utc_datetime_sort_key(obs.observed_at) < utc_datetime_sort_key(restoration.observed_at)
            if (hist == local_id or is_pre_restore) and (stream.local_to_source_id.get((kind, local_id)) != source_id or by_src != local_id):
                return None
            if (by_src is not None and by_src != local_id) or ((cur := stream.local_to_source_id.get((kind, local_id))) is not None and cur != source_id):
                raise single_issue_error("ambiguous_entity_identity")
            _bind_source_id(stream, kind, local_id, source_id)
            return local_id
        if source_id is not None:
            hist = stream.capture_source_entity.get((obs.replay_id, kind, obs.scope, source_id))
            if hist is not None and by_src != hist:
                return None
            if by_src is not None:
                return by_src
            minted = _mint_local_id(stream, kind, extra_reserved=extra_reserved)
            _bind_source_id(stream, kind, minted, source_id)
            return minted
        return local_id

    def _ingest_order(
        self,
        stream: _StreamState,
        obs: ManualObservation,
        order_in: ObservedOrderInput,
        *,
        channel: _OrderSlotChannel,
        multi_order: bool,
        extra_reserved: set[str] | frozenset[str],
        touched: list[tuple[EntityKind, str]],
        unresolved: list[UnresolvedObservation],
        review_flags: list[ReviewFlag],
    ) -> None:
        if order_in.source_id is not None:
            hist = stream.capture_source_entity.get((obs.replay_id, "order", obs.scope, order_in.source_id))
            if order_in.local_id is None:
                if hist is not None and stream.source_id_to_local.get(("order", order_in.source_id)) != hist:
                    return
            else:
                restoration = stream.restoration_slots.get(("order", order_in.local_id))
                is_pre_restore = restoration is not None and utc_datetime_sort_key(obs.observed_at) < utc_datetime_sort_key(restoration.observed_at)
                if (hist == order_in.local_id or is_pre_restore) and (
                    stream.local_to_source_id.get(("order", order_in.local_id)) != order_in.source_id
                    or stream.source_id_to_local.get(("order", order_in.source_id)) != order_in.local_id
                ):
                    return
        local_id, recheck_pays = _resolve_order_id_for_ingest(
            stream,
            local_id=order_in.local_id,
            source_id=order_in.source_id,
            extra_reserved=extra_reserved,
            provisional_if_minted=(channel == "summary"),
        )
        if order_in.source_id is not None:
            stream.capture_source_entity[(obs.replay_id, "order", obs.scope, order_in.source_id)] = local_id

        section_scope = order_in.section_scope if order_in.section_scope is not None else (local_id if multi_order else obs.scope)
        resolved_lines = None
        if order_in.lines is not None:
            resolved_lines = self._resolve_order_lines_for_slot(
                stream, obs, local_id, order_in.lines, explicit_correction=order_in.explicit_correction, unresolved=unresolved, review_flags=review_flags
            )
            if resolved_lines is None:
                return
        if channel == "snapshot" and not _entity_has_slots(stream, "order", local_id) and (order_in.status is None or order_in.currency is None):
            raise single_issue_error("missing_order_required_fields")

        slot = _OrderSlot(
            freshness_key=_freshness_key(obs, order_in),
            observed_at=obs.observed_at,
            event_date=obs.event_date,
            view=obs.view,
            scope=section_scope,
            channel=channel,
            completeness=obs.completeness,
            parser_version=obs.parser_version,
            replay_id=obs.replay_id,
            source_id=order_in.source_id,
            payload=order_in,
            resolved_line_inputs=resolved_lines,
        )
        _put_slot(stream.order_slots, (local_id, channel, obs.view, section_scope), slot)
        touched.append(("order", local_id))
        touched.extend(sorted(recheck_pays))

    def _ingest_tx(
        self,
        stream: _StreamState,
        obs: ManualObservation,
        tx_in: ObservedTransactionInput,
        *,
        default_row_index: int,
        extra_reserved: set[str] | frozenset[str],
        pre_existing_replays: Mapping[tuple[Literal["charge", "refund"], str], set[str]],
        touched: list[tuple[EntityKind, str]],
        unresolved: list[UnresolvedObservation],
        review_flags: list[ReviewFlag],
    ) -> None:
        kind = tx_in.resolved_kind
        row_idx = tx_in.capture_row_index if tx_in.capture_row_index is not None else default_row_index
        if tx_in.local_id is not None or tx_in.source_id is not None:
            target_id = self._resolve_payment_id(stream, obs, kind=kind, local_id=tx_in.local_id, source_id=tx_in.source_id, extra_reserved=extra_reserved)
            if target_id is None:
                return
        else:
            cap_key = (obs.replay_id, kind, obs.scope, row_idx)
            mapped = stream.capture_row_index.get(cap_key)
            if mapped is not None:
                target_id = mapped
            else:
                in_orders: set[str] = set()
                if tx_in.links is not None:
                    for olnk in tx_in.links.orders or ():
                        if olnk.order_id is not None:
                            in_orders.add(olnk.order_id)
                        elif olnk.order_source_id is not None and (oid := stream.source_id_to_local.get(("order", olnk.order_source_id))):
                            in_orders.add(oid)
                    in_orders.update(ll.order_id for ll in (tx_in.links.lines or ()))
                    in_orders.update(dl.order_id for dl in (tx_in.links.delivery_groups or ()))
                cands = self._find_ambiguous_payment_candidates(
                    stream, kind=kind, scope=obs.scope, replay_id=obs.replay_id, linked_order_ids=frozenset(in_orders), pre_existing_replays=pre_existing_replays
                )
                if cands and not tx_in.explicit_correction:
                    unresolved.append(UnresolvedObservation(observation_id=obs.observation_id, replay_id=obs.replay_id, source=stream.source, store_id=stream.store_id, view=obs.view, scope=obs.scope, observed_at=obs.observed_at, parser_version=obs.parser_version, entity_kind=kind, section="payments", reason="ambiguous_continuity", candidate_entity_ids=cands))
                    review_flags.append(ReviewFlag(source=stream.source, store_id=stream.store_id, scope=obs.scope, section="payments", reason="ambiguous_continuity", observation_id=obs.observation_id, candidate_entity_ids=cands))
                    return
                target_id = _mint_local_id(stream, kind, extra_reserved=extra_reserved)
                stream.capture_row_index[cap_key] = target_id

        if tx_in.source_id is not None:
            stream.capture_source_entity[(obs.replay_id, kind, obs.scope, tx_in.source_id)] = target_id
        ch: _PaymentSlotChannel = "correction" if tx_in.explicit_correction else "snapshot"
        slot = _PaymentSlot(
            freshness_key=_freshness_key(obs, tx_in),
            observed_at=obs.observed_at,
            event_date=obs.event_date,
            view=obs.view,
            scope=obs.scope,
            channel=ch,
            completeness=obs.completeness,
            parser_version=obs.parser_version,
            replay_id=obs.replay_id,
            source_id=tx_in.source_id,
            status=tx_in.status,
            date=tx_in.date if "date" in tx_in.model_fields_set else obs.event_date,
            amount_obj=tx_in.amount.to_debit() if kind == "charge" else tx_in.amount.to_credit(),
            tender=tx_in.tender,
            links_in=tx_in.links,
            extensions=tx_in.extensions,
            update_view=True,
            fields_set=frozenset(set(tx_in.model_fields_set) | {"status", "amount_obj"}),
            link_fields_set=frozenset(tx_in.links.model_fields_set) if tx_in.links is not None else frozenset(),
        )
        _put_slot(stream.payment_slots, (kind, target_id, ch, obs.view, obs.scope), slot)
        touched.append((kind, target_id))

    def _ingest_payment_summary(self, stream: _StreamState, obs: SparseSummaryObservation, summary: ObservedPaymentSummaryInput, *, touched: list[tuple[EntityKind, str]]) -> None:
        kind = summary.target_kind
        target_id = self._resolve_payment_id(stream, obs, kind=kind, local_id=summary.local_id, source_id=summary.source_id)
        if target_id is None:
            return
        if summary.source_id is not None:
            stream.capture_source_entity[(obs.replay_id, kind, obs.scope, summary.source_id)] = target_id
        amt_obj = (summary.amount.to_debit() if kind == "charge" else summary.amount.to_credit()) if summary.amount is not None else None
        fset = set(summary.model_fields_set) | ({"amount_obj"} if amt_obj is not None else set())
        slot = _PaymentSlot(
            freshness_key=_freshness_key(obs, summary),
            observed_at=obs.observed_at,
            event_date=obs.event_date,
            view=obs.view,
            scope=obs.scope,
            channel="summary",
            completeness=obs.completeness,
            parser_version=obs.parser_version,
            replay_id=obs.replay_id,
            source_id=summary.source_id,
            status=summary.status,
            date=summary.date if "date" in summary.model_fields_set else obs.event_date,
            amount_obj=amt_obj,
            tender=summary.tender,
            links_in=summary.links,
            extensions=summary.extensions,
            update_view=False,
            fields_set=frozenset(fset),
            link_fields_set=frozenset(summary.links.model_fields_set) if summary.links is not None else frozenset(),
        )
        _put_slot(stream.payment_slots, (kind, target_id, "summary", obs.view, obs.scope), slot)
        touched.append((kind, target_id))

    def _resolve_action_target(self, stream: _StreamState, *, kind: EntityKind, local_id: str | None, source_id: str | None) -> str:
        by_src = stream.source_id_to_local.get((kind, source_id)) if source_id is not None else None
        if local_id is not None and source_id is not None:
            hist = stream.capture_source_entity.get((obs.replay_id, kind, obs.scope, source_id))
            restoration = stream.restoration_slots.get((kind, local_id))
            is_pre_restore = restoration is not None and utc_datetime_sort_key(obs.observed_at) < utc_datetime_sort_key(restoration.observed_at)
            if (hist == local_id or is_pre_restore) and (stream.local_to_source_id.get((kind, local_id)) != source_id or by_src != local_id):
                return None
            if (by_src is not None and by_src != local_id) or ((cur := stream.local_to_source_id.get((kind, local_id))) is not None and cur != source_id):
                raise single_issue_error("ambiguous_entity_identity")
            _bind_source_id(stream, kind, local_id, source_id)
            return local_id
        if local_id is not None:
            return local_id
        assert source_id is not None
        if by_src is not None:
            return by_src
        minted = _mint_local_id(stream, kind)
        _bind_source_id(stream, kind, minted, source_id)
        return minted

    def _ingest_lifecycle(
        self,
        stream: _StreamState,
        obs: EntityRetractionObservation | EntityRestorationObservation,
        *,
        touched: list[tuple[EntityKind, str]],
        unresolved: list[UnresolvedObservation],
        review_flags: list[ReviewFlag],
    ) -> None:
        kind = obs.target_kind
        target_id = self._resolve_action_target(stream, kind=kind, local_id=obs.local_id, source_id=obs.source_id)
        f_key = _freshness_key(obs, obs)
        if isinstance(obs, EntityRetractionObservation):
            _put_slot(stream.retraction_slots, (kind, target_id), _LifecycleSlot(freshness_key=f_key, observed_at=obs.observed_at, action="retract", source_id=obs.source_id, source_id_explicit=False))
            touched.append((kind, target_id))
            return

        old_src = stream.local_to_source_id.get((kind, target_id))
        if kind == "order":
            assert obs.order is not None
            order_in = obs.order
            if (order_in.local_id is not None and order_in.local_id != target_id) or (obs.source_id is not None and order_in.source_id is not None and order_in.source_id != obs.source_id):
                raise single_issue_error("ambiguous_entity_identity")
            if order_in.status is None or order_in.currency is None:
                raise single_issue_error("missing_order_required_fields")
            src_exp = "source_id" in order_in.model_fields_set
            new_src = order_in.source_id if src_exp else old_src
            if new_src is not None and (owner := stream.source_id_to_local.get(("order", new_src))) is not None and owner != target_id:
                raise single_issue_error("ambiguous_entity_identity")
            res_lines = self._resolve_order_lines_for_slot(stream, obs, target_id, order_in.lines, explicit_correction=True, unresolved=unresolved, review_flags=review_flags) if order_in.lines is not None else None
            sec_scope = order_in.section_scope or obs.scope
            lc = _LifecycleSlot(
                freshness_key=f_key,
                observed_at=obs.observed_at,
                action="restore",
                source_id=new_src,
                source_id_explicit=src_exp,
                order_slot=_OrderSlot(freshness_key=f_key, observed_at=obs.observed_at, event_date=obs.event_date, view=obs.view, scope=sec_scope, channel="snapshot", completeness=obs.completeness, parser_version=obs.parser_version, replay_id=obs.replay_id, source_id=new_src, payload=order_in, resolved_line_inputs=res_lines),
            )
        else:
            assert obs.transaction is not None
            tx_in = obs.transaction
            if (tx_in.local_id is not None and tx_in.local_id != target_id) or (obs.source_id is not None and tx_in.source_id is not None and tx_in.source_id != obs.source_id):
                raise single_issue_error("ambiguous_entity_identity")
            src_exp = "source_id" in tx_in.model_fields_set
            new_src = tx_in.source_id if src_exp else old_src
            if new_src is not None and (owner := stream.source_id_to_local.get((kind, new_src))) is not None and owner != target_id:
                raise single_issue_error("ambiguous_entity_identity")
            _record_links_referenced_ids(stream, tx_in.links)
            lc = _LifecycleSlot(
                freshness_key=f_key,
                observed_at=obs.observed_at,
                action="restore",
                source_id=new_src,
                source_id_explicit=src_exp,
                payment_slot=_PaymentSlot(
                    freshness_key=f_key,
                    observed_at=obs.observed_at,
                    event_date=obs.event_date,
                    view=obs.view,
                    scope=obs.scope,
                    channel="snapshot",
                    completeness=obs.completeness,
                    parser_version=obs.parser_version,
                    replay_id=obs.replay_id,
                    source_id=new_src,
                    status=tx_in.status,
                    date=tx_in.date if "date" in tx_in.model_fields_set else obs.event_date,
                    amount_obj=tx_in.amount.to_debit() if kind == "charge" else tx_in.amount.to_credit(),
                    tender=tx_in.tender,
                    links_in=tx_in.links,
                    extensions=tx_in.extensions,
                    update_view=True,
                    fields_set=frozenset(set(tx_in.model_fields_set) | {"status", "amount_obj"}),
                    link_fields_set=frozenset(tx_in.links.model_fields_set) if tx_in.links is not None else frozenset(),
                ),
            )

        if _put_slot(stream.restoration_slots, (kind, target_id), lc):
            if src_exp and old_src != new_src:
                _unbind_source_id(stream, kind, target_id, old_src)
            if new_src is not None:
                _bind_source_id(stream, kind, target_id, new_src)
        touched.append((kind, target_id))

    def _ingest_into(self, streams: dict[tuple[str, str], _StreamState], observation: ManualObservation | Mapping[str, Any] | str | bytes) -> NormalizationOutcome:
        obs = parse_observation(observation)
        key = (obs.source, obs.store_id)
        staged = copy.deepcopy(streams[key]) if key in streams else _StreamState(source=obs.source, store_id=obs.store_id)
        touched: list[tuple[EntityKind, str]] = []
        changes: list[NormalizedChange] = []
        unresolved: list[UnresolvedObservation] = []
        review_flags: list[ReviewFlag] = []

        if isinstance(obs, EmptyStoreInitObservation):
            if staged.order_slots or staged.payment_slots or staged.retraction_slots or staged.restoration_slots:
                raise single_issue_error("reused_store_id")
        elif isinstance(obs, OrderSnapshotObservation):
            reserved = {o.local_id for o in obs.orders if o.local_id is not None}
            for order_in in obs.orders:
                ch: _OrderSlotChannel = "correction" if order_in.explicit_correction else "snapshot"
                self._ingest_order(staged, obs, order_in, channel=ch, multi_order=len(obs.orders) > 1, extra_reserved=reserved, touched=touched, unresolved=unresolved, review_flags=review_flags)
        elif isinstance(obs, SparseSummaryObservation):
            if obs.order is not None:
                reserved = {obs.order.local_id} if obs.order.local_id is not None else set()
                self._ingest_order(staged, obs, obs.order, channel="summary", multi_order=False, extra_reserved=reserved, touched=touched, unresolved=unresolved, review_flags=review_flags)
            elif obs.payment is not None:
                _record_links_referenced_ids(staged, obs.payment.links)
                self._ingest_payment_summary(staged, obs, obs.payment, touched=touched)
        elif isinstance(obs, (PaymentEventsObservation, ReturnStatusObservation)):
            rows = obs.transactions if isinstance(obs, PaymentEventsObservation) else obs.visible_credit_rows
            pre_replays: dict[tuple[Literal["charge", "refund"], str], set[str]] = {}
            for (pk, pid, _, _, _), pslot in staged.payment_slots.items():
                pre_replays.setdefault((pk, pid), set()).add(pslot.replay_id)
            reserved_by_kind: dict[EntityKind, set[str]] = {"charge": set(), "refund": set()}
            for tx in rows:
                if tx.local_id is not None:
                    reserved_by_kind[tx.resolved_kind].add(tx.local_id)
                _record_links_referenced_ids(staged, tx.links)
            for idx, tx in enumerate(rows):
                self._ingest_tx(staged, obs, tx, default_row_index=idx, extra_reserved=reserved_by_kind[tx.resolved_kind], pre_existing_replays=pre_replays, touched=touched, unresolved=unresolved, review_flags=review_flags)
        elif isinstance(obs, LinkCorrectionObservation):
            target_id = self._resolve_action_target(staged, kind=obs.target_kind, local_id=obs.local_id, source_id=obs.source_id)
            link_kwargs = {s: getattr(obs, s) for s in ("orders", "lines", "delivery_groups", "charges") if s in obs.model_fields_set}
            links_in = ObservedTransactionLinksInput(**link_kwargs)
            _record_links_referenced_ids(staged, links_in)
            _put_slot(
                staged.payment_slots,
                (obs.target_kind, target_id, "link_correction", obs.view, obs.scope),
                _PaymentSlot(freshness_key=_freshness_key(obs, obs), observed_at=obs.observed_at, event_date=obs.event_date, view=obs.view, scope=obs.scope, channel="link_correction", completeness=obs.completeness, parser_version=obs.parser_version, replay_id=obs.replay_id, source_id=obs.source_id, status=None, date=None, amount_obj=None, tender=None, links_in=links_in, extensions=None, update_view=obs.update_view, fields_set=frozenset(), link_fields_set=frozenset(link_kwargs)),
            )
            touched.append((obs.target_kind, target_id))
        elif isinstance(obs, (EntityRetractionObservation, EntityRestorationObservation)):
            self._ingest_lifecycle(staged, obs, touched=touched, unresolved=unresolved, review_flags=review_flags)

        seen_t: set[tuple[EntityKind, str]] = set()
        for ent_key in touched:
            if ent_key not in seen_t:
                seen_t.add(ent_key)
                self._emit_if_changed(staged, ent_key, obs, changes, review_flags)

        effect: Literal["emit", "noop", "unresolved"] = "emit" if changes else ("unresolved" if unresolved else "noop")
        staged.sanitized_observations.append(obs)
        staged.unresolved_observations.extend(unresolved)
        staged.review_flags.extend(review_flags)
        outcome = NormalizationOutcome(observation_id=obs.observation_id, replay_id=obs.replay_id, source=obs.source, store_id=obs.store_id, effect=effect, changes=tuple(changes), unresolved=tuple(unresolved), review_flags=tuple(review_flags), sanitized_observation=obs)
        streams[key] = staged
        return outcome

    def ingest(self, observation: ManualObservation | Mapping[str, Any] | str | bytes) -> NormalizationOutcome:
        """Validate, allowlist, update slots by capture time, and derive changes atomically."""
        return self._ingest_into(self._streams, observation)

    def ingest_batch(self, observations: Iterable[ManualObservation | Mapping[str, Any] | str | bytes]) -> BatchNormalizationOutcome:
        """Ingest an ordered sequence of observations atomically across all touched streams."""
        class _Overlay(dict[tuple[str, str], _StreamState]):
            def __init__(self, base: dict[tuple[str, str], _StreamState]) -> None:
                super().__init__()
                self._base = base

            def __contains__(self, key: object) -> bool:
                return super().__contains__(key) or key in self._base

            def __getitem__(self, key: tuple[str, str]) -> _StreamState:
                return super().__getitem__(key) if super().__contains__(key) else self._base[key]

        overlay = _Overlay(self._streams)
        outcomes, changes, unresolved, flags = [], [], [], []
        for item in observations:
            res = self._ingest_into(overlay, item)
            outcomes.append(res)
            changes.extend(res.changes)
            unresolved.extend(res.unresolved)
            flags.extend(res.review_flags)
        batch = BatchNormalizationOutcome(outcomes=tuple(outcomes), changes=tuple(changes), unresolved=tuple(unresolved), review_flags=tuple(flags))
        self._streams.update(overlay)
        return batch

    def registered_stores(self) -> tuple[tuple[str, str], ...]:
        return tuple(sorted(self._streams))

    def sanitized_observations(self, source: str, store_id: str) -> tuple[ManualObservation, ...]:
        s = self._streams.get((source, store_id))
        return tuple(s.sanitized_observations) if s is not None else ()

    def derive_snapshot(self, source: str, store_id: str, kind: EntityKind, entity_id: str) -> PendingRecord | None:
        s = self._streams.get((source, store_id))
        if s is None:
            return None
        return _derive_order(s, entity_id)[0] if kind == "order" else _derive_payment(s, kind, entity_id)

    def derive_snapshots(self, source: str, store_id: str) -> dict[tuple[str, str], PendingRecord]:
        s = self._streams.get((source, store_id))
        if s is None:
            return {}
        ent_keys: set[tuple[EntityKind, str]] = (
            {("order", k[0]) for k in s.order_slots}
            | {(k[0], k[1]) for k in s.payment_slots}
            | set(s.retraction_slots)
            | set(s.restoration_slots)
        )
        out: dict[tuple[str, str], PendingRecord] = {}
        for kind, eid in sorted(ent_keys):
            if (rec := self.derive_snapshot(source, store_id, kind, eid)) is not None:
                out[(kind, eid)] = rec
        return out

    def current_snapshot(self, source: str, store_id: str, kind: EntityKind, entity_id: str) -> PendingRecord | None:
        s = self._streams.get((source, store_id))
        return s.last_emitted.get((kind, entity_id)) if s is not None else None

    def active_snapshots(self, source: str, store_id: str) -> dict[tuple[str, str], PendingRecord]:
        s = self._streams.get((source, store_id))
        return {(k, eid): r for (k, eid), r in sorted(s.last_emitted.items()) if r.retracted is not True} if s else {}

    def retracted_snapshots(self, source: str, store_id: str) -> dict[tuple[str, str], PendingRecord]:
        s = self._streams.get((source, store_id))
        return {(k, eid): r for (k, eid), r in sorted(s.last_emitted.items()) if r.retracted is True} if s else {}

    def coverage_review(self, source: str, store_id: str) -> StreamReviewSummary:
        stream = self._streams.get((source, store_id))
        if stream is None:
            return StreamReviewSummary(source=source, store_id=store_id, order_coverage={}, unresolved_observations=(), unresolved_references=(), candidate_links=(), review_flags=())

        derived = self.derive_snapshots(source, store_id)
        order_cov: dict[str, OrderCoverage] = {}
        ord_lines: dict[str, set[str]] = {}
        ord_groups: dict[str, set[str]] = {}
        active_charges: set[str] = set()
        for (kind, eid), rec in sorted(derived.items()):
            if rec.retracted is True or rec.data is None:
                continue
            if kind == "order":
                assert isinstance(rec.data, OrderData)
                order_cov[eid] = rec.data.coverage
                ord_lines[eid] = {ln.id for ln in (rec.data.lines or ())}
                ord_groups[eid] = {g.id for g in (rec.data.delivery_groups or ())}
            elif kind == "charge":
                active_charges.add(eid)

        unresolved_refs: list[UnresolvedReference] = []
        cand_links: list[CandidateLinkReview] = []
        for (kind, eid), rec in sorted(derived.items()):
            if kind == "order" or rec.retracted is True or rec.data is None:
                continue
            assert isinstance(rec.data, (ChargeData, RefundData))
            pk: Literal["charge", "refund"] = "charge" if kind == "charge" else "refund"
            links = rec.data.links
            for olnk in links.orders or ():
                if olnk.state == "candidate":
                    cand_links.append(CandidateLinkReview(source=source, store_id=store_id, from_kind=pk, from_id=eid, link_section="orders", target_id=olnk.order_id, basis=olnk.basis))
                if olnk.order_id not in order_cov:
                    unresolved_refs.append(UnresolvedReference(source=source, store_id=store_id, from_kind=pk, from_id=eid, link_type="order", target_order_id=olnk.order_id, state=olnk.state))
            for llnk in links.lines or ():
                if llnk.state == "candidate":
                    cand_links.append(CandidateLinkReview(source=source, store_id=store_id, from_kind=pk, from_id=eid, link_section="lines", target_id=f"{llnk.order_id}:{llnk.line_id}", basis=llnk.basis))
                if llnk.order_id not in ord_lines or llnk.line_id not in ord_lines[llnk.order_id]:
                    unresolved_refs.append(UnresolvedReference(source=source, store_id=store_id, from_kind=pk, from_id=eid, link_type="line", target_order_id=llnk.order_id, target_line_id=llnk.line_id, state=llnk.state))
            for dlnk in links.delivery_groups or ():
                if dlnk.state == "candidate":
                    cand_links.append(CandidateLinkReview(source=source, store_id=store_id, from_kind=pk, from_id=eid, link_section="delivery_groups", target_id=f"{dlnk.order_id}:{dlnk.delivery_group_id}", basis=dlnk.basis))
                if dlnk.order_id not in ord_groups or dlnk.delivery_group_id not in ord_groups[dlnk.order_id]:
                    unresolved_refs.append(UnresolvedReference(source=source, store_id=store_id, from_kind=pk, from_id=eid, link_type="delivery_group", target_order_id=dlnk.order_id, target_delivery_group_id=dlnk.delivery_group_id, state=dlnk.state))
            if isinstance(links, RefundLinks):
                for clnk in links.charges or ():
                    if clnk.state == "candidate":
                        cand_links.append(CandidateLinkReview(source=source, store_id=store_id, from_kind="refund", from_id=eid, link_section="charges", target_id=clnk.charge_id, basis=clnk.basis))
                    if clnk.charge_id not in active_charges:
                        unresolved_refs.append(UnresolvedReference(source=source, store_id=store_id, from_kind="refund", from_id=eid, link_type="charge", target_charge_id=clnk.charge_id, state=clnk.state))

        return StreamReviewSummary(source=source, store_id=store_id, order_coverage=order_cov, unresolved_observations=tuple(stream.unresolved_observations), unresolved_references=tuple(unresolved_refs), candidate_links=tuple(cand_links), review_flags=tuple(stream.review_flags))


# ---------------------------------------------------------------------------
# StreamSequencer (atomic per-stream seq allocator for #5)
# ---------------------------------------------------------------------------


class StreamSequencer:
    """In-memory per-(source, store_id) atomic sequence allocator demonstrating the store (#5) contract."""

    def __init__(self) -> None:
        self._high_water: dict[tuple[str, str], int] = {}
        self._history: dict[tuple[str, str], list[PublicRecord]] = {}
        self._entity_revs: dict[tuple[str, str], dict[tuple[EntityKind, str], int]] = {}
        self._entity_retracted: dict[tuple[str, str], dict[tuple[EntityKind, str], bool]] = {}

    def register_store(self, source: str, store_id: str) -> StreamInfoRecord:
        key = (source, store_id)
        if key not in self._high_water:
            self._high_water[key] = 0
            self._history[key] = []
            self._entity_revs[key] = {}
            self._entity_retracted[key] = {}
        return self.stream_info(source, store_id)

    def stream_info(self, source: str, store_id: str) -> StreamInfoRecord:
        return StreamInfoRecord(source=source, store_id=store_id, high_water=self._high_water.get((source, store_id), 0))

    def sequence(self, source: str, store_id: str, changes: Sequence[NormalizedChange]) -> SequencedBatch:
        key = (source, store_id)
        staged_revs = dict(self._entity_revs.get(key, {}))
        staged_ret = dict(self._entity_retracted.get(key, {}))
        for ch in changes:
            if ch.record.source != source or ch.record.store_id != store_id:
                raise single_issue_error("ambiguous_entity_identity")
            ek = (ch.record.kind, ch.record.id)
            if ch.record.rev <= staged_revs.get(ek, 0):
                raise single_issue_error("non_monotonic_revision")
            if staged_ret.get(ek, False) and ch.record.retracted is None:
                raise single_issue_error("implicit_restoration")
            staged_revs[ek] = ch.record.rev
            staged_ret[ek] = ch.record.retracted is True

        next_seq = self._high_water.get(key, 0)
        sequenced = [ch.with_seq(next_seq := next_seq + 1) for ch in changes]
        batch = SequencedBatch(
            source=source,
            store_id=store_id,
            records=tuple(sequenced),
            jsonl_bytes="".join(r.to_jsonl_line() for r in sequenced).encode("utf-8"),
            stream_info=StreamInfoRecord(source=source, store_id=store_id, high_water=next_seq),
        )
        self._high_water[key] = next_seq
        self._entity_revs[key] = staged_revs
        self._entity_retracted[key] = staged_ret
        self._history.setdefault(key, []).extend(sequenced)
        return batch

    def full_stream_jsonl(self, source: str, store_id: str) -> bytes:
        return "".join(r.to_jsonl_line() for r in self._history.get((source, store_id), ())).encode("utf-8")

    def records(self, source: str, store_id: str) -> tuple[PublicRecord, ...]:
        return tuple(self._history.get((source, store_id), ()))


__all__ = [
    "ORDER_SECTION_VIEW_PRECEDENCE",
    "PAYMENT_SECTION_VIEW_PRECEDENCE",
    "BatchNormalizationOutcome",
    "CandidateLinkReview",
    "NormalizationEngine",
    "NormalizationOutcome",
    "NormalizedChange",
    "ReviewFlag",
    "SequencedBatch",
    "StreamReviewSummary",
    "StreamSequencer",
    "UnresolvedObservation",
    "UnresolvedReference",
]
