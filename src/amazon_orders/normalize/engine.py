"""Deterministic in-memory normalization engine from manual observations to public v1 records."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
import copy
from dataclasses import dataclass, field
import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from amazon_orders.contract import ContractValidator, create_contract_validator

from .errors import (
    DiagnosticIssue,
    NormalizationError,
    redact_contract_errors,
    redact_pydantic_error,
    single_issue_error,
)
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
    Merchant,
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

_COVERAGE_RANK: dict[CoverageState, int] = {
    "unknown": 0,
    "partial": 1,
    "complete": 2,
}

_KIND_PREFIX: dict[EntityKind, str] = {
    "order": "o",
    "charge": "c",
    "refund": "r",
}


class _StrictResultModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class NormalizedChange(_StrictResultModel):
    """Unsequenced entity revision change ready for atomic sequencing by storage (#5)."""

    record: PendingRecord
    observation_id: str
    replay_id: str
    reconsidered_order_ids: tuple[str, ...] = ()
    reconsidered_charge_ids: tuple[str, ...] = ()

    def with_seq(self, seq: int) -> PublicRecord:
        return self.record.with_seq(seq)


class UnresolvedObservation(_StrictResultModel):
    """Sanitized observation retained unresolved because entity continuity could not be proven."""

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


class ReviewFlag(_StrictResultModel):
    """Coverage or continuity condition surfaced for human or downstream review."""

    source: str
    store_id: str
    scope: str
    section: str
    reason: str
    observation_id: str
    candidate_entity_ids: tuple[str, ...] = ()


class UnresolvedReference(_StrictResultModel):
    """Forward or dangling cross-record reference within a (source, store_id) stream."""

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
    """Candidate (unconfirmed) link surfaced for review without promoting to confirmed."""

    source: str
    store_id: str
    from_kind: Literal["charge", "refund"]
    from_id: str
    link_section: Literal["orders", "lines", "delivery_groups", "charges"]
    target_id: str
    basis: str


class StreamReviewSummary(_StrictResultModel):
    """Coverage and unresolved continuity/reference report for one (source, store_id) stream."""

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
    """Result of ingesting one manual normalized observation."""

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
    """Result of ingesting a sequence of manual normalized observations."""

    outcomes: tuple[NormalizationOutcome, ...]
    changes: tuple[NormalizedChange, ...]
    unresolved: tuple[UnresolvedObservation, ...]
    review_flags: tuple[ReviewFlag, ...]


class SequencedBatch(_StrictResultModel):
    """Atomically sequenced public v1 records, UTF-8 LF JSONL payload, and stream-info metadata."""

    source: str
    store_id: str
    records: tuple[PublicRecord, ...]
    jsonl_bytes: bytes
    stream_info: StreamInfoRecord


@dataclass
class _ScalarProvenance:
    observed_at: str
    completeness: CoverageState
    parser_version: str


@dataclass
class _OrderSectionState:
    value: Any
    coverage: CoverageEntry
    in_public_coverage: bool
    parser_version: str
    freshness_at: str | None = None
    observed_scopes: set[str] = field(default_factory=set)


@dataclass
class _OrderEntityState:
    local_id: str
    source_id: str | None
    rev: int
    retracted: bool
    retracted_at: str | None
    observed_at: str
    placed: str | None
    placed_prov: _ScalarProvenance | None
    status: str
    status_prov: _ScalarProvenance
    currency: str
    currency_prov: _ScalarProvenance
    merchant: Merchant | None
    merchant_prov: _ScalarProvenance | None
    extensions: AllowedExtensions | None
    extensions_prov: _ScalarProvenance | None
    lines: _OrderSectionState
    delivery_groups: _OrderSectionState
    adjustments: _OrderSectionState
    planned_tenders: _OrderSectionState
    totals: _OrderSectionState
    payments_coverage: CoverageEntry
    payments_prov: _ScalarProvenance | None
    restored_at: str | None = None
    line_source_id_map: dict[str, str] = field(default_factory=dict)
    line_id_to_source_id: dict[str, str] = field(default_factory=dict)
    line_capture_map: dict[tuple[str, int], str] = field(default_factory=dict)
    line_field_provs: dict[str, dict[str, _ScalarProvenance]] = field(default_factory=dict)
    totals_group_provs: dict[tuple[str, str, str | None, str, str], _ScalarProvenance] = field(
        default_factory=dict
    )
    line_replay_ids: set[str] = field(default_factory=set)
    line_counter: int = 0
    replay_ids: set[str] = field(default_factory=set)
    last_record: PendingRecord | None = None


@dataclass
class _PaymentEntityState:
    kind: Literal["charge", "refund"]
    local_id: str
    source_id: str | None
    rev: int
    retracted: bool
    retracted_at: str | None
    observed_at: str
    completeness: CoverageState
    parser_version: str
    status: TransactionStatus
    date: str | None
    amount_obj: Any  # MoneyDebit | MoneyCredit
    tender: TenderHint | None
    view: str
    links: ChargeLinks | RefundLinks
    extensions: AllowedExtensions | None
    status_prov: _ScalarProvenance
    amount_prov: _ScalarProvenance
    view_prov: _ScalarProvenance
    date_prov: _ScalarProvenance | None = None
    tender_type_prov: _ScalarProvenance | None = None
    tender_network_prov: _ScalarProvenance | None = None
    tender_last4_prov: _ScalarProvenance | None = None
    extensions_prov: _ScalarProvenance | None = None
    links_orders_prov: _ScalarProvenance | None = None
    links_lines_prov: _ScalarProvenance | None = None
    links_delivery_groups_prov: _ScalarProvenance | None = None
    links_charges_prov: _ScalarProvenance | None = None
    links_orders_corrected_at: str | None = None
    links_lines_corrected_at: str | None = None
    links_delivery_groups_corrected_at: str | None = None
    links_charges_corrected_at: str | None = None
    restored_at: str | None = None
    scopes: set[str] = field(default_factory=set)
    origin_replay_id: str = ""
    replay_ids: set[str] = field(default_factory=set)
    last_record: PendingRecord | None = None


@dataclass
class _StreamState:
    source: str
    store_id: str
    orders: dict[str, _OrderEntityState] = field(default_factory=dict)
    payments: dict[tuple[Literal["charge", "refund"], str], _PaymentEntityState] = field(
        default_factory=dict
    )
    source_id_index: dict[tuple[EntityKind, str], str] = field(default_factory=dict)
    local_id_source_reservations: dict[tuple[EntityKind, str], str] = field(default_factory=dict)
    referenced_local_ids: dict[EntityKind, set[str]] = field(
        default_factory=lambda: {"order": set(), "charge": set(), "refund": set()}
    )
    referenced_line_ids: dict[str, set[str]] = field(default_factory=dict)
    capture_row_index: dict[tuple[str, EntityKind, str, int], str] = field(default_factory=dict)
    capture_source_entity: dict[tuple[str, EntityKind, str, str], str] = field(default_factory=dict)
    local_id_counters: dict[EntityKind, int] = field(
        default_factory=lambda: {"order": 0, "charge": 0, "refund": 0}
    )
    processed_replays: dict[tuple[str, str, str], str] = field(default_factory=dict)
    sanitized_observations: list[ManualObservation] = field(default_factory=list)
    unresolved_observations: list[UnresolvedObservation] = field(default_factory=list)
    review_flags: list[ReviewFlag] = field(default_factory=list)


def _strip_observed_at_for_fingerprint(record: PendingRecord) -> str:
    """Compute canonical semantic JSON ignoring envelope/coverage observed_at and retracted:false."""
    raw = record.with_seq(1).to_public_dict()
    raw.pop("seq", None)
    raw.pop("rev", None)
    raw.pop("observed_at", None)
    if raw.get("retracted") is False:
        raw.pop("retracted", None)
    if isinstance(raw.get("data"), dict) and isinstance(raw["data"].get("coverage"), dict):
        cov = copy.deepcopy(raw["data"]["coverage"])
        for entry in cov.values():
            if isinstance(entry, dict):
                entry.pop("observed_at", None)
        raw["data"] = dict(raw["data"])
        raw["data"]["coverage"] = cov
    return json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _canonical_observation_replay_key(obs: ManualObservation) -> tuple[str, str, str]:
    """Compute a stable canonical key for historical replay detection."""
    payload = obs.model_dump(
        mode="json",
        exclude_unset=True,
        exclude={"observation_id", "observed_at", "parser_version"},
    )
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return (obs.kind, obs.replay_id, canon)


def _extract_links_ids(
    record: PendingRecord | None,
) -> tuple[str | None, frozenset[str], frozenset[str]]:
    if record is None or record.retracted is True or record.data is None:
        return None, frozenset(), frozenset()
    if isinstance(record.data, ChargeData):
        links_dict = record.data.links.to_public_dict()
        return (
            json.dumps(links_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
            record.data.links.linked_order_ids(),
            frozenset(),
        )
    if isinstance(record.data, RefundData):
        links_dict = record.data.links.to_public_dict()
        return (
            json.dumps(links_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
            record.data.links.linked_order_ids(),
            record.data.links.linked_charge_ids(),
        )
    return None, frozenset(), frozenset()


def _canonical_value_key(value: Any) -> str:
    """Serialize any scalar or strict model value to a deterministic string for total tie-breaking."""
    if hasattr(value, "to_public_dict"):
        obj = value.to_public_dict()
    elif isinstance(value, BaseModel):
        obj = value.model_dump(mode="json")
    elif isinstance(value, tuple):
        obj = [
            item.to_public_dict()
            if hasattr(item, "to_public_dict")
            else (item.model_dump(mode="json") if isinstance(item, BaseModel) else item)
            for item in value
        ]
    else:
        obj = value
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _should_replace_scalar(
    existing_val: Any,
    existing_prov: _ScalarProvenance | None,
    incoming_val: Any,
    incoming_prov: _ScalarProvenance,
    *,
    explicit_correction: bool,
) -> bool:
    if incoming_val is None:
        return explicit_correction and (existing_val is not None or existing_prov is None)
    if existing_prov is None:
        return True
    if explicit_correction:
        return True
    in_ts = utc_datetime_sort_key(incoming_prov.observed_at)
    cur_ts = utc_datetime_sort_key(existing_prov.observed_at)
    if in_ts < cur_ts:
        return False
    if in_ts > cur_ts:
        return True
    # Preserve explicit clear (existing_val is None with non-None provenance) on tied timestamp.
    if existing_val is None:
        return False
    # Total antisymmetric precedence on tied observed_at:
    # completeness rank -> lexical parser_version -> canonical serialized value.
    if _COVERAGE_RANK[incoming_prov.completeness] > _COVERAGE_RANK[existing_prov.completeness]:
        return True
    if _COVERAGE_RANK[incoming_prov.completeness] < _COVERAGE_RANK[existing_prov.completeness]:
        return False
    if incoming_prov.parser_version != existing_prov.parser_version:
        return incoming_prov.parser_version > existing_prov.parser_version
    return _canonical_value_key(incoming_val) > _canonical_value_key(existing_val)


def _compare_provenance(
    incoming: _ScalarProvenance,
    existing: _ScalarProvenance,
) -> int:
    """Return +1 if incoming > existing, -1 if incoming < existing, 0 if tied."""
    in_ts = utc_datetime_sort_key(incoming.observed_at)
    cur_ts = utc_datetime_sort_key(existing.observed_at)
    if in_ts > cur_ts:
        return 1
    if in_ts < cur_ts:
        return -1
    if _COVERAGE_RANK[incoming.completeness] > _COVERAGE_RANK[existing.completeness]:
        return 1
    if _COVERAGE_RANK[incoming.completeness] < _COVERAGE_RANK[existing.completeness]:
        return -1
    if incoming.parser_version > existing.parser_version:
        return 1
    if incoming.parser_version < existing.parser_version:
        return -1
    return 0


def _pick_fresher_provenance(
    existing: _ScalarProvenance | None,
    incoming: _ScalarProvenance | None,
) -> _ScalarProvenance | None:
    if incoming is None:
        return existing
    if existing is None:
        return incoming
    return incoming if _compare_provenance(incoming, existing) > 0 else existing


def _max_timestamp(ts_a: str | None, ts_b: str | None) -> str | None:
    if ts_a is None:
        return ts_b
    if ts_b is None:
        return ts_a
    return ts_a if utc_datetime_sort_key(ts_a) >= utc_datetime_sort_key(ts_b) else ts_b


def _pick_merged_coverage(
    cur_cov: CoverageEntry,
    in_cov: CoverageEntry,
    *,
    state: CoverageState,
    default_scope: str,
    default_view: str,
    default_observed_at: str,
) -> CoverageEntry:
    """Choose merged coverage scope/view/observed_at deterministically regardless of arrival order."""
    if state == "unknown":
        return CoverageEntry(state="unknown")
    cur_ts = utc_datetime_sort_key(cur_cov.observed_at) if cur_cov.observed_at else None
    in_ts = utc_datetime_sort_key(in_cov.observed_at) if in_cov.observed_at else None
    if cur_ts is not None and in_ts is not None:
        if in_ts > cur_ts:
            winner = in_cov
        elif cur_ts > in_ts:
            winner = cur_cov
        else:
            # Deterministic lexical tie-break by (scope, view) for full commutativity.
            cur_key = (cur_cov.scope or "", cur_cov.view or "")
            in_key = (in_cov.scope or "", in_cov.view or "")
            winner = in_cov if in_key >= cur_key else cur_cov
    elif in_ts is not None:
        winner = in_cov
    else:
        winner = cur_cov
    return _make_coverage(
        state,
        scope=winner.scope or default_scope,
        view=winner.view or default_view,
        observed_at=winner.observed_at or default_observed_at,
    )


def _section_update_mode(
    existing: _OrderSectionState,
    incoming_cov: CoverageEntry,
    incoming_parser_version: str,
    *,
    is_initial: bool,
    explicit_correction: bool,
) -> Literal["replace", "replace_tie", "merge", "ignore"]:
    """Decide whether an incoming order section replaces, merges by key, or is ignored."""
    if is_initial or explicit_correction:
        return "replace"
    if incoming_cov.state == "unknown":
        return "ignore"
    if existing.coverage.state == "unknown":
        if (
            existing.freshness_at is not None
            and incoming_cov.observed_at is not None
            and utc_datetime_sort_key(incoming_cov.observed_at)
            <= utc_datetime_sort_key(existing.freshness_at)
        ):
            return "ignore"
        return "replace"

    assert incoming_cov.observed_at is not None
    cur_obs = existing.freshness_at or existing.coverage.observed_at
    assert cur_obs is not None
    in_ts = utc_datetime_sort_key(incoming_cov.observed_at)
    cur_ts = utc_datetime_sort_key(cur_obs)
    in_rank = _COVERAGE_RANK[incoming_cov.state]
    cur_rank = _COVERAGE_RANK[existing.coverage.state]
    same_scope = incoming_cov.scope == existing.coverage.scope and (
        not existing.observed_scopes or existing.observed_scopes == {incoming_cov.scope}
    )

    if not same_scope:
        # Different scope never erases entries observed in another scope.
        return "merge"

    # Same-scope partial + partial always merges by key regardless of arrival order,
    # using per-entry freshness so newer facts win while unseen entries from earlier captures survive.
    if incoming_cov.state == "partial" and existing.coverage.state == "partial":
        return "merge"

    if in_ts < cur_ts:
        # Stale observation only wins if it upgrades partial -> complete in the same scope.
        if in_rank > cur_rank:
            return "replace"
        return "ignore"

    if incoming_cov.state == "complete":
        if in_ts > cur_ts or in_rank > cur_rank:
            return "replace"
        # Tied timestamp + complete in same scope: total order by parser_version.
        if incoming_parser_version != existing.parser_version:
            return "replace" if incoming_parser_version > existing.parser_version else "ignore"
        # Equal timestamp/parser/scope/complete: break ties canonically for commutativity.
        return "replace_tie"

    # Incoming is partial while existing is complete in the same scope: preserve complete view.
    return "ignore"


def _section_can_replace(
    existing: _OrderSectionState,
    incoming_cov: CoverageEntry,
    incoming_parser_version: str,
    *,
    explicit_correction: bool,
) -> bool:
    if explicit_correction:
        return True
    if incoming_cov.state == "unknown":
        return False
    if existing.coverage.state == "unknown":
        return True
    in_rank = _COVERAGE_RANK[incoming_cov.state]
    cur_rank = _COVERAGE_RANK[existing.coverage.state]
    if in_rank > cur_rank:
        return True
    if in_rank < cur_rank:
        return False
    assert incoming_cov.observed_at is not None
    cur_obs = existing.freshness_at or existing.coverage.observed_at
    assert cur_obs is not None
    in_ts = utc_datetime_sort_key(incoming_cov.observed_at)
    cur_ts = utc_datetime_sort_key(cur_obs)
    if in_ts < cur_ts:
        return False
    if in_ts > cur_ts:
        return True
    return incoming_parser_version > existing.parser_version


def _make_coverage(
    state: CoverageState,
    *,
    scope: str,
    view: str,
    observed_at: str,
) -> CoverageEntry:
    if state == "unknown":
        return CoverageEntry(state="unknown")
    return CoverageEntry(state=state, scope=scope, view=view, observed_at=observed_at)


def _bind_source_id(
    stream: _StreamState,
    kind: EntityKind,
    local_id: str,
    source_id: str,
) -> None:
    stream.source_id_index[(kind, source_id)] = local_id
    stream.local_id_source_reservations[(kind, local_id)] = source_id


def _unbind_source_id(
    stream: _StreamState,
    kind: EntityKind,
    local_id: str,
    old_source_id: str | None,
) -> None:
    if old_source_id is not None and stream.source_id_index.get((kind, old_source_id)) == local_id:
        del stream.source_id_index[(kind, old_source_id)]
    if stream.local_id_source_reservations.get((kind, local_id)) == old_source_id:
        del stream.local_id_source_reservations[(kind, local_id)]


def _mint_local_id(
    stream: _StreamState,
    kind: EntityKind,
    *,
    extra_reserved: set[str] | frozenset[str] = frozenset(),
) -> str:
    prefix = _KIND_PREFIX[kind]
    indexed_for_kind = {lid for (k, _), lid in stream.source_id_index.items() if k == kind}
    reserved_for_kind = {lid for (k, lid) in stream.local_id_source_reservations if k == kind}
    referenced_for_kind = stream.referenced_local_ids[kind]
    blocked = indexed_for_kind | reserved_for_kind | referenced_for_kind | set(extra_reserved)
    while True:
        stream.local_id_counters[kind] += 1
        candidate = f"{prefix}{stream.local_id_counters[kind]}"
        if kind == "order":
            if candidate not in stream.orders and candidate not in blocked:
                return candidate
        else:
            if (kind, candidate) not in stream.payments and candidate not in blocked:
                return candidate


def _mint_line_id(order: _OrderEntityState, used_ids: set[str]) -> str:
    while True:
        order.line_counter += 1
        candidate = f"l{order.line_counter}"
        if candidate not in used_ids:
            used_ids.add(candidate)
            return candidate


def _resolve_order_identity(
    stream: _StreamState,
    *,
    local_id: str | None,
    source_id: str | None,
    extra_reserved: set[str] | frozenset[str] = frozenset(),
) -> tuple[str, _OrderEntityState | None]:
    by_source = stream.source_id_index.get(("order", source_id)) if source_id is not None else None
    if local_id is not None and source_id is not None:
        if by_source is not None and by_source != local_id:
            raise single_issue_error("ambiguous_entity_identity")
        reserved_src = stream.local_id_source_reservations.get(("order", local_id))
        if reserved_src is not None and reserved_src != source_id:
            raise single_issue_error("ambiguous_entity_identity")
        existing = stream.orders.get(local_id)
        if existing is not None and existing.source_id is not None and existing.source_id != source_id:
            raise single_issue_error("ambiguous_entity_identity")
        return local_id, existing
    if source_id is not None:
        if by_source is not None:
            return by_source, stream.orders.get(by_source)
        return _mint_local_id(stream, "order", extra_reserved=extra_reserved), None
    assert local_id is not None
    existing = stream.orders.get(local_id)
    reserved_src = stream.local_id_source_reservations.get(("order", local_id))
    if existing is None and reserved_src is not None:
        raise single_issue_error("ambiguous_entity_identity")
    return local_id, existing


def _resolve_existing_entity_for_action(
    stream: _StreamState,
    *,
    kind: EntityKind,
    local_id: str | None,
    source_id: str | None,
) -> tuple[str, _OrderEntityState | _PaymentEntityState]:
    by_source = stream.source_id_index.get((kind, source_id)) if source_id is not None else None
    if local_id is not None and source_id is not None and by_source is not None and by_source != local_id:
        raise single_issue_error("ambiguous_entity_identity")
    if local_id is not None and source_id is not None:
        reserved_src = stream.local_id_source_reservations.get((kind, local_id))
        if reserved_src is not None and reserved_src != source_id:
            raise single_issue_error("ambiguous_entity_identity")
    target_id = local_id if local_id is not None else by_source
    if target_id is None:
        raise single_issue_error("unknown_entity")
    if kind == "order":
        entity: _OrderEntityState | _PaymentEntityState | None = stream.orders.get(target_id)
    else:
        entity = stream.payments.get((kind, target_id))
    if entity is None:
        raise single_issue_error("unknown_entity")
    if source_id is not None and entity.source_id is not None and entity.source_id != source_id:
        raise single_issue_error("ambiguous_entity_identity")
    return target_id, entity


def _resolve_order_link(
    stream: _StreamState,
    link_in: OrderLinkInput,
) -> OrderLink:
    if link_in.order_id is not None and link_in.order_source_id is not None:
        by_source = stream.source_id_index.get(("order", link_in.order_source_id))
        if by_source is not None and by_source != link_in.order_id:
            raise single_issue_error("ambiguous_entity_identity")
        reserved_src = stream.local_id_source_reservations.get(("order", link_in.order_id))
        if reserved_src is not None and reserved_src != link_in.order_source_id:
            raise single_issue_error("ambiguous_entity_identity")
        existing_order = stream.orders.get(link_in.order_id)
        if (
            existing_order is not None
            and existing_order.source_id is not None
            and existing_order.source_id != link_in.order_source_id
        ):
            raise single_issue_error("ambiguous_entity_identity")
        order_id = link_in.order_id
        _bind_source_id(stream, "order", order_id, link_in.order_source_id)
    elif link_in.order_id is not None:
        order_id = link_in.order_id
    else:
        assert link_in.order_source_id is not None
        existing_id = stream.source_id_index.get(("order", link_in.order_source_id))
        if existing_id is None:
            existing_id = _mint_local_id(stream, "order")
            _bind_source_id(stream, "order", existing_id, link_in.order_source_id)
        order_id = existing_id
    stream.referenced_local_ids["order"].add(order_id)
    kwargs: dict[str, Any] = {
        "order_id": order_id,
        "state": link_in.state,
        "basis": link_in.basis,
    }
    if "amount" in link_in.model_fields_set:
        kwargs["amount"] = link_in.amount
    return OrderLink(**kwargs)


def _merge_keyed_delivery_groups(
    existing: tuple[DeliveryGroup, ...] | None,
    incoming: tuple[DeliveryGroup, ...],
    *,
    prov_cmp: int,
) -> tuple[DeliveryGroup, ...]:
    if not existing:
        return tuple(sorted(incoming, key=lambda g: g.id))
    by_id: dict[str, DeliveryGroup] = {grp.id: grp for grp in existing}
    for grp in incoming:
        cur = by_id.get(grp.id)
        if cur is None:
            by_id[grp.id] = grp
            continue
        inc_wins = prov_cmp > 0 or (
            prov_cmp == 0 and _canonical_value_key(grp) > _canonical_value_key(cur)
        )
        if inc_wins:
            merged_lines = grp.lines if grp.lines is not None else cur.lines
            by_id[grp.id] = DeliveryGroup(id=grp.id, status=grp.status, lines=merged_lines)
        elif cur.lines is None and grp.lines is not None:
            by_id[grp.id] = DeliveryGroup(id=cur.id, status=cur.status, lines=grp.lines)
    return tuple(by_id[k] for k in sorted(by_id.keys()))


def _merge_keyed_planned_tenders(
    existing: tuple[PlannedTender, ...] | None,
    incoming: tuple[PlannedTender, ...],
    *,
    prov_cmp: int,
) -> tuple[PlannedTender, ...]:
    if not existing:
        return tuple(sorted(incoming, key=lambda pt: pt.id))
    by_id: dict[str, PlannedTender] = {pt.id: pt for pt in existing}
    for pt in incoming:
        cur = by_id.get(pt.id)
        if cur is None:
            by_id[pt.id] = pt
            continue
        inc_wins = prov_cmp > 0 or (
            prov_cmp == 0 and _canonical_value_key(pt) > _canonical_value_key(cur)
        )
        if cur.type != pt.type:
            # Never combine amount/network/last4 across incompatible tender types.
            if inc_wins:
                by_id[pt.id] = pt
            continue
        if inc_wins:
            by_id[pt.id] = PlannedTender(
                id=pt.id,
                type=pt.type,
                amount=pt.amount if pt.amount is not None else cur.amount,
                network=pt.network if pt.network is not None else cur.network,
                last4=pt.last4 if pt.last4 is not None else cur.last4,
            )
        else:
            by_id[pt.id] = PlannedTender(
                id=cur.id,
                type=cur.type,
                amount=cur.amount if cur.amount is not None else pt.amount,
                network=cur.network if cur.network is not None else pt.network,
                last4=cur.last4 if cur.last4 is not None else pt.last4,
            )
    return tuple(by_id[k] for k in sorted(by_id.keys()))


def _merge_keyed_adjustments(
    existing: tuple[OrderAdjustment, ...] | None,
    incoming: tuple[OrderAdjustment, ...],
    *,
    prov_cmp: int,
) -> tuple[OrderAdjustment, ...]:
    """Merge adjustments across partial/different-scope captures while preserving repeated entries."""
    del prov_cmp  # Adjustments lack stable per-row IDs; preserve distinct/repeated entries as a multiset.
    if not existing:
        return tuple(sorted(incoming, key=_canonical_value_key))
    counts_cur: dict[str, int] = {}
    sample: dict[str, OrderAdjustment] = {}
    for adj in existing:
        k = _canonical_value_key(adj)
        counts_cur[k] = counts_cur.get(k, 0) + 1
        sample[k] = adj
    counts_inc: dict[str, int] = {}
    for adj in incoming:
        k = _canonical_value_key(adj)
        counts_inc[k] = counts_inc.get(k, 0) + 1
        sample[k] = adj
    merged: list[OrderAdjustment] = []
    for k in sorted(sample.keys()):
        n = max(counts_cur.get(k, 0), counts_inc.get(k, 0))
        merged.extend([sample[k]] * n)
    return tuple(merged)


def _total_group_key(tot: OrderTotal) -> tuple[str, str, str | None, str, str]:
    return (tot.label, tot.scope, tot.delivery_group_id, tot.basis, tot.value.currency)


def _merge_totals_multiset(
    cur_items: list[OrderTotal],
    inc_items: list[OrderTotal],
) -> list[OrderTotal]:
    counts_cur: dict[str, int] = {}
    sample: dict[str, OrderTotal] = {}
    for tot in cur_items:
        k = _canonical_value_key(tot)
        counts_cur[k] = counts_cur.get(k, 0) + 1
        sample[k] = tot
    counts_inc: dict[str, int] = {}
    for tot in inc_items:
        k = _canonical_value_key(tot)
        counts_inc[k] = counts_inc.get(k, 0) + 1
        sample[k] = tot
    out: list[OrderTotal] = []
    for k in sorted(sample.keys()):
        out.extend([sample[k]] * max(counts_cur.get(k, 0), counts_inc.get(k, 0)))
    return out


def _merge_keyed_totals(
    existing: tuple[OrderTotal, ...] | None,
    incoming: tuple[OrderTotal, ...],
    *,
    incoming_prov: _ScalarProvenance,
    group_provs: dict[tuple[str, str, str | None, str, str], _ScalarProvenance],
) -> tuple[OrderTotal, ...]:
    """Merge totals using per-key freshness while preserving repeated same-key totals."""
    if not existing:
        for tot in incoming:
            gk = _total_group_key(tot)
            picked = _pick_fresher_provenance(group_provs.get(gk), incoming_prov)
            if picked is not None:
                group_provs[gk] = picked
        return tuple(sorted(incoming, key=_canonical_value_key))

    cur_groups: dict[tuple[str, str, str | None, str, str], list[OrderTotal]] = {}
    for tot in existing:
        cur_groups.setdefault(_total_group_key(tot), []).append(tot)
    inc_groups: dict[tuple[str, str, str | None, str, str], list[OrderTotal]] = {}
    for tot in incoming:
        inc_groups.setdefault(_total_group_key(tot), []).append(tot)

    merged_all: list[OrderTotal] = []
    for gk in sorted(set(cur_groups.keys()) | set(inc_groups.keys())):
        cur_list = cur_groups.get(gk)
        inc_list = inc_groups.get(gk)
        if cur_list is None:
            assert inc_list is not None
            merged_all.extend(inc_list)
            picked = _pick_fresher_provenance(group_provs.get(gk), incoming_prov)
            if picked is not None:
                group_provs[gk] = picked
            continue
        if inc_list is None:
            merged_all.extend(cur_list)
            continue

        cur_gp = group_provs.get(gk)
        g_cmp = 1 if cur_gp is None else _compare_provenance(incoming_prov, cur_gp)
        if len(cur_list) == 1 and len(inc_list) == 1:
            cur_t = cur_list[0]
            inc_t = inc_list[0]
            if g_cmp > 0 or (
                g_cmp == 0 and _canonical_value_key(inc_t) > _canonical_value_key(cur_t)
            ):
                merged_all.append(inc_t)
            else:
                merged_all.append(cur_t)
            picked = _pick_fresher_provenance(cur_gp, incoming_prov)
            if picked is not None:
                group_provs[gk] = picked
        elif len(inc_list) >= len(cur_list) and g_cmp > 0:
            # Complete/larger fresher replacement of a repeated group; preserve exact counts.
            merged_all.extend(inc_list)
            group_provs[gk] = incoming_prov
        else:
            # Partial subset of repeated totals: merge as multiset without duplicating/clobbering.
            merged_all.extend(_merge_totals_multiset(cur_list, inc_list))
            picked = _pick_fresher_provenance(cur_gp, incoming_prov)
            if picked is not None:
                group_provs[gk] = picked
    return tuple(sorted(merged_all, key=_canonical_value_key))


def _merge_link_entries(
    existing: tuple[Any, ...] | None,
    incoming: tuple[Any, ...],
    *,
    key_fn: Any,
    prov_cmp: int,
    allow_append: bool = True,
) -> tuple[Any, ...]:
    """Conservatively merge non-corrective link tuples commutatively without withdrawing or demoting."""
    if existing is None:
        return incoming
    if not existing:
        return incoming if allow_append else existing
    by_key: dict[Any, Any] = {key_fn(lnk): lnk for lnk in existing}
    for inc in incoming:
        k = key_fn(inc)
        cur = by_key.get(k)
        if cur is None:
            if allow_append:
                by_key[k] = inc
            continue
        # Never demote confirmed -> candidate without explicit correction.
        if cur.state == "confirmed" and inc.state == "candidate":
            continue
        promote = cur.state == "candidate" and inc.state == "confirmed"
        merged_state = "confirmed" if (cur.state == "confirmed" or inc.state == "confirmed") else "candidate"
        if promote:
            merged_basis = inc.basis
        elif prov_cmp > 0:
            merged_basis = inc.basis
        elif prov_cmp < 0:
            merged_basis = cur.basis
        else:
            merged_basis = max(cur.basis, inc.basis)

        # On promotion (candidate -> confirmed), NEVER carry over unconfirmed candidate
        # allocation shares or line quantities; retain only fields supported by confirmed evidence.
        if promote:
            has_amt_field = "amount" in inc.model_fields_set or inc.amount is not None
            merged_amt = inc.amount
        else:
            cur_amt = cur.amount
            inc_amt = inc.amount
            has_amt_field = (
                "amount" in cur.model_fields_set
                or "amount" in inc.model_fields_set
                or cur_amt is not None
                or inc_amt is not None
            )
            if cur_amt is None:
                merged_amt = inc_amt
            elif inc_amt is None:
                merged_amt = cur_amt
            elif prov_cmp > 0:
                merged_amt = inc_amt
            elif prov_cmp < 0:
                merged_amt = cur_amt
            else:
                merged_amt = (
                    inc_amt
                    if _canonical_value_key(inc_amt) > _canonical_value_key(cur_amt)
                    else cur_amt
                )

        if isinstance(cur, OrderLink):
            kwargs: dict[str, Any] = {
                "order_id": cur.order_id,
                "state": merged_state,
                "basis": merged_basis,
            }
            if has_amt_field:
                kwargs["amount"] = merged_amt
            by_key[k] = OrderLink(**kwargs)
        elif isinstance(cur, LineLink):
            kwargs = {
                "order_id": cur.order_id,
                "line_id": cur.line_id,
                "state": merged_state,
                "basis": merged_basis,
            }
            if has_amt_field:
                kwargs["amount"] = merged_amt
            if promote:
                if "quantity" in inc.model_fields_set or inc.quantity is not None:
                    kwargs["quantity"] = inc.quantity
            else:
                cur_qty = cur.quantity
                inc_qty = inc.quantity
                if (
                    "quantity" in cur.model_fields_set
                    or "quantity" in inc.model_fields_set
                    or cur_qty is not None
                    or inc_qty is not None
                ):
                    if cur_qty is None:
                        kwargs["quantity"] = inc_qty
                    elif inc_qty is None:
                        kwargs["quantity"] = cur_qty
                    elif prov_cmp > 0:
                        kwargs["quantity"] = inc_qty
                    elif prov_cmp < 0:
                        kwargs["quantity"] = cur_qty
                    else:
                        kwargs["quantity"] = max(cur_qty, inc_qty)
            by_key[k] = LineLink(**kwargs)
        elif isinstance(cur, DeliveryGroupLink):
            kwargs = {
                "order_id": cur.order_id,
                "delivery_group_id": cur.delivery_group_id,
                "state": merged_state,
                "basis": merged_basis,
            }
            if has_amt_field:
                kwargs["amount"] = merged_amt
            by_key[k] = DeliveryGroupLink(**kwargs)
        elif isinstance(cur, ChargeLink):
            kwargs = {
                "charge_id": cur.charge_id,
                "state": merged_state,
                "basis": merged_basis,
            }
            if has_amt_field:
                kwargs["amount"] = merged_amt
            by_key[k] = ChargeLink(**kwargs)
    return tuple(by_key[k] for k in sorted(by_key.keys()))


def _build_order_pending_record(
    stream: _StreamState,
    order: _OrderEntityState,
    *,
    rev: int,
    observed_at: str,
    explicit_retracted: bool | None,
) -> PendingRecord:
    coverage = OrderCoverage(
        lines=order.lines.coverage,
        payments=order.payments_coverage,
        planned_tenders=order.planned_tenders.coverage,
        delivery_groups=(
            order.delivery_groups.coverage if order.delivery_groups.in_public_coverage else None
        ),
        adjustments=order.adjustments.coverage if order.adjustments.in_public_coverage else None,
        totals=order.totals.coverage if order.totals.in_public_coverage else None,
    )
    val_err: NormalizationError | None = None
    try:
        data = OrderData(
            placed=order.placed,
            status=order.status,
            currency=order.currency,
            lines=order.lines.value,
            delivery_groups=order.delivery_groups.value,
            adjustments=order.adjustments.value,
            planned_tenders=order.planned_tenders.value,
            totals=order.totals.value,
            coverage=coverage,
            merchant=order.merchant,
        )
        return PendingRecord(
            source=stream.source,
            store_id=stream.store_id,
            kind="order",
            id=order.local_id,
            rev=rev,
            source_id=order.source_id,
            observed_at=observed_at,
            retracted=explicit_retracted,
            data=data,
            extensions=order.extensions,
        )
    except ValidationError as exc:
        val_err = NormalizationError(redact_pydantic_error(exc))
    raise val_err


def _build_payment_pending_record(
    stream: _StreamState,
    payment: _PaymentEntityState,
    *,
    rev: int,
    observed_at: str,
    explicit_retracted: bool | None,
) -> PendingRecord:
    val_err: NormalizationError | None = None
    try:
        if payment.kind == "charge":
            assert isinstance(payment.links, ChargeLinks)
            data: ChargeData | RefundData = ChargeData(
                status=payment.status,
                date=payment.date,
                amount=payment.amount_obj,
                tender=payment.tender,
                view=payment.view,
                links=payment.links,
            )
        else:
            assert isinstance(payment.links, RefundLinks)
            data = RefundData(
                status=payment.status,
                date=payment.date,
                amount=payment.amount_obj,
                tender=payment.tender,
                view=payment.view,
                links=payment.links,
            )
        return PendingRecord(
            source=stream.source,
            store_id=stream.store_id,
            kind=payment.kind,
            id=payment.local_id,
            rev=rev,
            source_id=payment.source_id,
            observed_at=observed_at,
            retracted=explicit_retracted,
            data=data,
            extensions=payment.extensions,
        )
    except ValidationError as exc:
        val_err = NormalizationError(redact_pydantic_error(exc))
    raise val_err


def _section_state_for_input(
    obs: ManualObservation,
    order_in: ObservedOrderInput,
    section_name: str,
    value: Any,
    explicit_cov: CoverageState | None,
    *,
    section_scope: str,
) -> CoverageEntry:
    if value is None:
        return CoverageEntry(state="unknown")
    if explicit_cov is not None:
        state = explicit_cov
    elif section_name == "planned_tenders" and any(pt.amount is None for pt in value):
        state = "partial"
    elif obs.completeness == "unknown":
        state = "partial"
    else:
        state = obs.completeness
    return _make_coverage(state, scope=section_scope, view=obs.view, observed_at=obs.observed_at)


def _merge_single_line(
    existing_line: OrderLine | None,
    line_in: ObservedOrderLineInput,
    resolved_id: str,
    *,
    explicit_correction: bool,
    incoming_prov: _ScalarProvenance,
    line_field_provs: dict[str, _ScalarProvenance],
) -> OrderLine:
    fset = line_in.model_fields_set

    def _pick(field_name: str, current: Any, incoming: Any) -> Any:
        if field_name not in fset:
            return current
        if incoming is None:
            if explicit_correction:
                line_field_provs[field_name] = incoming_prov
                return None
            return current
        cur_prov = line_field_provs.get(field_name)
        if _should_replace_scalar(
            current,
            cur_prov,
            incoming,
            incoming_prov,
            explicit_correction=explicit_correction,
        ):
            line_field_provs[field_name] = incoming_prov
            return incoming
        return current

    title = _pick("title", existing_line.title if existing_line else None, line_in.title)
    quantity = _pick("quantity", existing_line.quantity if existing_line else None, line_in.quantity)
    cancelled_quantity = _pick(
        "cancelled_quantity",
        existing_line.cancelled_quantity if existing_line else None,
        line_in.cancelled_quantity,
    )
    unit_price = _pick(
        "unit_price",
        existing_line.unit_price if existing_line else None,
        line_in.unit_price,
    )
    extended_price = _pick(
        "extended_price",
        existing_line.extended_price if existing_line else None,
        line_in.extended_price,
    )
    product_ids = _pick(
        "product_ids",
        existing_line.product_ids if existing_line else None,
        line_in.product_ids,
    )
    val_err: NormalizationError | None = None
    try:
        return OrderLine(
            id=resolved_id,
            title=title,
            quantity=quantity,
            cancelled_quantity=cancelled_quantity,
            unit_price=unit_price,
            extended_price=extended_price,
            product_ids=product_ids,
        )
    except ValidationError as exc:
        val_err = NormalizationError(redact_pydantic_error(exc))
    raise val_err


def _merge_tender_fields(
    current: TenderHint | None,
    incoming: TenderHint | None,
    *,
    incoming_prov: _ScalarProvenance,
    type_prov: _ScalarProvenance | None,
    network_prov: _ScalarProvenance | None,
    last4_prov: _ScalarProvenance | None,
    explicit_correction: bool,
) -> tuple[
    TenderHint | None,
    _ScalarProvenance | None,
    _ScalarProvenance | None,
    _ScalarProvenance | None,
]:
    """Merge TenderHint subfields (type, network, last4) with independent per-subfield provenance."""
    if incoming is None:
        if explicit_correction:
            return None, incoming_prov, incoming_prov, incoming_prov
        return current, type_prov, network_prov, last4_prov

    if current is None:
        if not explicit_correction and type_prov is not None:
            if _compare_provenance(incoming_prov, type_prov) <= 0:
                return None, type_prov, network_prov, last4_prov
        return (
            incoming,
            incoming_prov,
            incoming_prov if incoming.network is not None else None,
            incoming_prov if incoming.last4 is not None else None,
        )

    if explicit_correction:
        return (
            incoming,
            incoming_prov,
            incoming_prov if incoming.network is not None else None,
            incoming_prov if incoming.last4 is not None else None,
        )

    # Different tender type: replace whole tender only if incoming type is fresher/authoritative.
    if current.type != incoming.type:
        if _should_replace_scalar(
            current.type, type_prov, incoming.type, incoming_prov, explicit_correction=False
        ):
            return (
                incoming,
                incoming_prov,
                incoming_prov if incoming.network is not None else None,
                incoming_prov if incoming.last4 is not None else None,
            )
        return current, type_prov, network_prov, last4_prov

    # Same tender type: advance provenance ONLY for subfields actually observed in incoming!
    new_type_prov = _pick_fresher_provenance(type_prov, incoming_prov)
    new_network = current.network
    new_network_prov = network_prov
    if incoming.network is not None and _should_replace_scalar(
        current.network,
        network_prov,
        incoming.network,
        incoming_prov,
        explicit_correction=False,
    ):
        new_network = incoming.network
        new_network_prov = incoming_prov
    elif incoming.network is not None and incoming.network == current.network:
        new_network_prov = _pick_fresher_provenance(network_prov, incoming_prov)

    new_last4 = current.last4
    new_last4_prov = last4_prov
    if incoming.last4 is not None and _should_replace_scalar(
        current.last4,
        last4_prov,
        incoming.last4,
        incoming_prov,
        explicit_correction=False,
    ):
        new_last4 = incoming.last4
        new_last4_prov = incoming_prov
    elif incoming.last4 is not None and incoming.last4 == current.last4:
        new_last4_prov = _pick_fresher_provenance(last4_prov, incoming_prov)

    return (
        TenderHint(type=current.type, network=new_network, last4=new_last4),
        new_type_prov,
        new_network_prov,
        new_last4_prov,
    )


def _record_links_referenced_ids(
    stream: _StreamState,
    links_in: ObservedTransactionLinksInput | None,
) -> None:
    if links_in is None:
        return
    if links_in.orders:
        for olnk in links_in.orders:
            if olnk.order_id is not None:
                stream.referenced_local_ids["order"].add(olnk.order_id)
    if links_in.lines:
        for llnk in links_in.lines:
            stream.referenced_local_ids["order"].add(llnk.order_id)
            stream.referenced_line_ids.setdefault(llnk.order_id, set()).add(llnk.line_id)
    if links_in.delivery_groups:
        for dlnk in links_in.delivery_groups:
            stream.referenced_local_ids["order"].add(dlnk.order_id)
    if links_in.charges:
        for clnk in links_in.charges:
            stream.referenced_local_ids["charge"].add(clnk.charge_id)


class NormalizationEngine:
    """In-memory boundary merging manual normalized observations into revision-safe v1 snapshots.

    Keeps streams strictly isolated by `(source, store_id)`, enforces allowlisted inputs with
    redacted diagnostics, preserves exact Decimal values, leaves ambiguous cross-capture continuity
    unresolved for review, and emits unsequenced changes for storage (#5) to sequence atomically.
    """

    def __init__(
        self,
        *,
        validate_emitted: bool = True,
        validator: ContractValidator | None = None,
    ) -> None:
        self._validate_emitted = validate_emitted
        self._validator: ContractValidator | None = (
            validator if validator is not None else (create_contract_validator() if validate_emitted else None)
        )
        self._streams: dict[tuple[str, str], _StreamState] = {}

    def _get_or_create_stream(self, source: str, store_id: str) -> _StreamState:
        key = (source, store_id)
        if key not in self._streams:
            self._streams[key] = _StreamState(source=source, store_id=store_id)
        return self._streams[key]

    def _validate_candidate_record(self, record: PendingRecord) -> None:
        if not self._validate_emitted or self._validator is None:
            return
        public_dict = record.with_seq(1).to_public_dict()
        result = self._validator.validate_record(public_dict)
        if not result.ok:
            raise NormalizationError(redact_contract_errors(result.errors))

    def _ingest_into(
        self,
        streams: dict[tuple[str, str], _StreamState],
        observation: ManualObservation | Mapping[str, Any] | str | bytes,
    ) -> NormalizationOutcome:
        obs = parse_observation(observation)
        key = (obs.source, obs.store_id)
        original_stream = streams.get(key)
        staged = (
            copy.deepcopy(original_stream)
            if original_stream is not None
            else _StreamState(source=obs.source, store_id=obs.store_id)
        )

        changes: list[NormalizedChange] = []
        unresolved: list[UnresolvedObservation] = []
        review_flags: list[ReviewFlag] = []

        replay_key = _canonical_observation_replay_key(obs)
        prev_replay_obs_at = staged.processed_replays.get(replay_key)
        is_exact_historical_replay = prev_replay_obs_at is not None

        if not is_exact_historical_replay:
            if isinstance(obs, EmptyStoreInitObservation):
                if staged.orders or staged.payments:
                    raise single_issue_error("reused_store_id")
            elif isinstance(obs, OrderSnapshotObservation):
                multi = len(obs.orders) > 1
                reserved_order_ids = {o.local_id for o in obs.orders if o.local_id is not None}
                for order_in in obs.orders:
                    self._apply_order_input(
                        staged,
                        obs,
                        order_in,
                        multi_order=multi,
                        extra_reserved_order_ids=reserved_order_ids,
                        changes=changes,
                        unresolved=unresolved,
                        review_flags=review_flags,
                    )
            elif isinstance(obs, SparseSummaryObservation):
                if obs.order is not None:
                    reserved_order_ids = (
                        {obs.order.local_id} if obs.order.local_id is not None else set()
                    )
                    self._apply_order_input(
                        staged,
                        obs,
                        obs.order,
                        multi_order=False,
                        extra_reserved_order_ids=reserved_order_ids,
                        changes=changes,
                        unresolved=unresolved,
                        review_flags=review_flags,
                    )
                elif obs.payment is not None:
                    _record_links_referenced_ids(staged, obs.payment.links)
                    self._apply_payment_summary(
                        staged,
                        obs,
                        obs.payment,
                        changes=changes,
                    )
            elif isinstance(obs, PaymentEventsObservation):
                reserved_by_kind: dict[EntityKind, set[str]] = {"charge": set(), "refund": set()}
                for tx_in in obs.transactions:
                    if tx_in.local_id is not None:
                        reserved_by_kind[tx_in.resolved_kind].add(tx_in.local_id)
                    _record_links_referenced_ids(staged, tx_in.links)
                for idx, tx_in in enumerate(obs.transactions):
                    self._apply_transaction_input(
                        staged,
                        obs,
                        tx_in,
                        default_row_index=idx,
                        extra_reserved_ids=reserved_by_kind[tx_in.resolved_kind],
                        changes=changes,
                        unresolved=unresolved,
                        review_flags=review_flags,
                    )
            elif isinstance(obs, ReturnStatusObservation):
                # Status link alone produces zero refunds/charges; only explicit visible credit rows emit.
                reserved_refund_ids = {
                    row.local_id for row in obs.visible_credit_rows if row.local_id is not None
                }
                for row in obs.visible_credit_rows:
                    _record_links_referenced_ids(staged, row.links)
                for idx, tx_in in enumerate(obs.visible_credit_rows):
                    self._apply_transaction_input(
                        staged,
                        obs,
                        tx_in,
                        default_row_index=idx,
                        extra_reserved_ids=reserved_refund_ids,
                        changes=changes,
                        unresolved=unresolved,
                        review_flags=review_flags,
                    )
            elif isinstance(obs, LinkCorrectionObservation):
                if obs.orders:
                    for olnk in obs.orders:
                        if olnk.order_id is not None:
                            staged.referenced_local_ids["order"].add(olnk.order_id)
                if obs.lines:
                    for llnk in obs.lines:
                        staged.referenced_local_ids["order"].add(llnk.order_id)
                        staged.referenced_line_ids.setdefault(llnk.order_id, set()).add(
                            llnk.line_id
                        )
                if obs.delivery_groups:
                    for dlnk in obs.delivery_groups:
                        staged.referenced_local_ids["order"].add(dlnk.order_id)
                if obs.charges:
                    for clnk in obs.charges:
                        staged.referenced_local_ids["charge"].add(clnk.charge_id)
                self._apply_link_correction(staged, obs, changes=changes)
            elif isinstance(obs, EntityRetractionObservation):
                self._apply_retraction(staged, obs, changes=changes)
            elif isinstance(obs, EntityRestorationObservation):
                if obs.transaction is not None:
                    _record_links_referenced_ids(staged, obs.transaction.links)
                self._apply_restoration(staged, obs, changes=changes)

        for change in changes:
            self._validate_candidate_record(change.record)

        if changes:
            effect: Literal["emit", "noop", "unresolved"] = "emit"
        elif unresolved:
            effect = "unresolved"
        else:
            effect = "noop"

        if effect != "unresolved" and not is_exact_historical_replay:
            if prev_replay_obs_at is None or utc_datetime_sort_key(
                obs.observed_at
            ) < utc_datetime_sort_key(prev_replay_obs_at):
                staged.processed_replays[replay_key] = obs.observed_at

        staged.sanitized_observations.append(obs)
        staged.unresolved_observations.extend(unresolved)
        staged.review_flags.extend(review_flags)

        outcome = NormalizationOutcome(
            observation_id=obs.observation_id,
            replay_id=obs.replay_id,
            source=obs.source,
            store_id=obs.store_id,
            effect=effect,
            changes=tuple(changes),
            unresolved=tuple(unresolved),
            review_flags=tuple(review_flags),
            sanitized_observation=obs,
        )
        streams[key] = staged
        return outcome

    def ingest(
        self,
        observation: ManualObservation | Mapping[str, Any] | str | bytes,
    ) -> NormalizationOutcome:
        """Validate, allowlist, and deterministically merge one manual observation atomically."""
        return self._ingest_into(self._streams, observation)

    def ingest_batch(
        self,
        observations: Iterable[ManualObservation | Mapping[str, Any] | str | bytes],
    ) -> BatchNormalizationOutcome:
        """Ingest an ordered sequence of observations atomically across all touched streams."""
        staged_streams: dict[tuple[str, str], _StreamState] = {}
        outcomes: list[NormalizationOutcome] = []
        all_changes: list[NormalizedChange] = []
        all_unresolved: list[UnresolvedObservation] = []
        all_flags: list[ReviewFlag] = []

        # Populate staged copies lazily on first touch of each stream so untouched streams
        # avoid unnecessary deep copies while guaranteeing all-or-nothing rollback on error.
        class _LazyOverlay(dict[tuple[str, str], _StreamState]):
            def __init__(self, base: dict[tuple[str, str], _StreamState]) -> None:
                super().__init__()
                self._base = base

            def get(self, key: tuple[str, str], default: Any = None) -> Any:
                if key in self:
                    return self[key]
                return self._base.get(key, default)

        overlay = _LazyOverlay(self._streams)
        for item in observations:
            res = self._ingest_into(overlay, item)
            outcomes.append(res)
            all_changes.extend(res.changes)
            all_unresolved.extend(res.unresolved)
            all_flags.extend(res.review_flags)

        batch_outcome = BatchNormalizationOutcome(
            outcomes=tuple(outcomes),
            changes=tuple(all_changes),
            unresolved=tuple(all_unresolved),
            review_flags=tuple(all_flags),
        )
        staged_streams.update(overlay)
        self._streams.update(staged_streams)
        return batch_outcome

    def _apply_order_input(
        self,
        stream: _StreamState,
        obs: ManualObservation,
        order_in: ObservedOrderInput,
        *,
        multi_order: bool,
        extra_reserved_order_ids: set[str] | frozenset[str] = frozenset(),
        changes: list[NormalizedChange],
        unresolved: list[UnresolvedObservation],
        review_flags: list[ReviewFlag],
    ) -> None:
        # Preserve historical capture-to-entity bindings independently of current source_id ownership,
        # even if the old source_id was subsequently reassigned to a different order!
        if order_in.local_id is None and order_in.source_id is not None:
            hist_id = stream.capture_source_entity.get(
                (obs.replay_id, "order", obs.scope, order_in.source_id)
            )
            if hist_id is not None:
                cur_owner = stream.source_id_index.get(("order", order_in.source_id))
                if cur_owner != hist_id:
                    hist_ent = stream.orders.get(hist_id)
                    if hist_ent is not None and (
                        hist_ent.retracted
                        or hist_ent.restored_at is not None
                        or (hist_ent.source_id is not None and hist_ent.source_id != order_in.source_id)
                    ):
                        hist_ent.replay_ids.add(obs.replay_id)
                        return

        local_id, existing = _resolve_order_identity(
            stream,
            local_id=order_in.local_id,
            source_id=order_in.source_id,
            extra_reserved=extra_reserved_order_ids,
        )
        section_scope = (
            order_in.section_scope
            if order_in.section_scope is not None
            else (local_id if multi_order else obs.scope)
        )
        scalar_prov = _ScalarProvenance(
            observed_at=obs.observed_at,
            completeness=obs.completeness,
            parser_version=obs.parser_version,
        )
        fset = order_in.model_fields_set

        if existing is None:
            if order_in.status is None or order_in.currency is None:
                raise single_issue_error("missing_order_required_fields")
            unknown_cov = CoverageEntry(state="unknown")
            initial_placed = order_in.placed if "placed" in fset else obs.event_date
            state = _OrderEntityState(
                local_id=local_id,
                source_id=order_in.source_id,
                rev=0,
                retracted=False,
                retracted_at=None,
                observed_at=obs.observed_at,
                placed=initial_placed,
                placed_prov=scalar_prov if initial_placed is not None else None,
                status=order_in.status,
                status_prov=scalar_prov,
                currency=order_in.currency,
                currency_prov=scalar_prov,
                merchant=order_in.merchant,
                merchant_prov=scalar_prov if order_in.merchant is not None else None,
                extensions=order_in.extensions,
                extensions_prov=scalar_prov if order_in.extensions is not None else None,
                lines=_OrderSectionState(None, unknown_cov, True, obs.parser_version),
                delivery_groups=_OrderSectionState(None, unknown_cov, False, obs.parser_version),
                adjustments=_OrderSectionState(None, unknown_cov, False, obs.parser_version),
                planned_tenders=_OrderSectionState(None, unknown_cov, True, obs.parser_version),
                totals=_OrderSectionState(None, unknown_cov, False, obs.parser_version),
                payments_coverage=unknown_cov,
                payments_prov=None,
            )
            self._merge_order_sections_into_state(
                stream,
                obs,
                state,
                order_in,
                section_scope=section_scope,
                is_initial=True,
                unresolved=unresolved,
                review_flags=review_flags,
            )
            record = _build_order_pending_record(
                stream,
                state,
                rev=1,
                observed_at=obs.observed_at,
                explicit_retracted=None,
            )
            state.rev = 1
            state.observed_at = obs.observed_at
            state.replay_ids.add(obs.replay_id)
            state.last_record = record
            stream.orders[local_id] = state
            if state.source_id is not None:
                _bind_source_id(stream, "order", local_id, state.source_id)
                stream.capture_source_entity[
                    (obs.replay_id, "order", obs.scope, state.source_id)
                ] = local_id
            changes.append(
                NormalizedChange(
                    record=record,
                    observation_id=obs.observation_id,
                    replay_id=obs.replay_id,
                )
            )
            return

        if existing.retracted:
            if obs.replay_id in existing.replay_ids or (
                existing.retracted_at is not None
                and utc_datetime_sort_key(obs.observed_at)
                <= utc_datetime_sort_key(existing.retracted_at)
            ):
                return
            raise single_issue_error("entity_retracted")

        # Unseen ordinary observation predating the current restoration must not alter restored state.
        if (
            existing.restored_at is not None
            and not order_in.explicit_correction
            and utc_datetime_sort_key(obs.observed_at)
            < utc_datetime_sort_key(existing.restored_at)
        ):
            existing.replay_ids.add(obs.replay_id)
            return

        assert existing.last_record is not None
        prev_fingerprint = _strip_observed_at_for_fingerprint(existing.last_record)
        working = copy.deepcopy(existing)

        if order_in.source_id is not None and working.source_id is None:
            working.source_id = order_in.source_id

        if "placed" in fset:
            if _should_replace_scalar(
                working.placed,
                working.placed_prov,
                order_in.placed,
                scalar_prov,
                explicit_correction=order_in.explicit_correction,
            ):
                working.placed = order_in.placed
                working.placed_prov = scalar_prov
        elif obs.event_date is not None and working.placed is None and working.placed_prov is None:
            working.placed = obs.event_date
            working.placed_prov = scalar_prov

        if "status" in fset and order_in.status is not None and _should_replace_scalar(
            working.status,
            working.status_prov,
            order_in.status,
            scalar_prov,
            explicit_correction=order_in.explicit_correction,
        ):
            working.status = order_in.status
            working.status_prov = scalar_prov

        if "currency" in fset and order_in.currency is not None and _should_replace_scalar(
            working.currency,
            working.currency_prov,
            order_in.currency,
            scalar_prov,
            explicit_correction=order_in.explicit_correction,
        ):
            working.currency = order_in.currency
            working.currency_prov = scalar_prov

        if "merchant" in fset and _should_replace_scalar(
            working.merchant,
            working.merchant_prov,
            order_in.merchant,
            scalar_prov,
            explicit_correction=order_in.explicit_correction,
        ):
            working.merchant = order_in.merchant
            working.merchant_prov = scalar_prov

        if "extensions" in fset and _should_replace_scalar(
            working.extensions,
            working.extensions_prov,
            order_in.extensions,
            scalar_prov,
            explicit_correction=order_in.explicit_correction,
        ):
            working.extensions = order_in.extensions
            working.extensions_prov = scalar_prov

        self._merge_order_sections_into_state(
            stream,
            obs,
            working,
            order_in,
            section_scope=section_scope,
            is_initial=False,
            unresolved=unresolved,
            review_flags=review_flags,
        )

        next_observed_at = (
            obs.observed_at
            if order_in.explicit_correction
            or utc_datetime_sort_key(obs.observed_at) >= utc_datetime_sort_key(working.observed_at)
            else working.observed_at
        )
        candidate = _build_order_pending_record(
            stream,
            working,
            rev=working.rev + 1,
            observed_at=next_observed_at,
            explicit_retracted=None,
        )
        new_fingerprint = _strip_observed_at_for_fingerprint(candidate)
        if new_fingerprint == prev_fingerprint:
            # Unchanged semantic snapshot: emit no new public revision and preserve public
            # observed_at timestamps, while committing fresher internal provenance and mappings.
            existing.replay_ids.add(obs.replay_id)
            existing.line_source_id_map.update(working.line_source_id_map)
            existing.line_id_to_source_id.update(working.line_id_to_source_id)
            existing.line_capture_map.update(working.line_capture_map)
            existing.line_replay_ids.update(working.line_replay_ids)
            existing.line_counter = max(existing.line_counter, working.line_counter)
            for lid, fprovs in working.line_field_provs.items():
                cur_fprovs = existing.line_field_provs.setdefault(lid, {})
                for fname, fprov in fprovs.items():
                    picked = _pick_fresher_provenance(cur_fprovs.get(fname), fprov)
                    if picked is not None:
                        cur_fprovs[fname] = picked
            for gk, gprov in working.totals_group_provs.items():
                picked = _pick_fresher_provenance(existing.totals_group_provs.get(gk), gprov)
                if picked is not None:
                    existing.totals_group_provs[gk] = picked
            if order_in.source_id is not None:
                stream.capture_source_entity[
                    (obs.replay_id, "order", obs.scope, order_in.source_id)
                ] = existing.local_id
            existing.placed_prov = _pick_fresher_provenance(existing.placed_prov, working.placed_prov)
            status_prov = _pick_fresher_provenance(existing.status_prov, working.status_prov)
            assert status_prov is not None
            existing.status_prov = status_prov
            currency_prov = _pick_fresher_provenance(existing.currency_prov, working.currency_prov)
            assert currency_prov is not None
            existing.currency_prov = currency_prov
            existing.merchant_prov = _pick_fresher_provenance(
                existing.merchant_prov, working.merchant_prov
            )
            existing.extensions_prov = _pick_fresher_provenance(
                existing.extensions_prov, working.extensions_prov
            )
            existing.payments_prov = _pick_fresher_provenance(
                existing.payments_prov, working.payments_prov
            )
            for attr in ("lines", "delivery_groups", "adjustments", "planned_tenders", "totals"):
                cur_sec: _OrderSectionState = getattr(existing, attr)
                wrk_sec: _OrderSectionState = getattr(working, attr)
                cur_sec.observed_scopes.update(wrk_sec.observed_scopes)
                cur_fresh = cur_sec.freshness_at or cur_sec.coverage.observed_at
                wrk_fresh = wrk_sec.freshness_at or wrk_sec.coverage.observed_at
                if wrk_fresh is not None and (
                    cur_fresh is None
                    or utc_datetime_sort_key(wrk_fresh) > utc_datetime_sort_key(cur_fresh)
                ):
                    cur_sec.freshness_at = wrk_fresh
                    cur_sec.parser_version = wrk_sec.parser_version
            return

        working.rev += 1
        working.observed_at = next_observed_at
        working.replay_ids.add(obs.replay_id)
        working.last_record = candidate
        stream.orders[local_id] = working
        if working.source_id is not None:
            _bind_source_id(stream, "order", working.local_id, working.source_id)
            stream.capture_source_entity[
                (obs.replay_id, "order", obs.scope, working.source_id)
            ] = working.local_id
        changes.append(
            NormalizedChange(
                record=candidate,
                observation_id=obs.observation_id,
                replay_id=obs.replay_id,
            )
        )

    def _prune_dependent_order_references(
        self,
        stream: _StreamState,
        obs: ManualObservation,
        order: _OrderEntityState,
        fset: set[str],
        review_flags: list[ReviewFlag],
    ) -> None:
        """Prune dangling refs in unmodified dependent sections after an explicit correction."""
        current_line_ids = {ln.id for ln in (order.lines.value or ())}
        if "lines" in fset and "delivery_groups" not in fset and order.delivery_groups.value is not None:
            pruned_groups: list[DeliveryGroup] = []
            changed_dg = False
            for grp in order.delivery_groups.value:
                if grp.lines is None:
                    pruned_groups.append(grp)
                    continue
                kept_refs = tuple(ref for ref in grp.lines if ref.line_id in current_line_ids)
                if len(kept_refs) != len(grp.lines):
                    changed_dg = True
                pruned_groups.append(DeliveryGroup(id=grp.id, status=grp.status, lines=kept_refs))
            if changed_dg:
                order.delivery_groups.value = tuple(pruned_groups)
                review_flags.append(
                    ReviewFlag(
                        source=stream.source,
                        store_id=stream.store_id,
                        scope=obs.scope,
                        section="delivery_groups",
                        reason="pruned_dependent_references",
                        observation_id=obs.observation_id,
                        candidate_entity_ids=(order.local_id,),
                    )
                )

        if "lines" in fset and "adjustments" not in fset and order.adjustments.value is not None:
            kept_adj = tuple(
                adj
                for adj in order.adjustments.value
                if adj.line_id is None or adj.line_id in current_line_ids
            )
            if len(kept_adj) != len(order.adjustments.value):
                order.adjustments.value = kept_adj
                review_flags.append(
                    ReviewFlag(
                        source=stream.source,
                        store_id=stream.store_id,
                        scope=obs.scope,
                        section="adjustments",
                        reason="pruned_dependent_references",
                        observation_id=obs.observation_id,
                        candidate_entity_ids=(order.local_id,),
                    )
                )

        current_group_ids = {grp.id for grp in (order.delivery_groups.value or ())}
        if "delivery_groups" in fset and "adjustments" not in fset and order.adjustments.value is not None:
            kept_adj = tuple(
                adj
                for adj in order.adjustments.value
                if adj.delivery_group_id is None or adj.delivery_group_id in current_group_ids
            )
            if len(kept_adj) != len(order.adjustments.value):
                order.adjustments.value = kept_adj
                review_flags.append(
                    ReviewFlag(
                        source=stream.source,
                        store_id=stream.store_id,
                        scope=obs.scope,
                        section="adjustments",
                        reason="pruned_dependent_references",
                        observation_id=obs.observation_id,
                        candidate_entity_ids=(order.local_id,),
                    )
                )

        if "delivery_groups" in fset and "totals" not in fset and order.totals.value is not None:
            kept_totals = tuple(
                tot
                for tot in order.totals.value
                if tot.scope != "delivery_group" or tot.delivery_group_id in current_group_ids
            )
            if len(kept_totals) != len(order.totals.value):
                order.totals.value = kept_totals
                review_flags.append(
                    ReviewFlag(
                        source=stream.source,
                        store_id=stream.store_id,
                        scope=obs.scope,
                        section="totals",
                        reason="pruned_dependent_references",
                        observation_id=obs.observation_id,
                        candidate_entity_ids=(order.local_id,),
                    )
                )

        current_tender_ids = {pt.id for pt in (order.planned_tenders.value or ())}
        if "planned_tenders" in fset and "totals" not in fset and order.totals.value is not None:
            rebuilt_totals: list[OrderTotal] = []
            changed_tot = False
            for tot in order.totals.value:
                if tot.applied_tender_ids is None:
                    rebuilt_totals.append(tot)
                    continue
                kept_tids = tuple(tid for tid in tot.applied_tender_ids if tid in current_tender_ids)
                if len(kept_tids) != len(tot.applied_tender_ids):
                    changed_tot = True
                    rebuilt_totals.append(
                        OrderTotal(
                            label=tot.label,
                            value=tot.value,
                            scope=tot.scope,
                            basis=tot.basis,
                            delivery_group_id=tot.delivery_group_id,
                            applied_tender_ids=kept_tids or None,
                        )
                    )
                else:
                    rebuilt_totals.append(tot)
            if changed_tot:
                order.totals.value = tuple(rebuilt_totals)
                review_flags.append(
                    ReviewFlag(
                        source=stream.source,
                        store_id=stream.store_id,
                        scope=obs.scope,
                        section="totals",
                        reason="pruned_dependent_references",
                        observation_id=obs.observation_id,
                        candidate_entity_ids=(order.local_id,),
                    )
                )

    def _merge_order_sections_into_state(
        self,
        stream: _StreamState,
        obs: ManualObservation,
        order: _OrderEntityState,
        order_in: ObservedOrderInput,
        *,
        section_scope: str,
        is_initial: bool,
        unresolved: list[UnresolvedObservation],
        review_flags: list[ReviewFlag],
    ) -> None:
        fset = order_in.model_fields_set

        # 1. Lines section (with repeated-line preservation and cross-capture continuity checks)
        if "lines" in fset:
            in_lines_cov = _section_state_for_input(
                obs,
                order_in,
                "lines",
                order_in.lines,
                order_in.lines_coverage,
                section_scope=section_scope,
            )
            mode = _section_update_mode(
                order.lines,
                in_lines_cov,
                obs.parser_version,
                is_initial=is_initial,
                explicit_correction=order_in.explicit_correction,
            )
            if mode != "ignore":
                in_scope_set = {in_lines_cov.scope} if in_lines_cov.scope is not None else set()
                if order_in.lines is None:
                    if mode == "replace":
                        order.lines = _OrderSectionState(
                            None, in_lines_cov, True, obs.parser_version, obs.observed_at, set()
                        )
                        if order_in.explicit_correction:
                            order.line_field_provs.clear()
                else:
                    existing_line_ids = {ln.id for ln in (order.lines.value or ())}
                    is_replace = mode in ("replace", "replace_tie")
                    if mode == "replace_tie":
                        probe_order = copy.deepcopy(order)
                        probe_res = self._merge_order_lines(
                            stream,
                            obs,
                            probe_order,
                            order_in.lines,
                            replace_all=True,
                            explicit_correction=False,
                            unresolved=unresolved,
                            review_flags=review_flags,
                        )
                        if probe_res is not None:
                            probe_lines, probe_in_ids = probe_res
                            # Tied complete observations over identical line IDs merge complementary
                            # fields via per-field canonical precedence (100% commutative).
                            if probe_in_ids == existing_line_ids:
                                accept_tie = True
                            else:
                                # Different line sets on tied complete capture: compare fresh incoming vs existing.
                                fresh_order = copy.deepcopy(order)
                                fresh_order.lines = _OrderSectionState(
                                    None, CoverageEntry(state="unknown"), True, obs.parser_version
                                )
                                fresh_order.line_field_provs = {}
                                fresh_res = self._merge_order_lines(
                                    stream,
                                    obs,
                                    fresh_order,
                                    order_in.lines,
                                    replace_all=True,
                                    explicit_correction=False,
                                    unresolved=unresolved,
                                    review_flags=review_flags,
                                )
                                accept_tie = fresh_res is not None and (
                                    order.lines.value is None
                                    or _canonical_value_key(fresh_res[0])
                                    > _canonical_value_key(order.lines.value)
                                )
                                if accept_tie and fresh_res is not None:
                                    probe_order = fresh_order
                                    probe_lines = fresh_res[0]
                            if accept_tie:
                                order.line_source_id_map = probe_order.line_source_id_map
                                order.line_id_to_source_id = probe_order.line_id_to_source_id
                                order.line_capture_map = probe_order.line_capture_map
                                order.line_replay_ids = probe_order.line_replay_ids
                                order.line_counter = probe_order.line_counter
                                order.line_field_provs = probe_order.line_field_provs
                                order.lines = _OrderSectionState(
                                    probe_lines,
                                    in_lines_cov,
                                    True,
                                    obs.parser_version,
                                    _max_timestamp(
                                        order.lines.freshness_at or order.lines.coverage.observed_at,
                                        obs.observed_at,
                                    ),
                                    in_scope_set,
                                )
                    else:
                        merged_res = self._merge_order_lines(
                            stream,
                            obs,
                            order,
                            order_in.lines,
                            replace_all=is_replace,
                            explicit_correction=order_in.explicit_correction,
                            unresolved=unresolved,
                            review_flags=review_flags,
                        )
                        if merged_res is not None:
                            merged_lines, incoming_line_ids = merged_res
                            old_serialized = (
                                [ln.to_public_dict() for ln in order.lines.value]
                                if order.lines.value is not None
                                else None
                            )
                            new_serialized = [ln.to_public_dict() for ln in merged_lines]
                            same_lines = new_serialized == old_serialized
                            cur_fresh = order.lines.freshness_at or order.lines.coverage.observed_at
                            new_fresh = (
                                obs.observed_at
                                if order_in.explicit_correction
                                else _max_timestamp(cur_fresh, obs.observed_at)
                            )
                            new_scopes = (
                                set(in_scope_set)
                                if is_replace
                                else (set(order.lines.observed_scopes) | in_scope_set)
                            )
                            # Determine resulting coverage symmetrically when merging partial/different-scope updates.
                            if is_replace:
                                target_cov = in_lines_cov
                            else:
                                merged_ids = {ln.id for ln in merged_lines}
                                cur_cov = order.lines.coverage
                                cur_covers_all = (
                                    cur_cov.state == "complete" and merged_ids <= existing_line_ids
                                )
                                in_covers_all = (
                                    in_lines_cov.state == "complete"
                                    and merged_ids <= incoming_line_ids
                                )
                                if cur_covers_all and in_covers_all:
                                    target_cov = _pick_merged_coverage(
                                        cur_cov,
                                        in_lines_cov,
                                        state="complete",
                                        default_scope=section_scope,
                                        default_view=obs.view,
                                        default_observed_at=obs.observed_at,
                                    )
                                elif cur_covers_all:
                                    target_cov = cur_cov
                                elif in_covers_all:
                                    target_cov = in_lines_cov
                                else:
                                    target_cov = _pick_merged_coverage(
                                        cur_cov,
                                        in_lines_cov,
                                        state="partial",
                                        default_scope=section_scope,
                                        default_view=obs.view,
                                        default_observed_at=obs.observed_at,
                                    )
                            same_cov = target_cov.semantic_key() == order.lines.coverage.semantic_key()
                            new_pv = (
                                obs.parser_version
                                if (
                                    order_in.explicit_correction
                                    or cur_fresh is None
                                    or utc_datetime_sort_key(obs.observed_at)
                                    >= utc_datetime_sort_key(cur_fresh)
                                )
                                else order.lines.parser_version
                            )
                            if is_initial or not (same_lines and same_cov):
                                order.lines = _OrderSectionState(
                                    merged_lines,
                                    target_cov,
                                    True,
                                    new_pv,
                                    new_fresh,
                                    new_scopes,
                                )
                            elif cur_fresh is None or utc_datetime_sort_key(
                                obs.observed_at
                            ) > utc_datetime_sort_key(cur_fresh):
                                # Refresh coverage on working (only emitted if another field
                                # changes the snapshot; pure no-ops preserve existing coverage.observed_at
                                # and keep only freshness_at).
                                order.lines = _OrderSectionState(
                                    merged_lines,
                                    target_cov,
                                    True,
                                    obs.parser_version,
                                    obs.observed_at,
                                    new_scopes,
                                )
                            else:
                                order.lines.observed_scopes.update(new_scopes)

        # 2. Other structured sections: delivery_groups, adjustments, planned_tenders, totals
        section_specs: list[tuple[str, Any, CoverageState | None, bool]] = [
            ("delivery_groups", order_in.delivery_groups, order_in.delivery_groups_coverage, False),
            ("adjustments", order_in.adjustments, order_in.adjustments_coverage, False),
            ("planned_tenders", order_in.planned_tenders, order_in.planned_tenders_coverage, True),
            ("totals", order_in.totals, order_in.totals_coverage, False),
        ]
        for attr, in_val, explicit_cov, always_in_cov in section_specs:
            cov_field = f"{attr}_coverage"
            if attr not in fset and cov_field not in fset:
                continue
            existing_sec: _OrderSectionState = getattr(order, attr)
            if attr not in fset and explicit_cov == "unknown":
                if not existing_sec.in_public_coverage and existing_sec.value is None:
                    setattr(
                        order,
                        attr,
                        _OrderSectionState(
                            None, CoverageEntry(state="unknown"), True, obs.parser_version
                        ),
                    )
                continue
            in_cov = _section_state_for_input(
                obs,
                order_in,
                attr,
                in_val,
                explicit_cov,
                section_scope=section_scope,
            )
            include_cov = (
                always_in_cov
                or existing_sec.in_public_coverage
                or cov_field in fset
            )
            mode = _section_update_mode(
                existing_sec,
                in_cov,
                obs.parser_version,
                is_initial=is_initial,
                explicit_correction=order_in.explicit_correction,
            )
            if mode == "ignore":
                continue
            in_sec_scopes = {in_cov.scope} if in_cov.scope is not None else set()
            in_prov = _ScalarProvenance(
                observed_at=obs.observed_at,
                completeness=in_cov.state,
                parser_version=obs.parser_version,
            )
            if mode == "replace_tie":
                if in_val is not None and (
                    existing_sec.value is None
                    or _canonical_value_key(in_val) > _canonical_value_key(existing_sec.value)
                ):
                    setattr(
                        order,
                        attr,
                        _OrderSectionState(
                            in_val,
                            in_cov,
                            include_cov,
                            obs.parser_version,
                            obs.observed_at,
                            in_sec_scopes,
                        ),
                    )
                    if attr == "totals":
                        order.totals_group_provs = {
                            _total_group_key(tot): in_prov for tot in in_val
                        }
                continue
            if mode == "replace" or in_val is None:
                if mode == "replace":
                    setattr(
                        order,
                        attr,
                        _OrderSectionState(
                            in_val,
                            in_cov,
                            include_cov,
                            obs.parser_version,
                            obs.observed_at,
                            in_sec_scopes if in_val is not None else set(),
                        ),
                    )
                    if attr == "totals":
                        order.totals_group_provs = (
                            {_total_group_key(tot): in_prov for tot in in_val}
                            if in_val is not None
                            else {}
                        )
                continue

            # Keyed merge preserving unobserved entries across partial or different-scope views.
            cur_fresh = existing_sec.freshness_at or existing_sec.coverage.observed_at
            cur_prov = (
                _ScalarProvenance(
                    observed_at=cur_fresh,
                    completeness=existing_sec.coverage.state,
                    parser_version=existing_sec.parser_version,
                )
                if cur_fresh is not None
                else None
            )
            prov_cmp = 1 if cur_prov is None else _compare_provenance(in_prov, cur_prov)
            if attr == "delivery_groups":
                merged_val: Any = _merge_keyed_delivery_groups(
                    existing_sec.value, in_val, prov_cmp=prov_cmp
                )
            elif attr == "planned_tenders":
                merged_val = _merge_keyed_planned_tenders(
                    existing_sec.value, in_val, prov_cmp=prov_cmp
                )
            elif attr == "adjustments":
                merged_val = _merge_keyed_adjustments(
                    existing_sec.value, in_val, prov_cmp=prov_cmp
                )
            else:
                merged_val = _merge_keyed_totals(
                    existing_sec.value,
                    in_val,
                    incoming_prov=in_prov,
                    group_provs=order.totals_group_provs,
                )

            cur_cov = existing_sec.coverage
            if attr in ("delivery_groups", "planned_tenders"):
                cur_keys = {x.id for x in (existing_sec.value or ())}
                in_keys = {x.id for x in in_val}
                merged_keys = {x.id for x in merged_val}
                cur_covers_all = cur_cov.state == "complete" and merged_keys <= cur_keys
                in_covers_all = in_cov.state == "complete" and merged_keys <= in_keys
            else:
                cur_sorted = (
                    tuple(sorted(existing_sec.value, key=_canonical_value_key))
                    if existing_sec.value is not None
                    else ()
                )
                in_sorted = tuple(sorted(in_val, key=_canonical_value_key))
                cur_covers_all = (
                    cur_cov.state == "complete"
                    and existing_sec.value is not None
                    and _canonical_value_key(cur_sorted) == _canonical_value_key(merged_val)
                )
                in_covers_all = (
                    in_cov.state == "complete"
                    and _canonical_value_key(in_sorted) == _canonical_value_key(merged_val)
                )

            force_partial = attr == "planned_tenders" and any(
                pt.amount is None for pt in merged_val
            )
            if not force_partial and cur_covers_all and in_covers_all:
                target_cov = _pick_merged_coverage(
                    cur_cov,
                    in_cov,
                    state="complete",
                    default_scope=section_scope,
                    default_view=obs.view,
                    default_observed_at=obs.observed_at,
                )
            elif not force_partial and cur_covers_all:
                target_cov = cur_cov
            elif not force_partial and in_covers_all:
                target_cov = in_cov
            else:
                target_cov = _pick_merged_coverage(
                    cur_cov,
                    in_cov,
                    state="partial",
                    default_scope=section_scope,
                    default_view=obs.view,
                    default_observed_at=obs.observed_at,
                )
            new_fresh = _max_timestamp(cur_fresh, obs.observed_at)
            merged_scopes = set(existing_sec.observed_scopes) | in_sec_scopes
            setattr(
                order,
                attr,
                _OrderSectionState(
                    merged_val,
                    target_cov,
                    include_cov,
                    obs.parser_version if prov_cmp > 0 else existing_sec.parser_version,
                    new_fresh,
                    merged_scopes,
                ),
            )

        # 3. Optional payments_coverage on order
        if "payments_coverage" in fset and order_in.payments_coverage is not None:
            in_pay_cov = _make_coverage(
                order_in.payments_coverage,
                scope=section_scope,
                view=obs.view,
                observed_at=obs.observed_at,
            )
            existing_pay_sec = _OrderSectionState(
                None,
                order.payments_coverage,
                True,
                order.payments_prov.parser_version if order.payments_prov else obs.parser_version,
                order.payments_prov.observed_at if order.payments_prov else None,
            )
            if is_initial or _section_can_replace(
                existing_pay_sec,
                in_pay_cov,
                obs.parser_version,
                explicit_correction=order_in.explicit_correction,
            ):
                order.payments_coverage = in_pay_cov
                order.payments_prov = _ScalarProvenance(
                    observed_at=obs.observed_at,
                    completeness=obs.completeness,
                    parser_version=obs.parser_version,
                )

        # 4. Prune dangling references in unmodified dependent sections on explicit correction.
        if not is_initial and order_in.explicit_correction:
            self._prune_dependent_order_references(stream, obs, order, fset, review_flags)

    def _merge_order_lines(
        self,
        stream: _StreamState,
        obs: ManualObservation,
        order: _OrderEntityState,
        incoming_lines: tuple[ObservedOrderLineInput, ...],
        *,
        replace_all: bool,
        explicit_correction: bool,
        unresolved: list[UnresolvedObservation],
        review_flags: list[ReviewFlag],
    ) -> tuple[tuple[OrderLine, ...], set[str]] | None:
        existing_lines: tuple[OrderLine, ...] = order.lines.value or ()
        existing_by_id: dict[str, OrderLine] = {ln.id: ln for ln in existing_lines}
        used_ids: set[str] = (
            set(existing_by_id.keys())
            | set(order.line_source_id_map.values())
            | set(stream.referenced_line_ids.get(order.local_id, set()))
        )
        # Reserve explicit IDs appearing anywhere in this capture before minting anonymous IDs.
        for ln in incoming_lines:
            if ln.id is not None:
                used_ids.add(ln.id)
            elif ln.source_id is not None and ln.source_id in order.line_source_id_map:
                used_ids.add(order.line_source_id_map[ln.source_id])

        # Check for ambiguous cross-capture continuity on un-keyed lines first (before mutating).
        has_existing_lines = bool(existing_lines)
        is_new_capture = obs.replay_id not in order.line_replay_ids
        if has_existing_lines and is_new_capture and not explicit_correction:
            for idx, ln in enumerate(incoming_lines):
                row_idx = ln.capture_row_index if ln.capture_row_index is not None else idx
                if (
                    ln.id is None
                    and ln.source_id is None
                    and (obs.replay_id, row_idx) not in order.line_capture_map
                ):
                    unresolved.append(
                        UnresolvedObservation(
                            observation_id=obs.observation_id,
                            replay_id=obs.replay_id,
                            source=stream.source,
                            store_id=stream.store_id,
                            view=obs.view,
                            scope=obs.scope,
                            observed_at=obs.observed_at,
                            parser_version=obs.parser_version,
                            entity_kind="order",
                            section="lines",
                            reason="ambiguous_line_continuity",
                            candidate_entity_ids=(order.local_id,),
                        )
                    )
                    review_flags.append(
                        ReviewFlag(
                            source=stream.source,
                            store_id=stream.store_id,
                            scope=obs.scope,
                            section="lines",
                            reason="ambiguous_line_continuity",
                            observation_id=obs.observation_id,
                            candidate_entity_ids=(order.local_id,),
                        )
                    )
                    return None

        line_prov = _ScalarProvenance(
            observed_at=obs.observed_at,
            completeness=obs.completeness,
            parser_version=obs.parser_version,
        )
        if explicit_correction:
            order.line_field_provs.clear()

        resolved: list[OrderLine] = []
        seen_in_batch: set[str] = set()
        for idx, ln in enumerate(incoming_lines):
            row_idx = ln.capture_row_index if ln.capture_row_index is not None else idx
            if ln.id is not None:
                if (
                    ln.source_id is not None
                    and ln.source_id in order.line_source_id_map
                    and order.line_source_id_map[ln.source_id] != ln.id
                ):
                    raise single_issue_error("ambiguous_entity_identity")
                if (
                    ln.source_id is not None
                    and ln.id in order.line_id_to_source_id
                    and order.line_id_to_source_id[ln.id] != ln.source_id
                ):
                    raise single_issue_error("ambiguous_entity_identity")
                line_id = ln.id
                if ln.source_id is not None:
                    order.line_source_id_map[ln.source_id] = line_id
                    order.line_id_to_source_id[line_id] = ln.source_id
            elif ln.source_id is not None:
                existing_line_id = order.line_source_id_map.get(ln.source_id)
                if existing_line_id is not None:
                    line_id = existing_line_id
                else:
                    line_id = _mint_line_id(order, used_ids)
                    order.line_source_id_map[ln.source_id] = line_id
                    order.line_id_to_source_id[line_id] = ln.source_id
            else:
                mapped_id = order.line_capture_map.get((obs.replay_id, row_idx))
                if mapped_id is not None:
                    line_id = mapped_id
                else:
                    line_id = _mint_line_id(order, used_ids)
                    order.line_capture_map[(obs.replay_id, row_idx)] = line_id
                order.line_replay_ids.add(obs.replay_id)

            if line_id in seen_in_batch:
                raise single_issue_error("duplicate_local_id", "/lines")
            seen_in_batch.add(line_id)
            used_ids.add(line_id)

            field_provs = order.line_field_provs.setdefault(line_id, {})
            merged = _merge_single_line(
                existing_by_id.get(line_id),
                ln,
                line_id,
                explicit_correction=explicit_correction,
                incoming_prov=line_prov,
                line_field_provs=field_provs,
            )
            resolved.append(merged)

        if replace_all or not existing_lines:
            if replace_all:
                for stale_id in list(order.line_field_provs.keys()):
                    if stale_id not in seen_in_batch:
                        del order.line_field_provs[stale_id]
            return tuple(resolved), seen_in_batch

        # Partial or different-scope merge: preserve unobserved lines and sort by line ID
        # for arrival-order independence across scopes and partial captures.
        resolved_by_id = {ln.id: ln for ln in resolved}
        combined: dict[str, OrderLine] = {cur.id: resolved_by_id.get(cur.id, cur) for cur in existing_lines}
        for ln in resolved:
            combined[ln.id] = ln
        return tuple(combined[lid] for lid in sorted(combined.keys())), seen_in_batch

    def _find_ambiguous_payment_candidates(
        self,
        stream: _StreamState,
        *,
        kind: Literal["charge", "refund"],
        scope: str,
        replay_id: str,
        linked_order_ids: frozenset[str],
    ) -> tuple[str, ...]:
        """Return existing entity IDs of `kind` in the same scope/orders from another capture."""
        candidates: list[str] = []
        for (p_kind, p_id), payment in stream.payments.items():
            if p_kind != kind or payment.retracted:
                continue
            if payment.origin_replay_id == replay_id:
                continue
            same_scope = scope in payment.scopes
            existing_orders = payment.links.linked_order_ids()
            shared_order = bool(linked_order_ids and (linked_order_ids & existing_orders))
            if same_scope or shared_order:
                candidates.append(p_id)
        return tuple(sorted(candidates))

    def _resolve_tx_links(
        self,
        stream: _StreamState,
        kind: Literal["charge", "refund"],
        links_in: ObservedTransactionLinksInput | None,
        *,
        existing: ChargeLinks | RefundLinks | None,
        explicit_correction: bool,
        incoming_prov: _ScalarProvenance | None = None,
        existing_section_provs: dict[str, _ScalarProvenance | None] | None = None,
        existing_corrected_at: dict[str, str | None] | None = None,
    ) -> tuple[
        ChargeLinks | RefundLinks,
        dict[str, _ScalarProvenance | None],
        dict[str, str | None],
    ]:
        provs: dict[str, _ScalarProvenance | None] = dict(existing_section_provs or {})
        corrected_ats: dict[str, str | None] = dict(existing_corrected_at or {})
        if links_in is None:
            if existing is not None:
                return existing, provs, corrected_ats
            if kind == "charge":
                return (
                    ChargeLinks(orders=None, lines=None, delivery_groups=None),
                    provs,
                    corrected_ats,
                )
            return (
                RefundLinks(orders=None, lines=None, delivery_groups=None, charges=None),
                provs,
                corrected_ats,
            )

        fset = links_in.model_fields_set
        _record_links_referenced_ids(stream, links_in)

        def _prov_cmp(sec: str) -> int:
            if explicit_correction or incoming_prov is None:
                return 1
            cur_p = provs.get(sec)
            if cur_p is None:
                return 1
            return _compare_provenance(incoming_prov, cur_p)

        def _merge_section(
            sec: str,
            cur: tuple[Any, ...] | None,
            resolved_inc: tuple[Any, ...] | None,
            key_fn: Any,
        ) -> tuple[Any, ...] | None:
            if explicit_correction:
                provs[sec] = incoming_prov
                if incoming_prov is not None:
                    corrected_ats[sec] = _max_timestamp(
                        corrected_ats.get(sec), incoming_prov.observed_at
                    )
                return resolved_inc

            if resolved_inc is None:
                return cur

            # Never let non-corrective evidence at or before an explicit correction/restoration
            # resurrect withdrawn links, restore cleared shares, or alter corrected states.
            corr_at = corrected_ats.get(sec)
            if (
                corr_at is not None
                and incoming_prov is not None
                and utc_datetime_sort_key(incoming_prov.observed_at)
                <= utc_datetime_sort_key(corr_at)
            ):
                return cur

            cur_p = provs.get(sec)
            cmp = _prov_cmp(sec)
            if cur is None:
                if cur_p is not None and cmp <= 0:
                    return None
                provs[sec] = _pick_fresher_provenance(cur_p, incoming_prov)
                return resolved_inc
            if len(cur) == 0 and cur_p is not None and cmp <= 0:
                return cur
            merged = _merge_link_entries(
                cur,
                resolved_inc,
                key_fn=key_fn,
                prov_cmp=cmp,
                allow_append=(cmp >= 0),
            )
            if cmp > 0:
                provs[sec] = _pick_fresher_provenance(cur_p, incoming_prov)
            return merged

        def _pick_orders() -> tuple[OrderLink, ...] | None:
            cur = existing.orders if existing is not None else None
            if "orders" not in fset:
                return cur
            if links_in.orders is None:
                return _merge_section("orders", cur, None, lambda x: x.order_id)
            resolved_inc = tuple(_resolve_order_link(stream, lnk) for lnk in links_in.orders)
            return _merge_section("orders", cur, resolved_inc, lambda x: x.order_id)

        def _pick_simple(
            field_name: Literal["lines", "delivery_groups"],
            key_fn: Any,
        ) -> Any:
            cur = getattr(existing, field_name) if existing is not None else None
            if field_name not in fset:
                return cur
            inc = getattr(links_in, field_name)
            return _merge_section(field_name, cur, inc, key_fn)

        orders = _pick_orders()
        lines = _pick_simple("lines", lambda x: (x.order_id, x.line_id))
        delivery_groups = _pick_simple(
            "delivery_groups", lambda x: (x.order_id, x.delivery_group_id)
        )

        if kind == "charge":
            return (
                ChargeLinks(orders=orders, lines=lines, delivery_groups=delivery_groups),
                provs,
                corrected_ats,
            )

        cur_charges = existing.charges if isinstance(existing, RefundLinks) else None
        if "charges" not in fset:
            charges = cur_charges
        else:
            charges = _merge_section("charges", cur_charges, links_in.charges, lambda x: x.charge_id)

        return (
            RefundLinks(
                orders=orders,
                lines=lines,
                delivery_groups=delivery_groups,
                charges=charges,
            ),
            provs,
            corrected_ats,
        )

    def _apply_transaction_input(
        self,
        stream: _StreamState,
        obs: ManualObservation,
        tx_in: ObservedTransactionInput,
        *,
        default_row_index: int,
        extra_reserved_ids: set[str] | frozenset[str] = frozenset(),
        changes: list[NormalizedChange],
        unresolved: list[UnresolvedObservation],
        review_flags: list[ReviewFlag],
    ) -> None:
        kind = tx_in.resolved_kind
        row_idx = tx_in.capture_row_index if tx_in.capture_row_index is not None else default_row_index
        scalar_prov = _ScalarProvenance(
            observed_at=obs.observed_at,
            completeness=obs.completeness,
            parser_version=obs.parser_version,
        )

        # 1. Resolve identity strictly: source_id -> local_id -> same-capture replay row -> check ambiguity.
        existing: _PaymentEntityState | None = None
        target_id: str | None = None

        by_source = (
            stream.source_id_index.get((kind, tx_in.source_id))
            if tx_in.source_id is not None
            else None
        )
        if tx_in.local_id is not None and tx_in.source_id is not None:
            if by_source is not None and by_source != tx_in.local_id:
                raise single_issue_error("ambiguous_entity_identity")
            reserved_src = stream.local_id_source_reservations.get((kind, tx_in.local_id))
            if reserved_src is not None and reserved_src != tx_in.source_id:
                raise single_issue_error("ambiguous_entity_identity")
            existing = stream.payments.get((kind, tx_in.local_id))
            if (
                existing is not None
                and existing.source_id is not None
                and existing.source_id != tx_in.source_id
            ):
                raise single_issue_error("ambiguous_entity_identity")
            target_id = tx_in.local_id
        elif tx_in.source_id is not None:
            # Check historical capture-to-entity bindings BEFORE current source_id ownership
            # so reparsing an old capture cannot overwrite a different entity reusing the freed source_id.
            hist_id = stream.capture_source_entity.get(
                (obs.replay_id, kind, obs.scope, tx_in.source_id)
            )
            if hist_id is not None and by_source != hist_id:
                hist_ent = stream.payments.get((kind, hist_id))
                if hist_ent is not None and (
                    hist_ent.retracted
                    or hist_ent.restored_at is not None
                    or (hist_ent.source_id is not None and hist_ent.source_id != tx_in.source_id)
                ):
                    hist_ent.replay_ids.add(obs.replay_id)
                    return
            if by_source is not None:
                target_id = by_source
                existing = stream.payments.get((kind, target_id))
            else:
                target_id = _mint_local_id(stream, kind, extra_reserved=extra_reserved_ids)
        elif tx_in.local_id is not None:
            target_id = tx_in.local_id
            existing = stream.payments.get((kind, target_id))
            reserved_src = stream.local_id_source_reservations.get((kind, target_id))
            if existing is None and reserved_src is not None:
                raise single_issue_error("ambiguous_entity_identity")
        else:
            capture_key = (obs.replay_id, kind, obs.scope, row_idx)
            mapped_id = stream.capture_row_index.get(capture_key)
            if mapped_id is not None:
                target_id = mapped_id
                existing = stream.payments.get((kind, target_id))
            else:
                # Resolve any order links read-only (orders, lines, delivery_groups) to check cross-capture overlap.
                in_order_ids: set[str] = set()
                if tx_in.links is not None:
                    if tx_in.links.orders:
                        for olnk in tx_in.links.orders:
                            if olnk.order_id is not None:
                                in_order_ids.add(olnk.order_id)
                            elif olnk.order_source_id is not None:
                                oid = stream.source_id_index.get(("order", olnk.order_source_id))
                                if oid is not None:
                                    in_order_ids.add(oid)
                    if tx_in.links.lines:
                        for llnk in tx_in.links.lines:
                            in_order_ids.add(llnk.order_id)
                    if tx_in.links.delivery_groups:
                        for dlnk in tx_in.links.delivery_groups:
                            in_order_ids.add(dlnk.order_id)
                candidates = self._find_ambiguous_payment_candidates(
                    stream,
                    kind=kind,
                    scope=obs.scope,
                    replay_id=obs.replay_id,
                    linked_order_ids=frozenset(in_order_ids),
                )
                if candidates and not tx_in.explicit_correction:
                    unresolved.append(
                        UnresolvedObservation(
                            observation_id=obs.observation_id,
                            replay_id=obs.replay_id,
                            source=stream.source,
                            store_id=stream.store_id,
                            view=obs.view,
                            scope=obs.scope,
                            observed_at=obs.observed_at,
                            parser_version=obs.parser_version,
                            entity_kind=kind,
                            section="payments",
                            reason="ambiguous_continuity",
                            candidate_entity_ids=candidates,
                        )
                    )
                    review_flags.append(
                        ReviewFlag(
                            source=stream.source,
                            store_id=stream.store_id,
                            scope=obs.scope,
                            section="payments",
                            reason="ambiguous_continuity",
                            observation_id=obs.observation_id,
                            candidate_entity_ids=candidates,
                        )
                    )
                    return
                target_id = _mint_local_id(stream, kind, extra_reserved=extra_reserved_ids)

        assert target_id is not None
        amount_obj = tx_in.amount.to_debit() if kind == "charge" else tx_in.amount.to_credit()
        tx_date = tx_in.date if "date" in tx_in.model_fields_set else obs.event_date

        if existing is None:
            links, link_provs, link_corrs = self._resolve_tx_links(
                stream,
                kind,
                tx_in.links,
                existing=None,
                explicit_correction=tx_in.explicit_correction,
                incoming_prov=scalar_prov,
            )
            payment = _PaymentEntityState(
                kind=kind,
                local_id=target_id,
                source_id=tx_in.source_id,
                rev=1,
                retracted=False,
                retracted_at=None,
                observed_at=obs.observed_at,
                completeness=obs.completeness,
                parser_version=obs.parser_version,
                status=tx_in.status,
                date=tx_date,
                amount_obj=amount_obj,
                tender=tx_in.tender,
                view=obs.view,
                links=links,
                extensions=tx_in.extensions,
                status_prov=scalar_prov,
                amount_prov=scalar_prov,
                view_prov=scalar_prov,
                date_prov=scalar_prov if tx_date is not None else None,
                tender_type_prov=scalar_prov if tx_in.tender is not None else None,
                tender_network_prov=(
                    scalar_prov if (tx_in.tender is not None and tx_in.tender.network is not None) else None
                ),
                tender_last4_prov=(
                    scalar_prov if (tx_in.tender is not None and tx_in.tender.last4 is not None) else None
                ),
                extensions_prov=scalar_prov if tx_in.extensions is not None else None,
                links_orders_prov=link_provs.get("orders"),
                links_lines_prov=link_provs.get("lines"),
                links_delivery_groups_prov=link_provs.get("delivery_groups"),
                links_charges_prov=link_provs.get("charges"),
                links_orders_corrected_at=link_corrs.get("orders"),
                links_lines_corrected_at=link_corrs.get("lines"),
                links_delivery_groups_corrected_at=link_corrs.get("delivery_groups"),
                links_charges_corrected_at=link_corrs.get("charges"),
                scopes={obs.scope},
                origin_replay_id=obs.replay_id,
                replay_ids={obs.replay_id},
            )
            record = _build_payment_pending_record(
                stream,
                payment,
                rev=1,
                observed_at=obs.observed_at,
                explicit_retracted=None,
            )
            payment.last_record = record
            stream.payments[(kind, target_id)] = payment
            if payment.source_id is not None:
                _bind_source_id(stream, kind, target_id, payment.source_id)
                stream.capture_source_entity[
                    (obs.replay_id, kind, obs.scope, payment.source_id)
                ] = target_id
            if tx_in.local_id is None and tx_in.source_id is None:
                stream.capture_row_index[(obs.replay_id, kind, obs.scope, row_idx)] = target_id
            changes.append(
                NormalizedChange(
                    record=record,
                    observation_id=obs.observation_id,
                    replay_id=obs.replay_id,
                )
            )
            return

        if existing.retracted:
            if obs.replay_id in existing.replay_ids or (
                existing.retracted_at is not None
                and utc_datetime_sort_key(obs.observed_at)
                <= utc_datetime_sort_key(existing.retracted_at)
            ):
                return
            raise single_issue_error("entity_retracted")

        # Unseen ordinary observation predating the current restoration must not alter restored state.
        if (
            existing.restored_at is not None
            and not tx_in.explicit_correction
            and utc_datetime_sort_key(obs.observed_at)
            < utc_datetime_sort_key(existing.restored_at)
        ):
            existing.replay_ids.add(obs.replay_id)
            return

        assert existing.last_record is not None
        prev_fingerprint = _strip_observed_at_for_fingerprint(existing.last_record)
        prev_links_canon, prev_orders, prev_charges = _extract_links_ids(existing.last_record)

        working = copy.deepcopy(existing)
        if tx_in.source_id is not None and working.source_id is None:
            working.source_id = tx_in.source_id

        # Per-field independent provenance checks (prevent unrelated newer fields suppressing others).
        if (
            tx_in.explicit_correction or tx_in.status != "unknown" or working.status == "unknown"
        ) and _should_replace_scalar(
            working.status,
            working.status_prov,
            tx_in.status,
            scalar_prov,
            explicit_correction=tx_in.explicit_correction,
        ):
            working.status = tx_in.status
            working.status_prov = scalar_prov

        if "date" in tx_in.model_fields_set:
            if _should_replace_scalar(
                working.date,
                working.date_prov,
                tx_in.date,
                scalar_prov,
                explicit_correction=tx_in.explicit_correction,
            ):
                working.date = tx_in.date
                working.date_prov = scalar_prov
        elif obs.event_date is not None and working.date is None and working.date_prov is None:
            working.date = obs.event_date
            working.date_prov = scalar_prov

        if _should_replace_scalar(
            working.amount_obj,
            working.amount_prov,
            amount_obj,
            scalar_prov,
            explicit_correction=tx_in.explicit_correction,
        ):
            working.amount_obj = amount_obj
            working.amount_prov = scalar_prov

        if "tender" in tx_in.model_fields_set:
            (
                working.tender,
                working.tender_type_prov,
                working.tender_network_prov,
                working.tender_last4_prov,
            ) = _merge_tender_fields(
                working.tender,
                tx_in.tender,
                incoming_prov=scalar_prov,
                type_prov=working.tender_type_prov,
                network_prov=working.tender_network_prov,
                last4_prov=working.tender_last4_prov,
                explicit_correction=tx_in.explicit_correction,
            )

        if "extensions" in tx_in.model_fields_set and _should_replace_scalar(
            working.extensions,
            working.extensions_prov,
            tx_in.extensions,
            scalar_prov,
            explicit_correction=tx_in.explicit_correction,
        ):
            working.extensions = tx_in.extensions
            working.extensions_prov = scalar_prov

        existing_link_provs: dict[str, _ScalarProvenance | None] = {
            "orders": working.links_orders_prov,
            "lines": working.links_lines_prov,
            "delivery_groups": working.links_delivery_groups_prov,
            "charges": working.links_charges_prov,
        }
        existing_link_corrs: dict[str, str | None] = {
            "orders": working.links_orders_corrected_at,
            "lines": working.links_lines_corrected_at,
            "delivery_groups": working.links_delivery_groups_corrected_at,
            "charges": working.links_charges_corrected_at,
        }
        working.links, new_link_provs, new_link_corrs = self._resolve_tx_links(
            stream,
            kind,
            tx_in.links,
            existing=working.links,
            explicit_correction=tx_in.explicit_correction,
            incoming_prov=scalar_prov,
            existing_section_provs=existing_link_provs,
            existing_corrected_at=existing_link_corrs,
        )
        working.links_orders_prov = new_link_provs.get("orders")
        working.links_lines_prov = new_link_provs.get("lines")
        working.links_delivery_groups_prov = new_link_provs.get("delivery_groups")
        working.links_charges_prov = new_link_provs.get("charges")
        working.links_orders_corrected_at = new_link_corrs.get("orders")
        working.links_lines_corrected_at = new_link_corrs.get("lines")
        working.links_delivery_groups_corrected_at = new_link_corrs.get("delivery_groups")
        working.links_charges_corrected_at = new_link_corrs.get("charges")

        if _should_replace_scalar(
            working.view,
            working.view_prov,
            obs.view,
            scalar_prov,
            explicit_correction=tx_in.explicit_correction,
        ):
            working.view = obs.view
            working.view_prov = scalar_prov

        working.scopes.add(obs.scope)
        working.replay_ids.add(obs.replay_id)

        next_observed_at = (
            obs.observed_at
            if tx_in.explicit_correction
            or utc_datetime_sort_key(obs.observed_at) >= utc_datetime_sort_key(working.observed_at)
            else working.observed_at
        )
        candidate = _build_payment_pending_record(
            stream,
            working,
            rev=working.rev + 1,
            observed_at=next_observed_at,
            explicit_retracted=None,
        )
        new_fingerprint = _strip_observed_at_for_fingerprint(candidate)
        if new_fingerprint == prev_fingerprint:
            # Preserve public rev/observed_at on no-op, while committing updated internal provenance/scopes.
            existing.scopes.update(working.scopes)
            existing.replay_ids.add(obs.replay_id)
            s_prov = _pick_fresher_provenance(existing.status_prov, working.status_prov)
            assert s_prov is not None
            existing.status_prov = s_prov
            a_prov = _pick_fresher_provenance(existing.amount_prov, working.amount_prov)
            assert a_prov is not None
            existing.amount_prov = a_prov
            v_prov = _pick_fresher_provenance(existing.view_prov, working.view_prov)
            assert v_prov is not None
            existing.view_prov = v_prov
            existing.date_prov = _pick_fresher_provenance(existing.date_prov, working.date_prov)
            existing.tender_type_prov = _pick_fresher_provenance(
                existing.tender_type_prov, working.tender_type_prov
            )
            existing.tender_network_prov = _pick_fresher_provenance(
                existing.tender_network_prov, working.tender_network_prov
            )
            existing.tender_last4_prov = _pick_fresher_provenance(
                existing.tender_last4_prov, working.tender_last4_prov
            )
            if tx_in.source_id is not None:
                stream.capture_source_entity[
                    (obs.replay_id, kind, obs.scope, tx_in.source_id)
                ] = existing.local_id
            existing.extensions_prov = _pick_fresher_provenance(
                existing.extensions_prov, working.extensions_prov
            )
            existing.links_orders_prov = _pick_fresher_provenance(
                existing.links_orders_prov, working.links_orders_prov
            )
            existing.links_lines_prov = _pick_fresher_provenance(
                existing.links_lines_prov, working.links_lines_prov
            )
            existing.links_delivery_groups_prov = _pick_fresher_provenance(
                existing.links_delivery_groups_prov, working.links_delivery_groups_prov
            )
            existing.links_charges_prov = _pick_fresher_provenance(
                existing.links_charges_prov, working.links_charges_prov
            )
            existing.links_orders_corrected_at = _max_timestamp(
                existing.links_orders_corrected_at, working.links_orders_corrected_at
            )
            existing.links_lines_corrected_at = _max_timestamp(
                existing.links_lines_corrected_at, working.links_lines_corrected_at
            )
            existing.links_delivery_groups_corrected_at = _max_timestamp(
                existing.links_delivery_groups_corrected_at,
                working.links_delivery_groups_corrected_at,
            )
            existing.links_charges_corrected_at = _max_timestamp(
                existing.links_charges_corrected_at, working.links_charges_corrected_at
            )
            return

        new_links_canon, new_orders, new_charges = _extract_links_ids(candidate)
        reconsidered_orders = (
            tuple(sorted(prev_orders | new_orders)) if new_links_canon != prev_links_canon else ()
        )
        reconsidered_charges = (
            tuple(sorted(prev_charges | new_charges)) if new_links_canon != prev_links_canon else ()
        )

        working.rev += 1
        working.observed_at = next_observed_at
        if utc_datetime_sort_key(obs.observed_at) >= utc_datetime_sort_key(existing.observed_at):
            working.completeness = obs.completeness
            working.parser_version = obs.parser_version
        working.last_record = candidate
        stream.payments[(kind, working.local_id)] = working
        if working.source_id is not None:
            _bind_source_id(stream, kind, working.local_id, working.source_id)
            stream.capture_source_entity[
                (obs.replay_id, kind, obs.scope, working.source_id)
            ] = working.local_id
        changes.append(
            NormalizedChange(
                record=candidate,
                observation_id=obs.observation_id,
                replay_id=obs.replay_id,
                reconsidered_order_ids=reconsidered_orders,
                reconsidered_charge_ids=reconsidered_charges,
            )
        )

    def _apply_payment_summary(
        self,
        stream: _StreamState,
        obs: SparseSummaryObservation,
        summary: ObservedPaymentSummaryInput,
        *,
        changes: list[NormalizedChange],
    ) -> None:
        _, entity = _resolve_existing_entity_for_action(
            stream,
            kind=summary.target_kind,
            local_id=summary.local_id,
            source_id=summary.source_id,
        )
        assert isinstance(entity, _PaymentEntityState)
        if entity.retracted:
            if obs.replay_id in entity.replay_ids or (
                entity.retracted_at is not None
                and utc_datetime_sort_key(obs.observed_at)
                <= utc_datetime_sort_key(entity.retracted_at)
            ):
                return
            raise single_issue_error("entity_retracted")

        # Unseen sparse summary predating the current restoration must not alter restored state.
        if entity.restored_at is not None and utc_datetime_sort_key(
            obs.observed_at
        ) < utc_datetime_sort_key(entity.restored_at):
            entity.replay_ids.add(obs.replay_id)
            return

        assert entity.last_record is not None
        prev_fingerprint = _strip_observed_at_for_fingerprint(entity.last_record)
        prev_links_canon, prev_orders, prev_charges = _extract_links_ids(entity.last_record)
        scalar_prov = _ScalarProvenance(
            observed_at=obs.observed_at,
            completeness=obs.completeness,
            parser_version=obs.parser_version,
        )

        working = copy.deepcopy(entity)
        # Bind newly observed source_id when sparse summary enriches an existing local payment.
        if summary.source_id is not None and working.source_id is None:
            owner = stream.source_id_index.get((working.kind, summary.source_id))
            if owner is not None and owner != working.local_id:
                raise single_issue_error("ambiguous_entity_identity")
            working.source_id = summary.source_id

        # Per-field independent provenance checks while preserving richer links and fields.
        if (
            summary.status is not None
            and (summary.status != "unknown" or working.status == "unknown")
            and _should_replace_scalar(
                working.status,
                working.status_prov,
                summary.status,
                scalar_prov,
                explicit_correction=False,
            )
        ):
            working.status = summary.status
            working.status_prov = scalar_prov

        if "date" in summary.model_fields_set and summary.date is not None:
            if _should_replace_scalar(
                working.date,
                working.date_prov,
                summary.date,
                scalar_prov,
                explicit_correction=False,
            ):
                working.date = summary.date
                working.date_prov = scalar_prov
        elif obs.event_date is not None and working.date is None and working.date_prov is None:
            working.date = obs.event_date
            working.date_prov = scalar_prov

        if summary.amount is not None:
            amt_obj = (
                summary.amount.to_debit()
                if working.kind == "charge"
                else summary.amount.to_credit()
            )
            if _should_replace_scalar(
                working.amount_obj,
                working.amount_prov,
                amt_obj,
                scalar_prov,
                explicit_correction=False,
            ):
                working.amount_obj = amt_obj
                working.amount_prov = scalar_prov

        if summary.tender is not None:
            (
                working.tender,
                working.tender_type_prov,
                working.tender_network_prov,
                working.tender_last4_prov,
            ) = _merge_tender_fields(
                working.tender,
                summary.tender,
                incoming_prov=scalar_prov,
                type_prov=working.tender_type_prov,
                network_prov=working.tender_network_prov,
                last4_prov=working.tender_last4_prov,
                explicit_correction=False,
            )

        if summary.links is not None:
            existing_link_provs: dict[str, _ScalarProvenance | None] = {
                "orders": working.links_orders_prov,
                "lines": working.links_lines_prov,
                "delivery_groups": working.links_delivery_groups_prov,
                "charges": working.links_charges_prov,
            }
            existing_link_corrs: dict[str, str | None] = {
                "orders": working.links_orders_corrected_at,
                "lines": working.links_lines_corrected_at,
                "delivery_groups": working.links_delivery_groups_corrected_at,
                "charges": working.links_charges_corrected_at,
            }
            working.links, new_link_provs, _ = self._resolve_tx_links(
                stream,
                working.kind,
                summary.links,
                existing=working.links,
                explicit_correction=False,
                incoming_prov=scalar_prov,
                existing_section_provs=existing_link_provs,
                existing_corrected_at=existing_link_corrs,
            )
            working.links_orders_prov = new_link_provs.get("orders")
            working.links_lines_prov = new_link_provs.get("lines")
            working.links_delivery_groups_prov = new_link_provs.get("delivery_groups")
            working.links_charges_prov = new_link_provs.get("charges")

        if summary.extensions is not None and (
            working.extensions is None
            or _should_replace_scalar(
                working.extensions,
                working.extensions_prov,
                summary.extensions,
                scalar_prov,
                explicit_correction=False,
            )
        ):
            working.extensions = summary.extensions
            working.extensions_prov = scalar_prov

        working.scopes.add(obs.scope)
        working.replay_ids.add(obs.replay_id)

        next_observed_at = (
            obs.observed_at
            if utc_datetime_sort_key(obs.observed_at) >= utc_datetime_sort_key(working.observed_at)
            else working.observed_at
        )
        candidate = _build_payment_pending_record(
            stream,
            working,
            rev=working.rev + 1,
            observed_at=next_observed_at,
            explicit_retracted=None,
        )
        if _strip_observed_at_for_fingerprint(candidate) == prev_fingerprint:
            entity.scopes.update(working.scopes)
            entity.replay_ids.add(obs.replay_id)
            s_prov = _pick_fresher_provenance(entity.status_prov, working.status_prov)
            assert s_prov is not None
            entity.status_prov = s_prov
            a_prov = _pick_fresher_provenance(entity.amount_prov, working.amount_prov)
            assert a_prov is not None
            entity.amount_prov = a_prov
            entity.date_prov = _pick_fresher_provenance(entity.date_prov, working.date_prov)
            entity.tender_type_prov = _pick_fresher_provenance(
                entity.tender_type_prov, working.tender_type_prov
            )
            entity.tender_network_prov = _pick_fresher_provenance(
                entity.tender_network_prov, working.tender_network_prov
            )
            entity.tender_last4_prov = _pick_fresher_provenance(
                entity.tender_last4_prov, working.tender_last4_prov
            )
            entity.extensions_prov = _pick_fresher_provenance(
                entity.extensions_prov, working.extensions_prov
            )
            entity.links_orders_prov = _pick_fresher_provenance(
                entity.links_orders_prov, working.links_orders_prov
            )
            entity.links_lines_prov = _pick_fresher_provenance(
                entity.links_lines_prov, working.links_lines_prov
            )
            entity.links_delivery_groups_prov = _pick_fresher_provenance(
                entity.links_delivery_groups_prov, working.links_delivery_groups_prov
            )
            entity.links_charges_prov = _pick_fresher_provenance(
                entity.links_charges_prov, working.links_charges_prov
            )
            return

        new_links_canon, new_orders, new_charges = _extract_links_ids(candidate)
        working.rev += 1
        working.observed_at = next_observed_at
        working.last_record = candidate
        stream.payments[(working.kind, working.local_id)] = working
        if working.source_id is not None:
            _bind_source_id(stream, working.kind, working.local_id, working.source_id)
        changes.append(
            NormalizedChange(
                record=candidate,
                observation_id=obs.observation_id,
                replay_id=obs.replay_id,
                reconsidered_order_ids=(
                    tuple(sorted(prev_orders | new_orders))
                    if new_links_canon != prev_links_canon
                    else ()
                ),
                reconsidered_charge_ids=(
                    tuple(sorted(prev_charges | new_charges))
                    if new_links_canon != prev_links_canon
                    else ()
                ),
            )
        )

    def _apply_link_correction(
        self,
        stream: _StreamState,
        obs: LinkCorrectionObservation,
        *,
        changes: list[NormalizedChange],
    ) -> None:
        _, entity = _resolve_existing_entity_for_action(
            stream,
            kind=obs.target_kind,
            local_id=obs.local_id,
            source_id=obs.source_id,
        )
        assert isinstance(entity, _PaymentEntityState)
        if entity.retracted:
            if obs.replay_id in entity.replay_ids or (
                entity.retracted_at is not None
                and utc_datetime_sort_key(obs.observed_at)
                <= utc_datetime_sort_key(entity.retracted_at)
            ):
                return
            raise single_issue_error("entity_retracted")

        # Out-of-order link correction predating a later restoration must not undo newer state.
        if entity.restored_at is not None and utc_datetime_sort_key(
            obs.observed_at
        ) < utc_datetime_sort_key(entity.restored_at):
            entity.replay_ids.add(obs.replay_id)
            return

        assert entity.last_record is not None
        prev_fingerprint = _strip_observed_at_for_fingerprint(entity.last_record)
        prev_links_canon, prev_orders, prev_charges = _extract_links_ids(entity.last_record)
        scalar_prov = _ScalarProvenance(
            observed_at=obs.observed_at,
            completeness=obs.completeness,
            parser_version=obs.parser_version,
        )

        working = copy.deepcopy(entity)
        fset = obs.model_fields_set
        in_ts = utc_datetime_sort_key(obs.observed_at)

        def _can_apply_link_sec(cur_p: _ScalarProvenance | None) -> bool:
            return cur_p is None or in_ts >= utc_datetime_sort_key(cur_p.observed_at)

        orders = working.links.orders
        if "orders" in fset and _can_apply_link_sec(working.links_orders_prov):
            orders = (
                None
                if obs.orders is None
                else tuple(_resolve_order_link(stream, lnk) for lnk in obs.orders)
            )
            working.links_orders_prov = scalar_prov
            working.links_orders_corrected_at = _max_timestamp(
                working.links_orders_corrected_at, obs.observed_at
            )

        lines = working.links.lines
        if "lines" in fset and _can_apply_link_sec(working.links_lines_prov):
            lines = obs.lines
            working.links_lines_prov = scalar_prov
            working.links_lines_corrected_at = _max_timestamp(
                working.links_lines_corrected_at, obs.observed_at
            )

        delivery_groups = working.links.delivery_groups
        if "delivery_groups" in fset and _can_apply_link_sec(working.links_delivery_groups_prov):
            delivery_groups = obs.delivery_groups
            working.links_delivery_groups_prov = scalar_prov
            working.links_delivery_groups_corrected_at = _max_timestamp(
                working.links_delivery_groups_corrected_at, obs.observed_at
            )

        if working.kind == "charge":
            working.links = ChargeLinks(
                orders=orders,
                lines=lines,
                delivery_groups=delivery_groups,
            )
        else:
            assert isinstance(working.links, RefundLinks)
            charges = working.links.charges
            if "charges" in fset and _can_apply_link_sec(working.links_charges_prov):
                charges = obs.charges
                working.links_charges_prov = scalar_prov
                working.links_charges_corrected_at = _max_timestamp(
                    working.links_charges_corrected_at, obs.observed_at
                )
            working.links = RefundLinks(
                orders=orders,
                lines=lines,
                delivery_groups=delivery_groups,
                charges=charges,
            )
        if obs.update_view and _can_apply_link_sec(working.view_prov):
            working.view = obs.view
            working.view_prov = scalar_prov
        working.scopes.add(obs.scope)
        working.replay_ids.add(obs.replay_id)

        next_observed_at = (
            obs.observed_at
            if utc_datetime_sort_key(obs.observed_at) >= utc_datetime_sort_key(working.observed_at)
            else working.observed_at
        )
        candidate = _build_payment_pending_record(
            stream,
            working,
            rev=working.rev + 1,
            observed_at=next_observed_at,
            explicit_retracted=None,
        )
        if _strip_observed_at_for_fingerprint(candidate) == prev_fingerprint:
            entity.scopes.update(working.scopes)
            entity.replay_ids.add(obs.replay_id)
            entity.links_orders_prov = _pick_fresher_provenance(
                entity.links_orders_prov, working.links_orders_prov
            )
            entity.links_lines_prov = _pick_fresher_provenance(
                entity.links_lines_prov, working.links_lines_prov
            )
            entity.links_delivery_groups_prov = _pick_fresher_provenance(
                entity.links_delivery_groups_prov, working.links_delivery_groups_prov
            )
            entity.links_charges_prov = _pick_fresher_provenance(
                entity.links_charges_prov, working.links_charges_prov
            )
            entity.links_orders_corrected_at = _max_timestamp(
                entity.links_orders_corrected_at, working.links_orders_corrected_at
            )
            entity.links_lines_corrected_at = _max_timestamp(
                entity.links_lines_corrected_at, working.links_lines_corrected_at
            )
            entity.links_delivery_groups_corrected_at = _max_timestamp(
                entity.links_delivery_groups_corrected_at,
                working.links_delivery_groups_corrected_at,
            )
            entity.links_charges_corrected_at = _max_timestamp(
                entity.links_charges_corrected_at, working.links_charges_corrected_at
            )
            v_prov = _pick_fresher_provenance(entity.view_prov, working.view_prov)
            assert v_prov is not None
            entity.view_prov = v_prov
            return

        new_links_canon, new_orders, new_charges = _extract_links_ids(candidate)
        working.rev += 1
        working.observed_at = next_observed_at
        working.last_record = candidate
        stream.payments[(working.kind, working.local_id)] = working
        changes.append(
            NormalizedChange(
                record=candidate,
                observation_id=obs.observation_id,
                replay_id=obs.replay_id,
                reconsidered_order_ids=(
                    tuple(sorted(prev_orders | new_orders))
                    if new_links_canon != prev_links_canon
                    else ()
                ),
                reconsidered_charge_ids=(
                    tuple(sorted(prev_charges | new_charges))
                    if new_links_canon != prev_links_canon
                    else ()
                ),
            )
        )

    def _apply_retraction(
        self,
        stream: _StreamState,
        obs: EntityRetractionObservation,
        *,
        changes: list[NormalizedChange],
    ) -> None:
        target_id, entity = _resolve_existing_entity_for_action(
            stream,
            kind=obs.target_kind,
            local_id=obs.local_id,
            source_id=obs.source_id,
        )
        if entity.retracted:
            entity.retracted_at = _max_timestamp(entity.retracted_at, obs.observed_at)
            entity.replay_ids.add(obs.replay_id)
            return
        # Historical retraction from before a later restoration must not undo the restoration.
        if entity.restored_at is not None and utc_datetime_sort_key(
            obs.observed_at
        ) <= utc_datetime_sort_key(entity.restored_at):
            entity.replay_ids.add(obs.replay_id)
            return

        _, prev_orders, prev_charges = _extract_links_ids(entity.last_record)
        tombstone = PendingRecord(
            source=stream.source,
            store_id=stream.store_id,
            kind=obs.target_kind,
            id=target_id,
            rev=entity.rev + 1,
            source_id=entity.source_id,
            observed_at=obs.observed_at,
            retracted=True,
            data=None,
            extensions=None,
        )
        entity.rev += 1
        entity.retracted = True
        entity.retracted_at = obs.observed_at
        entity.observed_at = obs.observed_at
        entity.replay_ids.add(obs.replay_id)
        entity.last_record = tombstone
        changes.append(
            NormalizedChange(
                record=tombstone,
                observation_id=obs.observation_id,
                replay_id=obs.replay_id,
                reconsidered_order_ids=tuple(sorted(prev_orders)),
                reconsidered_charge_ids=tuple(sorted(prev_charges)),
            )
        )

    def _apply_restoration(
        self,
        stream: _StreamState,
        obs: EntityRestorationObservation,
        *,
        changes: list[NormalizedChange],
    ) -> None:
        target_id, entity = _resolve_existing_entity_for_action(
            stream,
            kind=obs.target_kind,
            local_id=obs.local_id,
            source_id=obs.source_id,
        )
        was_retracted = entity.retracted
        if was_retracted:
            # Out-of-order restoration predating the current tombstone must not reactivate the entity.
            if entity.retracted_at is not None and utc_datetime_sort_key(
                obs.observed_at
            ) < utc_datetime_sort_key(entity.retracted_at):
                entity.replay_ids.add(obs.replay_id)
                return
        else:
            # Older historical restoration arriving after a newer restoration is a safe no-op.
            if entity.restored_at is not None and utc_datetime_sort_key(
                obs.observed_at
            ) < utc_datetime_sort_key(entity.restored_at):
                entity.replay_ids.add(obs.replay_id)
                return
            if not (
                obs.replay_id in entity.replay_ids
                and entity.last_record is not None
                and entity.last_record.retracted is False
            ):
                raise single_issue_error("entity_not_retracted")

        scalar_prov = _ScalarProvenance(
            observed_at=obs.observed_at,
            completeness=obs.completeness,
            parser_version=obs.parser_version,
        )

        if obs.target_kind == "order":
            assert isinstance(entity, _OrderEntityState) and obs.order is not None
            order_in = obs.order
            if order_in.local_id is not None and order_in.local_id != target_id:
                raise single_issue_error("ambiguous_entity_identity")
            if (
                obs.source_id is not None
                and order_in.source_id is not None
                and order_in.source_id != obs.source_id
            ):
                raise single_issue_error("ambiguous_entity_identity")
            restored_source_id = (
                order_in.source_id if "source_id" in order_in.model_fields_set else entity.source_id
            )
            if restored_source_id is not None:
                owner = stream.source_id_index.get(("order", restored_source_id))
                if owner is not None and owner != target_id:
                    raise single_issue_error("ambiguous_entity_identity")
            if order_in.status is None or order_in.currency is None:
                raise single_issue_error("missing_order_required_fields")
            section_scope = order_in.section_scope or obs.scope
            unknown_cov = CoverageEntry(state="unknown")
            restored_placed = (
                order_in.placed if "placed" in order_in.model_fields_set else obs.event_date
            )
            restored = _OrderEntityState(
                local_id=target_id,
                source_id=restored_source_id,
                rev=entity.rev + 1,
                retracted=False,
                retracted_at=None,
                restored_at=obs.observed_at,
                observed_at=obs.observed_at,
                placed=restored_placed,
                placed_prov=scalar_prov if restored_placed is not None else None,
                status=order_in.status,
                status_prov=scalar_prov,
                currency=order_in.currency,
                currency_prov=scalar_prov,
                merchant=order_in.merchant,
                merchant_prov=scalar_prov if order_in.merchant is not None else None,
                extensions=order_in.extensions,
                extensions_prov=scalar_prov if order_in.extensions is not None else None,
                lines=_OrderSectionState(None, unknown_cov, True, obs.parser_version),
                delivery_groups=_OrderSectionState(None, unknown_cov, False, obs.parser_version),
                adjustments=_OrderSectionState(None, unknown_cov, False, obs.parser_version),
                planned_tenders=_OrderSectionState(None, unknown_cov, True, obs.parser_version),
                totals=_OrderSectionState(None, unknown_cov, False, obs.parser_version),
                payments_coverage=unknown_cov,
                payments_prov=None,
                line_source_id_map=dict(entity.line_source_id_map),
                line_id_to_source_id=dict(entity.line_id_to_source_id),
                line_capture_map=dict(entity.line_capture_map),
                line_replay_ids=set(entity.line_replay_ids),
                line_counter=entity.line_counter,
                replay_ids=set(entity.replay_ids) | {obs.replay_id},
            )
            dummy_unresolved: list[UnresolvedObservation] = []
            dummy_flags: list[ReviewFlag] = []
            self._merge_order_sections_into_state(
                stream,
                obs,
                restored,
                order_in,
                section_scope=section_scope,
                is_initial=True,
                unresolved=dummy_unresolved,
                review_flags=dummy_flags,
            )
            record = _build_order_pending_record(
                stream,
                restored,
                rev=restored.rev,
                observed_at=obs.observed_at,
                explicit_retracted=False,
            )
            if not was_retracted:
                assert entity.last_record is not None
                if _strip_observed_at_for_fingerprint(record) == _strip_observed_at_for_fingerprint(
                    entity.last_record
                ):
                    return
                raise single_issue_error("entity_not_retracted")
            old_source_id = entity.source_id
            restored.last_record = record
            stream.orders[target_id] = restored
            if old_source_id != restored.source_id:
                _unbind_source_id(stream, "order", target_id, old_source_id)
            if restored.source_id is not None:
                _bind_source_id(stream, "order", target_id, restored.source_id)
            changes.append(
                NormalizedChange(
                    record=record,
                    observation_id=obs.observation_id,
                    replay_id=obs.replay_id,
                )
            )
            return

        assert isinstance(entity, _PaymentEntityState) and obs.transaction is not None
        tx_in = obs.transaction
        if tx_in.local_id is not None and tx_in.local_id != target_id:
            raise single_issue_error("ambiguous_entity_identity")
        if (
            obs.source_id is not None
            and tx_in.source_id is not None
            and tx_in.source_id != obs.source_id
        ):
            raise single_issue_error("ambiguous_entity_identity")
        restored_tx_source_id = (
            tx_in.source_id if "source_id" in tx_in.model_fields_set else entity.source_id
        )
        if restored_tx_source_id is not None:
            owner = stream.source_id_index.get((entity.kind, restored_tx_source_id))
            if owner is not None and owner != target_id:
                raise single_issue_error("ambiguous_entity_identity")
        working = copy.deepcopy(entity)
        links, _, _ = self._resolve_tx_links(
            stream,
            working.kind,
            tx_in.links,
            existing=None,
            explicit_correction=True,
            incoming_prov=scalar_prov,
        )
        amount_obj = tx_in.amount.to_debit() if working.kind == "charge" else tx_in.amount.to_credit()
        tx_date = tx_in.date if "date" in tx_in.model_fields_set else obs.event_date
        working.rev += 1
        working.retracted = False
        working.retracted_at = None
        working.restored_at = obs.observed_at
        working.observed_at = obs.observed_at
        working.completeness = obs.completeness
        working.parser_version = obs.parser_version
        working.source_id = restored_tx_source_id
        working.status = tx_in.status
        working.date = tx_date
        working.amount_obj = amount_obj
        working.tender = tx_in.tender
        working.view = obs.view
        working.links = links
        working.extensions = tx_in.extensions
        working.status_prov = scalar_prov
        working.amount_prov = scalar_prov
        working.view_prov = scalar_prov
        working.date_prov = scalar_prov
        working.tender_type_prov = scalar_prov
        working.tender_network_prov = scalar_prov
        working.tender_last4_prov = scalar_prov
        working.extensions_prov = scalar_prov
        working.links_orders_prov = scalar_prov
        working.links_lines_prov = scalar_prov
        working.links_delivery_groups_prov = scalar_prov
        working.links_charges_prov = scalar_prov
        working.links_orders_corrected_at = obs.observed_at
        working.links_lines_corrected_at = obs.observed_at
        working.links_delivery_groups_corrected_at = obs.observed_at
        working.links_charges_corrected_at = obs.observed_at
        working.scopes.add(obs.scope)
        working.replay_ids.add(obs.replay_id)

        record = _build_payment_pending_record(
            stream,
            working,
            rev=working.rev,
            observed_at=obs.observed_at,
            explicit_retracted=False,
        )
        if not was_retracted:
            assert entity.last_record is not None
            if _strip_observed_at_for_fingerprint(record) == _strip_observed_at_for_fingerprint(
                entity.last_record
            ):
                return
            raise single_issue_error("entity_not_retracted")
        old_tx_source_id = entity.source_id
        working.last_record = record
        stream.payments[(working.kind, target_id)] = working
        if old_tx_source_id != working.source_id:
            _unbind_source_id(stream, working.kind, target_id, old_tx_source_id)
        if working.source_id is not None:
            _bind_source_id(stream, working.kind, target_id, working.source_id)
        _, new_orders, new_charges = _extract_links_ids(record)
        changes.append(
            NormalizedChange(
                record=record,
                observation_id=obs.observation_id,
                replay_id=obs.replay_id,
                reconsidered_order_ids=tuple(sorted(new_orders)),
                reconsidered_charge_ids=tuple(sorted(new_charges)),
            )
        )

    def registered_stores(self) -> tuple[tuple[str, str], ...]:
        """Return all `(source, store_id)` streams known to this engine."""
        return tuple(sorted(self._streams.keys()))

    def sanitized_observations(self, source: str, store_id: str) -> tuple[ManualObservation, ...]:
        """Return immutable sanitized allowlisted observations recorded for one stream."""
        stream = self._streams.get((source, store_id))
        if stream is None:
            return ()
        return tuple(stream.sanitized_observations)

    def current_snapshot(
        self,
        source: str,
        store_id: str,
        kind: EntityKind,
        entity_id: str,
    ) -> PendingRecord | None:
        """Return the latest snapshot (or tombstone) for an entity, or None if unseen."""
        stream = self._streams.get((source, store_id))
        if stream is None:
            return None
        if kind == "order":
            ent = stream.orders.get(entity_id)
            return ent.last_record if ent is not None else None
        pay = stream.payments.get((kind, entity_id))
        return pay.last_record if pay is not None else None

    def active_snapshots(self, source: str, store_id: str) -> dict[tuple[str, str], PendingRecord]:
        """Return all active (non-retracted) entity snapshots for one stream."""
        stream = self._streams.get((source, store_id))
        if stream is None:
            return {}
        out: dict[tuple[str, str], PendingRecord] = {}
        for oid, order in stream.orders.items():
            if not order.retracted and order.last_record is not None:
                out[("order", oid)] = order.last_record
        for (p_kind, p_id), payment in stream.payments.items():
            if not payment.retracted and payment.last_record is not None:
                out[(p_kind, p_id)] = payment.last_record
        return out

    def retracted_snapshots(
        self, source: str, store_id: str
    ) -> dict[tuple[str, str], PendingRecord]:
        """Return all currently retracted (tombstoned) entity records for one stream."""
        stream = self._streams.get((source, store_id))
        if stream is None:
            return {}
        out: dict[tuple[str, str], PendingRecord] = {}
        for oid, order in stream.orders.items():
            if order.retracted and order.last_record is not None:
                out[("order", oid)] = order.last_record
        for (p_kind, p_id), payment in stream.payments.items():
            if payment.retracted and payment.last_record is not None:
                out[(p_kind, p_id)] = payment.last_record
        return out

    def coverage_review(self, source: str, store_id: str) -> StreamReviewSummary:
        """Expose section coverage, unresolved continuity observations, forward refs, and candidate links."""
        stream = self._streams.get((source, store_id))
        if stream is None:
            return StreamReviewSummary(
                source=source,
                store_id=store_id,
                order_coverage={},
                unresolved_observations=(),
                unresolved_references=(),
                candidate_links=(),
                review_flags=(),
            )

        order_coverage: dict[str, OrderCoverage] = {}
        active_order_lines: dict[str, set[str]] = {}
        active_order_groups: dict[str, set[str]] = {}
        for oid, order in sorted(stream.orders.items()):
            if order.retracted or order.last_record is None:
                continue
            assert isinstance(order.last_record.data, OrderData)
            order_coverage[oid] = order.last_record.data.coverage
            active_order_lines[oid] = (
                {ln.id for ln in order.last_record.data.lines}
                if order.last_record.data.lines is not None
                else set()
            )
            active_order_groups[oid] = (
                {grp.id for grp in order.last_record.data.delivery_groups}
                if order.last_record.data.delivery_groups is not None
                else set()
            )

        active_charges = {
            p_id
            for (p_kind, p_id), pay in stream.payments.items()
            if p_kind == "charge" and not pay.retracted
        }

        unresolved_refs: list[UnresolvedReference] = []
        candidate_links: list[CandidateLinkReview] = []
        for (p_kind, p_id), pay in sorted(stream.payments.items()):
            if pay.retracted:
                continue
            links = pay.links
            if links.orders:
                for olnk in links.orders:
                    if olnk.state == "candidate":
                        candidate_links.append(
                            CandidateLinkReview(
                                source=source,
                                store_id=store_id,
                                from_kind=p_kind,
                                from_id=p_id,
                                link_section="orders",
                                target_id=olnk.order_id,
                                basis=olnk.basis,
                            )
                        )
                    if olnk.order_id not in order_coverage:
                        unresolved_refs.append(
                            UnresolvedReference(
                                source=source,
                                store_id=store_id,
                                from_kind=p_kind,
                                from_id=p_id,
                                link_type="order",
                                target_order_id=olnk.order_id,
                                state=olnk.state,
                            )
                        )
            if links.lines:
                for llnk in links.lines:
                    if llnk.state == "candidate":
                        candidate_links.append(
                            CandidateLinkReview(
                                source=source,
                                store_id=store_id,
                                from_kind=p_kind,
                                from_id=p_id,
                                link_section="lines",
                                target_id=f"{llnk.order_id}:{llnk.line_id}",
                                basis=llnk.basis,
                            )
                        )
                    if llnk.order_id not in active_order_lines or (
                        llnk.line_id not in active_order_lines[llnk.order_id]
                    ):
                        unresolved_refs.append(
                            UnresolvedReference(
                                source=source,
                                store_id=store_id,
                                from_kind=p_kind,
                                from_id=p_id,
                                link_type="line",
                                target_order_id=llnk.order_id,
                                target_line_id=llnk.line_id,
                                state=llnk.state,
                            )
                        )
            if links.delivery_groups:
                for dlnk in links.delivery_groups:
                    if dlnk.state == "candidate":
                        candidate_links.append(
                            CandidateLinkReview(
                                source=source,
                                store_id=store_id,
                                from_kind=p_kind,
                                from_id=p_id,
                                link_section="delivery_groups",
                                target_id=f"{dlnk.order_id}:{dlnk.delivery_group_id}",
                                basis=dlnk.basis,
                            )
                        )
                    if dlnk.order_id not in active_order_groups or (
                        dlnk.delivery_group_id not in active_order_groups[dlnk.order_id]
                    ):
                        unresolved_refs.append(
                            UnresolvedReference(
                                source=source,
                                store_id=store_id,
                                from_kind=p_kind,
                                from_id=p_id,
                                link_type="delivery_group",
                                target_order_id=dlnk.order_id,
                                target_delivery_group_id=dlnk.delivery_group_id,
                                state=dlnk.state,
                            )
                        )
            if isinstance(links, RefundLinks) and links.charges:
                for clnk in links.charges:
                    if clnk.state == "candidate":
                        candidate_links.append(
                            CandidateLinkReview(
                                source=source,
                                store_id=store_id,
                                from_kind="refund",
                                from_id=p_id,
                                link_section="charges",
                                target_id=clnk.charge_id,
                                basis=clnk.basis,
                            )
                        )
                    if clnk.charge_id not in active_charges:
                        unresolved_refs.append(
                            UnresolvedReference(
                                source=source,
                                store_id=store_id,
                                from_kind="refund",
                                from_id=p_id,
                                link_type="charge",
                                target_charge_id=clnk.charge_id,
                                state=clnk.state,
                            )
                        )

        return StreamReviewSummary(
            source=source,
            store_id=store_id,
            order_coverage=order_coverage,
            unresolved_observations=tuple(stream.unresolved_observations),
            unresolved_references=tuple(unresolved_refs),
            candidate_links=tuple(candidate_links),
            review_flags=tuple(stream.review_flags),
        )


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
        high_water = self._high_water.get((source, store_id), 0)
        return StreamInfoRecord(source=source, store_id=store_id, high_water=high_water)

    def sequence(
        self,
        source: str,
        store_id: str,
        changes: Sequence[NormalizedChange],
    ) -> SequencedBatch:
        """Assign strictly increasing sequences atomically to changes belonging to `(source, store_id)`."""
        key = (source, store_id)
        staged_revs = dict(self._entity_revs.get(key, {}))
        staged_retracted = dict(self._entity_retracted.get(key, {}))
        for ch in changes:
            if ch.record.source != source or ch.record.store_id != store_id:
                raise single_issue_error("ambiguous_entity_identity")
            ent_key = (ch.record.kind, ch.record.id)
            prev_rev = staged_revs.get(ent_key, 0)
            if ch.record.rev <= prev_rev:
                raise single_issue_error("non_monotonic_revision")
            if staged_retracted.get(ent_key, False) and ch.record.retracted is None:
                raise single_issue_error("implicit_restoration")
            staged_revs[ent_key] = ch.record.rev
            staged_retracted[ent_key] = ch.record.retracted is True

        start_hw = self._high_water.get(key, 0)
        sequenced: list[PublicRecord] = []
        next_seq = start_hw
        for ch in changes:
            next_seq += 1
            sequenced.append(ch.with_seq(next_seq))

        jsonl_bytes = "".join(rec.to_jsonl_line() for rec in sequenced).encode("utf-8")
        info = StreamInfoRecord(source=source, store_id=store_id, high_water=next_seq)
        batch = SequencedBatch(
            source=source,
            store_id=store_id,
            records=tuple(sequenced),
            jsonl_bytes=jsonl_bytes,
            stream_info=info,
        )
        self._high_water[key] = next_seq
        self._entity_revs[key] = staged_revs
        self._entity_retracted[key] = staged_retracted
        self._history.setdefault(key, []).extend(sequenced)
        return batch

    def full_stream_jsonl(self, source: str, store_id: str) -> bytes:
        records = self._history.get((source, store_id), ())
        return "".join(rec.to_jsonl_line() for rec in records).encode("utf-8")

    def records(self, source: str, store_id: str) -> tuple[PublicRecord, ...]:
        return tuple(self._history.get((source, store_id), ()))


__all__ = [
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
