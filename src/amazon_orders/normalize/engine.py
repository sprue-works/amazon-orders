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
    line_source_id_map: dict[str, str] = field(default_factory=dict)
    line_capture_map: dict[tuple[str, int], str] = field(default_factory=dict)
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
    capture_row_index: dict[tuple[str, EntityKind, str, int], str] = field(default_factory=dict)
    local_id_counters: dict[EntityKind, int] = field(
        default_factory=lambda: {"order": 0, "charge": 0, "refund": 0}
    )
    sanitized_observations: list[ManualObservation] = field(default_factory=list)
    unresolved_observations: list[UnresolvedObservation] = field(default_factory=list)
    review_flags: list[ReviewFlag] = field(default_factory=list)


def _strip_observed_at_for_fingerprint(record: PendingRecord) -> str:
    """Compute canonical semantic JSON ignoring envelope and coverage observed_at timestamps."""
    raw = record.with_seq(1).to_public_dict()
    raw.pop("seq", None)
    raw.pop("rev", None)
    raw.pop("observed_at", None)
    if isinstance(raw.get("data"), dict) and isinstance(raw["data"].get("coverage"), dict):
        cov = copy.deepcopy(raw["data"]["coverage"])
        for entry in cov.values():
            if isinstance(entry, dict):
                entry.pop("observed_at", None)
        raw["data"] = dict(raw["data"])
        raw["data"]["coverage"] = cov
    return json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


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


def _should_replace_scalar(
    existing_val: Any,
    existing_prov: _ScalarProvenance | None,
    incoming_val: Any,
    incoming_prov: _ScalarProvenance,
    *,
    explicit_correction: bool,
) -> bool:
    if incoming_val is None:
        return explicit_correction and existing_val is not None
    if existing_val is None or existing_prov is None:
        return True
    if explicit_correction:
        return True
    in_ts = utc_datetime_sort_key(incoming_prov.observed_at)
    cur_ts = utc_datetime_sort_key(existing_prov.observed_at)
    if in_ts < cur_ts:
        return False
    if in_ts > cur_ts:
        return True
    # Tied observed_at: higher completeness wins; same completeness updates on different parser_version.
    if _COVERAGE_RANK[incoming_prov.completeness] > _COVERAGE_RANK[existing_prov.completeness]:
        return True
    if _COVERAGE_RANK[incoming_prov.completeness] < _COVERAGE_RANK[existing_prov.completeness]:
        return False
    return incoming_prov.parser_version != existing_prov.parser_version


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
    assert incoming_cov.observed_at is not None and existing.coverage.observed_at is not None
    in_ts = utc_datetime_sort_key(incoming_cov.observed_at)
    cur_ts = utc_datetime_sort_key(existing.coverage.observed_at)
    if in_ts < cur_ts:
        return False
    if in_ts > cur_ts:
        return True
    return incoming_parser_version != existing.parser_version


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


def _mint_local_id(stream: _StreamState, kind: EntityKind) -> str:
    prefix = _KIND_PREFIX[kind]
    indexed_for_kind = {lid for (k, _), lid in stream.source_id_index.items() if k == kind}
    while True:
        stream.local_id_counters[kind] += 1
        candidate = f"{prefix}{stream.local_id_counters[kind]}"
        if kind == "order":
            if candidate not in stream.orders and candidate not in indexed_for_kind:
                return candidate
        else:
            if (kind, candidate) not in stream.payments and candidate not in indexed_for_kind:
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
) -> tuple[str, _OrderEntityState | None]:
    by_source = stream.source_id_index.get(("order", source_id)) if source_id is not None else None
    if local_id is not None and source_id is not None:
        if by_source is not None and by_source != local_id:
            raise single_issue_error("ambiguous_entity_identity")
        existing = stream.orders.get(local_id)
        if existing is not None and existing.source_id is not None and existing.source_id != source_id:
            raise single_issue_error("ambiguous_entity_identity")
        return local_id, existing
    if source_id is not None:
        if by_source is not None:
            return by_source, stream.orders.get(by_source)
        return _mint_local_id(stream, "order"), None
    assert local_id is not None
    return local_id, stream.orders.get(local_id)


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
        existing_order = stream.orders.get(link_in.order_id)
        if (
            existing_order is not None
            and existing_order.source_id is not None
            and existing_order.source_id != link_in.order_source_id
        ):
            raise single_issue_error("ambiguous_entity_identity")
        order_id = link_in.order_id
    elif link_in.order_id is not None:
        order_id = link_in.order_id
    else:
        assert link_in.order_source_id is not None
        existing_id = stream.source_id_index.get(("order", link_in.order_source_id))
        if existing_id is None:
            existing_id = _mint_local_id(stream, "order")
            stream.source_id_index[("order", link_in.order_source_id)] = existing_id
        order_id = existing_id
    return OrderLink(
        order_id=order_id,
        state=link_in.state,
        basis=link_in.basis,
        amount=link_in.amount,
    )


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
        raise NormalizationError(redact_pydantic_error(exc)) from exc


def _build_payment_pending_record(
    stream: _StreamState,
    payment: _PaymentEntityState,
    *,
    rev: int,
    observed_at: str,
    explicit_retracted: bool | None,
) -> PendingRecord:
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
        raise NormalizationError(redact_pydantic_error(exc)) from exc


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
) -> OrderLine:
    fset = line_in.model_fields_set

    def _pick(field_name: str, current: Any, incoming: Any) -> Any:
        if field_name not in fset:
            return current
        if incoming is None and not explicit_correction and current is not None:
            return current
        return incoming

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
        raise NormalizationError(redact_pydantic_error(exc)) from exc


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

    def ingest(
        self,
        observation: ManualObservation | Mapping[str, Any] | str | bytes,
    ) -> NormalizationOutcome:
        """Validate, allowlist, and deterministically merge one manual observation atomically."""
        obs = parse_observation(observation)
        key = (obs.source, obs.store_id)
        original_stream = self._streams.get(key)
        staged = (
            copy.deepcopy(original_stream)
            if original_stream is not None
            else _StreamState(source=obs.source, store_id=obs.store_id)
        )

        changes: list[NormalizedChange] = []
        unresolved: list[UnresolvedObservation] = []
        review_flags: list[ReviewFlag] = []

        if isinstance(obs, EmptyStoreInitObservation):
            if staged.orders or staged.payments:
                raise single_issue_error("reused_store_id")
        elif isinstance(obs, OrderSnapshotObservation):
            multi = len(obs.orders) > 1
            for order_in in obs.orders:
                self._apply_order_input(
                    staged,
                    obs,
                    order_in,
                    multi_order=multi,
                    changes=changes,
                    unresolved=unresolved,
                    review_flags=review_flags,
                )
        elif isinstance(obs, SparseSummaryObservation):
            if obs.order is not None:
                self._apply_order_input(
                    staged,
                    obs,
                    obs.order,
                    multi_order=False,
                    changes=changes,
                    unresolved=unresolved,
                    review_flags=review_flags,
                )
            elif obs.payment is not None:
                self._apply_payment_summary(
                    staged,
                    obs,
                    obs.payment,
                    changes=changes,
                )
        elif isinstance(obs, PaymentEventsObservation):
            for idx, tx_in in enumerate(obs.transactions):
                self._apply_transaction_input(
                    staged,
                    obs,
                    tx_in,
                    default_row_index=idx,
                    changes=changes,
                    unresolved=unresolved,
                    review_flags=review_flags,
                )
        elif isinstance(obs, ReturnStatusObservation):
            # Status link alone produces zero refunds/charges; only explicit visible credit rows emit.
            for idx, tx_in in enumerate(obs.visible_credit_rows):
                self._apply_transaction_input(
                    staged,
                    obs,
                    tx_in,
                    default_row_index=idx,
                    changes=changes,
                    unresolved=unresolved,
                    review_flags=review_flags,
                )
        elif isinstance(obs, LinkCorrectionObservation):
            self._apply_link_correction(staged, obs, changes=changes)
        elif isinstance(obs, EntityRetractionObservation):
            self._apply_retraction(staged, obs, changes=changes)
        elif isinstance(obs, EntityRestorationObservation):
            self._apply_restoration(staged, obs, changes=changes)

        for change in changes:
            self._validate_candidate_record(change.record)

        staged.sanitized_observations.append(obs)
        staged.unresolved_observations.extend(unresolved)
        staged.review_flags.extend(review_flags)
        self._streams[key] = staged

        if changes:
            effect: Literal["emit", "noop", "unresolved"] = "emit"
        elif unresolved:
            effect = "unresolved"
        else:
            effect = "noop"

        return NormalizationOutcome(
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

    def ingest_batch(
        self,
        observations: Iterable[ManualObservation | Mapping[str, Any] | str | bytes],
    ) -> BatchNormalizationOutcome:
        """Ingest an ordered sequence of observations deterministically."""
        outcomes: list[NormalizationOutcome] = []
        all_changes: list[NormalizedChange] = []
        all_unresolved: list[UnresolvedObservation] = []
        all_flags: list[ReviewFlag] = []
        for item in observations:
            res = self.ingest(item)
            outcomes.append(res)
            all_changes.extend(res.changes)
            all_unresolved.extend(res.unresolved)
            all_flags.extend(res.review_flags)
        return BatchNormalizationOutcome(
            outcomes=tuple(outcomes),
            changes=tuple(all_changes),
            unresolved=tuple(all_unresolved),
            review_flags=tuple(all_flags),
        )

    def _apply_order_input(
        self,
        stream: _StreamState,
        obs: ManualObservation,
        order_in: ObservedOrderInput,
        *,
        multi_order: bool,
        changes: list[NormalizedChange],
        unresolved: list[UnresolvedObservation],
        review_flags: list[ReviewFlag],
    ) -> None:
        local_id, existing = _resolve_order_identity(
            stream,
            local_id=order_in.local_id,
            source_id=order_in.source_id,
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
                stream.source_id_index[("order", state.source_id)] = local_id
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

        assert existing.last_record is not None
        prev_fingerprint = _strip_observed_at_for_fingerprint(existing.last_record)
        working = copy.deepcopy(existing)

        if order_in.source_id is not None and working.source_id is None:
            working.source_id = order_in.source_id

        if "placed" in fset and _should_replace_scalar(
            working.placed,
            working.placed_prov,
            order_in.placed,
            scalar_prov,
            explicit_correction=order_in.explicit_correction,
        ):
            working.placed = order_in.placed
            working.placed_prov = scalar_prov if order_in.placed is not None else None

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
            working.merchant_prov = scalar_prov if order_in.merchant is not None else None

        if "extensions" in fset and _should_replace_scalar(
            working.extensions,
            working.extensions_prov,
            order_in.extensions,
            scalar_prov,
            explicit_correction=order_in.explicit_correction,
        ):
            working.extensions = order_in.extensions
            working.extensions_prov = scalar_prov if order_in.extensions is not None else None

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
            # Unchanged replay / sparse summary / stale observation produces no new public revision
            # and leaves existing freshness timestamps untouched.
            existing.replay_ids.add(obs.replay_id)
            return

        working.rev += 1
        working.observed_at = next_observed_at
        working.replay_ids.add(obs.replay_id)
        working.last_record = candidate
        stream.orders[local_id] = working
        if working.source_id is not None:
            stream.source_id_index[("order", working.source_id)] = working.local_id
        changes.append(
            NormalizedChange(
                record=candidate,
                observation_id=obs.observation_id,
                replay_id=obs.replay_id,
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
            if is_initial or _section_can_replace(
                order.lines,
                in_lines_cov,
                obs.parser_version,
                explicit_correction=order_in.explicit_correction,
            ):
                if order_in.lines is None:
                    order.lines = _OrderSectionState(None, in_lines_cov, True, obs.parser_version)
                else:
                    merged_lines = self._merge_order_lines(
                        stream,
                        obs,
                        order,
                        order_in.lines,
                        explicit_correction=order_in.explicit_correction,
                        unresolved=unresolved,
                        review_flags=review_flags,
                    )
                    if merged_lines is not None:
                        same_lines = merged_lines == order.lines.value
                        same_cov = in_lines_cov.semantic_key() == order.lines.coverage.semantic_key()
                        if is_initial or not (same_lines and same_cov):
                            order.lines = _OrderSectionState(
                                merged_lines, in_lines_cov, True, obs.parser_version
                            )
                        elif utc_datetime_sort_key(obs.observed_at) > utc_datetime_sort_key(
                            order.lines.coverage.observed_at or obs.observed_at
                        ):
                            # Refresh coverage observed_at only if another field emits a new revision;
                            # semantic fingerprint ignores coverage observed_at so pure replays stay noops.
                            order.lines = _OrderSectionState(
                                merged_lines, in_lines_cov, True, obs.parser_version
                            )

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
            if is_initial or _section_can_replace(
                existing_sec,
                in_cov,
                obs.parser_version,
                explicit_correction=order_in.explicit_correction,
            ):
                setattr(
                    order,
                    attr,
                    _OrderSectionState(in_val, in_cov, include_cov, obs.parser_version),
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

    def _merge_order_lines(
        self,
        stream: _StreamState,
        obs: ManualObservation,
        order: _OrderEntityState,
        incoming_lines: tuple[ObservedOrderLineInput, ...],
        *,
        explicit_correction: bool,
        unresolved: list[UnresolvedObservation],
        review_flags: list[ReviewFlag],
    ) -> tuple[OrderLine, ...] | None:
        existing_lines: tuple[OrderLine, ...] = order.lines.value or ()
        existing_by_id: dict[str, OrderLine] = {ln.id: ln for ln in existing_lines}
        used_ids: set[str] = set(existing_by_id.keys())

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
                line_id = ln.id
                if ln.source_id is not None:
                    order.line_source_id_map[ln.source_id] = line_id
            elif ln.source_id is not None:
                existing_line_id = order.line_source_id_map.get(ln.source_id)
                if existing_line_id is not None:
                    line_id = existing_line_id
                else:
                    line_id = _mint_line_id(order, used_ids)
                    order.line_source_id_map[ln.source_id] = line_id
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

            merged = _merge_single_line(
                existing_by_id.get(line_id),
                ln,
                line_id,
                explicit_correction=explicit_correction,
            )
            resolved.append(merged)

        return tuple(resolved)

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
    ) -> ChargeLinks | RefundLinks:
        if links_in is None:
            if existing is not None:
                return existing
            if kind == "charge":
                return ChargeLinks(orders=None, lines=None, delivery_groups=None)
            return RefundLinks(orders=None, lines=None, delivery_groups=None, charges=None)

        fset = links_in.model_fields_set

        def _pick_orders() -> tuple[OrderLink, ...] | None:
            cur = existing.orders if existing is not None else None
            if "orders" not in fset:
                return cur
            if links_in.orders is None:
                return None if (explicit_correction or cur is None) else cur
            return tuple(_resolve_order_link(stream, lnk) for lnk in links_in.orders)

        def _pick_simple(
            field_name: Literal["lines", "delivery_groups"],
        ) -> Any:
            cur = getattr(existing, field_name) if existing is not None else None
            if field_name not in fset:
                return cur
            inc = getattr(links_in, field_name)
            if inc is None:
                return None if (explicit_correction or cur is None) else cur
            return inc

        orders = _pick_orders()
        lines = _pick_simple("lines")
        delivery_groups = _pick_simple("delivery_groups")

        if kind == "charge":
            return ChargeLinks(orders=orders, lines=lines, delivery_groups=delivery_groups)

        cur_charges = existing.charges if isinstance(existing, RefundLinks) else None
        if "charges" not in fset:
            charges = cur_charges
        elif links_in.charges is None:
            charges = None if (explicit_correction or cur_charges is None) else cur_charges
        else:
            charges = links_in.charges
        return RefundLinks(
            orders=orders,
            lines=lines,
            delivery_groups=delivery_groups,
            charges=charges,
        )

    def _apply_transaction_input(
        self,
        stream: _StreamState,
        obs: ManualObservation,
        tx_in: ObservedTransactionInput,
        *,
        default_row_index: int,
        changes: list[NormalizedChange],
        unresolved: list[UnresolvedObservation],
        review_flags: list[ReviewFlag],
    ) -> None:
        kind = tx_in.resolved_kind
        row_idx = tx_in.capture_row_index if tx_in.capture_row_index is not None else default_row_index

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
            existing = stream.payments.get((kind, tx_in.local_id))
            if (
                existing is not None
                and existing.source_id is not None
                and existing.source_id != tx_in.source_id
            ):
                raise single_issue_error("ambiguous_entity_identity")
            target_id = tx_in.local_id
        elif tx_in.source_id is not None:
            if by_source is not None:
                target_id = by_source
                existing = stream.payments.get((kind, target_id))
            else:
                target_id = _mint_local_id(stream, kind)
        elif tx_in.local_id is not None:
            target_id = tx_in.local_id
            existing = stream.payments.get((kind, target_id))
        else:
            capture_key = (obs.replay_id, kind, obs.scope, row_idx)
            mapped_id = stream.capture_row_index.get(capture_key)
            if mapped_id is not None:
                target_id = mapped_id
                existing = stream.payments.get((kind, target_id))
            else:
                # Resolve any order links read-only to check cross-capture scope/order overlap.
                in_order_ids: set[str] = set()
                if tx_in.links is not None and tx_in.links.orders:
                    for olnk in tx_in.links.orders:
                        if olnk.order_id is not None:
                            in_order_ids.add(olnk.order_id)
                        elif olnk.order_source_id is not None:
                            oid = stream.source_id_index.get(("order", olnk.order_source_id))
                            if oid is not None:
                                in_order_ids.add(oid)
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
                target_id = _mint_local_id(stream, kind)

        assert target_id is not None
        amount_obj = tx_in.amount.to_debit() if kind == "charge" else tx_in.amount.to_credit()
        tx_date = tx_in.date if "date" in tx_in.model_fields_set else obs.event_date

        if existing is None:
            links = self._resolve_tx_links(
                stream,
                kind,
                tx_in.links,
                existing=None,
                explicit_correction=tx_in.explicit_correction,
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
                stream.source_id_index[(kind, payment.source_id)] = target_id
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

        assert existing.last_record is not None
        prev_fingerprint = _strip_observed_at_for_fingerprint(existing.last_record)
        prev_links_canon, prev_orders, prev_charges = _extract_links_ids(existing.last_record)

        in_ts = utc_datetime_sort_key(obs.observed_at)
        cur_ts = utc_datetime_sort_key(existing.observed_at)
        if not tx_in.explicit_correction and (
            in_ts < cur_ts
            or (
                in_ts == cur_ts
                and _COVERAGE_RANK[obs.completeness] < _COVERAGE_RANK[existing.completeness]
            )
        ):
            existing.replay_ids.add(obs.replay_id)
            return

        working = copy.deepcopy(existing)
        if tx_in.source_id is not None and working.source_id is None:
            working.source_id = tx_in.source_id

        if tx_in.explicit_correction or tx_in.status != "unknown" or working.status == "unknown":
            working.status = tx_in.status
        if "date" in tx_in.model_fields_set and (tx_in.date is not None or tx_in.explicit_correction):
            working.date = tx_in.date
        working.amount_obj = amount_obj
        if "tender" in tx_in.model_fields_set:
            if tx_in.tender is not None:
                if (
                    working.tender is not None
                    and not tx_in.explicit_correction
                    and working.tender.type == tx_in.tender.type
                ):
                    working.tender = TenderHint(
                        type=tx_in.tender.type,
                        network=tx_in.tender.network or working.tender.network,
                        last4=tx_in.tender.last4 or working.tender.last4,
                    )
                else:
                    working.tender = tx_in.tender
            elif tx_in.explicit_correction:
                working.tender = None
        if "extensions" in tx_in.model_fields_set and (
            tx_in.extensions is not None or tx_in.explicit_correction
        ):
            working.extensions = tx_in.extensions

        working.links = self._resolve_tx_links(
            stream,
            kind,
            tx_in.links,
            existing=working.links,
            explicit_correction=tx_in.explicit_correction,
        )
        working.view = obs.view
        working.scopes.add(obs.scope)
        working.replay_ids.add(obs.replay_id)

        candidate = _build_payment_pending_record(
            stream,
            working,
            rev=working.rev + 1,
            observed_at=obs.observed_at,
            explicit_retracted=None,
        )
        new_fingerprint = _strip_observed_at_for_fingerprint(candidate)
        if new_fingerprint == prev_fingerprint:
            existing.replay_ids.add(obs.replay_id)
            return

        new_links_canon, new_orders, new_charges = _extract_links_ids(candidate)
        reconsidered_orders = (
            tuple(sorted(prev_orders | new_orders)) if new_links_canon != prev_links_canon else ()
        )
        reconsidered_charges = (
            tuple(sorted(prev_charges | new_charges)) if new_links_canon != prev_links_canon else ()
        )

        working.rev += 1
        working.observed_at = obs.observed_at
        working.completeness = obs.completeness
        working.parser_version = obs.parser_version
        working.last_record = candidate
        stream.payments[(kind, working.local_id)] = working
        if working.source_id is not None:
            stream.source_id_index[(kind, working.source_id)] = working.local_id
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

        assert entity.last_record is not None
        prev_fingerprint = _strip_observed_at_for_fingerprint(entity.last_record)
        prev_links_canon, prev_orders, prev_charges = _extract_links_ids(entity.last_record)

        in_ts = utc_datetime_sort_key(obs.observed_at)
        cur_ts = utc_datetime_sort_key(entity.observed_at)
        if in_ts < cur_ts or (
            in_ts == cur_ts
            and _COVERAGE_RANK[obs.completeness] < _COVERAGE_RANK[entity.completeness]
        ):
            entity.replay_ids.add(obs.replay_id)
            return

        working = copy.deepcopy(entity)
        # Sparse summary only fills missing facts or advances fresher status/amount while preserving links.
        if summary.status is not None and (
            summary.status != "unknown" or working.status == "unknown"
        ):
            working.status = summary.status
        if summary.date is not None and working.date is None:
            working.date = summary.date
        if summary.amount is not None:
            working.amount_obj = (
                summary.amount.to_debit()
                if working.kind == "charge"
                else summary.amount.to_credit()
            )
        if summary.tender is not None:
            if working.tender is None:
                working.tender = summary.tender
            elif working.tender.type == summary.tender.type:
                working.tender = TenderHint(
                    type=working.tender.type,
                    network=working.tender.network or summary.tender.network,
                    last4=working.tender.last4 or summary.tender.last4,
                )
        if summary.links is not None:
            working.links = self._resolve_tx_links(
                stream,
                working.kind,
                summary.links,
                existing=working.links,
                explicit_correction=False,
            )
        if summary.extensions is not None and working.extensions is None:
            working.extensions = summary.extensions
        working.replay_ids.add(obs.replay_id)

        candidate = _build_payment_pending_record(
            stream,
            working,
            rev=working.rev + 1,
            observed_at=obs.observed_at,
            explicit_retracted=None,
        )
        if _strip_observed_at_for_fingerprint(candidate) == prev_fingerprint:
            entity.replay_ids.add(obs.replay_id)
            return

        new_links_canon, new_orders, new_charges = _extract_links_ids(candidate)
        working.rev += 1
        working.observed_at = obs.observed_at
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
            raise single_issue_error("entity_retracted")

        assert entity.last_record is not None
        prev_fingerprint = _strip_observed_at_for_fingerprint(entity.last_record)
        prev_links_canon, prev_orders, prev_charges = _extract_links_ids(entity.last_record)

        working = copy.deepcopy(entity)
        fset = obs.model_fields_set
        orders = (
            working.links.orders
            if "orders" not in fset
            else (None if obs.orders is None else tuple(_resolve_order_link(stream, lnk) for lnk in obs.orders))
        )
        lines = working.links.lines if "lines" not in fset else obs.lines
        delivery_groups = (
            working.links.delivery_groups if "delivery_groups" not in fset else obs.delivery_groups
        )
        if working.kind == "charge":
            working.links = ChargeLinks(
                orders=orders,
                lines=lines,
                delivery_groups=delivery_groups,
            )
        else:
            assert isinstance(working.links, RefundLinks)
            charges = working.links.charges if "charges" not in fset else obs.charges
            working.links = RefundLinks(
                orders=orders,
                lines=lines,
                delivery_groups=delivery_groups,
                charges=charges,
            )
        if obs.update_view:
            working.view = obs.view
        working.replay_ids.add(obs.replay_id)

        candidate = _build_payment_pending_record(
            stream,
            working,
            rev=working.rev + 1,
            observed_at=obs.observed_at,
            explicit_retracted=None,
        )
        if _strip_observed_at_for_fingerprint(candidate) == prev_fingerprint:
            entity.replay_ids.add(obs.replay_id)
            return

        new_links_canon, new_orders, new_charges = _extract_links_ids(candidate)
        working.rev += 1
        working.observed_at = obs.observed_at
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
        if not was_retracted:
            if not (
                obs.replay_id in entity.replay_ids
                and entity.last_record is not None
                and entity.last_record.retracted is False
            ):
                raise single_issue_error("entity_not_retracted")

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
            scalar_prov = _ScalarProvenance(
                observed_at=obs.observed_at,
                completeness=obs.completeness,
                parser_version=obs.parser_version,
            )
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
            if (
                old_source_id is not None
                and old_source_id != restored.source_id
                and stream.source_id_index.get(("order", old_source_id)) == target_id
            ):
                del stream.source_id_index[("order", old_source_id)]
            if restored.source_id is not None:
                stream.source_id_index[("order", restored.source_id)] = target_id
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
        links = self._resolve_tx_links(
            stream,
            working.kind,
            tx_in.links,
            existing=None,
            explicit_correction=True,
        )
        amount_obj = tx_in.amount.to_debit() if working.kind == "charge" else tx_in.amount.to_credit()
        tx_date = tx_in.date if "date" in tx_in.model_fields_set else obs.event_date
        working.rev += 1
        working.retracted = False
        working.retracted_at = None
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
        if (
            old_tx_source_id is not None
            and old_tx_source_id != working.source_id
            and stream.source_id_index.get((working.kind, old_tx_source_id)) == target_id
        ):
            del stream.source_id_index[(working.kind, old_tx_source_id)]
        if working.source_id is not None:
            stream.source_id_index[(working.kind, working.source_id)] = target_id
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

    def register_store(self, source: str, store_id: str) -> StreamInfoRecord:
        key = (source, store_id)
        if key not in self._high_water:
            self._high_water[key] = 0
            self._history[key] = []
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
        for ch in changes:
            if ch.record.source != source or ch.record.store_id != store_id:
                raise single_issue_error("ambiguous_entity_identity")

        start_hw = self._high_water.get(key, 0)
        sequenced: list[PublicRecord] = []
        next_seq = start_hw
        for ch in changes:
            next_seq += 1
            sequenced.append(ch.with_seq(next_seq))

        self._high_water[key] = next_seq
        self._history.setdefault(key, []).extend(sequenced)
        jsonl_bytes = "".join(rec.to_jsonl_line() for rec in sequenced).encode("utf-8")
        return SequencedBatch(
            source=source,
            store_id=store_id,
            records=tuple(sequenced),
            jsonl_bytes=jsonl_bytes,
            stream_info=self.stream_info(source, store_id),
        )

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
