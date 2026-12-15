"""Strict allowlisted Pydantic v2 input models for manual normalized observations."""

from __future__ import annotations

import datetime as _dt
from collections.abc import Mapping
from decimal import Decimal, InvalidOperation
import json
import math
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    TypeAdapter,
    ValidationError,
    field_serializer,
    model_validator,
)
from pydantic.functional_validators import BeforeValidator
from pydantic_core import PydanticCustomError

from amazon_orders.contract.validator import (
    MAX_JSON_DEPTH,
    MAX_JSON_NODES,
    _DuplicateKeyError,
    _reject_constant,
    _unique_object_pairs_hook,
    decode_utf8_strict,
)

from .errors import (
    DiagnosticIssue,
    NormalizationError,
    redact_contract_errors,
    redact_pydantic_error,
    single_issue_error,
)
from .types import (
    AllowedExtensions,
    AmazonExtension,
    ChargeLink,
    CoverageState,
    CurrencyCode,
    DeliveryGroup,
    DeliveryGroupLineRef,
    DeliveryGroupLink,
    EntityKind,
    EventDate,
    LineLink,
    LinkState,
    Merchant,
    MoneyAdjustment,
    MoneyCredit,
    MoneyDebit,
    MoneyMagnitude,
    NonEmptyStr,
    NonNegativeSafeInt,
    OrderAdjustment,
    OrderTotal,
    PlannedTender,
    PositiveSafeInt,
    ProductId,
    SafeDescriptiveStr,
    SourceNamespace,
    TenderHint,
    TransactionStatus,
    UTCDateTime,
    _ADJUSTMENT_RE,
    _ZERO_RE,
    _contains_surrogate,
    _validate_decimal_bounds,
    format_exact_decimal,
)


class _StrictInputModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


def _parse_signed_nonzero_decimal(value: Any) -> Decimal:
    if isinstance(value, bool) or isinstance(value, (int, float)):
        raise PydanticCustomError("invalid_decimal", "Invalid decimal")
    if isinstance(value, Decimal):
        dec = _validate_decimal_bounds(value)
    elif isinstance(value, str):
        if _contains_surrogate(value):
            raise PydanticCustomError("invalid_decimal", "Invalid decimal")
        if not _ADJUSTMENT_RE.fullmatch(value) or _ZERO_RE.fullmatch(value):
            raise PydanticCustomError("invalid_decimal", "Invalid decimal")
        try:
            dec = _validate_decimal_bounds(Decimal(value))
        except InvalidOperation:
            raise PydanticCustomError("invalid_decimal", "Invalid decimal") from None
    else:
        raise PydanticCustomError("invalid_decimal", "Invalid decimal")
    if dec == 0:
        raise PydanticCustomError("invalid_decimal", "Invalid decimal")
    return dec


SignedNonZeroDecimal = Annotated[
    Decimal,
    BeforeValidator(_parse_signed_nonzero_decimal),
]


class SignedMoneyInput(_StrictInputModel):
    """Non-zero signed exact decimal money input for transactions (debit < 0, credit > 0)."""

    amount: SignedNonZeroDecimal
    currency: CurrencyCode

    @field_serializer("amount", when_used="json")
    def _serialize_amount(self, value: Decimal) -> str:
        return format_exact_decimal(value)

    def to_debit(self) -> MoneyDebit:
        return MoneyDebit(amount=self.amount, currency=self.currency)

    def to_credit(self) -> MoneyCredit:
        return MoneyCredit(amount=self.amount, currency=self.currency)


class ObservedOrderLineInput(_StrictInputModel):
    """Allowlisted line item within a manual normalized order observation."""

    id: NonEmptyStr | None = None
    source_id: NonEmptyStr | None = None
    capture_row_index: NonNegativeSafeInt | None = None
    title: SafeDescriptiveStr | None = None
    quantity: PositiveSafeInt | None = None
    cancelled_quantity: NonNegativeSafeInt | None = None
    unit_price: MoneyMagnitude | None = None
    extended_price: MoneyMagnitude | None = None
    product_ids: tuple[ProductId, ...] | None = None

    @model_validator(mode="after")
    def _validate_quantities(self) -> ObservedOrderLineInput:
        if (
            self.quantity is not None
            and self.cancelled_quantity is not None
            and self.cancelled_quantity > self.quantity
        ):
            raise PydanticCustomError("cancelled_exceeds_ordered", "Invalid quantities")
        return self


class ObservedOrderInput(_StrictInputModel):
    """Allowlisted order section payload within an order_snapshot or entity_restoration observation."""

    local_id: NonEmptyStr | None = None
    source_id: NonEmptyStr | None = None
    placed: EventDate | None = None
    status: SafeDescriptiveStr | None = None
    currency: CurrencyCode | None = None
    merchant: Merchant | None = None
    lines: tuple[ObservedOrderLineInput, ...] | None = None
    delivery_groups: tuple[DeliveryGroup, ...] | None = None
    adjustments: tuple[OrderAdjustment, ...] | None = None
    planned_tenders: tuple[PlannedTender, ...] | None = None
    totals: tuple[OrderTotal, ...] | None = None
    lines_coverage: CoverageState | None = None
    delivery_groups_coverage: CoverageState | None = None
    adjustments_coverage: CoverageState | None = None
    totals_coverage: CoverageState | None = None
    planned_tenders_coverage: CoverageState | None = None
    payments_coverage: CoverageState | None = None
    section_scope: SafeDescriptiveStr | None = None
    extensions: AllowedExtensions | None = None
    explicit_correction: StrictBool = False

    @model_validator(mode="after")
    def _validate_identity_and_coverage(self) -> ObservedOrderInput:
        if self.local_id is None and self.source_id is None:
            raise PydanticCustomError("missing_entity_identity", "Missing entity identity")

        section_checks: list[tuple[str, Any, CoverageState | None]] = [
            ("lines", self.lines, self.lines_coverage),
            ("delivery_groups", self.delivery_groups, self.delivery_groups_coverage),
            ("adjustments", self.adjustments, self.adjustments_coverage),
            ("totals", self.totals, self.totals_coverage),
            ("planned_tenders", self.planned_tenders, self.planned_tenders_coverage),
        ]
        for _, val, cov in section_checks:
            if cov is None:
                continue
            if val is None and cov != "unknown":
                raise PydanticCustomError("coverage_mismatch", "Coverage mismatch")
            if val is not None and cov == "unknown":
                raise PydanticCustomError("coverage_mismatch", "Coverage mismatch")
        if self.lines is not None:
            seen_row_indices: set[int] = set()
            for idx, ln in enumerate(self.lines):
                if ln.id is None and ln.source_id is None:
                    row_idx = ln.capture_row_index if ln.capture_row_index is not None else idx
                    if row_idx in seen_row_indices:
                        raise PydanticCustomError("duplicate_local_id", "Duplicate capture_row_index")
                    seen_row_indices.add(row_idx)
        return self


class OrderLinkInput(_StrictInputModel):
    """Allowlisted order link targeting either local order_id or external order_source_id."""

    order_id: NonEmptyStr | None = None
    order_source_id: NonEmptyStr | None = None
    state: LinkState
    basis: SafeDescriptiveStr
    amount: MoneyMagnitude | None = None

    @model_validator(mode="after")
    def _validate_target(self) -> OrderLinkInput:
        if self.order_id is None and self.order_source_id is None:
            raise PydanticCustomError("missing_order_link_target", "Missing order link target")
        return self


class ObservedTransactionLinksInput(_StrictInputModel):
    """Allowlisted typed links carried by a charge or refund observation."""

    orders: tuple[OrderLinkInput, ...] | None = None
    lines: tuple[LineLink, ...] | None = None
    delivery_groups: tuple[DeliveryGroupLink, ...] | None = None
    charges: tuple[ChargeLink, ...] | None = None


class ObservedTransactionInput(_StrictInputModel):
    """Allowlisted transaction row within payment_events, return_status, or entity_restoration."""

    tx_kind: Literal["charge", "refund"] | None = None
    local_id: NonEmptyStr | None = None
    source_id: NonEmptyStr | None = None
    capture_row_index: NonNegativeSafeInt | None = None
    status: TransactionStatus
    date: EventDate | None = None
    amount: SignedMoneyInput
    tender: TenderHint | None = None
    links: ObservedTransactionLinksInput | None = None
    extensions: AllowedExtensions | None = None
    explicit_correction: StrictBool = False

    @property
    def resolved_kind(self) -> Literal["charge", "refund"]:
        return "charge" if self.amount.amount < 0 else "refund"

    @model_validator(mode="after")
    def _validate_sign_and_links(self) -> ObservedTransactionInput:
        inferred = self.resolved_kind
        if self.tx_kind is not None and self.tx_kind != inferred:
            raise PydanticCustomError("conflicting_tx_kind_sign", "Amount sign conflicts with tx_kind")
        if inferred == "charge" and self.links is not None and "charges" in self.links.model_fields_set:
            raise PydanticCustomError("invalid_link_section", "Charge links cannot specify charges")
        return self


class ObservedPaymentSummaryInput(_StrictInputModel):
    """Allowlisted sparse payment summary (e.g. omitting links while preserving prior links)."""

    target_kind: Literal["charge", "refund"]
    local_id: NonEmptyStr | None = None
    source_id: NonEmptyStr | None = None
    status: TransactionStatus | None = None
    date: EventDate | None = None
    amount: SignedMoneyInput | None = None
    tender: TenderHint | None = None
    links: ObservedTransactionLinksInput | None = None
    extensions: AllowedExtensions | None = None

    @model_validator(mode="after")
    def _validate_summary(self) -> ObservedPaymentSummaryInput:
        if self.local_id is None and self.source_id is None:
            raise PydanticCustomError("missing_entity_identity", "Missing entity identity")
        if self.amount is not None:
            if self.target_kind == "charge" and self.amount.amount >= 0:
                raise PydanticCustomError("conflicting_tx_kind_sign", "Amount sign conflicts with target_kind")
            if self.target_kind == "refund" and self.amount.amount <= 0:
                raise PydanticCustomError("conflicting_tx_kind_sign", "Amount sign conflicts with target_kind")
        if (
            self.target_kind == "charge"
            and self.links is not None
            and "charges" in self.links.model_fields_set
        ):
            raise PydanticCustomError("invalid_link_section", "Charge links cannot specify charges")
        return self


class ObservationBase(_StrictInputModel):
    """Common allowlisted envelope required on every manual normalized observation."""

    observation_id: NonEmptyStr
    source: SourceNamespace
    store_id: NonEmptyStr
    view: SafeDescriptiveStr
    scope: SafeDescriptiveStr
    observed_at: UTCDateTime
    event_date: EventDate | None = None
    parser_version: SafeDescriptiveStr
    replay_id: NonEmptyStr
    completeness: CoverageState


class OrderSnapshotObservation(ObservationBase):
    """Full or partial order observation from detail, invoice, digital, or receipt views."""

    kind: Literal["order_snapshot"] = "order_snapshot"
    orders: tuple[ObservedOrderInput, ...] = Field(min_length=1)


class SparseSummaryObservation(ObservationBase):
    """Sparse summary observation (order history or summary payment view) that preserves richer facts."""

    kind: Literal["sparse_summary"] = "sparse_summary"
    order: ObservedOrderInput | None = None
    payment: ObservedPaymentSummaryInput | None = None

    @model_validator(mode="after")
    def _validate_single_target(self) -> SparseSummaryObservation:
        if (self.order is None) == (self.payment is None):
            raise PydanticCustomError("invalid_summary_target", "Specify exactly one of order or payment")
        return self


class PaymentEventsObservation(ObservationBase):
    """Observed charge/refund rows from a transactions capture."""

    kind: Literal["payment_events"] = "payment_events"
    transactions: tuple[ObservedTransactionInput, ...] = ()

    @model_validator(mode="after")
    def _validate_unique_capture_rows(self) -> PaymentEventsObservation:
        seen: set[tuple[str, int]] = set()
        for idx, tx in enumerate(self.transactions):
            if tx.local_id is None and tx.source_id is None:
                row_idx = tx.capture_row_index if tx.capture_row_index is not None else idx
                key = (tx.resolved_kind, row_idx)
                if key in seen:
                    raise PydanticCustomError("duplicate_local_id", "Duplicate capture_row_index")
                seen.add(key)
        return self


class ReturnStatusObservation(ObservationBase):
    """Observed returns/refunds status view; status links alone never synthesize refunds."""

    kind: Literal["return_status"] = "return_status"
    order_local_id: NonEmptyStr | None = None
    order_source_id: NonEmptyStr | None = None
    resolution: SafeDescriptiveStr
    has_refund_status_link: StrictBool = False
    visible_credit_rows: tuple[ObservedTransactionInput, ...] = ()

    @model_validator(mode="after")
    def _validate_return_status(self) -> ReturnStatusObservation:
        if self.order_local_id is None and self.order_source_id is None:
            raise PydanticCustomError("missing_entity_identity", "Missing order identity")
        seen: set[int] = set()
        for idx, row in enumerate(self.visible_credit_rows):
            if row.resolved_kind != "refund":
                raise PydanticCustomError(
                    "conflicting_tx_kind_sign",
                    "Return status visible_credit_rows must be positive credits",
                )
            if row.local_id is None and row.source_id is None:
                row_idx = row.capture_row_index if row.capture_row_index is not None else idx
                if row_idx in seen:
                    raise PydanticCustomError("duplicate_local_id", "Duplicate capture_row_index")
                seen.add(row_idx)
        return self


class LinkCorrectionObservation(ObservationBase):
    """Explicit corrective replacement or withdrawal of links on an existing charge or refund."""

    kind: Literal["link_correction"] = "link_correction"
    target_kind: Literal["charge", "refund"]
    local_id: NonEmptyStr | None = None
    source_id: NonEmptyStr | None = None
    orders: tuple[OrderLinkInput, ...] | None = None
    lines: tuple[LineLink, ...] | None = None
    delivery_groups: tuple[DeliveryGroupLink, ...] | None = None
    charges: tuple[ChargeLink, ...] | None = None
    update_view: StrictBool = True

    @model_validator(mode="after")
    def _validate_correction(self) -> LinkCorrectionObservation:
        if self.local_id is None and self.source_id is None:
            raise PydanticCustomError("missing_entity_identity", "Missing entity identity")
        if self.target_kind == "charge" and "charges" in self.model_fields_set:
            raise PydanticCustomError("invalid_link_section", "Charge links cannot specify charges")
        return self


class EntityRetractionObservation(ObservationBase):
    """Explicit retraction (tombstone) of an existing entity."""

    kind: Literal["entity_retraction"] = "entity_retraction"
    target_kind: EntityKind
    local_id: NonEmptyStr | None = None
    source_id: NonEmptyStr | None = None
    reason: SafeDescriptiveStr | None = None

    @model_validator(mode="after")
    def _validate_identity(self) -> EntityRetractionObservation:
        if self.local_id is None and self.source_id is None:
            raise PydanticCustomError("missing_entity_identity", "Missing entity identity")
        return self


class EntityRestorationObservation(ObservationBase):
    """Explicit restoration of a previously retracted entity with a full replacement snapshot."""

    kind: Literal["entity_restoration"] = "entity_restoration"
    target_kind: EntityKind
    local_id: NonEmptyStr | None = None
    source_id: NonEmptyStr | None = None
    order: ObservedOrderInput | None = None
    transaction: ObservedTransactionInput | None = None

    @model_validator(mode="after")
    def _validate_payload(self) -> EntityRestorationObservation:
        if self.local_id is None and self.source_id is None:
            raise PydanticCustomError("missing_entity_identity", "Missing entity identity")
        if self.target_kind == "order":
            if self.order is None or self.transaction is not None:
                raise PydanticCustomError(
                    "invalid_restoration_payload", "Order restoration requires order payload"
                )
        else:
            if self.transaction is None or self.order is not None:
                raise PydanticCustomError(
                    "invalid_restoration_payload", "Payment restoration requires transaction payload"
                )
            if self.transaction.resolved_kind != self.target_kind:
                raise PydanticCustomError(
                    "conflicting_tx_kind_sign", "Restoration transaction sign conflicts with target_kind"
                )
        return self


class EmptyStoreInitObservation(ObservationBase):
    """Explicit initialization of a fresh empty replacement stream (high_water: 0)."""

    kind: Literal["empty_store_init"] = "empty_store_init"
    replaced_store_id: NonEmptyStr | None = None

    @model_validator(mode="after")
    def _validate_store_id(self) -> EmptyStoreInitObservation:
        if self.replaced_store_id is not None and self.replaced_store_id == self.store_id:
            raise PydanticCustomError("reused_store_id", "Replacement store_id must be fresh")
        return self


ManualObservation = Annotated[
    OrderSnapshotObservation
    | SparseSummaryObservation
    | PaymentEventsObservation
    | ReturnStatusObservation
    | LinkCorrectionObservation
    | EntityRetractionObservation
    | EntityRestorationObservation
    | EmptyStoreInitObservation,
    Field(discriminator="kind"),
]

_OBSERVATION_ADAPTER: TypeAdapter[ManualObservation] = TypeAdapter(ManualObservation)

# Exact allowlist of concrete Pydantic model classes permitted inside structured inputs.
# Subclasses (e.g. a Merchant subclass carrying extra private attributes) are rejected so
# extra fields can never bypass extra="forbid" or leak via model_dump().
_EXACT_ALLOWED_MODELS: frozenset[type[BaseModel]] = frozenset(
    {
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
        MoneyCredit,
        MoneyDebit,
        MoneyMagnitude,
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
        TenderHint,
    }
)


def _extract_strict_input(root: Any) -> Any:
    """Convert strict input models/mappings into fresh plain containers while enforcing limits.

    - Rejects non-string mapping keys (prevents integer/arbitrary keys leaking into pointers).
    - Rejects subclasses of allowlisted models and models with populated __pydantic_extra__.
    - Preserves exact model_fields_set so omitted vs explicit-null semantics stay intact during
      full revalidation (blocking unvalidated model_copy(update=...) bypasses).
    """
    nodes = 0

    def _walk(val: Any, depth: int) -> Any:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise single_issue_error("node_limit_exceeded")
        if isinstance(val, BaseModel):
            if depth + 1 > MAX_JSON_DEPTH:
                raise single_issue_error("nesting_depth_exceeded")
            if type(val) not in _EXACT_ALLOWED_MODELS:
                raise single_issue_error("disallowed_field")
            if getattr(val, "model_extra", None):
                raise single_issue_error("disallowed_field")
            declared = type(val).model_fields
            # Reject any dynamically attached private/extra attributes via __dict__ inspection.
            extra_attrs = set(val.__dict__.keys()) - set(declared.keys())
            if extra_attrs:
                raise single_issue_error("disallowed_field")
            out: dict[str, Any] = {}
            fields_to_copy = set(val.model_fields_set)
            if isinstance(val, ObservationBase):
                fields_to_copy.add("kind")
            for fname in fields_to_copy:
                if fname not in declared:
                    raise single_issue_error("disallowed_field")
                out[fname] = _walk(getattr(val, fname), depth + 1)
            return out
        if isinstance(val, Mapping):
            if depth + 1 > MAX_JSON_DEPTH:
                raise single_issue_error("nesting_depth_exceeded")
            out_map: dict[str, Any] = {}
            for k, v in val.items():
                if not isinstance(k, str):
                    raise single_issue_error("invalid_key")
                if _contains_surrogate(k):
                    raise single_issue_error("invalid_string")
                out_map[k] = _walk(v, depth + 1)
            return out_map
        if isinstance(val, (list, tuple)):
            if depth + 1 > MAX_JSON_DEPTH:
                raise single_issue_error("nesting_depth_exceeded")
            return [_walk(item, depth + 1) for item in val]
        if isinstance(val, str):
            if _contains_surrogate(val):
                raise single_issue_error("invalid_string")
            return val
        if isinstance(val, float) and not math.isfinite(val):
            raise single_issue_error("invalid_json")
        if val is None or isinstance(val, (bool, int, float, Decimal, _dt.date, _dt.datetime)):
            return val
        raise single_issue_error("invalid_object")

    return _walk(root, 0)


def _check_json_limits(root: Any) -> None:
    """Enforce defensive depth, node-count, key-type, and surrogate bounds without echoing values."""
    stack: list[tuple[Any, int]] = [(root, 0)]
    nodes = 0
    while stack:
        val, depth = stack.pop()
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise single_issue_error("node_limit_exceeded")
        if isinstance(val, Mapping):
            if depth + 1 > MAX_JSON_DEPTH:
                raise single_issue_error("nesting_depth_exceeded")
            for k, v in val.items():
                if not isinstance(k, str):
                    raise single_issue_error("invalid_key")
                if _contains_surrogate(k):
                    raise single_issue_error("invalid_string")
                stack.append((v, depth + 1))
        elif isinstance(val, (list, tuple)):
            if depth + 1 > MAX_JSON_DEPTH:
                raise single_issue_error("nesting_depth_exceeded")
            for item in val:
                stack.append((item, depth + 1))
        elif isinstance(val, str):
            if _contains_surrogate(val):
                raise single_issue_error("invalid_string")
        elif isinstance(val, float) and not math.isfinite(val):
            raise single_issue_error("invalid_json")


def _parse_json_object_redacted(raw: str | bytes) -> dict[str, Any]:
    """Strictly parse a UTF-8 JSON object while keeping JSON floats as float (rejected for money)."""
    if isinstance(raw, bytes):
        ok, text, utf8_err = decode_utf8_strict(raw)
        if not ok or text is None:
            if utf8_err is not None:
                if utf8_err.code == "utf8_bom":
                    raise single_issue_error("utf8_bom_forbidden") from None
                raise NormalizationError(redact_contract_errors((utf8_err,))) from None
            raise single_issue_error("invalid_utf8") from None
    elif isinstance(raw, str):
        if raw.startswith("\ufeff"):
            raise single_issue_error("utf8_bom_forbidden") from None
        if _contains_surrogate(raw):
            raise single_issue_error("invalid_string") from None
        text = raw
    else:
        raise single_issue_error("invalid_root") from None

    parse_err: NormalizationError | None = None
    parsed: Any = None
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_unique_object_pairs_hook,
            parse_constant=_reject_constant,
        )
    except _DuplicateKeyError:
        parse_err = single_issue_error("duplicate_key")
    except RecursionError:
        parse_err = single_issue_error("nesting_depth_exceeded")
    except (json.JSONDecodeError, ValueError):
        parse_err = single_issue_error("invalid_json")
    if parse_err is not None:
        raise parse_err

    if not isinstance(parsed, dict):
        raise single_issue_error("invalid_root")
    _check_json_limits(parsed)
    return parsed


def parse_observation(
    raw: ManualObservation | Mapping[str, Any] | str | bytes,
) -> ManualObservation:
    """Validate and allowlist a manual normalized observation, raising redacted NormalizationError."""
    if isinstance(raw, (str, bytes)):
        data: Any = _parse_json_object_redacted(raw)
    elif isinstance(raw, BaseModel):
        if not isinstance(raw, ObservationBase):
            raise single_issue_error("invalid_root")
        data = _extract_strict_input(raw)
    elif isinstance(raw, Mapping):
        data = _extract_strict_input(raw)
    else:
        raise single_issue_error("invalid_root")

    val_err: NormalizationError | None = None
    try:
        return _OBSERVATION_ADAPTER.validate_python(data)
    except ValidationError as exc:
        val_err = NormalizationError(redact_pydantic_error(exc))
    raise val_err


__all__ = [
    "EmptyStoreInitObservation",
    "EntityRestorationObservation",
    "EntityRetractionObservation",
    "LinkCorrectionObservation",
    "ManualObservation",
    "ObservationBase",
    "ObservedOrderInput",
    "ObservedOrderLineInput",
    "ObservedPaymentSummaryInput",
    "ObservedTransactionInput",
    "ObservedTransactionLinksInput",
    "OrderLinkInput",
    "OrderSnapshotObservation",
    "PaymentEventsObservation",
    "ReturnStatusObservation",
    "SignedMoneyInput",
    "SparseSummaryObservation",
    "parse_observation",
]
