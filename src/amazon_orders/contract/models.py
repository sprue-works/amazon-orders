"""Shared strict Pydantic v2 domain models for the stateless Orders v1 snapshot contract."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
import datetime as _dt
from decimal import Decimal, InvalidOperation
import re
from typing import Annotated, Any, ClassVar, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    field_serializer,
    field_validator,
    model_validator,
)

from .currencies import ISO_4217_CURRENCIES
from .validator import (
    MAX_SAFE_INTEGER,
    SUPPORTED_VERSION,
    _check_value_safety,
    _clone_json_value,
    _dump_json_compact,
    _is_valid_rfc3339_date,
    _is_valid_rfc3339_utc_datetime,
)

_NAMESPACE_RE = re.compile(r"\A[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)*\Z", re.ASCII)
_LAST4_RE = re.compile(r"\A[0-9]{4}\Z", re.ASCII)
_CURRENCY_RE = re.compile(r"\A[A-Z]{3}\Z", re.ASCII)
_DECIMAL_STRING_RE = re.compile(r"\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\Z", re.ASCII)
_NEG_ZERO_RE = re.compile(r"\A-0(?:\.0+)?\Z", re.ASCII)
_MAX_DECIMAL_DIGITS = 1_000
_MAX_DECIMAL_EXPONENT = 1_000


def _ensure_valid_utf8_str(value: str) -> str:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("String contains an unpaired UTF-16 surrogate code point") from exc
    return value


def _validate_namespace(value: str) -> str:
    _ensure_valid_utf8_str(value)
    if not _NAMESPACE_RE.match(value):
        raise ValueError(
            f"Namespace {value!r} must match ^[a-z][a-z0-9_-]*(?:\\.[a-z0-9_-]+)*$"
        )
    return value


def _validate_last4(value: str) -> str:
    _ensure_valid_utf8_str(value)
    if not _LAST4_RE.match(value):
        raise ValueError(f"last4 {value!r} must be exactly 4 ASCII digits")
    return value


def _validate_currency(value: str) -> str:
    _ensure_valid_utf8_str(value)
    if not _CURRENCY_RE.match(value):
        raise ValueError(f"Currency {value!r} must be 3 uppercase ASCII letters")
    if value not in ISO_4217_CURRENCIES:
        raise ValueError(f"Unrecognized ISO 4217 currency {value!r}")
    return value


def _validate_sequence_input(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        return tuple(value)
    raise ValueError(f"Expected a list or tuple, got {type(value).__name__}")


def _parse_rfc3339_date(value: Any) -> _dt.date | None:
    if value is None:
        return None
    if isinstance(value, _dt.datetime):
        raise ValueError("Expected an RFC 3339 date (YYYY-MM-DD) or datetime.date, not datetime.datetime")
    if isinstance(value, _dt.date):
        return value
    if isinstance(value, str):
        _ensure_valid_utf8_str(value)
        if not _is_valid_rfc3339_date(value):
            raise ValueError(f"Invalid RFC 3339 calendar date {value!r}")
        return _dt.date.fromisoformat(value)
    raise ValueError(f"Expected an RFC 3339 date string or datetime.date, got {type(value).__name__}")


def _parse_rfc3339_utc_timestamp(value: Any) -> str:
    if isinstance(value, _dt.datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("observed_at datetime must be timezone-aware")
        utc_dt = value.astimezone(_dt.timezone.utc)
        return utc_dt.isoformat().replace("+00:00", "Z")
    if isinstance(value, str):
        _ensure_valid_utf8_str(value)
        if not _is_valid_rfc3339_utc_datetime(value):
            raise ValueError(
                f"observed_at {value!r} must be a valid RFC 3339 UTC timestamp with uppercase T and Z"
            )
        return value
    raise ValueError(f"Expected an RFC 3339 UTC string or aware datetime, got {type(value).__name__}")


def _parse_decimal_exact(value: Any) -> Decimal:
    if isinstance(value, bool) or isinstance(value, (int, float)):
        raise ValueError(
            f"Money amount must be a Decimal or canonical decimal string, not {type(value).__name__}"
        )
    if isinstance(value, str):
        _ensure_valid_utf8_str(value)
        if not _DECIMAL_STRING_RE.match(value) or _NEG_ZERO_RE.match(value):
            raise ValueError(f"Invalid canonical decimal amount string {value!r}")
        try:
            dec = Decimal(value)
        except InvalidOperation as exc:
            raise ValueError(f"Invalid decimal amount {value!r}") from exc
    elif isinstance(value, Decimal):
        dec = value
    else:
        raise ValueError(
            f"Money amount must be a Decimal or canonical decimal string, not {type(value).__name__}"
        )

    if not dec.is_finite():
        raise ValueError("Money amount must be finite")
    if dec == 0 and dec.is_signed():
        raise ValueError("Negative zero is not permitted for money amounts")

    _, digits, exp = dec.as_tuple()
    if not isinstance(exp, int):
        raise ValueError("Money amount must be finite")
    if len(digits) > _MAX_DECIMAL_DIGITS or abs(exp) > _MAX_DECIMAL_EXPONENT:
        raise ValueError("Money amount precision/exponent exceeds supported bounds")
    return dec


def _format_decimal_exact(value: Decimal) -> str:
    """Format a validated Decimal as an exact fixed-point string preserving scale without exponents."""
    rendered = format(value, "f")
    if _NEG_ZERO_RE.match(rendered):  # pragma: no cover - defensive guard
        raise ValueError("Negative zero is not permitted for money amounts")
    return rendered


def _reject_floats_recursively(value: Any) -> None:
    stack: list[Any] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, float):
            raise ValueError("Binary float values are not permitted in SnapshotRecord extensions")
        elif isinstance(node, Mapping):
            stack.extend(node.values())
        elif isinstance(node, (list, tuple)):
            stack.extend(node)


NonEmptyStr = Annotated[StrictStr, Field(min_length=1), AfterValidator(_ensure_valid_utf8_str)]
NamespaceStr = Annotated[StrictStr, AfterValidator(_validate_namespace)]
Last4Str = Annotated[StrictStr, AfterValidator(_validate_last4)]
CurrencyStr = Annotated[StrictStr, AfterValidator(_validate_currency)]
SafePositiveInt = Annotated[StrictInt, Field(ge=1, le=MAX_SAFE_INTEGER)]
SafeNonNegativeInt = Annotated[StrictInt, Field(ge=0, le=MAX_SAFE_INTEGER)]
StrictDate = Annotated[_dt.date, BeforeValidator(_parse_rfc3339_date)]
OptionalStrictDate = Annotated[_dt.date | None, BeforeValidator(_parse_rfc3339_date)]
UtcTimestampStr = Annotated[StrictStr, BeforeValidator(_parse_rfc3339_utc_timestamp)]
ExactDecimal = Annotated[Decimal, BeforeValidator(_parse_decimal_exact)]

CoverageState = Literal["unknown", "partial", "complete"]
TotalScope = Literal["order", "delivery_group"]
TotalBasis = Literal["before_tenders", "remaining_due", "refund_total", "unknown"]
TransactionStatus = Literal["pending", "completed", "failed", "cancelled", "unknown"]
LinkState = Literal["confirmed", "candidate"]
RecordKind = Literal["order", "charge", "refund"]


def _to_public_value(value: Any) -> Any:
    if isinstance(value, _ContractModel):
        return value.to_public_dict()
    if isinstance(value, tuple):
        return [_to_public_value(item) for item in value]
    if isinstance(value, Decimal):
        return _format_decimal_exact(value)
    if isinstance(value, _dt.date):
        return value.isoformat()
    if isinstance(value, Mapping):
        return _clone_json_value(value)
    return value


class _ContractModel(BaseModel):
    """Base frozen strict model for v1 contract structures."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset()
    _OMIT_IF_NONE_FIELDS: ClassVar[frozenset[str]] = frozenset()

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize to a plain JSON-ready dict conforming to `orders-v1.schema.json`."""
        result: dict[str, Any] = {}
        for field_name in type(self).model_fields:
            value = getattr(self, field_name)
            if field_name in self._OMIT_IF_NONE_FIELDS and value is None:
                continue
            if (
                field_name not in self._REQUIRED_FIELDS
                and field_name not in self.model_fields_set
                and value is None
            ):
                continue
            result[field_name] = _to_public_value(value)
        return result


class _MoneyBase(_ContractModel):
    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"amount", "currency"})

    amount: ExactDecimal
    currency: CurrencyStr

    @field_serializer("amount")
    def _serialize_amount(self, value: Decimal) -> str:
        return _format_decimal_exact(value)


class MoneyMagnitude(_MoneyBase):
    """Nonnegative exact decimal amount (`>= 0`)."""

    @field_validator("amount")
    @classmethod
    def _check_nonnegative(cls, value: Decimal) -> Decimal:
        if value < 0:
            raise ValueError("MoneyMagnitude amount must be >= 0")
        return value


class MoneyAdjustment(_MoneyBase):
    """Signed exact decimal adjustment amount (negative, zero, or positive; no -0)."""


class MoneyDebit(_MoneyBase):
    """Strictly negative exact decimal charge amount (`< 0`)."""

    @field_validator("amount")
    @classmethod
    def _check_negative(cls, value: Decimal) -> Decimal:
        if value >= 0:
            raise ValueError("MoneyDebit amount must be strictly negative (< 0)")
        return value


class MoneyCredit(_MoneyBase):
    """Strictly positive exact decimal refund amount (`> 0`)."""

    @field_validator("amount")
    @classmethod
    def _check_positive(cls, value: Decimal) -> Decimal:
        if value <= 0:
            raise ValueError("MoneyCredit amount must be strictly positive (> 0)")
        return value


class ProductId(_ContractModel):
    """Namespaced product identifier preserving exact string value (including leading zeros)."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"namespace", "value"})

    namespace: NamespaceStr
    value: NonEmptyStr


class Merchant(_ContractModel):
    """Optional descriptive merchant identity."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"name"})

    name: NonEmptyStr


class CoverageEntry(_ContractModel):
    """Provenance and completeness state for an order section."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"state"})
    _OMIT_IF_NONE_FIELDS: ClassVar[frozenset[str]] = frozenset({"scope", "view", "observed_at"})

    state: CoverageState
    scope: NonEmptyStr | None = None
    view: NonEmptyStr | None = None
    observed_at: UtcTimestampStr | None = None

    @model_validator(mode="after")
    def _check_state_provenance(self) -> CoverageEntry:
        if self.state == "unknown":
            if self.scope is not None or self.view is not None or self.observed_at is not None:
                raise ValueError(
                    'CoverageEntry with state "unknown" must not set scope, view, or observed_at'
                )
        else:
            if self.scope is None or self.view is None or self.observed_at is None:
                raise ValueError(
                    f'CoverageEntry with state "{self.state}" requires scope, view, and observed_at'
                )
        return self


class OrderCoverage(_ContractModel):
    """Section-level coverage declarations for an order snapshot."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"lines", "payments", "planned_tenders"})
    _OMIT_IF_NONE_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"delivery_groups", "adjustments", "totals"}
    )

    lines: CoverageEntry
    payments: CoverageEntry
    planned_tenders: CoverageEntry
    delivery_groups: CoverageEntry | None = None
    adjustments: CoverageEntry | None = None
    totals: CoverageEntry | None = None


class OrderLine(_ContractModel):
    """Single item line within an order snapshot."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"id", "title", "quantity"})

    id: NonEmptyStr
    title: NonEmptyStr | None
    quantity: SafePositiveInt | None
    cancelled_quantity: SafeNonNegativeInt | None = None
    unit_price: MoneyMagnitude | None = None
    extended_price: MoneyMagnitude | None = None
    product_ids: Annotated[tuple[ProductId, ...] | None, BeforeValidator(_validate_sequence_input)] = None

    @model_validator(mode="after")
    def _check_cancelled_quantity(self) -> OrderLine:
        if (
            self.quantity is not None
            and self.cancelled_quantity is not None
            and self.cancelled_quantity > self.quantity
        ):
            raise ValueError(
                f"cancelled_quantity ({self.cancelled_quantity}) exceeds ordered quantity ({self.quantity})"
            )
        return self


class DeliveryGroupLine(_ContractModel):
    """Line membership entry within a delivery group."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"line_id", "quantity"})

    line_id: NonEmptyStr
    quantity: SafePositiveInt | None


class DeliveryGroup(_ContractModel):
    """Fulfillment or shipment group within an order snapshot."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"id", "status", "lines"})

    id: NonEmptyStr
    status: NonEmptyStr
    lines: Annotated[tuple[DeliveryGroupLine, ...] | None, BeforeValidator(_validate_sequence_input)]


class OrderAdjustment(_ContractModel):
    """Signed order-level, delivery-group-level, or line-level adjustment."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"type", "amount"})
    _OMIT_IF_NONE_FIELDS: ClassVar[frozenset[str]] = frozenset({"line_id", "delivery_group_id"})

    type: NonEmptyStr
    amount: MoneyAdjustment
    line_id: NonEmptyStr | None = None
    delivery_group_id: NonEmptyStr | None = None


class PlannedTender(_ContractModel):
    """Order-page planned funding instrument (never an actual settled charge)."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"id", "type", "amount"})
    _OMIT_IF_NONE_FIELDS: ClassVar[frozenset[str]] = frozenset({"network", "last4"})

    id: NonEmptyStr
    type: NonEmptyStr
    amount: MoneyMagnitude | None
    network: NonEmptyStr | None = None
    last4: Last4Str | None = None


class OrderTotal(_ContractModel):
    """Displayed order or delivery-group total with explicit basis semantics."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"label", "value", "scope", "basis"})
    _OMIT_IF_NONE_FIELDS: ClassVar[frozenset[str]] = frozenset({"delivery_group_id"})

    label: NonEmptyStr
    value: MoneyMagnitude
    scope: TotalScope
    basis: TotalBasis
    delivery_group_id: NonEmptyStr | None = None
    applied_tender_ids: Annotated[
        tuple[NonEmptyStr, ...] | None,
        BeforeValidator(_validate_sequence_input),
    ] = None

    @model_validator(mode="after")
    def _check_scope_target(self) -> OrderTotal:
        if self.scope == "order" and self.delivery_group_id is not None:
            raise ValueError('OrderTotal with scope "order" must not set delivery_group_id')
        if self.scope == "delivery_group" and self.delivery_group_id is None:
            raise ValueError('OrderTotal with scope "delivery_group" requires delivery_group_id')
        return self


class OrderData(_ContractModel):
    """Typed `order` snapshot payload."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "placed",
            "status",
            "currency",
            "lines",
            "delivery_groups",
            "adjustments",
            "planned_tenders",
            "totals",
            "coverage",
        }
    )
    _OMIT_IF_NONE_FIELDS: ClassVar[frozenset[str]] = frozenset({"merchant"})

    placed: OptionalStrictDate
    status: NonEmptyStr
    currency: CurrencyStr
    lines: Annotated[tuple[OrderLine, ...] | None, BeforeValidator(_validate_sequence_input)]
    delivery_groups: Annotated[
        tuple[DeliveryGroup, ...] | None, BeforeValidator(_validate_sequence_input)
    ]
    adjustments: Annotated[
        tuple[OrderAdjustment, ...] | None, BeforeValidator(_validate_sequence_input)
    ]
    planned_tenders: Annotated[
        tuple[PlannedTender, ...] | None, BeforeValidator(_validate_sequence_input)
    ]
    totals: Annotated[tuple[OrderTotal, ...] | None, BeforeValidator(_validate_sequence_input)]
    coverage: OrderCoverage
    merchant: Merchant | None = None

    @model_validator(mode="after")
    def _check_order_semantics(self) -> OrderData:
        # Coverage coupling for required and optional sections.
        for section_name in ("lines", "planned_tenders", "delivery_groups", "adjustments", "totals"):
            cov_entry: CoverageEntry | None = getattr(self.coverage, section_name)
            if cov_entry is None:
                continue
            section_val = getattr(self, section_name)
            if section_val is None and cov_entry.state != "unknown":
                raise ValueError(
                    f'coverage.{section_name}.state must be "unknown" when {section_name} is null'
                )
            if section_val is not None and cov_entry.state == "unknown":
                raise ValueError(
                    f'coverage.{section_name}.state must be "partial" or "complete" when {section_name} is an array'
                )

        # Order-local ID uniqueness.
        line_ids: set[str] = set()
        if self.lines is not None:
            for line in self.lines:
                if line.id in line_ids:
                    raise ValueError(f"Duplicate line id {line.id!r}")
                line_ids.add(line.id)

        group_ids: set[str] = set()
        if self.delivery_groups is not None:
            for group in self.delivery_groups:
                if group.id in group_ids:
                    raise ValueError(f"Duplicate delivery_group id {group.id!r}")
                group_ids.add(group.id)

        tender_ids: set[str] = set()
        if self.planned_tenders is not None:
            for tender in self.planned_tenders:
                if tender.id in tender_ids:
                    raise ValueError(f"Duplicate planned_tender id {tender.id!r}")
                tender_ids.add(tender.id)

        # Same-snapshot references.
        if self.delivery_groups is not None:
            for group in self.delivery_groups:
                if group.lines is not None:
                    for gl in group.lines:
                        if gl.line_id not in line_ids:
                            raise ValueError(
                                f"delivery_group {group.id!r} references unknown line_id {gl.line_id!r}"
                            )

        if self.adjustments is not None:
            for adj in self.adjustments:
                if adj.line_id is not None and adj.line_id not in line_ids:
                    raise ValueError(f"adjustment references unknown line_id {adj.line_id!r}")
                if adj.delivery_group_id is not None and adj.delivery_group_id not in group_ids:
                    raise ValueError(
                        f"adjustment references unknown delivery_group_id {adj.delivery_group_id!r}"
                    )

        if self.totals is not None:
            for tot in self.totals:
                if tot.scope == "delivery_group" and tot.delivery_group_id not in group_ids:
                    raise ValueError(
                        f"total references unknown delivery_group_id {tot.delivery_group_id!r}"
                    )
                if tot.applied_tender_ids is not None:
                    for tid in tot.applied_tender_ids:
                        if tid not in tender_ids:
                            raise ValueError(
                                f"total references unknown planned_tender id {tid!r}"
                            )

        return self


class TenderHint(_ContractModel):
    """Minimal masked tender hint on a charge or refund."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"type"})
    _OMIT_IF_NONE_FIELDS: ClassVar[frozenset[str]] = frozenset({"network", "last4"})

    type: NonEmptyStr
    network: NonEmptyStr | None = None
    last4: Last4Str | None = None


class OrderLink(_ContractModel):
    """Typed association from a charge or refund to an order."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"order_id", "state", "basis"})

    order_id: NonEmptyStr
    state: LinkState
    basis: NonEmptyStr
    amount: MoneyMagnitude | None = None


class LineLink(_ContractModel):
    """Typed order-qualified association from a charge or refund to an order line."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"order_id", "line_id", "state", "basis"})

    order_id: NonEmptyStr
    line_id: NonEmptyStr
    state: LinkState
    basis: NonEmptyStr
    amount: MoneyMagnitude | None = None
    quantity: SafePositiveInt | None = None


class DeliveryGroupLink(_ContractModel):
    """Typed order-qualified association from a charge or refund to a delivery group."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"order_id", "delivery_group_id", "state", "basis"}
    )

    order_id: NonEmptyStr
    delivery_group_id: NonEmptyStr
    state: LinkState
    basis: NonEmptyStr
    amount: MoneyMagnitude | None = None


class ChargeLink(_ContractModel):
    """Typed association from a refund to a parent charge."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"charge_id", "state", "basis"})

    charge_id: NonEmptyStr
    state: LinkState
    basis: NonEmptyStr
    amount: MoneyMagnitude | None = None


class ChargeLinks(_ContractModel):
    """Typed links owned by a charge (forbids `charges`)."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset({"orders", "lines", "delivery_groups"})

    orders: Annotated[tuple[OrderLink, ...] | None, BeforeValidator(_validate_sequence_input)]
    lines: Annotated[tuple[LineLink, ...] | None, BeforeValidator(_validate_sequence_input)]
    delivery_groups: Annotated[
        tuple[DeliveryGroupLink, ...] | None, BeforeValidator(_validate_sequence_input)
    ]


class RefundLinks(_ContractModel):
    """Typed links owned by a refund."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"orders", "lines", "delivery_groups", "charges"}
    )

    orders: Annotated[tuple[OrderLink, ...] | None, BeforeValidator(_validate_sequence_input)]
    lines: Annotated[tuple[LineLink, ...] | None, BeforeValidator(_validate_sequence_input)]
    delivery_groups: Annotated[
        tuple[DeliveryGroupLink, ...] | None, BeforeValidator(_validate_sequence_input)
    ]
    charges: Annotated[tuple[ChargeLink, ...] | None, BeforeValidator(_validate_sequence_input)]


class ChargeData(_ContractModel):
    """Typed `charge` snapshot payload (strictly negative debit amount)."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"status", "date", "amount", "tender", "view", "links"}
    )

    status: TransactionStatus
    date: OptionalStrictDate
    amount: MoneyDebit
    tender: TenderHint | None
    view: NonEmptyStr
    links: ChargeLinks


class RefundData(_ContractModel):
    """Typed `refund` snapshot payload (strictly positive credit amount)."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"status", "date", "amount", "tender", "view", "links"}
    )

    status: TransactionStatus
    date: OptionalStrictDate
    amount: MoneyCredit
    tender: TenderHint | None
    view: NonEmptyStr
    links: RefundLinks


_KIND_TO_DATA_MODEL: dict[str, type[OrderData | ChargeData | RefundData]] = {
    "order": OrderData,
    "charge": ChargeData,
    "refund": RefundData,
}


class SnapshotRecord(_ContractModel):
    """Stateless v1 JSON Lines snapshot record envelope."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"v", "source", "kind", "id", "source_id", "observed_at", "data"}
    )
    _OMIT_IF_NONE_FIELDS: ClassVar[frozenset[str]] = frozenset({"extensions"})

    v: Annotated[StrictInt, Field(ge=SUPPORTED_VERSION, le=SUPPORTED_VERSION)] = SUPPORTED_VERSION
    source: NamespaceStr
    kind: RecordKind
    id: NonEmptyStr
    source_id: NonEmptyStr | None = None
    observed_at: UtcTimestampStr
    data: OrderData | ChargeData | RefundData
    extensions: dict[str, dict[str, Any]] | None = None

    @model_validator(mode="before")
    @classmethod
    def _dispatch_data_by_kind(cls, raw: Any) -> Any:
        if not isinstance(raw, Mapping):
            return raw
        kind = raw.get("kind")
        data = raw.get("data")
        target_cls = _KIND_TO_DATA_MODEL.get(kind) if isinstance(kind, str) else None
        if target_cls is not None and isinstance(data, Mapping):
            updated = dict(raw)
            updated["data"] = target_cls.model_validate(data)
            return updated
        return raw

    @field_validator("extensions", mode="before")
    @classmethod
    def _validate_extensions(cls, value: Any) -> dict[str, dict[str, Any]] | None:
        if value is None:
            return None
        if not isinstance(value, Mapping):
            raise ValueError(f"extensions must be a JSON object, got {type(value).__name__}")
        validated: dict[str, dict[str, Any]] = {}
        for ns, payload in value.items():
            if not isinstance(ns, str):
                raise ValueError(f"Extension key must be a string, got {type(ns).__name__}")
            _validate_namespace(ns)
            if not isinstance(payload, Mapping):
                raise ValueError(
                    f"Extension value for {ns!r} must be a JSON object, got {type(payload).__name__}"
                )
            _reject_floats_recursively(payload)
            safety_err = _check_value_safety(payload)
            if safety_err is not None:
                raise ValueError(safety_err.message)
            validated[ns] = _clone_json_value(payload)
        return validated

    @model_validator(mode="after")
    def _check_kind_matches_data(self) -> SnapshotRecord:
        expected_cls = _KIND_TO_DATA_MODEL[self.kind]
        if not isinstance(self.data, expected_cls):
            raise ValueError(
                f'Record kind "{self.kind}" requires data of type {expected_cls.__name__}, '
                f"got {type(self.data).__name__}"
            )
        return self

    def to_jsonl_line(self) -> str:
        """Serialize this snapshot record to a single compact UTF-8 JSON line (without trailing LF)."""
        return _dump_json_compact(self.to_public_dict())


def serialize_jsonl(records: Iterable[SnapshotRecord]) -> str:
    """Serialize snapshot records to an LF-terminated UTF-8 JSON Lines string."""
    lines = [record.to_jsonl_line() for record in records]
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


__all__ = [
    "ChargeData",
    "ChargeLink",
    "ChargeLinks",
    "CoverageEntry",
    "CoverageState",
    "DeliveryGroup",
    "DeliveryGroupLine",
    "DeliveryGroupLink",
    "LineLink",
    "LinkState",
    "Merchant",
    "MoneyAdjustment",
    "MoneyCredit",
    "MoneyDebit",
    "MoneyMagnitude",
    "OrderAdjustment",
    "OrderCoverage",
    "OrderData",
    "OrderLine",
    "OrderLink",
    "OrderTotal",
    "PlannedTender",
    "ProductId",
    "RecordKind",
    "RefundData",
    "RefundLinks",
    "SnapshotRecord",
    "StrictBool",
    "TenderHint",
    "TotalBasis",
    "TotalScope",
    "TransactionStatus",
    "serialize_jsonl",
]
