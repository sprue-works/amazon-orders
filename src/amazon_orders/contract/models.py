"""Shared strict Pydantic v2 domain models for the stateless Orders v1 snapshot contract."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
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
    PlainValidator,
    SerializationInfo,
    SerializerFunctionWrapHandler,
    StrictInt,
    StrictStr,
    ValidationError,
    ValidationInfo,
    field_serializer,
    field_validator,
    model_serializer,
    model_validator,
)

from .currencies import ISO_4217_CURRENCIES
from .validator import (
    MAX_INTEGER_BITS,
    MAX_JSON_DEPTH,
    MAX_JSON_NODES,
    MAX_SAFE_INTEGER,
    SUPPORTED_VERSION,
    _check_value_safety,
    _dump_json_compact,
    _is_valid_rfc3339_date,
    _is_valid_rfc3339_utc_datetime,
)

_NAMESPACE_RE = re.compile(r"\A[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)*\Z", re.ASCII)
_LAST4_RE = re.compile(r"\A[0-9]{4}\Z", re.ASCII)
_CURRENCY_RE = re.compile(r"\A[A-Z]{3}\Z", re.ASCII)
_DECIMAL_STRING_RE = re.compile(r"\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\Z", re.ASCII)
_NEG_ZERO_RE = re.compile(r"\A-0(?:\.0+)?\Z", re.ASCII)
MAX_DECIMAL_DIGITS = 1_000


class _FrozenDict(Mapping[str, Any]):
    """Immutable, hashable, picklable, deep-copyable mapping for frozen extension objects."""

    __slots__ = ("_data", "_hash")

    def __init__(self, data: Mapping[str, Any]) -> None:
        self._data: dict[str, Any] = dict(data)
        self._hash: int | None = None

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def __repr__(self) -> str:
        return repr(self._data)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, _FrozenDict):
            return self._data == other._data
        if isinstance(other, Mapping):
            return self._data == dict(other)
        return NotImplemented

    def __hash__(self) -> int:
        if self._hash is None:
            self._hash = hash(frozenset(self._data.items()))
        return self._hash

    def __reduce__(self) -> tuple[type[_FrozenDict], tuple[dict[str, Any]]]:
        return (_FrozenDict, (dict(self._data),))

    def __deepcopy__(self, _memo: dict[int, Any]) -> _FrozenDict:
        # Deeply frozen: all nested mappings are _FrozenDict and sequences are tuple.
        return self


def _ensure_valid_utf8_str(value: str) -> str:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("String contains an unpaired UTF-16 surrogate code point") from exc
    return value


def _validate_namespace(value: str) -> str:
    _ensure_valid_utf8_str(value)
    if not _NAMESPACE_RE.match(value):
        raise ValueError("Namespace does not match required identifier pattern")
    return value


def _validate_last4(value: str) -> str:
    _ensure_valid_utf8_str(value)
    if not _LAST4_RE.match(value):
        raise ValueError("last4 must be exactly 4 ASCII digits")
    return value


def _validate_currency(value: str) -> str:
    _ensure_valid_utf8_str(value)
    if not _CURRENCY_RE.match(value):
        raise ValueError("Currency must be 3 uppercase ASCII letters")
    if value not in ISO_4217_CURRENCIES:
        raise ValueError("Unrecognized ISO 4217 currency code")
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
            raise ValueError("Invalid RFC 3339 calendar date")
        return _dt.date.fromisoformat(value)
    raise ValueError(f"Expected an RFC 3339 date string or datetime.date, got {type(value).__name__}")


def _parse_rfc3339_utc_timestamp(value: Any) -> str:
    if isinstance(value, _dt.datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("observed_at datetime must be timezone-aware")
        try:
            utc_dt = value.astimezone(_dt.timezone.utc)
        except OverflowError as exc:
            raise ValueError("observed_at datetime overflows UTC range") from exc
        return utc_dt.isoformat().replace("+00:00", "Z")
    if isinstance(value, str):
        _ensure_valid_utf8_str(value)
        if not _is_valid_rfc3339_utc_datetime(value):
            raise ValueError(
                "observed_at must be a valid RFC 3339 UTC timestamp with uppercase T and Z"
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
            raise ValueError("Invalid canonical decimal amount string")
        try:
            dec = Decimal(value)
        except InvalidOperation as exc:
            raise ValueError("Invalid decimal amount") from exc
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
    # Bound the rendered fixed-point digit count so model -> dict -> model always round-trips.
    if len(digits) > MAX_DECIMAL_DIGITS or abs(exp) > MAX_DECIMAL_DIGITS:
        raise ValueError(
            f"Money amount exceeds maximum supported fixed-point precision ({MAX_DECIMAL_DIGITS} digits)"
        )
    int_digits = max(len(digits) + exp, 1)
    frac_digits = max(-exp, 0)
    if int_digits + frac_digits > MAX_DECIMAL_DIGITS:
        raise ValueError(
            f"Money amount exceeds maximum supported fixed-point precision ({MAX_DECIMAL_DIGITS} digits)"
        )
    return dec


def _format_decimal_exact(value: Decimal) -> str:
    """Format a validated Decimal as a fixed-point string without scientific notation."""
    rendered = format(value, "f")
    if _NEG_ZERO_RE.match(rendered):  # pragma: no cover - defensive guard
        raise ValueError("Negative zero is not permitted for money amounts")
    return rendered


def _freeze_json_value(value: Any) -> Any:
    """Iteratively freeze validated JSON containers into _FrozenDict and tuple."""
    if isinstance(value, Mapping):
        root_dict: dict[str, Any] = {}
        order: list[tuple[Any, Any]] = []
        stack: list[tuple[Any, Any]] = [(value, root_dict)]
        while stack:
            src, dst = stack.pop()
            if isinstance(src, Mapping):
                order.append((src, dst))
                for k, v in src.items():
                    if isinstance(v, Mapping):
                        child_d: dict[str, Any] = {}
                        dst[k] = child_d
                        stack.append((v, child_d))
                    elif isinstance(v, (list, tuple)):
                        child_l: list[Any] = []
                        dst[k] = child_l
                        stack.append((v, child_l))
                    else:
                        dst[k] = v
            else:
                order.append((src, dst))
                for item in src:
                    if isinstance(item, Mapping):
                        child_d = {}
                        dst.append(child_d)
                        stack.append((item, child_d))
                    elif isinstance(item, (list, tuple)):
                        child_l = []
                        dst.append(child_l)
                        stack.append((item, child_l))
                    else:
                        dst.append(item)

        frozen_map: dict[int, Any] = {}
        for _src, container in reversed(order):
            if isinstance(container, dict):
                rebuilt = {k: frozen_map.get(id(v), v) for k, v in container.items()}
                frozen_map[id(container)] = _FrozenDict(rebuilt)
            else:
                frozen_map[id(container)] = tuple(frozen_map.get(id(v), v) for v in container)
        return frozen_map[id(root_dict)]
    return value


def _unfreeze_json_value(value: Any) -> Any:
    """Iteratively convert frozen or plain JSON containers into detached plain dict/list copies."""
    if isinstance(value, Mapping):
        root: Any = {}
        stack: list[tuple[Any, Any]] = [(value, root)]
    elif isinstance(value, (list, tuple)):
        root = []
        stack = [(value, root)]
    else:
        return value

    while stack:
        src, dst = stack.pop()
        if isinstance(src, Mapping):
            for k, v in src.items():
                if isinstance(v, Mapping):
                    child: Any = {}
                    dst[k] = child
                    stack.append((v, child))
                elif isinstance(v, (list, tuple)):
                    child = []
                    dst[k] = child
                    stack.append((v, child))
                else:
                    dst[k] = v
        else:
            for item in src:
                if isinstance(item, Mapping):
                    child = {}
                    dst.append(child)
                    stack.append((item, child))
                elif isinstance(item, (list, tuple)):
                    child = []
                    dst.append(child)
                    stack.append((item, child))
                else:
                    dst.append(item)
    return root


def _check_model_resource_bounds(
    root: Any,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> None:
    """Iteratively enforce depth, node count, and integer bit limits without materializing dicts."""
    stack: list[tuple[Any, int]] = [(root, 0)]
    scheduled = 1
    while stack:
        node, depth = stack.pop()
        if isinstance(node, _ContractModel):
            container_depth = depth + 1
            if container_depth > max_depth:
                raise ValueError(
                    f"JSON nesting depth exceeds maximum supported limit ({max_depth})"
                )
            for field_name in node._public_field_names():
                if not hasattr(node, field_name):
                    continue
                val = getattr(node, field_name)
                if field_name in node._OMIT_IF_NONE_FIELDS and val is None:
                    continue
                if (
                    field_name not in node._REQUIRED_FIELDS
                    and field_name not in node.model_fields_set
                    and val is None
                ):
                    continue
                scheduled += 1
                if scheduled > max_nodes:
                    raise ValueError(
                        f"JSON node count exceeds maximum supported limit ({max_nodes})"
                    )
                stack.append((val, container_depth))
        elif isinstance(node, Mapping):
            container_depth = depth + 1
            if container_depth > max_depth:
                raise ValueError(
                    f"JSON nesting depth exceeds maximum supported limit ({max_depth})"
                )
            for v in node.values():
                scheduled += 1
                if scheduled > max_nodes:
                    raise ValueError(
                        f"JSON node count exceeds maximum supported limit ({max_nodes})"
                    )
                stack.append((v, container_depth))
        elif isinstance(node, (list, tuple)):
            container_depth = depth + 1
            if container_depth > max_depth:
                raise ValueError(
                    f"JSON nesting depth exceeds maximum supported limit ({max_depth})"
                )
            for item in node:
                scheduled += 1
                if scheduled > max_nodes:
                    raise ValueError(
                        f"JSON node count exceeds maximum supported limit ({max_nodes})"
                    )
                stack.append((item, container_depth))
        elif isinstance(node, int) and not isinstance(node, bool):
            if node.bit_length() > MAX_INTEGER_BITS:
                raise ValueError(
                    f"Integer magnitude exceeds maximum supported bit limit ({MAX_INTEGER_BITS} bits)"
                )


NonEmptyStr = Annotated[StrictStr, Field(min_length=1), AfterValidator(_ensure_valid_utf8_str)]
NamespaceStr = Annotated[StrictStr, AfterValidator(_validate_namespace)]
Last4Str = Annotated[StrictStr, AfterValidator(_validate_last4)]
CurrencyStr = Annotated[StrictStr, AfterValidator(_validate_currency)]
SafePositiveInt = Annotated[StrictInt, Field(ge=1, le=MAX_SAFE_INTEGER)]
SafeNonNegativeInt = Annotated[StrictInt, Field(ge=0, le=MAX_SAFE_INTEGER)]
OptionalStrictDate = Annotated[_dt.date | None, BeforeValidator(_parse_rfc3339_date)]
UtcTimestampStr = Annotated[StrictStr, BeforeValidator(_parse_rfc3339_utc_timestamp)]
ExactDecimal = Annotated[Decimal, BeforeValidator(_parse_decimal_exact)]

CoverageState = Literal["unknown", "partial", "complete"]
TotalScope = Literal["order", "delivery_group"]
TotalBasis = Literal["before_tenders", "remaining_due", "refund_total", "unknown"]
TransactionStatus = Literal["pending", "completed", "failed", "cancelled", "unknown"]
LinkState = Literal["confirmed", "candidate"]
RecordKind = Literal["order", "charge", "refund"]

# Module-private allowlist mapping each official contract model class to its public v1 fields.
_CONTRACT_PUBLIC_FIELDS: dict[type[_ContractModel], tuple[str, ...]] = {}
_MODELS_SEALED = False
_KNOWN_LOCATION_KEYS: frozenset[str] = frozenset()


def _to_public_value(value: Any) -> Any:
    if isinstance(value, _ContractModel):
        return _ContractModel.to_public_dict(value)
    if isinstance(value, tuple):
        return [_to_public_value(item) for item in value]
    if isinstance(value, Decimal):
        return _format_decimal_exact(value)
    if isinstance(value, _dt.date):
        return value.isoformat()
    if isinstance(value, Mapping):
        return _unfreeze_json_value(value)
    return value


def _model_to_validation_dict(instance: _ContractModel) -> dict[str, Any]:
    """Extract declared fields from a model instance for strict revalidation without unset omit-only nulls."""
    cls = type(instance)
    fields_set = instance.model_fields_set
    out: dict[str, Any] = {}
    for k in cls.model_fields:
        if not hasattr(instance, k):
            continue
        val = getattr(instance, k)
        if k in cls._OMIT_IF_NONE_FIELDS and val is None and k not in fields_set:
            continue
        if k not in cls._REQUIRED_FIELDS and k not in fields_set and val is None:
            continue
        out[k] = val
    return out


def _unwrap_model_value(value: Any) -> Any:
    if isinstance(value, _ContractModel):
        return _model_to_validation_dict(value)
    if isinstance(value, (list, tuple)) and any(isinstance(item, _ContractModel) for item in value):
        return [_model_to_validation_dict(item) if isinstance(item, _ContractModel) else item for item in value]
    return value


class _ContractModel(BaseModel):
    """Base sealed, frozen, strict model for v1 contract structures."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        hide_input_in_errors=True,
        revalidate_instances="never",
    )

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset()
    _OMIT_IF_NONE_FIELDS: ClassVar[frozenset[str]] = frozenset()

    @classmethod
    def __pydantic_init_subclass__(cls, **kwargs: Any) -> None:
        super().__pydantic_init_subclass__(**kwargs)
        if _MODELS_SEALED or cls.__module__ != __name__:
            raise TypeError(f"{cls.__name__} cannot subclass sealed contract model")
        if not cls.__name__.startswith("_"):
            _CONTRACT_PUBLIC_FIELDS[cls] = tuple(cls.model_fields)

    @model_validator(mode="before")
    @classmethod
    def _reject_extra_keys_privately(cls, raw: Any) -> Any:
        if isinstance(raw, _ContractModel):
            return _model_to_validation_dict(raw)
        if isinstance(raw, Mapping):
            allowed = cls.model_fields
            needs_unwrap = False
            for key, val in raw.items():
                if not isinstance(key, str) or key not in allowed:
                    raise ValueError("Unexpected extra property is not permitted")
                if key in cls._OMIT_IF_NONE_FIELDS and val is None:
                    raise ValueError("Optional non-nullable field must be omitted rather than null")
                if isinstance(val, _ContractModel) or (
                    isinstance(val, (list, tuple)) and any(isinstance(item, _ContractModel) for item in val)
                ):
                    needs_unwrap = True
            if needs_unwrap:
                return {k: _unwrap_model_value(v) for k, v in raw.items()}
        return raw

    def _public_field_names(self) -> tuple[str, ...]:
        fields = _CONTRACT_PUBLIC_FIELDS.get(type(self))
        if fields is None:  # pragma: no cover - defensive guard
            raise TypeError(f"Unregistered contract model {type(self).__name__}")
        return fields

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize strictly declared v1 public fields to a plain JSON-ready dict."""
        result: dict[str, Any] = {}
        for field_name in self._public_field_names():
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

    @model_serializer(mode="wrap")
    def _serialize_public(
        self,
        handler: SerializerFunctionWrapHandler,
        _info: SerializationInfo,
    ) -> dict[str, Any]:
        data = handler(self)
        out: dict[str, Any] = {}
        for field_name in self._public_field_names():
            if field_name not in data:
                continue
            value = getattr(self, field_name)
            if field_name in self._OMIT_IF_NONE_FIELDS and value is None:
                continue
            if (
                field_name not in self._REQUIRED_FIELDS
                and field_name not in self.model_fields_set
                and value is None
            ):
                continue
            dumped = data[field_name]
            out[field_name] = list(dumped) if isinstance(dumped, tuple) else dumped
        return out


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
            raise ValueError("cancelled_quantity exceeds ordered quantity")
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

    @field_serializer("placed")
    def _serialize_placed(self, value: _dt.date | None) -> str | None:
        return value.isoformat() if value is not None else None

    @model_validator(mode="after")
    def _check_order_semantics(self) -> OrderData:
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

        line_ids: set[str] = set()
        if self.lines is not None:
            for line in self.lines:
                if line.id in line_ids:
                    raise ValueError("Duplicate order line id")
                line_ids.add(line.id)

        group_ids: set[str] = set()
        if self.delivery_groups is not None:
            for group in self.delivery_groups:
                if group.id in group_ids:
                    raise ValueError("Duplicate delivery_group id")
                group_ids.add(group.id)

        tender_ids: set[str] = set()
        if self.planned_tenders is not None:
            for tender in self.planned_tenders:
                if tender.id in tender_ids:
                    raise ValueError("Duplicate planned_tender id")
                tender_ids.add(tender.id)

        if self.delivery_groups is not None:
            for group in self.delivery_groups:
                if group.lines is not None:
                    for gl in group.lines:
                        if gl.line_id not in line_ids:
                            raise ValueError("delivery_group references unknown line_id")

        if self.adjustments is not None:
            for adj in self.adjustments:
                if adj.line_id is not None and adj.line_id not in line_ids:
                    raise ValueError("adjustment references unknown line_id")
                if adj.delivery_group_id is not None and adj.delivery_group_id not in group_ids:
                    raise ValueError("adjustment references unknown delivery_group_id")

        if self.totals is not None:
            for tot in self.totals:
                if tot.scope == "delivery_group" and tot.delivery_group_id not in group_ids:
                    raise ValueError("total references unknown delivery_group_id")
                if tot.applied_tender_ids is not None:
                    for tid in tot.applied_tender_ids:
                        if tid not in tender_ids:
                            raise ValueError("total references unknown planned_tender id")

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

    @field_serializer("date")
    def _serialize_date(self, value: _dt.date | None) -> str | None:
        return value.isoformat() if value is not None else None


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

    @field_serializer("date")
    def _serialize_date(self, value: _dt.date | None) -> str | None:
        return value.isoformat() if value is not None else None


_KIND_TO_DATA_MODEL: dict[str, type[OrderData | ChargeData | RefundData]] = {
    "order": OrderData,
    "charge": ChargeData,
    "refund": RefundData,
}


def _validate_and_freeze_extensions(value: Any) -> Mapping[str, Mapping[str, Any]] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ValueError(f"extensions must be a JSON object, got {type(value).__name__}")
    # Enforce bounded depth, node count, zero floats, and zero raw Decimals BEFORE freezing.
    safety_err = _check_value_safety(
        value,
        max_depth=MAX_JSON_DEPTH - 1,
        max_nodes=MAX_JSON_NODES,
        reject_floats=True,
        reject_decimals=True,
        allow_tuples=True,
    )
    if safety_err is not None:
        raise ValueError(safety_err.message)
    for ns, payload in value.items():
        if not isinstance(ns, str):
            raise ValueError(f"Extension key must be a string, got {type(ns).__name__}")
        _validate_namespace(ns)
        if not isinstance(payload, Mapping):
            raise ValueError(
                f"Extension value must be a JSON object, got {type(payload).__name__}"
            )
    return _freeze_json_value(value)


class SnapshotRecord(_ContractModel):
    """Stateless v1 JSON Lines snapshot record envelope (sealed closed-world producer model)."""

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"v", "source", "kind", "id", "source_id", "observed_at", "data"}
    )
    _OMIT_IF_NONE_FIELDS: ClassVar[frozenset[str]] = frozenset({"extensions"})

    v: Annotated[StrictInt, Field(ge=SUPPORTED_VERSION, le=SUPPORTED_VERSION)]
    source: NamespaceStr
    kind: RecordKind
    id: NonEmptyStr
    source_id: NonEmptyStr | None
    observed_at: UtcTimestampStr
    data: OrderData | ChargeData | RefundData
    extensions: Annotated[
        Mapping[str, Mapping[str, Any]] | None,
        PlainValidator(_validate_and_freeze_extensions),
    ] = None

    @model_validator(mode="before")
    @classmethod
    def _check_pre_validation_bounds(cls, raw: Any) -> Any:
        if isinstance(raw, Mapping):
            _check_model_resource_bounds(raw)
        return raw

    @field_validator("data", mode="before")
    @classmethod
    def _validate_data_for_kind(cls, value: Any, info: ValidationInfo) -> Any:
        kind = info.data.get("kind")
        target_cls = _KIND_TO_DATA_MODEL.get(kind) if isinstance(kind, str) else None
        if target_cls is not None and isinstance(value, Mapping):
            return target_cls.model_validate(value)
        return value

    @field_serializer("extensions", mode="wrap")
    def _serialize_extensions(
        self,
        value: Mapping[str, Mapping[str, Any]] | None,
        handler: SerializerFunctionWrapHandler,
    ) -> dict[str, Any] | None:
        if value is None:
            return None
        return handler(_unfreeze_json_value(value))

    @model_validator(mode="after")
    def _check_record_invariants(self) -> SnapshotRecord:
        expected_cls = _KIND_TO_DATA_MODEL[self.kind]
        if not isinstance(self.data, expected_cls):
            raise ValueError(
                f'Record kind "{self.kind}" requires data of type {expected_cls.__name__}, '
                f"got {type(self.data).__name__}"
            )
        # Enforce aggregate depth/node/integer bounds directly on the typed graph without allocating dicts.
        _check_model_resource_bounds(self)
        return self

    def to_jsonl_line(self) -> str:
        """Serialize this snapshot record to a single compact UTF-8 JSON line (without trailing LF)."""
        return _dump_json_compact(self.to_public_dict(), reject_floats=True)


_MODELS_SEALED = True
_KNOWN_LOCATION_KEYS = frozenset(
    field_name for fields in _CONTRACT_PUBLIC_FIELDS.values() for field_name in fields
)


def format_model_validation_error(exc: ValidationError) -> str:
    """Format a Pydantic ValidationError without echoing input values or untrusted keys."""
    parts: list[str] = []
    for err in exc.errors(include_input=False, include_context=False):
        loc_segments: list[str] = []
        in_extensions = False
        for seg in err.get("loc", ()):
            if in_extensions:
                loc_segments.append("<extension>")
                break
            if isinstance(seg, int):
                loc_segments.append(str(seg))
            elif isinstance(seg, str):
                if seg == "extensions":
                    loc_segments.append("extensions")
                    in_extensions = True
                elif seg in _KNOWN_LOCATION_KEYS or seg in _KIND_TO_DATA_MODEL:
                    loc_segments.append(seg)
                else:
                    loc_segments.append("<field>")
            else:
                loc_segments.append("<field>")
        loc_str = ".".join(loc_segments) if loc_segments else "<root>"
        err_type = err.get("type", "validation_error")
        msg = err.get("msg", "validation failed")
        parts.append(f"{loc_str} [{err_type}]: {msg}")
    return "; ".join(parts)


def serialize_jsonl(records: Iterable[SnapshotRecord]) -> str:
    """Serialize snapshot records to an LF-terminated UTF-8 JSON Lines string."""
    lines = [record.to_jsonl_line() for record in records]
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


__all__ = [
    "MAX_DECIMAL_DIGITS",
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
    "TenderHint",
    "TotalBasis",
    "TotalScope",
    "TransactionStatus",
    "format_model_validation_error",
    "serialize_jsonl",
]
