"""Pydantic typed primitives, exact decimal money models, and public v1 domain records.

Privacy boundary design:
- The primary privacy guarantee is the strict `extra="forbid"` field allowlist on all input and
  domain models combined with redacted diagnostics that never echo rejected input values or
  unknown keys. Disallowed fields (addresses, cookies, headers, raw HTML, full card numbers) are
  excluded structurally before persistence or logging.
- The four regex checks below (`_HTML_TAG_RE`, `_COOKIE_HEADER_RE`, `_PAN_UNBROKEN_RE` /
  `_PAN_GROUPED_RE`, and `_STREET_ADDRESS_RE`) are a short fixed input-boundary **safety net
  only** — they catch accidental placement of obvious raw markup, HTTP session/cookie headers,
  full payment card numbers, or full US street addresses into allowlisted string fields, rather
  than acting as the privacy guarantee.
"""

from __future__ import annotations

import calendar
import datetime as _dt
from decimal import Decimal, InvalidOperation
import json
import re
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    StrictBool,
    field_serializer,
    model_validator,
)
from pydantic.functional_validators import BeforeValidator
from pydantic_core import PydanticCustomError
from rfc3339_validator import validate_rfc3339

from amazon_orders.contract.currencies import ISO_4217_CURRENCIES
from amazon_orders.contract.validator import (
    MAX_SAFE_INTEGER,
    SUPPORTED_VERSION,
    _HISTORICAL_UTC_LEAP_SECOND_DATES,
    _LEAP_SECOND_TABLE_THROUGH,
    _RFC3339_DATE_RE,
    _RFC3339_LEAP_SECOND_RE,
)

EntityKind = Literal["order", "charge", "refund"]
CoverageState = Literal["unknown", "partial", "complete"]
TransactionStatus = Literal["pending", "completed", "failed", "cancelled", "unknown"]
LinkState = Literal["confirmed", "candidate"]
TotalScope = Literal["order", "delivery_group"]
TotalBasis = Literal["before_tenders", "remaining_due", "refund_total", "unknown"]

_NAMESPACE_RE = re.compile(r"\A[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)*\Z", re.ASCII)
_LAST4_RE = re.compile(r"\A[0-9]{4}\Z", re.ASCII)
_CURRENCY_RE = re.compile(r"\A[A-Z]{3}\Z", re.ASCII)
_MAGNITUDE_RE = re.compile(r"\A(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\Z", re.ASCII)
_ADJUSTMENT_RE = re.compile(r"\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\Z", re.ASCII)
_NEG_ZERO_RE = re.compile(r"\A-0(?:\.0+)?\Z", re.ASCII)
_ZERO_RE = re.compile(r"\A-?0(?:\.0+)?\Z", re.ASCII)
_UTC_DATETIME_PARSE_RE = re.compile(
    r"\A(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z\Z",
    re.ASCII,
)
# Short fixed input-boundary safety-net patterns (supplementary to the field allowlist guarantee).
_HTML_TAG_RE = re.compile(r"</?[a-zA-Z][a-zA-Z0-9-]*(?:\s[^<>]*)?/?>")
_COOKIE_HEADER_RE = re.compile(
    r"(?:^|[;\s])(?:cookie|set-cookie|authorization)\s*:|(?:^|[;\s])(?:session[-_]?token|session[-_]?id|ubid[-_]main|at[-_]main|x[-_]main|sid)\s*=",
    re.IGNORECASE,
)
_PAN_UNBROKEN_RE = re.compile(
    r"(?<!\d)(?:3[47]\d{13}|4\d{12}(?:\d{3})?(?:\d{3})?|5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}|6(?:011|5\d{2})\d{12})(?!\d)"
)
_PAN_UNBROKEN_NO_13_RE = re.compile(
    r"(?<!\d)(?:3[47]\d{13}|4\d{15}(?:\d{3})?|5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}|6(?:011|5\d{2})\d{12})(?!\d)"
)
_PAN_GROUPED_RE = re.compile(
    r"(?<!\d)(?:\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,7}|\d{4}[ -]\d{6}[ -]\d{5})(?!\d)"
)
_STREET_ADDRESS_RE = re.compile(
    r"\b\d{1,6}\s+[A-Za-z0-9.\s]{2,40}\b(?:Ave|Avenue|St|Street|Rd|Road|Blvd|Boulevard|Ln|Lane|Dr|Drive|Ct|Court|Way|Pl|Place|Pkwy|Parkway)\b[^,\n]*,\s*[A-Za-z\s]{2,30},?\s+[A-Z]{2}\s+\d{5}(?:-\d{4})?\b",
    re.IGNORECASE,
)
_BARCODE_NAMESPACES = frozenset({"gtin", "ean", "ean13", "jan", "upc", "isbn"})
_MAX_DECIMAL_DIGITS = 4000
_MAX_DECIMAL_ABS_EXP = 1000


def _contains_surrogate(value: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)


def _contains_card_pan(text: str, *, allow_13_digit_barcode: bool = False) -> bool:
    pan_re = _PAN_UNBROKEN_NO_13_RE if allow_13_digit_barcode else _PAN_UNBROKEN_RE
    if pan_re.search(text) is not None:
        return True
    for match in _PAN_GROUPED_RE.finditer(text):
        digits = "".join(ch for ch in match.group(0) if ch.isdigit())
        if 13 <= len(digits) <= 19:
            return True
    return False


def _check_privacy_safety_net(value: str, *, allow_13_digit_barcode: bool = False) -> None:
    if (
        _HTML_TAG_RE.search(value)
        or _COOKIE_HEADER_RE.search(value)
        or _contains_card_pan(value, allow_13_digit_barcode=allow_13_digit_barcode)
        or _STREET_ADDRESS_RE.search(value)
    ):
        raise PydanticCustomError(
            "disallowed_sensitive_content",
            "Value contains prohibited sensitive or raw markup content",
        )


def _validate_raw_nonempty_str(value: Any) -> str:
    if not isinstance(value, str) or not value or _contains_surrogate(value):
        raise PydanticCustomError("invalid_string", "Invalid string")
    return value


def _validate_nonempty_str(value: Any) -> str:
    text = _validate_raw_nonempty_str(value)
    _check_privacy_safety_net(text)
    return text


def _validate_safe_descriptive_str(value: Any) -> str:
    return _validate_nonempty_str(value)


def _validate_namespace(value: Any) -> str:
    text = _validate_nonempty_str(value)
    if not _NAMESPACE_RE.fullmatch(text):
        raise PydanticCustomError("invalid_namespace", "Invalid namespace")
    return text


def _validate_currency(value: Any) -> str:
    text = _validate_nonempty_str(value)
    if not _CURRENCY_RE.fullmatch(text) or text not in ISO_4217_CURRENCIES:
        raise PydanticCustomError("invalid_currency", "Invalid currency")
    return text


def _validate_last4(value: Any) -> str:
    text = _validate_nonempty_str(value)
    if not _LAST4_RE.fullmatch(text):
        raise PydanticCustomError("invalid_last4", "Invalid last4")
    return text


def _validate_event_date(value: Any) -> str:
    if isinstance(value, _dt.datetime):
        raise PydanticCustomError("invalid_date", "Invalid date")
    if isinstance(value, _dt.date):
        return value.isoformat()
    if not isinstance(value, str) or not _RFC3339_DATE_RE.fullmatch(value):
        raise PydanticCustomError("invalid_date", "Invalid date")
    try:
        _dt.date.fromisoformat(value)
    except ValueError:
        raise PydanticCustomError("invalid_date", "Invalid date") from None
    return value


def _is_valid_utc_leap_second(value: str) -> bool:
    match = _RFC3339_LEAP_SECOND_RE.fullmatch(value)
    if match is None or match.group(6) != "Z":
        return False
    year, month, day, hour, minute = (int(match.group(i)) for i in range(1, 6))
    if hour != 23 or minute != 59:
        return False
    try:
        leap_date = _dt.date(year, month, day)
    except ValueError:
        return False
    if leap_date <= _LEAP_SECOND_TABLE_THROUGH:
        return leap_date in _HISTORICAL_UTC_LEAP_SECOND_DATES
    return day == calendar.monthrange(year, month)[1]


def _validate_utc_datetime(value: Any) -> str:
    if isinstance(value, _dt.datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise PydanticCustomError("invalid_timestamp", "Invalid timestamp")
        try:
            utc_val = value.astimezone(_dt.timezone.utc)
        except OverflowError:
            raise PydanticCustomError("invalid_timestamp", "Invalid timestamp") from None
        iso = utc_val.isoformat().replace("+00:00", "Z")
        return iso
    if not isinstance(value, str) or _contains_surrogate(value):
        raise PydanticCustomError("invalid_timestamp", "Invalid timestamp")
    if "T" not in value or not value.endswith("Z"):
        raise PydanticCustomError("invalid_timestamp", "Invalid timestamp")
    if _UTC_DATETIME_PARSE_RE.fullmatch(value) is None:
        raise PydanticCustomError("invalid_timestamp", "Invalid timestamp")
    if not validate_rfc3339(value) and not _is_valid_utc_leap_second(value):
        raise PydanticCustomError("invalid_timestamp", "Invalid timestamp")
    return value


def utc_datetime_sort_key(timestamp: str) -> tuple[int, int, int, int, int, int, Decimal]:
    """Return an exact comparable tuple for an RFC 3339 UTC timestamp string."""
    match = _UTC_DATETIME_PARSE_RE.fullmatch(timestamp)
    if match is None:
        raise ValueError("Invalid validated UTC timestamp")
    year = int(match.group(1))
    month = int(match.group(2))
    day = int(match.group(3))
    hour = int(match.group(4))
    minute = int(match.group(5))
    second = int(match.group(6))
    frac_str = match.group(7)
    frac = Decimal(f"0.{frac_str}") if frac_str is not None else Decimal("0")
    return (year, month, day, hour, minute, second, frac)


def _validate_safe_nonneg_int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PydanticCustomError("invalid_integer", "Invalid integer")
    if value < 0 or value > MAX_SAFE_INTEGER:
        raise PydanticCustomError("invalid_integer", "Invalid integer")
    return value


def _validate_safe_pos_int(value: Any) -> int:
    val = _validate_safe_nonneg_int(value)
    if val < 1:
        raise PydanticCustomError("invalid_integer", "Invalid integer")
    return val


def _validate_decimal_bounds(dec: Decimal) -> Decimal:
    if not dec.is_finite():
        raise PydanticCustomError("invalid_decimal", "Invalid decimal")
    sign, digits, exp = dec.as_tuple()
    if not isinstance(exp, int):
        raise PydanticCustomError("invalid_decimal", "Invalid decimal")
    if sign and dec == 0:
        raise PydanticCustomError("invalid_decimal", "Invalid decimal")
    if abs(exp) > _MAX_DECIMAL_ABS_EXP:
        raise PydanticCustomError("invalid_decimal", "Invalid decimal")
    formatted_digits = len(digits) + max(exp, 0) + max(-exp - len(digits), 0)
    if formatted_digits > _MAX_DECIMAL_DIGITS:
        raise PydanticCustomError("invalid_decimal", "Invalid decimal")
    return dec


def _parse_exact_decimal(
    value: Any,
    *,
    kind: Literal["magnitude", "adjustment", "debit", "credit"],
) -> Decimal:
    if isinstance(value, bool) or isinstance(value, (int, float)):
        raise PydanticCustomError("invalid_decimal", "Invalid decimal")
    if isinstance(value, Decimal):
        dec = _validate_decimal_bounds(value)
    elif isinstance(value, str):
        if _contains_surrogate(value):
            raise PydanticCustomError("invalid_decimal", "Invalid decimal")
        if kind in ("magnitude", "credit"):
            if not _MAGNITUDE_RE.fullmatch(value):
                raise PydanticCustomError("invalid_decimal", "Invalid decimal")
            if kind == "credit" and _ZERO_RE.fullmatch(value):
                raise PydanticCustomError("invalid_decimal", "Invalid decimal")
        elif kind == "adjustment":
            if not _ADJUSTMENT_RE.fullmatch(value) or _NEG_ZERO_RE.fullmatch(value):
                raise PydanticCustomError("invalid_decimal", "Invalid decimal")
        elif kind == "debit":
            if not value.startswith("-") or not _ADJUSTMENT_RE.fullmatch(value) or _ZERO_RE.fullmatch(value):
                raise PydanticCustomError("invalid_decimal", "Invalid decimal")
        try:
            dec = _validate_decimal_bounds(Decimal(value))
        except InvalidOperation:
            raise PydanticCustomError("invalid_decimal", "Invalid decimal") from None
    else:
        raise PydanticCustomError("invalid_decimal", "Invalid decimal")

    if kind == "magnitude" and dec < 0:
        raise PydanticCustomError("invalid_decimal", "Invalid decimal")
    if kind == "debit" and dec >= 0:
        raise PydanticCustomError("invalid_decimal", "Invalid decimal")
    if kind == "credit" and dec <= 0:
        raise PydanticCustomError("invalid_decimal", "Invalid decimal")
    return dec


def format_exact_decimal(value: Decimal) -> str:
    """Format a validated finite Decimal without scientific notation while preserving scale."""
    _validate_decimal_bounds(value)
    text = format(value, "f")
    if text.startswith("-0") and _NEG_ZERO_RE.fullmatch(text):
        raise ValueError("Negative zero Decimal is not permitted")
    return text


NonEmptyStr = Annotated[str, BeforeValidator(_validate_nonempty_str)]
SafeDescriptiveStr = Annotated[str, BeforeValidator(_validate_safe_descriptive_str)]
SourceNamespace = Annotated[str, BeforeValidator(_validate_namespace)]
CurrencyCode = Annotated[str, BeforeValidator(_validate_currency)]
CardLast4 = Annotated[str, BeforeValidator(_validate_last4)]
EventDate = Annotated[str, BeforeValidator(_validate_event_date)]
UTCDateTime = Annotated[str, BeforeValidator(_validate_utc_datetime)]
NonNegativeSafeInt = Annotated[int, BeforeValidator(_validate_safe_nonneg_int)]
PositiveSafeInt = Annotated[int, BeforeValidator(_validate_safe_pos_int)]

MagnitudeDecimal = Annotated[
    Decimal,
    BeforeValidator(lambda v: _parse_exact_decimal(v, kind="magnitude")),
]
AdjustmentDecimal = Annotated[
    Decimal,
    BeforeValidator(lambda v: _parse_exact_decimal(v, kind="adjustment")),
]
DebitDecimal = Annotated[
    Decimal,
    BeforeValidator(lambda v: _parse_exact_decimal(v, kind="debit")),
]
CreditDecimal = Annotated[
    Decimal,
    BeforeValidator(lambda v: _parse_exact_decimal(v, kind="credit")),
]


class _StrictModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class MoneyMagnitude(_StrictModel):
    """Non-negative exact decimal monetary amount with active ISO 4217 currency."""

    amount: MagnitudeDecimal
    currency: CurrencyCode

    @field_serializer("amount", when_used="json")
    def _serialize_amount(self, value: Decimal) -> str:
        return format_exact_decimal(value)

    def to_public_dict(self) -> dict[str, Any]:
        return {"amount": format_exact_decimal(self.amount), "currency": self.currency}


class MoneyAdjustment(_StrictModel):
    """Signed exact decimal adjustment amount (negative, zero, or positive; never -0)."""

    amount: AdjustmentDecimal
    currency: CurrencyCode

    @field_serializer("amount", when_used="json")
    def _serialize_amount(self, value: Decimal) -> str:
        return format_exact_decimal(value)

    def to_public_dict(self) -> dict[str, Any]:
        return {"amount": format_exact_decimal(self.amount), "currency": self.currency}


class MoneyDebit(_StrictModel):
    """Strictly negative exact decimal charge debit."""

    amount: DebitDecimal
    currency: CurrencyCode

    @field_serializer("amount", when_used="json")
    def _serialize_amount(self, value: Decimal) -> str:
        return format_exact_decimal(value)

    def to_public_dict(self) -> dict[str, Any]:
        return {"amount": format_exact_decimal(self.amount), "currency": self.currency}


class MoneyCredit(_StrictModel):
    """Strictly positive exact decimal refund credit."""

    amount: CreditDecimal
    currency: CurrencyCode

    @field_serializer("amount", when_used="json")
    def _serialize_amount(self, value: Decimal) -> str:
        return format_exact_decimal(value)

    def to_public_dict(self) -> dict[str, Any]:
        return {"amount": format_exact_decimal(self.amount), "currency": self.currency}


class ProductId(_StrictModel):
    """Namespaced product identifier preserving leading zeros."""

    namespace: SourceNamespace
    value: Annotated[str, BeforeValidator(_validate_raw_nonempty_str)]

    @model_validator(mode="after")
    def _validate_product_id_safety(self) -> ProductId:
        _check_privacy_safety_net(
            self.value,
            allow_13_digit_barcode=(self.namespace in _BARCODE_NAMESPACES),
        )
        return self

    def to_public_dict(self) -> dict[str, Any]:
        return {"namespace": self.namespace, "value": self.value}


class TenderHint(_StrictModel):
    """Minimal masked tender hint (never carries full PAN)."""

    type: SafeDescriptiveStr
    network: SafeDescriptiveStr | None = None
    last4: CardLast4 | None = None

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": self.type}
        if self.network is not None:
            out["network"] = self.network
        if self.last4 is not None:
            out["last4"] = self.last4
        return out


class Merchant(_StrictModel):
    """Descriptive retailer identity separate from source namespace."""

    name: SafeDescriptiveStr

    def to_public_dict(self) -> dict[str, Any]:
        return {"name": self.name}


class CoverageEntry(_StrictModel):
    """Section coverage metadata distinguishing unknown, partial, and complete within scope."""

    state: CoverageState
    scope: SafeDescriptiveStr | None = None
    view: SafeDescriptiveStr | None = None
    observed_at: UTCDateTime | None = None

    @model_validator(mode="after")
    def _validate_coupling(self) -> CoverageEntry:
        if self.state == "unknown":
            if self.scope is not None or self.view is not None or self.observed_at is not None:
                raise PydanticCustomError("coverage_mismatch", "Invalid coverage")
        else:
            if self.scope is None or self.view is None or self.observed_at is None:
                raise PydanticCustomError("coverage_mismatch", "Invalid coverage")
        return self

    def to_public_dict(self) -> dict[str, Any]:
        if self.state == "unknown":
            return {"state": "unknown"}
        return {
            "state": self.state,
            "scope": self.scope,
            "view": self.view,
            "observed_at": self.observed_at,
        }

    def semantic_key(self) -> tuple[str, str | None, str | None]:
        """Return semantic identity excluding observed_at so unchanged replays stay no-ops."""
        return (self.state, self.scope, self.view)


class OrderLine(_StrictModel):
    """Public order line item with local line ID and preserved ordered/cancelled quantities."""

    id: NonEmptyStr
    title: SafeDescriptiveStr | None
    quantity: PositiveSafeInt | None
    cancelled_quantity: NonNegativeSafeInt | None = None
    unit_price: MoneyMagnitude | None = None
    extended_price: MoneyMagnitude | None = None
    product_ids: tuple[ProductId, ...] | None = None

    @model_validator(mode="after")
    def _validate_quantities(self) -> OrderLine:
        if (
            self.quantity is not None
            and self.cancelled_quantity is not None
            and self.cancelled_quantity > self.quantity
        ):
            raise PydanticCustomError("cancelled_exceeds_ordered", "Invalid quantities")
        return self

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "quantity": self.quantity,
        }
        if self.cancelled_quantity is not None:
            out["cancelled_quantity"] = self.cancelled_quantity
        if self.unit_price is not None:
            out["unit_price"] = self.unit_price.to_public_dict()
        if self.extended_price is not None:
            out["extended_price"] = self.extended_price.to_public_dict()
        if self.product_ids is not None:
            out["product_ids"] = [pid.to_public_dict() for pid in self.product_ids]
        return out


class DeliveryGroupLineRef(_StrictModel):
    """Reference from a delivery group to an order-local line ID."""

    line_id: NonEmptyStr
    quantity: PositiveSafeInt | None

    def to_public_dict(self) -> dict[str, Any]:
        return {"line_id": self.line_id, "quantity": self.quantity}


class DeliveryGroup(_StrictModel):
    """Observed fulfillment/delivery group."""

    id: NonEmptyStr
    status: SafeDescriptiveStr
    lines: tuple[DeliveryGroupLineRef, ...] | None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "lines": (
                None
                if self.lines is None
                else [ref.to_public_dict() for ref in self.lines]
            ),
        }


class OrderAdjustment(_StrictModel):
    """Observed order/line/group adjustment (tax, shipping, discount, credit)."""

    type: SafeDescriptiveStr
    amount: MoneyAdjustment
    line_id: NonEmptyStr | None = None
    delivery_group_id: NonEmptyStr | None = None

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "type": self.type,
            "amount": self.amount.to_public_dict(),
        }
        if self.line_id is not None:
            out["line_id"] = self.line_id
        if self.delivery_group_id is not None:
            out["delivery_group_id"] = self.delivery_group_id
        return out


class OrderTotal(_StrictModel):
    """Observed order or delivery-group total preserving explicit basis."""

    label: SafeDescriptiveStr
    value: MoneyMagnitude
    scope: TotalScope
    basis: TotalBasis
    delivery_group_id: NonEmptyStr | None = None
    applied_tender_ids: tuple[NonEmptyStr, ...] | None = None

    @model_validator(mode="after")
    def _validate_scope(self) -> OrderTotal:
        if self.scope == "order" and self.delivery_group_id is not None:
            raise PydanticCustomError("invalid_delivery_group_scope", "Invalid total scope")
        if self.scope == "delivery_group" and self.delivery_group_id is None:
            raise PydanticCustomError("invalid_delivery_group_scope", "Invalid total scope")
        if self.applied_tender_ids is not None and len(self.applied_tender_ids) != len(
            set(self.applied_tender_ids)
        ):
            raise PydanticCustomError("duplicate_local_id", "Duplicate applied_tender_ids")
        return self

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "label": self.label,
            "value": self.value.to_public_dict(),
            "scope": self.scope,
            "basis": self.basis,
        }
        if self.scope == "delivery_group":
            out["delivery_group_id"] = self.delivery_group_id
        if self.applied_tender_ids is not None:
            out["applied_tender_ids"] = list(self.applied_tender_ids)
        elif "applied_tender_ids" in self.model_fields_set or self.basis == "remaining_due":
            out["applied_tender_ids"] = None
        return out


class PlannedTender(_StrictModel):
    """Expected or applied planned funding tender (never an actual charge)."""

    id: NonEmptyStr
    type: SafeDescriptiveStr
    amount: MoneyMagnitude | None = None
    network: SafeDescriptiveStr | None = None
    last4: CardLast4 | None = None

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "type": self.type,
        }
        if self.network is not None:
            out["network"] = self.network
        if self.last4 is not None:
            out["last4"] = self.last4
        out["amount"] = None if self.amount is None else self.amount.to_public_dict()
        return out


class OrderCoverage(_StrictModel):
    """Per-section coverage map on a public order snapshot."""

    lines: CoverageEntry
    payments: CoverageEntry
    planned_tenders: CoverageEntry
    delivery_groups: CoverageEntry | None = None
    adjustments: CoverageEntry | None = None
    totals: CoverageEntry | None = None

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "lines": self.lines.to_public_dict(),
            "planned_tenders": self.planned_tenders.to_public_dict(),
            "payments": self.payments.to_public_dict(),
        }
        if self.delivery_groups is not None:
            out["delivery_groups"] = self.delivery_groups.to_public_dict()
        if self.adjustments is not None:
            out["adjustments"] = self.adjustments.to_public_dict()
        if self.totals is not None:
            out["totals"] = self.totals.to_public_dict()
        return out


class OrderLink(_StrictModel):
    """Typed link from a charge or refund to an order."""

    order_id: NonEmptyStr
    state: LinkState
    basis: SafeDescriptiveStr
    amount: MoneyMagnitude | None = None

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "order_id": self.order_id,
            "state": self.state,
            "basis": self.basis,
        }
        if self.amount is not None or "amount" in self.model_fields_set:
            out["amount"] = None if self.amount is None else self.amount.to_public_dict()
        return out


class LineLink(_StrictModel):
    """Typed link from a charge or refund to an order-qualified line."""

    order_id: NonEmptyStr
    line_id: NonEmptyStr
    state: LinkState
    basis: SafeDescriptiveStr
    amount: MoneyMagnitude | None = None
    quantity: PositiveSafeInt | None = None

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "order_id": self.order_id,
            "line_id": self.line_id,
            "state": self.state,
            "basis": self.basis,
        }
        if self.amount is not None or "amount" in self.model_fields_set:
            out["amount"] = None if self.amount is None else self.amount.to_public_dict()
        if self.quantity is not None or "quantity" in self.model_fields_set:
            out["quantity"] = self.quantity
        return out


class DeliveryGroupLink(_StrictModel):
    """Typed link from a charge or refund to an order-qualified delivery group."""

    order_id: NonEmptyStr
    delivery_group_id: NonEmptyStr
    state: LinkState
    basis: SafeDescriptiveStr
    amount: MoneyMagnitude | None = None

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "order_id": self.order_id,
            "delivery_group_id": self.delivery_group_id,
            "state": self.state,
            "basis": self.basis,
        }
        if self.amount is not None or "amount" in self.model_fields_set:
            out["amount"] = None if self.amount is None else self.amount.to_public_dict()
        return out


class ChargeLink(_StrictModel):
    """Typed link from a refund to a parent charge."""

    charge_id: NonEmptyStr
    state: LinkState
    basis: SafeDescriptiveStr
    amount: MoneyMagnitude | None = None

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "charge_id": self.charge_id,
            "state": self.state,
            "basis": self.basis,
        }
        if self.amount is not None or "amount" in self.model_fields_set:
            out["amount"] = None if self.amount is None else self.amount.to_public_dict()
        return out


class ChargeLinks(_StrictModel):
    """Links owned by a charge (charges array is forbidden)."""

    orders: tuple[OrderLink, ...] | None
    lines: tuple[LineLink, ...] | None
    delivery_groups: tuple[DeliveryGroupLink, ...] | None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "orders": None if self.orders is None else [lnk.to_public_dict() for lnk in self.orders],
            "lines": None if self.lines is None else [lnk.to_public_dict() for lnk in self.lines],
            "delivery_groups": (
                None
                if self.delivery_groups is None
                else [lnk.to_public_dict() for lnk in self.delivery_groups]
            ),
        }

    def linked_order_ids(self) -> frozenset[str]:
        ids: set[str] = set()
        if self.orders:
            ids.update(lnk.order_id for lnk in self.orders)
        if self.lines:
            ids.update(lnk.order_id for lnk in self.lines)
        if self.delivery_groups:
            ids.update(lnk.order_id for lnk in self.delivery_groups)
        return frozenset(ids)


class RefundLinks(_StrictModel):
    """Links owned by a refund (includes nullable parent charges)."""

    orders: tuple[OrderLink, ...] | None
    lines: tuple[LineLink, ...] | None
    delivery_groups: tuple[DeliveryGroupLink, ...] | None
    charges: tuple[ChargeLink, ...] | None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "orders": None if self.orders is None else [lnk.to_public_dict() for lnk in self.orders],
            "lines": None if self.lines is None else [lnk.to_public_dict() for lnk in self.lines],
            "delivery_groups": (
                None
                if self.delivery_groups is None
                else [lnk.to_public_dict() for lnk in self.delivery_groups]
            ),
            "charges": None if self.charges is None else [lnk.to_public_dict() for lnk in self.charges],
        }

    def linked_order_ids(self) -> frozenset[str]:
        ids: set[str] = set()
        if self.orders:
            ids.update(lnk.order_id for lnk in self.orders)
        if self.lines:
            ids.update(lnk.order_id for lnk in self.lines)
        if self.delivery_groups:
            ids.update(lnk.order_id for lnk in self.delivery_groups)
        return frozenset(ids)

    def linked_charge_ids(self) -> frozenset[str]:
        if not self.charges:
            return frozenset()
        return frozenset(lnk.charge_id for lnk in self.charges)


class AmazonExtension(_StrictModel):
    """Strictly allowlisted Amazon-specific extension metadata."""

    subscribe_and_save: StrictBool | None = None

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.subscribe_and_save is not None:
            out["subscribe_and_save"] = self.subscribe_and_save
        return out


class AllowedExtensions(_StrictModel):
    """Strictly allowlisted top-level record extensions (never carries raw input or private data)."""

    amazon: AmazonExtension | None = None

    def to_public_dict(self) -> dict[str, Any] | None:
        out: dict[str, Any] = {}
        if self.amazon is not None:
            amz = self.amazon.to_public_dict()
            if amz:
                out["amazon"] = amz
        return out or None


class OrderData(_StrictModel):
    """Full public v1 order snapshot payload."""

    placed: EventDate | None
    status: SafeDescriptiveStr
    currency: CurrencyCode
    lines: tuple[OrderLine, ...] | None
    delivery_groups: tuple[DeliveryGroup, ...] | None
    adjustments: tuple[OrderAdjustment, ...] | None
    planned_tenders: tuple[PlannedTender, ...] | None
    totals: tuple[OrderTotal, ...] | None
    coverage: OrderCoverage
    merchant: Merchant | None = None

    @model_validator(mode="after")
    def _validate_semantics(self) -> OrderData:
        line_ids: set[str] = set()
        if self.lines is not None:
            for line in self.lines:
                if line.id in line_ids:
                    raise PydanticCustomError("duplicate_local_id", "Duplicate line id")
                line_ids.add(line.id)

        group_ids: set[str] = set()
        if self.delivery_groups is not None:
            for grp in self.delivery_groups:
                if grp.id in group_ids:
                    raise PydanticCustomError("duplicate_local_id", "Duplicate delivery_group id")
                group_ids.add(grp.id)
                if grp.lines is not None:
                    for ref in grp.lines:
                        if ref.line_id not in line_ids:
                            raise PydanticCustomError("invalid_line_ref", "Unknown line_id")

        tender_ids: set[str] = set()
        if self.planned_tenders is not None:
            for pt in self.planned_tenders:
                if pt.id in tender_ids:
                    raise PydanticCustomError("duplicate_local_id", "Duplicate planned_tender id")
                tender_ids.add(pt.id)

        if self.adjustments is not None:
            for adj in self.adjustments:
                if adj.line_id is not None and adj.line_id not in line_ids:
                    raise PydanticCustomError("invalid_line_ref", "Unknown adjustment line_id")
                if adj.delivery_group_id is not None and adj.delivery_group_id not in group_ids:
                    raise PydanticCustomError(
                        "invalid_delivery_group_ref", "Unknown adjustment delivery_group_id"
                    )

        if self.totals is not None:
            for tot in self.totals:
                if tot.scope == "delivery_group" and tot.delivery_group_id not in group_ids:
                    raise PydanticCustomError(
                        "invalid_delivery_group_ref", "Unknown total delivery_group_id"
                    )
                if tot.applied_tender_ids is not None:
                    for tid in tot.applied_tender_ids:
                        if tid not in tender_ids:
                            raise PydanticCustomError("invalid_tender_ref", "Unknown tender id")

        section_pairs: list[tuple[Any, CoverageEntry | None]] = [
            (self.lines, self.coverage.lines),
            (self.planned_tenders, self.coverage.planned_tenders),
            (self.delivery_groups, self.coverage.delivery_groups),
            (self.adjustments, self.coverage.adjustments),
            (self.totals, self.coverage.totals),
        ]
        for section_val, cov in section_pairs:
            if cov is None:
                continue
            if section_val is None and cov.state != "unknown":
                raise PydanticCustomError("coverage_mismatch", "Null section requires unknown coverage")
            if section_val is not None and cov.state == "unknown":
                raise PydanticCustomError(
                    "coverage_mismatch", "Array section requires partial or complete coverage"
                )
        return self

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "placed": self.placed,
            "status": self.status,
            "currency": self.currency,
            "lines": None if self.lines is None else [ln.to_public_dict() for ln in self.lines],
            "delivery_groups": (
                None
                if self.delivery_groups is None
                else [grp.to_public_dict() for grp in self.delivery_groups]
            ),
            "adjustments": (
                None
                if self.adjustments is None
                else [adj.to_public_dict() for adj in self.adjustments]
            ),
            "planned_tenders": (
                None
                if self.planned_tenders is None
                else [pt.to_public_dict() for pt in self.planned_tenders]
            ),
            "totals": None if self.totals is None else [tot.to_public_dict() for tot in self.totals],
            "coverage": self.coverage.to_public_dict(),
        }
        if self.merchant is not None:
            out["merchant"] = self.merchant.to_public_dict()
        return out


class ChargeData(_StrictModel):
    """Full public v1 charge snapshot payload."""

    status: TransactionStatus
    date: EventDate | None
    amount: MoneyDebit
    tender: TenderHint | None
    view: SafeDescriptiveStr
    links: ChargeLinks

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "date": self.date,
            "amount": self.amount.to_public_dict(),
            "tender": None if self.tender is None else self.tender.to_public_dict(),
            "view": self.view,
            "links": self.links.to_public_dict(),
        }


class RefundData(_StrictModel):
    """Full public v1 refund snapshot payload."""

    status: TransactionStatus
    date: EventDate | None
    amount: MoneyCredit
    tender: TenderHint | None
    view: SafeDescriptiveStr
    links: RefundLinks

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "date": self.date,
            "amount": self.amount.to_public_dict(),
            "tender": None if self.tender is None else self.tender.to_public_dict(),
            "view": self.view,
            "links": self.links.to_public_dict(),
        }


class PendingRecord(_StrictModel):
    """Unsequenced full snapshot or tombstone ready for atomic sequencing by storage (#5)."""

    v: Literal[1] = SUPPORTED_VERSION
    source: SourceNamespace
    store_id: NonEmptyStr
    kind: EntityKind
    id: NonEmptyStr
    rev: PositiveSafeInt
    source_id: NonEmptyStr | None
    observed_at: UTCDateTime
    retracted: StrictBool | None = None
    data: OrderData | ChargeData | RefundData | None = None
    extensions: AllowedExtensions | None = None

    @model_validator(mode="after")
    def _validate_envelope(self) -> PendingRecord:
        if self.retracted is True:
            if self.data is not None:
                raise PydanticCustomError("must_be_null", "Tombstone data must be null")
            return self
        if self.kind == "order" and not isinstance(self.data, OrderData):
            raise PydanticCustomError("invalid_object", "Order record requires OrderData")
        if self.kind == "charge" and not isinstance(self.data, ChargeData):
            raise PydanticCustomError("invalid_object", "Charge record requires ChargeData")
        if self.kind == "refund" and not isinstance(self.data, RefundData):
            raise PydanticCustomError("invalid_object", "Refund record requires RefundData")
        return self

    def with_seq(self, seq: int) -> PublicRecord:
        """Bind a stream sequence number to emit a complete v1 public record."""
        return PublicRecord(
            v=self.v,
            source=self.source,
            store_id=self.store_id,
            seq=seq,
            kind=self.kind,
            id=self.id,
            rev=self.rev,
            source_id=self.source_id,
            observed_at=self.observed_at,
            retracted=self.retracted,
            data=self.data,
            extensions=self.extensions,
        )


class PublicRecord(_StrictModel):
    """Sequenced public v1 JSON Lines record."""

    v: Literal[1] = SUPPORTED_VERSION
    source: SourceNamespace
    store_id: NonEmptyStr
    seq: PositiveSafeInt
    kind: EntityKind
    id: NonEmptyStr
    rev: PositiveSafeInt
    source_id: NonEmptyStr | None
    observed_at: UTCDateTime
    retracted: StrictBool | None = None
    data: OrderData | ChargeData | RefundData | None = None
    extensions: AllowedExtensions | None = None

    @model_validator(mode="after")
    def _validate_envelope(self) -> PublicRecord:
        if self.retracted is True:
            if self.data is not None:
                raise PydanticCustomError("must_be_null", "Tombstone data must be null")
            return self
        if self.kind == "order" and not isinstance(self.data, OrderData):
            raise PydanticCustomError("invalid_object", "Order record requires OrderData")
        if self.kind == "charge" and not isinstance(self.data, ChargeData):
            raise PydanticCustomError("invalid_object", "Charge record requires ChargeData")
        if self.kind == "refund" and not isinstance(self.data, RefundData):
            raise PydanticCustomError("invalid_object", "Refund record requires RefundData")
        return self

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "v": self.v,
            "source": self.source,
            "store_id": self.store_id,
            "seq": self.seq,
            "kind": self.kind,
            "id": self.id,
            "rev": self.rev,
            "source_id": self.source_id,
            "observed_at": self.observed_at,
        }
        if self.retracted is True:
            out["retracted"] = True
            out["data"] = None
        else:
            assert self.data is not None
            out["data"] = self.data.to_public_dict()
            if self.retracted is False:
                out["retracted"] = False
        if self.extensions is not None:
            ext_dict = self.extensions.to_public_dict()
            if ext_dict is not None:
                out["extensions"] = ext_dict
        return out

    def to_jsonl_line(self) -> str:
        """Serialize to one UTF-8 JSON Lines record terminated with LF."""
        return json.dumps(self.to_public_dict(), ensure_ascii=False, separators=(",", ":")) + "\n"


class StreamInfoRecord(_StrictModel):
    """Public v1 stream-info metadata record."""

    v: Literal[1] = SUPPORTED_VERSION
    source: SourceNamespace
    store_id: NonEmptyStr
    high_water: NonNegativeSafeInt

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "v": self.v,
            "source": self.source,
            "store_id": self.store_id,
            "high_water": self.high_water,
        }

    def to_json_bytes(self) -> bytes:
        return (json.dumps(self.to_public_dict(), ensure_ascii=False, indent=2) + "\n").encode("utf-8")


__all__ = [
    "AllowedExtensions",
    "AmazonExtension",
    "CardLast4",
    "ChargeData",
    "ChargeLink",
    "ChargeLinks",
    "CoverageEntry",
    "CoverageState",
    "CurrencyCode",
    "DeliveryGroup",
    "DeliveryGroupLineRef",
    "DeliveryGroupLink",
    "EntityKind",
    "EventDate",
    "LineLink",
    "LinkState",
    "Merchant",
    "MoneyAdjustment",
    "MoneyCredit",
    "MoneyDebit",
    "MoneyMagnitude",
    "NonEmptyStr",
    "NonNegativeSafeInt",
    "OrderAdjustment",
    "OrderCoverage",
    "OrderData",
    "OrderLine",
    "OrderLink",
    "OrderTotal",
    "PendingRecord",
    "PlannedTender",
    "PositiveSafeInt",
    "ProductId",
    "PublicRecord",
    "RefundData",
    "RefundLinks",
    "SafeDescriptiveStr",
    "SourceNamespace",
    "StreamInfoRecord",
    "TenderHint",
    "TotalBasis",
    "TotalScope",
    "TransactionStatus",
    "UTCDateTime",
    "format_exact_decimal",
    "utc_datetime_sort_key",
]
