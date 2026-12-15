"""Redacted diagnostic types and error helpers for normalization."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from amazon_orders.contract import ContractError

# Complete static allowlist of field names used across normalization input and domain models.
# Any path segment not in this set (and not a non-negative integer index) is masked in diagnostics
# so hostile or private dictionary keys can never leak into error paths or messages.
ALLOWLISTED_DIAGNOSTIC_FIELDS: frozenset[str] = frozenset(
    {
        "adjustments",
        "adjustments_coverage",
        "amazon",
        "amount",
        "applied_tender_ids",
        "basis",
        "cancelled_quantity",
        "capture_row_index",
        "charge_id",
        "charges",
        "completeness",
        "coverage",
        "currency",
        "data",
        "date",
        "delivery_group_id",
        "delivery_groups",
        "delivery_groups_coverage",
        "event_date",
        "explicit_correction",
        "extended_price",
        "extensions",
        "has_refund_status_link",
        "high_water",
        "id",
        "kind",
        "label",
        "last4",
        "line_id",
        "lines",
        "lines_coverage",
        "links",
        "local_id",
        "merchant",
        "name",
        "namespace",
        "network",
        "observation_id",
        "observed_at",
        "order",
        "order_id",
        "order_local_id",
        "order_source_id",
        "orders",
        "parser_version",
        "payment",
        "payments",
        "payments_coverage",
        "placed",
        "planned_tenders",
        "planned_tenders_coverage",
        "product_ids",
        "quantity",
        "reason",
        "replaced_store_id",
        "replay_id",
        "resolution",
        "retracted",
        "rev",
        "scope",
        "section_scope",
        "seq",
        "source",
        "source_id",
        "state",
        "status",
        "store_id",
        "subscribe_and_save",
        "target_kind",
        "tender",
        "title",
        "totals",
        "totals_coverage",
        "transaction",
        "transactions",
        "tx_kind",
        "type",
        "unit_price",
        "update_view",
        "v",
        "value",
        "view",
        "visible_credit_rows",
    }
)

_PYDANTIC_CODE_MESSAGES: dict[str, tuple[str, str]] = {
    "bool_parsing": ("invalid_boolean", "Expected a boolean value"),
    "bool_type": ("invalid_boolean", "Expected a boolean value"),
    "decimal_max_digits": ("invalid_decimal", "Decimal value exceeds maximum precision"),
    "decimal_parsing": ("invalid_decimal", "Invalid decimal amount"),
    "decimal_type": ("invalid_decimal", "Expected an exact decimal string or Decimal value"),
    "dict_type": ("invalid_object", "Expected a JSON object"),
    "extra_forbidden": ("disallowed_field", "Field is not permitted by the input allowlist"),
    "frozen_instance": ("immutable_model", "Model instance is immutable"),
    "greater_than": ("out_of_range", "Numeric value is below allowed minimum"),
    "greater_than_equal": ("out_of_range", "Numeric value is below allowed minimum"),
    "int_from_float": ("invalid_integer", "Expected an exact integer, not a floating-point number"),
    "int_parsing": ("invalid_integer", "Expected an exact integer"),
    "int_type": ("invalid_integer", "Expected an exact integer"),
    "less_than": ("out_of_range", "Numeric value exceeds allowed maximum"),
    "less_than_equal": ("out_of_range", "Numeric value exceeds allowed maximum"),
    "list_type": ("invalid_array", "Expected an array"),
    "literal_error": ("invalid_enum", "Value is not an allowed enum member"),
    "missing": ("missing_field", "Required field is missing"),
    "model_attributes_type": ("invalid_object", "Expected a structured object"),
    "model_type": ("invalid_object", "Expected a structured object"),
    "none_required": ("must_be_null", "Field must be null"),
    "string_pattern_mismatch": ("invalid_format", "String does not match required format"),
    "string_too_short": ("empty_string", "String must be non-empty"),
    "string_type": ("invalid_string", "Expected a string value"),
    "too_short": ("too_short", "Collection has fewer items than required"),
    "tuple_type": ("invalid_array", "Expected an array"),
    "union_tag_invalid": ("invalid_kind", "Discriminator tag is not an allowed observation kind"),
    "union_tag_not_found": ("missing_kind", "Required discriminator field 'kind' is missing"),
}

_CUSTOM_SAFE_CODES: dict[str, str] = {
    "ambiguous_entity_identity": "Conflicting local_id and source_id refer to different entities",
    "cancelled_exceeds_ordered": "Cancelled quantity cannot exceed ordered quantity",
    "conflicting_tx_kind_sign": "Transaction amount sign conflicts with tx_kind",
    "coverage_mismatch": "Section coverage state conflicts with section value",
    "disallowed_field": "Field is not permitted by the input allowlist",
    "disallowed_sensitive_content": "Value contains prohibited sensitive or raw markup content",
    "duplicate_key": "Input JSON contains duplicate object member names",
    "duplicate_local_id": "Collection contains duplicate local identifiers",
    "entity_not_retracted": "Restoration requires an existing retracted entity",
    "entity_retracted": "Retracted entity cannot be updated without explicit restoration",
    "implicit_restoration": "Restoring a retracted entity requires explicit retracted=false",
    "invalid_currency": "Currency must be an active ISO 4217 three-letter code",
    "invalid_date": "Event date must be a valid RFC 3339 calendar date (YYYY-MM-DD)",
    "invalid_decimal": "Amount must be a finite exact decimal string or Decimal matching contract sign rules",
    "invalid_delivery_group_ref": "Reference targets a delivery_group_id absent from delivery_groups",
    "invalid_delivery_group_scope": "delivery_group_id is required iff total scope is 'delivery_group'",
    "invalid_integer": "Expected a safe non-boolean integer",
    "invalid_json": "Input is not valid strict UTF-8 JSON",
    "invalid_key": "Object keys must be valid UTF-8 strings",
    "invalid_last4": "Card last4 must be exactly four ASCII digits",
    "invalid_line_ref": "Reference targets a line_id absent from lines",
    "invalid_link_section": "Link section is not permitted for this entity kind",
    "invalid_namespace": "Namespace does not match allowed identifier syntax",
    "invalid_restoration_payload": "Restoration payload does not match target_kind",
    "invalid_root": "Input root must be a JSON object",
    "invalid_string": "Expected a valid non-empty UTF-8 string without unpaired surrogates",
    "invalid_summary_target": "Sparse summary must target exactly one of order or payment",
    "invalid_tender_ref": "applied_tender_ids references a tender id absent from planned_tenders",
    "invalid_timestamp": "Timestamp must be a valid RFC 3339 UTC date-time ending in 'Z'",
    "invalid_utf8": "Input bytes are not valid UTF-8",
    "missing_entity_identity": "Observation target must provide at least one of local_id or source_id",
    "missing_order_link_target": "Order link must specify at least one of order_id or order_source_id",
    "missing_order_required_fields": "Initial order observation requires status and currency",
    "nesting_depth_exceeded": "Input JSON exceeds maximum nesting depth",
    "node_limit_exceeded": "Input JSON exceeds maximum node limit",
    "non_monotonic_revision": "Entity revision must strictly increase within a stream",
    "reused_store_id": "Replacement store_id must differ from replaced_store_id",
    "unknown_entity": "Target entity does not exist in this stream",
    "utf8_bom": "UTF-8 BOM is not permitted",
    "utf8_bom_forbidden": "UTF-8 BOM is not permitted",
}


_INTERNAL_UNION_TAGS: frozenset[str] = frozenset(
    {
        "empty_store_init",
        "entity_restoration",
        "entity_retraction",
        "link_correction",
        "order_snapshot",
        "payment_events",
        "return_status",
        "sparse_summary",
    }
)

# Static set of allowlisted array-valued fields whose immediate child segment may be an integer index.
# Numeric keys in any other position (e.g. a Python dict with an integer PAN key) are always masked.
_ARRAY_DIAGNOSTIC_FIELDS: frozenset[str] = frozenset(
    {
        "adjustments",
        "applied_tender_ids",
        "charges",
        "delivery_groups",
        "lines",
        "orders",
        "planned_tenders",
        "product_ids",
        "totals",
        "transactions",
        "visible_credit_rows",
    }
)


def _escape_pointer_token(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def format_redacted_pointer(
    loc: Sequence[int | str],
    *,
    mask_last_as_disallowed: bool = False,
) -> str:
    """Format a Pydantic error location as a redacted RFC 6901 JSON Pointer.

    Only non-negative integer array indices under known array fields and statically allowlisted
    field names are kept. All other segments (union branch names, unknown or numeric dict keys,
    etc.) are filtered or masked so raw user input can never appear in diagnostic output.
    """
    tokens: list[str] = []
    last_idx = len(loc) - 1
    prev_field: str | None = None
    for idx, part in enumerate(loc):
        if isinstance(part, int) and not isinstance(part, bool) and part >= 0:
            if prev_field in _ARRAY_DIAGNOSTIC_FIELDS and not (
                mask_last_as_disallowed and idx == last_idx
            ):
                tokens.append(str(part))
            elif mask_last_as_disallowed and idx == last_idx:
                tokens.append("<disallowed_field>")
            else:
                tokens.append("<redacted_key>")
            prev_field = None
            continue
        if not isinstance(part, str):
            tokens.append(
                "<disallowed_field>"
                if (mask_last_as_disallowed and idx == last_idx)
                else "<redacted_key>"
            )
            prev_field = None
            continue
        if mask_last_as_disallowed and idx == last_idx:
            tokens.append("<disallowed_field>")
            prev_field = None
            continue
        if part in ALLOWLISTED_DIAGNOSTIC_FIELDS:
            tokens.append(_escape_pointer_token(part))
            prev_field = part
            continue
        # Pydantic inserts internal union branch class/tag names (e.g. "order_snapshot",
        # "OrderSnapshotObservation", "function-after[...]") that are not JSON object keys;
        # skip known internal branch labels when not the terminal key, and mask any unknown key.
        if idx < last_idx and (
            part in _INTERNAL_UNION_TAGS
            or part[:1].isupper()
            or "[" in part
            or "(" in part
            or " " in part
        ):
            continue
        tokens.append("<redacted_key>")
        prev_field = None
    if not tokens:
        return ""
    return "/" + "/".join(tokens)


class DiagnosticIssue(BaseModel):
    """Redacted machine-readable diagnostic emitted when normalization rejects input."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    code: str
    path: str
    message: str


class NormalizationError(ValueError):
    """Raised when manual input fails allowlist validation, domain invariants, or contract checks."""

    def __init__(self, issues: Sequence[DiagnosticIssue]) -> None:
        if not issues:
            issues = (
                DiagnosticIssue(
                    code="normalization_failed",
                    path="",
                    message="Input failed normalization validation",
                ),
            )
        self.issues: tuple[DiagnosticIssue, ...] = tuple(issues)
        summary = "; ".join(
            f"[{issue.code}] {issue.path or '/'}: {issue.message}"
            for issue in self.issues
        )
        super().__init__(summary)


def redact_pydantic_error(exc: ValidationError) -> tuple[DiagnosticIssue, ...]:
    """Convert a Pydantic ValidationError into strictly redacted DiagnosticIssue entries."""
    issues: list[DiagnosticIssue] = []
    seen: set[tuple[str, str, str]] = set()
    for err in exc.errors(include_url=False, include_context=False, include_input=False):
        err_type = str(err.get("type", "validation_error"))
        loc = err.get("loc", ())
        is_extra = err_type == "extra_forbidden"
        path = format_redacted_pointer(loc, mask_last_as_disallowed=is_extra)
        if err_type in _CUSTOM_SAFE_CODES:
            code = err_type
            message = _CUSTOM_SAFE_CODES[err_type]
        elif err_type in _PYDANTIC_CODE_MESSAGES:
            code, message = _PYDANTIC_CODE_MESSAGES[err_type]
        else:
            code = "validation_error"
            message = "Field failed validation"
        key = (code, path, message)
        if key not in seen:
            seen.add(key)
            issues.append(DiagnosticIssue(code=code, path=path, message=message))
    return tuple(issues)


def redact_contract_errors(errors: Iterable[ContractError]) -> tuple[DiagnosticIssue, ...]:
    """Convert ContractError instances into strictly redacted DiagnosticIssue entries."""
    issues: list[DiagnosticIssue] = []
    seen: set[tuple[str, str, str]] = set()
    for err in errors:
        raw_path = err.details.get("instance_path")
        if isinstance(raw_path, str) and raw_path.startswith("/"):
            raw_parts = raw_path[1:].split("/")
            loc: list[int | str] = [
                int(tok)
                if (tok.isascii() and tok.isdigit())
                else tok.replace("~1", "/").replace("~0", "~")
                for tok in raw_parts
            ]
            path = format_redacted_pointer(loc)
        else:
            path = ""
        code = err.code if err.code in _CUSTOM_SAFE_CODES else f"contract_{err.code}"
        message = _CUSTOM_SAFE_CODES.get(
            err.code,
            "Record failed v1 contract validation",
        )
        key = (code, path, message)
        if key not in seen:
            seen.add(key)
            issues.append(DiagnosticIssue(code=code, path=path, message=message))
    return tuple(issues)


def single_issue_error(code: str, path: str = "") -> NormalizationError:
    """Create a NormalizationError with a single static redacted diagnostic."""
    message = _CUSTOM_SAFE_CODES.get(code, "Input failed normalization validation")
    return NormalizationError((DiagnosticIssue(code=code, path=path, message=message),))
