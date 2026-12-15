"""Offline v1 JSON Lines schema, framing, semantic, and replay validator."""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
import datetime as _dt
from decimal import Decimal, InvalidOperation
import json
import math
from pathlib import Path
import re
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from jsonschema.exceptions import best_match as _best_schema_match
from jsonschema.validators import extend as _extend_validator
from rfc3339_validator import validate_rfc3339

from .currencies import ISO_4217_CURRENCIES

SUPPORTED_VERSION = 1
MAX_SAFE_INTEGER = 9_007_199_254_740_991
MAX_JSON_DEPTH = 128
MAX_JSON_NODES = 100_000
MAX_INTEGER_BITS = 14_000
_MAX_INTEGER_EXCLUSIVE = 1 << MAX_INTEGER_BITS
_MAX_INTEGER_DECIMAL_DIGITS = int(math.floor(MAX_INTEGER_BITS * math.log10(2))) + 1

_REPO_SCHEMA_DIR = Path(__file__).resolve().parents[3] / "schemas"
_BUNDLED_SCHEMA_DIR = Path(__file__).resolve().with_name("_schemas")
_RFC3339_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z", re.ASCII)
_RFC3339_LEAP_SECOND_RE = re.compile(
    r"\A(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):60(?:\.\d+)?(Z|([+-])(\d{2}):(\d{2}))\Z",
    re.ASCII,
)
# Pinned IERS Bulletin C positive UTC leap-second dates through 2026-12-31.
_LEAP_SECOND_TABLE_THROUGH = _dt.date(2026, 12, 31)
_HISTORICAL_UTC_LEAP_SECOND_DATES: frozenset[_dt.date] = frozenset(
    {
        _dt.date(1972, 6, 30),
        _dt.date(1972, 12, 31),
        _dt.date(1973, 12, 31),
        _dt.date(1974, 12, 31),
        _dt.date(1975, 12, 31),
        _dt.date(1976, 12, 31),
        _dt.date(1977, 12, 31),
        _dt.date(1978, 12, 31),
        _dt.date(1979, 12, 31),
        _dt.date(1981, 6, 30),
        _dt.date(1982, 6, 30),
        _dt.date(1983, 6, 30),
        _dt.date(1985, 6, 30),
        _dt.date(1987, 12, 31),
        _dt.date(1989, 12, 31),
        _dt.date(1990, 12, 31),
        _dt.date(1992, 6, 30),
        _dt.date(1993, 6, 30),
        _dt.date(1994, 6, 30),
        _dt.date(1995, 12, 31),
        _dt.date(1997, 6, 30),
        _dt.date(1998, 12, 31),
        _dt.date(2005, 12, 31),
        _dt.date(2008, 12, 31),
        _dt.date(2012, 6, 30),
        _dt.date(2015, 6, 30),
        _dt.date(2016, 12, 31),
    }
)


def _has_both_schemas(directory: Path) -> bool:
    return (
        (directory / "orders-v1.schema.json").is_file()
        and (directory / "stream-info-v1.schema.json").is_file()
    )


def _default_schema_dir() -> Path:
    if _has_both_schemas(_BUNDLED_SCHEMA_DIR):
        return _BUNDLED_SCHEMA_DIR
    if _has_both_schemas(_REPO_SCHEMA_DIR):
        return _REPO_SCHEMA_DIR
    return _BUNDLED_SCHEMA_DIR


def _to_ecma_pattern(pattern: str) -> str:
    """Translate ECMA-262 unescaped `$` anchors (outside `[...]`) to Python `\\Z`."""
    out: list[str] = []
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            out.append(pattern[i : i + 2])
            i += 2
            continue
        if ch == "[" and not in_class:
            in_class = True
            out.append(ch)
        elif ch == "]" and in_class:
            in_class = False
            out.append(ch)
        elif ch == "$" and not in_class:
            out.append(r"\Z")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _ecma_pattern_validator(validator: Any, pattern: str, instance: Any, schema: Any) -> Any:
    if not validator.is_type(instance, "string"):
        return
    if not re.search(_to_ecma_pattern(pattern), instance):
        yield ValidationError(f"{instance!r} does not match {pattern!r}")


def _is_decimal_integral(value: Decimal) -> bool:
    if not value.is_finite():
        return False
    _, digits, exp = value.as_tuple()
    if not isinstance(exp, int):
        return False
    if exp >= 0:
        return True
    end = len(digits)
    while end > 0 and digits[end - 1] == 0:
        end -= 1
        exp += 1
    if end == 0:
        return True
    return exp >= 0


def _decimal_digits_to_int(digits: tuple[int, ...], start: int, end: int, exp: int) -> int:
    """Convert normalized Decimal digits[start:end] * 10**exp to int without int(long_str)."""
    sig_int = 0
    pos = start
    while pos < end:
        chunk_end = min(pos + 9, end)
        chunk = 0
        for d in digits[pos:chunk_end]:
            chunk = chunk * 10 + d
        sig_int = sig_int * (10 ** (chunk_end - pos)) + chunk
        pos = chunk_end
    return sig_int * (10**exp)


def _integral_decimal_exceeds_bit_limit(value: Decimal) -> bool:
    """Return True iff `value` is a finite integral Decimal with |value| >= 2**MAX_INTEGER_BITS.

    Avoids expanding huge scientific-notation exponents (e.g., 1e1000000000) and avoids
    `str()`/`int()` decimal-string conversion limits.
    """
    if not value.is_finite():
        return False
    _, digits, exp = value.as_tuple()
    if not isinstance(exp, int):
        return False
    start = 0
    end = len(digits)
    while start < end and digits[start] == 0:
        start += 1
    if start == end:
        return False
    while end > start and digits[end - 1] == 0:
        end -= 1
        exp += 1
    if exp < 0:
        return False
    total_digits = (end - start) + exp
    if total_digits < _MAX_INTEGER_DECIMAL_DIGITS:
        return False
    if total_digits > _MAX_INTEGER_DECIMAL_DIGITS:
        return True
    abs_int = _decimal_digits_to_int(digits, start, end, exp)
    return abs_int >= _MAX_INTEGER_EXCLUSIVE


def _is_json_number(_checker: Any, instance: Any) -> bool:
    if isinstance(instance, bool):
        return False
    if isinstance(instance, int):
        return True
    if isinstance(instance, float):
        return math.isfinite(instance)
    if isinstance(instance, Decimal):
        return instance.is_finite()
    return False


def _is_json_integer(_checker: Any, instance: Any) -> bool:
    if isinstance(instance, bool):
        return False
    if isinstance(instance, int):
        return True
    if isinstance(instance, float):
        return math.isfinite(instance) and instance.is_integer()
    if isinstance(instance, Decimal):
        return _is_decimal_integral(instance)
    return False


_ECMA_TYPE_CHECKER = Draft202012Validator.TYPE_CHECKER.redefine_many(
    {
        "number": _is_json_number,
        "integer": _is_json_integer,
    }
)


_EcmaDraft202012Validator = _extend_validator(
    Draft202012Validator,
    validators={"pattern": _ecma_pattern_validator},
    type_checker=_ECMA_TYPE_CHECKER,
)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_safe_int(value: Any) -> bool:
    return _is_int(value) and -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER


def _as_exact_int(value: Any) -> int | None:
    """Convert any Draft 2020-12 integer representation (int, integral float, integral Decimal) to int."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer():
            return int(value)
        return None
    if isinstance(value, Decimal):
        if not value.is_finite():
            return None
        sign, digits, exp = value.as_tuple()
        if not isinstance(exp, int):
            return None
        start = 0
        end = len(digits)
        while start < end and digits[start] == 0:
            start += 1
        while end > start and digits[end - 1] == 0:
            end -= 1
            exp += 1
        if start == end:
            return 0
        if exp < 0:
            return None
        # Guard against huge exponent allocations (e.g., 1e1000000).
        if (end - start) + exp > 4000:
            return None
        magnitude = _decimal_digits_to_int(digits, start, end, exp)
        return -magnitude if sign else magnitude
    return None


def _as_exact_integral_comparable(value: Any) -> int | Decimal | None:
    """Return an exact int or integral Decimal for magnitude comparison without expanding huge exponents."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer():
            return int(value)
        return None
    if isinstance(value, Decimal):
        return value if _is_decimal_integral(value) else None
    return None


def _safe_error_value(value: Any) -> Any:
    """Return a bounded, JSON-safe, non-recursive diagnostic representation of an arbitrary value."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value.bit_length() > 256:
            return f"<int:{value.bit_length()}b>"
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else repr(value)
    if isinstance(value, Decimal):
        if value.is_finite() and len(value.as_tuple().digits) <= 100:
            return str(value)
        return "<Decimal>"
    if isinstance(value, str):
        if len(value) <= 128:
            return value
        return value[:125] + "..."
    return f"<{type(value).__name__}>"


class ContractValidationError(ValueError):
    """Raised when StreamSession is initialized with invalid stream-info or cursor arguments."""

    def __init__(self, errors: tuple[ContractError, ...]) -> None:
        self.errors = errors
        summary = "; ".join(f"[{e.code}] {e.message}" for e in errors)
        super().__init__(summary)


@dataclass(frozen=True)
class ContractError:
    """Machine-readable validation error."""

    code: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def line(self) -> int | None:
        val = self.details.get("line")
        return val if isinstance(val, int) and not isinstance(val, bool) else None

    def with_line(self, line: int) -> ContractError:
        merged = dict(self.details)
        merged["line"] = line
        return ContractError(code=self.code, message=self.message, details=merged)


@dataclass(frozen=True)
class ValidationResult:
    """Outcome of validating a single record or stream-info document."""

    ok: bool
    errors: tuple[ContractError, ...] = ()


@dataclass(frozen=True)
class ParsedLine:
    """One parsed JSON Lines record with its 1-based line number."""

    line: int
    record: dict[str, Any]


@dataclass(frozen=True)
class JsonParseResult:
    """Outcome of strictly parsing a single JSON document."""

    ok: bool
    value: Any = None
    error: ContractError | None = None


@dataclass(frozen=True)
class JsonLinesParseResult:
    """Outcome of strictly parsing a UTF-8 LF-terminated JSON Lines stream."""

    ok: bool
    records: tuple[ParsedLine, ...] = ()
    errors: tuple[ContractError, ...] = ()


@dataclass(frozen=True)
class IngestResult:
    """Outcome of ingesting one record into a stateful StreamSession."""

    ok: bool
    status: str  # "applied" | "noop" | "rejected"
    errors: tuple[ContractError, ...] = ()


@dataclass(frozen=True)
class StreamValidationResult:
    """Outcome of validating a full JSON Lines stream and optional metadata."""

    ok: bool
    errors: tuple[ContractError, ...] = ()
    applied: int = 0
    noops: int = 0
    unresolved_references: tuple[dict[str, Any], ...] = ()
    streams: tuple[dict[str, Any], ...] = ()


class _DuplicateKeyError(ValueError):
    def __init__(self, key: str) -> None:
        super().__init__(f"Duplicate JSON object member {json.dumps(key)}")
        self.key = key


def _reject_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {token!r} is not permitted")


def _parse_json_float(token: str) -> Decimal:
    try:
        val = Decimal(token)
    except InvalidOperation as exc:
        raise ValueError(f"Invalid JSON number {token!r}: {exc}") from exc
    if not val.is_finite():
        raise ValueError(f"Non-finite JSON number {token!r} is not permitted")
    return val


def _unique_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise _DuplicateKeyError(key)
        obj[key] = val
    return obj


def _check_value_safety(
    value: Any,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> ContractError | None:
    """Iteratively reject excessive depth, huge shared-ref graphs, non-JSON types/keys, surrogates, and non-finite numbers."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    scheduled = 1
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            try:
                node.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                return ContractError(
                    code="invalid_utf8",
                    message="JSON string contains an unpaired UTF-16 surrogate code point",
                )
        elif isinstance(node, bool) or node is None:
            continue
        elif isinstance(node, int):
            if node.bit_length() > MAX_INTEGER_BITS:
                return ContractError(
                    code="malformed_json",
                    message=(
                        "Integer magnitude exceeds maximum supported bit limit "
                        f"({MAX_INTEGER_BITS} bits)"
                    ),
                )
        elif isinstance(node, float):
            if not math.isfinite(node):
                return ContractError(
                    code="malformed_json",
                    message=f"Non-finite numeric value {node!r} is not permitted in JSON",
                )
        elif isinstance(node, Decimal):
            if not node.is_finite():
                return ContractError(
                    code="malformed_json",
                    message=f"Non-finite numeric value {node!r} is not permitted in JSON",
                )
            if _integral_decimal_exceeds_bit_limit(node):
                return ContractError(
                    code="malformed_json",
                    message=(
                        "Integer magnitude exceeds maximum supported bit limit "
                        f"({MAX_INTEGER_BITS} bits)"
                    ),
                )
        elif isinstance(node, Mapping):
            container_depth = depth + 1
            if container_depth > max_depth:
                return ContractError(
                    code="nesting_depth_exceeded",
                    message=f"JSON nesting depth exceeds maximum supported limit ({max_depth})",
                    details={"max_depth": max_depth},
                )
            for k, v in node.items():
                if not isinstance(k, str):
                    return ContractError(
                        code="invalid_json_value",
                        message=f"JSON object keys must be strings; got {type(k).__name__}",
                    )
                try:
                    k.encode("utf-8", errors="strict")
                except UnicodeEncodeError:
                    return ContractError(
                        code="invalid_utf8",
                        message="JSON object key contains an unpaired UTF-16 surrogate code point",
                    )
                scheduled += 1
                if scheduled > max_nodes:
                    return ContractError(
                        code="node_limit_exceeded",
                        message=f"JSON node count exceeds maximum supported limit ({max_nodes})",
                        details={"max_nodes": max_nodes},
                    )
                stack.append((v, container_depth))
        elif isinstance(node, list):
            container_depth = depth + 1
            if container_depth > max_depth:
                return ContractError(
                    code="nesting_depth_exceeded",
                    message=f"JSON nesting depth exceeds maximum supported limit ({max_depth})",
                    details={"max_depth": max_depth},
                )
            for item in node:
                scheduled += 1
                if scheduled > max_nodes:
                    return ContractError(
                        code="node_limit_exceeded",
                        message=f"JSON node count exceeds maximum supported limit ({max_nodes})",
                        details={"max_nodes": max_nodes},
                    )
                stack.append((item, container_depth))
        else:
            return ContractError(
                code="invalid_json_value",
                message=f"Unsupported non-JSON value type {type(node).__name__}",
            )
    return None


def _clone_json_value(value: Any) -> Any:
    """Iteratively build a detached plain-Python copy (dict/list/scalars) of a validated JSON value."""
    if isinstance(value, Mapping):
        root: Any = {}
        stack: list[tuple[Any, Any]] = [(value, root)]
    elif isinstance(value, list):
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
                elif isinstance(v, list):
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
                elif isinstance(item, list):
                    child = []
                    dst.append(child)
                    stack.append((item, child))
                else:
                    dst.append(item)
    return root


def decode_utf8_strict(data: str | bytes | bytearray | memoryview) -> tuple[bool, str | None, ContractError | None]:
    """Decode UTF-8 strictly, rejecting invalid byte sequences, unpaired surrogates, and UTF-8 BOM."""
    if isinstance(data, str):
        try:
            data.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            line_number = data[: exc.start].count("\n") + 1
            return (
                False,
                None,
                ContractError(
                    code="invalid_utf8",
                    message=f"Line {line_number}: invalid UTF-8 string (unpaired surrogate): {exc}",
                    details={"line": line_number},
                ),
            )
        if data.startswith("\ufeff"):
            return (
                False,
                None,
                ContractError(
                    code="utf8_bom",
                    message="UTF-8 BOM is not permitted on JSON Lines channel",
                ),
            )
        return True, data, None

    if isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
        if raw.startswith(b"\xef\xbb\xbf"):
            return (
                False,
                None,
                ContractError(
                    code="utf8_bom",
                    message="UTF-8 BOM is not permitted on JSON Lines channel",
                ),
            )
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            line_number = raw[: exc.start].count(b"\n") + 1
            return (
                False,
                None,
                ContractError(
                    code="invalid_utf8",
                    message=f"Line {line_number}: invalid UTF-8 byte sequence: {exc}",
                    details={"line": line_number},
                ),
            )
        return True, text, None

    return (
        False,
        None,
        ContractError(
            code="invalid_input",
            message="Expected str or bytes-like input",
        ),
    )


def parse_json_strict(text: str, *, include_line: bool = True) -> JsonParseResult:
    """Strictly parse a single RFC 8259 JSON value, preserving exact numeric precision.

    When `include_line` is True (default, for standalone/multiline JSON documents such as
    `stream-info`), JSON syntax errors preserve both `exc.lineno` and `exc.colno`.
    Pass `include_line=False` for single-line JSON Lines records so callers can attach
    the physical stream line without a redundant per-record line number.
    """
    if not isinstance(text, str):
        return JsonParseResult(
            ok=False,
            error=ContractError(code="malformed_json", message="Expected UTF-8 string input"),
        )
    if len(text) == 0:
        return JsonParseResult(
            ok=False,
            error=ContractError(code="malformed_json", message="Empty JSON input"),
        )
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        return JsonParseResult(
            ok=False,
            error=ContractError(
                code="invalid_utf8",
                message=f"Invalid UTF-8 string (unpaired surrogate): {exc}",
            ),
        )
    try:
        value = json.loads(
            text,
            object_pairs_hook=_unique_object_pairs_hook,
            parse_constant=_reject_constant,
            parse_float=_parse_json_float,
        )
    except _DuplicateKeyError as exc:
        return JsonParseResult(
            ok=False,
            error=ContractError(
                code="duplicate_key",
                message=str(exc),
                details={"key": exc.key},
            ),
        )
    except RecursionError:
        return JsonParseResult(
            ok=False,
            error=ContractError(
                code="nesting_depth_exceeded",
                message=f"JSON nesting depth exceeds maximum supported limit ({MAX_JSON_DEPTH})",
                details={"max_depth": MAX_JSON_DEPTH},
            ),
        )
    except json.JSONDecodeError as exc:
        if include_line:
            return JsonParseResult(
                ok=False,
                error=ContractError(
                    code="malformed_json",
                    message=f"Invalid JSON syntax: {exc.msg} (line {exc.lineno}, column {exc.colno})",
                    details={"line": exc.lineno, "column": exc.colno},
                ),
            )
        return JsonParseResult(
            ok=False,
            error=ContractError(
                code="malformed_json",
                message=f"Invalid JSON syntax: {exc.msg} (column {exc.colno})",
                details={"column": exc.colno},
            ),
        )
    except ValueError as exc:
        return JsonParseResult(
            ok=False,
            error=ContractError(
                code="malformed_json",
                message=f"Invalid JSON syntax: {exc}",
            ),
        )
    safety_err = _check_value_safety(value)
    if safety_err is not None:
        return JsonParseResult(ok=False, error=safety_err)
    return JsonParseResult(ok=True, value=value)


def parse_json_lines_strict(data: str | bytes | bytearray | memoryview) -> JsonLinesParseResult:
    """Parse a UTF-8 JSON Lines stream per v1 wire framing rules.

    Rules enforced:
    - Valid UTF-8 with no BOM (decoded incrementally per physical LF-delimited line)
    - Every record terminated with LF (\\n); reject CRLF, stray CR, and unterminated partial final records
    - Reject blank lines
    - One JSON object per line with unique member names at every nesting depth
    """
    is_bytes = isinstance(data, (bytes, bytearray, memoryview))
    if not is_bytes and not isinstance(data, str):
        return JsonLinesParseResult(
            ok=False,
            errors=(
                ContractError(
                    code="invalid_input",
                    message="Expected str or bytes-like input",
                ),
            ),
        )

    if is_bytes:
        raw_bytes = bytes(data)
        if raw_bytes.startswith(b"\xef\xbb\xbf"):
            return JsonLinesParseResult(
                ok=False,
                errors=(
                    ContractError(
                        code="utf8_bom",
                        message="UTF-8 BOM is not permitted on JSON Lines channel",
                    ),
                ),
            )
        if len(raw_bytes) == 0:
            return JsonLinesParseResult(ok=True, records=(), errors=())
        has_final_lf = raw_bytes.endswith(b"\n")
        if has_final_lf:
            raw_chunks: list[Any] = raw_bytes[:-1].split(b"\n")
            trailing_chunk: Any = None
            final_line = 0
        else:
            all_byte_parts = raw_bytes.split(b"\n")
            raw_chunks = all_byte_parts[:-1]
            trailing_chunk = all_byte_parts[-1]
            final_line = len(all_byte_parts)
    else:
        assert isinstance(data, str)
        if data.startswith("\ufeff"):
            return JsonLinesParseResult(
                ok=False,
                errors=(
                    ContractError(
                        code="utf8_bom",
                        message="UTF-8 BOM is not permitted on JSON Lines channel",
                    ),
                ),
            )
        if len(data) == 0:
            return JsonLinesParseResult(ok=True, records=(), errors=())
        has_final_lf = data.endswith("\n")
        if has_final_lf:
            raw_chunks = data[:-1].split("\n")
            trailing_chunk = None
            final_line = 0
        else:
            all_str_parts = data.split("\n")
            raw_chunks = all_str_parts[:-1]
            trailing_chunk = all_str_parts[-1]
            final_line = len(all_str_parts)

    records: list[ParsedLine] = []

    for idx, chunk in enumerate(raw_chunks):
        line_number = idx + 1
        if is_bytes:
            try:
                raw_line = chunk.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                return JsonLinesParseResult(
                    ok=False,
                    records=tuple(records),
                    errors=(
                        ContractError(
                            code="invalid_utf8",
                            message=f"Line {line_number}: invalid UTF-8 byte sequence: {exc}",
                            details={"line": line_number},
                        ),
                    ),
                )
        else:
            raw_line = chunk
            try:
                raw_line.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                return JsonLinesParseResult(
                    ok=False,
                    records=tuple(records),
                    errors=(
                        ContractError(
                            code="invalid_utf8",
                            message=f"Line {line_number}: invalid UTF-8 string (unpaired surrogate): {exc}",
                            details={"line": line_number},
                        ),
                    ),
                )

        if "\r" in raw_line:
            return JsonLinesParseResult(
                ok=False,
                records=tuple(records),
                errors=(
                    ContractError(
                        code="crlf_line_ending",
                        message=(
                            f"Line {line_number}: writers must terminate records with LF "
                            "and omit raw CR characters"
                        ),
                        details={"line": line_number},
                    ),
                ),
            )

        if len(raw_line.strip()) == 0:
            return JsonLinesParseResult(
                ok=False,
                records=tuple(records),
                errors=(
                    ContractError(
                        code="blank_line",
                        message=f"Line {line_number}: blank lines are not permitted",
                        details={"line": line_number},
                    ),
                ),
            )

        parsed = parse_json_strict(raw_line, include_line=False)
        if not parsed.ok:
            assert parsed.error is not None
            return JsonLinesParseResult(
                ok=False,
                records=tuple(records),
                errors=(parsed.error.with_line(line_number),),
            )

        if not isinstance(parsed.value, dict):
            return JsonLinesParseResult(
                ok=False,
                records=tuple(records),
                errors=(
                    ContractError(
                        code="non_object_line",
                        message=f"Line {line_number}: each JSON Lines record must be a JSON object",
                        details={"line": line_number},
                    ),
                ),
            )

        records.append(ParsedLine(line=line_number, record=parsed.value))

    if not has_final_lf:
        if trailing_chunk is not None:
            if is_bytes:
                try:
                    trailing_chunk.decode("utf-8", errors="strict")
                except UnicodeDecodeError as exc:
                    return JsonLinesParseResult(
                        ok=False,
                        records=tuple(records),
                        errors=(
                            ContractError(
                                code="invalid_utf8",
                                message=f"Line {final_line}: invalid UTF-8 byte sequence: {exc}",
                                details={"line": final_line},
                            ),
                        ),
                    )
            else:
                try:
                    trailing_chunk.encode("utf-8", errors="strict")
                except UnicodeEncodeError as exc:
                    return JsonLinesParseResult(
                        ok=False,
                        records=tuple(records),
                        errors=(
                            ContractError(
                                code="invalid_utf8",
                                message=f"Line {final_line}: invalid UTF-8 string (unpaired surrogate): {exc}",
                                details={"line": final_line},
                            ),
                        ),
                    )
        return JsonLinesParseResult(
            ok=False,
            records=tuple(records),
            errors=(
                ContractError(
                    code="partial_final_record",
                    message=f"Line {final_line}: JSON Lines stream must terminate every record with LF (\\n)",
                    details={"line": final_line},
                ),
            ),
        )

    return JsonLinesParseResult(ok=True, records=tuple(records), errors=())


def _canonical_number(value: int | float | Decimal) -> str:
    """Serialize any finite JSON number canonically using its exact mathematical value.

    Python `float` values are converted via `Decimal.from_float(value)` (exact IEEE 754
    binary64 value, independent of caller thread-local decimal context traps or flags).
    """
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float {value!r} cannot be serialized to JSON")
        dec = Decimal.from_float(value)
    elif isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"Non-finite Decimal {value!r} cannot be serialized to JSON")
        dec = value
    else:
        dec = Decimal(value)

    sign, digits, exp = dec.as_tuple()
    assert isinstance(exp, int)
    start = 0
    end = len(digits)
    while start < end and digits[start] == 0:
        start += 1
    while end > start and digits[end - 1] == 0:
        end -= 1
        exp += 1
    if start == end:
        return "0"

    sig = "".join(str(d) for d in digits[start:end])
    adjusted = exp + len(sig) - 1
    prefix = "-" if sign else ""

    if -6 <= adjusted <= 20:
        if exp >= 0:
            return f"{prefix}{sig}{'0' * exp}"
        point = len(sig) + exp
        if point > 0:
            return f"{prefix}{sig[:point]}.{sig[point:]}"
        return f"{prefix}0.{'0' * (-point)}{sig}"

    mantissa = sig[0] if len(sig) == 1 else f"{sig[0]}.{sig[1:]}"
    exp_sign = "+" if adjusted >= 0 else "-"
    return f"{prefix}{mantissa}e{exp_sign}{abs(adjusted)}"


def canonical_json(value: Any) -> str:
    """Canonical JSON serialization ignoring object key order and normalizing exact numeric values.

    Rejects cyclic containers, excessive nesting depth (`MAX_JSON_DEPTH`), unpaired surrogates,
    non-finite numbers, oversized integers, non-JSON value types, and non-string mapping keys.
    """
    safety_err = _check_value_safety(value)
    if safety_err is not None:
        if safety_err.code == "invalid_json_value":
            raise TypeError(safety_err.message)
        raise ValueError(safety_err.message)

    parts: list[str] = []
    # Explicit stack of (kind, payload): kind in ("val", "raw")
    stack: list[tuple[str, Any]] = [("val", value)]
    while stack:
        kind, item = stack.pop()
        if kind == "raw":
            parts.append(item)
            continue
        if item is None:
            parts.append("null")
        elif isinstance(item, bool):
            parts.append("true" if item else "false")
        elif isinstance(item, (int, float, Decimal)):
            parts.append(_canonical_number(item))
        elif isinstance(item, str):
            parts.append(json.dumps(item, ensure_ascii=False))
        elif isinstance(item, (list, tuple)):
            parts.append("[")
            stack.append(("raw", "]"))
            for idx in range(len(item) - 1, -1, -1):
                stack.append(("val", item[idx]))
                if idx > 0:
                    stack.append(("raw", ","))
        elif isinstance(item, Mapping):
            parts.append("{")
            stack.append(("raw", "}"))
            for k in item:
                if not isinstance(k, str):
                    raise TypeError(f"JSON object keys must be strings; got {type(k).__name__}")
            items = sorted(item.items(), key=lambda kv: kv[0])
            for idx in range(len(items) - 1, -1, -1):
                k, v = items[idx]
                stack.append(("val", v))
                stack.append(("raw", f"{json.dumps(k, ensure_ascii=False)}:"))
                if idx > 0:
                    stack.append(("raw", ","))
        else:
            raise TypeError(f"Object of type {type(item).__name__} is not JSON serializable")
    return "".join(parts)


def _is_valid_rfc3339_leap_second(instance: str) -> bool:
    """Accept valid RFC 3339 leap-second timestamps at UTC 23:59:60."""
    match = _RFC3339_LEAP_SECOND_RE.match(instance)
    if match is None:
        return False
    year = int(match.group(1))
    month = int(match.group(2))
    day = int(match.group(3))
    hour = int(match.group(4))
    minute = int(match.group(5))
    tz = match.group(6)
    try:
        base_date = _dt.date(year, month, day)
    except ValueError:
        return False
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        return False
    if tz == "Z":
        offset_minutes = 0
    else:
        sign = match.group(7)
        off_h = int(match.group(8))
        off_m = int(match.group(9))
        if not (0 <= off_h <= 23 and 0 <= off_m <= 59):
            return False
        offset_minutes = (off_h * 60 + off_m) * (1 if sign == "+" else -1)
    try:
        dt_utc = _dt.datetime(
            base_date.year,
            base_date.month,
            base_date.day,
            hour,
            minute,
        ) - _dt.timedelta(minutes=offset_minutes)
    except OverflowError:
        return False
    if not (dt_utc.hour == 23 and dt_utc.minute == 59):
        return False
    utc_date = dt_utc.date()
    if utc_date <= _LEAP_SECOND_TABLE_THROUGH:
        return utc_date in _HISTORICAL_UTC_LEAP_SECOND_DATES
    try:
        return (utc_date + _dt.timedelta(days=1)).day == 1
    except OverflowError:
        return True


def _build_format_checker() -> FormatChecker:
    """Build a strict Draft 2020-12 FormatChecker for RFC 3339 date and date-time."""
    checker = FormatChecker()

    @checker.checks("date", ValueError)
    def _check_date(instance: Any) -> bool:
        if not isinstance(instance, str):
            return True
        if not _RFC3339_DATE_RE.match(instance):
            return False
        _dt.date.fromisoformat(instance)
        return True

    @checker.checks("date-time", ValueError)
    def _check_date_time(instance: Any) -> bool:
        if not isinstance(instance, str):
            return True
        if "\n" in instance or "\r" in instance:
            return False
        if validate_rfc3339(instance):
            return True
        return _is_valid_rfc3339_leap_second(instance)

    return checker


def _collect_currency_errors(
    record: Mapping[str, Any],
    currencies: Collection[str],
) -> list[ContractError]:
    errors: list[ContractError] = []

    def check(code: Any, path: str) -> None:
        if isinstance(code, str) and code not in currencies:
            errors.append(
                ContractError(
                    code="unknown_currency",
                    message=f"Unrecognized ISO 4217 currency {json.dumps(code)} at {path}",
                    details={"path": path, "currency": code},
                )
            )

    data = record.get("data")
    if not isinstance(data, Mapping):
        return errors

    kind = record.get("kind")
    if kind == "order":
        check(data.get("currency"), "/data/currency")
        lines = data.get("lines")
        if isinstance(lines, list):
            for i, line in enumerate(lines):
                if isinstance(line, Mapping):
                    up = line.get("unit_price")
                    if isinstance(up, Mapping):
                        check(up.get("currency"), f"/data/lines/{i}/unit_price/currency")
                    ep = line.get("extended_price")
                    if isinstance(ep, Mapping):
                        check(ep.get("currency"), f"/data/lines/{i}/extended_price/currency")
        adjustments = data.get("adjustments")
        if isinstance(adjustments, list):
            for i, adj in enumerate(adjustments):
                if isinstance(adj, Mapping) and isinstance(adj.get("amount"), Mapping):
                    check(adj["amount"].get("currency"), f"/data/adjustments/{i}/amount/currency")
        planned = data.get("planned_tenders")
        if isinstance(planned, list):
            for i, pt in enumerate(planned):
                if isinstance(pt, Mapping) and isinstance(pt.get("amount"), Mapping):
                    check(pt["amount"].get("currency"), f"/data/planned_tenders/{i}/amount/currency")
        totals = data.get("totals")
        if isinstance(totals, list):
            for i, tot in enumerate(totals):
                if isinstance(tot, Mapping) and isinstance(tot.get("value"), Mapping):
                    check(tot["value"].get("currency"), f"/data/totals/{i}/value/currency")
    elif kind in ("charge", "refund"):
        if isinstance(data.get("amount"), Mapping):
            check(data["amount"].get("currency"), "/data/amount/currency")
        links = data.get("links")
        if isinstance(links, Mapping):
            for section in ("orders", "lines", "delivery_groups", "charges"):
                entries = links.get(section)
                if isinstance(entries, list):
                    for i, lnk in enumerate(entries):
                        if isinstance(lnk, Mapping) and isinstance(lnk.get("amount"), Mapping):
                            check(
                                lnk["amount"].get("currency"),
                                f"/data/links/{section}/{i}/amount/currency",
                            )

    return errors


def validate_record_semantics(
    record: Any,
    *,
    currencies: Collection[str] = ISO_4217_CURRENCIES,
) -> tuple[ContractError, ...]:
    """Run semantic checks on a single v1 record beyond JSON Schema."""
    if not isinstance(record, Mapping):
        return (ContractError(code="invalid_record", message="Record must be a JSON object"),)

    raw_version = record.get("v")
    version = _as_exact_int(raw_version)
    if version != SUPPORTED_VERSION:
        safe_v = _safe_error_value(raw_version)
        return (
            ContractError(
                code="unsupported_version",
                message=f"Unsupported contract version {safe_v!r}; expected {SUPPORTED_VERSION}",
                details={"version": safe_v},
            ),
        )

    errors: list[ContractError] = _collect_currency_errors(record, currencies)

    data = record.get("data")
    if record.get("kind") != "order" or not isinstance(data, Mapping):
        return tuple(errors)

    # 1. Local line ID uniqueness and cancelled_quantity <= quantity.
    line_ids: set[str] = set()
    lines = data.get("lines")
    if isinstance(lines, list):
        for i, line in enumerate(lines):
            if not isinstance(line, Mapping):
                continue
            lid = line.get("id")
            if isinstance(lid, str):
                if lid in line_ids:
                    errors.append(
                        ContractError(
                            code="duplicate_line_id",
                            message=f"Duplicate line id {json.dumps(lid)} at /data/lines/{i}",
                            details={"path": f"/data/lines/{i}/id", "id": lid},
                        )
                    )
                line_ids.add(lid)
            qty = _as_exact_integral_comparable(line.get("quantity"))
            cancelled = _as_exact_integral_comparable(line.get("cancelled_quantity"))
            if qty is not None and cancelled is not None and cancelled > qty:
                safe_cancelled = _safe_error_value(cancelled)
                safe_qty = _safe_error_value(qty)
                errors.append(
                    ContractError(
                        code="cancelled_exceeds_ordered",
                        message=(
                            f"cancelled_quantity ({safe_cancelled}) exceeds ordered quantity ({safe_qty}) "
                            f"at /data/lines/{i}"
                        ),
                        details={
                            "path": f"/data/lines/{i}/cancelled_quantity",
                            "line_id": _safe_error_value(lid),
                        },
                    )
                )

    # 2. Local delivery_group ID uniqueness.
    group_ids: set[str] = set()
    groups = data.get("delivery_groups")
    if isinstance(groups, list):
        for i, group in enumerate(groups):
            if not isinstance(group, Mapping):
                continue
            gid = group.get("id")
            if isinstance(gid, str):
                if gid in group_ids:
                    errors.append(
                        ContractError(
                            code="duplicate_delivery_group_id",
                            message=f"Duplicate delivery_group id {json.dumps(gid)} at /data/delivery_groups/{i}",
                            details={"path": f"/data/delivery_groups/{i}/id", "id": gid},
                        )
                    )
                group_ids.add(gid)

    # 3. Local planned_tender ID uniqueness.
    planned_tender_ids: set[str] = set()
    planned = data.get("planned_tenders")
    if isinstance(planned, list):
        for i, pt in enumerate(planned):
            if not isinstance(pt, Mapping):
                continue
            tid = pt.get("id")
            if isinstance(tid, str):
                if tid in planned_tender_ids:
                    errors.append(
                        ContractError(
                            code="duplicate_planned_tender_id",
                            message=f"Duplicate planned_tender id {json.dumps(tid)} at /data/planned_tenders/{i}",
                            details={"path": f"/data/planned_tenders/{i}/id", "id": tid},
                        )
                    )
                planned_tender_ids.add(tid)

    # 4. Same-snapshot references in delivery_groups[].lines[].
    if isinstance(groups, list):
        for gi, group in enumerate(groups):
            if not isinstance(group, Mapping):
                continue
            glines = group.get("lines")
            if isinstance(glines, list):
                for li, gl in enumerate(glines):
                    if isinstance(gl, Mapping):
                        ref_lid = gl.get("line_id")
                        if isinstance(ref_lid, str) and ref_lid not in line_ids:
                            errors.append(
                                ContractError(
                                    code="unknown_line_ref",
                                    message=(
                                        f"delivery_groups[{gi}].lines[{li}] references "
                                        f"unknown line_id {json.dumps(ref_lid)}"
                                    ),
                                    details={
                                        "path": f"/data/delivery_groups/{gi}/lines/{li}/line_id",
                                        "line_id": ref_lid,
                                    },
                                )
                            )

    # 5. Same-snapshot references in adjustments[].
    adjustments = data.get("adjustments")
    if isinstance(adjustments, list):
        for i, adj in enumerate(adjustments):
            if not isinstance(adj, Mapping):
                continue
            if "line_id" in adj:
                adj_lid = adj["line_id"]
                if not isinstance(adj_lid, str) or adj_lid not in line_ids:
                    safe_lid = _safe_error_value(adj_lid)
                    errors.append(
                        ContractError(
                            code="unknown_line_ref",
                            message=f"adjustments[{i}] references unknown line_id {safe_lid!r}",
                            details={"path": f"/data/adjustments/{i}/line_id", "line_id": safe_lid},
                        )
                    )
            if "delivery_group_id" in adj:
                adj_gid = adj["delivery_group_id"]
                if not isinstance(adj_gid, str) or adj_gid not in group_ids:
                    safe_gid = _safe_error_value(adj_gid)
                    errors.append(
                        ContractError(
                            code="unknown_delivery_group_ref",
                            message=(
                                f"adjustments[{i}] references unknown delivery_group_id {safe_gid!r}"
                            ),
                            details={
                                "path": f"/data/adjustments/{i}/delivery_group_id",
                                "delivery_group_id": safe_gid,
                            },
                        )
                    )

    # 6. Same-snapshot references in totals[].
    totals = data.get("totals")
    if isinstance(totals, list):
        for i, tot in enumerate(totals):
            if not isinstance(tot, Mapping):
                continue
            if tot.get("scope") == "delivery_group":
                tot_gid = tot.get("delivery_group_id")
                if not isinstance(tot_gid, str) or tot_gid not in group_ids:
                    safe_gid = _safe_error_value(tot_gid)
                    errors.append(
                        ContractError(
                            code="unknown_delivery_group_ref",
                            message=(
                                f"totals[{i}] references unknown delivery_group_id {safe_gid!r}"
                            ),
                            details={
                                "path": f"/data/totals/{i}/delivery_group_id",
                                "delivery_group_id": safe_gid,
                            },
                        )
                    )
            applied_ids = tot.get("applied_tender_ids")
            if isinstance(applied_ids, list):
                for ti, tid in enumerate(applied_ids):
                    if not isinstance(tid, str) or tid not in planned_tender_ids:
                        safe_tid = _safe_error_value(tid)
                        errors.append(
                            ContractError(
                                code="unknown_planned_tender_ref",
                                message=(
                                    f"totals[{i}].applied_tender_ids[{ti}] references "
                                    f"unknown planned_tender id {safe_tid!r}"
                                ),
                                details={
                                    "path": f"/data/totals/{i}/applied_tender_ids/{ti}",
                                    "tender_id": safe_tid,
                                },
                            )
                        )

    # 7. Optional section coverage consistency.
    coverage = data.get("coverage")
    if isinstance(coverage, Mapping):
        for section in ("delivery_groups", "adjustments", "totals"):
            cov = coverage.get(section)
            if not isinstance(cov, Mapping):
                continue
            section_val = data.get(section)
            if section_val is None and cov.get("state") != "unknown":
                errors.append(
                    ContractError(
                        code="coverage_mismatch",
                        message=f'coverage.{section}.state must be "unknown" when {section} is null',
                        details={"path": f"/data/coverage/{section}/state", "section": section},
                    )
                )
            elif isinstance(section_val, list) and cov.get("state") == "unknown":
                errors.append(
                    ContractError(
                        code="coverage_mismatch",
                        message=(
                            f'coverage.{section}.state must be "partial" or "complete" '
                            f"when {section} is an array"
                        ),
                        details={"path": f"/data/coverage/{section}/state", "section": section},
                    )
                )

    return tuple(errors)


@dataclass
class _EntityState:
    kind: str
    id: str
    max_rev: int = 0
    by_rev: dict[int, tuple[int, str, str]] = field(default_factory=dict)
    latest_retracted: bool = False
    latest_record: dict[str, Any] | None = None


@dataclass
class _StreamState:
    source: str
    store_id: str
    max_seq: int = 0
    by_seq: dict[int, str] = field(default_factory=dict)
    entities: dict[tuple[str, str], _EntityState] = field(default_factory=dict)


def _validate_cursor_constraints_with_attribution(
    *,
    after_seq: int | None,
    min_available_seq: int | None,
    high_water: int | None = None,
) -> list[tuple[ContractError, bool]]:
    """Validate cursor bounds and tag each error with whether it depends on stream-info high_water."""
    errors: list[tuple[ContractError, bool]] = []
    min_avail_valid: int | None = None
    if min_available_seq is not None:
        if not _is_safe_int(min_available_seq) or min_available_seq < 1:
            errors.append(
                (
                    ContractError(
                        code="invalid_cursor",
                        message=(
                            "min_available_seq must be a positive safe integer; "
                            f"got {_safe_error_value(min_available_seq)!r}"
                        ),
                        details={"min_available_seq": _safe_error_value(min_available_seq)},
                    ),
                    False,
                )
            )
        elif high_water is not None and min_available_seq > high_water + 1:
            errors.append(
                (
                    ContractError(
                        code="invalid_cursor",
                        message=(
                            f"min_available_seq ({min_available_seq}) exceeds stream "
                            f"high_water + 1 ({high_water + 1})"
                        ),
                        details={"min_available_seq": min_available_seq, "high_water": high_water},
                    ),
                    True,
                )
            )
        else:
            min_avail_valid = min_available_seq

    if after_seq is not None:
        if not _is_safe_int(after_seq) or after_seq < 0:
            errors.append(
                (
                    ContractError(
                        code="invalid_cursor",
                        message=(
                            "Cursor after_seq must be a non-negative safe integer; "
                            f"got {_safe_error_value(after_seq)!r}"
                        ),
                        details={"after_seq": _safe_error_value(after_seq)},
                    ),
                    False,
                )
            )
        elif high_water is not None and after_seq > high_water:
            errors.append(
                (
                    ContractError(
                        code="future_cursor",
                        message=(
                            f"Cursor after_seq ({after_seq}) exceeds stream "
                            f"high_water ({high_water})"
                        ),
                        details={"after_seq": after_seq, "high_water": high_water},
                    ),
                    True,
                )
            )
        elif min_avail_valid is not None and after_seq < min_avail_valid - 1:
            errors.append(
                (
                    ContractError(
                        code="expired_cursor",
                        message=(
                            f"Cursor after_seq ({after_seq}) is older than retained stream "
                            f"history (min_available_seq={min_avail_valid})"
                        ),
                        details={
                            "after_seq": after_seq,
                            "min_available_seq": min_avail_valid,
                        },
                    ),
                    False,
                )
            )

    return errors


def _validate_cursor_constraints(
    *,
    after_seq: int | None,
    min_available_seq: int | None,
    high_water: int | None = None,
) -> list[ContractError]:
    """Validate after_seq and min_available_seq bounds against optional high_water."""
    return [
        err
        for err, _ in _validate_cursor_constraints_with_attribution(
            after_seq=after_seq,
            min_available_seq=min_available_seq,
            high_water=high_water,
        )
    ]


class StreamSession:
    """Stateful stream validator enforcing ordering, immutable replay, revisions, and restoration."""

    def __init__(
        self,
        validator: ContractValidator,
        *,
        expect_source: str | None = None,
        expect_store_id: str | None = None,
        stream_info: Mapping[str, Any] | None = None,
        after_seq: int | None = None,
        min_available_seq: int | None = None,
        currencies: Collection[str] = ISO_4217_CURRENCIES,
    ) -> None:
        self._validator = validator
        self._expect_source = expect_source
        self._expect_store_id = expect_store_id
        self._after_seq = after_seq
        self._min_available_seq = min_available_seq
        self._currencies = currencies
        self._stream_info: dict[str, Any] | None = None
        self._high_water: int | None = None
        self._cursor_bound_stream: tuple[str, str] | None = None

        if stream_info is not None:
            info_res = validator.validate_stream_info(
                stream_info,
                expect_source=expect_source,
                expect_store_id=expect_store_id,
                after_seq=after_seq,
                min_available_seq=min_available_seq,
            )
            if not info_res.ok:
                raise ContractValidationError(info_res.errors)
            self._stream_info = _clone_json_value(stream_info)
            self._high_water = _as_exact_int(self._stream_info["high_water"])
            self._cursor_bound_stream = (self._stream_info["source"], self._stream_info["store_id"])
        else:
            cursor_errors = _validate_cursor_constraints(
                after_seq=after_seq,
                min_available_seq=min_available_seq,
            )
            if cursor_errors:
                raise ContractValidationError(tuple(cursor_errors))

        self._streams: dict[tuple[str, str], _StreamState] = {}

    def ingest(self, record: Any, *, line: int | None = None) -> IngestResult:
        """Validate and ingest one record; never mutates state on rejection."""
        single = self._validator.validate_record(record, currencies=self._currencies)
        if not single.ok:
            errs = tuple(e.with_line(line) if line is not None else e for e in single.errors)
            return IngestResult(ok=False, status="rejected", errors=errs)

        assert isinstance(record, Mapping)
        seq = _as_exact_int(record["seq"])
        rev = _as_exact_int(record["rev"])
        assert seq is not None and rev is not None

        expected_source = (
            self._expect_source
            if self._expect_source is not None
            else (self._stream_info["source"] if self._stream_info is not None else None)
        )
        expected_store_id = (
            self._expect_store_id
            if self._expect_store_id is not None
            else (self._stream_info["store_id"] if self._stream_info is not None else None)
        )

        if expected_source is not None and record["source"] != expected_source:
            err = ContractError(
                code="source_mismatch",
                message=(
                    f"Record source {json.dumps(record['source'])} does not match "
                    f"expected {json.dumps(expected_source)}"
                ),
                details={"actual": record["source"], "expected": expected_source},
            )
            return IngestResult(
                ok=False,
                status="rejected",
                errors=(err.with_line(line) if line is not None else err,),
            )

        if expected_store_id is not None and record["store_id"] != expected_store_id:
            err = ContractError(
                code="store_id_mismatch",
                message=(
                    f"Record store_id {json.dumps(record['store_id'])} does not match "
                    f"expected {json.dumps(expected_store_id)}"
                ),
                details={"actual": record["store_id"], "expected": expected_store_id},
            )
            return IngestResult(
                ok=False,
                status="rejected",
                errors=(err.with_line(line) if line is not None else err,),
            )

        if self._high_water is not None and seq > self._high_water:
            err = ContractError(
                code="seq_exceeds_high_water",
                message=(
                    f"Record seq ({seq}) exceeds stream-info "
                    f"high_water ({self._high_water})"
                ),
                details={"seq": seq, "high_water": self._high_water},
            )
            return IngestResult(
                ok=False,
                status="rejected",
                errors=(err.with_line(line) if line is not None else err,),
            )

        if self._after_seq is not None and seq <= self._after_seq:
            err = ContractError(
                code="seq_not_after_cursor",
                message=(
                    f"Record seq ({seq}) is not strictly greater than "
                    f"cursor after_seq ({self._after_seq})"
                ),
                details={"seq": seq, "after_seq": self._after_seq},
            )
            return IngestResult(
                ok=False,
                status="rejected",
                errors=(err.with_line(line) if line is not None else err,),
            )

        if self._min_available_seq is not None and seq < self._min_available_seq:
            err = ContractError(
                code="seq_below_min_available",
                message=(
                    f"Record seq ({seq}) is below declared retention floor "
                    f"min_available_seq ({self._min_available_seq})"
                ),
                details={"seq": seq, "min_available_seq": self._min_available_seq},
            )
            return IngestResult(
                ok=False,
                status="rejected",
                errors=(err.with_line(line) if line is not None else err,),
            )

        stream_key = (record["source"], record["store_id"])
        if self._cursor_bound_stream is not None and stream_key != self._cursor_bound_stream:
            bound_source, bound_store_id = self._cursor_bound_stream
            if record["source"] != bound_source:
                err = ContractError(
                    code="source_mismatch",
                    message=(
                        f"Record source {json.dumps(record['source'])} does not match "
                        f"cursor-bound stream source {json.dumps(bound_source)}"
                    ),
                    details={"actual": record["source"], "expected": bound_source},
                )
            else:
                err = ContractError(
                    code="store_id_mismatch",
                    message=(
                        f"Record store_id {json.dumps(record['store_id'])} does not match "
                        f"cursor-bound stream store_id {json.dumps(bound_store_id)}"
                    ),
                    details={"actual": record["store_id"], "expected": bound_store_id},
                )
            return IngestResult(
                ok=False,
                status="rejected",
                errors=(err.with_line(line) if line is not None else err,),
            )

        entity_key = (record["kind"], record["id"])
        stream = self._streams.get(stream_key)
        entity = stream.entities.get(entity_key) if stream is not None else None

        canonical = canonical_json(record)
        without_seq = {k: v for k, v in record.items() if k != "seq"}
        canonical_without_seq = canonical_json(without_seq)

        # Sequence replay and strict monotonicity.
        if stream is not None:
            if seq in stream.by_seq:
                if stream.by_seq[seq] == canonical:
                    return IngestResult(ok=True, status="noop", errors=())
                err = ContractError(
                    code="conflicting_seq",
                    message=(
                        f"Conflicting record content for existing "
                        f"({json.dumps(record['source'])}, {json.dumps(record['store_id'])}, seq={seq})"
                    ),
                    details={"seq": seq},
                )
                return IngestResult(
                    ok=False,
                    status="rejected",
                    errors=(err.with_line(line) if line is not None else err,),
                )

            if seq <= stream.max_seq:
                err = ContractError(
                    code="out_of_order_seq",
                    message=(
                        f"Unseen seq {seq} arrived after max seq {stream.max_seq} "
                        f"in stream ({json.dumps(record['source'])}, {json.dumps(record['store_id'])})"
                    ),
                    details={"seq": seq, "max_seq": stream.max_seq},
                )
                return IngestResult(
                    ok=False,
                    status="rejected",
                    errors=(err.with_line(line) if line is not None else err,),
                )

        # Entity revision replay, strict monotonicity, and explicit restoration.
        if entity is not None:
            if rev in entity.by_rev:
                existing_seq, _existing_canonical, existing_without_seq = entity.by_rev[rev]
                code = (
                    "duplicate_rev_new_seq"
                    if existing_without_seq == canonical_without_seq
                    else "conflicting_rev"
                )
                msg = (
                    f"Entity ({json.dumps(record['kind'])}, {json.dumps(record['id'])}) rev {rev} already assigned "
                    f"to seq {existing_seq}; cannot assign to seq {seq}"
                    if code == "duplicate_rev_new_seq"
                    else f"Conflicting content for entity ({json.dumps(record['kind'])}, {json.dumps(record['id'])}) rev {rev}"
                )
                err = ContractError(
                    code=code,
                    message=msg,
                    details={
                        "kind": record["kind"],
                        "id": record["id"],
                        "rev": rev,
                        "existing_seq": existing_seq,
                        "seq": seq,
                    },
                )
                return IngestResult(
                    ok=False,
                    status="rejected",
                    errors=(err.with_line(line) if line is not None else err,),
                )

            if rev <= entity.max_rev:
                err = ContractError(
                    code="stale_rev",
                    message=(
                        f"Entity ({json.dumps(record['kind'])}, {json.dumps(record['id'])}) rev {rev} "
                        f"is not greater than latest rev {entity.max_rev}"
                    ),
                    details={
                        "kind": record["kind"],
                        "id": record["id"],
                        "rev": rev,
                        "max_rev": entity.max_rev,
                    },
                )
                return IngestResult(
                    ok=False,
                    status="rejected",
                    errors=(err.with_line(line) if line is not None else err,),
                )

        is_retracted = record.get("retracted") is True
        has_explicit_false_retracted = "retracted" in record and record["retracted"] is False

        if entity is not None and entity.latest_retracted and not is_retracted and not has_explicit_false_retracted:
            err = ContractError(
                code="implicit_restoration",
                message=(
                    f"Restoring retracted entity ({json.dumps(record['kind'])}, {json.dumps(record['id'])}) "
                    f"at rev {rev} requires explicit retracted: false"
                ),
                details={"kind": record["kind"], "id": record["id"], "rev": rev},
            )
            return IngestResult(
                ok=False,
                status="rejected",
                errors=(err.with_line(line) if line is not None else err,),
            )

        # Prepare detached snapshot before mutating any session state.
        snapshot = _clone_json_value(record)

        # Commit accepted record without prior mutation on rejection.
        if self._cursor_bound_stream is None and (
            self._after_seq is not None or self._min_available_seq is not None
        ):
            self._cursor_bound_stream = stream_key
        if stream is None:
            stream = _StreamState(source=record["source"], store_id=record["store_id"])
            self._streams[stream_key] = stream
        if entity is None:
            entity = _EntityState(kind=record["kind"], id=record["id"])
            stream.entities[entity_key] = entity

        stream.by_seq[seq] = canonical
        stream.max_seq = seq
        entity.by_rev[rev] = (seq, canonical, canonical_without_seq)
        entity.max_rev = rev
        entity.latest_retracted = is_retracted
        entity.latest_record = snapshot
        return IngestResult(ok=True, status="applied", errors=())

    def inspect_cross_references(self) -> tuple[dict[str, Any], ...]:
        """Return currently unresolved cross-record links within each (source, store_id) stream."""
        unresolved: list[dict[str, Any]] = []
        for stream in self._streams.values():
            active_orders: dict[str, Mapping[str, Any]] = {}
            active_charges: set[str] = set()

            for entity in stream.entities.values():
                if entity.latest_retracted or entity.latest_record is None:
                    continue
                if entity.kind == "order":
                    active_orders[entity.id] = entity.latest_record["data"]
                elif entity.kind == "charge":
                    active_charges.add(entity.id)

            for entity in stream.entities.values():
                if entity.latest_retracted or entity.latest_record is None:
                    continue
                if entity.kind not in ("charge", "refund"):
                    continue
                links = entity.latest_record["data"]["links"]

                if isinstance(links.get("orders"), list):
                    for link in links["orders"]:
                        if link["order_id"] not in active_orders:
                            unresolved.append(
                                {
                                    "source": stream.source,
                                    "store_id": stream.store_id,
                                    "from_kind": entity.kind,
                                    "from_id": entity.id,
                                    "link_type": "order",
                                    "target_order_id": link["order_id"],
                                    "state": link["state"],
                                }
                            )

                if isinstance(links.get("lines"), list):
                    for link in links["lines"]:
                        order = active_orders.get(link["order_id"])
                        order_lines = order.get("lines") if order is not None else None
                        has_line = isinstance(order_lines, list) and any(
                            l["id"] == link["line_id"] for l in order_lines
                        )
                        if not has_line:
                            unresolved.append(
                                {
                                    "source": stream.source,
                                    "store_id": stream.store_id,
                                    "from_kind": entity.kind,
                                    "from_id": entity.id,
                                    "link_type": "line",
                                    "target_order_id": link["order_id"],
                                    "target_line_id": link["line_id"],
                                    "state": link["state"],
                                }
                            )

                if isinstance(links.get("delivery_groups"), list):
                    for link in links["delivery_groups"]:
                        order = active_orders.get(link["order_id"])
                        order_groups = order.get("delivery_groups") if order is not None else None
                        has_group = isinstance(order_groups, list) and any(
                            g["id"] == link["delivery_group_id"] for g in order_groups
                        )
                        if not has_group:
                            unresolved.append(
                                {
                                    "source": stream.source,
                                    "store_id": stream.store_id,
                                    "from_kind": entity.kind,
                                    "from_id": entity.id,
                                    "link_type": "delivery_group",
                                    "target_order_id": link["order_id"],
                                    "target_delivery_group_id": link["delivery_group_id"],
                                    "state": link["state"],
                                }
                            )

                if isinstance(links.get("charges"), list):
                    for link in links["charges"]:
                        if link["charge_id"] not in active_charges:
                            unresolved.append(
                                {
                                    "source": stream.source,
                                    "store_id": stream.store_id,
                                    "from_kind": entity.kind,
                                    "from_id": entity.id,
                                    "link_type": "charge",
                                    "target_charge_id": link["charge_id"],
                                    "state": link["state"],
                                }
                            )

        return tuple(unresolved)

    def snapshot_summary(self) -> tuple[dict[str, Any], ...]:
        """Summarize active and retracted entities per stream."""
        summaries: list[dict[str, Any]] = []
        for stream in self._streams.values():
            active: list[dict[str, Any]] = []
            retracted: list[dict[str, Any]] = []
            for entity in stream.entities.values():
                entry = {"kind": entity.kind, "id": entity.id, "rev": entity.max_rev}
                if entity.latest_retracted:
                    retracted.append(entry)
                else:
                    active.append(entry)
            summaries.append(
                {
                    "source": stream.source,
                    "store_id": stream.store_id,
                    "max_seq": stream.max_seq,
                    "active_entities": active,
                    "retracted_entities": retracted,
                }
            )
        return tuple(summaries)


class ContractValidator:
    """Draft 2020-12 contract validator with explicit RFC 3339 format checking."""

    def __init__(self, *, schema_dir: Path | str | None = None) -> None:
        base_dir = Path(schema_dir) if schema_dir is not None else _default_schema_dir()
        self.orders_schema: dict[str, Any] = json.loads(
            (base_dir / "orders-v1.schema.json").read_text(encoding="utf-8")
        )
        self.stream_info_schema: dict[str, Any] = json.loads(
            (base_dir / "stream-info-v1.schema.json").read_text(encoding="utf-8")
        )

        # Verify both schemas against the Draft 2020-12 meta-schema.
        Draft202012Validator.check_schema(self.orders_schema)
        Draft202012Validator.check_schema(self.stream_info_schema)

        format_checker = _build_format_checker()
        self._orders_validator = _EcmaDraft202012Validator(
            self.orders_schema,
            format_checker=format_checker,
        )
        self._stream_info_validator = _EcmaDraft202012Validator(
            self.stream_info_schema,
            format_checker=format_checker,
        )

    @staticmethod
    def _format_json_pointer(path_parts: Any) -> str:
        parts = list(path_parts)
        if not parts:
            return ""
        escaped = [str(p).replace("~", "~0").replace("/", "~1") for p in parts]
        return "/" + "/".join(escaped)

    @staticmethod
    def _sanitize_pointer_for_message(pointer: str) -> str:
        """Keep machine pointers exact in details while making human-facing diagnostic paths single-line and private-safe."""
        if not pointer:
            return ""
        if pointer.startswith("/extensions/"):
            return "/extensions/<extension>"
        return "".join(
            ch if (32 <= ord(ch) <= 126) else f"\\x{ord(ch):02x}" if ord(ch) < 256 else f"\\u{ord(ch):04x}"
            for ch in pointer
        )

    @staticmethod
    def _json_values_equal(left: Any, right: Any) -> bool:
        """Compare two JSON values while keeping booleans distinct from numbers."""
        if isinstance(left, bool) or isinstance(right, bool):
            return isinstance(left, bool) and isinstance(right, bool) and left is right
        if isinstance(left, (int, float, Decimal)) and isinstance(right, (int, float, Decimal)):
            return _canonical_number(left) == _canonical_number(right)
        return type(left) is type(right) and left == right

    @classmethod
    def _branch_discriminator_values(cls, union_branches: Any) -> dict[str, list[Any]]:
        """Map discriminator property names to their ordered allowed const/enum values across a union."""
        allowed_by_prop: dict[str, list[Any]] = {}
        if not isinstance(union_branches, list):
            return allowed_by_prop
        for branch in union_branches:
            if not isinstance(branch, Mapping):
                continue
            props = branch.get("properties")
            if not isinstance(props, Mapping):
                continue
            for prop_name, prop_schema in props.items():
                if not isinstance(prop_name, str) or not isinstance(prop_schema, Mapping):
                    continue
                values: list[Any] = []
                if "const" in prop_schema:
                    values.append(prop_schema["const"])
                if "enum" in prop_schema and isinstance(prop_schema["enum"], list):
                    values.extend(prop_schema["enum"])
                if not values:
                    continue
                bucket = allowed_by_prop.setdefault(prop_name, [])
                for val in values:
                    if not any(cls._json_values_equal(existing, val) for existing in bucket):
                        bucket.append(val)
        return allowed_by_prop

    @classmethod
    def _expand_schema_errors(cls, instance: Any, raw_errors: list[ValidationError]) -> list[ValidationError]:
        """Unpack root and nested oneOf/anyOf errors to the relevant per-union discriminator-matched branch."""
        expanded: list[ValidationError] = []
        for err in raw_errors:
            if err.validator in ("oneOf", "anyOf") and err.context:
                base_depth = len(err.absolute_path)
                allowed_by_prop = cls._branch_discriminator_values(err.validator_value)
                local_discriminators = set(allowed_by_prop)
                branches: dict[Any, list[ValidationError]] = {}
                for sub in err.context:
                    branch_key = sub.schema_path[0] if len(sub.schema_path) > 0 else None
                    branches.setdefault(branch_key, []).append(sub)

                matched_branches: list[list[ValidationError]] = []
                for sub_errs in branches.values():
                    has_disc_mismatch = False
                    for s in sub_errs:
                        rel_path = list(s.absolute_path)[base_depth:]
                        if len(rel_path) == 0 and s.validator == "type":
                            has_disc_mismatch = True
                            break
                        if len(rel_path) == 1 and rel_path[0] in local_discriminators:
                            has_disc_mismatch = True
                            break
                        if (
                            len(rel_path) == 0
                            and s.validator == "required"
                            and isinstance(s.validator_value, list)
                            and isinstance(s.instance, Mapping)
                            and any(
                                k in local_discriminators and k not in s.instance
                                for k in s.validator_value
                            )
                        ):
                            has_disc_mismatch = True
                            break
                    if not has_disc_mismatch:
                        matched_branches.append(sub_errs)

                if matched_branches:
                    matched_branches.sort(
                        key=lambda grp: (-max(len(s.absolute_path) for s in grp), len(grp))
                    )
                    expanded.extend(cls._expand_schema_errors(instance, matched_branches[0]))
                else:
                    # Report present discriminator values that match no union branch (with combined allowed values)
                    # and skip discriminator keys whose supplied value satisfies at least one branch.
                    invalid_disc_errors: list[ValidationError] = []
                    valid_disc_keys: set[str] = set()
                    if isinstance(err.instance, Mapping) and allowed_by_prop:
                        for prop_name, allowed_vals in allowed_by_prop.items():
                            if prop_name not in err.instance:
                                continue
                            supplied = err.instance[prop_name]
                            if any(cls._json_values_equal(supplied, v) for v in allowed_vals):
                                valid_disc_keys.add(prop_name)
                                continue
                            template_sub = next(
                                (
                                    sub
                                    for sub in err.context
                                    if list(sub.absolute_path)[base_depth:] == [prop_name]
                                    and sub.validator in ("const", "enum", "type")
                                ),
                                None,
                            )
                            if template_sub is None:
                                continue
                            if len(allowed_vals) == 1:
                                combined_validator = "const"
                                combined_value: Any = allowed_vals[0]
                                combined_schema_path = list(template_sub.absolute_schema_path)
                            else:
                                combined_validator = "enum"
                                combined_value = list(allowed_vals)
                                combined_schema_path = list(err.absolute_schema_path)
                            invalid_disc_errors.append(
                                ValidationError(
                                    message=template_sub.message,
                                    validator=combined_validator,
                                    path=list(template_sub.absolute_path),
                                    schema_path=combined_schema_path,
                                    validator_value=combined_value,
                                    instance=template_sub.instance,
                                    schema=template_sub.schema,
                                )
                            )
                    if invalid_disc_errors:
                        expanded.extend(invalid_disc_errors)
                    else:
                        fallback_context = [
                            sub
                            for sub in err.context
                            if not (
                                len(list(sub.absolute_path)[base_depth:]) == 1
                                and list(sub.absolute_path)[base_depth] in valid_disc_keys
                                and sub.validator in ("const", "enum")
                            )
                        ]
                        best = _best_schema_match(fallback_context or err.context)
                        if best is not None:
                            expanded.extend(cls._expand_schema_errors(instance, [best]))
                        else:
                            expanded.append(err)
            else:
                expanded.append(err)
        return expanded

    @classmethod
    def _format_schema_error_message(cls, err: ValidationError, pointer: str) -> str:
        """Build a concise, privacy-safe constraint message without echoing raw record objects."""
        validator_name = err.validator
        val = err.validator_value
        if validator_name is None:
            detail = "property is not allowed"
        elif validator_name == "required" and isinstance(val, list) and isinstance(err.instance, Mapping):
            missing = [k for k in val if k not in err.instance]
            if len(missing) == 1:
                detail = f"missing required property {missing[0]!r}"
            elif missing:
                detail = f"missing required properties {missing!r}"
            else:
                detail = "missing required property"
        elif validator_name == "type":
            detail = f"value must have JSON type {val!r}"
        elif validator_name == "const":
            detail = f"value must equal {val!r}"
        elif validator_name == "enum":
            detail = f"value must be one of {val!r}"
        elif validator_name == "pattern":
            detail = "value does not match required pattern"
        elif validator_name == "format":
            detail = f"value failed format {val!r} validation"
        elif validator_name == "minimum":
            detail = f"value must be >= {val}"
        elif validator_name == "maximum":
            detail = f"value must be <= {val}"
        elif validator_name == "minLength":
            detail = f"string length must be >= {val}"
        elif validator_name == "maxLength":
            detail = f"string length must be <= {val}"
        elif validator_name == "minItems":
            detail = f"array length must be >= {val}"
        elif validator_name == "maxItems":
            detail = f"array length must be <= {val}"
        elif validator_name == "uniqueItems":
            detail = "array items must be unique"
        elif validator_name == "additionalProperties":
            detail = "unexpected additional property"
        elif validator_name == "not":
            detail = "value matched disallowed schema"
        elif validator_name == "oneOf":
            detail = "value did not match exactly one allowed schema branch"
        elif validator_name == "anyOf":
            detail = "value did not match any allowed schema branch"
        else:
            detail = f"value failed {validator_name!r} schema constraint"
        display_pointer = cls._sanitize_pointer_for_message(pointer)
        return f"{display_pointer}: {detail}" if display_pointer else detail

    def _run_schema_validator(self, validator: Any, instance: Any) -> ValidationResult:
        safety_err = _check_value_safety(instance)
        if safety_err is not None:
            return ValidationResult(ok=False, errors=(safety_err,))
        try:
            raw_errors = list(validator.iter_errors(instance))
        except RecursionError:
            return ValidationResult(
                ok=False,
                errors=(
                    ContractError(
                        code="nesting_depth_exceeded",
                        message=f"JSON nesting depth exceeds maximum supported limit ({MAX_JSON_DEPTH})",
                        details={"max_depth": MAX_JSON_DEPTH},
                    ),
                ),
            )
        except ValueError as exc:
            return ValidationResult(
                ok=False,
                errors=(
                    ContractError(
                        code="malformed_json",
                        message=f"Schema validation value error: {exc}",
                    ),
                ),
            )
        if not raw_errors:
            return ValidationResult(ok=True)
        leaf_errors = self._expand_schema_errors(instance, raw_errors)
        errors: list[ContractError] = []
        seen: set[tuple[str, str, str]] = set()
        for err in leaf_errors:
            pointer = self._format_json_pointer(err.absolute_path)
            is_bad_version = (
                isinstance(instance, Mapping)
                and "v" in instance
                and _as_exact_int(instance["v"]) != SUPPORTED_VERSION
                and pointer == "/v"
            )
            code = "unsupported_version" if is_bad_version else "schema_validation_failed"
            msg = self._format_schema_error_message(err, pointer)
            dedup_key = (code, pointer, msg)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            errors.append(
                ContractError(
                    code=code,
                    message=msg,
                    details={
                        "keyword": err.validator if err.validator is not None else "false",
                        "instance_path": pointer,
                        "schema_path": self._format_json_pointer(err.absolute_schema_path),
                    },
                )
            )
        return ValidationResult(ok=False, errors=tuple(errors))

    def validate_record_schema(self, record: Any) -> ValidationResult:
        """Validate one record against orders-v1.schema.json with format assertions."""
        return self._run_schema_validator(self._orders_validator, record)

    def validate_stream_info_schema(self, info: Any) -> ValidationResult:
        """Validate one stream-info object against stream-info-v1.schema.json."""
        return self._run_schema_validator(self._stream_info_validator, info)

    def validate_record(
        self,
        record: Any,
        *,
        currencies: Collection[str] = ISO_4217_CURRENCIES,
    ) -> ValidationResult:
        """Validate one record against both JSON Schema and single-record semantic rules."""
        schema_res = self.validate_record_schema(record)
        if not schema_res.ok:
            return schema_res
        semantic_errors = validate_record_semantics(record, currencies=currencies)
        if semantic_errors:
            return ValidationResult(ok=False, errors=semantic_errors)
        return ValidationResult(ok=True)

    def _validate_stream_info_with_attribution(
        self,
        info: Any,
        *,
        expect_source: str | None = None,
        expect_store_id: str | None = None,
        after_seq: int | None = None,
        min_available_seq: int | None = None,
    ) -> list[tuple[ContractError, bool]]:
        """Validate stream-info metadata and tag each error with whether it is stream-info-attributed."""
        schema_res = self.validate_stream_info_schema(info)
        if not schema_res.ok:
            return [(err, True) for err in schema_res.errors]

        assert isinstance(info, Mapping)
        high_water = _as_exact_int(info["high_water"])
        assert high_water is not None

        errors: list[tuple[ContractError, bool]] = []
        if expect_source is not None and info["source"] != expect_source:
            errors.append(
                (
                    ContractError(
                        code="source_mismatch",
                        message=(
                            f"stream-info source {json.dumps(info['source'])} does not match "
                            f"expected {json.dumps(expect_source)}"
                        ),
                        details={"actual": info["source"], "expected": expect_source},
                    ),
                    True,
                )
            )
        if expect_store_id is not None and info["store_id"] != expect_store_id:
            errors.append(
                (
                    ContractError(
                        code="store_id_mismatch",
                        message=(
                            f"stream-info store_id {json.dumps(info['store_id'])} does not match "
                            f"expected {json.dumps(expect_store_id)}"
                        ),
                        details={"actual": info["store_id"], "expected": expect_store_id},
                    ),
                    True,
                )
            )

        errors.extend(
            _validate_cursor_constraints_with_attribution(
                after_seq=after_seq,
                min_available_seq=min_available_seq,
                high_water=high_water,
            )
        )
        return errors

    def validate_stream_info(
        self,
        info: Any,
        *,
        expect_source: str | None = None,
        expect_store_id: str | None = None,
        after_seq: int | None = None,
        min_available_seq: int | None = None,
    ) -> ValidationResult:
        """Validate stream-info metadata and optional identity/cursor constraints."""
        attributed = self._validate_stream_info_with_attribution(
            info,
            expect_source=expect_source,
            expect_store_id=expect_store_id,
            after_seq=after_seq,
            min_available_seq=min_available_seq,
        )
        errors = tuple(err for err, _ in attributed)
        return ValidationResult(ok=len(errors) == 0, errors=errors)

    def create_stream_session(
        self,
        *,
        expect_source: str | None = None,
        expect_store_id: str | None = None,
        stream_info: Mapping[str, Any] | None = None,
        after_seq: int | None = None,
        min_available_seq: int | None = None,
        currencies: Collection[str] = ISO_4217_CURRENCIES,
    ) -> StreamSession:
        """Create a stateful stream session for incremental ingestion and validation."""
        return StreamSession(
            self,
            expect_source=expect_source,
            expect_store_id=expect_store_id,
            stream_info=stream_info,
            after_seq=after_seq,
            min_available_seq=min_available_seq,
            currencies=currencies,
        )

    def validate_stream(
        self,
        jsonl_input: str | bytes | bytearray | memoryview,
        *,
        stream_info: Any = None,
        expect_source: str | None = None,
        expect_store_id: str | None = None,
        after_seq: int | None = None,
        min_available_seq: int | None = None,
        currencies: Collection[str] = ISO_4217_CURRENCIES,
    ) -> StreamValidationResult:
        """Validate a complete JSON Lines stream and optional stream-info document."""
        validated_info: Mapping[str, Any] | None = None

        if stream_info is not None:
            def _tag_stream_info(err: ContractError) -> ContractError:
                details = dict(err.details)
                details["document"] = "stream-info"
                msg = (
                    err.message.replace("JSON Lines channel", "stream-info JSON")
                    if err.code == "utf8_bom"
                    else err.message
                )
                if not msg.startswith("stream-info"):
                    msg = f"stream-info: {msg}"
                return ContractError(code=err.code, message=msg, details=details)

            info_obj = stream_info
            if isinstance(info_obj, (str, bytes, bytearray, memoryview)):
                ok, text, err = decode_utf8_strict(info_obj)
                if not ok or text is None:
                    assert err is not None
                    return StreamValidationResult(ok=False, errors=(_tag_stream_info(err),))
                parsed = parse_json_strict(text)
                if not parsed.ok:
                    assert parsed.error is not None
                    return StreamValidationResult(ok=False, errors=(_tag_stream_info(parsed.error),))
                info_obj = parsed.value

            attributed_errors = self._validate_stream_info_with_attribution(
                info_obj,
                expect_source=expect_source,
                expect_store_id=expect_store_id,
                after_seq=after_seq,
                min_available_seq=min_available_seq,
            )
            if attributed_errors:
                return StreamValidationResult(
                    ok=False,
                    errors=tuple(
                        _tag_stream_info(e) if is_stream_info_error else e
                        for e, is_stream_info_error in attributed_errors
                    ),
                )
            validated_info = info_obj
        else:
            cursor_errors = _validate_cursor_constraints(
                after_seq=after_seq,
                min_available_seq=min_available_seq,
            )
            if cursor_errors:
                return StreamValidationResult(ok=False, errors=tuple(cursor_errors))

        parsed_stream = parse_json_lines_strict(jsonl_input)
        if not parsed_stream.ok and len(parsed_stream.records) == 0:
            return StreamValidationResult(ok=False, errors=parsed_stream.errors)

        if parsed_stream.ok and len(parsed_stream.records) == 0 and validated_info is None:
            empty_errors: list[ContractError] = []
            if expect_source is not None or expect_store_id is not None:
                empty_errors.append(
                    ContractError(
                        code="unverified_stream_identity",
                        message=(
                            "Cannot verify expected stream identity on an empty stream "
                            "without stream-info metadata"
                        ),
                        details={
                            "expect_source": expect_source,
                            "expect_store_id": expect_store_id,
                        },
                    )
                )
            if after_seq is not None and after_seq > 0:
                empty_errors.append(
                    ContractError(
                        code="unverified_cursor",
                        message=(
                            "Cannot verify cursor after_seq > 0 against stream high_water "
                            "on an empty stream without stream-info metadata"
                        ),
                        details={"after_seq": after_seq},
                    )
                )
            if empty_errors:
                return StreamValidationResult(ok=False, errors=tuple(empty_errors))

        session = self.create_stream_session(
            expect_source=expect_source,
            expect_store_id=expect_store_id,
            stream_info=validated_info,
            after_seq=after_seq,
            min_available_seq=min_available_seq,
            currencies=currencies,
        )

        applied = 0
        noops = 0

        for item in parsed_stream.records:
            res = session.ingest(item.record, line=item.line)
            if not res.ok:
                return StreamValidationResult(
                    ok=False,
                    errors=res.errors,
                    applied=applied,
                    noops=noops,
                    unresolved_references=session.inspect_cross_references(),
                    streams=session.snapshot_summary(),
                )
            if res.status == "applied":
                applied += 1
            elif res.status == "noop":
                noops += 1

        if not parsed_stream.ok:
            return StreamValidationResult(
                ok=False,
                errors=parsed_stream.errors,
                applied=applied,
                noops=noops,
                unresolved_references=session.inspect_cross_references(),
                streams=session.snapshot_summary(),
            )

        return StreamValidationResult(
            ok=True,
            errors=(),
            applied=applied,
            noops=noops,
            unresolved_references=session.inspect_cross_references(),
            streams=session.snapshot_summary(),
        )


def compile_draft_2020_12_schema(schema: Mapping[str, Any]) -> Any:
    """Compile a Draft 2020-12 JSON Schema with ECMA pattern, numeric, and RFC 3339 format checks."""
    Draft202012Validator.check_schema(schema)
    return _EcmaDraft202012Validator(schema, format_checker=_build_format_checker())


def create_contract_validator(*, schema_dir: Path | str | None = None) -> ContractValidator:
    """Compile both Draft 2020-12 v1 schemas with format assertions enabled."""
    return ContractValidator(schema_dir=schema_dir)
