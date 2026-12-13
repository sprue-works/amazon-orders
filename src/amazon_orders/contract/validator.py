"""Offline v1 JSON Lines schema, framing, semantic, and replay validator."""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
import datetime as _dt
import json
from pathlib import Path
import re
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from jsonschema.validators import extend as _extend_validator
from rfc3339_validator import validate_rfc3339

from .currencies import ISO_4217_CURRENCIES

SUPPORTED_VERSION = 1
MAX_SAFE_INTEGER = 9_007_199_254_740_991

_REPO_SCHEMA_DIR = Path(__file__).resolve().parents[3] / "schemas"
_BUNDLED_SCHEMA_DIR = Path(__file__).resolve().with_name("_schemas")
_RFC3339_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")


def _default_schema_dir() -> Path:
    if (_REPO_SCHEMA_DIR / "orders-v1.schema.json").is_file():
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


_EcmaDraft202012Validator = _extend_validator(
    Draft202012Validator,
    validators={"pattern": _ecma_pattern_validator},
)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_safe_int(value: Any) -> bool:
    return _is_int(value) and -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER


@dataclass(frozen=True)
class ContractError:
    """Machine-readable validation error."""

    code: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def line(self) -> int | None:
        val = self.details.get("line")
        return val if isinstance(val, int) else None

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


def _unique_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise _DuplicateKeyError(key)
        obj[key] = val
    return obj


def decode_utf8_strict(data: str | bytes | bytearray | memoryview) -> tuple[bool, str | None, ContractError | None]:
    """Decode UTF-8 strictly, rejecting invalid byte sequences and UTF-8 BOM."""
    if isinstance(data, str):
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
            return (
                False,
                None,
                ContractError(
                    code="invalid_utf8",
                    message=f"Invalid UTF-8 byte sequence: {exc}",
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


def parse_json_strict(text: str) -> JsonParseResult:
    """Strictly parse a single RFC 8259 JSON value, rejecting duplicate keys and non-standard constants."""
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
        value = json.loads(
            text,
            object_pairs_hook=_unique_object_pairs_hook,
            parse_constant=_reject_constant,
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
    except (json.JSONDecodeError, ValueError) as exc:
        return JsonParseResult(
            ok=False,
            error=ContractError(
                code="malformed_json",
                message=f"Invalid JSON syntax: {exc}",
            ),
        )
    return JsonParseResult(ok=True, value=value)


def parse_json_lines_strict(data: str | bytes | bytearray | memoryview) -> JsonLinesParseResult:
    """Parse a UTF-8 JSON Lines stream per v1 wire framing rules.

    Rules enforced:
    - Valid UTF-8 with no BOM
    - Every record terminated with LF (\\n); reject CRLF, stray CR, and unterminated partial final records
    - Reject blank lines
    - One JSON object per line with unique member names at every nesting depth
    """
    ok, text, err = decode_utf8_strict(data)
    if not ok or text is None:
        assert err is not None
        return JsonLinesParseResult(ok=False, errors=(err,))

    if len(text) == 0:
        return JsonLinesParseResult(ok=True, records=(), errors=())

    if not text.endswith("\n"):
        return JsonLinesParseResult(
            ok=False,
            errors=(
                ContractError(
                    code="partial_final_record",
                    message="JSON Lines stream must terminate every record with LF (\\n)",
                ),
            ),
        )

    raw_lines = text[:-1].split("\n")
    records: list[ParsedLine] = []

    for idx, raw_line in enumerate(raw_lines):
        line_number = idx + 1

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

        parsed = parse_json_strict(raw_line)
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

    return JsonLinesParseResult(ok=True, records=tuple(records), errors=())


def canonical_json(value: Any) -> str:
    """Canonical JSON serialization ignoring object key order while preserving arrays and strings."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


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
        return bool(validate_rfc3339(instance))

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

    version = record.get("v")
    if version != SUPPORTED_VERSION or isinstance(version, bool):
        return (
            ContractError(
                code="unsupported_version",
                message=f"Unsupported contract version {json.dumps(version)}; expected {SUPPORTED_VERSION}",
                details={"version": version},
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
            qty = line.get("quantity")
            cancelled = line.get("cancelled_quantity")
            if _is_int(qty) and _is_int(cancelled) and cancelled > qty:
                errors.append(
                    ContractError(
                        code="cancelled_exceeds_ordered",
                        message=(
                            f"cancelled_quantity ({cancelled}) exceeds ordered quantity ({qty}) "
                            f"at /data/lines/{i}"
                        ),
                        details={"path": f"/data/lines/{i}/cancelled_quantity", "line_id": lid},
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
            if "line_id" in adj and adj["line_id"] not in line_ids:
                errors.append(
                    ContractError(
                        code="unknown_line_ref",
                        message=f"adjustments[{i}] references unknown line_id {json.dumps(adj['line_id'])}",
                        details={"path": f"/data/adjustments/{i}/line_id", "line_id": adj["line_id"]},
                    )
                )
            if "delivery_group_id" in adj and adj["delivery_group_id"] not in group_ids:
                errors.append(
                    ContractError(
                        code="unknown_delivery_group_ref",
                        message=(
                            f"adjustments[{i}] references unknown delivery_group_id "
                            f"{json.dumps(adj['delivery_group_id'])}"
                        ),
                        details={
                            "path": f"/data/adjustments/{i}/delivery_group_id",
                            "delivery_group_id": adj["delivery_group_id"],
                        },
                    )
                )

    # 6. Same-snapshot references in totals[].
    totals = data.get("totals")
    if isinstance(totals, list):
        for i, tot in enumerate(totals):
            if not isinstance(tot, Mapping):
                continue
            if tot.get("scope") == "delivery_group" and tot.get("delivery_group_id") not in group_ids:
                errors.append(
                    ContractError(
                        code="unknown_delivery_group_ref",
                        message=(
                            f"totals[{i}] references unknown delivery_group_id "
                            f"{json.dumps(tot.get('delivery_group_id'))}"
                        ),
                        details={
                            "path": f"/data/totals/{i}/delivery_group_id",
                            "delivery_group_id": tot.get("delivery_group_id"),
                        },
                    )
                )
            applied_ids = tot.get("applied_tender_ids")
            if isinstance(applied_ids, list):
                for ti, tid in enumerate(applied_ids):
                    if tid not in planned_tender_ids:
                        errors.append(
                            ContractError(
                                code="unknown_planned_tender_ref",
                                message=(
                                    f"totals[{i}].applied_tender_ids[{ti}] references "
                                    f"unknown planned_tender id {json.dumps(tid)}"
                                ),
                                details={
                                    "path": f"/data/totals/{i}/applied_tender_ids/{ti}",
                                    "tender_id": tid,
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
        currencies: Collection[str] = ISO_4217_CURRENCIES,
    ) -> None:
        self._validator = validator
        self._expect_source = expect_source
        self._expect_store_id = expect_store_id
        self._stream_info = stream_info
        self._after_seq = after_seq
        self._currencies = currencies
        self._streams: dict[tuple[str, str], _StreamState] = {}

    def _get_stream(self, source: str, store_id: str) -> _StreamState:
        key = (source, store_id)
        state = self._streams.get(key)
        if state is None:
            state = _StreamState(source=source, store_id=store_id)
            self._streams[key] = state
        return state

    def _get_entity(self, stream: _StreamState, kind: str, entity_id: str) -> _EntityState:
        key = (kind, entity_id)
        entity = stream.entities.get(key)
        if entity is None:
            entity = _EntityState(kind=kind, id=entity_id)
            stream.entities[key] = entity
        return entity

    def ingest(self, record: Any, *, line: int | None = None) -> IngestResult:
        """Validate and ingest one record; never mutates state on rejection."""
        single = self._validator.validate_record(record, currencies=self._currencies)
        if not single.ok:
            errs = tuple(e.with_line(line) if line is not None else e for e in single.errors)
            return IngestResult(ok=False, status="rejected", errors=errs)

        assert isinstance(record, Mapping)
        expected_source = (
            self._expect_source
            if self._expect_source is not None
            else (self._stream_info.get("source") if self._stream_info is not None else None)
        )
        expected_store_id = (
            self._expect_store_id
            if self._expect_store_id is not None
            else (self._stream_info.get("store_id") if self._stream_info is not None else None)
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

        if self._stream_info is not None and record["seq"] > self._stream_info["high_water"]:
            err = ContractError(
                code="seq_exceeds_high_water",
                message=(
                    f"Record seq ({record['seq']}) exceeds stream-info "
                    f"high_water ({self._stream_info['high_water']})"
                ),
                details={"seq": record["seq"], "high_water": self._stream_info["high_water"]},
            )
            return IngestResult(
                ok=False,
                status="rejected",
                errors=(err.with_line(line) if line is not None else err,),
            )

        if self._after_seq is not None and record["seq"] <= self._after_seq:
            err = ContractError(
                code="seq_not_after_cursor",
                message=(
                    f"Record seq ({record['seq']}) is not strictly greater than "
                    f"cursor after_seq ({self._after_seq})"
                ),
                details={"seq": record["seq"], "after_seq": self._after_seq},
            )
            return IngestResult(
                ok=False,
                status="rejected",
                errors=(err.with_line(line) if line is not None else err,),
            )

        stream = self._get_stream(record["source"], record["store_id"])
        entity = self._get_entity(stream, record["kind"], record["id"])
        canonical = canonical_json(record)
        without_seq = {k: v for k, v in record.items() if k != "seq"}
        canonical_without_seq = canonical_json(without_seq)

        # Sequence replay and strict monotonicity.
        if record["seq"] in stream.by_seq:
            if stream.by_seq[record["seq"]] == canonical:
                return IngestResult(ok=True, status="noop", errors=())
            err = ContractError(
                code="conflicting_seq",
                message=(
                    f"Conflicting record content for existing "
                    f"({record['source']}, {record['store_id']}, seq={record['seq']})"
                ),
                details={"seq": record["seq"]},
            )
            return IngestResult(
                ok=False,
                status="rejected",
                errors=(err.with_line(line) if line is not None else err,),
            )

        if record["seq"] <= stream.max_seq:
            err = ContractError(
                code="out_of_order_seq",
                message=(
                    f"Unseen seq {record['seq']} arrived after max seq {stream.max_seq} "
                    f"in stream ({record['source']}, {record['store_id']})"
                ),
                details={"seq": record["seq"], "max_seq": stream.max_seq},
            )
            return IngestResult(
                ok=False,
                status="rejected",
                errors=(err.with_line(line) if line is not None else err,),
            )

        # Entity revision replay, strict monotonicity, and explicit restoration.
        if record["rev"] in entity.by_rev:
            existing_seq, _existing_canonical, existing_without_seq = entity.by_rev[record["rev"]]
            code = (
                "duplicate_rev_new_seq"
                if existing_without_seq == canonical_without_seq
                else "conflicting_rev"
            )
            msg = (
                f"Entity ({record['kind']}, {record['id']}) rev {record['rev']} already assigned "
                f"to seq {existing_seq}; cannot assign to seq {record['seq']}"
                if code == "duplicate_rev_new_seq"
                else f"Conflicting content for entity ({record['kind']}, {record['id']}) rev {record['rev']}"
            )
            err = ContractError(
                code=code,
                message=msg,
                details={
                    "kind": record["kind"],
                    "id": record["id"],
                    "rev": record["rev"],
                    "existing_seq": existing_seq,
                    "seq": record["seq"],
                },
            )
            return IngestResult(
                ok=False,
                status="rejected",
                errors=(err.with_line(line) if line is not None else err,),
            )

        if record["rev"] <= entity.max_rev:
            err = ContractError(
                code="stale_rev",
                message=(
                    f"Entity ({record['kind']}, {record['id']}) rev {record['rev']} "
                    f"is not greater than latest rev {entity.max_rev}"
                ),
                details={
                    "kind": record["kind"],
                    "id": record["id"],
                    "rev": record["rev"],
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

        if entity.latest_retracted and not is_retracted and not has_explicit_false_retracted:
            err = ContractError(
                code="implicit_restoration",
                message=(
                    f"Restoring retracted entity ({record['kind']}, {record['id']}) "
                    f"at rev {record['rev']} requires explicit retracted: false"
                ),
                details={"kind": record["kind"], "id": record["id"], "rev": record["rev"]},
            )
            return IngestResult(
                ok=False,
                status="rejected",
                errors=(err.with_line(line) if line is not None else err,),
            )

        # Commit accepted record.
        stream.by_seq[record["seq"]] = canonical
        stream.max_seq = record["seq"]
        entity.by_rev[record["rev"]] = (record["seq"], canonical, canonical_without_seq)
        entity.max_rev = record["rev"]
        entity.latest_retracted = is_retracted
        entity.latest_record = dict(record)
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
            return "/"
        escaped = [str(p).replace("~", "~0").replace("/", "~1") for p in parts]
        return "/" + "/".join(escaped)

    def validate_record_schema(self, record: Any) -> ValidationResult:
        """Validate one record against orders-v1.schema.json with format assertions."""
        raw_errors = list(self._orders_validator.iter_errors(record))
        if not raw_errors:
            return ValidationResult(ok=True)
        errors: list[ContractError] = []
        for err in raw_errors:
            pointer = self._format_json_pointer(err.absolute_path)
            is_bad_version = (
                isinstance(record, Mapping)
                and "v" in record
                and (record["v"] != SUPPORTED_VERSION or isinstance(record["v"], bool))
                and pointer == "/v"
            )
            errors.append(
                ContractError(
                    code="unsupported_version" if is_bad_version else "schema_validation_failed",
                    message=f"{pointer}: {err.message}",
                    details={
                        "keyword": err.validator,
                        "instance_path": pointer,
                        "schema_path": self._format_json_pointer(err.absolute_schema_path),
                    },
                )
            )
        return ValidationResult(ok=False, errors=tuple(errors))

    def validate_stream_info_schema(self, info: Any) -> ValidationResult:
        """Validate one stream-info object against stream-info-v1.schema.json."""
        raw_errors = list(self._stream_info_validator.iter_errors(info))
        if not raw_errors:
            return ValidationResult(ok=True)
        errors: list[ContractError] = []
        for err in raw_errors:
            pointer = self._format_json_pointer(err.absolute_path)
            is_bad_version = (
                isinstance(info, Mapping)
                and "v" in info
                and (info["v"] != SUPPORTED_VERSION or isinstance(info["v"], bool))
                and pointer == "/v"
            )
            errors.append(
                ContractError(
                    code="unsupported_version" if is_bad_version else "schema_validation_failed",
                    message=f"{pointer}: {err.message}",
                    details={
                        "keyword": err.validator,
                        "instance_path": pointer,
                        "schema_path": self._format_json_pointer(err.absolute_schema_path),
                    },
                )
            )
        return ValidationResult(ok=False, errors=tuple(errors))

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
        schema_res = self.validate_stream_info_schema(info)
        if not schema_res.ok:
            return schema_res

        assert isinstance(info, Mapping)
        errors: list[ContractError] = []
        if expect_source is not None and info["source"] != expect_source:
            errors.append(
                ContractError(
                    code="source_mismatch",
                    message=(
                        f"stream-info source {json.dumps(info['source'])} does not match "
                        f"expected {json.dumps(expect_source)}"
                    ),
                    details={"actual": info["source"], "expected": expect_source},
                )
            )
        if expect_store_id is not None and info["store_id"] != expect_store_id:
            errors.append(
                ContractError(
                    code="store_id_mismatch",
                    message=(
                        f"stream-info store_id {json.dumps(info['store_id'])} does not match "
                        f"expected {json.dumps(expect_store_id)}"
                    ),
                    details={"actual": info["store_id"], "expected": expect_store_id},
                )
            )
        if after_seq is not None:
            if not _is_safe_int(after_seq) or after_seq < 0:
                errors.append(
                    ContractError(
                        code="invalid_cursor",
                        message=(
                            "Cursor after_seq must be a non-negative safe integer; "
                            f"got {json.dumps(after_seq)}"
                        ),
                        details={"after_seq": after_seq},
                    )
                )
            elif after_seq > info["high_water"]:
                errors.append(
                    ContractError(
                        code="future_cursor",
                        message=(
                            f"Cursor after_seq ({after_seq}) exceeds stream "
                            f"high_water ({info['high_water']})"
                        ),
                        details={"after_seq": after_seq, "high_water": info["high_water"]},
                    )
                )
            elif (
                min_available_seq is not None
                and after_seq > 0
                and after_seq < min_available_seq - 1
            ):
                errors.append(
                    ContractError(
                        code="expired_cursor",
                        message=(
                            f"Cursor after_seq ({after_seq}) is older than retained stream "
                            f"history (min_available_seq={min_available_seq})"
                        ),
                        details={
                            "after_seq": after_seq,
                            "min_available_seq": min_available_seq,
                        },
                    )
                )

        return ValidationResult(ok=len(errors) == 0, errors=tuple(errors))

    def create_stream_session(
        self,
        *,
        expect_source: str | None = None,
        expect_store_id: str | None = None,
        stream_info: Mapping[str, Any] | None = None,
        after_seq: int | None = None,
        currencies: Collection[str] = ISO_4217_CURRENCIES,
    ) -> StreamSession:
        """Create a stateful stream session for incremental ingestion and validation."""
        return StreamSession(
            self,
            expect_source=expect_source,
            expect_store_id=expect_store_id,
            stream_info=stream_info,
            after_seq=after_seq,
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
            info_obj = stream_info
            if isinstance(info_obj, (str, bytes, bytearray, memoryview)):
                ok, text, err = decode_utf8_strict(info_obj)
                if not ok or text is None:
                    assert err is not None
                    return StreamValidationResult(ok=False, errors=(err,))
                parsed = parse_json_strict(text)
                if not parsed.ok:
                    assert parsed.error is not None
                    return StreamValidationResult(ok=False, errors=(parsed.error,))
                info_obj = parsed.value

            info_res = self.validate_stream_info(
                info_obj,
                expect_source=expect_source,
                expect_store_id=expect_store_id,
                after_seq=after_seq,
                min_available_seq=min_available_seq,
            )
            if not info_res.ok:
                return StreamValidationResult(ok=False, errors=info_res.errors)
            validated_info = info_obj
        elif after_seq is not None:
            if not _is_safe_int(after_seq) or after_seq < 0:
                return StreamValidationResult(
                    ok=False,
                    errors=(
                        ContractError(
                            code="invalid_cursor",
                            message=(
                                "Cursor after_seq must be a non-negative safe integer; "
                                f"got {json.dumps(after_seq)}"
                            ),
                            details={"after_seq": after_seq},
                        ),
                    ),
                )

        parsed_stream = parse_json_lines_strict(jsonl_input)
        if not parsed_stream.ok:
            return StreamValidationResult(ok=False, errors=parsed_stream.errors)

        session = self.create_stream_session(
            expect_source=expect_source,
            expect_store_id=expect_store_id,
            stream_info=validated_info,
            after_seq=after_seq,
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

        return StreamValidationResult(
            ok=True,
            errors=(),
            applied=applied,
            noops=noops,
            unresolved_references=session.inspect_cross_references(),
            streams=session.snapshot_summary(),
        )


def create_contract_validator(*, schema_dir: Path | str | None = None) -> ContractValidator:
    """Compile both Draft 2020-12 v1 schemas with format assertions enabled."""
    return ContractValidator(schema_dir=schema_dir)
