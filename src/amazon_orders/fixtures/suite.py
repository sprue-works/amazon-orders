"""Lean loader and offline validator for the stateless v1 synthetic snapshot fixture suite."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError as PydanticValidationError

from amazon_orders.contract import (
    ContractValidator,
    SnapshotRecord,
    canonical_json,
    compile_draft_2020_12_schema,
    create_contract_validator,
    decode_utf8_strict,
    format_model_validation_error,
    parse_json_lines_strict,
    parse_json_strict,
)

EXPECTED_CASE_COUNT = 10
EXPECTED_NEGATIVE_COUNT = 13

_MISSING = object()


def default_fixtures_dir() -> Path:
    """Resolve `fixtures/v1` relative to a source repository checkout."""
    return Path(__file__).resolve().parents[3] / "fixtures" / "v1"


def _resolve_contained_path(base_dir: Path, rel_path: str) -> Path | None:
    if not isinstance(rel_path, str) or not rel_path or Path(rel_path).is_absolute():
        return None
    resolved_base = base_dir.resolve()
    candidate = (resolved_base / rel_path).resolve()
    if candidate != resolved_base and resolved_base not in candidate.parents:
        return None
    return candidate


def _load_json_strict(path: Path) -> tuple[Any | None, str | None]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return None, f"{path}: cannot read file: {exc}"
    ok, text, err = decode_utf8_strict(raw)
    if not ok or text is None:
        assert err is not None
        return None, f"{path}: [{err.code}] {err.message}"
    parsed = parse_json_strict(text)
    if not parsed.ok:
        assert parsed.error is not None
        return None, f"{path}: [{parsed.error.code}] {parsed.error.message}"
    return parsed.value, None


def _iter_decoded_strings(value: Any) -> Iterator[str]:
    """Yield every string key and string value inside a JSON-like structure."""
    stack: list[Any] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            yield node
        elif isinstance(node, Mapping):
            for k, v in node.items():
                if isinstance(k, str):
                    yield k
                stack.append(v)
        elif isinstance(node, (list, tuple)):
            stack.extend(node)


def _resolve_json_pointer(doc: Any, pointer: str) -> Any:
    """Resolve an RFC 6901 JSON Pointer; return `_MISSING` if any segment is absent."""
    if pointer == "":
        return doc
    if not pointer.startswith("/"):
        return _MISSING
    cur = doc
    for raw_part in pointer[1:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, Mapping):
            if part not in cur:
                return _MISSING
            cur = cur[part]
        elif isinstance(cur, list):
            if not part.isdigit():
                return _MISSING
            idx = int(part)
            if idx < 0 or idx >= len(cur):
                return _MISSING
            cur = cur[idx]
        else:
            return _MISSING
    return cur


@dataclass(frozen=True)
class FixtureCase:
    """One loaded positive synthetic snapshot fixture case."""

    number: int
    id: str
    title: str
    evidence_status: str
    phase0_observed: bool
    case_dir: Path
    case_path: Path
    definition: dict[str, Any]


@dataclass(frozen=True)
class NegativeFixtureCase:
    """One loaded negative validation fixture vector."""

    id: str
    description: str
    file_path: Path
    expected_error_code: str
    expect_source: str | None = None


@dataclass(frozen=True)
class FixtureSuite:
    """Loaded v1 synthetic snapshot fixture suite."""

    fixtures_dir: Path
    manifest: dict[str, Any]
    cases: tuple[FixtureCase, ...]
    negative_cases: tuple[NegativeFixtureCase, ...]

    def get_case(self, case_id: str) -> FixtureCase:
        for case in self.cases:
            if case.id == case_id:
                return case
        raise KeyError(f"Unknown fixture case id {case_id!r}")

    def get_negative_case(self, case_id: str) -> NegativeFixtureCase:
        for neg in self.negative_cases:
            if neg.id == case_id:
                return neg
        raise KeyError(f"Unknown negative fixture case id {case_id!r}")


def validate_fixture_manifest(fixtures_dir: Path | str | None = None) -> tuple[str, ...]:
    """Validate `manifest.json` against `suite-manifest.schema.json` and check path integrity."""
    base = Path(fixtures_dir) if fixtures_dir is not None else default_fixtures_dir()
    errors: list[str] = []

    schema, err = _load_json_strict(base / "suite-manifest.schema.json")
    if err is not None:
        return (err,)
    manifest, err = _load_json_strict(base / "manifest.json")
    if err is not None:
        return (err,)

    validator = compile_draft_2020_12_schema(schema)
    for ve in validator.iter_errors(manifest):
        errors.append(f"manifest.json: {ve.message}")
    if errors:
        return tuple(errors)

    cases = manifest["cases"]
    if len(cases) != EXPECTED_CASE_COUNT:
        errors.append(
            f"manifest.json: expected {EXPECTED_CASE_COUNT} positive cases, found {len(cases)}"
        )

    seen_ids: set[str] = set()
    for expected_num, entry in enumerate(cases, start=1):
        if entry["number"] != expected_num:
            errors.append(
                f"manifest.json: expected case number {expected_num}, got {entry['number']}"
            )
        if entry["id"] in seen_ids:
            errors.append(f"manifest.json: duplicate case id {entry['id']!r}")
        seen_ids.add(entry["id"])
        case_path = _resolve_contained_path(base, entry["path"])
        if case_path is None or not case_path.is_file():
            errors.append(f"manifest.json: missing or unsafe case path {entry['path']!r}")

    neg_cases = manifest["negative_cases"]
    if len(neg_cases) != EXPECTED_NEGATIVE_COUNT:
        errors.append(
            f"manifest.json: expected {EXPECTED_NEGATIVE_COUNT} negative cases, found {len(neg_cases)}"
        )
    seen_neg_ids: set[str] = set()
    for neg in neg_cases:
        if neg["id"] in seen_neg_ids:
            errors.append(f"manifest.json: duplicate negative case id {neg['id']!r}")
        seen_neg_ids.add(neg["id"])
        neg_path = _resolve_contained_path(base, neg["file"])
        if neg_path is None or not neg_path.is_file():
            errors.append(f"manifest.json: missing or unsafe negative file {neg['file']!r}")

    return tuple(errors)


def load_fixture_suite(fixtures_dir: Path | str | None = None) -> FixtureSuite:
    """Load the validated manifest and all positive and negative fixture cases."""
    base = Path(fixtures_dir) if fixtures_dir is not None else default_fixtures_dir()
    manifest_errors = validate_fixture_manifest(base)
    if manifest_errors:
        raise ValueError("; ".join(manifest_errors))

    manifest, err = _load_json_strict(base / "manifest.json")
    assert err is None and isinstance(manifest, dict)

    cases: list[FixtureCase] = []
    for entry in manifest["cases"]:
        case_path = _resolve_contained_path(base, entry["path"])
        assert case_path is not None
        case_def, case_err = _load_json_strict(case_path)
        if case_err is not None or not isinstance(case_def, dict):
            raise ValueError(case_err or f"{case_path}: expected JSON object")
        cases.append(
            FixtureCase(
                number=entry["number"],
                id=entry["id"],
                title=entry["title"],
                evidence_status=entry["evidence_status"],
                phase0_observed=entry["phase0_observed"],
                case_dir=case_path.parent,
                case_path=case_path,
                definition=case_def,
            )
        )

    negatives: list[NegativeFixtureCase] = []
    for neg in manifest["negative_cases"]:
        neg_path = _resolve_contained_path(base, neg["file"])
        assert neg_path is not None
        negatives.append(
            NegativeFixtureCase(
                id=neg["id"],
                description=neg["description"],
                file_path=neg_path,
                expected_error_code=neg["expected_error_code"],
                expect_source=neg.get("expect_source"),
            )
        )

    return FixtureSuite(
        fixtures_dir=base,
        manifest=manifest,
        cases=tuple(cases),
        negative_cases=tuple(negatives),
    )


def validate_fixture_case(
    case: FixtureCase,
    *,
    validator: ContractValidator | None = None,
    fixtures_dir: Path | str | None = None,
    repo_root: Path | str | None = None,
) -> tuple[str, ...]:
    """Validate one positive fixture case against schemas, Pydantic models, and assertions."""
    v = validator if validator is not None else create_contract_validator()
    base = Path(fixtures_dir) if fixtures_dir is not None else case.case_dir.parents[1]
    root = Path(repo_root) if repo_root is not None else base.parents[1]
    errors: list[str] = []

    case_schema, err = _load_json_strict(base / "fixture-case.schema.json")
    if err is not None:
        return (err,)
    case_schema_validator = compile_draft_2020_12_schema(case_schema)
    for ve in case_schema_validator.iter_errors(case.definition):
        errors.append(f"{case.id}: case.json schema error: {ve.message}")
    if errors:
        return tuple(errors)

    for key in ("number", "id", "title", "evidence_status", "phase0_observed"):
        if case.definition[key] != getattr(case, key):
            errors.append(
                f"{case.id}: manifest mismatch for {key}: "
                f"{case.definition[key]!r} != {getattr(case, key)!r}"
            )

    # Validate each snapshot JSONL file and build entity index per snapshot name.
    records_by_snapshot: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
    raw_bytes_by_snapshot: dict[str, bytes] = {}
    combined_bytes = bytearray()
    total_expected_records = 0

    for spec in case.definition["snapshots"]:
        snap_name = spec["name"]
        snap_path = _resolve_contained_path(case.case_dir, spec["file"])
        if snap_path is None or not snap_path.is_file():
            errors.append(f"{case.id}/{snap_name}: missing or unsafe snapshot file {spec['file']!r}")
            continue

        raw_bytes = snap_path.read_bytes()
        raw_bytes_by_snapshot[snap_name] = raw_bytes
        combined_bytes.extend(raw_bytes)
        total_expected_records += spec["expected_record_count"]

        stream_res = v.validate_stream(raw_bytes, expect_source=spec["source"])
        if not stream_res.ok:
            for cerr in stream_res.errors:
                errors.append(f"{case.id}/{snap_name}: [{cerr.code}] {cerr.message}")
            continue

        if stream_res.record_count != spec["expected_record_count"]:
            errors.append(
                f"{case.id}/{snap_name}: expected {spec['expected_record_count']} records, "
                f"got {stream_res.record_count}"
            )

        if list(stream_res.unresolved_references) != spec["expected_unresolved_references"]:
            errors.append(
                f"{case.id}/{snap_name}: unresolved_references mismatch: "
                f"{list(stream_res.unresolved_references)!r} != {spec['expected_unresolved_references']!r}"
            )

        parsed = parse_json_lines_strict(raw_bytes)
        assert parsed.ok
        counts = {"order": 0, "charge": 0, "refund": 0}
        index: dict[tuple[str, str], dict[str, Any]] = {}
        for item in parsed.records:
            rec = item.record
            counts[rec["kind"]] += 1
            index[(rec["kind"], rec["id"])] = rec

            # Verify strict Pydantic v2 model validation and lossless round-trip.
            try:
                model = SnapshotRecord.model_validate(rec)
                roundtripped = model.to_public_dict()
                if canonical_json(roundtripped) != canonical_json(rec):
                    errors.append(
                        f"{case.id}/{snap_name} line {item.line}: Pydantic round-trip differed"
                    )
            except PydanticValidationError as exc:
                errors.append(
                    f"{case.id}/{snap_name} line {item.line}: "
                    f"Pydantic model validation failed: {format_model_validation_error(exc)}"
                )
            except Exception as exc:
                errors.append(
                    f"{case.id}/{snap_name} line {item.line}: "
                    f"Pydantic model validation failed ({type(exc).__name__})"
                )

        if counts != spec["expected_counts_by_kind"]:
            errors.append(
                f"{case.id}/{snap_name}: counts_by_kind mismatch: "
                f"{counts!r} != {spec['expected_counts_by_kind']!r}"
            )

        byte_ref = spec.get("byte_identical_to")
        if byte_ref is not None:
            ref_path = _resolve_contained_path(root, byte_ref)
            if ref_path is None or not ref_path.is_file():
                errors.append(f"{case.id}/{snap_name}: missing byte_identical_to target {byte_ref!r}")
            elif raw_bytes != ref_path.read_bytes():
                errors.append(
                    f"{case.id}/{snap_name}: {spec['file']} is not byte-identical to {byte_ref}"
                )

        records_by_snapshot[snap_name] = index

    # Multi-source isolation check when a case has multiple snapshots with distinct sources.
    snapshot_sources = [spec["source"] for spec in case.definition["snapshots"]]
    if len(snapshot_sources) > 1 and len(set(snapshot_sources)) == len(snapshot_sources):
        combined_res = v.validate_stream(bytes(combined_bytes))
        if not combined_res.ok:
            for cerr in combined_res.errors:
                errors.append(f"{case.id}/combined: [{cerr.code}] {cerr.message}")
        elif combined_res.record_count != total_expected_records:
            errors.append(
                f"{case.id}/combined: expected {total_expected_records} records, "
                f"got {combined_res.record_count}"
            )

    # Declarative field assertions.
    for assertion in case.definition["assertions"]:
        aid = assertion["id"]
        snap_name = assertion["snapshot"]
        target = assertion["target"]
        snap_index = records_by_snapshot.get(snap_name)
        if snap_index is None:
            errors.append(f"{case.id}/{aid}: unknown snapshot {snap_name!r}")
            continue
        rec = snap_index.get((target["kind"], target["id"]))
        if rec is None:
            errors.append(
                f"{case.id}/{aid}: missing target ({target['kind']!r}, {target['id']!r}) in {snap_name!r}"
            )
            continue
        actual = _resolve_json_pointer(rec, assertion["path"])
        check = assertion["check"]
        if check == "is_null":
            if actual is not None:
                errors.append(f"{case.id}/{aid}: expected null at {assertion['path']}, got {actual!r}")
        elif check == "is_absent":
            if actual is not _MISSING:
                errors.append(f"{case.id}/{aid}: expected absent at {assertion['path']}, got {actual!r}")
        elif check == "is_empty_list":
            if actual != []:
                errors.append(f"{case.id}/{aid}: expected [] at {assertion['path']}, got {actual!r}")
        elif check == "equals":
            if actual is _MISSING or canonical_json(actual) != canonical_json(assertion["expected"]):
                errors.append(
                    f"{case.id}/{aid}: expected {assertion['expected']!r} at {assertion['path']}, "
                    f"got {actual!r}"
                )

    # Optional privacy canary & diagnostic redaction assertions.
    privacy = case.definition.get("privacy_canaries")
    if isinstance(privacy, Mapping):
        canaries = privacy["forbidden_substrings"]
        for snap_name, raw_bytes in raw_bytes_by_snapshot.items():
            raw_text = raw_bytes.decode("utf-8", errors="replace")
            for token in canaries:
                if token in raw_text:
                    errors.append(f"{case.id}/{snap_name}: privacy canary leaked in raw snapshot")
            for rec in records_by_snapshot.get(snap_name, {}).values():
                for text in _iter_decoded_strings(rec):
                    for token in canaries:
                        if token in text:
                            errors.append(
                                f"{case.id}/{snap_name}: privacy canary leaked in decoded snapshot"
                            )

        exercised_strings: list[str] = []
        for check in privacy["diagnostic_redaction_records"]:
            cid = check["id"]
            rec = check["record"]
            exercised_strings.extend(_iter_decoded_strings(rec))
            res = v.validate_record(rec)
            if res.ok:
                errors.append(f"{case.id}/{cid}: expected malformed canary record to fail validation")
                continue
            codes = {e.code for e in res.errors}
            if check["expected_error_code"] not in codes:
                errors.append(
                    f"{case.id}/{cid}: expected error code {check['expected_error_code']!r}, got {codes!r}"
                )
            paths = {
                e.details.get("instance_path") or e.details.get("path")
                for e in res.errors
            }
            if check["expected_instance_path"] not in paths:
                errors.append(
                    f"{case.id}/{cid}: expected instance_path {check['expected_instance_path']!r}, got {paths!r}"
                )
            for cerr in res.errors:
                surfaces = [cerr.message, *list(_iter_decoded_strings(cerr.details))]
                for token in canaries:
                    if any(token in s for s in surfaces):
                        errors.append(f"{case.id}/{cid}: privacy canary leaked into validator diagnostics")

        for token in canaries:
            if not any(token in s for s in exercised_strings):
                errors.append(f"{case.id}: privacy canary not exercised by diagnostic redaction checks")

    return tuple(errors)


def validate_negative_case(
    neg: NegativeFixtureCase,
    *,
    validator: ContractValidator | None = None,
) -> tuple[str, ...]:
    """Validate that one negative fixture vector fails with its declared contract error code."""
    v = validator if validator is not None else create_contract_validator()
    raw_bytes = neg.file_path.read_bytes()
    res = v.validate_stream(raw_bytes, expect_source=neg.expect_source)
    if res.ok:
        return (f"negative/{neg.id}: expected failure [{neg.expected_error_code}], but passed",)
    codes = [e.code for e in res.errors]
    if neg.expected_error_code not in codes:
        return (
            f"negative/{neg.id}: expected error code {neg.expected_error_code!r}, got {codes!r}",
        )
    return ()


def validate_fixture_suite(
    fixtures_dir: Path | str | None = None,
    *,
    validator: ContractValidator | None = None,
    repo_root: Path | str | None = None,
) -> tuple[str, ...]:
    """Validate the manifest, every positive snapshot case, and every negative vector."""
    base = Path(fixtures_dir) if fixtures_dir is not None else default_fixtures_dir()
    manifest_errors = validate_fixture_manifest(base)
    if manifest_errors:
        return manifest_errors

    v = validator if validator is not None else create_contract_validator()
    suite = load_fixture_suite(base)
    errors: list[str] = []
    for case in suite.cases:
        errors.extend(
            validate_fixture_case(case, validator=v, fixtures_dir=base, repo_root=repo_root)
        )
    for neg in suite.negative_cases:
        errors.extend(validate_negative_case(neg, validator=v))
    return tuple(errors)
