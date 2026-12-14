"""Reusable offline loader and validator for the v1 lifecycle fixture suite."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from decimal import MAX_EMAX, MAX_PREC, MIN_EMIN, Context, Decimal, InvalidOperation
import json
from pathlib import Path
import re
from typing import Any

from amazon_orders.contract import (
    ContractError,
    ContractValidator,
    canonical_json,
    compile_draft_2020_12_schema,
    create_contract_validator,
    parse_json_lines_strict,
    parse_json_strict,
)

EXPECTED_CASE_COUNT = 15
_REPO_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_FIXTURES_DIR = _REPO_ROOT / "fixtures" / "v1"
_RFC6901_ARRAY_INDEX_RE = re.compile(r"\A(?:0|[1-9][0-9]*)\Z", re.ASCII)
_RFC6901_BAD_ESCAPE_RE = re.compile(r"~(?![01])")
_MAGNITUDE_RE = re.compile(r"\A(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\Z", re.ASCII)
_LINK_SECTION_TARGET_FIELD: dict[str, str] = {
    "orders": "order_id",
    "lines": "line_id",
    "delivery_groups": "delivery_group_id",
    "charges": "charge_id",
}


def _parse_exact_magnitude(raw: str) -> Decimal | None:
    """Parse a non-negative contract decimal string into an exact Decimal (handles >4300 digits safely)."""
    if not isinstance(raw, str) or not _MAGNITUDE_RE.fullmatch(raw):
        return None
    try:
        return Decimal(raw)
    except InvalidOperation:
        return None


def _exact_decimal_context(values: list[str]) -> Context:
    """Create an isolated Decimal context sized to hold exact sums/differences without rounding."""
    max_len = max((len(s) for s in values), default=1)
    # Sum of up to N operands of length L needs at most L + 32 digits; clamp safely to MAX_PREC.
    prec = min(max(64, max_len * 2 + 32), MAX_PREC)
    return Context(prec=prec, Emax=MAX_EMAX, Emin=MIN_EMIN)


def _as_exact_int(val: Any) -> int | None:
    """Convert Python int (non-bool) or integral Decimal from strict JSON parsing to int."""
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, Decimal) and val.is_finite() and val == val.to_integral_value():
        return int(val)
    return None


def _typed_json_key(val: Any) -> tuple[str, str]:
    """Return a type-preserving key distinguishing JSON strings, integers, floats/decimals, and booleans."""
    if isinstance(val, bool):
        return ("bool", "true" if val else "false")
    if isinstance(val, str):
        return ("str", val)
    if isinstance(val, int):
        return ("int", str(val))
    if isinstance(val, (float, Decimal)):
        return ("float", canonical_json(val))
    return (type(val).__name__, canonical_json(val))


def _canary_matches_text(token: str, text: str) -> bool:
    """Check whether a privacy canary appears in text (case-insensitive, plus space/hyphen-stripped PAN match)."""
    if token in text or token.lower() in text.lower():
        return True
    if token.isdigit() and len(token) >= 12:
        compact = re.sub(r"[\s-]+", "", text)
        if token in compact:
            return True
    return False


def _redact_errors_for_case(errors: list[str], definition: Mapping[str, Any]) -> tuple[str, ...]:
    """Ensure no diagnostic returned for a privacy-canary case echoes any forbidden canary substring."""
    canaries = definition.get("privacy_canaries")
    if not isinstance(canaries, Mapping):
        return tuple(errors)
    forbidden = canaries.get("forbidden_substrings")
    if not isinstance(forbidden, list):
        return tuple(errors)
    indexed_tokens = [
        (idx, tok)
        for idx, tok in enumerate(forbidden)
        if isinstance(tok, str) and tok
    ]
    # Redact longest tokens first so compound tokens (e.g. session-token=...) are scrubbed cleanly.
    indexed_tokens.sort(key=lambda item: len(item[1]), reverse=True)
    redacted: list[str] = []
    for msg in errors:
        clean = msg
        for idx, tok in indexed_tokens:
            placeholder = f"[REDACTED_CANARY_#{idx}]"
            variants = {tok, json.dumps(tok, ensure_ascii=False)[1:-1]}
            for variant in variants:
                if variant and variant.lower() in clean.lower():
                    clean = re.sub(re.escape(variant), placeholder, clean, flags=re.IGNORECASE)
            if tok.isdigit() and len(tok) >= 12:
                pan_pattern = r"[\s-]*".join(re.escape(ch) for ch in tok)
                clean = re.sub(pan_pattern, placeholder, clean)
        redacted.append(clean)
    return tuple(redacted)


def default_fixtures_dir() -> Path:
    """Return the default repository path to the language-neutral v1 fixtures.

    Resolves from a source checkout or editable install; callers using a wheel
    install should pass `fixtures_dir` explicitly.
    """
    return _DEFAULT_FIXTURES_DIR


def _compile_json_schema(path: Path) -> Any:
    schema = json.loads(path.read_text(encoding="utf-8"))
    return compile_draft_2020_12_schema(schema)


def _validate_pointer_tokens(pointer: str) -> list[str]:
    """Validate RFC 6901 syntax up front across all tokens and return unescaped tokens."""
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        raise ValueError(f"Invalid JSON pointer {pointer!r}: must start with '/'")
    raw_tokens = pointer[1:].split("/")
    tokens: list[str] = []
    for raw_token in raw_tokens:
        if _RFC6901_BAD_ESCAPE_RE.search(raw_token):
            raise ValueError(
                f"Invalid RFC 6901 escape in pointer {pointer!r} token {raw_token!r}"
            )
        tokens.append(raw_token.replace("~1", "/").replace("~0", "~"))
    return tokens


def _resolve_pointer(doc: Any, pointer: str) -> tuple[bool, Any]:
    """Resolve an RFC 6901 JSON Pointer; returns (exists, value) or raises ValueError on invalid syntax."""
    tokens = _validate_pointer_tokens(pointer)
    cur = doc
    for token in tokens:
        if isinstance(cur, Mapping):
            if token not in cur:
                return False, None
            cur = cur[token]
        elif isinstance(cur, list):
            if not _RFC6901_ARRAY_INDEX_RE.fullmatch(token):
                raise ValueError(
                    f"Invalid RFC 6901 array index {token!r} in pointer {pointer!r}"
                )
            idx = int(token)
            if idx >= len(cur):
                return False, None
            cur = cur[idx]
        else:
            return False, None
    return True, cur


def _resolve_pointer_parent(doc: Any, pointer: str) -> tuple[bool, Any, str]:
    """Validate full RFC 6901 pointer and resolve its parent container plus final unescaped token."""
    tokens = _validate_pointer_tokens(pointer)
    if not tokens:
        return True, None, ""
    cur = doc
    for token in tokens[:-1]:
        if isinstance(cur, Mapping):
            if token not in cur:
                return False, None, tokens[-1]
            cur = cur[token]
        elif isinstance(cur, list):
            if not _RFC6901_ARRAY_INDEX_RE.fullmatch(token):
                raise ValueError(
                    f"Invalid RFC 6901 array index {token!r} in pointer {pointer!r}"
                )
            idx = int(token)
            if idx >= len(cur):
                return False, None, tokens[-1]
            cur = cur[idx]
        else:
            return False, None, tokens[-1]
    return True, cur, tokens[-1]


def _reverse_keys(value: Any) -> Any:
    """Return a deep copy with every mapping's key insertion order reversed."""
    if isinstance(value, Mapping):
        return {k: _reverse_keys(v) for k, v in reversed(list(value.items()))}
    if isinstance(value, list):
        return [_reverse_keys(item) for item in value]
    return value


def _iter_decoded_strings(value: Any) -> Iterator[str]:
    """Yield decoded string keys, string values, and exact numeric text recursively from parsed JSON."""
    stack: list[Any] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            yield node
        elif isinstance(node, bool) or node is None:
            continue
        elif isinstance(node, int):
            yield str(node)
        elif isinstance(node, Decimal):
            tup = node.as_tuple()
            plain = str(node)
            if (
                isinstance(tup.exponent, int)
                and abs(tup.exponent) <= 100
                and len(tup.digits) + abs(tup.exponent) <= 200
            ):
                fixed = format(node, "f")
                yield fixed
                if plain != fixed:
                    yield plain
            else:
                yield plain
        elif isinstance(node, float):
            yield repr(node)
        elif isinstance(node, Mapping):
            for k, v in node.items():
                if isinstance(k, str):
                    yield k
                stack.append(v)
        elif isinstance(node, list):
            stack.extend(node)


def _extract_linked_order_ids(links: Mapping[str, Any]) -> set[str]:
    """Return every order_id referenced across orders, lines, and delivery_groups links."""
    out: set[str] = set()
    for section in ("orders", "lines", "delivery_groups"):
        entries = links.get(section)
        if isinstance(entries, list):
            for lnk in entries:
                if isinstance(lnk, Mapping) and isinstance(lnk.get("order_id"), str):
                    out.add(lnk["order_id"])
    return out


def _extract_linked_charge_ids(links: Mapping[str, Any]) -> set[str]:
    """Return every charge_id referenced in links.charges (refund records)."""
    out: set[str] = set()
    entries = links.get("charges")
    if isinstance(entries, list):
        for lnk in entries:
            if isinstance(lnk, Mapping) and isinstance(lnk.get("charge_id"), str):
                out.add(lnk["charge_id"])
    return out


def _derive_link_reconsideration(
    records: list[dict[str, Any]],
    active_map: Mapping[tuple[str, str], dict[str, Any]],
) -> tuple[set[str], set[str], set[str]]:
    """Return (reconsidered_order_ids, reconsidered_charge_ids, invalidated_order_ids) across link replacements.

    Per docs/contract-v1.md, when an entity replaces its links on a higher revision
    (changing linked order targets, states, share amounts, charge/line/delivery-group links,
    or retracting/restoring), prior associations are invalidated and consumers must reconsider
    both old and new targets.
    """
    per_entity_revs: dict[tuple[str, str], list[tuple[str | None, set[str], set[str]]]] = {}
    for rec in records:
        if rec["kind"] not in ("charge", "refund"):
            continue
        key = (rec["kind"], rec["id"])
        if rec.get("retracted") is True:
            per_entity_revs.setdefault(key, []).append((None, set(), set()))
        else:
            links = rec["data"]["links"]
            per_entity_revs.setdefault(key, []).append(
                (
                    canonical_json(links),
                    _extract_linked_order_ids(links),
                    _extract_linked_charge_ids(links),
                )
            )

    reconsidered_orders: set[str] = set()
    reconsidered_charges: set[str] = set()
    invalidated_orders: set[str] = set()
    for entity_key, rev_entries in per_entity_revs.items():
        if len(rev_entries) < 2:
            continue
        replaced = False
        all_seen_orders: set[str] = set()
        for idx, (curr_canon, curr_orders, curr_charges) in enumerate(rev_entries):
            all_seen_orders.update(curr_orders)
            if idx > 0:
                prev_canon, prev_orders, prev_charges = rev_entries[idx - 1]
                if curr_canon != prev_canon:
                    replaced = True
                    reconsidered_orders.update(prev_orders)
                    reconsidered_orders.update(curr_orders)
                    reconsidered_charges.update(prev_charges)
                    reconsidered_charges.update(curr_charges)
        if not replaced:
            continue
        final_rec = active_map.get(entity_key)
        if final_rec is None:
            invalidated_orders.update(all_seen_orders)
        else:
            final_linked = _extract_linked_order_ids(final_rec["data"]["links"])
            invalidated_orders.update(all_seen_orders - final_linked)

    return reconsidered_orders, reconsidered_charges, invalidated_orders


def _matches_expected_error(
    errors: tuple[ContractError, ...],
    expected_code: str,
    expected_instance_path: str | None = None,
) -> bool:
    for err in errors:
        if err.code != expected_code:
            continue
        if expected_instance_path is None:
            return True
        if err.details.get("instance_path") == expected_instance_path:
            return True
    return False


@dataclass(frozen=True)
class FixtureCase:
    """Loaded language-neutral fixture case."""

    number: int
    id: str
    title: str
    evidence_status: str
    phase0_observed: bool
    table_group: str
    case_dir: Path
    manifest_entry: dict[str, Any]
    definition: dict[str, Any]
    expected_snapshots: dict[str, Any] | None
    load_errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class FixtureSuite:
    """Loaded v1 offline fixture suite."""

    fixtures_dir: Path
    manifest: dict[str, Any]
    cases: tuple[FixtureCase, ...]

    def get_case(self, case_id: str) -> FixtureCase:
        for case in self.cases:
            if case.id == case_id:
                return case
        raise KeyError(f"Unknown fixture case {case_id!r}")


def _read_utf8_text(path: Path) -> tuple[str | None, str | None]:
    """Read a UTF-8 text file strictly, returning (text, None) or (None, error_message)."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return None, f"Failed to read {path}: {exc}"
    try:
        return raw.decode("utf-8", errors="strict"), None
    except UnicodeDecodeError as exc:
        return None, f"Invalid UTF-8 in {path}: {exc}"


def load_fixture_suite(fixtures_dir: Path | str | None = None) -> FixtureSuite:
    """Load manifest.json and all fixture cases from disk without network access.

    Defer case-level UTF-8/schema/key failures to `FixtureCase.load_errors` / `validate_fixture_case`
    so `validate_fixture_suite` returns error tuples instead of crashing with KeyError or UnicodeDecodeError.
    """
    base_dir = Path(fixtures_dir).resolve() if fixtures_dir is not None else default_fixtures_dir()
    manifest_text, manifest_err = _read_utf8_text(base_dir / "manifest.json")
    if manifest_text is None:
        raise ValueError(f"Invalid manifest.json: {manifest_err}")
    manifest_parsed = parse_json_strict(manifest_text)
    if not manifest_parsed.ok or not isinstance(manifest_parsed.value, dict):
        raise ValueError(f"Invalid manifest.json: {manifest_parsed.error}")
    manifest = manifest_parsed.value

    loaded: list[FixtureCase] = []
    for entry in manifest.get("cases", []):
        case_path = base_dir / entry["path"]
        case_dir = case_path.parent
        case_load_errors: list[str] = []

        case_text, case_utf8_err = _read_utf8_text(case_path)
        if case_text is None:
            case_load_errors.append(case_utf8_err or f"Failed to read {case_path}")
            definition: dict[str, Any] = {}
        else:
            case_parsed = parse_json_strict(case_text)
            if not case_parsed.ok or not isinstance(case_parsed.value, dict):
                err_code = case_parsed.error.code if case_parsed.error is not None else "invalid_root"
                case_load_errors.append(f"Invalid case file {case_path}: [{err_code}]")
                definition = {}
            else:
                definition = case_parsed.value

        expected_snapshots: dict[str, Any] | None = None
        snap_file = definition.get("expected_snapshots_file")
        if isinstance(snap_file, str) and snap_file:
            snap_path = case_dir / snap_file
            if not snap_path.is_file():
                case_load_errors.append(f"Missing expected snapshots file {snap_path}")
            else:
                snap_text, snap_utf8_err = _read_utf8_text(snap_path)
                if snap_text is None:
                    case_load_errors.append(snap_utf8_err or f"Failed to read {snap_path}")
                else:
                    snap_parsed = parse_json_strict(snap_text)
                    if not snap_parsed.ok or not isinstance(snap_parsed.value, dict):
                        err_code = snap_parsed.error.code if snap_parsed.error is not None else "invalid_root"
                        case_load_errors.append(f"Invalid snapshots file {snap_path}: [{err_code}]")
                    else:
                        expected_snapshots = snap_parsed.value

        loaded.append(
            FixtureCase(
                number=_as_exact_int(definition.get("number")) or _as_exact_int(entry.get("number")) or 0,
                id=definition.get("id", entry.get("id", case_dir.name)),
                title=definition.get("title", entry.get("title", "")),
                evidence_status=definition.get("evidence_status", entry.get("evidence_status", "")),
                phase0_observed=bool(definition.get("phase0_observed", entry.get("phase0_observed", False))),
                table_group=definition.get("table_group", entry.get("table_group", "")),
                case_dir=case_dir,
                manifest_entry=entry,
                definition=definition,
                expected_snapshots=expected_snapshots,
                load_errors=tuple(case_load_errors),
            )
        )

    return FixtureSuite(fixtures_dir=base_dir, manifest=manifest, cases=tuple(loaded))


def validate_fixture_manifest(fixtures_dir: Path | str | None = None) -> tuple[str, ...]:
    """Validate manifest.json schema, sequential numbering, uniqueness, and directory completeness."""
    base_dir = Path(fixtures_dir).resolve() if fixtures_dir is not None else default_fixtures_dir()
    errors: list[str] = []

    manifest_schema = _compile_json_schema(base_dir / "suite-manifest.schema.json")
    manifest_text, manifest_err = _read_utf8_text(base_dir / "manifest.json")
    if manifest_text is None:
        return (manifest_err or "manifest.json read failed",)
    parsed = parse_json_strict(manifest_text)
    if not parsed.ok or not isinstance(parsed.value, dict):
        return (f"manifest.json parse failed: {parsed.error}",)

    manifest = parsed.value
    for err in manifest_schema.iter_errors(manifest):
        errors.append(f"manifest.json schema error at {list(err.absolute_path)}: {err.message}")
    if errors:
        return tuple(errors)

    cases = manifest["cases"]
    if len(cases) != EXPECTED_CASE_COUNT:
        errors.append(f"Expected {EXPECTED_CASE_COUNT} fixture cases; found {len(cases)}")

    seen_ids: set[str] = set()
    listed_dirs: set[str] = set()
    for idx, entry in enumerate(cases, start=1):
        if entry["number"] != idx:
            errors.append(f"Case {entry['id']} has number {entry['number']}; expected {idx}")
        if entry["id"] in seen_ids:
            errors.append(f"Duplicate fixture case id {entry['id']!r}")
        seen_ids.add(entry["id"])
        expected_path = f"cases/{entry['id']}/case.json"
        if entry["path"] != expected_path:
            errors.append(f"Case {entry['id']} path {entry['path']!r} != {expected_path!r}")
        case_file = base_dir / entry["path"]
        if not case_file.is_file():
            errors.append(f"Missing case file {case_file}")
        listed_dirs.add(entry["id"])

    cases_dir = base_dir / "cases"
    if cases_dir.is_dir():
        disk_dirs = {p.name for p in cases_dir.iterdir() if p.is_dir()}
        extra = sorted(disk_dirs - listed_dirs)
        if extra:
            errors.append(f"Unlisted fixture case directories on disk: {extra}")

    return tuple(errors)


def _snapshot_state_from_records(
    records: list[dict[str, Any]],
) -> tuple[dict[tuple[str, str], dict[str, Any]], dict[tuple[str, str], dict[str, Any]]]:
    """Reconstruct active and retracted entity maps from an ordered list of applied records."""
    active: dict[tuple[str, str], dict[str, Any]] = {}
    retracted: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in records:
        key = (rec["kind"], rec["id"])
        if rec.get("retracted") is True:
            active.pop(key, None)
            retracted[key] = {
                "kind": rec["kind"],
                "id": rec["id"],
                "rev": rec["rev"],
                "seq": rec["seq"],
            }
        else:
            retracted.pop(key, None)
            active[key] = rec
    return active, retracted


def _evaluate_assertion(
    assertion: Mapping[str, Any],
    *,
    active_by_stream: Mapping[str, dict[tuple[str, str], dict[str, Any]]],
    retracted_by_stream: Mapping[str, dict[tuple[str, str], dict[str, Any]]],
    case: FixtureCase,
    stream_texts: Mapping[str, tuple[str, str]],
    parsed_records_by_stream: Mapping[str, list[dict[str, Any]]],
    stream_info_by_stream: Mapping[str, dict[str, Any]],
) -> list[str]:
    """Evaluate one declarative assertion against active/retracted stream state."""
    errors: list[str] = []
    aid = assertion["id"]
    check = assertion["check"]
    stream_name = assertion["stream"]

    if stream_name not in active_by_stream:
        return [f"Assertion {aid}: unknown stream {stream_name!r}"]

    active = active_by_stream[stream_name]
    retracted = retracted_by_stream[stream_name]

    if check in ("field_is_null", "field_equals", "field_absent"):
        target = assertion.get("target")
        path = assertion.get("path")
        if not isinstance(target, Mapping) or not isinstance(path, str):
            return [f"Assertion {aid} ({check}): missing target or path"]
        if check == "field_equals" and "expected" not in assertion:
            return [f"Assertion {aid} (field_equals): missing 'expected' operand"]
        key = (target["kind"], target["id"])
        rec = active.get(key)
        if rec is None:
            return [f"Assertion {aid}: target entity {key} is not active in stream {stream_name!r}"]
        try:
            exists, val = _resolve_pointer(rec, path)
        except ValueError as exc:
            return [f"Assertion {aid}: {exc}"]
        if check == "field_is_null":
            if not exists or val is not None:
                errors.append(
                    f"Assertion {aid}: expected {key} {path} to be null; got exists={exists}, value={val!r}"
                )
        elif check == "field_absent":
            try:
                parent_exists, parent_val, leaf_token = _resolve_pointer_parent(rec, path)
            except ValueError as exc:
                return [f"Assertion {aid}: {exc}"]
            if path == "" or not parent_exists or not isinstance(parent_val, Mapping):
                errors.append(
                    f"Assertion {aid} (field_absent): parent container for {key} {path} does not exist or is not an object"
                )
            elif leaf_token in parent_val:
                errors.append(
                    f"Assertion {aid}: expected {key} {path} to be absent; got {parent_val[leaf_token]!r}"
                )
        elif check == "field_equals":
            expected = assertion["expected"]
            if not exists or canonical_json(val) != canonical_json(expected):
                errors.append(
                    f"Assertion {aid}: expected {key} {path} == {expected!r}; got exists={exists}, value={val!r}"
                )
        return errors

    if check == "entity_count":
        kind = assertion.get("kind")
        exp_active = _as_exact_int(assertion.get("expected_active"))
        if not isinstance(kind, str) or exp_active is None:
            return [f"Assertion {aid} (entity_count): missing kind or expected_active"]
        exp_retracted = _as_exact_int(assertion.get("expected_retracted", 0))
        if exp_retracted is None:
            return [f"Assertion {aid} (entity_count): invalid expected_retracted"]
        act_count = sum(1 for k, _ in active if k == kind)
        ret_count = sum(1 for k, _ in retracted if k == kind)
        if act_count != exp_active or ret_count != exp_retracted:
            errors.append(
                f"Assertion {aid}: stream {stream_name!r} kind {kind!r} expected "
                f"active={exp_active}, retracted={exp_retracted}; got active={act_count}, retracted={ret_count}"
            )
        return errors

    if check in ("no_link_to", "no_confirmed_link_to", "link_count"):
        target = assertion.get("target")
        section = assertion.get("link_section")
        if not isinstance(target, Mapping) or not isinstance(section, str):
            return [f"Assertion {aid} ({check}): missing target or link_section"]
        key = (target["kind"], target["id"])
        rec = active.get(key)
        if rec is None:
            return [f"Assertion {aid}: target entity {key} is not active in stream {stream_name!r}"]
        if section not in _LINK_SECTION_TARGET_FIELD:
            return [f"Assertion {aid} ({check}): unsupported link_section {section!r}"]
        if section == "charges" and target["kind"] != "refund":
            return [f"Assertion {aid} ({check}): link_section 'charges' requires target kind 'refund', got {target['kind']!r}"]
        links_obj = rec.get("data", {}).get("links")
        if not isinstance(links_obj, Mapping):
            return [
                f"Assertion {aid} ({check}): target entity {key} does not carry a links object"
            ]
        links = links_obj.get(section)
        if not isinstance(links, list):
            return [
                f"Assertion {aid} ({check}): {key} links.{section} must be a list "
                f"(got {type(links).__name__}; use field_is_null for unknown sections)"
            ]
        if check in ("no_link_to", "no_confirmed_link_to"):
            target_field = assertion.get("target_field")
            target_value = assertion.get("target_value")
            if not isinstance(target_field, str) or not isinstance(target_value, str):
                return [f"Assertion {aid} ({check}): missing target_field or target_value"]
            expected_field = _LINK_SECTION_TARGET_FIELD[section]
            if target_field != expected_field:
                return [
                    f"Assertion {aid} ({check}): link_section {section!r} requires target_field "
                    f"{expected_field!r}; got {target_field!r}"
                ]
            for lnk in links:
                if lnk.get(target_field) == target_value:
                    if check == "no_link_to" or lnk.get("state") == "confirmed":
                        errors.append(
                            f"Assertion {aid}: {key} unexpectedly links to {target_field}={target_value!r} "
                            f"(state={lnk.get('state')!r})"
                        )
        elif check == "link_count":
            state_filter = assertion.get("state", "any")
            exp_count = _as_exact_int(assertion.get("expected_count"))
            if exp_count is None:
                return [f"Assertion {aid} (link_count): missing expected_count"]
            if state_filter == "any":
                matched = len(links)
            else:
                matched = sum(1 for lnk in links if lnk.get("state") == state_filter)
            if matched != exp_count:
                errors.append(
                    f"Assertion {aid}: {key} links.{section} (state={state_filter}) expected {exp_count}; got {matched}"
                )
        return errors

    if check == "no_double_deduction":
        order_id = assertion["order_id"]
        order_rec = active.get(("order", order_id))
        if order_rec is None:
            return [f"Assertion {aid}: order {order_id!r} not active in stream {stream_name!r}"]
        data = order_rec["data"]
        totals = data.get("totals") or []
        planned = data.get("planned_tenders") or []
        planned_by_id = {pt["id"]: pt for pt in planned}

        gross_tot = next((t for t in totals if t["label"] == assertion["gross_total_label"]), None)
        rem_tot = next((t for t in totals if t["label"] == assertion["remaining_due_label"]), None)
        if gross_tot is None or rem_tot is None:
            return [f"Assertion {aid}: missing expected total labels on order {order_id!r}"]
        if gross_tot["basis"] != "before_tenders":
            errors.append(
                f"Assertion {aid}: gross total basis expected 'before_tenders'; got {gross_tot['basis']!r}"
            )
        if rem_tot["basis"] != "remaining_due":
            errors.append(
                f"Assertion {aid}: remaining total basis expected 'remaining_due'; got {rem_tot['basis']!r}"
            )

        gross_val = _parse_exact_magnitude(gross_tot["value"]["amount"])
        rem_val = _parse_exact_magnitude(rem_tot["value"]["amount"])
        if gross_val is None or rem_val is None:
            return [f"Assertion {aid}: non-numeric monetary amount on order {order_id!r}"]
        gross_ccy = gross_tot["value"]["currency"]
        if rem_tot["value"]["currency"] != gross_ccy:
            errors.append(
                f"Assertion {aid}: remaining_due currency {rem_tot['value']['currency']!r} != gross currency {gross_ccy!r}"
            )
        applied_ids = rem_tot.get("applied_tender_ids")
        expected_applied_ids = assertion["expected_applied_tender_ids"]
        if not isinstance(applied_ids, list) or len(applied_ids) != len(set(applied_ids)):
            errors.append(
                f"Assertion {aid}: applied_tender_ids must be a list of unique tender IDs; got {applied_ids!r}"
            )
        else:
            if applied_ids != expected_applied_ids:
                errors.append(
                    f"Assertion {aid}: applied_tender_ids {applied_ids!r} != expected {expected_applied_ids!r}"
                )
            expected_amounts = assertion.get("expected_applied_tender_amounts")
            if expected_amounts is not None and set(expected_amounts.keys()) != set(expected_applied_ids):
                errors.append(
                    f"Assertion {aid}: expected_applied_tender_amounts keys {sorted(expected_amounts.keys())} "
                    f"!= expected_applied_tender_ids {sorted(expected_applied_ids)}"
                )
            raw_amounts = [
                gross_tot["value"]["amount"],
                rem_tot["value"]["amount"],
                assertion["expected_gross"],
                assertion["expected_applied_tenders_sum"],
                assertion["expected_remaining_due"],
            ]
            for tid in applied_ids:
                pt = planned_by_id.get(tid)
                if pt is not None and isinstance(pt.get("amount"), Mapping):
                    amt_s = pt["amount"].get("amount")
                    if isinstance(amt_s, str):
                        raw_amounts.append(amt_s)
            if isinstance(expected_amounts, Mapping):
                for amt_s in expected_amounts.values():
                    if isinstance(amt_s, str):
                        raw_amounts.append(amt_s)
            dec_ctx = _exact_decimal_context(raw_amounts)

            applied_sum = Decimal("0")
            for tid in applied_ids:
                pt = planned_by_id.get(tid)
                if pt is None or pt.get("amount") is None:
                    errors.append(
                        f"Assertion {aid}: applied tender {tid!r} missing or has null amount"
                    )
                else:
                    if pt["amount"]["currency"] != gross_ccy:
                        errors.append(
                            f"Assertion {aid}: applied tender {tid!r} currency "
                            f"{pt['amount']['currency']!r} != gross currency {gross_ccy!r}"
                        )
                    pt_amt = _parse_exact_magnitude(pt["amount"]["amount"])
                    if pt_amt is None:
                        errors.append(
                            f"Assertion {aid}: applied tender {tid!r} has invalid amount {pt['amount']['amount']!r}"
                        )
                        continue
                    if expected_amounts is not None and tid in expected_amounts:
                        exp_tid_amt = _parse_exact_magnitude(expected_amounts[tid])
                        if exp_tid_amt is None:
                            errors.append(
                                f"Assertion {aid}: invalid expected_applied_tender_amounts[{tid!r}]={expected_amounts[tid]!r}"
                            )
                        elif pt_amt != exp_tid_amt:
                            errors.append(
                                f"Assertion {aid}: applied tender {tid!r} amount {pt['amount']['amount']} != expected {expected_amounts[tid]}"
                            )
                    applied_sum = dec_ctx.add(applied_sum, pt_amt)
            exp_gross = _parse_exact_magnitude(assertion["expected_gross"])
            exp_applied = _parse_exact_magnitude(assertion["expected_applied_tenders_sum"])
            exp_rem = _parse_exact_magnitude(assertion["expected_remaining_due"])
            if exp_gross is None or exp_applied is None or exp_rem is None:
                errors.append(
                    f"Assertion {aid}: malformed expected monetary operand "
                    f"(gross={assertion['expected_gross']!r}, applied={assertion['expected_applied_tenders_sum']!r}, "
                    f"remaining={assertion['expected_remaining_due']!r})"
                )
            else:
                if gross_val != exp_gross:
                    errors.append(f"Assertion {aid}: gross {gross_tot['value']['amount']} != expected {assertion['expected_gross']}")
                if applied_sum != exp_applied:
                    errors.append(f"Assertion {aid}: applied sum {applied_sum} != expected {assertion['expected_applied_tenders_sum']}")
                if rem_val != exp_rem:
                    errors.append(f"Assertion {aid}: remaining_due {rem_tot['value']['amount']} != expected {assertion['expected_remaining_due']}")
                if dec_ctx.subtract(gross_val, applied_sum) != rem_val:
                    errors.append(
                        f"Assertion {aid}: double-deduction / arithmetic mismatch: "
                        f"{gross_tot['value']['amount']} - {applied_sum} != {rem_tot['value']['amount']}"
                    )

        if "expected_charge_count_for_order" in assertion:
            linked_charges = 0
            for (kind, _cid), rec in active.items():
                if kind != "charge":
                    continue
                if order_id in _extract_linked_order_ids(rec["data"]["links"]):
                    linked_charges += 1
            if linked_charges != assertion["expected_charge_count_for_order"]:
                errors.append(
                    f"Assertion {aid}: expected {assertion['expected_charge_count_for_order']} linked charges "
                    f"for order {order_id!r}; got {linked_charges}"
                )
        return errors

    if check == "no_forbidden_substrings":
        canaries = case.definition.get("privacy_canaries")
        if not isinstance(canaries, Mapping):
            return [f"Assertion {aid}: case lacks privacy_canaries section"]
        forbidden = canaries["forbidden_substrings"]
        forbidden_set = set(forbidden)
        # Verify raw samples actually contain every declared canary (prevents vacuous test).
        raw_blob = "\n".join(s["raw_text"] for s in canaries["raw_capture_samples"])
        for idx, token in enumerate(forbidden):
            if token not in raw_blob:
                errors.append(
                    f"Assertion {aid}: privacy canary #{idx} is missing from raw_capture_samples (vacuous check)"
                )
        for sample in canaries["raw_capture_samples"]:
            sid = sample["sample_id"]
            for tok in sample["contains_canaries"]:
                if tok not in forbidden_set:
                    errors.append(
                        f"Assertion {aid}: raw_capture_samples[{sid!r}] lists an undeclared canary token"
                    )
                elif tok not in sample["raw_text"]:
                    errors.append(
                        f"Assertion {aid}: raw_capture_samples[{sid!r}] declares a canary missing from its raw_text"
                    )

        # Scan BOTH decoded JSON keys/string/numeric scalars (catches \", \uXXXX, JSON ints/Decimals,
        # case-folded text, and spaced/hyphenated PANs) AND raw wire text for streams and stream-info.
        # Never echo raw canary values in diagnostics.
        decoded_surfaces: list[tuple[str, Any]] = [
            ("observations", case.definition["observations"]),
            ("expected_snapshots", case.expected_snapshots),
        ]
        for s_name, recs in parsed_records_by_stream.items():
            decoded_surfaces.append((f"stream:{s_name}", recs))
        for s_name, info_obj in stream_info_by_stream.items():
            decoded_surfaces.append((f"stream_info:{s_name}", info_obj))

        for surface_name, obj in decoded_surfaces:
            leaked_indices: set[int] = set()
            for decoded_str in _iter_decoded_strings(obj):
                for idx, token in enumerate(forbidden):
                    if idx not in leaked_indices and _canary_matches_text(token, decoded_str):
                        leaked_indices.add(idx)
                        errors.append(
                            f"Assertion {aid}: privacy canary #{idx} leaked into {surface_name}"
                        )

        for s_name, (jsonl_text, info_text) in stream_texts.items():
            for surface_name, text in ((f"stream_raw:{s_name}", jsonl_text), (f"stream_info_raw:{s_name}", info_text)):
                for idx, token in enumerate(forbidden):
                    if _canary_matches_text(token, text):
                        errors.append(
                            f"Assertion {aid}: privacy canary #{idx} leaked into {surface_name}"
                        )
        return errors

    return [f"Assertion {aid}: unsupported check {check!r}"]


def validate_fixture_case(
    case: FixtureCase,
    *,
    validator: ContractValidator | None = None,
    repo_root: Path | None = None,
) -> tuple[str, ...]:
    """Validate one fixture case end-to-end offline (schema, framing, semantics, snapshots, replay, assertions)."""
    contract = validator or create_contract_validator()
    resolved_case_dir = case.case_dir.resolve()
    fixtures_dir = resolved_case_dir.parents[1]
    if repo_root is not None:
        root = Path(repo_root).resolve()
    elif len(fixtures_dir.parents) >= 2 and (fixtures_dir.parents[1] / "examples").is_dir():
        root = fixtures_dir.parents[1]
    else:
        root = _REPO_ROOT
    errors: list[str] = list(case.load_errors)

    # 1. Validate case.json against fixture-case.schema.json with ECMA + RFC 3339 format assertions.
    case_schema = _compile_json_schema(fixtures_dir / "fixture-case.schema.json")
    for err in case_schema.iter_errors(case.definition):
        errors.append(f"{case.id}: case.json schema error at {list(err.absolute_path)}: {err.message}")
    if errors:
        return _redact_errors_for_case(errors, case.definition)

    # 2. Check manifest metadata consistency.
    for field_name in ("number", "id", "title", "evidence_status", "phase0_observed", "table_group"):
        if case.definition[field_name] != case.manifest_entry[field_name]:
            errors.append(
                f"{case.id}: manifest mismatch for {field_name!r}: "
                f"case={case.definition[field_name]!r}, manifest={case.manifest_entry[field_name]!r}"
            )

    stream_specs: dict[str, dict[str, Any]] = {}
    for spec in case.definition["streams"]:
        s_name = spec["name"]
        if s_name in stream_specs:
            errors.append(f"{case.id}: duplicate stream name {s_name!r}")
        stream_specs[s_name] = spec
    if errors:
        return _redact_errors_for_case(errors, case.definition)

    parsed_records_by_stream: dict[str, list[dict[str, Any]]] = {}
    applied_records_by_stream: dict[str, list[dict[str, Any]]] = {}
    stream_info_by_stream: dict[str, dict[str, Any]] = {}
    stream_bytes_by_stream: dict[str, tuple[bytes, bytes]] = {}
    stream_texts: dict[str, tuple[str, str]] = {}
    active_by_stream: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
    retracted_by_stream: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}

    # 3. Validate each stream against the v1 contract schemas, framing, semantics, and references.
    for spec in case.definition["streams"]:
        s_name = spec["name"]
        stream_path = case.case_dir / spec["stream_file"]
        info_path = case.case_dir / spec["stream_info_file"]
        if not stream_path.is_file():
            errors.append(f"{case.id}/{s_name}: missing stream file {stream_path}")
            continue
        if not info_path.is_file():
            errors.append(f"{case.id}/{s_name}: missing stream-info file {info_path}")
            continue

        stream_bytes = stream_path.read_bytes()
        info_bytes = info_path.read_bytes()
        stream_bytes_by_stream[s_name] = (stream_bytes, info_bytes)

        # Optional byte-exact reference artifact check (e.g., Case 09 reusing #2 reference stream).
        if "matches_repo_file" in spec:
            repo_stream_path = root / spec["matches_repo_file"]
            if not repo_stream_path.is_file():
                errors.append(
                    f"{case.id}/{s_name}: missing reference artifact {repo_stream_path} "
                    f"(pass repo_root explicitly when running outside a source checkout)"
                )
            elif stream_bytes != repo_stream_path.read_bytes():
                errors.append(
                    f"{case.id}/{s_name}: {spec['stream_file']} differs from {spec['matches_repo_file']}"
                )
        if "matches_repo_stream_info" in spec:
            repo_info_path = root / spec["matches_repo_stream_info"]
            if not repo_info_path.is_file():
                errors.append(
                    f"{case.id}/{s_name}: missing reference stream-info {repo_info_path} "
                    f"(pass repo_root explicitly when running outside a source checkout)"
                )
            elif info_bytes != repo_info_path.read_bytes():
                errors.append(
                    f"{case.id}/{s_name}: {spec['stream_info_file']} differs from {spec['matches_repo_stream_info']}"
                )

        res = contract.validate_stream(
            stream_bytes,
            stream_info=info_bytes,
            expect_source=spec["source"],
            expect_store_id=spec["store_id"],
        )
        if not res.ok:
            for e in res.errors:
                errors.append(f"{case.id}/{s_name}: contract error [{e.code}] {e.message}")
            continue

        stream_texts[s_name] = (
            stream_bytes.decode("utf-8", errors="strict"),
            info_bytes.decode("utf-8", errors="strict"),
        )

        if res.applied != spec["expected_applied"]:
            errors.append(
                f"{case.id}/{s_name}: applied={res.applied} != expected_applied={spec['expected_applied']}"
            )
        if res.noops != spec["expected_noops"]:
            errors.append(
                f"{case.id}/{s_name}: noops={res.noops} != expected_noops={spec['expected_noops']}"
            )
        if list(res.unresolved_references) != spec["expected_unresolved_references"]:
            errors.append(
                f"{case.id}/{s_name}: unresolved_references={list(res.unresolved_references)} "
                f"!= expected={spec['expected_unresolved_references']}"
            )

        parsed_lines = parse_json_lines_strict(stream_bytes)
        assert parsed_lines.ok
        records = [pl.record for pl in parsed_lines.records]
        parsed_records_by_stream[s_name] = records

        info_parsed = parse_json_strict(info_bytes.decode("utf-8"))
        assert info_parsed.ok and isinstance(info_parsed.value, dict)
        stream_info_by_stream[s_name] = info_parsed.value

        expected_hw = max((r["seq"] for r in records), default=0)
        if info_parsed.value["high_water"] != expected_hw:
            errors.append(
                f"{case.id}/{s_name}: stream-info high_water={info_parsed.value['high_water']} != {expected_hw}"
            )

        # Step-by-step replay with intermediate checks (handles contract-valid no-ops cleanly).
        intermediate_by_seq: dict[int, dict[str, Any]] = {}
        for ic in spec.get("intermediate_checks", []):
            seq_key = ic["after_seq"]
            if seq_key in intermediate_by_seq:
                errors.append(
                    f"{case.id}/{s_name}: duplicate intermediate_checks entry for after_seq={seq_key}"
                )
            intermediate_by_seq[seq_key] = ic
        session = contract.create_stream_session(
            expect_source=spec["source"],
            expect_store_id=spec["store_id"],
            stream_info=info_parsed.value,
        )
        applied_so_far: list[dict[str, Any]] = []
        seen_intermediate: set[int] = set()
        step_applied = 0
        step_noops = 0
        for idx, rec in enumerate(records, start=1):
            ing = session.ingest(rec, line=idx)
            if not ing.ok:
                errors.append(
                    f"{case.id}/{s_name}: step replay failed at seq={rec['seq']}: {ing.errors}"
                )
                break
            if ing.status == "applied":
                step_applied += 1
                applied_so_far.append(rec)
            elif ing.status == "noop":
                step_noops += 1
            else:
                errors.append(
                    f"{case.id}/{s_name}: unexpected ingest status {ing.status!r} at seq={rec['seq']}"
                )
                break

            ic = intermediate_by_seq.get(rec["seq"])
            if ic is not None and ing.status == "applied":
                seen_intermediate.add(rec["seq"])
                if "expected_unresolved_references" in ic:
                    actual_unres = list(session.inspect_cross_references())
                    if actual_unres != ic["expected_unresolved_references"]:
                        errors.append(
                            f"{case.id}/{s_name}: intermediate check after seq={rec['seq']}: "
                            f"unresolved={actual_unres} != expected={ic['expected_unresolved_references']}"
                        )
                if "entity_assertions" in ic:
                    cur_active, cur_retracted = _snapshot_state_from_records(applied_so_far)
                    for sub_assert in ic["entity_assertions"]:
                        errors.extend(
                            _evaluate_assertion(
                                sub_assert,
                                active_by_stream={s_name: cur_active},
                                retracted_by_stream={s_name: cur_retracted},
                                case=case,
                                stream_texts=stream_texts,
                                parsed_records_by_stream={s_name: applied_so_far},
                                stream_info_by_stream={s_name: info_parsed.value},
                            )
                        )

        if step_applied != spec["expected_applied"] or step_noops != spec["expected_noops"]:
            errors.append(
                f"{case.id}/{s_name}: step replay counts applied={step_applied}, noops={step_noops} "
                f"!= expected applied={spec['expected_applied']}, noops={spec['expected_noops']}"
            )

        missing_ic = sorted(set(intermediate_by_seq) - seen_intermediate)
        if missing_ic:
            errors.append(f"{case.id}/{s_name}: intermediate_checks never reached seqs {missing_ic}")

        active_map, retracted_map = _snapshot_state_from_records(applied_so_far)
        applied_records_by_stream[s_name] = applied_so_far
        active_by_stream[s_name] = active_map
        retracted_by_stream[s_name] = retracted_map

    if errors:
        return _redact_errors_for_case(errors, case.definition)

    # 4. Validate observation-to-stream consistency (sequences, kinds, timestamps, views, and salient facts).
    seen_obs_ids: set[str] = set()
    produced_by_stream: dict[str, list[int]] = {name: [] for name in stream_specs}
    records_by_stream_seq: dict[str, dict[int, dict[str, Any]]] = {
        s_name: {r["seq"]: r for r in recs}
        for s_name, recs in parsed_records_by_stream.items()
    }
    order_ref_to_id_by_stream: dict[str, dict[str, str]] = {}
    for s_name, recs in parsed_records_by_stream.items():
        ref_map: dict[str, str] = {}
        for r in recs:
            if r["kind"] == "order" and isinstance(r.get("source_id"), str):
                ref_map[r["source_id"]] = r["id"]
        order_ref_to_id_by_stream[s_name] = ref_map
    pending_bad_amount_checks: list[tuple[str, str, list[Any]]] = []

    for obs in case.definition["observations"]:
        oid = obs["observation_id"]
        if oid in seen_obs_ids:
            errors.append(f"{case.id}: duplicate observation_id {oid!r}")
        seen_obs_ids.add(oid)
        s_name = obs["stream"]
        if s_name not in stream_specs:
            errors.append(f"{case.id}: observation {oid} references unknown stream {s_name!r}")
            continue
        spec = stream_specs[s_name]
        if obs["source"] != spec["source"] or obs["store_id"] != spec["store_id"]:
            errors.append(
                f"{case.id}: observation {oid} ({obs['source']}, {obs['store_id']}) "
                f"does not match stream {s_name!r} ({spec['source']}, {spec['store_id']})"
            )
        seqs = obs["produces_seqs"]
        if obs["expected_effect"] == "emit" and len(seqs) == 0:
            errors.append(f"{case.id}: observation {oid} has expected_effect='emit' but produces_seqs=[]")
        if obs["expected_effect"] in ("noop", "reject") and len(seqs) != 0:
            errors.append(
                f"{case.id}: observation {oid} has expected_effect={obs['expected_effect']!r} "
                f"but produces_seqs={seqs}"
            )
        produced_by_stream[s_name].extend(seqs)

        by_seq_map = records_by_stream_seq.get(s_name, {})
        payload = obs.get("payload") or {}
        obs_kind = obs["kind"]
        if obs["expected_effect"] == "emit":
            unique_seqs = list(dict.fromkeys(seqs))
            for seq in unique_seqs:
                rec = by_seq_map.get(seq)
                if rec is None:
                    continue
                if obs_kind == "order_snapshot" and rec["kind"] != "order":
                    errors.append(
                        f"{case.id}/{s_name}: observation {oid} kind='order_snapshot' emitted {rec['kind']!r} at seq {seq}"
                    )
                elif obs_kind in ("payment_events", "link_correction") and rec["kind"] not in ("charge", "refund"):
                    errors.append(
                        f"{case.id}/{s_name}: observation {oid} kind={obs_kind!r} emitted {rec['kind']!r} at seq {seq}"
                    )
                elif obs_kind == "entity_retraction" and rec.get("retracted") is not True:
                    errors.append(
                        f"{case.id}/{s_name}: observation {oid} kind='entity_retraction' did not emit tombstone at seq {seq}"
                    )
                elif obs_kind == "entity_restoration" and rec.get("retracted") is not False:
                    errors.append(
                        f"{case.id}/{s_name}: observation {oid} kind='entity_restoration' did not emit retracted=false at seq {seq}"
                    )
                if rec["observed_at"] != obs["observed_at"]:
                    errors.append(
                        f"{case.id}/{s_name}: observation {oid} observed_at={obs['observed_at']!r} "
                        f"!= seq {seq} observed_at={rec['observed_at']!r}"
                    )
                if rec.get("retracted") is not True and rec["kind"] in ("charge", "refund"):
                    if rec["data"]["view"] != obs["view"]:
                        errors.append(
                            f"{case.id}/{s_name}: observation {oid} view={obs['view']!r} "
                            f"!= seq {seq} data.view={rec['data']['view']!r}"
                        )
            if len(unique_seqs) == 1 and unique_seqs[0] in by_seq_map:
                rec = by_seq_map[unique_seqs[0]]
                if rec.get("retracted") is not True:
                    rec_data = rec["data"]
                    if rec["kind"] in ("charge", "refund"):
                        for amt_key in ("amount", "corrected_amount"):
                            if amt_key in payload:
                                if not isinstance(payload[amt_key], str):
                                    errors.append(
                                        f"{case.id}/{s_name}: observation {oid} {amt_key} must be a string; "
                                        f"got {type(payload[amt_key]).__name__}"
                                    )
                                elif rec_data["amount"]["amount"] != payload[amt_key]:
                                    errors.append(
                                        f"{case.id}/{s_name}: observation {oid} {amt_key}={payload[amt_key]!r} "
                                        f"!= seq {rec['seq']} amount={rec_data['amount']['amount']!r}"
                                    )
                        if "status" in payload:
                            if not isinstance(payload["status"], str):
                                errors.append(f"{case.id}/{s_name}: observation {oid} status must be a string")
                            elif rec_data["status"] != payload["status"]:
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} status={payload['status']!r} "
                                    f"!= seq {rec['seq']} status={rec_data['status']!r}"
                                )
                        if "date" in payload:
                            if not isinstance(payload["date"], str):
                                errors.append(f"{case.id}/{s_name}: observation {oid} date must be a string")
                            elif rec_data["date"] != payload["date"]:
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} date={payload['date']!r} "
                                    f"!= seq {rec['seq']} date={rec_data['date']!r}"
                                )
                        order_links = rec_data["links"].get("orders") or []
                        if "order_refs" in payload:
                            if not isinstance(payload["order_refs"], list):
                                errors.append(f"{case.id}/{s_name}: observation {oid} order_refs must be a list")
                            else:
                                ref_map = order_ref_to_id_by_stream[s_name]
                                expected_linked_oids: list[str] = []
                                for ref_idx, oref in enumerate(payload["order_refs"]):
                                    if not isinstance(oref, str):
                                        errors.append(
                                            f"{case.id}/{s_name}: observation {oid} order_refs[{ref_idx}] "
                                            f"must be a string; got {type(oref).__name__}"
                                        )
                                        continue
                                    resolved_oid = ref_map.get(oref)
                                    if resolved_oid is None:
                                        errors.append(
                                            f"{case.id}/{s_name}: observation {oid} order_ref {oref!r} not found in stream orders"
                                        )
                                    else:
                                        expected_linked_oids.append(resolved_oid)
                                actual_linked_oids = [lnk.get("order_id") for lnk in order_links]
                                if expected_linked_oids and sorted(actual_linked_oids) != sorted(expected_linked_oids):
                                    errors.append(
                                        f"{case.id}/{s_name}: observation {oid} order_refs resolved to {sorted(expected_linked_oids)} "
                                        f"!= seq {rec['seq']} links.orders {sorted(actual_linked_oids)}"
                                    )
                        if isinstance(payload.get("order_id"), str) and isinstance(payload.get("state"), str):
                            if not any(
                                lnk.get("order_id") == payload["order_id"] and lnk.get("state") == payload["state"]
                                for lnk in order_links
                            ):
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} link ({payload['order_id']!r}, {payload['state']!r}) "
                                    f"missing from seq {rec['seq']} links.orders"
                                )
                        if rec["kind"] == "refund" and isinstance(payload.get("charge_id"), str) and isinstance(payload.get("state"), str):
                            charge_links = rec_data["links"].get("charges") or []
                            if not any(
                                lnk.get("charge_id") == payload["charge_id"] and lnk.get("state") == payload["state"]
                                for lnk in charge_links
                            ):
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} charge link ({payload['charge_id']!r}, {payload['state']!r}) "
                                    f"missing from seq {rec['seq']} links.charges"
                                )
                        for share_key, target_oid in (("oA_share", "oA"), ("oB_share", "oB")):
                            if share_key in payload:
                                expected_share = payload[share_key]
                                matches = [lnk for lnk in order_links if lnk.get("order_id") == target_oid]
                                if len(matches) != 1:
                                    errors.append(
                                        f"{case.id}/{s_name}: observation {oid} expected exactly 1 link to {target_oid!r} "
                                        f"at seq {rec['seq']}; got {len(matches)}"
                                    )
                                else:
                                    matched_lnk = matches[0]
                                    actual_share = (
                                        None
                                        if matched_lnk.get("amount") is None
                                        else matched_lnk["amount"].get("amount")
                                    )
                                    if actual_share != expected_share:
                                        errors.append(
                                            f"{case.id}/{s_name}: observation {oid} {share_key}={expected_share!r} "
                                            f"!= seq {rec['seq']} {target_oid} share={actual_share!r}"
                                        )
                        if "withdrawn_links" in payload:
                            if not isinstance(payload["withdrawn_links"], list):
                                errors.append(f"{case.id}/{s_name}: observation {oid} withdrawn_links must be a list")
                            else:
                                remaining_oids = _extract_linked_order_ids(rec_data["links"])
                                for w_idx, withdrawn_oid in enumerate(payload["withdrawn_links"]):
                                    if not isinstance(withdrawn_oid, str):
                                        errors.append(
                                            f"{case.id}/{s_name}: observation {oid} withdrawn_links[{w_idx}] "
                                            f"must be a string; got {type(withdrawn_oid).__name__}"
                                        )
                                        continue
                                    if withdrawn_oid in remaining_oids:
                                        errors.append(
                                            f"{case.id}/{s_name}: observation {oid} withdrew {withdrawn_oid!r} "
                                            f"but seq {rec['seq']} still links it"
                                        )
                    elif rec["kind"] == "order":
                        if "order_ref" in payload:
                            if not isinstance(payload["order_ref"], str):
                                errors.append(f"{case.id}/{s_name}: observation {oid} order_ref must be a string")
                            elif rec.get("source_id") != payload["order_ref"]:
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} order_ref={payload['order_ref']!r} "
                                    f"!= seq {rec['seq']} source_id={rec.get('source_id')!r}"
                                )
                        if "placed" in payload:
                            if not isinstance(payload["placed"], str):
                                errors.append(f"{case.id}/{s_name}: observation {oid} placed must be a string")
                            elif rec_data["placed"] != payload["placed"]:
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} placed={payload['placed']!r} "
                                    f"!= seq {rec['seq']} placed={rec_data['placed']!r}"
                                )
                        if "status" in payload:
                            if not isinstance(payload["status"], str):
                                errors.append(f"{case.id}/{s_name}: observation {oid} status must be a string")
                            elif rec_data["status"] != payload["status"]:
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} status={payload['status']!r} "
                                    f"!= seq {rec['seq']} status={rec_data['status']!r}"
                                )
                        totals = rec_data.get("totals") or []
                        for tot_key in ("grand_total", "total", "gross", "remaining_due", "subtotal"):
                            if tot_key in payload:
                                if not isinstance(payload[tot_key], str):
                                    errors.append(
                                        f"{case.id}/{s_name}: observation {oid} {tot_key} must be a string; "
                                        f"got {type(payload[tot_key]).__name__}"
                                    )
                                elif not any(t["value"]["amount"] == payload[tot_key] for t in totals):
                                    errors.append(
                                        f"{case.id}/{s_name}: observation {oid} {tot_key}={payload[tot_key]!r} "
                                        f"not found in seq {rec['seq']} totals"
                                    )
                        if "total_basis" in payload:
                            if not isinstance(payload["total_basis"], str):
                                errors.append(f"{case.id}/{s_name}: observation {oid} total_basis must be a string")
                            elif not any(t["basis"] == payload["total_basis"] for t in totals):
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} total_basis={payload['total_basis']!r} "
                                    f"not found in seq {rec['seq']} totals"
                                )
                        adjustments = rec_data.get("adjustments") or []
                        for adj_key in ("tax", "discount"):
                            if adj_key in payload:
                                if not isinstance(payload[adj_key], str):
                                    errors.append(f"{case.id}/{s_name}: observation {oid} {adj_key} must be a string")
                                elif not any(adj["amount"]["amount"] == payload[adj_key] for adj in adjustments):
                                    errors.append(
                                        f"{case.id}/{s_name}: observation {oid} {adj_key}={payload[adj_key]!r} "
                                        f"not found in seq {rec['seq']} adjustments"
                                    )
                        rec_dgs = rec_data.get("delivery_groups")
                        if "delivery_groups" in payload and isinstance(payload["delivery_groups"], list):
                            if not isinstance(rec_dgs, list):
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} declared delivery_groups list "
                                    f"but seq {rec['seq']} delivery_groups is {rec_dgs!r}"
                                )
                            else:
                                actual_dg_ids = [dg["id"] for dg in rec_dgs]
                                if actual_dg_ids != payload["delivery_groups"]:
                                    errors.append(
                                        f"{case.id}/{s_name}: observation {oid} delivery_groups={payload['delivery_groups']} "
                                        f"!= seq {rec['seq']} {actual_dg_ids}"
                                    )
                        if "delivery_group_count" in payload:
                            exp_dg_count = _as_exact_int(payload["delivery_group_count"])
                            actual_dg_count = len(rec_dgs) if isinstance(rec_dgs, list) else -1
                            if exp_dg_count is None or actual_dg_count != exp_dg_count:
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} delivery_group_count={payload['delivery_group_count']!r} "
                                    f"!= seq {rec['seq']} count {actual_dg_count}"
                                )
                        rec_lines = rec_data.get("lines")
                        if "line_count" in payload:
                            exp_line_count = _as_exact_int(payload["line_count"])
                            actual_line_count = len(rec_lines) if isinstance(rec_lines, list) else -1
                            if exp_line_count is None or actual_line_count != exp_line_count:
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} line_count={payload['line_count']!r} "
                                    f"!= seq {rec['seq']} count {actual_line_count}"
                                )
                        if "lines" in payload and isinstance(payload["lines"], list):
                            if not isinstance(rec_lines, list) or len(rec_lines) != len(payload["lines"]):
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} lines count mismatch at seq {rec['seq']}"
                                )
                            else:
                                lines_by_id = {ln["id"]: ln for ln in rec_lines}
                                for obs_ln in payload["lines"]:
                                    if not isinstance(obs_ln, Mapping) or not isinstance(obs_ln.get("id"), str):
                                        errors.append(f"{case.id}/{s_name}: observation {oid} malformed line entry")
                                        continue
                                    actual_ln = lines_by_id.get(obs_ln["id"])
                                    if actual_ln is None:
                                        errors.append(
                                            f"{case.id}/{s_name}: observation {oid} line {obs_ln['id']!r} missing from seq {rec['seq']}"
                                        )
                                        continue
                                    obs_qty = obs_ln.get("quantity", obs_ln.get("qty"))
                                    if obs_qty is not None and actual_ln.get("quantity") != _as_exact_int(obs_qty):
                                        errors.append(
                                            f"{case.id}/{s_name}: observation {oid} line {obs_ln['id']} qty={obs_qty!r} "
                                            f"!= seq {rec['seq']} {actual_ln.get('quantity')!r}"
                                        )
                                    if "unit_price" in obs_ln:
                                        if not isinstance(obs_ln["unit_price"], str) or (
                                            not isinstance(actual_ln.get("unit_price"), Mapping)
                                            or actual_ln["unit_price"].get("amount") != obs_ln["unit_price"]
                                        ):
                                            errors.append(
                                                f"{case.id}/{s_name}: observation {oid} line {obs_ln['id']} unit_price mismatch at seq {rec['seq']}"
                                            )
                                    if "asin" in obs_ln:
                                        pids = actual_ln.get("product_ids") or []
                                        if not any(
                                            p.get("namespace") == "amazon.asin" and p.get("value") == obs_ln["asin"]
                                            for p in pids
                                        ):
                                            errors.append(
                                                f"{case.id}/{s_name}: observation {oid} line {obs_ln['id']} asin={obs_ln['asin']!r} "
                                                f"missing from seq {rec['seq']}"
                                            )
                        if "l1_cancelled" in payload:
                            exp_c = _as_exact_int(payload["l1_cancelled"])
                            l1_rec = next((ln for ln in (rec_lines or []) if ln.get("id") == "l1"), None)
                            if exp_c is None or l1_rec is None or l1_rec.get("cancelled_quantity") != exp_c:
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} l1_cancelled={payload['l1_cancelled']!r} "
                                    f"!= seq {rec['seq']} l1.cancelled_quantity"
                                )
                        planned_tenders = rec_data.get("planned_tenders") or []
                        for tender_key, tender_type in (
                            ("gift_card", "gift_card"),
                            ("gift", "gift_card"),
                            ("gift_funding", "gift_card"),
                            ("rewards", "rewards_points"),
                            ("explicit_card", "card"),
                        ):
                            if tender_key in payload:
                                if not isinstance(payload[tender_key], str):
                                    errors.append(f"{case.id}/{s_name}: observation {oid} {tender_key} must be a string")
                                elif not any(
                                    pt.get("type") == tender_type
                                    and isinstance(pt.get("amount"), Mapping)
                                    and pt["amount"].get("amount") == payload[tender_key]
                                    for pt in planned_tenders
                                ):
                                    errors.append(
                                        f"{case.id}/{s_name}: observation {oid} {tender_key}={payload[tender_key]!r} "
                                        f"not found in seq {rec['seq']} planned_tenders"
                                    )
            elif len(unique_seqs) > 1:
                if isinstance(payload.get("order_refs"), list):
                    if len(payload["order_refs"]) != len(unique_seqs):
                        errors.append(
                            f"{case.id}/{s_name}: observation {oid} order_refs count {len(payload['order_refs'])} != emits {len(unique_seqs)}"
                        )
                    else:
                        for expected_ref, seq in zip(payload["order_refs"], unique_seqs, strict=True):
                            rec = by_seq_map.get(seq)
                            if rec is None or rec.get("retracted") is True or rec["kind"] != "order":
                                continue
                            if rec.get("source_id") != expected_ref:
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} order_ref={expected_ref!r} != seq {seq} source_id={rec.get('source_id')!r}"
                                )
                if isinstance(payload.get("orders"), list) and "amount" in payload:
                    if not isinstance(payload["amount"], str):
                        errors.append(f"{case.id}/{s_name}: observation {oid} amount must be a string")
                    elif len(payload["orders"]) != len(unique_seqs):
                        errors.append(
                            f"{case.id}/{s_name}: observation {oid} orders count {len(payload['orders'])} != emits {len(unique_seqs)}"
                        )
                    else:
                        for expected_oid, seq in zip(payload["orders"], unique_seqs, strict=True):
                            rec = by_seq_map.get(seq)
                            if rec is None or rec.get("retracted") is True or rec["kind"] != "order":
                                continue
                            if rec["id"] != expected_oid:
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} order {expected_oid!r} != seq {seq} id={rec['id']!r}"
                                )
                            totals = rec["data"].get("totals") or []
                            if not any(t["value"]["amount"] == payload["amount"] for t in totals):
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} amount={payload['amount']!r} not found in seq {seq} totals"
                                )

            for tx_list_key in ("transactions", "rows"):
                if isinstance(payload.get(tx_list_key), list):
                    txs = payload[tx_list_key]
                    if len(txs) != len(unique_seqs):
                        errors.append(
                            f"{case.id}/{s_name}: observation {oid} {tx_list_key} count {len(txs)} != emits {len(unique_seqs)}"
                        )
                    else:
                        for tx_idx, (tx, seq) in enumerate(zip(txs, unique_seqs, strict=True)):
                            if not isinstance(tx, Mapping):
                                errors.append(
                                    f"{case.id}/{s_name}: observation {oid} {tx_list_key}[{tx_idx}] must be an object; "
                                    f"got {type(tx).__name__}"
                                )
                                continue
                            rec = by_seq_map.get(seq)
                            if rec is None or rec.get("retracted") is True or rec["kind"] not in ("charge", "refund"):
                                continue
                            if "amount" in tx:
                                if not isinstance(tx["amount"], str):
                                    errors.append(f"{case.id}/{s_name}: observation {oid} tx amount must be a string")
                                elif rec["data"]["amount"]["amount"] != tx["amount"]:
                                    errors.append(
                                        f"{case.id}/{s_name}: observation {oid} tx amount={tx['amount']!r} "
                                        f"!= seq {seq} amount={rec['data']['amount']['amount']!r}"
                                    )
                            if "date" in tx:
                                if not isinstance(tx["date"], str):
                                    errors.append(f"{case.id}/{s_name}: observation {oid} tx date must be a string")
                                elif rec["data"]["date"] != tx["date"]:
                                    errors.append(
                                        f"{case.id}/{s_name}: observation {oid} tx date={tx['date']!r} "
                                        f"!= seq {seq} date={rec['data']['date']!r}"
                                    )
                            if "status" in tx:
                                if not isinstance(tx["status"], str):
                                    errors.append(f"{case.id}/{s_name}: observation {oid} tx status must be a string")
                                elif rec["data"]["status"] != tx["status"]:
                                    errors.append(
                                        f"{case.id}/{s_name}: observation {oid} tx status={tx['status']!r} "
                                        f"!= seq {seq} status={rec['data']['status']!r}"
                                    )
        elif obs["expected_effect"] == "reject" and isinstance(payload.get("bad_amounts"), list):
            pending_bad_amount_checks.append((s_name, oid, payload["bad_amounts"]))

    for s_name, records in parsed_records_by_stream.items():
        actual_seqs = [r["seq"] for r in records]
        if produced_by_stream[s_name] != actual_seqs:
            errors.append(
                f"{case.id}/{s_name}: observation produces_seqs {produced_by_stream[s_name]} "
                f"!= actual stream seqs {actual_seqs}"
            )

    # 5. Validate expected-snapshots.json against expected-snapshots.schema.json and reconstructed state.
    if case.expected_snapshots is None:
        errors.append(f"{case.id}: expected-snapshots.json was not loaded")
    else:
        snap_schema = _compile_json_schema(fixtures_dir / "expected-snapshots.schema.json")
        snap_schema_errors = [
            f"{case.id}: expected-snapshots.json schema error at {list(err.absolute_path)}: {err.message}"
            for err in snap_schema.iter_errors(case.expected_snapshots)
        ]
        if snap_schema_errors:
            errors.extend(snap_schema_errors)
        else:
            snap_streams = case.expected_snapshots["streams"]
            if set(snap_streams.keys()) != set(stream_specs.keys()):
                errors.append(
                    f"{case.id}: expected-snapshots.json stream keys {sorted(snap_streams.keys())} "
                    f"!= case streams {sorted(stream_specs.keys())}"
                )
            for s_name, spec in stream_specs.items():
                if s_name not in snap_streams:
                    continue
                snap_doc = snap_streams[s_name]
                expected_hw = stream_info_by_stream[s_name]["high_water"]
                if snap_doc["source"] != spec["source"] or snap_doc["store_id"] != spec["store_id"]:
                    errors.append(f"{case.id}/{s_name}: snapshot stream identity mismatch")
                if snap_doc["high_water"] != expected_hw:
                    errors.append(
                        f"{case.id}/{s_name}: snapshot high_water={snap_doc['high_water']} != {expected_hw}"
                    )
                exp_active_list = snap_doc["active"]
                exp_active_by_key: dict[tuple[str, str], dict[str, Any]] = {}
                valid_active_records = True
                for exp_rec in exp_active_list:
                    r_res = contract.validate_record(exp_rec)
                    if not r_res.ok:
                        valid_active_records = False
                        errors.append(
                            f"{case.id}/{s_name}: expected snapshot record failed v1 contract: {r_res.errors}"
                        )
                        continue
                    key = (exp_rec["kind"], exp_rec["id"])
                    if key in exp_active_by_key:
                        errors.append(f"{case.id}/{s_name}: duplicate (kind, id) {key} in expected-snapshots active")
                    exp_active_by_key[key] = dict(exp_rec)
                if valid_active_records:
                    if set(exp_active_by_key.keys()) != set(active_by_stream[s_name].keys()):
                        errors.append(
                            f"{case.id}/{s_name}: expected active keys {sorted(exp_active_by_key.keys())} "
                            f"!= actual {sorted(active_by_stream[s_name].keys())}"
                        )
                    else:
                        for k, actual_rec in active_by_stream[s_name].items():
                            if canonical_json(exp_active_by_key[k]) != canonical_json(actual_rec):
                                errors.append(
                                    f"{case.id}/{s_name}: expected snapshot for {k} differs from replayed final record"
                                )
                exp_retracted_list = sorted(
                    snap_doc["retracted"],
                    key=lambda item: (item["kind"], item["id"]),
                )
                actual_retracted_list = [
                    retracted_by_stream[s_name][k] for k in sorted(retracted_by_stream[s_name].keys())
                ]
                if canonical_json(exp_retracted_list) != canonical_json(actual_retracted_list):
                    errors.append(
                        f"{case.id}/{s_name}: expected retracted {exp_retracted_list} != actual {actual_retracted_list}"
                    )

                derived_reconsidered, derived_reconsidered_charges, derived_invalidated = _derive_link_reconsideration(
                    applied_records_by_stream[s_name],
                    active_by_stream[s_name],
                )
                if derived_reconsidered or "reconsidered_order_ids" in snap_doc:
                    if "reconsidered_order_ids" not in snap_doc:
                        errors.append(
                            f"{case.id}/{s_name}: stream replaced order links across revisions; "
                            f"expected-snapshots.json must declare reconsidered_order_ids={sorted(derived_reconsidered)}"
                        )
                    elif sorted(snap_doc["reconsidered_order_ids"]) != sorted(derived_reconsidered):
                        errors.append(
                            f"{case.id}/{s_name}: expected reconsidered_order_ids={sorted(snap_doc['reconsidered_order_ids'])} "
                            f"!= derived={sorted(derived_reconsidered)}"
                        )
                if derived_reconsidered_charges or "reconsidered_charge_ids" in snap_doc:
                    if "reconsidered_charge_ids" not in snap_doc:
                        errors.append(
                            f"{case.id}/{s_name}: stream replaced refund charge links across revisions; "
                            f"expected-snapshots.json must declare reconsidered_charge_ids={sorted(derived_reconsidered_charges)}"
                        )
                    elif sorted(snap_doc["reconsidered_charge_ids"]) != sorted(derived_reconsidered_charges):
                        errors.append(
                            f"{case.id}/{s_name}: expected reconsidered_charge_ids={sorted(snap_doc['reconsidered_charge_ids'])} "
                            f"!= derived={sorted(derived_reconsidered_charges)}"
                        )
                if derived_invalidated or "invalidated_order_ids" in snap_doc:
                    if "invalidated_order_ids" not in snap_doc:
                        errors.append(
                            f"{case.id}/{s_name}: stream invalidated prior order links; "
                            f"expected-snapshots.json must declare invalidated_order_ids={sorted(derived_invalidated)}"
                        )
                    elif sorted(snap_doc["invalidated_order_ids"]) != sorted(derived_invalidated):
                        errors.append(
                            f"{case.id}/{s_name}: expected invalidated_order_ids={sorted(snap_doc['invalidated_order_ids'])} "
                            f"!= derived={sorted(derived_invalidated)}"
                        )

    # 6. Evaluate every must_stay_unknown / invariant assertion.
    for assertion in case.definition["assertions"]["must_stay_unknown"]:
        errors.extend(
            _evaluate_assertion(
                assertion,
                active_by_stream=active_by_stream,
                retracted_by_stream=retracted_by_stream,
                case=case,
                stream_texts=stream_texts,
                parsed_records_by_stream=parsed_records_by_stream,
                stream_info_by_stream=stream_info_by_stream,
            )
        )

    # 7. Execute sequence_and_replay_checks.
    actual_rejected_typed_values: set[tuple[str, str]] = set()
    for chk in case.definition["assertions"]["sequence_and_replay_checks"]:
        cid = chk["id"]
        kind = chk["check"]

        if kind in (
            "exact_replay_noop",
            "cursor_resume",
            "checkpoint_convergence",
            "reject_record_after_stream",
            "reject_stream_info",
            "privacy_diagnostic_redaction",
        ):
            s_name_check = chk.get("stream")
            if not isinstance(s_name_check, str) or s_name_check not in stream_specs:
                errors.append(f"{case.id}/{cid}: unknown or missing stream {s_name_check!r}")
                continue

        if kind == "exact_replay_noop":
            s_name = chk["stream"]
            spec = stream_specs[s_name]
            records = parsed_records_by_stream[s_name]
            by_seq = {r["seq"]: r for r in records}
            session = contract.create_stream_session(
                expect_source=spec["source"],
                expect_store_id=spec["store_id"],
                stream_info=stream_info_by_stream[s_name],
            )
            for idx, r in enumerate(records, start=1):
                ing = session.ingest(r, line=idx)
                if not ing.ok:
                    errors.append(f"{case.id}/{cid}: priming failed: {ing.errors}")
            before_summary = canonical_json(list(session.snapshot_summary()))
            for seq in chk["seqs"]:
                if seq not in by_seq:
                    errors.append(f"{case.id}/{cid}: unknown seq={seq} in stream {s_name!r}")
                    continue
                rec = by_seq[seq]
                replay_rec = _reverse_keys(rec) if chk.get("permute_keys") else rec
                ing = session.ingest(replay_rec)
                if not ing.ok or ing.status != "noop":
                    errors.append(
                        f"{case.id}/{cid}: replaying seq={seq} expected ok+noop; got ok={ing.ok}, status={ing.status}"
                    )
            after_summary = canonical_json(list(session.snapshot_summary()))
            if before_summary != after_summary:
                errors.append(f"{case.id}/{cid}: exact replay mutated session summary")

        elif kind == "cursor_resume":
            s_name = chk["stream"]
            spec = stream_specs[s_name]
            records = parsed_records_by_stream[s_name]
            after_seq = _as_exact_int(chk["after_seq"])
            min_avail = _as_exact_int(chk.get("min_available_seq")) if chk.get("min_available_seq") is not None else None
            if after_seq is None:
                errors.append(f"{case.id}/{cid}: invalid after_seq {chk['after_seq']!r}")
                continue
            sliced = [r for r in records if r["seq"] > after_seq]
            actual_seqs = [r["seq"] for r in sliced]
            if actual_seqs != chk["expected_seqs"]:
                errors.append(
                    f"{case.id}/{cid}: cursor after_seq={after_seq} produced seqs {actual_seqs} "
                    f"!= expected {chk['expected_seqs']}"
                )
            sliced_jsonl = "".join(canonical_json(r) + "\n" for r in sliced).encode("utf-8")
            res = contract.validate_stream(
                sliced_jsonl,
                stream_info=stream_info_by_stream[s_name],
                expect_source=chk.get("expect_source", spec["source"]),
                expect_store_id=chk.get("expect_store_id", spec["store_id"]),
                after_seq=after_seq,
                min_available_seq=min_avail,
            )
            if not res.ok:
                errors.append(f"{case.id}/{cid}: cursor_resume failed: {res.errors}")
            else:
                expected_slice_applied = len({r["seq"] for r in sliced})
                expected_slice_noops = len(sliced) - expected_slice_applied
                if res.applied != expected_slice_applied or res.noops != expected_slice_noops:
                    errors.append(
                        f"{case.id}/{cid}: cursor_resume applied={res.applied}, noops={res.noops} "
                        f"!= expected applied={expected_slice_applied}, noops={expected_slice_noops}"
                    )

        elif kind == "checkpoint_convergence":
            s_name = chk["stream"]
            spec = stream_specs[s_name]
            records = parsed_records_by_stream[s_name]
            by_seq = {r["seq"]: r for r in records}
            all_stream_seqs = set(by_seq.keys())
            sorted_stream_seqs = sorted(all_stream_seqs)
            hw = stream_info_by_stream[s_name]["high_water"]
            expected_final_active = canonical_json(
                [active_by_stream[s_name][k] for k in sorted(active_by_stream[s_name].keys())]
            )
            expected_final_retracted = canonical_json(
                [retracted_by_stream[s_name][k] for k in sorted(retracted_by_stream[s_name].keys())]
            )
            reader_summaries: list[str] = []
            for reader in chk["readers"]:
                session = contract.create_stream_session(
                    expect_source=spec["source"],
                    expect_store_id=spec["store_id"],
                    stream_info=stream_info_by_stream[s_name],
                )
                reconstructed: list[dict[str, Any]] = []
                seen_seqs: set[int] = set()
                for batch in reader["batches"]:
                    batch_after = batch.get("after_seq")
                    if batch_after is not None:
                        if batch_after > hw:
                            errors.append(
                                f"{case.id}/{cid}: reader {reader['name']!r} batch after_seq={batch_after} > high_water={hw}"
                            )
                        else:
                            published_after = [s for s in sorted_stream_seqs if s > batch_after]
                            expected_prefix = published_after[: len(batch["seqs"])]
                            if batch["seqs"] != expected_prefix:
                                errors.append(
                                    f"{case.id}/{cid}: reader {reader['name']!r} batch after_seq={batch_after} "
                                    f"seqs={batch['seqs']} != published prefix {expected_prefix}"
                                )
                    prev_in_batch: int | None = None
                    for seq in batch["seqs"]:
                        if seq not in by_seq:
                            errors.append(
                                f"{case.id}/{cid}: reader {reader['name']!r} references unknown seq={seq}"
                            )
                            continue
                        if batch_after is not None and seq <= batch_after:
                            errors.append(
                                f"{case.id}/{cid}: reader {reader['name']!r} batch seq={seq} <= after_seq={batch_after}"
                            )
                        if prev_in_batch is not None and seq <= prev_in_batch:
                            errors.append(
                                f"{case.id}/{cid}: reader {reader['name']!r} batch seqs are not strictly increasing"
                            )
                        prev_in_batch = seq
                        rec = by_seq[seq]
                        ing = session.ingest(rec)
                        if not ing.ok:
                            errors.append(
                                f"{case.id}/{cid}: reader {reader['name']!r} failed on seq={seq}: {ing.errors}"
                            )
                        elif seq in seen_seqs:
                            if ing.status != "noop":
                                errors.append(
                                    f"{case.id}/{cid}: reader {reader['name']!r} overlapping seq={seq} "
                                    f"expected noop; got {ing.status!r}"
                                )
                        else:
                            if ing.status != "applied":
                                errors.append(
                                    f"{case.id}/{cid}: reader {reader['name']!r} new seq={seq} "
                                    f"expected applied; got {ing.status!r}"
                                )
                            seen_seqs.add(seq)
                            reconstructed.append(rec)
                if seen_seqs != all_stream_seqs:
                    missing_seqs = sorted(all_stream_seqs - seen_seqs)
                    errors.append(
                        f"{case.id}/{cid}: reader {reader['name']!r} missed published sequences {missing_seqs}"
                    )
                r_active, r_retracted = _snapshot_state_from_records(reconstructed)
                r_canon = canonical_json([r_active[k] for k in sorted(r_active.keys())])
                r_ret_canon = canonical_json([r_retracted[k] for k in sorted(r_retracted.keys())])
                if r_canon != expected_final_active or r_ret_canon != expected_final_retracted:
                    errors.append(
                        f"{case.id}/{cid}: reader {reader['name']!r} did not converge to expected snapshots"
                    )
                reader_summaries.append(canonical_json(list(session.snapshot_summary())))
            if len(set(reader_summaries)) != 1:
                errors.append(f"{case.id}/{cid}: independent readers diverged in snapshot_summary")

        elif kind == "reject_stream_bytes":
            raw_jsonl = chk["raw_jsonl"]
            raw_bytes = raw_jsonl.encode("utf-8")
            res = contract.validate_stream(raw_bytes)
            if res.ok or not _matches_expected_error(
                res.errors,
                chk["expected_error_code"],
                chk.get("expected_instance_path"),
            ):
                errors.append(
                    f"{case.id}/{cid}: expected rejection code={chk['expected_error_code']!r} "
                    f"path={chk.get('expected_instance_path')!r}; got ok={res.ok}, errors={res.errors}"
                )
            else:
                # Credit ONLY the actual failing line and expected instance path (never unreached later lines).
                inst_path = chk.get("expected_instance_path")
                if isinstance(inst_path, str):
                    raw_lines = raw_jsonl.splitlines()
                    for err in res.errors:
                        if err.code != chk["expected_error_code"]:
                            continue
                        if err.details.get("instance_path") != inst_path:
                            continue
                        if err.line is not None and 1 <= err.line <= len(raw_lines):
                            parsed_line = parse_json_strict(raw_lines[err.line - 1])
                            if parsed_line.ok and isinstance(parsed_line.value, Mapping):
                                try:
                                    exists, val = _resolve_pointer(parsed_line.value, inst_path)
                                except ValueError:
                                    exists, val = False, None
                                if exists:
                                    actual_rejected_typed_values.add(_typed_json_key(val))

                # For interrupted-read recovery checks, verify res.applied and res.streams returned by the
                # interrupted validate_stream call directly, then confirm clean resume from that checkpoint.
                exp_applied_before = _as_exact_int(chk.get("expected_applied_before_error"))
                exp_max_seq_before = _as_exact_int(chk.get("expected_max_seq_before_error"))
                if exp_applied_before is not None or exp_max_seq_before is not None:
                    s_name = chk.get("stream")
                    if not isinstance(s_name, str) or s_name not in stream_specs:
                        errors.append(f"{case.id}/{cid}: interrupted-read recovery check requires valid stream")
                    else:
                        spec = stream_specs[s_name]
                        if exp_applied_before is not None and res.applied != exp_applied_before:
                            errors.append(
                                f"{case.id}/{cid}: interrupted validate_stream applied={res.applied} "
                                f"!= expected_applied_before_error={exp_applied_before}"
                            )
                        matching_summaries = [
                            sm
                            for sm in res.streams
                            if sm.get("source") == spec["source"] and sm.get("store_id") == spec["store_id"]
                        ]
                        if exp_applied_before is not None and exp_applied_before > 0 and len(matching_summaries) != 1:
                            errors.append(
                                f"{case.id}/{cid}: interrupted validate_stream returned {len(matching_summaries)} "
                                f"stream summaries for ({spec['source']!r}, {spec['store_id']!r}); expected 1"
                            )
                            actual_checkpoint = 0
                        else:
                            actual_checkpoint = matching_summaries[0]["max_seq"] if matching_summaries else 0
                        if exp_max_seq_before is not None and actual_checkpoint != exp_max_seq_before:
                            errors.append(
                                f"{case.id}/{cid}: interrupted validate_stream retained checkpoint max_seq={actual_checkpoint} "
                                f"!= expected_max_seq_before_error={exp_max_seq_before}"
                            )

                        expected_prefix_recs = [
                            r for r in parsed_records_by_stream[s_name] if r["seq"] <= actual_checkpoint
                        ]
                        exp_p_act, exp_p_ret = _snapshot_state_from_records(expected_prefix_recs)
                        if matching_summaries:
                            expected_prefix_active_entries = sorted(
                                [
                                    {"kind": r["kind"], "id": r["id"], "rev": r["rev"]}
                                    for r in exp_p_act.values()
                                ],
                                key=lambda e: (e["kind"], e["id"]),
                            )
                            actual_prefix_active_entries = sorted(
                                matching_summaries[0].get("active_entities", []),
                                key=lambda e: (e["kind"], e["id"]),
                            )
                            if actual_prefix_active_entries != expected_prefix_active_entries:
                                errors.append(
                                    f"{case.id}/{cid}: interrupted validate_stream active_entities={actual_prefix_active_entries} "
                                    f"!= expected prefix {expected_prefix_active_entries}"
                                )
                            expected_prefix_ret_entries = sorted(
                                [
                                    {"kind": r["kind"], "id": r["id"], "rev": r["rev"]}
                                    for r in exp_p_ret.values()
                                ],
                                key=lambda e: (e["kind"], e["id"]),
                            )
                            actual_prefix_ret_entries = sorted(
                                matching_summaries[0].get("retracted_entities", []),
                                key=lambda e: (e["kind"], e["id"]),
                            )
                            if actual_prefix_ret_entries != expected_prefix_ret_entries:
                                errors.append(
                                    f"{case.id}/{cid}: interrupted validate_stream retracted_entities={actual_prefix_ret_entries} "
                                    f"!= expected prefix {expected_prefix_ret_entries}"
                                )

                        complete_lines = raw_jsonl.split("\n")[:-1]
                        if exp_applied_before is not None and len(complete_lines) != exp_applied_before:
                            errors.append(
                                f"{case.id}/{cid}: complete prefix lines={len(complete_lines)} "
                                f"!= expected_applied_before_error={exp_applied_before}"
                            )
                        rec_session = contract.create_stream_session(
                            expect_source=spec["source"],
                            expect_store_id=spec["store_id"],
                        )
                        prefix_applied: list[dict[str, Any]] = []
                        for p_idx, p_line in enumerate(complete_lines, start=1):
                            p_parsed = parse_json_strict(p_line)
                            if not p_parsed.ok or not isinstance(p_parsed.value, dict):
                                errors.append(f"{case.id}/{cid}: invalid complete prefix line {p_idx}")
                                break
                            p_ing = rec_session.ingest(p_parsed.value, line=p_idx)
                            if not p_ing.ok or p_ing.status != "applied":
                                errors.append(f"{case.id}/{cid}: prefix line {p_idx} failed to apply: {p_ing.errors}")
                                break
                            prefix_applied.append(p_parsed.value)
                        if canonical_json(prefix_applied) != canonical_json(expected_prefix_recs):
                            errors.append(
                                f"{case.id}/{cid}: interrupted prefix records do not match published stream prefix "
                                f"through seq={actual_checkpoint}"
                            )
                        if matching_summaries and canonical_json(list(rec_session.snapshot_summary())) != canonical_json(
                            list(res.streams)
                        ):
                            errors.append(
                                f"{case.id}/{cid}: reconstructed prefix session summary does not match "
                                f"interrupted validate_stream streams"
                            )
                        # Verify resuming the full stream after the retained checkpoint converges cleanly.
                        resume_recs = [
                            r for r in parsed_records_by_stream[s_name] if r["seq"] > actual_checkpoint
                        ]
                        for r in resume_recs:
                            r_ing = rec_session.ingest(r)
                            if not r_ing.ok:
                                errors.append(f"{case.id}/{cid}: retry resume failed at seq={r['seq']}: {r_ing.errors}")
                                break
                            if r_ing.status == "applied":
                                prefix_applied.append(r)
                        r_act, r_ret = _snapshot_state_from_records(prefix_applied)
                        exp_act = canonical_json([active_by_stream[s_name][k] for k in sorted(active_by_stream[s_name])])
                        exp_ret = canonical_json([retracted_by_stream[s_name][k] for k in sorted(retracted_by_stream[s_name])])
                        if (
                            canonical_json([r_act[k] for k in sorted(r_act)]) != exp_act
                            or canonical_json([r_ret[k] for k in sorted(r_ret)]) != exp_ret
                        ):
                            errors.append(
                                f"{case.id}/{cid}: retry from retained checkpoint max_seq={actual_checkpoint} did not converge"
                            )

        elif kind == "reject_record_after_stream":
            s_name = chk["stream"]
            spec = stream_specs[s_name]
            records = parsed_records_by_stream[s_name]
            by_seq = {r["seq"]: r for r in records}
            base_seqs = chk.get("base_seqs", [r["seq"] for r in records])
            session = contract.create_stream_session(
                expect_source=spec["source"],
                expect_store_id=spec["store_id"],
            )
            missing_base = [seq for seq in base_seqs if seq not in by_seq]
            if missing_base:
                errors.append(f"{case.id}/{cid}: unknown base_seqs {missing_base}")
                continue
            for seq in base_seqs:
                ing = session.ingest(by_seq[seq])
                if not ing.ok:
                    errors.append(f"{case.id}/{cid}: base priming failed at seq={seq}: {ing.errors}")
            before_summary = canonical_json(list(session.snapshot_summary()))
            res = session.ingest(chk["record"])
            if res.ok or res.status != "rejected" or not _matches_expected_error(
                res.errors,
                chk["expected_error_code"],
                chk.get("expected_instance_path"),
            ):
                errors.append(
                    f"{case.id}/{cid}: expected rejected code={chk['expected_error_code']!r} "
                    f"path={chk.get('expected_instance_path')!r}; got ok={res.ok}, status={res.status}, errors={res.errors}"
                )
            after_summary = canonical_json(list(session.snapshot_summary()))
            if before_summary != after_summary:
                errors.append(f"{case.id}/{cid}: rejected record mutated session state")

        elif kind == "reject_stream_info":
            s_name = chk["stream"]
            stream_bytes, info_bytes = stream_bytes_by_stream[s_name]
            after_seq_opt = _as_exact_int(chk.get("after_seq")) if chk.get("after_seq") is not None else None
            min_avail_opt = _as_exact_int(chk.get("min_available_seq")) if chk.get("min_available_seq") is not None else None
            res = contract.validate_stream(
                stream_bytes,
                stream_info=None if chk.get("omit_stream_info") else info_bytes,
                expect_source=chk.get("expect_source"),
                expect_store_id=chk.get("expect_store_id"),
                after_seq=after_seq_opt,
                min_available_seq=min_avail_opt,
            )
            if res.ok or not _matches_expected_error(
                res.errors,
                chk["expected_error_code"],
                chk.get("expected_instance_path"),
            ):
                errors.append(
                    f"{case.id}/{cid}: expected rejection code={chk['expected_error_code']!r} "
                    f"path={chk.get('expected_instance_path')!r}; got ok={res.ok}, errors={res.errors}"
                )

        elif kind == "cross_stream_isolation":
            unknown_streams = [s for s in chk["streams"] if s not in stream_specs]
            if unknown_streams:
                errors.append(f"{case.id}/{cid}: unknown streams {unknown_streams}")
                continue
            session = contract.create_stream_session()
            # Interleave records round-robin across streams at differing progress points to prove
            # advancing one stream never shifts another stream's max_seq, active entities, or retractions.
            stream_names = list(chk["streams"])
            cursors = {s: 0 for s in stream_names}
            expected_max_seq: dict[tuple[str, str], int] = {}
            while any(cursors[s] < len(parsed_records_by_stream[s]) for s in stream_names):
                for s_name in stream_names:
                    recs = parsed_records_by_stream[s_name]
                    pos = cursors[s_name]
                    if pos >= len(recs):
                        continue
                    rec = recs[pos]
                    spec = stream_specs[s_name]
                    key = (spec["source"], spec["store_id"])
                    before_other = {
                        (s["source"], s["store_id"]): canonical_json(s)
                        for s in session.snapshot_summary()
                        if (s["source"], s["store_id"]) != key
                    }
                    ing = session.ingest(rec)
                    if not ing.ok or ing.status not in ("applied", "noop"):
                        errors.append(
                            f"{case.id}/{cid}: interleaved ingest failed on {s_name} seq={rec['seq']}: {ing.errors}"
                        )
                    cursors[s_name] = pos + 1
                    expected_max_seq[key] = max(expected_max_seq.get(key, 0), rec["seq"])
                    after_summaries = {(s["source"], s["store_id"]): s for s in session.snapshot_summary()}
                    if after_summaries.get(key, {}).get("max_seq") != expected_max_seq[key]:
                        errors.append(
                            f"{case.id}/{cid}: stream {key} max_seq={after_summaries.get(key, {}).get('max_seq')} "
                            f"!= expected {expected_max_seq[key]}"
                        )
                    after_other = {
                        k: canonical_json(v)
                        for k, v in after_summaries.items()
                        if k != key
                    }
                    if after_other != before_other:
                        errors.append(
                            f"{case.id}/{cid}: advancing stream {key} to seq={rec['seq']} mutated another stream's state"
                        )

            summaries = {(s["source"], s["store_id"]): s for s in session.snapshot_summary()}
            if len(summaries) != len(stream_names):
                errors.append(
                    f"{case.id}/{cid}: expected {len(stream_names)} isolated streams; got {len(summaries)}"
                )
            for s_name in stream_names:
                spec = stream_specs[s_name]
                key = (spec["source"], spec["store_id"])
                if key not in summaries:
                    errors.append(f"{case.id}/{cid}: missing isolated stream summary for {key}")
                    continue
                summary = summaries[key]
                expected_hw = stream_info_by_stream[s_name]["high_water"]
                if summary["max_seq"] != expected_hw:
                    errors.append(
                        f"{case.id}/{cid}: stream {key} final max_seq={summary['max_seq']} != {expected_hw}"
                    )
                expected_active_entries = sorted(
                    [
                        {"kind": r["kind"], "id": r["id"], "rev": r["rev"]}
                        for r in active_by_stream[s_name].values()
                    ],
                    key=lambda e: (e["kind"], e["id"]),
                )
                actual_active_entries = sorted(
                    summary["active_entities"],
                    key=lambda e: (e["kind"], e["id"]),
                )
                if actual_active_entries != expected_active_entries:
                    errors.append(
                        f"{case.id}/{cid}: stream {key} active_entities={actual_active_entries} "
                        f"!= expected {expected_active_entries}"
                    )
                expected_ret_entries = sorted(
                    [
                        {"kind": r["kind"], "id": r["id"], "rev": r["rev"]}
                        for r in retracted_by_stream[s_name].values()
                    ],
                    key=lambda e: (e["kind"], e["id"]),
                )
                actual_ret_entries = sorted(
                    summary["retracted_entities"],
                    key=lambda e: (e["kind"], e["id"]),
                )
                if actual_ret_entries != expected_ret_entries:
                    errors.append(
                        f"{case.id}/{cid}: stream {key} retracted_entities={actual_ret_entries} "
                        f"!= expected {expected_ret_entries}"
                    )
            if len(session.inspect_cross_references()) != 0:
                errors.append(
                    f"{case.id}/{cid}: unexpected unresolved cross-references: {session.inspect_cross_references()}"
                )

        elif kind == "privacy_diagnostic_redaction":
            canaries = case.definition.get("privacy_canaries")
            if not isinstance(canaries, Mapping):
                errors.append(f"{case.id}/{cid}: missing privacy_canaries")
                continue
            forbidden = canaries["forbidden_substrings"]
            record_scalars = list(_iter_decoded_strings(chk["record"]))
            if not any(token in text for token in forbidden for text in record_scalars):
                errors.append(
                    f"{case.id}/{cid}: privacy_diagnostic_redaction record contains no privacy canaries (vacuous check)"
                )
                continue
            res = contract.validate_record(chk["record"])
            if res.ok or not _matches_expected_error(
                res.errors,
                chk["expected_error_code"],
                chk.get("expected_instance_path"),
            ):
                errors.append(
                    f"{case.id}/{cid}: expected record validation failure code={chk['expected_error_code']!r} "
                    f"path={chk.get('expected_instance_path')!r}; got ok={res.ok}, errors={res.errors}"
                )
            else:
                diag_strings: list[str] = []
                for err in res.errors:
                    diag_strings.append(err.message)
                    diag_strings.extend(_iter_decoded_strings(err.details))
                for idx, token in enumerate(forbidden):
                    if any(_canary_matches_text(token, text) for text in diag_strings):
                        errors.append(
                            f"{case.id}/{cid}: privacy canary #{idx} leaked into validator error diagnostics"
                        )
        else:
            errors.append(f"{case.id}/{cid}: unsupported sequence check {kind!r}")

    # 7b. Verify any rejected-observation bad_amounts were actually exercised on a failing line & path.
    for s_name, oid, bad_amounts in pending_bad_amount_checks:
        for bad_amt in bad_amounts:
            if _typed_json_key(bad_amt) not in actual_rejected_typed_values:
                errors.append(
                    f"{case.id}/{s_name}: observation {oid} bad_amount {bad_amt!r} "
                    f"is not exercised with matching JSON type at any failing reject_stream_bytes expected_instance_path"
                )

    # 8. If case declares privacy_canaries, require BOTH surface scanning AND diagnostic redaction coverage.
    canaries = case.definition.get("privacy_canaries")
    if isinstance(canaries, Mapping):
        scan_assertions = [
            a
            for a in case.definition["assertions"]["must_stay_unknown"]
            if a.get("check") == "no_forbidden_substrings"
        ]
        if not scan_assertions:
            errors.append(
                f"{case.id}: privacy_canaries case must include at least one no_forbidden_substrings assertion"
            )
        diag_checks = [
            chk
            for chk in case.definition["assertions"]["sequence_and_replay_checks"]
            if chk.get("check") == "privacy_diagnostic_redaction"
        ]
        if not diag_checks:
            errors.append(
                f"{case.id}: privacy_canaries case must include at least one privacy_diagnostic_redaction check"
            )
        else:
            all_diag_scalars: list[str] = []
            for chk in diag_checks:
                all_diag_scalars.extend(_iter_decoded_strings(chk["record"]))
            for idx, token in enumerate(canaries["forbidden_substrings"]):
                if not any(token in text for text in all_diag_scalars):
                    errors.append(
                        f"{case.id}: privacy canary #{idx} is not exercised by any privacy_diagnostic_redaction check"
                    )

    return _redact_errors_for_case(errors, case.definition)


def validate_fixture_suite(
    fixtures_dir: Path | str | None = None,
    *,
    validator: ContractValidator | None = None,
    repo_root: Path | None = None,
) -> tuple[str, ...]:
    """Validate manifest and all 15 fixture cases offline."""
    manifest_errors = validate_fixture_manifest(fixtures_dir)
    if manifest_errors:
        return manifest_errors

    suite = load_fixture_suite(fixtures_dir)
    contract = validator or create_contract_validator()
    all_errors: list[str] = []
    for case in suite.cases:
        all_errors.extend(validate_fixture_case(case, validator=contract, repo_root=repo_root))
    return tuple(all_errors)
