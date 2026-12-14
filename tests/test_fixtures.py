"""Executable offline pytest suite for the 15-case v1 order and payment lifecycle fixtures."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from amazon_orders.contract import create_contract_validator
from amazon_orders.fixtures import (
    EXPECTED_CASE_COUNT,
    FixtureCase,
    default_fixtures_dir,
    load_fixture_suite,
    validate_fixture_case,
    validate_fixture_manifest,
    validate_fixture_suite,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = create_contract_validator()
SUITE = load_fixture_suite()


def _stream_params() -> list[tuple[str, dict[str, object], Path]]:
    params: list[tuple[str, dict[str, object], Path]] = []
    for case in SUITE.cases:
        for spec in case.definition["streams"]:
            params.append((f"{case.id}:{spec['name']}", spec, case.case_dir))
    return params


def test_fixture_manifest_valid_and_complete() -> None:
    assert validate_fixture_manifest() == ()
    assert len(SUITE.cases) == EXPECTED_CASE_COUNT
    assert [c.number for c in SUITE.cases] == list(range(1, EXPECTED_CASE_COUNT + 1))
    assert SUITE.manifest["synthetic_only"] is True
    assert SUITE.manifest["contract_version"] == 1


def test_observed_patterns_separated_from_hypotheses_and_invariants() -> None:
    observed = [c.id for c in SUITE.cases if c.evidence_status == "observed_pattern"]
    hypotheses = [c.id for c in SUITE.cases if c.evidence_status == "hypothesis"]
    invariants = [c.id for c in SUITE.cases if c.evidence_status == "contract_invariant"]

    assert observed == [
        "01-delivery-groups",
        "02-subscription",
        "03-replacement-vs-refund",
    ]
    assert hypotheses == [
        "04-ambiguous-twins",
        "05-mixed-coverage",
        "06-changing-quantities",
        "11-late-correction",
        "12-shared-charge",
        "13-refund-first",
    ]
    assert invariants == [
        "07-recovery",
        "08-privacy",
        "09-portability",
        "10-sparse-receipt",
        "14-restoration",
        "15-empty-replacement-stream",
    ]

    for case in SUITE.cases:
        assert case.definition["synthetic_only"] is True
        if case.evidence_status == "observed_pattern":
            assert case.phase0_observed is True
        else:
            assert case.phase0_observed is False
        if case.evidence_status == "hypothesis":
            assert isinstance(case.definition["hypothesis_notes"], str)
            assert len(case.definition["hypothesis_notes"]) > 0


@pytest.mark.parametrize("case", SUITE.cases, ids=lambda c: c.id)
def test_fixture_case_valid(case: FixtureCase) -> None:
    errors = validate_fixture_case(case, validator=VALIDATOR, repo_root=REPO_ROOT)
    assert errors == (), "\n".join(errors)


def test_full_fixture_suite_passes_offline() -> None:
    errors = validate_fixture_suite(validator=VALIDATOR, repo_root=REPO_ROOT)
    assert errors == (), "\n".join(errors)


@pytest.mark.parametrize(
    ("label", "spec", "case_dir"),
    _stream_params(),
    ids=[item[0] for item in _stream_params()],
)
def test_cli_validates_every_fixture_stream(
    label: str,
    spec: dict[str, object],
    case_dir: Path,
) -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "amazon_orders.contract.cli",
            "--stream",
            str(case_dir / str(spec["stream_file"])),
            "--stream-info",
            str(case_dir / str(spec["stream_info_file"])),
            "--expect-source",
            str(spec["source"]),
            "--expect-store-id",
            str(spec["store_id"]),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"{label}: stderr={proc.stderr!r}"
    assert proc.stderr == ""
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert payload["records_applied"] == spec["expected_applied"]
    assert payload["records_noop"] == spec["expected_noops"]
    assert payload["unresolved_references"] == len(spec["expected_unresolved_references"])  # type: ignore[arg-type]


def test_case08_cli_diagnostics_do_not_leak_privacy_canaries(tmp_path: Path) -> None:
    case = SUITE.get_case("08-privacy")
    canaries = case.definition["privacy_canaries"]["forbidden_substrings"]
    checks = case.definition["assertions"]["sequence_and_replay_checks"]

    for idx, chk in enumerate(checks):
        assert chk["check"] == "privacy_diagnostic_redaction"
        bad_stream = tmp_path / f"bad-{idx}.jsonl"
        bad_stream.write_text(
            json.dumps(chk["record"], ensure_ascii=False, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "amazon_orders.contract.cli",
                "--stream",
                str(bad_stream),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0
        combined = proc.stdout + "\n" + proc.stderr
        for token in canaries:
            assert token not in combined, f"Privacy canary {token!r} leaked to CLI output"


def test_case09_reuses_issue2_reference_stream_byte_for_byte() -> None:
    case = SUITE.get_case("09-portability")
    assert (case.case_dir / "expected-stream-amazon.jsonl").read_bytes() == (
        REPO_ROOT / "examples" / "reference-stream.jsonl"
    ).read_bytes()
    assert (case.case_dir / "expected-stream-info-amazon.json").read_bytes() == (
        REPO_ROOT / "examples" / "reference-stream-info.json"
    ).read_bytes()


def test_case15_cli_empty_replacement_stream_rejects_old_store_and_accepts_new() -> None:
    case = SUITE.get_case("15-empty-replacement-stream")
    stream_file = case.case_dir / "expected-stream-replacement.jsonl"
    info_file = case.case_dir / "expected-stream-info-replacement.json"

    rejected = subprocess.run(
        [
            sys.executable,
            "-m",
            "amazon_orders.contract.cli",
            "--stream",
            str(stream_file),
            "--stream-info",
            str(info_file),
            "--expect-source",
            "amazon",
            "--expect-store-id",
            "store-old",
            "--after-seq",
            "0",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert rejected.returncode != 0
    assert "store_id_mismatch" in rejected.stderr

    accepted = subprocess.run(
        [
            sys.executable,
            "-m",
            "amazon_orders.contract.cli",
            "--stream",
            str(stream_file),
            "--stream-info",
            str(info_file),
            "--expect-source",
            "amazon",
            "--expect-store-id",
            "store-new",
            "--after-seq",
            "0",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert accepted.returncode == 0, accepted.stderr
    assert json.loads(accepted.stdout)["records_applied"] == 0


def test_fixture_validator_detects_regressions(tmp_path: Path) -> None:
    """Negative meta-tests proving the offline fixture validator catches broken fixtures."""
    copied = tmp_path / "fixtures-v1"
    shutil.copytree(default_fixtures_dir(), copied)
    assert validate_fixture_suite(copied, validator=VALIDATOR, repo_root=REPO_ROOT) == ()

    # 1. Mutating an unknown-fact field (Case 01 delivery_groups link) must fail.
    c01_stream = copied / "cases" / "01-delivery-groups" / "expected-stream.jsonl"
    orig_c01_stream = c01_stream.read_bytes()
    orig_c01_snaps = (copied / "cases" / "01-delivery-groups" / "expected-snapshots.json").read_bytes()
    lines = [json.loads(line) for line in orig_c01_stream.decode("utf-8").splitlines()]
    lines[1]["data"]["links"]["delivery_groups"] = [
        {"order_id": "o1", "delivery_group_id": "dg1", "state": "confirmed", "basis": "guessed"}
    ]
    c01_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in lines),
        encoding="utf-8",
    )
    snaps = json.loads(orig_c01_snaps.decode("utf-8"))
    snaps["streams"]["primary"]["active"][0] = lines[1]  # ('charge', 'c1') sorts before ('order', 'o1')
    (copied / "cases" / "01-delivery-groups" / "expected-snapshots.json").write_text(
        json.dumps(snaps, indent=2) + "\n",
        encoding="utf-8",
    )
    suite_mut = load_fixture_suite(copied)
    errs = validate_fixture_case(suite_mut.get_case("01-delivery-groups"), validator=VALIDATOR, repo_root=REPO_ROOT)
    assert any("charge-delivery-groups-null" in e for e in errs), errs
    c01_stream.write_bytes(orig_c01_stream)
    (copied / "cases" / "01-delivery-groups" / "expected-snapshots.json").write_bytes(orig_c01_snaps)

    # 2. Leaking a privacy canary into Case 08 observations must fail.
    c08_case = copied / "cases" / "08-privacy" / "case.json"
    orig_c08 = c08_case.read_bytes()
    doc = json.loads(orig_c08.decode("utf-8"))
    canary = doc["privacy_canaries"]["forbidden_substrings"][0]
    doc["observations"][0]["payload"]["leaked"] = canary
    c08_case.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("08-privacy"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("no-privacy-canaries-leaked" in e for e in errs), errs
    c08_case.write_bytes(orig_c08)

    # 3. Wrong reconsidered_order_ids in Case 11 must fail.
    c11_snaps = copied / "cases" / "11-late-correction" / "expected-snapshots.json"
    orig_c11 = c11_snaps.read_bytes()
    doc11 = json.loads(orig_c11.decode("utf-8"))
    doc11["streams"]["primary"]["reconsidered_order_ids"] = ["oA"]
    c11_snaps.write_text(json.dumps(doc11, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("11-late-correction"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("reconsidered_order_ids" in e for e in errs), errs
    c11_snaps.write_bytes(orig_c11)

    # 4. Double-deduction arithmetic drift in Case 05 must fail.
    c05_stream = copied / "cases" / "05-mixed-coverage" / "expected-stream.jsonl"
    c05_snaps = copied / "cases" / "05-mixed-coverage" / "expected-snapshots.json"
    orig_c05_stream = c05_stream.read_bytes()
    orig_c05_snaps = c05_snaps.read_bytes()
    c05_lines = [json.loads(line) for line in orig_c05_stream.decode("utf-8").splitlines()]
    c05_lines[5]["data"]["totals"][1]["value"]["amount"] = "5.00"  # double-deducted 20.00 gift
    c05_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in c05_lines),
        encoding="utf-8",
    )
    s05 = copy.deepcopy(json.loads(orig_c05_snaps.decode("utf-8")))
    for rec in s05["streams"]["primary"]["active"]:
        if rec["id"] == "o_funding_explicit":
            rec["data"]["totals"][1]["value"]["amount"] = "5.00"
    c05_snaps.write_text(json.dumps(s05, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("05-mixed-coverage"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("explicit-funding-no-double-deduction" in e for e in errs), errs
    c05_stream.write_bytes(orig_c05_stream)
    c05_snaps.write_bytes(orig_c05_snaps)

    # 5. Invalid UTF-8 bytes in a stream file must return a clean contract error, not raise.
    c02_stream = copied / "cases" / "02-subscription" / "expected-stream.jsonl"
    orig_c02 = c02_stream.read_bytes()
    c02_stream.write_bytes(b"\xff\xfe\n")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("02-subscription"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("invalid_utf8" in e for e in errs), errs
    c02_stream.write_bytes(orig_c02)

    # 6. Dropping a case from manifest.json must fail manifest validation.
    manifest_path = copied / "manifest.json"
    manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_doc["cases"] = manifest_doc["cases"][:-1]
    manifest_path.write_text(json.dumps(manifest_doc, indent=2) + "\n", encoding="utf-8")
    m_errs = validate_fixture_manifest(copied)
    assert len(m_errs) > 0
