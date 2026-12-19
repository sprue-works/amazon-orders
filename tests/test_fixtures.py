"""Executable offline pytest suite for the stateless v1 synthetic snapshot fixtures."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest

from amazon_orders.contract import canonical_json, create_contract_validator
from amazon_orders.fixtures import (
    EXPECTED_CASE_COUNT,
    EXPECTED_NEGATIVE_COUNT,
    FixtureCase,
    NegativeFixtureCase,
    load_fixture_suite,
    validate_fixture_case,
    validate_fixture_manifest,
    validate_fixture_suite,
    validate_negative_case,
)
from amazon_orders.fixtures.suite import _iter_decoded_strings

REPO_ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = create_contract_validator()
SUITE = load_fixture_suite()


def _snapshot_params() -> list[tuple[str, dict[str, object], Path]]:
    params: list[tuple[str, dict[str, object], Path]] = []
    for case in SUITE.cases:
        for spec in case.definition["snapshots"]:
            params.append((f"{case.id}:{spec['name']}", spec, case.case_dir))
    return params


def test_fixture_manifest_and_full_suite_valid() -> None:
    assert validate_fixture_manifest() == ()
    assert len(SUITE.cases) == EXPECTED_CASE_COUNT
    assert len(SUITE.negative_cases) == EXPECTED_NEGATIVE_COUNT
    assert [c.number for c in SUITE.cases] == list(range(1, EXPECTED_CASE_COUNT + 1))
    assert validate_fixture_suite(validator=VALIDATOR, repo_root=REPO_ROOT) == ()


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
        "10-shared-charge",
    ]
    assert invariants == [
        "07-privacy",
        "08-portability",
        "09-sparse-receipt",
    ]


@pytest.mark.parametrize("case", SUITE.cases, ids=lambda c: c.id)
def test_positive_fixture_case_valid(case: FixtureCase) -> None:
    errors = validate_fixture_case(case, validator=VALIDATOR, repo_root=REPO_ROOT)
    assert errors == (), "\n".join(errors)


@pytest.mark.parametrize("neg", SUITE.negative_cases, ids=lambda n: n.id)
def test_negative_fixture_vector_rejected(neg: NegativeFixtureCase) -> None:
    errors = validate_negative_case(neg, validator=VALIDATOR)
    assert errors == (), "\n".join(errors)


@pytest.mark.parametrize(
    ("label", "spec", "case_dir"),
    _snapshot_params(),
    ids=[item[0] for item in _snapshot_params()],
)
def test_cli_validates_every_positive_fixture_snapshot(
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
            str(case_dir / str(spec["file"])),
            "--expect-source",
            str(spec["source"]),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"{label}: stderr={proc.stderr!r}"
    assert proc.stderr == ""
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert payload["records_validated"] == spec["expected_record_count"]
    assert payload["unresolved_references"] == len(spec["expected_unresolved_references"])  # type: ignore[arg-type]


@pytest.mark.parametrize("neg", SUITE.negative_cases, ids=lambda n: n.id)
def test_cli_rejects_every_negative_fixture_vector(neg: NegativeFixtureCase) -> None:
    cmd = [
        sys.executable,
        "-m",
        "amazon_orders.contract.cli",
        "--stream",
        str(neg.file_path),
    ]
    if neg.expect_source is not None:
        cmd.extend(["--expect-source", neg.expect_source])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert proc.returncode != 0
    assert proc.stdout == ""
    assert neg.expected_error_code in proc.stderr, proc.stderr


def test_privacy_case_cli_diagnostics_never_leak_canaries(tmp_path: Path) -> None:
    case = SUITE.get_case("07-privacy")
    privacy = case.definition["privacy_canaries"]
    canaries = privacy["forbidden_substrings"]
    checks = privacy["diagnostic_redaction_records"]
    assert len(checks) > 0

    exercised_scalars: list[str] = []
    for idx, chk in enumerate(checks):
        exercised_scalars.extend(_iter_decoded_strings(chk["record"]))
        bad_stream = tmp_path / f"bad-{idx}.jsonl"
        bad_stream.write_text(
            canonical_json(chk["record"]) + "\n",
            encoding="utf-8",
            newline="\n",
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
        assert proc.stdout == ""
        assert chk["expected_error_code"] in proc.stderr, proc.stderr
        for token in canaries:
            assert token not in proc.stderr, "Privacy canary leaked to CLI stderr"
            assert token not in proc.stdout, "Privacy canary leaked to CLI stdout"

    for token in canaries:
        assert any(token in text for text in exercised_scalars), (
            "Privacy canary not exercised by CLI diagnostic redaction checks"
        )
