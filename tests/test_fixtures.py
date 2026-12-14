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
from amazon_orders.fixtures.suite import _iter_decoded_strings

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


@pytest.mark.parametrize("case", SUITE.cases, ids=lambda c: c.id)
def test_fixture_case_valid(case: FixtureCase) -> None:
    errors = validate_fixture_case(case, validator=VALIDATOR, repo_root=REPO_ROOT)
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
        surfaces = [proc.stdout, proc.stderr]
        for raw_out in (proc.stdout, proc.stderr):
            stripped = raw_out.strip()
            if stripped.startswith("{") or stripped.startswith("["):
                try:
                    surfaces.extend(_iter_decoded_strings(json.loads(stripped)))
                except json.JSONDecodeError:
                    pass
        for token in canaries:
            assert all(token not in surface for surface in surfaces), (
                f"Privacy canary {token!r} leaked to CLI output"
            )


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

    # 1. Mutating an unknown-fact field (Case 01 delivery_groups link) must fail.
    c01_stream = copied / "cases" / "01-delivery-groups" / "expected-stream.jsonl"
    c01_snaps = copied / "cases" / "01-delivery-groups" / "expected-snapshots.json"
    orig_c01_stream = c01_stream.read_bytes()
    orig_c01_snaps = c01_snaps.read_bytes()
    lines = [json.loads(line) for line in orig_c01_stream.decode("utf-8").splitlines()]
    lines[1]["data"]["links"]["delivery_groups"] = [
        {"order_id": "o1", "delivery_group_id": "dg1", "state": "confirmed", "basis": "guessed"}
    ]
    c01_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in lines),
        encoding="utf-8",
    )
    snaps = json.loads(orig_c01_snaps.decode("utf-8"))
    snaps["streams"]["primary"]["active"][0] = lines[1]
    c01_snaps.write_text(json.dumps(snaps, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("01-delivery-groups"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("charge-delivery-groups-null" in e for e in errs), errs
    c01_stream.write_bytes(orig_c01_stream)
    c01_snaps.write_bytes(orig_c01_snaps)

    # 2. Leaking the HTML canary (contains quotes escaped in JSON) or a \uXXXX-escaped canary must fail.
    c08_case = copied / "cases" / "08-privacy" / "case.json"
    orig_c08 = c08_case.read_bytes()
    doc08 = json.loads(orig_c08.decode("utf-8"))
    html_canary = doc08["privacy_canaries"]["forbidden_substrings"][-1]
    assert '"' in html_canary
    doc08["observations"][0]["payload"]["leaked_html"] = html_canary
    c08_case.write_text(json.dumps(doc08, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("08-privacy"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("no-privacy-canaries-leaked" in e and html_canary in e for e in errs), errs

    # Unicode-escaped PAN canary on the JSON wire must also be caught.
    doc08_uni = json.loads(orig_c08.decode("utf-8"))
    pan_canary = doc08_uni["privacy_canaries"]["forbidden_substrings"][2]
    doc08_uni["observations"][0]["payload"]["leaked_pan"] = "PLACEHOLDER_PAN"
    escaped_pan = f"\\u{ord(pan_canary[0]):04x}{pan_canary[1:]}"
    c08_case.write_text(
        json.dumps(doc08_uni, indent=2).replace("PLACEHOLDER_PAN", escaped_pan) + "\n",
        encoding="utf-8",
    )
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("08-privacy"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("no-privacy-canaries-leaked" in e and pan_canary in e for e in errs), errs
    c08_case.write_bytes(orig_c08)

    # 3. Wrong or deleted reconsidered_order_ids / invalidated_order_ids in Case 11 must fail.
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

    doc11_del = json.loads(orig_c11.decode("utf-8"))
    del doc11_del["streams"]["primary"]["reconsidered_order_ids"]
    del doc11_del["streams"]["primary"]["invalidated_order_ids"]
    c11_snaps.write_text(json.dumps(doc11_del, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("11-late-correction"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("reconsidered_order_ids" in e for e in errs), errs
    assert any("invalidated_order_ids" in e for e in errs), errs
    c11_snaps.write_bytes(orig_c11)

    # 3b. Regressing Case 11 seq 5 state from confirmed to candidate must fail intermediate assertion,
    # and no_confirmed_link_to on a null link section (Case 04) must fail instead of vacuously passing.
    c11_stream = copied / "cases" / "11-late-correction" / "expected-stream.jsonl"
    orig_c11_stream = c11_stream.read_bytes()
    c11_lines = [json.loads(line) for line in orig_c11_stream.decode("utf-8").splitlines()]
    c11_lines[4]["data"]["links"]["orders"][0]["state"] = "candidate"
    c11_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in c11_lines),
        encoding="utf-8",
    )
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("11-late-correction"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("seq5-confirmed-b-state" in e for e in errs), errs
    c11_stream.write_bytes(orig_c11_stream)

    c04_case = copied / "cases" / "04-ambiguous-twins" / "case.json"
    orig_c04_case = c04_case.read_bytes()
    doc04 = json.loads(orig_c04_case.decode("utf-8"))
    doc04["assertions"]["must_stay_unknown"].append(
        {
            "id": "vacuous-null-link-check",
            "description": "Should fail when link section is null.",
            "stream": "primary",
            "check": "no_confirmed_link_to",
            "target": {"kind": "refund", "id": "r1"},
            "link_section": "charges",
            "target_field": "charge_id",
            "target_value": "c1",
        }
    )
    c04_case.write_text(json.dumps(doc04, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("04-ambiguous-twins"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("vacuous-null-link-check" in e and "must be a list" in e for e in errs), errs
    c04_case.write_bytes(orig_c04_case)

    # 4. Double-deduction arithmetic drift AND wrong applied_tender_ids (same 25.00 sum) in Case 05 must fail.
    c05_stream = copied / "cases" / "05-mixed-coverage" / "expected-stream.jsonl"
    c05_snaps = copied / "cases" / "05-mixed-coverage" / "expected-snapshots.json"
    orig_c05_stream = c05_stream.read_bytes()
    orig_c05_snaps = c05_snaps.read_bytes()

    c05_lines = [json.loads(line) for line in orig_c05_stream.decode("utf-8").splitlines()]
    c05_lines[5]["data"]["totals"][1]["value"]["amount"] = "5.00"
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

    # Swapping ["pt_gift", "pt_rewards"] -> ["pt_card"] keeps sum 25.00 but reverses applied funding.
    c05_swap = [json.loads(line) for line in orig_c05_stream.decode("utf-8").splitlines()]
    c05_swap[5]["data"]["totals"][1]["applied_tender_ids"] = ["pt_card"]
    c05_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in c05_swap),
        encoding="utf-8",
    )
    s05_swap = copy.deepcopy(json.loads(orig_c05_snaps.decode("utf-8")))
    for rec in s05_swap["streams"]["primary"]["active"]:
        if rec["id"] == "o_funding_explicit":
            rec["data"]["totals"][1]["applied_tender_ids"] = ["pt_card"]
    c05_snaps.write_text(json.dumps(s05_swap, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("05-mixed-coverage"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("applied_tender_ids" in e for e in errs), errs
    c05_stream.write_bytes(orig_c05_stream)
    c05_snaps.write_bytes(orig_c05_snaps)

    # 5. Checkpoint convergence rejecting readers that both skip seq 1, AND supporting Decimal extensions (0.5).
    c07_case = copied / "cases" / "07-recovery" / "case.json"
    c07_stream = copied / "cases" / "07-recovery" / "expected-stream.jsonl"
    c07_snaps = copied / "cases" / "07-recovery" / "expected-snapshots.json"
    orig_c07_case = c07_case.read_bytes()
    orig_c07_stream = c07_stream.read_bytes()
    orig_c07_snaps = c07_snaps.read_bytes()

    doc07 = json.loads(orig_c07_case.decode("utf-8"))
    for reader in doc07["assertions"]["sequence_and_replay_checks"][0]["readers"]:
        reader["batches"][0]["seqs"] = [s for s in reader["batches"][0]["seqs"] if s != 1]
    c07_case.write_text(json.dumps(doc07, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("07-recovery"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("missed published sequences [1]" in e for e in errs), errs
    c07_case.write_bytes(orig_c07_case)

    # Decimal-valued extension (0.5) must validate cleanly through cursor_resume (no json.dumps TypeError).
    c07_lines = [json.loads(line) for line in orig_c07_stream.decode("utf-8").splitlines()]
    c07_lines[4]["extensions"] = {"test_ns": {"weight": 0.5}}
    c07_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in c07_lines),
        encoding="utf-8",
    )
    s07 = json.loads(orig_c07_snaps.decode("utf-8"))
    for rec in s07["streams"]["primary"]["active"]:
        if rec["id"] == "r1":
            rec["extensions"] = {"test_ns": {"weight": 0.5}}
    c07_snaps.write_text(json.dumps(s07, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("07-recovery"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert errs == (), errs
    c07_stream.write_bytes(orig_c07_stream)
    c07_snaps.write_bytes(orig_c07_snaps)

    # 6. Contract-valid duplicate replay (expected_noops=1) and leap-second timestamps pass cleanly.
    c02_case = copied / "cases" / "02-subscription" / "case.json"
    c02_stream = copied / "cases" / "02-subscription" / "expected-stream.jsonl"
    orig_c02_case = c02_case.read_bytes()
    orig_c02_stream = c02_stream.read_bytes()
    c02_line = orig_c02_stream.decode("utf-8").strip()
    c02_stream.write_text(c02_line + "\n" + c02_line + "\n", encoding="utf-8")
    doc02 = json.loads(orig_c02_case.decode("utf-8"))
    doc02["observations"][0]["produces_seqs"] = [1, 1]
    doc02["observations"][0]["observed_at"] = "2016-12-31T23:59:60Z"
    doc02["streams"][0]["expected_noops"] = 1
    c02_case.write_text(json.dumps(doc02, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("02-subscription"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert errs == (), errs

    # Invalid UTF-8 bytes in a stream file must return a clean contract error, not raise.
    c02_case.write_bytes(orig_c02_case)
    c02_stream.write_bytes(b"\xff\xfe\n")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("02-subscription"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("invalid_utf8" in e for e in errs), errs
    c02_stream.write_bytes(orig_c02_stream)

    # 7. Invalid RFC 6901 pointer (leading zero index / bad ~ escape) and vacuous schema checks fail.
    c01_case = copied / "cases" / "01-delivery-groups" / "case.json"
    orig_c01_case = c01_case.read_bytes()

    doc01_ptr = json.loads(orig_c01_case.decode("utf-8"))
    doc01_ptr["assertions"]["must_stay_unknown"][3]["path"] = "/data/links/orders/00/amount"
    c01_case.write_text(json.dumps(doc01_ptr, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("01-delivery-groups"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("Invalid RFC 6901 array index" in e for e in errs), errs

    doc01_esc = json.loads(orig_c01_case.decode("utf-8"))
    doc01_esc["assertions"]["must_stay_unknown"][3]["path"] = "/data/links/orders/0/a~2b"
    c01_case.write_text(json.dumps(doc01_esc, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("01-delivery-groups"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("Invalid RFC 6901 escape" in e for e in errs), errs

    doc01_vacuous = json.loads(orig_c01_case.decode("utf-8"))
    doc01_vacuous["assertions"]["sequence_and_replay_checks"][0]["seqs"] = []
    del doc01_vacuous["assertions"]["must_stay_unknown"][0]["kind"]
    c01_case.write_text(json.dumps(doc01_vacuous, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("01-delivery-groups"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("case.json schema error" in e for e in errs), errs

    # Missing required key in case.json must return validation errors via validate_fixture_suite (no KeyError).
    doc01_missing = json.loads(orig_c01_case.decode("utf-8"))
    del doc01_missing["expected_snapshots_file"]
    c01_case.write_text(json.dumps(doc01_missing, indent=2) + "\n", encoding="utf-8")
    suite_errs = validate_fixture_suite(copied, validator=VALIDATOR, repo_root=REPO_ROOT)
    assert any("expected_snapshots_file" in e for e in suite_errs), suite_errs
    c01_case.write_bytes(orig_c01_case)

    # 8. Dropping a case from manifest.json must fail manifest validation.
    manifest_path = copied / "manifest.json"
    manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_doc["cases"] = manifest_doc["cases"][:-1]
    manifest_path.write_text(json.dumps(manifest_doc, indent=2) + "\n", encoding="utf-8")
    m_errs = validate_fixture_manifest(copied)
    assert len(m_errs) > 0
