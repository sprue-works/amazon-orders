"""Executable offline pytest suite for the 15-case v1 order and payment lifecycle fixtures."""

from __future__ import annotations

import copy
from decimal import Decimal
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from amazon_orders.contract import (
    StreamValidationResult,
    canonical_json,
    create_contract_validator,
)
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
    checks = [
        chk
        for chk in case.definition["assertions"]["sequence_and_replay_checks"]
        if chk["check"] == "privacy_diagnostic_redaction"
    ]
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
        assert b"\r" not in bad_stream.read_bytes()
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
        assert chk["expected_error_code"] in proc.stderr, proc.stderr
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
                "Privacy canary leaked to CLI output"
            )

    for token in canaries:
        assert any(token in text for text in exercised_scalars), (
            "Privacy canary not exercised by CLI diagnostic redaction checks"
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


def test_fixture_validator_detects_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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
        newline="\n",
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

    # 2. Case 08 privacy scanning catches HTML quotes, \uXXXX escapes, JSON integers, standalone session token,
    #    spaced PAN, tiny-exponent Decimal, zero raw canary echo in ANY diagnostic, and vacuous redaction checks.
    c08_case = copied / "cases" / "08-privacy" / "case.json"
    orig_c08 = c08_case.read_bytes()
    doc08 = json.loads(orig_c08.decode("utf-8"))
    html_canary = doc08["privacy_canaries"]["forbidden_substrings"][-1]
    html_idx = len(doc08["privacy_canaries"]["forbidden_substrings"]) - 1
    pan_canary = doc08["privacy_canaries"]["forbidden_substrings"][2]
    sess_val_canary = doc08["privacy_canaries"]["forbidden_substrings"][4]
    assert '"' in html_canary

    doc08["observations"][0]["payload"]["leaked_html"] = html_canary
    c08_case.write_text(json.dumps(doc08, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("08-privacy"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("no-privacy-canaries-leaked" in e and f"canary #{html_idx}" in e for e in errs), errs
    assert all(html_canary not in e for e in errs), errs

    # Standalone session token and spaced PAN (even inside an error-interpolated amount field)
    # must be caught and scrubbed from ALL diagnostics.
    doc08_sess = json.loads(orig_c08.decode("utf-8"))
    doc08_sess["observations"][0]["payload"]["session_token"] = sess_val_canary
    doc08_sess["observations"][1]["payload"]["amount"] = "4111 1111 1111 4242"
    c08_case.write_text(json.dumps(doc08_sess, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("08-privacy"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("canary #4" in e for e in errs), errs
    assert any("canary #2" in e for e in errs), errs
    assert all("4111 1111 1111 4242" not in e and pan_canary not in e and sess_val_canary not in e for e in errs), errs

    # Removing no_forbidden_substrings from a privacy_canaries case must fail closed.
    doc08_noscan = json.loads(orig_c08.decode("utf-8"))
    doc08_noscan["assertions"]["must_stay_unknown"] = [
        a for a in doc08_noscan["assertions"]["must_stay_unknown"] if a["check"] != "no_forbidden_substrings"
    ]
    c08_case.write_text(json.dumps(doc08_noscan, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("08-privacy"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("no_forbidden_substrings" in e for e in errs), errs

    # Tiny scientific-notation Decimal in observation payload must scan safely without memory blowup.
    doc08_tiny = json.loads(orig_c08.decode("utf-8"))
    doc08_tiny["observations"][0]["payload"]["tiny"] = "PLACEHOLDER_TINY"
    c08_case.write_text(
        json.dumps(doc08_tiny, indent=2).replace('"PLACEHOLDER_TINY"', "1e-99999999") + "\n",
        encoding="utf-8",
    )
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("08-privacy"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert errs == (), errs

    doc08_uni = json.loads(orig_c08.decode("utf-8"))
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
    assert any("no-privacy-canaries-leaked" in e and "canary #2" in e for e in errs), errs
    assert all(pan_canary not in e for e in errs), errs

    # Numeric JSON integer PAN in observation payload must also be caught.
    doc08_int = json.loads(orig_c08.decode("utf-8"))
    doc08_int["observations"][0]["payload"]["pan_int"] = int(pan_canary)
    c08_case.write_text(json.dumps(doc08_int, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("08-privacy"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("no-privacy-canaries-leaked" in e and "canary #2" in e for e in errs), errs

    # Emptying sequence_and_replay_checks or removing canaries from diagnostic records must fail.
    doc08_empty = json.loads(orig_c08.decode("utf-8"))
    doc08_empty["assertions"]["sequence_and_replay_checks"] = []
    c08_case.write_text(json.dumps(doc08_empty, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("08-privacy"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("case.json schema error" in e for e in errs), errs

    doc08_nocanary = json.loads(orig_c08.decode("utf-8"))
    doc08_nocanary["assertions"]["sequence_and_replay_checks"][0]["record"]["extensions"]["amazon"] = "plain-invalid"
    c08_case.write_text(json.dumps(doc08_nocanary, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("08-privacy"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("vacuous check" in e for e in errs), errs
    c08_case.write_bytes(orig_c08)

    # 3. Case 11 reconsideration/invalidation and seq 5 confirmed state; Case 04 null link section.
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

    c11_stream = copied / "cases" / "11-late-correction" / "expected-stream.jsonl"
    orig_c11_stream = c11_stream.read_bytes()
    c11_lines = [json.loads(line) for line in orig_c11_stream.decode("utf-8").splitlines()]
    c11_lines[4]["data"]["links"]["orders"][0]["state"] = "candidate"
    c11_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in c11_lines),
        encoding="utf-8",
        newline="\n",
    )
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("11-late-correction"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("seq5-confirmed-b-state" in e for e in errs), errs

    # Appending an extra confirmed link to oB at seq 4 alongside candidate oA must fail.
    c11_seq4 = [json.loads(line) for line in orig_c11_stream.decode("utf-8").splitlines()]
    c11_seq4[3]["data"]["links"]["orders"].append(
        {"order_id": "oB", "state": "confirmed", "basis": "related_transactions", "amount": None}
    )
    c11_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in c11_seq4),
        encoding="utf-8",
        newline="\n",
    )
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("11-late-correction"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("seq4-zero-confirmed-links" in e for e in errs), errs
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

    # 3b. Case 12 swapped order_ids at seq 3 and Case 14 emptied seq 2 link must fail.
    c12_stream = copied / "cases" / "12-shared-charge" / "expected-stream.jsonl"
    orig_c12_stream = c12_stream.read_bytes()
    c12_lines = [json.loads(line) for line in orig_c12_stream.decode("utf-8").splitlines()]
    c12_lines[2]["data"]["links"]["orders"][0]["order_id"] = "oB"
    c12_lines[2]["data"]["links"]["orders"][1]["order_id"] = "oA"
    c12_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in c12_lines),
        encoding="utf-8",
        newline="\n",
    )
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("12-shared-charge"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("seq3-oa-link-id" in e for e in errs), errs

    # Renaming oA's line l1 -> l2 in Case 12 must fail oa-keeps-overlapping-l1.
    c12_snaps = copied / "cases" / "12-shared-charge" / "expected-snapshots.json"
    orig_c12_snaps = c12_snaps.read_bytes()
    c12_l2 = [json.loads(line) for line in orig_c12_stream.decode("utf-8").splitlines()]
    c12_l2[0]["data"]["lines"][0]["id"] = "l2"
    c12_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in c12_l2),
        encoding="utf-8",
        newline="\n",
    )
    s12 = json.loads(orig_c12_snaps.decode("utf-8"))
    for rec in s12["streams"]["primary"]["active"]:
        if rec["id"] == "oA":
            rec["data"]["lines"][0]["id"] = "l2"
    c12_snaps.write_text(json.dumps(s12, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("12-shared-charge"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("oa-keeps-overlapping-l1" in e for e in errs), errs
    c12_stream.write_bytes(orig_c12_stream)
    c12_snaps.write_bytes(orig_c12_snaps)

    # Case 13 omitting parent charge link at seq 4 (collapsing rev 2 into rev 3) must fail.
    c13_stream = copied / "cases" / "13-refund-first" / "expected-stream.jsonl"
    orig_c13_stream = c13_stream.read_bytes()
    c13_lines = [json.loads(line) for line in orig_c13_stream.decode("utf-8").splitlines()]
    c13_lines[3]["data"]["links"]["charges"] = None
    c13_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in c13_lines),
        encoding="utf-8",
        newline="\n",
    )
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("13-refund-first"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("seq4-confirmed-parent-charge-id" in e for e in errs), errs
    c13_stream.write_bytes(orig_c13_stream)

    c14_stream = copied / "cases" / "14-restoration" / "expected-stream.jsonl"
    orig_c14_stream = c14_stream.read_bytes()
    c14_lines = [json.loads(line) for line in orig_c14_stream.decode("utf-8").splitlines()]
    c14_lines[1]["data"]["links"]["orders"] = []
    c14_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in c14_lines),
        encoding="utf-8",
        newline="\n",
    )
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("14-restoration"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("seq2-initial-confirmed-order-id" in e for e in errs), errs
    c14_stream.write_bytes(orig_c14_stream)

    # 4. Case 05 funding arithmetic: drift, swapped applied_tender_ids, >28-digit exact precision,
    #    and malformed expected_gross must all fail cleanly.
    c05_case = copied / "cases" / "05-mixed-coverage" / "case.json"
    c05_stream = copied / "cases" / "05-mixed-coverage" / "expected-stream.jsonl"
    c05_snaps = copied / "cases" / "05-mixed-coverage" / "expected-snapshots.json"
    orig_c05_case = c05_case.read_bytes()
    orig_c05_stream = c05_stream.read_bytes()
    orig_c05_snaps = c05_snaps.read_bytes()

    c05_lines = [json.loads(line) for line in orig_c05_stream.decode("utf-8").splitlines()]
    c05_lines[5]["data"]["totals"][1]["value"]["amount"] = "5.00"
    c05_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in c05_lines),
        encoding="utf-8",
        newline="\n",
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
        newline="\n",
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

    # High-precision discrepancy (31 digits) must not be rounded away by ambient Decimal precision.
    tiny_gross = "50.00000000000000000000000000001"
    c05_hi = [json.loads(line) for line in orig_c05_stream.decode("utf-8").splitlines()]
    c05_hi[5]["data"]["totals"][0]["value"]["amount"] = tiny_gross
    c05_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in c05_hi),
        encoding="utf-8",
        newline="\n",
    )
    s05_hi = copy.deepcopy(json.loads(orig_c05_snaps.decode("utf-8")))
    for rec in s05_hi["streams"]["primary"]["active"]:
        if rec["id"] == "o_funding_explicit":
            rec["data"]["totals"][0]["value"]["amount"] = tiny_gross
    c05_snaps.write_text(json.dumps(s05_hi, indent=2) + "\n", encoding="utf-8")
    doc05_hi = json.loads(orig_c05_case.decode("utf-8"))
    for a in doc05_hi["assertions"]["must_stay_unknown"]:
        if a["id"] == "explicit-funding-no-double-deduction":
            a["expected_gross"] = tiny_gross
    c05_case.write_text(json.dumps(doc05_hi, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("05-mixed-coverage"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("arithmetic mismatch" in e for e in errs), errs

    # Malformed expected_gross "$50.00" fails schema validation cleanly (no InvalidOperation),
    # and >4300-digit expected_gross fails with mismatch cleanly (no int_max_str_digits ValueError).
    c05_stream.write_bytes(orig_c05_stream)
    c05_snaps.write_bytes(orig_c05_snaps)
    doc05_big = json.loads(orig_c05_case.decode("utf-8"))
    for a in doc05_big["assertions"]["must_stay_unknown"]:
        if a["id"] == "explicit-funding-no-double-deduction":
            a["expected_gross"] = "5" + "0" * 4400
    c05_case.write_text(json.dumps(doc05_big, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("05-mixed-coverage"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("explicit-funding-no-double-deduction" in e and "gross" in e for e in errs), errs

    # Linking c_multi to o_gift_only via links.lines must fail expected_charge_count_for_order=0.
    c05_case.write_bytes(orig_c05_case)
    c05_ln = [json.loads(line) for line in orig_c05_stream.decode("utf-8").splitlines()]
    c05_ln[2]["data"]["links"]["lines"] = [
        {"order_id": "o_gift_only", "line_id": "l1", "state": "confirmed", "basis": "test"}
    ]
    c05_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in c05_ln),
        encoding="utf-8",
        newline="\n",
    )
    s05_ln = copy.deepcopy(json.loads(orig_c05_snaps.decode("utf-8")))
    for rec in s05_ln["streams"]["primary"]["active"]:
        if rec["id"] == "c_multi":
            rec["data"]["links"]["lines"] = c05_ln[2]["data"]["links"]["lines"]
    c05_snaps.write_text(json.dumps(s05_ln, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("05-mixed-coverage"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("gift-only-no-double-deduction" in e and "linked charges" in e for e in errs), errs
    c05_stream.write_bytes(orig_c05_stream)
    c05_snaps.write_bytes(orig_c05_snaps)

    doc05_bad = json.loads(orig_c05_case.decode("utf-8"))
    for a in doc05_bad["assertions"]["must_stay_unknown"]:
        if a["id"] == "explicit-funding-no-double-deduction":
            a["expected_gross"] = "$50.00"
    c05_case.write_text(json.dumps(doc05_bad, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("05-mixed-coverage"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("case.json schema error" in e for e in errs), errs
    c05_case.write_bytes(orig_c05_case)

    # 5. Case 06 observation payload contradicting stream amount (string OR numeric) and l1_cancelled must fail.
    c06_case = copied / "cases" / "06-changing-quantities" / "case.json"
    orig_c06_case = c06_case.read_bytes()
    doc06 = json.loads(orig_c06_case.decode("utf-8"))
    doc06["observations"][1]["payload"]["amount"] = "-99.00"
    c06_case.write_text(json.dumps(doc06, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("06-changing-quantities"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("obs-06-pending-charge" in e and "-99.00" in e for e in errs), errs

    doc06_num = json.loads(orig_c06_case.decode("utf-8"))
    doc06_num["observations"][1]["payload"]["amount"] = -99.0
    c06_case.write_text(json.dumps(doc06_num, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("06-changing-quantities"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("must be a string" in e for e in errs), errs

    doc06_can = json.loads(orig_c06_case.decode("utf-8"))
    doc06_can["observations"][2]["payload"]["l1_cancelled"] = 2
    c06_case.write_text(json.dumps(doc06_can, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("06-changing-quantities"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("l1_cancelled" in e for e in errs), errs
    c06_case.write_bytes(orig_c06_case)

    # 6. Case 07 checkpoint convergence (missed seq 1 AND skipped seq 2 after after_seq=1)
    #    and Decimal-valued extension (0.5) through cursor_resume.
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

    # Skipping seq 2 in a batch claiming after_seq=1 must fail prefix validation.
    doc07_skip = json.loads(orig_c07_case.decode("utf-8"))
    doc07_skip["assertions"]["sequence_and_replay_checks"][0]["readers"][1]["batches"][1]["after_seq"] = 1
    c07_case.write_text(json.dumps(doc07_skip, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("07-recovery"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("published prefix" in e for e in errs), errs

    # Deleting reject-malformed-money-float must fail bad_amount 18.0 typed check (not fooled by "$18.00").
    doc07_nofloat = json.loads(orig_c07_case.decode("utf-8"))
    doc07_nofloat["assertions"]["sequence_and_replay_checks"] = [
        chk
        for chk in doc07_nofloat["assertions"]["sequence_and_replay_checks"]
        if chk["id"] != "reject-malformed-money-float"
    ]
    c07_case.write_text(json.dumps(doc07_nofloat, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("07-recovery"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("bad_amount" in e and "18.0" in e for e in errs), errs

    # Prepending "$18.00" before 18.0 in reject-malformed-money-float must NOT credit unreached line 2.
    doc07_pre = json.loads(orig_c07_case.decode("utf-8"))
    checks07 = doc07_pre["assertions"]["sequence_and_replay_checks"]
    bad_cur_raw = next(c["raw_jsonl"] for c in checks07 if c["id"] == "reject-malformed-money-currency-symbol")
    for c in checks07:
        if c["id"] == "reject-malformed-money-float":
            c["raw_jsonl"] = bad_cur_raw + c["raw_jsonl"]
    c07_case.write_text(json.dumps(doc07_pre, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("07-recovery"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("bad_amount" in e and "18.0" in e for e in errs), errs

    # Replacing Case 07 interrupted stream with bare "{" must fail prefix/checkpoint recovery check.
    doc07_trunc = json.loads(orig_c07_case.decode("utf-8"))
    for c in doc07_trunc["assertions"]["sequence_and_replay_checks"]:
        if c["id"] == "reject-interrupted-partial-final-record":
            c["raw_jsonl"] = "{"
    c07_case.write_text(json.dumps(doc07_trunc, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("07-recovery"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("expected_applied_before_error" in e for e in errs), errs
    c07_case.write_bytes(orig_c07_case)

    c07_lines = [json.loads(line) for line in orig_c07_stream.decode("utf-8").splitlines()]
    c07_lines[4]["extensions"] = {"test_ns": {"weight": 0.5}}
    c07_stream.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in c07_lines),
        encoding="utf-8",
        newline="\n",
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

    # 7. Case 02 contract-valid duplicate replay (including cursor_resume) and leap-second timestamp.
    c02_case = copied / "cases" / "02-subscription" / "case.json"
    c02_stream = copied / "cases" / "02-subscription" / "expected-stream.jsonl"
    c02_snaps = copied / "cases" / "02-subscription" / "expected-snapshots.json"
    orig_c02_case = c02_case.read_bytes()
    orig_c02_stream = c02_stream.read_bytes()
    orig_c02_snaps = c02_snaps.read_bytes()
    c02_rec = json.loads(orig_c02_stream.decode("utf-8").strip())
    c02_rec["observed_at"] = "2016-12-31T23:59:60Z"
    c02_line = json.dumps(c02_rec, separators=(",", ":"))
    c02_stream.write_text(c02_line + "\n" + c02_line + "\n", encoding="utf-8", newline="\n")
    s02 = json.loads(orig_c02_snaps.decode("utf-8"))
    s02["streams"]["primary"]["active"][0]["observed_at"] = "2016-12-31T23:59:60Z"
    c02_snaps.write_text(json.dumps(s02, indent=2) + "\n", encoding="utf-8")
    doc02 = json.loads(orig_c02_case.decode("utf-8"))
    doc02["observations"][0]["produces_seqs"] = [1, 1]
    doc02["observations"][0]["observed_at"] = "2016-12-31T23:59:60Z"
    doc02["streams"][0]["expected_noops"] = 1
    doc02["assertions"]["sequence_and_replay_checks"].append(
        {
            "id": "cursor-resume-with-duplicate-noop",
            "description": "cursor_resume accepts contract-valid duplicate replay.",
            "stream": "primary",
            "check": "cursor_resume",
            "after_seq": 0,
            "expected_seqs": [1, 1],
        }
    )
    c02_case.write_text(json.dumps(doc02, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("02-subscription"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert errs == (), errs

    # Invalid UTF-8 bytes in a stream file must return a clean contract error, not raise.
    c02_case.write_bytes(orig_c02_case)
    c02_snaps.write_bytes(orig_c02_snaps)
    c02_stream.write_bytes(b"\xff\xfe\n")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("02-subscription"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("invalid_utf8" in e for e in errs), errs
    c02_stream.write_bytes(orig_c02_stream)

    # 8. Case 09 field_absent rejects invalid escape after missing prefix, missing parent, and missing repo_root.
    c09_case = copied / "cases" / "09-portability" / "case.json"
    orig_c09_case = c09_case.read_bytes()

    doc09_esc = json.loads(orig_c09_case.decode("utf-8"))
    doc09_esc["assertions"]["must_stay_unknown"][2]["path"] = "/extensions/bad~2escape"
    c09_case.write_text(json.dumps(doc09_esc, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("09-portability"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("Invalid RFC 6901 escape" in e for e in errs), errs

    doc09_parent = json.loads(orig_c09_case.decode("utf-8"))
    doc09_parent["assertions"]["must_stay_unknown"][2]["path"] = "/data/linkz/orders"
    c09_case.write_text(json.dumps(doc09_parent, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("09-portability"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("parent container" in e for e in errs), errs
    c09_case.write_bytes(orig_c09_case)

    # Missing reference artifact under an arbitrary repo_root returns an error tuple instead of FileNotFoundError.
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("09-portability"),
        validator=VALIDATOR,
        repo_root=tmp_path,
    )
    assert any("missing reference artifact" in e for e in errs), errs

    # 9. Invalid RFC 6901 pointer, independent vacuous-schema mutations, incompatible link operands,
    #    and missing required case.json keys must each fail cleanly.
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

    # Separate mutation A: empty exact_replay_noop seqs alone.
    doc01_empty_seqs = json.loads(orig_c01_case.decode("utf-8"))
    doc01_empty_seqs["assertions"]["sequence_and_replay_checks"][0]["seqs"] = []
    c01_case.write_text(json.dumps(doc01_empty_seqs, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("01-delivery-groups"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("case.json schema error" in e for e in errs), errs

    # Separate mutation B: missing kind on entity_count alone.
    doc01_no_kind = json.loads(orig_c01_case.decode("utf-8"))
    del doc01_no_kind["assertions"]["must_stay_unknown"][0]["kind"]
    c01_case.write_text(json.dumps(doc01_no_kind, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("01-delivery-groups"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("case.json schema error" in e for e in errs), errs

    # Separate mutation C: incompatible link assertion targeting an order (no KeyError).
    doc01_bad_link = json.loads(orig_c01_case.decode("utf-8"))
    doc01_bad_link["assertions"]["must_stay_unknown"].append(
        {
            "id": "invalid-link-on-order",
            "description": "Orders do not have data.links.",
            "stream": "primary",
            "check": "link_count",
            "target": {"kind": "order", "id": "o1"},
            "link_section": "orders",
            "expected_count": 0,
        }
    )
    c01_case.write_text(json.dumps(doc01_bad_link, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("01-delivery-groups"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("case.json schema error" in e for e in errs), errs

    # Separate mutation D: mismatched link_section/target_field on no_link_to.
    doc01_bad_field = json.loads(orig_c01_case.decode("utf-8"))
    doc01_bad_field["assertions"]["must_stay_unknown"].append(
        {
            "id": "mismatched-link-field",
            "description": "orders section must pair with order_id.",
            "stream": "primary",
            "check": "no_link_to",
            "target": {"kind": "charge", "id": "c1"},
            "link_section": "orders",
            "target_field": "charge_id",
            "target_value": "o1",
        }
    )
    c01_case.write_text(json.dumps(doc01_bad_field, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("01-delivery-groups"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("case.json schema error" in e for e in errs), errs

    # Malformed non-object item in Case 01 transactions array returns an error tuple (no AttributeError).
    doc01_null_tx = json.loads(orig_c01_case.decode("utf-8"))
    doc01_null_tx["observations"][1]["payload"]["transactions"] = [None]
    c01_case.write_text(json.dumps(doc01_null_tx, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("01-delivery-groups"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("must be an object" in e for e in errs), errs

    # Missing required key in case.json must return validation errors via validate_fixture_suite (no KeyError).
    doc01_missing = json.loads(orig_c01_case.decode("utf-8"))
    del doc01_missing["expected_snapshots_file"]
    c01_case.write_text(json.dumps(doc01_missing, indent=2) + "\n", encoding="utf-8")
    suite_errs = validate_fixture_suite(copied, validator=VALIDATOR, repo_root=REPO_ROOT)
    assert any("expected_snapshots_file" in e for e in suite_errs), suite_errs
    c01_case.write_bytes(orig_c01_case)

    # Integral Decimal (1.0) in expected_active works identically to integer 1.
    c01_text = orig_c01_case.decode("utf-8").replace('"expected_active": 1,', '"expected_active": 1.0,', 1)
    c01_case.write_text(c01_text, encoding="utf-8")
    assert (
        validate_fixture_case(
            load_fixture_suite(copied).get_case("01-delivery-groups"),
            validator=VALIDATOR,
            repo_root=REPO_ROOT,
        )
        == ()
    )
    c01_case.write_bytes(orig_c01_case)

    # Invalid UTF-8 in expected-snapshots.json and manifest.json returns clean errors (no UnicodeDecodeError).
    c01_snaps.write_bytes(b"\xff\xfe\n")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("01-delivery-groups"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("Invalid UTF-8" in e for e in errs), errs
    c01_snaps.write_bytes(orig_c01_snaps)

    # Shallow relative fixtures_dir (e.g. "v1" from fixtures/) must not raise IndexError.
    monkeypatch.chdir(REPO_ROOT / "fixtures")
    assert validate_fixture_case(
        load_fixture_suite("v1").get_case("09-portability"),
        validator=VALIDATOR,
    ) == ()

    # 10. Dropping a case from manifest.json or corrupting UTF-8 must fail manifest validation cleanly.
    manifest_path = copied / "manifest.json"
    orig_manifest = manifest_path.read_bytes()
    manifest_path.write_bytes(b"\xff\xfe\n")
    assert any("Invalid UTF-8" in e for e in validate_fixture_manifest(copied))
    manifest_path.write_bytes(orig_manifest)

    manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_doc["cases"] = manifest_doc["cases"][:-1]
    manifest_path.write_text(json.dumps(manifest_doc, indent=2) + "\n", encoding="utf-8")
    m_errs = validate_fixture_manifest(copied)
    assert len(m_errs) > 0


def test_round5_targeted_regression_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression coverage for the 7 owner-approved targeted Round 5 fixes."""
    copied = tmp_path / "v1"
    shutil.copytree(default_fixtures_dir(), copied)

    # 1. Malformed Case 08 case.json with a duplicate key equal to a privacy canary must not echo the canary.
    c08_case = copied / "cases" / "08-privacy" / "case.json"
    orig_c08 = c08_case.read_bytes()
    canary = json.loads(orig_c08.decode("utf-8"))["privacy_canaries"]["forbidden_substrings"][1]
    dup_json = '{"' + canary + '": 1, "' + canary + '": 2}\n'
    c08_case.write_text(dup_json, encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("08-privacy"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("duplicate_key" in e for e in errs), errs
    assert all(canary not in e for e in errs), errs
    c08_case.write_bytes(orig_c08)

    # 2. Non-string unhashable elements in order_refs (Case 05) and withdrawn_links (Case 14) return errors (no TypeError).
    c05_case = copied / "cases" / "05-mixed-coverage" / "case.json"
    orig_c05 = c05_case.read_bytes()
    doc05 = json.loads(orig_c05.decode("utf-8"))
    for obs in doc05["observations"]:
        if obs["kind"] == "payment_events" and "order_refs" in obs.get("payload", {}):
            obs["payload"]["order_refs"] = [{}]
            break
    c05_case.write_text(json.dumps(doc05, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("05-mixed-coverage"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("order_refs[0] must be a string" in e for e in errs), errs
    c05_case.write_bytes(orig_c05)

    c14_case = copied / "cases" / "14-restoration" / "case.json"
    orig_c14 = c14_case.read_bytes()
    doc14 = json.loads(orig_c14.decode("utf-8"))
    for obs in doc14["observations"]:
        if "withdrawn_links" in obs.get("payload", {}):
            obs["payload"]["withdrawn_links"] = [{}]
            break
    c14_case.write_text(json.dumps(doc14, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("14-restoration"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("withdrawn_links[0] must be a string" in e for e in errs), errs
    c14_case.write_bytes(orig_c14)

    # 3. Case 07 interrupted-read recovery checks res.applied / res.streams directly AND prefix content fidelity.
    c07_case = copied / "cases" / "07-recovery" / "case.json"
    orig_c07 = c07_case.read_bytes()
    doc07 = json.loads(orig_c07.decode("utf-8"))
    for chk in doc07["assertions"]["sequence_and_replay_checks"]:
        if chk["id"] == "reject-interrupted-partial-final-record":
            chk["raw_jsonl"] = chk["raw_jsonl"].replace('"status":"placed"', '"status":"cancelled"', 1)
            break
    c07_case.write_text(json.dumps(doc07, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("07-recovery"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("interrupted prefix records do not match published stream prefix" in e for e in errs), errs
    c07_case.write_bytes(orig_c07)

    # Also verify a validate_stream regression returning partial_final_record with applied=0 and streams=() fails.
    real_validate_stream = VALIDATOR.validate_stream

    def _zero_applied_on_partial(*args: object, **kwargs: object) -> StreamValidationResult:
        res = real_validate_stream(*args, **kwargs)
        if not res.ok and any(e.code == "partial_final_record" for e in res.errors):
            return StreamValidationResult(
                ok=False,
                errors=res.errors,
                applied=0,
                noops=0,
                unresolved_references=(),
                streams=(),
            )
        return res

    monkeypatch.setattr(VALIDATOR, "validate_stream", _zero_applied_on_partial)
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("07-recovery"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("interrupted validate_stream applied=0" in e for e in errs), errs
    assert any("interrupted validate_stream retained checkpoint max_seq=0" in e for e in errs), errs
    monkeypatch.undo()

    # 4. Case 11 seq 4 must reject adding confirmed links.lines or links.delivery_groups during its candidate-only phase.
    c11_stream = copied / "cases" / "11-late-correction" / "expected-stream.jsonl"
    orig_c11_stream = c11_stream.read_bytes()
    c11_lines = orig_c11_stream.decode("utf-8").splitlines()
    seq4_rec = json.loads(c11_lines[3])
    seq4_rec["data"]["links"]["lines"] = [
        {
            "order_id": "oA",
            "line_id": "l1",
            "state": "confirmed",
            "basis": "order_details",
            "amount": None,
        }
    ]
    c11_lines[3] = canonical_json(seq4_rec)
    c11_stream.write_text("\n".join(c11_lines) + "\n", encoding="utf-8", newline="\n")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("11-late-correction"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("seq4-null-line-links" in e for e in errs), errs
    c11_stream.write_bytes(orig_c11_stream)

    c11_lines_dg = orig_c11_stream.decode("utf-8").splitlines()
    seq4_rec_dg = json.loads(c11_lines_dg[3])
    seq4_rec_dg["data"]["links"]["delivery_groups"] = []
    c11_lines_dg[3] = canonical_json(seq4_rec_dg)
    c11_stream.write_text("\n".join(c11_lines_dg) + "\n", encoding="utf-8", newline="\n")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("11-late-correction"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("seq4-null-delivery-group-links" in e for e in errs), errs
    c11_stream.write_bytes(orig_c11_stream)

    # 5. Case 15 missing-stream-info fail-closed check targets the new store ('store-new'), not stale 'store-old'.
    c15_doc = SUITE.get_case("15-empty-replacement-stream").definition
    unverified_chks = [
        c
        for c in c15_doc["assertions"]["sequence_and_replay_checks"]
        if c["id"] == "reject-unverified-empty-without-stream-info"
    ]
    assert len(unverified_chks) == 1
    assert unverified_chks[0]["expect_store_id"] == "store-new"

    # 6. Schema rejects an empty intermediate_checks entry lacking both expected_unresolved_references and entity_assertions.
    c11_case = copied / "cases" / "11-late-correction" / "case.json"
    orig_c11_case = c11_case.read_bytes()
    doc11 = json.loads(orig_c11_case.decode("utf-8"))
    doc11["streams"][0]["intermediate_checks"].append(
        {"after_seq": 1, "description": "Vacuous empty intermediate check"}
    )
    c11_case.write_text(json.dumps(doc11, indent=2) + "\n", encoding="utf-8")
    errs = validate_fixture_case(
        load_fixture_suite(copied).get_case("11-late-correction"),
        validator=VALIDATOR,
        repo_root=REPO_ROOT,
    )
    assert any("case.json schema error" in e for e in errs), errs
    c11_case.write_bytes(orig_c11_case)

    # 7. canonical_json serializes diagnostic records carrying exact Decimal extension values cleanly.
    c08_chk = next(
        chk
        for chk in SUITE.get_case("08-privacy").definition["assertions"]["sequence_and_replay_checks"]
        if chk["check"] == "privacy_diagnostic_redaction"
    )
    rec_with_decimal = copy.deepcopy(c08_chk["record"])
    rec_with_decimal["x_weight"] = Decimal("0.5")
    serialized = canonical_json(rec_with_decimal)
    assert '"x_weight":0.5' in serialized
