"""Offline keep-only HTML sanitization CLI wrapper (Cyclopts)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Annotated

import cyclopts

from .sanitizer import (
    AuditFinding,
    SanitizationAuditError,
    SanitizationError,
    SanitizeOptions,
    sanitize_files,
)

app = cyclopts.App(
    name="amazon-orders-sanitize",
    help=(
        "Sanitize locally saved Amazon HTML pages offline using a default-deny "
        "(keep-only) allowlist into neutral page-NNN.html files in a separate "
        "output directory, with deterministic synthetic IDs and an independent "
        "fail-closed allowlist audit. Pass '--' before input filenames starting "
        "with a hyphen."
    ),
    print_error=False,
    exit_on_error=False,
)


def _format_audit_finding(finding: AuditFinding) -> str:
    parts: list[str] = []
    if finding.filename:
        parts.append(finding.filename)
    if finding.line is not None and f"line {finding.line}" not in finding.message:
        parts.append(f"line {finding.line}")
    loc = f" ({', '.join(parts)})" if parts else ""
    return f"audit error [{finding.code}]{loc}: {finding.message}\n"


@app.default
def sanitize_command(
    *files: Annotated[
        Path,
        cyclopts.Parameter(help="One or more local HTML files to sanitize."),
    ],
    out: Annotated[
        Path,
        cyclopts.Parameter(
            name=("--out", "-o"),
            help=(
                "Target output directory for sanitized page-NNN.html files. Never "
                "mutates inputs in place; refuses paths inside a git repository "
                "unless --allow-repo-output is passed."
            ),
        ),
    ],
    allow_repo_output: Annotated[
        bool,
        cyclopts.Parameter(
            name="--allow-repo-output",
            help="Explicitly allow writing sanitized outputs inside a git repository.",
        ),
    ] = False,
    redact_term: Annotated[
        tuple[str, ...],
        cyclopts.Parameter(
            name="--redact-term",
            help=(
                "Extra belt-and-braces audit term that fails the run if it survives "
                "anywhere in the sanitized output (repeatable)."
            ),
        ),
    ] = (),
) -> None:
    """Sanitize one or more local HTML files offline using strict default-deny rules."""
    if not files:
        sys.stderr.write("error: at least one input HTML file must be provided.\n")
        raise SystemExit(1)

    options = SanitizeOptions(
        strict_audit=True,
        extra_redact_terms=redact_term,
    )

    try:
        result = sanitize_files(
            files,
            out_dir=out,
            allow_repo_output=allow_repo_output,
            options=options,
        )
    except SanitizationAuditError as exc:
        for finding in exc.findings:
            sys.stderr.write(_format_audit_finding(finding))
        raise SystemExit(1) from exc
    except SanitizationError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1) from exc
    except ValueError as exc:
        sys.stderr.write("error: invalid sanitization input or argument.\n")
        raise SystemExit(1) from exc
    except OSError as exc:
        detail = exc.strerror or type(exc).__name__
        if exc.filename is None and str(exc):
            detail = str(exc)
        sys.stderr.write(f"error: {detail}\n")
        raise SystemExit(1) from exc

    sys.stdout.write(
        json.dumps(
            {
                "ok": True,
                "files_processed": len(result.files),
                "outputs": [str(item.output_path) for item in result.files],
                "order_ids_mapped": result.order_ids_mapped,
                "asins_mapped": result.asins_mapped,
                "last4_mapped": result.last4_mapped,
            }
        )
        + "\n"
    )


def main() -> None:
    try:
        app()
    except cyclopts.CycloptsError as exc:
        # Avoid echoing raw CLI tokens (e.g. hyphen-leading filenames containing PII)
        sys.stderr.write(
            "error: invalid CLI arguments (pass '--' before filenames starting with '-'; "
            "run with --help for usage).\n"
        )
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
