"""Offline HTML sanitization CLI wrapper (Cyclopts)."""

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
        "Sanitize locally saved Amazon HTML pages offline (order details, "
        "printable invoices, related transactions, grocery/returns) into a "
        "separate output directory with deterministic cross-file pseudonymization "
        "and a fail-closed post-sanitization privacy audit."
    ),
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
                "Target output directory for sanitized HTML files. Never mutates "
                "inputs in place; refuses paths inside a git repository unless "
                "--allow-repo-output is passed."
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
    keep_titles: Annotated[
        bool,
        cyclopts.Parameter(
            name="--keep-titles",
            help="Keep product titles instead of replacing them with 'Sample Item N'.",
        ),
    ] = False,
    redact_term: Annotated[
        tuple[str, ...],
        cyclopts.Parameter(
            name="--redact-term",
            help="Additional literal sensitive term to redact anywhere in the HTML (repeatable).",
        ),
    ] = (),
) -> None:
    """Sanitize one or more local HTML files offline into a separate output directory."""
    if not files:
        sys.stderr.write("error: at least one input HTML file must be provided.\n")
        raise SystemExit(1)

    options = SanitizeOptions(
        scrub_titles=not keep_titles,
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
    except (SanitizationError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1) from exc
    except OSError as exc:
        # Never echo arbitrary OSError filenames that might carry PII/order IDs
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
                "titles_mapped": result.titles_mapped,
                "last4_mapped": result.last4_mapped,
                "tracking_numbers_mapped": result.tracking_numbers_mapped,
                "sellers_mapped": result.sellers_mapped,
            }
        )
        + "\n"
    )


def main() -> None:
    app()


if __name__ == "__main__":
    main()
