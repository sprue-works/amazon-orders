"""Offline v1 stateless snapshot contract validation command wrapper (Cyclopts)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Annotated

import cyclopts

from .validator import ContractError, create_contract_validator

app = cyclopts.App(
    name="amazon-orders-validate",
    help=(
        "Compile the Draft 2020-12 v1 orders snapshot schema with explicit format "
        "assertions and validate an optional UTF-8 JSON Lines snapshot file or stdin (-)."
    ),
)


def _format_error(err: ContractError) -> str:
    if err.line is not None:
        has_line_prefix = err.message.startswith(f"Line {err.line}:")
        col = err.details.get("column")
        has_line_col_suffix = (
            isinstance(col, int)
            and not isinstance(col, bool)
            and err.message.endswith(f"(line {err.line}, column {col})")
        )
        if not has_line_prefix and not has_line_col_suffix:
            return f"error [{err.code}] (line {err.line}): {err.message}\n"
    return f"error [{err.code}]: {err.message}\n"


@app.default
def validate_command(
    *,
    stream: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--stream",
            allow_leading_hyphen=True,
            help="Path to a UTF-8 JSON Lines snapshot file, or '-' to read from stdin.",
        ),
    ] = None,
    expect_source: Annotated[
        str | None,
        cyclopts.Parameter(name="--expect-source", help="Verify expected source namespace."),
    ] = None,
) -> None:
    """Validate Draft 2020-12 v1 schema and optional JSON Lines snapshot stream offline."""
    try:
        validator = create_contract_validator()
    except Exception as exc:  # pragma: no cover - defensive compile guard
        sys.stderr.write(f"error: failed to compile v1 schema: {exc}\n")
        raise SystemExit(1) from exc

    if stream is None:
        if expect_source is not None:
            sys.stderr.write("error [invalid_arguments]: --expect-source requires --stream\n")
            raise SystemExit(1)
        sys.stdout.write(
            json.dumps(
                {
                    "ok": True,
                    "schemas_compiled": ["orders-v1.schema.json"],
                }
            )
            + "\n"
        )
        return

    if stream == "-":
        try:
            stream_bytes = sys.stdin.buffer.read()
        except OSError as exc:
            sys.stderr.write(f"error: cannot read stdin: {exc}\n")
            raise SystemExit(1) from exc
    else:
        try:
            stream_bytes = Path(stream).resolve().read_bytes()
        except OSError as exc:
            sys.stderr.write(f"error: cannot read stream file: {exc}\n")
            raise SystemExit(1) from exc

    result = validator.validate_stream(
        stream_bytes,
        expect_source=expect_source,
    )
    if not result.ok:
        for err in result.errors:
            sys.stderr.write(_format_error(err))
        raise SystemExit(1)

    sys.stdout.write(
        json.dumps(
            {
                "ok": True,
                "schemas_compiled": ["orders-v1.schema.json"],
                "records_validated": result.record_count,
                "unresolved_references": len(result.unresolved_references),
            }
        )
        + "\n"
    )


def main() -> None:
    app()


if __name__ == "__main__":
    main()
