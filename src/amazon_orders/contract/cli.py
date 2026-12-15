"""Offline v1 contract validation command wrapper (Cyclopts)."""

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
        "Compile Draft 2020-12 v1 schemas with explicit format assertions and "
        "validate an optional JSON Lines stream and stream-info document offline."
    ),
)


def _format_error(err: ContractError) -> str:
    if err.line is not None:
        has_line_prefix = (
            err.message.startswith(f"Line {err.line}:")
            or err.message.startswith(f"stream-info: Line {err.line}:")
        )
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
        Path | None,
        cyclopts.Parameter(name="--stream", help="Path to a UTF-8 JSON Lines stream file."),
    ] = None,
    stream_info: Annotated[
        Path | None,
        cyclopts.Parameter(name="--stream-info", help="Path to a stream-info JSON file."),
    ] = None,
    expect_source: Annotated[
        str | None,
        cyclopts.Parameter(name="--expect-source", help="Verify expected source namespace."),
    ] = None,
    expect_store_id: Annotated[
        str | None,
        cyclopts.Parameter(name="--expect-store-id", help="Verify expected store_id."),
    ] = None,
    after_seq: Annotated[
        int | None,
        cyclopts.Parameter(
            name="--after-seq",
            help="Verify cursor against stream-info high_water and emitted record seq values.",
        ),
    ] = None,
    min_available_seq: Annotated[
        int | None,
        cyclopts.Parameter(
            name="--min-available-seq",
            help="Minimum retained stream sequence number for cursor expiry/resync checks.",
        ),
    ] = None,
) -> None:
    """Validate Draft 2020-12 v1 schemas and optional stream/metadata files offline."""
    try:
        validator = create_contract_validator()
    except Exception as exc:  # pragma: no cover - defensive compile guard
        sys.stderr.write(f"error: failed to compile v1 schemas: {exc}\n")
        raise SystemExit(1) from exc

    stream_info_bytes: bytes | None = None
    if stream_info is not None:
        try:
            stream_info_bytes = stream_info.resolve().read_bytes()
        except OSError as exc:
            sys.stderr.write(f"error: cannot read stream-info file: {exc}\n")
            raise SystemExit(1) from exc

    if stream is None:
        if (
            stream_info_bytes is not None
            or expect_source is not None
            or expect_store_id is not None
            or after_seq is not None
            or min_available_seq is not None
        ):
            res = validator.validate_stream(
                b"",
                stream_info=stream_info_bytes,
                expect_source=expect_source,
                expect_store_id=expect_store_id,
                after_seq=after_seq,
                min_available_seq=min_available_seq,
            )
            if not res.ok:
                for err in res.errors:
                    sys.stderr.write(_format_error(err))
                raise SystemExit(1)
        sys.stdout.write(
            json.dumps(
                {
                    "ok": True,
                    "schemas_compiled": [
                        "orders-v1.schema.json",
                        "stream-info-v1.schema.json",
                    ],
                    "stream_info_validated": stream_info_bytes is not None,
                }
            )
            + "\n"
        )
        return

    try:
        stream_bytes = stream.resolve().read_bytes()
    except OSError as exc:
        sys.stderr.write(f"error: cannot read stream file: {exc}\n")
        raise SystemExit(1) from exc

    result = validator.validate_stream(
        stream_bytes,
        stream_info=stream_info_bytes,
        expect_source=expect_source,
        expect_store_id=expect_store_id,
        after_seq=after_seq,
        min_available_seq=min_available_seq,
    )
    if not result.ok:
        for err in result.errors:
            sys.stderr.write(_format_error(err))
        raise SystemExit(1)

    sys.stdout.write(
        json.dumps(
            {
                "ok": True,
                "schemas_compiled": [
                    "orders-v1.schema.json",
                    "stream-info-v1.schema.json",
                ],
                "records_applied": result.applied,
                "records_noop": result.noops,
                "unresolved_references": len(result.unresolved_references),
            }
        )
        + "\n"
    )


def main() -> None:
    app()


if __name__ == "__main__":
    main()
