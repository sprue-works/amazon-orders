"""Stateless `amazon-orders` CLI emitting strict v1 UTF-8 JSON Lines snapshots (Cyclopts).

Exit codes:
  0   — success
  1   — runtime, source I/O, broken pipe, HTML parse/layout drift, or order-not-found error
  2   — CLI usage or argument validation error
  130 — interrupted by SIGINT (Ctrl-C)
"""

from __future__ import annotations

from collections.abc import Sequence
import errno
from importlib.metadata import PackageNotFoundError, version as package_version
import os
from pathlib import Path
import sys
from typing import Annotated
import warnings

import cyclopts

from amazon_orders.contract import SnapshotRecord, serialize_jsonl
from amazon_orders.html import HtmlParseError
from amazon_orders.query import (
    QueryArgumentError,
    QueryError,
    get_order_snapshots,
    list_snapshots,
    validate_date_range,
    validate_order_id,
)
from amazon_orders.sources import LocalHtmlSource, PageSourceError

ENV_HTML_DIR = "AMAZON_ORDERS_HTML_DIR"

EXIT_SUCCESS = 0
EXIT_RUNTIME_ERROR = 1
EXIT_USAGE_ERROR = 2
EXIT_INTERRUPTED = 130

_STANDALONE_HELP_OR_VERSION_INVOCATIONS: frozenset[tuple[str, ...]] = frozenset(
    {
        ("--help",),
        ("-h",),
        ("--version",),
        ("get", "--help"),
        ("get", "-h"),
        ("list", "--help"),
        ("list", "-h"),
    }
)
_SPECIAL_FLAGS: frozenset[str] = frozenset({"--help", "-h", "--version"})


def _resolve_version() -> str:
    try:
        return package_version("amazon-orders")
    except PackageNotFoundError:  # pragma: no cover - editable fallback
        return "0.1.0"


app = cyclopts.App(
    name="amazon-orders",
    version=_resolve_version(),
    help=(
        "Stateless offline Amazon order history CLI emitting v1 UTF-8 JSON Lines "
        "snapshots exclusively on stdout. Reads local HTML captures via --from, "
        "--html-dir, or AMAZON_ORDERS_HTML_DIR (exit codes: 0 success, 1 runtime/parse/"
        "not-found error, 2 usage/argument error, 130 interrupted)."
    ),
    print_error=False,
    exit_on_error=False,
    help_on_error=False,
)


def _write_stderr_error(code: str, message: str) -> None:
    sys.stderr.write(f"error [{code}]: {message}\n")


def _redirect_stdout_to_devnull() -> None:
    """Redirect stdout fd to /dev/null so interpreter shutdown cannot re-fail flushing stdout."""
    try:
        devnull_fd = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull_fd, sys.stdout.fileno())
        finally:
            os.close(devnull_fd)
    except OSError:
        pass


class _StdoutWriteError(OSError):
    """Internal marker for non-broken-pipe stdout write/flush failures."""


def _write_stdout_jsonl(records: Sequence[SnapshotRecord]) -> None:
    stream_text = serialize_jsonl(records)
    if not stream_text:
        return
    payload = stream_text.encode("utf-8", errors="strict")
    buffer = getattr(sys.stdout, "buffer", None)
    try:
        if buffer is not None:
            view = memoryview(payload)
            written = 0
            while written < len(view):
                chunk_written = buffer.write(view[written:])
                if chunk_written is None or chunk_written <= 0:
                    raise _StdoutWriteError(
                        errno.EAGAIN,
                        "stdout is non-blocking and cannot accept output",
                    )
                written += chunk_written
            buffer.flush()
        else:  # pragma: no cover - fallback for StringIO-based unit tests
            sys.stdout.write(stream_text)
            sys.stdout.flush()
    except BrokenPipeError:
        raise
    except _StdoutWriteError:
        raise
    except OSError as exc:
        raise _StdoutWriteError(exc.errno or errno.EIO, "stdout write failed") from None


def _validate_and_resolve_source(
    *,
    from_paths: tuple[str, ...] | None,
    html_dir: str | None,
) -> LocalHtmlSource:
    """Validate CLI/env input source arguments upfront and build `LocalHtmlSource`."""
    if from_paths is not None and html_dir is not None:
        raise QueryArgumentError(
            "conflicting_sources",
            "Cannot combine --from and --html-dir; specify only one HTML input source.",
        ) from None

    if from_paths is not None:
        if len(from_paths) == 0:
            raise QueryArgumentError(
                "missing_input",
                "--from requires at least one local HTML file or directory path.",
            ) from None
        paths: list[Path] = []
        for idx, raw in enumerate(from_paths, start=1):
            if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
                raise QueryArgumentError(
                    "invalid_path",
                    f"--from path #{idx} must be a non-empty filesystem path without NUL bytes.",
                ) from None
            try:
                os.fsencode(raw)
            except UnicodeEncodeError:
                raise QueryArgumentError(
                    "invalid_path",
                    f"--from path #{idx} cannot be encoded for the local filesystem.",
                ) from None
            paths.append(Path(raw))
        return LocalHtmlSource(paths)

    if html_dir is not None:
        source_flag = "--html-dir"
        if not isinstance(html_dir, str) or not html_dir.strip() or "\x00" in html_dir:
            raise QueryArgumentError(
                "invalid_path",
                "--html-dir must be a non-empty directory path without NUL bytes.",
            ) from None
        dir_raw = html_dir
    else:
        env_raw = os.environ.get(ENV_HTML_DIR)
        if env_raw is None or not env_raw.strip():
            raise QueryArgumentError(
                "missing_input",
                f"An HTML input source is required: pass --from PATH [...], --html-dir DIR, "
                f"or set {ENV_HTML_DIR}.",
            ) from None
        source_flag = ENV_HTML_DIR
        if "\x00" in env_raw:
            raise QueryArgumentError(
                "invalid_path",
                f"{ENV_HTML_DIR} must not contain NUL bytes.",
            ) from None
        dir_raw = env_raw

    try:
        os.fsencode(dir_raw)
    except UnicodeEncodeError:
        raise QueryArgumentError(
            "invalid_path",
            f"{source_flag} cannot be encoded for the local filesystem.",
        ) from None

    # Enforce directory-only open atomically inside LocalHtmlSource (O_DIRECTORY | O_NOFOLLOW)
    # so directory-to-file swaps between CLI validation and source open cannot bypass checks.
    return LocalHtmlSource(Path(dir_raw), directories_only=True)


def _handle_query_exception(exc: Exception) -> None:
    if isinstance(exc, QueryArgumentError):
        _write_stderr_error(exc.code, exc.message)
        raise SystemExit(EXIT_USAGE_ERROR) from None
    if isinstance(exc, (QueryError, PageSourceError, HtmlParseError)):
        _write_stderr_error(exc.code, exc.message)
        raise SystemExit(EXIT_RUNTIME_ERROR) from None
    raise exc


@app.default
def _default_command() -> None:
    _write_stderr_error(
        "usage",
        "A subcommand is required (get or list); run with --help for usage.",
    )
    raise SystemExit(EXIT_USAGE_ERROR)


@app.command(name="get")
def get_command(
    order_id: Annotated[
        str,
        cyclopts.Parameter(help="Order identifier to retrieve (matches id or source_id)."),
    ],
    /,
    *,
    from_paths: Annotated[
        tuple[str, ...] | None,
        cyclopts.Parameter(
            name="--from",
            consume_multiple=True,
            negative=(),
            help="One or more local HTML files or directories to read.",
        ),
    ] = None,
    html_dir: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--html-dir",
            help=f"Local directory of saved HTML pages (overrides {ENV_HTML_DIR}).",
        ),
    ] = None,
) -> None:
    """Emit the matching order snapshot plus all connected charge and refund snapshots as JSONL."""
    try:
        cleaned_order_id = validate_order_id(order_id)
        fetcher = _validate_and_resolve_source(from_paths=from_paths, html_dir=html_dir)
        records = get_order_snapshots(fetcher, cleaned_order_id)
    except (QueryError, PageSourceError, HtmlParseError) as exc:
        _handle_query_exception(exc)
        return  # pragma: no cover - unreachable

    _write_stdout_jsonl(records)


@app.command(name="list")
def list_command(
    *,
    since: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--since",
            help="Inclusive lower bound RFC 3339 calendar date (YYYY-MM-DD) for order placement.",
        ),
    ] = None,
    before: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--before",
            help="Exclusive upper bound RFC 3339 calendar date (YYYY-MM-DD) for order placement.",
        ),
    ] = None,
    from_paths: Annotated[
        tuple[str, ...] | None,
        cyclopts.Parameter(
            name="--from",
            consume_multiple=True,
            negative=(),
            help="One or more local HTML files or directories to read.",
        ),
    ] = None,
    html_dir: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--html-dir",
            help=f"Local directory of saved HTML pages (overrides {ENV_HTML_DIR}).",
        ),
    ] = None,
) -> None:
    """Emit current order, charge, and refund snapshots as JSONL (optionally filtered to [since, before))."""
    try:
        since_date, before_date = validate_date_range(since, before)
        fetcher = _validate_and_resolve_source(from_paths=from_paths, html_dir=html_dir)
        records = list_snapshots(fetcher, since=since_date, before=before_date)
    except (QueryError, PageSourceError, HtmlParseError) as exc:
        _handle_query_exception(exc)
        return  # pragma: no cover - unreachable

    _write_stdout_jsonl(records)


def _has_misplaced_special_flag(argv: Sequence[str]) -> bool:
    """Return True if `--help`, `-h`, or `--version` appears before `--` outside standalone usage."""
    if tuple(argv) in _STANDALONE_HELP_OR_VERSION_INVOCATIONS:
        return False
    end_of_opts = argv.index("--") if "--" in argv else len(argv)
    return any(
        tok in _SPECIAL_FLAGS
        or tok.startswith("--help=")
        or tok.startswith("--version=")
        for tok in argv[:end_of_opts]
    )


def main(argv: Sequence[str] | None = None) -> None:
    """CLI entry point for `amazon-orders`."""
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    if _has_misplaced_special_flag(effective_argv):
        _write_stderr_error(
            "invalid_arguments",
            "Invalid CLI arguments (run with --help for usage).",
        )
        raise SystemExit(EXIT_USAGE_ERROR) from None

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            app(effective_argv)
    except cyclopts.CycloptsError:
        # Never echo raw CLI tokens (paths, flags, or order IDs that may contain sensitive values).
        _write_stderr_error(
            "invalid_arguments",
            "Invalid CLI arguments (run with --help for usage).",
        )
        raise SystemExit(EXIT_USAGE_ERROR) from None
    except BrokenPipeError:
        _redirect_stdout_to_devnull()
        raise SystemExit(EXIT_RUNTIME_ERROR) from None
    except _StdoutWriteError:
        _redirect_stdout_to_devnull()
        _write_stderr_error(
            "io_error",
            "Unable to write complete output to stdout.",
        )
        raise SystemExit(EXIT_RUNTIME_ERROR) from None
    except KeyboardInterrupt:
        _redirect_stdout_to_devnull()
        raise SystemExit(EXIT_INTERRUPTED) from None
    except SystemExit as exc:
        if exc.code not in (None, 0):
            _redirect_stdout_to_devnull()
        raise
    except Exception:
        _write_stderr_error(
            "internal_error",
            "An unexpected error occurred while processing the request.",
        )
        raise SystemExit(EXIT_RUNTIME_ERROR) from None


if __name__ == "__main__":
    main()


__all__ = [
    "ENV_HTML_DIR",
    "EXIT_INTERRUPTED",
    "EXIT_RUNTIME_ERROR",
    "EXIT_SUCCESS",
    "EXIT_USAGE_ERROR",
    "app",
    "get_command",
    "list_command",
    "main",
]
