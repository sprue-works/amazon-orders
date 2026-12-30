"""Stateless `amazon-orders` CLI emitting strict v1 UTF-8 JSON Lines snapshots (Cyclopts).

Exit codes:
  0   — success
  1   — runtime, source I/O, browser/auth/CAPTCHA, broken pipe, HTML parse/layout drift, or order-not-found error
  2   — CLI usage or argument validation error
  130 — interrupted by SIGINT (Ctrl-C)
"""

from __future__ import annotations

from collections.abc import Sequence
import errno
from importlib.metadata import PackageNotFoundError, version as package_version
import math
import os
from pathlib import Path
import re
import sys
from typing import Annotated, TextIO
import warnings

import cyclopts

from amazon_orders.contract import SnapshotRecord, serialize_jsonl
from amazon_orders.fetch import (
    BrowserFetchError,
    BrowserPageFetcher,
    DEFAULT_MARKETPLACE,
    DEFAULT_MAX_PAGES,
    DEFAULT_PAGE_DELAY_SECONDS,
    MAX_PAGES_CEILING,
    MAX_PAGE_DELAY_SECONDS,
    MIN_PAGE_DELAY_SECONDS,
    OwnBrowserTransport,
    validate_amazon_order_id,
    validate_cdp_url,
    validate_marketplace,
)
from amazon_orders.html import HtmlParseError
from amazon_orders.query import (
    QueryArgumentError,
    QueryError,
    get_order_snapshots,
    list_snapshots,
    validate_date_range,
    validate_order_id,
)
from amazon_orders.sources import LocalHtmlSource, PageFetcher, PageSourceError

ENV_HTML_DIR = "AMAZON_ORDERS_HTML_DIR"
ENV_CDP_URL = "AMAZON_ORDERS_CDP_URL"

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
_VALID_SOURCES: frozenset[str] = frozenset({"local", "browser"})
_STRICT_POS_INT_RE = re.compile(r"\A[1-9]\d{0,4}\Z", re.ASCII)
_STRICT_DECIMAL_RE = re.compile(r"\A\d+(?:\.\d+)?\Z", re.ASCII)
_MAX_ALLOWED_PAGES = MAX_PAGES_CEILING


def _parse_max_pages(raw: int | str | None) -> int | None:
    """Strictly parse `--max-pages` as an exact ASCII positive integer in [1, 200] (no float/exp coercion)."""
    if raw is None:
        return None
    if isinstance(raw, bool):
        raise QueryArgumentError(
            "invalid_max_pages",
            f"--max-pages must be a positive integer between 1 and {_MAX_ALLOWED_PAGES}.",
        ) from None
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        if not _STRICT_POS_INT_RE.fullmatch(raw):
            raise QueryArgumentError(
                "invalid_max_pages",
                f"--max-pages must be a positive integer between 1 and {_MAX_ALLOWED_PAGES}.",
            ) from None
        val = int(raw)
    else:
        raise QueryArgumentError(
            "invalid_max_pages",
            f"--max-pages must be a positive integer between 1 and {_MAX_ALLOWED_PAGES}.",
        ) from None
    if val < 1 or val > _MAX_ALLOWED_PAGES:
        raise QueryArgumentError(
            "invalid_max_pages",
            f"--max-pages must be a positive integer between 1 and {_MAX_ALLOWED_PAGES}.",
        ) from None
    return val


def _parse_delay(raw: float | int | str | None) -> float | None:
    """Strictly parse `--delay` as a finite decimal number in [5, 3600] seconds."""
    if raw is None:
        return None
    msg = (
        f"--delay must be a number between {int(MIN_PAGE_DELAY_SECONDS)} "
        f"and {int(MAX_PAGE_DELAY_SECONDS)} seconds (minimum {int(MIN_PAGE_DELAY_SECONDS)})."
    )
    if isinstance(raw, bool):
        raise QueryArgumentError("invalid_delay", msg) from None
    if isinstance(raw, (int, float)):
        val = float(raw)
    elif isinstance(raw, str):
        if not _STRICT_DECIMAL_RE.fullmatch(raw):
            raise QueryArgumentError("invalid_delay", msg) from None
        val = float(raw)
    else:
        raise QueryArgumentError("invalid_delay", msg) from None
    if not math.isfinite(val) or val < MIN_PAGE_DELAY_SECONDS or val > MAX_PAGE_DELAY_SECONDS:
        raise QueryArgumentError("invalid_delay", msg) from None
    return val


def _resolve_version() -> str:
    try:
        return package_version("amazon-orders")
    except PackageNotFoundError:  # pragma: no cover - editable fallback
        return "0.1.0"


app = cyclopts.App(
    name="amazon-orders",
    version=_resolve_version(),
    help=(
        "Stateless Amazon order history CLI emitting v1 UTF-8 JSON Lines snapshots "
        "exclusively on stdout. Reads local HTML captures (--from, --html-dir, "
        "AMAZON_ORDERS_HTML_DIR) or live pages from Chrome Beta, which it opens and "
        "quits itself (--source browser), or from a browser you started (--cdp-url, AMAZON_ORDERS_CDP_URL). "
        "Exit codes: 0 success, 1 runtime/browser/parse/not-found error, 2 usage/argument "
        "error, 130 interrupted."
    ),
    print_error=False,
    exit_on_error=False,
    help_on_error=False,
)


def _write_stderr_error(code: str, message: str) -> None:
    sys.stderr.write(f"error [{code}]: {message}\n")


def _warn_partial_adjustments(records: Sequence[SnapshotRecord]) -> None:
    """Warn (count only, never labels or order IDs) when an order summary was not fully accounted for."""
    count = 0
    for record in records:
        coverage = getattr(record.data, "coverage", None)
        adjustments = getattr(coverage, "adjustments", None)
        if adjustments is not None and adjustments.state == "partial":
            count += 1
    if count:
        _write_stderr_warning(
            "partial_adjustments",
            f"{count} order(s) have order-summary amounts that were not fully recognized; see coverage.adjustments.",
        )


def _write_stderr_warning(code: str, message: str) -> None:
    """Write one warning line. An unwritable stderr must not fail a command that is otherwise fine."""
    _write_stderr_line(f"warning [{code}]: {message}\n")


def _write_stderr_progress(loaded: int, limit: int) -> None:
    """Emit page-count-only progress on stderr during paced browser runs."""
    _write_stderr_line(f"fetched page {loaded}/{limit}\n")


def _write_stderr_line(line: str) -> None:
    if sys.stderr is None:  # started with stderr closed (`2>&-`)
        return
    try:
        sys.stderr.write(line)
        sys.stderr.flush()
    except ValueError:  # stream object already closed
        return
    except OSError:
        _redirect_to_devnull(sys.stderr)


def _redirect_stdout_to_devnull() -> None:
    _redirect_to_devnull(sys.stdout)


def _redirect_to_devnull(stream: TextIO) -> None:
    """Redirect a stream's fd to /dev/null so interpreter shutdown cannot re-fail flushing it."""
    try:
        devnull_fd = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull_fd, stream.fileno())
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


def _close_fetcher(fetcher: PageFetcher | None) -> None:
    close_fn = getattr(fetcher, "close", None)
    if callable(close_fn):
        try:
            close_fn()
        except Exception:
            pass


def _resolve_local_source(
    *,
    from_paths: tuple[str, ...] | None,
    html_dir: str | None,
) -> LocalHtmlSource:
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
                f"A local HTML input source is required: pass --from PATH [...], --html-dir DIR, "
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


def _resolve_browser_source(
    *,
    cdp_url: str | None,
    marketplace: str | None,
    max_pages: int | None = None,
    delay: float | None = None,
) -> BrowserPageFetcher:
    effective_cdp_url = cdp_url
    if effective_cdp_url is None:
        env_cdp = os.environ.get(ENV_CDP_URL)
        if env_cdp is not None and "\x00" in env_cdp:
            raise QueryArgumentError(
                "invalid_cdp_url",
                f"{ENV_CDP_URL} must not contain NUL bytes.",
            ) from None
        if env_cdp is not None and env_cdp.strip():
            effective_cdp_url = env_cdp

    if effective_cdp_url is not None:
        try:
            validate_cdp_url(effective_cdp_url)
        except BrowserFetchError as exc:
            raise QueryArgumentError("invalid_cdp_url", exc.message) from None

    effective_marketplace = DEFAULT_MARKETPLACE
    if marketplace is not None:
        try:
            effective_marketplace = validate_marketplace(marketplace)
        except BrowserFetchError as exc:
            raise QueryArgumentError("invalid_marketplace", exc.message) from None

    parsed_max_pages = _parse_max_pages(max_pages)
    effective_max_pages = DEFAULT_MAX_PAGES if parsed_max_pages is None else parsed_max_pages
    parsed_delay = _parse_delay(delay)
    effective_delay = DEFAULT_PAGE_DELAY_SECONDS if parsed_delay is None else parsed_delay

    return BrowserPageFetcher(
        # Without an address, the tool uses a browser of its own, opened at the first page load.
        transport=(
            OwnBrowserTransport(warning_callback=_write_stderr_warning) if effective_cdp_url is None else None
        ),
        cdp_url=effective_cdp_url,
        marketplace=effective_marketplace,
        max_pages=effective_max_pages,
        page_delay_seconds=effective_delay,
        progress_callback=_write_stderr_progress,
        warning_callback=_write_stderr_warning,
    )


def _validate_and_resolve_source(
    *,
    source: str | None = None,
    from_paths: tuple[str, ...] | None = None,
    html_dir: str | None = None,
    cdp_url: str | None = None,
    marketplace: str | None = None,
    max_pages: int | str | None = None,
    delay: float | int | str | None = None,
) -> PageFetcher:
    """Validate CLI/env source arguments upfront and construct `LocalHtmlSource` or `BrowserPageFetcher`."""
    if source is not None:
        if not isinstance(source, str) or source not in _VALID_SOURCES:
            raise QueryArgumentError(
                "invalid_source",
                "--source must be 'local' or 'browser'.",
            ) from None

    # Validate --marketplace, --max-pages, and --delay upfront so bad values always exit 2.
    if marketplace is not None:
        try:
            validate_marketplace(marketplace)
        except BrowserFetchError as exc:
            raise QueryArgumentError("invalid_marketplace", exc.message) from None

    parsed_max_pages = _parse_max_pages(max_pages)
    parsed_delay = _parse_delay(delay)

    has_local_flag = from_paths is not None or html_dir is not None
    has_cdp_flag = cdp_url is not None
    has_marketplace_flag = marketplace is not None
    has_max_pages_flag = max_pages is not None
    has_delay_flag = delay is not None
    has_browser_tuning_flag = has_marketplace_flag or has_max_pages_flag or has_delay_flag

    if from_paths is not None and html_dir is not None:
        raise QueryArgumentError(
            "conflicting_sources",
            "Cannot combine --from and --html-dir; specify only one HTML input source.",
        ) from None

    if has_local_flag and (source == "browser" or has_cdp_flag or has_browser_tuning_flag):
        raise QueryArgumentError(
            "conflicting_sources",
            "Cannot combine local HTML options (--from, --html-dir) with browser options (--source browser, --cdp-url, --marketplace, --max-pages, --delay).",
        ) from None

    if source == "local" and (has_cdp_flag or has_browser_tuning_flag):
        raise QueryArgumentError(
            "conflicting_sources",
            "Cannot combine --source local with browser options (--cdp-url, --marketplace, --max-pages, --delay).",
        ) from None

    # Explicit --source selection
    if source == "local":
        return _resolve_local_source(from_paths=from_paths, html_dir=html_dir)
    if source == "browser":
        return _resolve_browser_source(
            cdp_url=cdp_url,
            marketplace=marketplace,
            max_pages=parsed_max_pages,
            delay=parsed_delay,
        )

    # Implicit inference from explicit CLI flags
    if has_local_flag:
        return _resolve_local_source(from_paths=from_paths, html_dir=html_dir)
    if has_cdp_flag:
        return _resolve_browser_source(
            cdp_url=cdp_url,
            marketplace=marketplace,
            max_pages=parsed_max_pages,
            delay=parsed_delay,
        )

    # Implicit inference from environment variables
    env_html = os.environ.get(ENV_HTML_DIR)
    env_cdp = os.environ.get(ENV_CDP_URL)
    if env_cdp is not None and "\x00" in env_cdp:
        raise QueryArgumentError(
            "invalid_cdp_url",
            f"{ENV_CDP_URL} must not contain NUL bytes.",
        ) from None
    has_env_html = env_html is not None and bool(env_html.strip())
    has_env_cdp = env_cdp is not None and bool(env_cdp.strip())

    if has_env_html and has_env_cdp:
        raise QueryArgumentError(
            "conflicting_sources",
            f"Both {ENV_HTML_DIR} and {ENV_CDP_URL} are set; pass --source local or --source browser.",
        ) from None

    if has_env_html:
        if has_browser_tuning_flag:
            raise QueryArgumentError(
                "conflicting_sources",
                "--marketplace, --max-pages, and --delay can only be used with browser fetching (pass --source browser or --cdp-url).",
            ) from None
        return _resolve_local_source(from_paths=None, html_dir=None)

    if has_env_cdp:
        return _resolve_browser_source(
            cdp_url=None,
            marketplace=marketplace,
            max_pages=parsed_max_pages,
            delay=parsed_delay,
        )

    if has_browser_tuning_flag:
        raise QueryArgumentError(
            "missing_input",
            f"--marketplace / --max-pages / --delay require browser fetching: pass --source browser, --cdp-url URL, "
            f"or set {ENV_CDP_URL}.",
        ) from None

    raise QueryArgumentError(
        "missing_input",
        f"An input source is required: pass --from PATH [...], --html-dir DIR, "
        f"--source browser, --cdp-url URL, or set {ENV_HTML_DIR} / {ENV_CDP_URL}.",
    ) from None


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
    source: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--source",
            help="Page source mode: 'local' (saved HTML) or 'browser' (live pages).",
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
    cdp_url: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--cdp-url",
            help=(
                "Loopback HTTP Chrome DevTools Protocol URL of a browser you started "
                f"(overrides {ENV_CDP_URL}; without either, the tool opens and quits Chrome Beta itself)."
            ),
        ),
    ] = None,
    marketplace: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--marketplace",
            help=f"Allowlisted Amazon retail hostname for browser fetching (default {DEFAULT_MARKETPLACE}).",
        ),
    ] = None,
    max_pages: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--max-pages",
            help=(
                f"Shared maximum total pages loaded in a browser run across history, details, "
                f"invoices, and transactions; needing more fails (default {DEFAULT_MAX_PAGES}, max {MAX_PAGES_CEILING})."
            ),
        ),
    ] = None,
    delay: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--delay",
            help=(
                f"Fixed delay in seconds between the end of one browser page load and the start "
                f"of the next (default and minimum {int(MIN_PAGE_DELAY_SECONDS)}, max {int(MAX_PAGE_DELAY_SECONDS)})."
            ),
        ),
    ] = None,
) -> None:
    """Emit the matching order snapshot plus all connected charge and refund snapshots as JSONL."""
    fetcher: PageFetcher | None = None
    try:
        cleaned_order_id = validate_order_id(order_id)
        fetcher = _validate_and_resolve_source(
            source=source,
            from_paths=from_paths,
            html_dir=html_dir,
            cdp_url=cdp_url,
            marketplace=marketplace,
            max_pages=max_pages,
            delay=delay,
        )
        if isinstance(fetcher, BrowserPageFetcher):
            try:
                cleaned_order_id = validate_amazon_order_id(cleaned_order_id)
            except BrowserFetchError as exc:
                raise QueryArgumentError("invalid_order_id", exc.message) from None
        records = get_order_snapshots(fetcher, cleaned_order_id)
    except (QueryError, PageSourceError, HtmlParseError) as exc:
        _handle_query_exception(exc)
        return  # pragma: no cover - unreachable
    finally:
        _close_fetcher(fetcher)

    _write_stdout_jsonl(records)
    _warn_partial_adjustments(records)


@app.command(name="list")
def list_command(
    *,
    since: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--since",
            help="Inclusive lower bound RFC 3339 calendar date (YYYY-MM-DD) for orders placed, and for other charges and refunds.",
        ),
    ] = None,
    before: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--before",
            help="Exclusive upper bound RFC 3339 calendar date (YYYY-MM-DD) for orders placed, and for other charges and refunds.",
        ),
    ] = None,
    source: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--source",
            help="Page source mode: 'local' (saved HTML) or 'browser' (live pages).",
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
    cdp_url: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--cdp-url",
            help=(
                "Loopback HTTP Chrome DevTools Protocol URL of a browser you started "
                f"(overrides {ENV_CDP_URL}; without either, the tool opens and quits Chrome Beta itself)."
            ),
        ),
    ] = None,
    marketplace: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--marketplace",
            help=f"Allowlisted Amazon retail hostname for browser fetching (default {DEFAULT_MARKETPLACE}).",
        ),
    ] = None,
    max_pages: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--max-pages",
            help=(
                f"Shared maximum total pages loaded in a browser run across history, details, "
                f"invoices, and transactions; needing more fails (default {DEFAULT_MAX_PAGES}, max {MAX_PAGES_CEILING})."
            ),
        ),
    ] = None,
    delay: Annotated[
        str | None,
        cyclopts.Parameter(
            name="--delay",
            help=(
                f"Fixed delay in seconds between the end of one browser page load and the start "
                f"of the next (default and minimum {int(MIN_PAGE_DELAY_SECONDS)}, max {int(MAX_PAGE_DELAY_SECONDS)})."
            ),
        ),
    ] = None,
) -> None:
    """Emit current order, charge, and refund snapshots as JSONL (optionally filtered to [since, before))."""
    fetcher: PageFetcher | None = None
    try:
        since_date, before_date = validate_date_range(since, before)
        fetcher = _validate_and_resolve_source(
            source=source,
            from_paths=from_paths,
            html_dir=html_dir,
            cdp_url=cdp_url,
            marketplace=marketplace,
            max_pages=max_pages,
            delay=delay,
        )
        records = list_snapshots(
            fetcher, since=since_date, before=before_date, warning_callback=_write_stderr_warning
        )
    except (QueryError, PageSourceError, HtmlParseError) as exc:
        _handle_query_exception(exc)
        return  # pragma: no cover - unreachable
    finally:
        _close_fetcher(fetcher)

    _write_stdout_jsonl(records)
    _warn_partial_adjustments(records)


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
    "ENV_CDP_URL",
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
