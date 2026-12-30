"""Pluggable page-source boundary (`PageFetcher`, `PageDocument`, and offline `LocalHtmlSource`).

Designed so offline local HTML files/directories (`LocalHtmlSource`) and future live
browser-backed fetchers (`BrowserPageFetcher`) plug cleanly into the stateless HTML
parser and CLI without leaking raw filesystem paths, raw HTML, or secrets in errors.
"""

from __future__ import annotations

import codecs
from collections.abc import Sequence
from dataclasses import dataclass
import datetime as _dt
import errno
import os
from pathlib import Path
import re
import stat
from typing import Literal, Protocol, runtime_checkable

from amazon_orders.contract.validator import _is_valid_rfc3339_utc_datetime

PageView = Literal[
    "order_history",
    "order_details",
    "digital_order_details",
    "printable_invoice",
    "related_transactions",
    "grocery_order_details",
]

KNOWN_PAGE_VIEWS: frozenset[str] = frozenset(
    {
        "order_history",
        "order_details",
        "digital_order_details",
        "printable_invoice",
        "related_transactions",
        "grocery_order_details",
    }
)

DEFAULT_MAX_HTML_BYTES = 20 * 1024 * 1024  # 20 MiB per HTML page
DEFAULT_MAX_TOTAL_HTML_BYTES = 100 * 1024 * 1024  # 100 MiB aggregate per fetch
DEFAULT_MAX_FILES = 5_000
DEFAULT_MAX_DIR_DEPTH = 64
_HTML_SUFFIXES: frozenset[str] = frozenset({".html", ".htm"})
_READ_CHUNK_BYTES = 65_536
# Strict neutral identifier pattern for source_label (rejects URLs, paths, query strings, spaces)
_SAFE_SOURCE_LABEL_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z", re.ASCII)
_FORBIDDEN_LABEL_WORDS: tuple[str, ...] = (
    "session",
    "token",
    "cookie",
    "secret",
    "password",
    "auth",
    "csrf",
)


class PageSourceError(Exception):
    """Strictly redacted error raised by page sources (never echoes raw paths or HTML)."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        source_label: str | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.source_label = source_label
        super().__init__(message)


def _validate_utf8_no_nul(value: str, *, field_name: str, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise PageSourceError("invalid_document", f"{field_name} must be a string.") from None
    if not allow_empty and not value:
        raise PageSourceError("invalid_document", f"{field_name} must be a non-empty string.") from None
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise PageSourceError(
            "invalid_document",
            f"{field_name} contains an unpaired UTF-16 surrogate code point.",
        ) from None
    if "\x00" in value:
        raise PageSourceError("invalid_document", f"{field_name} must not contain NUL bytes.") from None
    return value


def _normalize_observed_at(value: str | _dt.datetime) -> str:
    if isinstance(value, _dt.datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise PageSourceError(
                "invalid_document",
                "observed_at datetime must be timezone-aware.",
            ) from None
        try:
            utc_dt = value.astimezone(_dt.timezone.utc)
        except OverflowError:
            raise PageSourceError(
                "invalid_document",
                "observed_at datetime overflows UTC range.",
            ) from None
        rendered = utc_dt.isoformat().replace("+00:00", "Z")
        if not _is_valid_rfc3339_utc_datetime(rendered):
            raise PageSourceError(
                "invalid_document",
                "observed_at could not be normalized to an RFC 3339 UTC timestamp.",
            ) from None
        return rendered
    if isinstance(value, str):
        _validate_utf8_no_nul(value, field_name="observed_at")
        if not _is_valid_rfc3339_utc_datetime(value):
            raise PageSourceError(
                "invalid_document",
                "observed_at must be a valid RFC 3339 UTC timestamp ending in uppercase Z.",
            ) from None
        return value
    raise PageSourceError(
        "invalid_document",
        "observed_at must be an RFC 3339 UTC string or timezone-aware datetime.",
    ) from None


def _mtime_to_utc_timestamp(mtime: float) -> str:
    try:
        dt = _dt.datetime.fromtimestamp(mtime, tz=_dt.timezone.utc).replace(microsecond=0)
        rendered = dt.isoformat().replace("+00:00", "Z")
        if _is_valid_rfc3339_utc_datetime(rendered):
            return rendered
    except (OverflowError, OSError, ValueError):
        pass
    return (
        _dt.datetime.now(_dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _validate_date_bound(value: _dt.date | None, *, name: str) -> _dt.date | None:
    if value is None:
        return None
    if isinstance(value, _dt.datetime) or not isinstance(value, _dt.date):
        raise PageSourceError(
            "invalid_filter",
            f"{name} must be a datetime.date instance (not datetime.datetime).",
        ) from None
    return value


def _validate_date_window(
    since: _dt.date | None,
    before: _dt.date | None,
) -> tuple[_dt.date | None, _dt.date | None]:
    since_val = _validate_date_bound(since, name="since")
    before_val = _validate_date_bound(before, name="before")
    if since_val is not None and before_val is not None and since_val > before_val:
        raise PageSourceError(
            "invalid_filter",
            "since date must not be later than before date.",
        ) from None
    return since_val, before_val


def _validate_order_id_filter(order_id: str) -> str:
    if not isinstance(order_id, str):
        raise PageSourceError("invalid_filter", "order_id must be a non-empty string.") from None
    _validate_utf8_no_nul(order_id, field_name="order_id")
    cleaned = order_id.strip()
    if not cleaned or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise PageSourceError(
            "invalid_filter",
            "order_id must be a non-empty string without control characters.",
        ) from None
    return cleaned


def _validate_source_label(label: str) -> str:
    _validate_utf8_no_nul(label, field_name="source_label")
    if not _SAFE_SOURCE_LABEL_RE.fullmatch(label):
        raise PageSourceError(
            "invalid_document",
            "source_label must be a neutral identifier matching ^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$ "
            "(no paths, URLs, query parameters, or whitespace).",
        ) from None
    low = label.lower()
    if any(word in low for word in _FORBIDDEN_LABEL_WORDS):
        raise PageSourceError(
            "invalid_document",
            "source_label must be a neutral identifier without session or credential markers.",
        ) from None
    return label


@dataclass(frozen=True)
class PageDocument:
    """Single captured HTML page document with UTC observation metadata.

    `repr()` intentionally omits raw HTML so tracebacks and logs never leak page bodies.
    `source_label` is restricted to a neutral ASCII identifier (never URLs or raw paths).
    `skipped_order_ids` are orders the fetcher could not open; their cards on a list page are not read.
    """

    html: str
    observed_at: str
    view_hint: PageView | None = None
    source_label: str | None = None
    skipped_order_ids: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        _validate_utf8_no_nul(self.html, field_name="html", allow_empty=True)
        normalized_ts = _normalize_observed_at(self.observed_at)
        object.__setattr__(self, "observed_at", normalized_ts)

        if self.view_hint is not None:
            if not isinstance(self.view_hint, str) or self.view_hint not in KNOWN_PAGE_VIEWS:
                raise PageSourceError(
                    "invalid_document",
                    "view_hint must be None or a recognized Amazon page view name.",
                ) from None

        if self.source_label is not None:
            _validate_source_label(self.source_label)

    def __repr__(self) -> str:
        return (
            f"PageDocument(observed_at={self.observed_at!r}, "
            f"view_hint={self.view_hint!r}, "
            f"html_length={len(self.html)})"
        )


@runtime_checkable
class PageFetcher(Protocol):
    """Pluggable page-acquisition protocol shared by offline and live browser sources."""

    def fetch_pages(
        self,
        *,
        order_ids: Sequence[str] | None = None,
        since: _dt.date | None = None,
        before: _dt.date | None = None,
    ) -> tuple[PageDocument, ...]:
        """Fetch pages for an invocation, optionally scoped by order IDs or a date window."""
        ...

    def fetch_order_pages(self, order_id: str) -> tuple[PageDocument, ...]:
        """Fetch detail, invoice, and connected transaction pages for one order ID.

        Implementations should return a superset including all connected transaction pages
        (including multi-order shared charges/refunds) so `get_order_snapshots` combines the
        same transaction links and states as `list_snapshots`.
        """
        ...

    def fetch_list_pages(
        self,
        *,
        since: _dt.date | None = None,
        before: _dt.date | None = None,
    ) -> tuple[PageDocument, ...]:
        """Fetch list/history pages (and any connected detail/transaction pages) for a date window.

        Implementations should return a superset covering orders placed in half-open
        `[since, before)` plus any connected transaction pages regardless of settlement date, and
        charges and refunds dated in the window whose order is older;
        the query layer (`amazon_orders.query.list_snapshots`) applies authoritative `[since, before)`
        filtering, deduplication, and ContractValidator checks.
        """
        ...


def _decode_utf8_html_bytes(raw: bytes, *, source_label: str) -> str:
    """Strictly decode UTF-8 HTML bytes (handling optional UTF-8 BOM) with redacted errors."""
    if raw.startswith(codecs.BOM_UTF8):
        payload = raw[len(codecs.BOM_UTF8) :]
    else:
        payload = raw

    if b"\x00" in payload:
        raise PageSourceError(
            "decode_failed",
            f"Input HTML contains NUL bytes ({source_label}).",
            source_label=source_label,
        ) from None

    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise PageSourceError(
            "decode_failed",
            f"Input HTML is not valid UTF-8 ({source_label}).",
            source_label=source_label,
        ) from None

    if "\x00" in text:
        raise PageSourceError(
            "decode_failed",
            f"Decoded HTML contains NUL bytes ({source_label}).",
            source_label=source_label,
        ) from None

    return text


def _translate_open_error(exc: OSError, *, source_label: str) -> PageSourceError:
    if exc.errno in (errno.ELOOP, errno.EMLINK):
        return PageSourceError(
            "symlink_not_allowed",
            f"Symlinked input path is not permitted ({source_label}).",
            source_label=source_label,
        )
    if exc.errno == errno.ENOENT:
        return PageSourceError(
            "path_not_found",
            f"Input path does not exist ({source_label}).",
            source_label=source_label,
        )
    if exc.errno == errno.ENOTDIR:
        return PageSourceError(
            "not_directory",
            f"Input path is not a directory ({source_label}).",
            source_label=source_label,
        )
    if exc.errno == errno.EACCES:
        return PageSourceError(
            "read_failed",
            f"Permission denied reading input path ({source_label}).",
            source_label=source_label,
        )
    return PageSourceError(
        "read_failed",
        f"Unable to open input path ({source_label}).",
        source_label=source_label,
    )


def _read_fd_regular_bytes(
    fd: int,
    *,
    source_label: str,
    max_file_bytes: int,
    remaining_total_bytes: int,
) -> tuple[bytes, os.stat_result]:
    """Read bounded bytes from an already-opened regular-file descriptor and return (bytes, stat)."""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PageSourceError(
                "not_regular_file",
                f"Input path is not a regular file ({source_label}).",
                source_label=source_label,
            ) from None
        if st.st_size > max_file_bytes:
            raise PageSourceError(
                "file_too_large",
                f"Input file exceeds maximum supported size of {max_file_bytes} bytes ({source_label}).",
                source_label=source_label,
            ) from None
        if st.st_size > remaining_total_bytes:
            raise PageSourceError(
                "total_size_exceeded",
                f"Total HTML input size exceeds maximum supported aggregate limit ({source_label}).",
                source_label=source_label,
            ) from None

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_file_bytes:
                raise PageSourceError(
                    "file_too_large",
                    f"Input file exceeds maximum supported size of {max_file_bytes} bytes ({source_label}).",
                    source_label=source_label,
                ) from None
            if total > remaining_total_bytes:
                raise PageSourceError(
                    "total_size_exceeded",
                    f"Total HTML input size exceeds maximum supported aggregate limit ({source_label}).",
                    source_label=source_label,
                ) from None
            chunks.append(chunk)
        return b"".join(chunks), st
    except PageSourceError:
        raise
    except OSError:
        raise PageSourceError(
            "read_failed",
            f"Unable to read input file ({source_label}).",
            source_label=source_label,
        ) from None


def _lstat_safe(path: Path, *, source_label: str) -> os.stat_result:
    try:
        return os.lstat(path)
    except OSError as exc:
        raise _translate_open_error(exc, source_label=source_label) from None


def _stat_safe(path: Path, *, source_label: str) -> os.stat_result:
    try:
        return os.stat(path)
    except OSError as exc:
        raise _translate_open_error(exc, source_label=source_label) from None


def _open_dir_fd(
    target: str | Path,
    *,
    dir_fd: int | None,
    allow_symlinks: bool,
    source_label: str,
) -> int:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if not allow_symlinks and hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        if dir_fd is None:
            return os.open(target, flags)
        return os.open(target, flags, dir_fd=dir_fd)
    except OSError as exc:
        raise _translate_open_error(exc, source_label=source_label) from None


def _open_file_fd(
    target: str | Path,
    *,
    dir_fd: int | None,
    allow_symlinks: bool,
    source_label: str,
) -> int:
    flags = os.O_RDONLY
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    if not allow_symlinks and hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        if dir_fd is None:
            return os.open(target, flags)
        return os.open(target, flags, dir_fd=dir_fd)
    except OSError as exc:
        raise _translate_open_error(exc, source_label=source_label) from None


def _page_matches_order_ids(doc: PageDocument, order_ids: tuple[str, ...]) -> bool:
    """Match bounded order IDs against stripped visible HTML (excluding sensitive contexts) and allowlisted hrefs."""
    from amazon_orders.html.detectors import parse_safe_soup
    from amazon_orders.html.parsers import _SENSITIVE_OID_CONTEXT_RE, _extract_allowlisted_href_order_ids

    soup = parse_safe_soup(doc.html, source_label=doc.source_label)
    oid_set = set(order_ids)

    visible_text = _SENSITIVE_OID_CONTEXT_RE.sub(" ", soup.get_text(" ", strip=True))
    for oid in order_ids:
        pat = re.compile(rf"(?<![A-Za-z0-9]){re.escape(oid)}(?![A-Za-z0-9])", re.ASCII)
        if pat.search(visible_text):
            return True
    for tag in soup.find_all(attrs={"data-order-id": True}):
        val = str(tag.get("data-order-id", "")).strip()
        if val in oid_set:
            return True
    for tag in soup.find_all(attrs={"data-order-scope": True}):
        val = str(tag.get("data-order-scope", "")).strip()
        if val in oid_set:
            return True
    for a in soup.find_all("a", href=True):
        href_oids = _extract_allowlisted_href_order_ids(a)
        if any(h_oid in oid_set for h_oid in href_oids):
            return True
    return False


def _page_dates_overlap_window(
    doc: PageDocument,
    since: _dt.date | None,
    before: _dt.date | None,
) -> bool:
    """Return True if parsed orders/transactions in `doc` contain a date within [since, before] (or are undated)."""
    if since is None and before is None:
        return True
    from amazon_orders.html.parsers import parse_page

    # Let HtmlParseError propagate so malformed/drifted captures fail visibly even under date filters
    parsed = parse_page(doc)

    dates: list[_dt.date] = []
    for order in parsed.orders:
        if order.placed is not None:
            dates.append(order.placed)
    for tx in parsed.transactions:
        if tx.date is not None:
            dates.append(tx.date)
    if not dates:
        # Preserve undated captures rather than silently dropping them when a date window is active
        return True
    for d in dates:
        if since is not None and d < since:
            continue
        if before is not None and d > before:
            continue
        return True
    return False


def _is_list_view_doc(doc: PageDocument) -> bool:
    """Return True iff `doc` represents an order-history or related-transactions list view."""
    if doc.view_hint is not None:
        return doc.view_hint in {"order_history", "related_transactions"}
    from amazon_orders.html.detectors import detect_view

    # Let HtmlParseError propagate so unrecognized/drifted markup fails visibly
    view = detect_view(doc.html, source_label=doc.source_label)
    return view in {"order_history", "related_transactions"}


class LocalHtmlSource:
    """Offline `PageFetcher` backed by one or more local `.html` files or directories.

    - Strictly read-only (never mutates files or directories).
    - Directory-descriptor (`dir_fd`) anchored traversal with `O_NOFOLLOW` when
      `allow_symlinks=False` (default), closing discovery-to-read TOCTOU symlink races.
    - Deterministic sorted ordering for directory scans.
    - Strict UTF-8 decoding with NUL rejection, per-file and aggregate size bounds,
      and per-file UTC mtime timestamps when `observed_at` is omitted.
    - Redacted errors and neutral `source_label` (`page-001`, ...) so raw file paths
      and raw HTML never leak into diagnostics or snapshots.
    """

    def __init__(
        self,
        paths: Path | str | Sequence[Path | str],
        *,
        observed_at: str | _dt.datetime | None = None,
        view_hint: PageView | None = None,
        recursive: bool = False,
        allow_symlinks: bool = False,
        directories_only: bool = False,
        max_file_bytes: int = DEFAULT_MAX_HTML_BYTES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_HTML_BYTES,
        max_files: int = DEFAULT_MAX_FILES,
        max_depth: int = DEFAULT_MAX_DIR_DEPTH,
    ) -> None:
        if isinstance(paths, (Path, str)):
            raw_paths: list[Path | str] = [paths]
        elif isinstance(paths, Sequence) and not isinstance(paths, (bytes, bytearray)):
            raw_paths = list(paths)
        else:
            raise PageSourceError(
                "invalid_paths",
                "paths must be a path or a non-empty sequence of paths.",
            ) from None

        if not raw_paths:
            raise PageSourceError(
                "empty_paths",
                "At least one local HTML file or directory path must be provided.",
            ) from None

        normalized_paths: list[Path] = []
        for idx, item in enumerate(raw_paths, start=1):
            if not isinstance(item, (Path, str)):
                raise PageSourceError(
                    "invalid_paths",
                    f"Input path must be a Path or str (input#{idx}).",
                ) from None
            text_path = str(item)
            if not text_path or "\x00" in text_path:
                raise PageSourceError(
                    "invalid_paths",
                    f"Input path is empty or contains NUL bytes (input#{idx}).",
                ) from None
            try:
                os.fsencode(text_path)
            except UnicodeEncodeError:
                raise PageSourceError(
                    "invalid_paths",
                    f"Input path cannot be encoded for the local filesystem (input#{idx}).",
                ) from None
            normalized_paths.append(Path(item))

        if not isinstance(recursive, bool):
            raise PageSourceError("invalid_config", "recursive must be a bool.") from None
        if not isinstance(allow_symlinks, bool):
            raise PageSourceError("invalid_config", "allow_symlinks must be a bool.") from None
        if not isinstance(directories_only, bool):
            raise PageSourceError("invalid_config", "directories_only must be a bool.") from None

        for cfg_name, cfg_val in (
            ("max_file_bytes", max_file_bytes),
            ("max_total_bytes", max_total_bytes),
            ("max_files", max_files),
            ("max_depth", max_depth),
        ):
            if isinstance(cfg_val, bool) or not isinstance(cfg_val, int) or cfg_val < 1:
                raise PageSourceError(
                    "invalid_config",
                    f"{cfg_name} must be a positive integer.",
                ) from None

        if view_hint is not None and (not isinstance(view_hint, str) or view_hint not in KNOWN_PAGE_VIEWS):
            raise PageSourceError(
                "invalid_config",
                "view_hint must be None or a recognized Amazon page view name.",
            ) from None

        self._paths: tuple[Path, ...] = tuple(normalized_paths)
        self._observed_at: str | None = (
            _normalize_observed_at(observed_at) if observed_at is not None else None
        )
        self._view_hint: PageView | None = view_hint
        self._recursive: bool = recursive
        self._allow_symlinks: bool = allow_symlinks
        self._directories_only: bool = directories_only
        self._max_file_bytes: int = max_file_bytes
        self._max_total_bytes: int = max_total_bytes
        self._max_files: int = max_files
        self._max_depth: int = max_depth

    def __repr__(self) -> str:
        return (
            f"LocalHtmlSource(path_count={len(self._paths)}, "
            f"recursive={self._recursive!r}, "
            f"allow_symlinks={self._allow_symlinks!r})"
        )

    def _read_dir_anchored(
        self,
        root_dir: Path,
        *,
        input_label: str,
        seen_inodes: set[tuple[int, int]],
        staged: list[tuple[bytes, os.stat_result]],
        remaining_bytes: list[int],
    ) -> None:
        """Traverse `root_dir` via opened `dir_fd`s in deterministic sorted order and read HTML files."""
        root_fd = _open_dir_fd(
            root_dir,
            dir_fd=None,
            allow_symlinks=self._allow_symlinks,
            source_label=input_label,
        )
        visited_dirs: set[tuple[int, int]] = set()
        try:
            root_st = os.fstat(root_fd)
            if not stat.S_ISDIR(root_st.st_mode):
                raise PageSourceError(
                    "not_directory",
                    f"Input path is not a directory ({input_label}).",
                    source_label=input_label,
                ) from None
            visited_dirs.add((root_st.st_dev, root_st.st_ino))
            self._scan_dir_fd(
                root_fd,
                input_label=input_label,
                visited_dirs=visited_dirs,
                seen_inodes=seen_inodes,
                staged=staged,
                remaining_bytes=remaining_bytes,
                depth=0,
            )
        finally:
            try:
                os.close(root_fd)
            except OSError:
                pass

    def _scan_dir_fd(
        self,
        dir_fd: int,
        *,
        input_label: str,
        visited_dirs: set[tuple[int, int]],
        seen_inodes: set[tuple[int, int]],
        staged: list[tuple[bytes, os.stat_result]],
        remaining_bytes: list[int],
        depth: int,
    ) -> None:
        if depth > self._max_depth:
            raise PageSourceError(
                "max_depth_exceeded",
                f"Directory recursion depth exceeds maximum supported limit of {self._max_depth} ({input_label}).",
                source_label=input_label,
            ) from None
        # os.scandir(dir_fd) duplicates internally and leaves dir_fd owned by the caller (no os.dup leak!)
        try:
            with os.scandir(dir_fd) as scan_iter:
                entry_names = sorted(
                    ((e.name, e.is_symlink()) for e in scan_iter),
                    key=lambda pair: pair[0],
                )
        except OSError:
            raise PageSourceError(
                "read_failed",
                f"Unable to list input directory ({input_label}).",
                source_label=input_label,
            ) from None

        for name, is_link in entry_names:
            suffix_lower = Path(name).suffix.lower()
            if is_link and not self._allow_symlinks:
                if suffix_lower in _HTML_SUFFIXES or self._recursive:
                    raise PageSourceError(
                        "symlink_not_allowed",
                        f"Symlinked entry inside input directory is not permitted ({input_label}).",
                        source_label=input_label,
                    ) from None
                continue

            try:
                entry_st = os.stat(name, dir_fd=dir_fd, follow_symlinks=self._allow_symlinks)
            except OSError as exc:
                raise _translate_open_error(exc, source_label=input_label) from None

            if stat.S_ISDIR(entry_st.st_mode):
                if not self._recursive:
                    continue
                child_dir_fd = _open_dir_fd(
                    name,
                    dir_fd=dir_fd,
                    allow_symlinks=self._allow_symlinks,
                    source_label=input_label,
                )
                try:
                    real_st = os.fstat(child_dir_fd)
                    dir_key = (real_st.st_dev, real_st.st_ino)
                    if dir_key not in visited_dirs:
                        visited_dirs.add(dir_key)
                        self._scan_dir_fd(
                            child_dir_fd,
                            input_label=input_label,
                            visited_dirs=visited_dirs,
                            seen_inodes=seen_inodes,
                            staged=staged,
                            remaining_bytes=remaining_bytes,
                            depth=depth + 1,
                        )
                finally:
                    try:
                        os.close(child_dir_fd)
                    except OSError:
                        pass
            elif stat.S_ISREG(entry_st.st_mode):
                if suffix_lower not in _HTML_SUFFIXES:
                    continue
                if len(staged) >= self._max_files:
                    raise PageSourceError(
                        "file_count_exceeded",
                        f"Input file count exceeds maximum supported limit of {self._max_files} files.",
                    ) from None
                page_label = f"page-{len(staged) + 1:03d}"
                file_fd = _open_file_fd(
                    name,
                    dir_fd=dir_fd,
                    allow_symlinks=self._allow_symlinks,
                    source_label=page_label,
                )
                try:
                    raw_bytes, real_st = _read_fd_regular_bytes(
                        file_fd,
                        source_label=page_label,
                        max_file_bytes=self._max_file_bytes,
                        remaining_total_bytes=remaining_bytes[0],
                    )
                finally:
                    try:
                        os.close(file_fd)
                    except OSError:
                        pass
                inode_key = (real_st.st_dev, real_st.st_ino)
                if inode_key not in seen_inodes:
                    seen_inodes.add(inode_key)
                    remaining_bytes[0] -= len(raw_bytes)
                    staged.append((raw_bytes, real_st))

    def _load_all_documents(self) -> tuple[PageDocument, ...]:
        seen_inodes: set[tuple[int, int]] = set()
        staged: list[tuple[bytes, os.stat_result]] = []
        remaining_bytes = [self._max_total_bytes]

        for idx, path in enumerate(self._paths, start=1):
            input_label = f"input#{idx}"
            lst = _lstat_safe(path, source_label=input_label)
            if stat.S_ISLNK(lst.st_mode):
                if not self._allow_symlinks:
                    raise PageSourceError(
                        "symlink_not_allowed",
                        f"Symlinked input path is not permitted ({input_label}).",
                        source_label=input_label,
                    ) from None
                st = _stat_safe(path, source_label=input_label)
            else:
                st = lst

            if stat.S_ISDIR(st.st_mode):
                self._read_dir_anchored(
                    path,
                    input_label=input_label,
                    seen_inodes=seen_inodes,
                    staged=staged,
                    remaining_bytes=remaining_bytes,
                )
            elif self._directories_only:
                raise PageSourceError(
                    "not_directory",
                    f"Input path is not a directory ({input_label}).",
                    source_label=input_label,
                ) from None
            elif stat.S_ISREG(st.st_mode):
                if path.suffix.lower() not in _HTML_SUFFIXES:
                    raise PageSourceError(
                        "unsupported_file_type",
                        f"Input file must have a .html or .htm extension ({input_label}).",
                        source_label=input_label,
                    ) from None
                if len(staged) >= self._max_files:
                    raise PageSourceError(
                        "file_count_exceeded",
                        f"Input file count exceeds maximum supported limit of {self._max_files} files.",
                    ) from None
                page_label = f"page-{len(staged) + 1:03d}"
                file_fd = _open_file_fd(
                    path,
                    dir_fd=None,
                    allow_symlinks=self._allow_symlinks,
                    source_label=page_label,
                )
                try:
                    raw_bytes, real_st = _read_fd_regular_bytes(
                        file_fd,
                        source_label=page_label,
                        max_file_bytes=self._max_file_bytes,
                        remaining_total_bytes=remaining_bytes[0],
                    )
                finally:
                    try:
                        os.close(file_fd)
                    except OSError:
                        pass
                inode_key = (real_st.st_dev, real_st.st_ino)
                if inode_key not in seen_inodes:
                    seen_inodes.add(inode_key)
                    remaining_bytes[0] -= len(raw_bytes)
                    staged.append((raw_bytes, real_st))
            else:
                raise PageSourceError(
                    "not_regular_file",
                    f"Input path is neither a regular file nor a directory ({input_label}).",
                    source_label=input_label,
                ) from None

        docs: list[PageDocument] = []
        for idx, (raw_bytes, file_st) in enumerate(staged, start=1):
            label = f"page-{idx:03d}"
            html_text = _decode_utf8_html_bytes(raw_bytes, source_label=label)
            obs_ts = (
                self._observed_at
                if self._observed_at is not None
                else _mtime_to_utc_timestamp(file_st.st_mtime)
            )
            docs.append(
                PageDocument(
                    html=html_text,
                    observed_at=obs_ts,
                    view_hint=self._view_hint,
                    source_label=label,
                )
            )
        return tuple(docs)

    def fetch_pages(
        self,
        *,
        order_ids: Sequence[str] | None = None,
        since: _dt.date | None = None,
        before: _dt.date | None = None,
    ) -> tuple[PageDocument, ...]:
        """Load local HTML documents, filtering by bounded `order_ids` and/or `[since, before]`."""
        since_val, before_val = _validate_date_window(since, before)
        normalized_ids: tuple[str, ...] | None = None
        if order_ids is not None:
            if isinstance(order_ids, (str, bytes, bytearray)):
                raise PageSourceError(
                    "invalid_filter",
                    "order_ids must be a sequence of order ID strings, not a bare string.",
                ) from None
            normalized_ids = tuple(_validate_order_id_filter(oid) for oid in order_ids)

        docs = self._load_all_documents()
        if normalized_ids is not None:
            if not normalized_ids:
                return ()
            docs = tuple(doc for doc in docs if _page_matches_order_ids(doc, normalized_ids))

        if since_val is not None or before_val is not None:
            docs = tuple(doc for doc in docs if _page_dates_overlap_window(doc, since_val, before_val))

        return docs

    def fetch_order_pages(self, order_id: str) -> tuple[PageDocument, ...]:
        """Load local HTML documents referencing a specific order ID in visible markup."""
        cleaned = _validate_order_id_filter(order_id)
        docs = self._load_all_documents()
        return tuple(doc for doc in docs if _page_matches_order_ids(doc, (cleaned,)))

    def fetch_list_pages(
        self,
        *,
        since: _dt.date | None = None,
        before: _dt.date | None = None,
    ) -> tuple[PageDocument, ...]:
        """Load local list-view documents (`order_history`, `related_transactions`) in `[since, before]`."""
        since_val, before_val = _validate_date_window(since, before)
        docs = tuple(doc for doc in self._load_all_documents() if _is_list_view_doc(doc))
        if since_val is not None or before_val is not None:
            docs = tuple(doc for doc in docs if _page_dates_overlap_window(doc, since_val, before_val))
        return docs


__all__ = [
    "DEFAULT_MAX_DIR_DEPTH",
    "DEFAULT_MAX_FILES",
    "DEFAULT_MAX_HTML_BYTES",
    "DEFAULT_MAX_TOTAL_HTML_BYTES",
    "KNOWN_PAGE_VIEWS",
    "LocalHtmlSource",
    "PageDocument",
    "PageFetcher",
    "PageSourceError",
    "PageView",
]
