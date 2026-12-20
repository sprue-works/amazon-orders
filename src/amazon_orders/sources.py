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
_HTML_SUFFIXES: frozenset[str] = frozenset({".html", ".htm"})
_READ_CHUNK_BYTES = 65_536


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


def _current_utc_timestamp() -> str:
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


def _validate_date_window(since: _dt.date | None, before: _dt.date | None) -> tuple[_dt.date | None, _dt.date | None]:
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


@dataclass(frozen=True)
class PageDocument:
    """Single captured HTML page document with UTC observation metadata.

    `repr()` intentionally omits raw HTML so tracebacks and logs never leak page bodies.
    """

    html: str
    observed_at: str
    view_hint: PageView | None = None
    source_label: str | None = None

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
            _validate_utf8_no_nul(self.source_label, field_name="source_label")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in self.source_label):
                raise PageSourceError(
                    "invalid_document",
                    "source_label must not contain control characters.",
                ) from None

    def __repr__(self) -> str:
        return (
            f"PageDocument(observed_at={self.observed_at!r}, "
            f"view_hint={self.view_hint!r}, "
            f"source_label={self.source_label!r}, "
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
        """Fetch detail, invoice, or transaction pages associated with one order ID."""
        ...

    def fetch_list_pages(
        self,
        *,
        since: _dt.date | None = None,
        before: _dt.date | None = None,
    ) -> tuple[PageDocument, ...]:
        """Fetch order history or transaction list pages for an optional date window."""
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


def _read_regular_file_bytes(
    path: Path,
    *,
    source_label: str,
    allow_symlinks: bool,
    max_file_bytes: int,
) -> bytes:
    """Safely read a regular file without following symlinks (unless allowed) or hanging on FIFOs."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    if not allow_symlinks and hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            raise PageSourceError(
                "symlink_not_allowed",
                f"Symlinked input path is not permitted ({source_label}).",
                source_label=source_label,
            ) from None
        if exc.errno == errno.ENOENT:
            raise PageSourceError(
                "path_not_found",
                f"Input path does not exist ({source_label}).",
                source_label=source_label,
            ) from None
        if exc.errno == errno.EACCES:
            raise PageSourceError(
                "read_failed",
                f"Permission denied reading input file ({source_label}).",
                source_label=source_label,
            ) from None
        raise PageSourceError(
            "read_failed",
            f"Unable to open input file ({source_label}).",
            source_label=source_label,
        ) from None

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
            chunks.append(chunk)
        return b"".join(chunks)
    except PageSourceError:
        raise
    except OSError:
        raise PageSourceError(
            "read_failed",
            f"Unable to read input file ({source_label}).",
            source_label=source_label,
        ) from None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _lstat_safe(path: Path, *, source_label: str) -> os.stat_result:
    try:
        return os.lstat(path)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise PageSourceError(
                "path_not_found",
                f"Input path does not exist ({source_label}).",
                source_label=source_label,
            ) from None
        raise PageSourceError(
            "read_failed",
            f"Unable to inspect input path ({source_label}).",
            source_label=source_label,
        ) from None


def _stat_safe(path: Path, *, source_label: str) -> os.stat_result:
    try:
        return os.stat(path)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise PageSourceError(
                "path_not_found",
                f"Input path does not exist ({source_label}).",
                source_label=source_label,
            ) from None
        raise PageSourceError(
            "read_failed",
            f"Unable to inspect input path ({source_label}).",
            source_label=source_label,
        ) from None


class LocalHtmlSource:
    """Offline `PageFetcher` backed by one or more local `.html` files or directories.

    - Strictly read-only (never mutates files or directories).
    - Deterministic sorted ordering for directory scans.
    - Strict UTF-8 decoding with NUL rejection and bounded read sizes.
    - Safe symlink handling (`allow_symlinks=False` by default, using `O_NOFOLLOW`).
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
        max_file_bytes: int = DEFAULT_MAX_HTML_BYTES,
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
            normalized_paths.append(Path(item))

        if isinstance(max_file_bytes, bool) or not isinstance(max_file_bytes, int) or max_file_bytes < 1:
            raise PageSourceError(
                "invalid_config",
                "max_file_bytes must be a positive integer.",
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
        self._recursive: bool = bool(recursive)
        self._allow_symlinks: bool = bool(allow_symlinks)
        self._max_file_bytes: int = max_file_bytes

    def __repr__(self) -> str:
        return (
            f"LocalHtmlSource(path_count={len(self._paths)}, "
            f"recursive={self._recursive!r}, "
            f"allow_symlinks={self._allow_symlinks!r})"
        )

    def _collect_dir_files(
        self,
        root_dir: Path,
        *,
        input_label: str,
    ) -> list[Path]:
        """Collect `.html`/`.htm` files inside `root_dir` in deterministic sorted order."""
        collected: list[tuple[str, Path]] = []
        visited_dirs: set[tuple[int, int]] = set()
        root_st = _stat_safe(root_dir, source_label=input_label)
        visited_dirs.add((root_st.st_dev, root_st.st_ino))

        def _scan(current_dir: Path, rel_prefix: str) -> None:
            try:
                with os.scandir(current_dir) as scan_iter:
                    entries = sorted(scan_iter, key=lambda e: e.name)
            except OSError:
                raise PageSourceError(
                    "read_failed",
                    f"Unable to list input directory ({input_label}).",
                    source_label=input_label,
                ) from None

            for entry in entries:
                child_path = Path(entry.path)
                rel_name = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
                try:
                    is_link = entry.is_symlink()
                except OSError:
                    raise PageSourceError(
                        "read_failed",
                        f"Unable to inspect directory entry ({input_label}).",
                        source_label=input_label,
                    ) from None

                if is_link:
                    if not self._allow_symlinks:
                        # Fail closed if a symlinked HTML file or (in recursive mode) directory is encountered.
                        if child_path.suffix.lower() in _HTML_SUFFIXES or self._recursive:
                            raise PageSourceError(
                                "symlink_not_allowed",
                                f"Symlinked entry inside input directory is not permitted ({input_label}).",
                                source_label=input_label,
                            ) from None
                        continue
                    target_st = _stat_safe(child_path, source_label=input_label)
                    if stat.S_ISDIR(target_st.st_mode):
                        if self._recursive:
                            dir_key = (target_st.st_dev, target_st.st_ino)
                            if dir_key not in visited_dirs:
                                visited_dirs.add(dir_key)
                                _scan(child_path, rel_name)
                        continue
                    if stat.S_ISREG(target_st.st_mode) and child_path.suffix.lower() in _HTML_SUFFIXES:
                        collected.append((rel_name, child_path))
                    continue

                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                    is_file = entry.is_file(follow_symlinks=False)
                except OSError:
                    raise PageSourceError(
                        "read_failed",
                        f"Unable to inspect directory entry ({input_label}).",
                        source_label=input_label,
                    ) from None

                if is_dir:
                    if self._recursive:
                        dir_st = _lstat_safe(child_path, source_label=input_label)
                        dir_key = (dir_st.st_dev, dir_st.st_ino)
                        if dir_key not in visited_dirs:
                            visited_dirs.add(dir_key)
                            _scan(child_path, rel_name)
                elif is_file:
                    if child_path.suffix.lower() in _HTML_SUFFIXES:
                        collected.append((rel_name, child_path))

        _scan(root_dir, "")
        collected.sort(key=lambda item: item[0])
        return [p for _, p in collected]

    def _discover_files(self) -> list[Path]:
        discovered: list[Path] = []
        seen_inodes: set[tuple[int, int]] = set()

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
                dir_files = self._collect_dir_files(path, input_label=input_label)
                for file_path in dir_files:
                    file_st = (
                        _stat_safe(file_path, source_label=input_label)
                        if self._allow_symlinks
                        else _lstat_safe(file_path, source_label=input_label)
                    )
                    inode_key = (file_st.st_dev, file_st.st_ino)
                    if inode_key not in seen_inodes:
                        seen_inodes.add(inode_key)
                        discovered.append(file_path)
            elif stat.S_ISREG(st.st_mode):
                if path.suffix.lower() not in _HTML_SUFFIXES:
                    raise PageSourceError(
                        "unsupported_file_type",
                        f"Input file must have a .html or .htm extension ({input_label}).",
                        source_label=input_label,
                    ) from None
                inode_key = (st.st_dev, st.st_ino)
                if inode_key not in seen_inodes:
                    seen_inodes.add(inode_key)
                    discovered.append(path)
            else:
                raise PageSourceError(
                    "not_regular_file",
                    f"Input path is neither a regular file nor a directory ({input_label}).",
                    source_label=input_label,
                ) from None

        return discovered

    def _load_all_documents(self) -> tuple[PageDocument, ...]:
        files = self._discover_files()
        observed_at = self._observed_at if self._observed_at is not None else _current_utc_timestamp()
        docs: list[PageDocument] = []
        for idx, file_path in enumerate(files, start=1):
            label = f"page-{idx:03d}"
            raw_bytes = _read_regular_file_bytes(
                file_path,
                source_label=label,
                allow_symlinks=self._allow_symlinks,
                max_file_bytes=self._max_file_bytes,
            )
            html_text = _decode_utf8_html_bytes(raw_bytes, source_label=label)
            docs.append(
                PageDocument(
                    html=html_text,
                    observed_at=observed_at,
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
        """Load local HTML documents, optionally filtering to pages referencing `order_ids`."""
        _validate_date_window(since, before)
        normalized_ids: tuple[str, ...] | None = None
        if order_ids is not None:
            if isinstance(order_ids, (str, bytes, bytearray)):
                raise PageSourceError(
                    "invalid_filter",
                    "order_ids must be a sequence of order ID strings, not a bare string.",
                ) from None
            normalized_ids = tuple(_validate_order_id_filter(oid) for oid in order_ids)

        docs = self._load_all_documents()
        if normalized_ids is None:
            return docs
        if not normalized_ids:
            return ()
        return tuple(doc for doc in docs if any(oid in doc.html for oid in normalized_ids))

    def fetch_order_pages(self, order_id: str) -> tuple[PageDocument, ...]:
        """Load local HTML documents referencing a specific order ID."""
        cleaned = _validate_order_id_filter(order_id)
        docs = self._load_all_documents()
        return tuple(doc for doc in docs if cleaned in doc.html)

    def fetch_list_pages(
        self,
        *,
        since: _dt.date | None = None,
        before: _dt.date | None = None,
    ) -> tuple[PageDocument, ...]:
        """Load local HTML list/capture documents after validating optional date bounds."""
        _validate_date_window(since, before)
        return self._load_all_documents()


__all__ = [
    "DEFAULT_MAX_HTML_BYTES",
    "KNOWN_PAGE_VIEWS",
    "LocalHtmlSource",
    "PageDocument",
    "PageFetcher",
    "PageSourceError",
    "PageView",
]
