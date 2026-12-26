"""Persistent, fail-closed browser cooldown state stored under the user state directory.

Stores ONLY the UTC expiry timestamp (`expires_at`) and a closed reason code (`reason`)
in an owner-only (`0600`) JSON file, written atomically via temp file + `os.replace`.
Never stores order IDs, URLs, raw headers, cookies, credentials, or HTML content.
"""

from __future__ import annotations

import datetime as _dt
from email.utils import parsedate_to_datetime
from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
from typing import Any, Callable, Iterator

from amazon_orders.contract.validator import _is_valid_rfc3339_utc_datetime

from .errors import BrowserFetchError

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms have no flock
    fcntl = None  # type: ignore[assignment]

DEFAULT_COOLDOWN_HOURS = 24
DEFAULT_COOLDOWN_SECONDS = DEFAULT_COOLDOWN_HOURS * 3600
_MAX_RETRY_AFTER_SECONDS = 365 * 86_400  # 1 year cap on both `Retry-After` forms
_LOCK_TIMEOUT_SECONDS = 10.0
_LOCK_POLL_SECONDS = 0.02
_MAX_COOLDOWN_FILE_BYTES = 1024
_STATE_DIR_NAME = "amazon-orders"
_COOLDOWN_FILENAME = "cooldown.json"
_ASCII_NONNEG_INT_RE = re.compile(r"\A\d+\Z", re.ASCII)

OBJECTION_ERROR_CODES: frozenset[str] = frozenset(
    {
        "http_429",
        "http_503",
        "captcha_detected",
        "unrecognized_redirect",
    }
)


def utc_now() -> _dt.datetime:
    """Return the current UTC timestamp."""
    return _dt.datetime.now(_dt.timezone.utc)


def _format_utc_rfc3339(dt: _dt.datetime) -> str:
    utc_dt = _normalize_utc_datetime(dt)
    if utc_dt.microsecond:
        # Round up so a serialized timestamp never understates when the cooldown ends.
        utc_dt = utc_dt.replace(microsecond=0) + _dt.timedelta(seconds=1)
    return utc_dt.isoformat().replace("+00:00", "Z")


def _normalize_utc_datetime(dt: _dt.datetime) -> _dt.datetime:
    if not isinstance(dt, _dt.datetime) or dt.tzinfo is None or dt.utcoffset() is None:
        raise BrowserFetchError(
            "invalid_config",
            "wall_clock must return a timezone-aware datetime.",
        ) from None
    return dt.astimezone(_dt.timezone.utc)


def resolve_default_cooldown_path() -> Path:
    """Resolve the cooldown state file path under the user state directory (XDG_STATE_HOME)."""
    raw_xdg = os.environ.get("XDG_STATE_HOME")
    if raw_xdg is not None:
        if "\x00" in raw_xdg:
            raise BrowserFetchError(
                "cooldown_state_unreadable",
                "User state directory environment variable is invalid.",
            ) from None
        stripped = raw_xdg.strip()
        # Per XDG Base Directory specification, ignore empty or relative XDG_STATE_HOME values.
        if stripped and os.path.isabs(stripped):
            return Path(stripped) / _STATE_DIR_NAME / _COOLDOWN_FILENAME
    return Path.home() / ".local" / "state" / _STATE_DIR_NAME / _COOLDOWN_FILENAME


def parse_retry_after(
    retry_after: str | None,
    *,
    now: _dt.datetime,
) -> _dt.datetime | None:
    """Parse an RFC 9110 `Retry-After` header (delta-seconds or HTTP-date) into UTC datetime.

    Both forms are capped at one year from `now`.
    Returns `None` if `retry_after` is missing or malformed. Never echoes raw header text.
    """
    if retry_after is None or not isinstance(retry_after, str):
        return None
    if "\x00" in retry_after or "\r" in retry_after or "\n" in retry_after:
        return None
    val = retry_after.strip()
    if not val or len(val) > 128:
        return None

    now_utc = _normalize_utc_datetime(now)
    latest = now_utc + _dt.timedelta(seconds=_MAX_RETRY_AFTER_SECONDS)

    if _ASCII_NONNEG_INT_RE.fullmatch(val):
        return now_utc + _dt.timedelta(seconds=min(int(val), _MAX_RETRY_AFTER_SECONDS))

    try:
        parsed = parsedate_to_datetime(val)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None

    if parsed is None:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    else:
        try:
            parsed = parsed.astimezone(_dt.timezone.utc)
        except OverflowError:
            return None
    return min(parsed, latest)


def later_retry_after(first: str | None, second: str | None) -> str | None:
    """Return whichever raw `Retry-After` value ends later, ignoring missing or malformed ones."""
    now = utc_now()
    first_dt = parse_retry_after(first, now=now)
    second_dt = parse_retry_after(second, now=now)
    if second_dt is None:
        return first
    if first_dt is None or second_dt > first_dt:
        return second
    return first


def compute_cooldown_expiry(
    *,
    now: _dt.datetime,
    retry_after: str | None = None,
) -> _dt.datetime:
    """Return `now + 24 hours`, or the parsed `Retry-After` timestamp if that is later."""
    now_utc = _normalize_utc_datetime(now)
    default_expiry = now_utc + _dt.timedelta(hours=DEFAULT_COOLDOWN_HOURS)
    retry_expiry = parse_retry_after(retry_after, now=now_utc)
    if retry_expiry is not None and retry_expiry > default_expiry:
        return retry_expiry
    return default_expiry


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate key")
    return out


def _parse_cooldown_payload(raw_bytes: bytes) -> tuple[_dt.datetime, str]:
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
        payload = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (ValueError, RecursionError):
        raise BrowserFetchError(
            "cooldown_state_corrupt",
            "Browser cooldown state file is corrupt; inspect or remove it only after confirming the cooldown period has ended.",
        ) from None

    if not isinstance(payload, dict) or set(payload.keys()) != {"expires_at", "reason"}:
        raise BrowserFetchError(
            "cooldown_state_corrupt",
            "Browser cooldown state file has an unexpected format; inspect or remove it only after confirming the cooldown period has ended.",
        ) from None

    expires_raw = payload["expires_at"]
    reason = payload["reason"]
    if (
        not isinstance(reason, str)
        or reason not in OBJECTION_ERROR_CODES
        or not isinstance(expires_raw, str)
        or not _is_valid_rfc3339_utc_datetime(expires_raw)
    ):
        raise BrowserFetchError(
            "cooldown_state_corrupt",
            "Browser cooldown state file contains invalid cooldown data; inspect or remove it only after confirming the cooldown period has ended.",
        ) from None

    try:
        expires_dt = _dt.datetime.fromisoformat(expires_raw.replace("Z", "+00:00")).astimezone(
            _dt.timezone.utc
        )
    except (ValueError, OverflowError):
        raise BrowserFetchError(
            "cooldown_state_corrupt",
            "Browser cooldown state file contains an unreadable timestamp; inspect or remove it only after confirming the cooldown period has ended.",
        ) from None

    return expires_dt, reason


def _read_cooldown(path: Path) -> tuple[_dt.datetime, str] | None:
    """Read `(expires_at, reason)`, or `None` if no state exists. Raises if corrupt/unreadable."""
    # Reject a symlinked app state directory before opening the file.
    parent = path.parent
    try:
        parent_st = os.lstat(parent)
    except FileNotFoundError:
        return None
    except OSError:
        raise BrowserFetchError(
            "cooldown_state_unreadable",
            "Browser cooldown state directory is unreadable; check user state directory permissions before retrying.",
        ) from None

    if stat.S_ISLNK(parent_st.st_mode) or not stat.S_ISDIR(parent_st.st_mode):
        raise BrowserFetchError(
            "cooldown_state_corrupt",
            "Browser cooldown state directory is invalid or a symlink; fix the user state directory before retrying.",
        ) from None

    # O_NONBLOCK: opening a FIFO must not hang before the regular-file check below.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BrowserFetchError(
                "cooldown_state_corrupt",
                "Browser cooldown state file is a symlink; remove or repair it before retrying.",
            ) from None
        raise BrowserFetchError(
            "cooldown_state_unreadable",
            "Browser cooldown state file is unreadable; check permissions before retrying.",
        ) from None

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BrowserFetchError(
                "cooldown_state_corrupt",
                "Browser cooldown state path is not a regular file; inspect it before retrying.",
            ) from None
        if st.st_size > _MAX_COOLDOWN_FILE_BYTES:
            raise BrowserFetchError(
                "cooldown_state_corrupt",
                "Browser cooldown state file exceeds maximum expected size; inspect or remove it only after confirming the cooldown period has ended.",
            ) from None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_COOLDOWN_FILE_BYTES:
                raise BrowserFetchError(
                    "cooldown_state_corrupt",
                    "Browser cooldown state file exceeds maximum expected size; inspect or remove it only after confirming the cooldown period has ended.",
                ) from None
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
    except BrowserFetchError:
        raise
    except OSError:
        raise BrowserFetchError(
            "cooldown_state_unreadable",
            "Browser cooldown state file could not be read; check permissions before retrying.",
        ) from None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    return _parse_cooldown_payload(raw_bytes)


@contextmanager
def _lockfile_lock(parent: Path) -> Iterator[None]:
    """Portable cross-process fallback lock using an atomic `O_CREAT | O_EXCL` lockfile."""
    lock_path = parent / ".cooldown.lock"
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    deadline = time.monotonic() + _LOCK_TIMEOUT_SECONDS
    while True:
        try:
            lock_fd = os.open(lock_path, open_flags, 0o600)
            os.close(lock_fd)
            break
        except FileExistsError:
            if time.monotonic() >= deadline:
                raise TimeoutError("Cooldown state is locked by another process") from None
            time.sleep(_LOCK_POLL_SECONDS)
    try:
        yield
    finally:
        try:
            lock_path.unlink()
        except OSError:
            pass


@contextmanager
def _state_lock(parent: Path) -> Iterator[None]:
    """Serialize cooldown changes across processes with an exclusive lock.

    Uses `flock` on the state directory when supported (leaving no extra file behind). If the
    filesystem does not support directory `flock`, falls back to an atomic `O_CREAT | O_EXCL`
    lockfile so concurrent writes and expired-file removals still serialize. Never proceeds
    unlocked: if serialization cannot be obtained, raises `OSError` / `TimeoutError`.
    """
    if fcntl is None:  # pragma: no cover - non-POSIX platforms
        with _lockfile_lock(parent):
            yield
        return

    fd = os.open(parent, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    flock_unsupported = False
    try:
        deadline = time.monotonic() + _LOCK_TIMEOUT_SECONDS
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Cooldown state is locked by another process") from None
                time.sleep(_LOCK_POLL_SECONDS)
            except OSError as exc:
                if exc.errno in {
                    errno.ENOTSUP,
                    errno.EOPNOTSUPP,
                    errno.ENOSYS,
                    errno.EINVAL,
                }:
                    flock_unsupported = True
                    break
                raise
        if not flock_unsupported:
            yield
    finally:
        os.close(fd)  # also releases any held flock

    if flock_unsupported:
        with _lockfile_lock(parent):
            yield


def _raise_if_active(state: tuple[_dt.datetime, str] | None, *, now_utc: _dt.datetime) -> None:
    if state is None:
        return
    expires_dt, reason = state
    if now_utc < expires_dt:
        raise BrowserFetchError(
            "cooldown_active",
            f"Browser fetching is in cooldown until {_format_utc_rfc3339(expires_dt)} (reason: {reason}); "
            "retry after the cooldown ends.",
        ) from None


def check_cooldown(
    cooldown_path: Path | None = None,
    *,
    wall_clock: Callable[[], _dt.datetime] = utc_now,
) -> None:
    """Fail closed if a browser cooldown is active or if the state file is corrupt/unreadable.

    Must be called before any connection to the browser.
    """
    path = resolve_default_cooldown_path() if cooldown_path is None else cooldown_path
    now_utc = _normalize_utc_datetime(wall_clock())
    state = _read_cooldown(path)
    _raise_if_active(state, now_utc=now_utc)
    if state is None:
        return

    # Expired: remove it best-effort. Re-read under the lock first, because another process may
    # have replaced the expired state with a new cooldown since the read above.
    try:
        with _state_lock(path.parent):
            _raise_if_active(_read_cooldown(path), now_utc=now_utc)
            path.unlink(missing_ok=True)
    except OSError:
        pass


def _ensure_state_parent_dir(parent: Path, *, enforce_owner_mode: bool) -> None:
    try:
        st = os.lstat(parent)
    except FileNotFoundError:
        grandparent = parent.parent
        if grandparent != parent:
            grandparent.mkdir(parents=True, exist_ok=True)
        try:
            os.mkdir(parent, 0o700)
        except FileExistsError:
            st = os.lstat(parent)
        else:
            if enforce_owner_mode:
                os.chmod(parent, 0o700)
            return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise OSError(errno.ENOTDIR, "Cooldown state parent is not a real directory")


def write_cooldown(
    reason: str,
    *,
    cooldown_path: Path | None = None,
    wall_clock: Callable[[], _dt.datetime] = utc_now,
    retry_after: str | None = None,
) -> tuple[str, bool]:
    """Atomically persist a cooldown state file with owner-only (`0600`) permissions.

    Only ever extends: an existing later expiry is kept, and reported as the one in effect.
    Returns `(expires_at_rfc3339, written_ok)`. Never raises on filesystem write failure so the
    caller can report both the objection stop and the inability to persist cooldown state.
    """
    if reason not in OBJECTION_ERROR_CODES:
        raise BrowserFetchError(
            "invalid_config",
            "Invalid cooldown reason code.",
        ) from None

    now_utc = _normalize_utc_datetime(wall_clock())
    expires_dt = compute_cooldown_expiry(now=now_utc, retry_after=retry_after)
    expires_str = _format_utc_rfc3339(expires_dt)

    try:
        path = resolve_default_cooldown_path() if cooldown_path is None else cooldown_path
    except BrowserFetchError:
        return expires_str, False

    try:
        _ensure_state_parent_dir(path.parent, enforce_owner_mode=(cooldown_path is None))
        with _state_lock(path.parent):
            existing = _read_cooldown(path)
            if existing is not None and existing[0] >= expires_dt:
                return _format_utc_rfc3339(existing[0]), True
            return expires_str, _replace_cooldown_file(path, expires_str=expires_str, reason=reason)
    except (BrowserFetchError, OSError):
        # Corrupt or unreadable state is left alone: it already blocks every later run.
        return expires_str, False


def _replace_cooldown_file(path: Path, *, expires_str: str, reason: str) -> bool:
    """Atomically replace the state file; the caller holds the state lock."""
    payload_bytes = (
        json.dumps(
            {"expires_at": expires_str, "reason": reason},
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")

    tmp_path: Path | None = None
    fd: int = -1
    try:
        open_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
        )
        for _ in range(8):
            candidate = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(candidate, open_flags, 0o600)
                tmp_path = candidate
                break
            except FileExistsError:
                continue
        if fd < 0 or tmp_path is None:
            return False

        os.fchmod(fd, 0o600)
        view = memoryview(payload_bytes)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                return False
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1

        os.replace(tmp_path, path)
        tmp_path = None

        # Best-effort directory fsync for crash durability.
        try:
            dir_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass

        return True
    except OSError:
        return False
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


__all__ = [
    "DEFAULT_COOLDOWN_HOURS",
    "DEFAULT_COOLDOWN_SECONDS",
    "OBJECTION_ERROR_CODES",
    "check_cooldown",
    "compute_cooldown_expiry",
    "later_retry_after",
    "parse_retry_after",
    "resolve_default_cooldown_path",
    "utc_now",
    "write_cooldown",
]
