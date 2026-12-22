"""Persistent, fail-closed browser cooldown state stored under the user state directory.

Stores ONLY the UTC expiry timestamp (`expires_at`) and a closed reason code (`reason`)
in an owner-only (`0600`) JSON file, written atomically via temp file + `os.replace`.
Never stores order IDs, URLs, raw headers, cookies, credentials, or HTML content.
"""

from __future__ import annotations

import datetime as _dt
from email.utils import parsedate_to_datetime
import errno
import json
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Callable

from amazon_orders.contract.validator import _is_valid_rfc3339_utc_datetime

from .errors import BrowserFetchError

DEFAULT_COOLDOWN_HOURS = 24
DEFAULT_COOLDOWN_SECONDS = DEFAULT_COOLDOWN_HOURS * 3600
_MAX_RETRY_AFTER_SECONDS = 365 * 86_400  # 1 year upper clamp to prevent datetime overflow
_MAX_COOLDOWN_FILE_BYTES = 1024
_STATE_DIR_NAME = "amazon-orders"
_COOLDOWN_FILENAME = "cooldown.json"
_ASCII_NONNEG_INT_RE = re.compile(r"\A\d+\Z", re.ASCII)

OBJECTION_ERROR_CODES: frozenset[str] = frozenset(
    {
        "http_429",
        "http_503",
        "captcha_detected",
    }
)


def utc_now() -> _dt.datetime:
    """Return the current UTC timestamp truncated to whole seconds."""
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)


def _format_utc_rfc3339(dt: _dt.datetime) -> str:
    utc_dt = _normalize_utc_datetime(dt)
    return utc_dt.isoformat().replace("+00:00", "Z")


def _normalize_utc_datetime(dt: _dt.datetime) -> _dt.datetime:
    if not isinstance(dt, _dt.datetime) or dt.tzinfo is None or dt.utcoffset() is None:
        raise BrowserFetchError(
            "invalid_config",
            "wall_clock must return a timezone-aware datetime.",
        ) from None
    utc_dt = dt.astimezone(_dt.timezone.utc)
    if utc_dt.microsecond:
        # Round up sub-second expiries so formatted timestamps never understate cooldown end.
        utc_dt = utc_dt.replace(microsecond=0) + _dt.timedelta(seconds=1)
    return utc_dt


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

    if _ASCII_NONNEG_INT_RE.fullmatch(val):
        seconds = min(int(val), _MAX_RETRY_AFTER_SECONDS)
        try:
            return now_utc + _dt.timedelta(seconds=seconds)
        except OverflowError:
            return None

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
    return parsed.replace(microsecond=0)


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


def _parse_cooldown_payload(raw_bytes: bytes) -> tuple[_dt.datetime, str]:
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
        payload = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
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

    # Reject a symlinked app state directory before opening the file.
    parent = path.parent
    try:
        parent_st = os.lstat(parent)
    except FileNotFoundError:
        return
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

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return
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

    expires_dt, reason = _parse_cooldown_payload(raw_bytes)
    if now_utc < expires_dt:
        expires_str = _format_utc_rfc3339(expires_dt)
        raise BrowserFetchError(
            "cooldown_active",
            f"Browser fetching is in cooldown until {expires_str} (reason: {reason}); "
            "retry after the cooldown ends.",
        ) from None

    # Expired cooldown: clean up best-effort without failing if directory is read-only.
    try:
        path.unlink()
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
        _ensure_state_parent_dir(path.parent, enforce_owner_mode=(cooldown_path is None))

        # Refuse to overwrite a symlink or directory at the target path.
        try:
            existing_st = os.lstat(path)
        except FileNotFoundError:
            existing_st = None
        if existing_st is not None and (
            stat.S_ISLNK(existing_st.st_mode) or not stat.S_ISREG(existing_st.st_mode)
        ):
            return expires_str, False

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
            return expires_str, False

        os.fchmod(fd, 0o600)
        view = memoryview(payload_bytes)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                return expires_str, False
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

        return expires_str, True
    except OSError:
        return expires_str, False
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
    "parse_retry_after",
    "resolve_default_cooldown_path",
    "utc_now",
    "write_cooldown",
]
