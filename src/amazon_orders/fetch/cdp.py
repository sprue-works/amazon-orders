"""Zero-dependency stdlib loopback-only Chrome DevTools Protocol (CDP) browser transport.

Connects strictly to loopback HTTP/WebSocket CDP endpoints (127.0.0.1, localhost, [::1]),
bypasses proxy environment variables, rejects HTTP redirects, implements minimal RFC 6455
WebSocket framing over stdlib sockets, creates an ephemeral background tab per fetch,
extracts final URL + `document.documentElement.outerHTML`, and closes the ephemeral tab
in `finally` (including best-effort reconnect if the WebSocket dropped).

Never calls `Network.getCookies`, never retains/exports/logs cookies, request headers, credentials,
MFA codes, or session tokens, and never writes fetched HTML to disk. Chrome includes headers in its
network events; each event is reduced to the main document's status and `Retry-After` on arrival
(while the transactions list is scrolled, also those of HTTP 429/503 answers from the marketplace).
"""

from __future__ import annotations

import base64
from collections.abc import Callable
import datetime as _dt
import hashlib
import hmac
import json
import math
import os
import re
import socket
import struct
import time
from typing import Any
from urllib.parse import urlsplit
import warnings

from bs4 import (
    BeautifulSoup,
    CData,
    Comment,
    Declaration,
    MarkupResemblesLocatorWarning,
    ProcessingInstruction,
    Tag,
    XMLParsedAsHTMLWarning,
)

from amazon_orders.html.detectors import _is_hidden_element
from amazon_orders.sources import DEFAULT_MAX_HTML_BYTES

from .cooldown import later_retry_after
from .errors import AmazonObjectionError, BrowserFetchError
from .guards import (
    check_fetched_page,
    check_human_verification_bounded,
    http_objection,
    is_unrecognized_redirect,
    make_objection,
    redacted_page_address,
    url_objection,
)
from .transport import FetchedPage
from .urls import (
    DEFAULT_CDP_URL,
    KNOWN_MARKETPLACE_HOSTS,
    LOOPBACK_HOSTS,
    LoopbackEndpoint,
    is_loopback_ip,
    validate_cdp_url,
    validate_cdp_ws_url,
)

DEFAULT_CONNECT_TIMEOUT_SECONDS = 5.0
DEFAULT_NAVIGATION_TIMEOUT_SECONDS = 30.0
_CLOSE_TARGET_TIMEOUT_SECONDS = 5.0
_TIMEOUT_DOM_PROBE_SECONDS = 1.0
_QUIT_POLL_SECONDS = 0.1
_MAX_VERSION_BODY_BYTES = 1_048_576  # 1 MiB cap for /json/version
_VERSION_READ_CHUNK_BYTES = 16_384
_MAX_WS_HEADER_BYTES = 65_536  # 64 KiB cap for HTTP 101 handshake headers
_MAX_CONTROL_FRAME_BYTES = 125
_MAX_EXTRA_RETRY_AFTER_ENTRIES = 64
_MAX_OPEN_REQUESTS = 1000
# Bounded waits for response metadata that Chrome may deliver just after the event being handled.
_RETRY_AFTER_SETTLE_SECONDS = 0.25
_RESPONSE_STATUS_SETTLE_SECONDS = 1.0
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

_EXTRACT_DOM_JS = (
    "(() => ({"
    "url: String(window.location ? window.location.href : ''),"
    "html: document.documentElement ? String(document.documentElement.outerHTML) : ''"
    "}))()"
)

# How long one scroll of the transactions list may take to bring new rows.
_SCROLL_ROWS_WAIT_SECONDS = 10.0
# Finds the box that scrolls the transaction rows (links with an amount) and, if asked, scrolls it to its end.
# `rows` is null without such a box. A box may have nothing to scroll yet, so an overflowing one is preferred.
_TRANSACTION_LIST_JS = r"""(() => {
  const widget = document.querySelector('#cpefront-mpo-widget');
  const rowsIn = (el) => Array.from(el.querySelectorAll('a')).filter(
    (a) => /[$\u00a3\u20ac\u00a5]\s*\d|\d[.,]\d\d(?!\d)/.test(a.textContent));
  let list = null;
  for (const row of widget ? rowsIn(widget).reverse() : []) {
    const boxes = [];
    for (let el = row.parentElement; el && el !== widget; el = el.parentElement) {
      if (/^(auto|scroll)$/.test(getComputedStyle(el).overflowY)) boxes.push(el);
    }
    list = boxes.find((el) => el.scrollHeight > el.clientHeight + 1) || boxes[0] || null;
    if (list) break;
  }
  if (list && %s) list.scrollTo({top: list.scrollHeight, behavior: 'instant'});
  return {
    url: String(window.location.href).split('#')[0],
    ready: document.readyState === 'complete',
    rows: list ? rowsIn(list).length : null,
  };
})()"""


def _utc_now_rfc3339() -> str:
    return (
        _dt.datetime.now(_dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _time_left(deadline: float) -> float:
    """Seconds until `deadline`, but never zero or less, which sockets do not take as a timeout."""
    return max(0.001, deadline - time.monotonic())


def _validate_positive_timeout(value: float, *, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BrowserFetchError("invalid_config", f"{name} must be a positive number.") from None
    fval = float(value)
    if not math.isfinite(fval) or fval <= 0.0:
        raise BrowserFetchError("invalid_config", f"{name} must be a positive finite number.") from None
    return fval


def _validate_navigation_target_url(url: str) -> str:
    """Defense-in-depth check: transport only navigates to clean `https://` URLs."""
    if not isinstance(url, str) or not url:
        raise BrowserFetchError("disallowed_url", "Navigation URL must be a non-empty HTTPS URL.") from None
    try:
        url.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise BrowserFetchError("disallowed_url", "Navigation URL contains invalid UTF-8.") from None
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch == "\\" for ch in url):
        raise BrowserFetchError("disallowed_url", "Navigation URL contains disallowed characters.") from None
    try:
        parts = urlsplit(url)
    except ValueError:
        raise BrowserFetchError("disallowed_url", "Navigation URL is malformed.") from None
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise BrowserFetchError("disallowed_url", "Transport only supports HTTPS navigation URLs.") from None
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise BrowserFetchError("disallowed_url", "Navigation URL must not contain credentials.") from None
    return url


def _connect_loopback(endpoint: LoopbackEndpoint, *, timeout: float) -> socket.socket:
    """Resolve `endpoint` and open a TCP socket strictly to a verified loopback IP."""
    if endpoint.host not in LOOPBACK_HOSTS:
        raise BrowserFetchError(
            "non_loopback_cdp",
            "Refused to connect to a non-loopback CDP host.",
        ) from None

    try:
        infos = socket.getaddrinfo(endpoint.host, endpoint.port, type=socket.SOCK_STREAM)
    except OSError:
        raise BrowserFetchError(
            "browser_unreachable",
            "Unable to resolve the local browser CDP loopback endpoint.",
        ) from None

    if not infos:
        raise BrowserFetchError(
            "browser_unreachable",
            "Unable to resolve the local browser CDP loopback endpoint.",
        ) from None

    # Fail closed if ANY resolved address for localhost/endpoint is non-loopback.
    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        ip_str = str(sockaddr[0])
        if not is_loopback_ip(ip_str):
            raise BrowserFetchError(
                "non_loopback_cdp",
                "CDP endpoint resolved to a non-loopback IP address.",
            ) from None

    deadline = time.monotonic() + timeout
    last_timeout = False
    for family, socktype, proto, _canonname, sockaddr in infos:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            last_timeout = True
            break
        try:
            sock = socket.socket(family, socktype, proto)
        except OSError:
            continue
        try:
            sock.settimeout(remaining)
            sock.connect(sockaddr)
            return sock
        except TimeoutError:
            last_timeout = True
            sock.close()
        except OSError:
            sock.close()

    if last_timeout:
        raise BrowserFetchError(
            "browser_timeout",
            "Timed out connecting to the local browser CDP endpoint.",
        ) from None
    raise BrowserFetchError(
        "browser_unreachable",
        "Unable to connect to the local browser CDP endpoint; ensure your browser is running with --remote-debugging-port.",
    ) from None


def _recv_http_chunk(sock: socket.socket, *, deadline: float, max_bytes: int) -> bytes:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise BrowserFetchError(
            "browser_timeout",
            "Timed out querying the local browser CDP endpoint.",
        ) from None
    sock.settimeout(remaining)
    try:
        return sock.recv(max_bytes)
    except TimeoutError:
        raise BrowserFetchError(
            "browser_timeout",
            "Timed out querying the local browser CDP endpoint.",
        ) from None
    except OSError:
        raise BrowserFetchError(
            "browser_unreachable",
            "Unable to communicate with the local browser CDP endpoint.",
        ) from None


def _send_http_all(sock: socket.socket, data: bytes, *, deadline: float) -> None:
    view = memoryview(data)
    sent = 0
    while sent < len(view):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BrowserFetchError(
                "browser_timeout",
                "Timed out querying the local browser CDP endpoint.",
            ) from None
        sock.settimeout(remaining)
        try:
            n = sock.send(view[sent:])
        except TimeoutError:
            raise BrowserFetchError(
                "browser_timeout",
                "Timed out querying the local browser CDP endpoint.",
            ) from None
        except OSError:
            raise BrowserFetchError(
                "browser_unreachable",
                "Unable to communicate with the local browser CDP endpoint.",
            ) from None
        if n <= 0:
            raise BrowserFetchError(
                "browser_unreachable",
                "Local browser CDP endpoint closed connection while sending request.",
            ) from None
        sent += n


def _decode_chunked_body(
    sock: socket.socket,
    buf: bytearray,
    *,
    deadline: float,
    max_body_bytes: int,
) -> bytes:
    out = bytearray()

    def _read_line() -> bytes:
        while True:
            idx = buf.find(b"\r\n")
            if idx != -1:
                line = bytes(buf[:idx])
                del buf[: idx + 2]
                return line
            if len(buf) > 4096:
                raise BrowserFetchError(
                    "invalid_cdp_response",
                    "Local browser CDP /json/version returned a malformed chunked response.",
                ) from None
            chunk = _recv_http_chunk(sock, deadline=deadline, max_bytes=_VERSION_READ_CHUNK_BYTES)
            if not chunk:
                raise BrowserFetchError(
                    "invalid_cdp_response",
                    "Local browser CDP /json/version chunked response ended prematurely.",
                ) from None
            buf.extend(chunk)

    def _read_exact_body(n: int) -> bytes:
        while len(buf) < n:
            chunk = _recv_http_chunk(sock, deadline=deadline, max_bytes=_VERSION_READ_CHUNK_BYTES)
            if not chunk:
                raise BrowserFetchError(
                    "invalid_cdp_response",
                    "Local browser CDP /json/version chunked response ended prematurely.",
                ) from None
            buf.extend(chunk)
        data = bytes(buf[:n])
        del buf[:n]
        return data

    while True:
        size_line = _read_line().split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_line, 16)
        except ValueError:
            raise BrowserFetchError(
                "invalid_cdp_response",
                "Local browser CDP /json/version returned an invalid chunk size.",
            ) from None
        if chunk_size < 0:
            raise BrowserFetchError(
                "invalid_cdp_response",
                "Local browser CDP /json/version returned an invalid chunk size.",
            ) from None
        if chunk_size == 0:
            return bytes(out)
        if len(out) + chunk_size > max_body_bytes:
            raise BrowserFetchError(
                "cdp_response_too_large",
                "Local browser CDP /json/version response exceeded maximum allowed size.",
            ) from None
        out.extend(_read_exact_body(chunk_size))
        crlf = _read_exact_body(2)
        if crlf != b"\r\n":
            raise BrowserFetchError(
                "invalid_cdp_response",
                "Local browser CDP /json/version returned malformed chunk framing.",
            ) from None


def _discover_browser_ws_endpoint(
    cdp_endpoint: LoopbackEndpoint,
    *,
    timeout: float,
) -> LoopbackEndpoint:
    """Query loopback `/json/version` under a strict per-recv monotonic deadline (no proxies/redirects)."""
    deadline = time.monotonic() + timeout
    sock = _connect_loopback(cdp_endpoint, timeout=timeout)
    try:
        req = (
            f"GET /json/version HTTP/1.1\r\n"
            f"Host: {cdp_endpoint.host_header}\r\n"
            f"Accept: application/json\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("ascii")
        _send_http_all(sock, req, deadline=deadline)

        buf = bytearray()
        header_end = -1
        while True:
            header_end = buf.find(b"\r\n\r\n")
            if header_end != -1:
                break
            if len(buf) > _MAX_WS_HEADER_BYTES:
                raise BrowserFetchError(
                    "cdp_response_too_large",
                    "Local browser CDP /json/version headers exceeded maximum allowed size.",
                ) from None
            chunk = _recv_http_chunk(sock, deadline=deadline, max_bytes=4096)
            if not chunk:
                raise BrowserFetchError(
                    "invalid_cdp_response",
                    "Local browser CDP /json/version closed before sending headers.",
                ) from None
            buf.extend(chunk)

        if header_end > _MAX_WS_HEADER_BYTES:
            raise BrowserFetchError(
                "cdp_response_too_large",
                "Local browser CDP /json/version headers exceeded maximum allowed size.",
            ) from None

        header_bytes = bytes(buf[:header_end])
        del buf[: header_end + 4]
        try:
            header_text = header_bytes.decode("iso-8859-1")
        except UnicodeDecodeError:
            raise BrowserFetchError(
                "invalid_cdp_response",
                "Local browser CDP /json/version returned unreadable headers.",
            ) from None

        lines = header_text.split("\r\n")
        status_parts = lines[0].split(" ", 2) if lines else []
        if len(status_parts) < 2 or not status_parts[0].upper().startswith("HTTP/1."):
            raise BrowserFetchError(
                "invalid_cdp_response",
                "Local browser CDP /json/version returned a malformed HTTP status line.",
            ) from None
        try:
            status = int(status_parts[1])
        except ValueError:
            raise BrowserFetchError(
                "invalid_cdp_response",
                "Local browser CDP /json/version returned an invalid HTTP status code.",
            ) from None

        if 300 <= status < 400:
            raise BrowserFetchError(
                "cdp_redirect_rejected",
                "Refused HTTP redirect returned by the local browser CDP endpoint.",
            ) from None
        if status != 200:
            raise BrowserFetchError(
                "cdp_http_error",
                "Local browser CDP endpoint returned an unexpected HTTP status.",
            ) from None

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k_low = k.strip().lower()
            v_clean = v.strip()
            headers[k_low] = f"{headers[k_low]}, {v_clean}" if k_low in headers else v_clean

        te = headers.get("transfer-encoding", "").lower()
        if "chunked" in te:
            raw = _decode_chunked_body(
                sock,
                buf,
                deadline=deadline,
                max_body_bytes=_MAX_VERSION_BODY_BYTES,
            )
        elif "content-length" in headers:
            try:
                content_length = int(headers["content-length"].strip())
            except ValueError:
                raise BrowserFetchError(
                    "invalid_cdp_response",
                    "Local browser CDP /json/version returned an invalid Content-Length.",
                ) from None
            if content_length < 0 or content_length > _MAX_VERSION_BODY_BYTES:
                raise BrowserFetchError(
                    "cdp_response_too_large",
                    "Local browser CDP /json/version response exceeded maximum allowed size.",
                ) from None
            while len(buf) < content_length:
                chunk = _recv_http_chunk(sock, deadline=deadline, max_bytes=_VERSION_READ_CHUNK_BYTES)
                if not chunk:
                    raise BrowserFetchError(
                        "invalid_cdp_response",
                        "Local browser CDP /json/version response ended prematurely.",
                    ) from None
                buf.extend(chunk)
            raw = bytes(buf[:content_length])
        else:
            if len(buf) > _MAX_VERSION_BODY_BYTES:
                raise BrowserFetchError(
                    "cdp_response_too_large",
                    "Local browser CDP /json/version response exceeded maximum allowed size.",
                ) from None
            while True:
                chunk = _recv_http_chunk(sock, deadline=deadline, max_bytes=_VERSION_READ_CHUNK_BYTES)
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > _MAX_VERSION_BODY_BYTES:
                    raise BrowserFetchError(
                        "cdp_response_too_large",
                        "Local browser CDP /json/version response exceeded maximum allowed size.",
                    ) from None
            raw = bytes(buf)
    finally:
        try:
            sock.close()
        except OSError:
            pass

    try:
        payload = json.loads(raw.decode("utf-8", errors="strict"))
    except (ValueError, RecursionError):
        raise BrowserFetchError(
            "invalid_cdp_response",
            "Local browser CDP /json/version returned invalid JSON.",
        ) from None

    if not isinstance(payload, dict):
        raise BrowserFetchError(
            "invalid_cdp_response",
            "Local browser CDP /json/version returned an unexpected JSON structure.",
        ) from None

    ws_url = payload.get("webSocketDebuggerUrl")
    if not isinstance(ws_url, str) or not ws_url:
        raise BrowserFetchError(
            "invalid_cdp_response",
            "Local browser CDP /json/version is missing webSocketDebuggerUrl.",
        ) from None

    return validate_cdp_ws_url(ws_url, expected_port=cdp_endpoint.port)


def _mask_bytes(data: bytes, mask: bytes) -> bytes:
    if not data:
        return b""
    m0, m1, m2, m3 = mask
    out = bytearray(data)
    out[0::4] = bytes(b ^ m0 for b in out[0::4])
    out[1::4] = bytes(b ^ m1 for b in out[1::4])
    out[2::4] = bytes(b ^ m2 for b in out[2::4])
    out[3::4] = bytes(b ^ m3 for b in out[3::4])
    return bytes(out)


class _LoopbackWebSocket:
    """Minimal RFC 6455 WebSocket client over a verified loopback TCP socket."""

    def __init__(
        self,
        endpoint: LoopbackEndpoint,
        *,
        connect_timeout: float,
        max_message_bytes: int,
    ) -> None:
        self._endpoint = endpoint
        self._max_message_bytes = max_message_bytes
        self._buf = bytearray()
        self._closed = False
        self._in_frame = False
        deadline = time.monotonic() + connect_timeout
        self._sock: socket.socket = _connect_loopback(endpoint, timeout=connect_timeout)
        try:
            self._perform_handshake(deadline=deadline)
        except Exception:
            self.close()
            raise

    @property
    def closed(self) -> bool:
        return self._closed

    def _set_remaining_timeout(self, deadline: float) -> None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if self._in_frame or len(self._buf) > 0:
                self._mark_closed()
            raise BrowserFetchError(
                "browser_timeout",
                "Timed out waiting for response from the local browser CDP WebSocket.",
            ) from None
        self._sock.settimeout(remaining)

    def _send_all(self, data: bytes, *, deadline: float) -> None:
        if self._closed:
            raise BrowserFetchError(
                "cdp_connection_closed",
                "Local browser CDP WebSocket connection is closed.",
            ) from None
        view = memoryview(data)
        sent = 0
        while sent < len(view):
            try:
                self._set_remaining_timeout(deadline)
                n = self._sock.send(view[sent:])
            except BrowserFetchError:
                if sent > 0:
                    self._mark_closed()
                raise
            except TimeoutError:
                if sent > 0:
                    self._mark_closed()
                raise BrowserFetchError(
                    "browser_timeout",
                    "Timed out writing to the local browser CDP WebSocket.",
                ) from None
            except OSError:
                self._mark_closed()
                raise BrowserFetchError(
                    "cdp_connection_closed",
                    "Local browser CDP WebSocket connection broke while sending.",
                ) from None
            if n <= 0:
                self._mark_closed()
                raise BrowserFetchError(
                    "cdp_connection_closed",
                    "Local browser CDP WebSocket connection closed unexpectedly.",
                ) from None
            sent += n

    def _recv_into_buf(self, *, deadline: float, chunk_size: int = 65_536) -> None:
        self._set_remaining_timeout(deadline)
        try:
            chunk = self._sock.recv(chunk_size)
        except TimeoutError:
            if self._in_frame or len(self._buf) > 0:
                self._mark_closed()
            raise BrowserFetchError(
                "browser_timeout",
                "Timed out reading from the local browser CDP WebSocket.",
            ) from None
        except OSError:
            self._mark_closed()
            raise BrowserFetchError(
                "cdp_connection_closed",
                "Local browser CDP WebSocket connection broke while reading.",
            ) from None
        if not chunk:
            self._mark_closed()
            raise BrowserFetchError(
                "cdp_connection_closed",
                "Local browser CDP WebSocket connection closed unexpectedly.",
            ) from None
        self._buf.extend(chunk)

    def _read_exact(self, n: int, *, deadline: float) -> bytes:
        if n == 0:
            return b""
        while len(self._buf) < n:
            needed = n - len(self._buf)
            self._recv_into_buf(deadline=deadline, chunk_size=max(65_536, min(needed, 262_144)))
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _perform_handshake(self, *, deadline: float) -> None:
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")

        req = (
            f"GET {self._endpoint.path} HTTP/1.1\r\n"
            f"Host: {self._endpoint.host_header}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        ).encode("ascii")
        self._send_all(req, deadline=deadline)

        header_end = -1
        while True:
            header_end = self._buf.find(b"\r\n\r\n")
            if header_end != -1:
                break
            if len(self._buf) > _MAX_WS_HEADER_BYTES:
                raise BrowserFetchError(
                    "cdp_protocol_error",
                    "CDP WebSocket handshake headers exceeded maximum allowed size.",
                ) from None
            self._recv_into_buf(deadline=deadline, chunk_size=4096)

        if header_end > _MAX_WS_HEADER_BYTES:
            raise BrowserFetchError(
                "cdp_protocol_error",
                "CDP WebSocket handshake headers exceeded maximum allowed size.",
            ) from None

        header_bytes = bytes(self._buf[:header_end])
        del self._buf[: header_end + 4]

        try:
            header_text = header_bytes.decode("iso-8859-1")
        except UnicodeDecodeError:
            raise BrowserFetchError(
                "cdp_protocol_error",
                "CDP WebSocket handshake returned unreadable headers.",
            ) from None

        lines = header_text.split("\r\n")
        if not lines:
            raise BrowserFetchError(
                "cdp_protocol_error",
                "CDP WebSocket handshake returned an empty response.",
            ) from None

        status_parts = lines[0].split(" ", 2)
        if len(status_parts) < 2 or not status_parts[0].upper().startswith("HTTP/1."):
            raise BrowserFetchError(
                "cdp_protocol_error",
                "CDP WebSocket handshake returned a malformed HTTP status line.",
            ) from None
        try:
            status_code = int(status_parts[1])
        except ValueError:
            raise BrowserFetchError(
                "cdp_protocol_error",
                "CDP WebSocket handshake returned an invalid HTTP status code.",
            ) from None

        if 300 <= status_code < 400:
            raise BrowserFetchError(
                "cdp_redirect_rejected",
                "Refused HTTP redirect during CDP WebSocket handshake.",
            ) from None
        if status_code != 101:
            raise BrowserFetchError(
                "cdp_protocol_error",
                "CDP WebSocket handshake was rejected by the local browser.",
            ) from None

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k_low = k.strip().lower()
            v_clean = v.strip()
            if k_low in headers:
                headers[k_low] = f"{headers[k_low]}, {v_clean}"
            else:
                headers[k_low] = v_clean

        upgrade_val = headers.get("upgrade", "").lower()
        conn_tokens = {tok.strip().lower() for tok in headers.get("connection", "").split(",")}
        accept_val = headers.get("sec-websocket-accept", "")

        if upgrade_val != "websocket" or "upgrade" not in conn_tokens:
            raise BrowserFetchError(
                "cdp_protocol_error",
                "CDP WebSocket handshake response is missing required upgrade headers.",
            ) from None
        if not hmac.compare_digest(accept_val, expected_accept):
            raise BrowserFetchError(
                "cdp_protocol_error",
                "CDP WebSocket handshake Sec-WebSocket-Accept verification failed.",
            ) from None

    def _send_frame(self, opcode: int, payload: bytes, *, deadline: float) -> None:
        if len(payload) > self._max_message_bytes:
            raise BrowserFetchError(
                "cdp_protocol_error",
                "Outgoing CDP WebSocket frame exceeded maximum allowed size.",
            ) from None
        length = len(payload)
        header = bytearray()
        header.append(0x80 | (opcode & 0x0F))
        if length < 126:
            header.append(0x80 | length)
        elif length <= 0xFFFF:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        mask = os.urandom(4)
        header.extend(mask)
        masked_payload = _mask_bytes(payload, mask)
        self._send_all(bytes(header) + masked_payload, deadline=deadline)

    def send_text(self, text: str, *, deadline: float) -> None:
        payload = text.encode("utf-8", errors="strict")
        self._send_frame(0x1, payload, deadline=deadline)

    def _send_pong(self, payload: bytes, *, deadline: float) -> None:
        self._send_frame(0xA, payload[:_MAX_CONTROL_FRAME_BYTES], deadline=deadline)

    def _send_close_best_effort(self, code: int = 1000) -> None:
        if self._closed:
            return
        try:
            self._send_frame(0x8, struct.pack("!H", code), deadline=time.monotonic() + 1.0)
        except Exception:
            pass

    def recv_text(self, *, deadline: float) -> str:
        """Read one complete UTF-8 text WebSocket message, handling fragmentation and ping/pong."""
        fragments: list[bytes] = []
        accumulated_len = 0
        in_fragmented = False

        while True:
            self._in_frame = in_fragmented
            hdr = self._read_exact(2, deadline=deadline)
            self._in_frame = True
            b0, b1 = hdr[0], hdr[1]
            fin = bool(b0 & 0x80)
            rsv = b0 & 0x70
            opcode = b0 & 0x0F
            masked = bool(b1 & 0x80)
            payload_len = b1 & 0x7F

            if rsv != 0:
                self._mark_closed()
                raise BrowserFetchError(
                    "cdp_protocol_error",
                    "CDP WebSocket received frame with unsupported RSV bits.",
                ) from None

            if masked:
                self._mark_closed()
                raise BrowserFetchError(
                    "cdp_protocol_error",
                    "CDP WebSocket received an invalid masked frame from server.",
                ) from None

            if payload_len == 126:
                payload_len = struct.unpack("!H", self._read_exact(2, deadline=deadline))[0]
            elif payload_len == 127:
                payload_len = struct.unpack("!Q", self._read_exact(8, deadline=deadline))[0]
                if payload_len & (1 << 63):
                    self._mark_closed()
                    raise BrowserFetchError(
                        "cdp_protocol_error",
                        "CDP WebSocket received an invalid 64-bit frame length.",
                    ) from None

            is_control = opcode >= 0x8
            if is_control:
                if not fin or payload_len > _MAX_CONTROL_FRAME_BYTES:
                    self._mark_closed()
                    raise BrowserFetchError(
                        "cdp_protocol_error",
                        "CDP WebSocket received a malformed control frame.",
                    ) from None
                ctrl_payload = self._read_exact(payload_len, deadline=deadline)
                self._in_frame = in_fragmented
                if opcode == 0x9:  # Ping
                    self._send_pong(ctrl_payload, deadline=deadline)
                    continue
                if opcode == 0xA:  # Pong
                    continue
                if opcode == 0x8:  # Close
                    self._send_close_best_effort(1000)
                    self._mark_closed()
                    raise BrowserFetchError(
                        "cdp_connection_closed",
                        "Local browser closed the CDP WebSocket connection.",
                    ) from None
                self._mark_closed()
                raise BrowserFetchError(
                    "cdp_protocol_error",
                    "CDP WebSocket received an unknown control frame opcode.",
                ) from None

            # Data frame checks (enforce message byte budget BEFORE allocating/reading payload).
            if payload_len > self._max_message_bytes or accumulated_len + payload_len > self._max_message_bytes:
                self._mark_closed()
                raise BrowserFetchError(
                    "cdp_frame_too_large",
                    "CDP WebSocket message exceeded maximum supported byte size.",
                ) from None

            if opcode == 0x1:  # Text start
                if in_fragmented:
                    self._mark_closed()
                    raise BrowserFetchError(
                        "cdp_protocol_error",
                        "CDP WebSocket received a new text frame while a fragmented message was incomplete.",
                    ) from None
                payload = self._read_exact(payload_len, deadline=deadline)
                self._in_frame = False
                if fin:
                    return self._decode_utf8_message(payload)
                fragments.append(payload)
                accumulated_len += payload_len
                in_fragmented = True
            elif opcode == 0x0:  # Continuation
                if not in_fragmented:
                    self._mark_closed()
                    raise BrowserFetchError(
                        "cdp_protocol_error",
                        "CDP WebSocket received an unexpected continuation frame.",
                    ) from None
                payload = self._read_exact(payload_len, deadline=deadline)
                self._in_frame = False
                fragments.append(payload)
                accumulated_len += payload_len
                if fin:
                    return self._decode_utf8_message(b"".join(fragments))
            else:
                self._mark_closed()
                raise BrowserFetchError(
                    "cdp_protocol_error",
                    "CDP WebSocket received an unsupported data frame opcode.",
                ) from None

    def _decode_utf8_message(self, raw: bytes) -> str:
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            self._mark_closed()
            raise BrowserFetchError(
                "cdp_protocol_error",
                "CDP WebSocket received invalid UTF-8 payload bytes.",
            ) from None

    def _mark_closed(self) -> None:
        self._closed = True
        try:
            self._sock.close()
        except OSError:
            pass

    def close(self) -> None:
        if not self._closed:
            self._send_close_best_effort(1000)
        self._mark_closed()


_DEFAULT_HYDRATION_WAIT_SECONDS = 3.0
_HYDRATION_POLL_INTERVAL_SECONDS = 0.15
_SIGNED_MONEY_HINT_RE = re.compile(
    r"\A[+\u2212-]?\s*(?:US\$|CA\$|AU\$|CDN\$|NZ\$|C\$|A\$|[$£€¥])\s*\d[\d,]*(?:\.\d+)?\Z"
)
_ORDER_ID_HINT_RE = re.compile(r"\b(?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7}\b", re.ASCII)
_EMPTY_TX_HINT_RE = re.compile(r"\b(?:0\s+transactions|no\s+(?:payment\s+|credit\s+card\s+)?transactions)\b", re.IGNORECASE)
_TENDER_HINT_RE = re.compile(
    r"\b(?:ending\s+in|gift\s+card|visa|mastercard|discover|american\s+express|amex|jcb|bank\s+account|rewards?\s+points)\b",
    re.IGNORECASE,
)
_EXACT_DATE_HINT_RE = re.compile(
    r"\A(?:(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z.]*\s+\d{1,2},?\s+(?:19|20)\d{2}|"
    r"\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z.]*\s+(?:19|20)\d{2}|"
    r"(?:19|20)\d{2}-\d{2}-\d{2}|"
    r"\d{1,2}/\d{1,2}/(?:19|20)\d{2})\Z",
    re.IGNORECASE | re.ASCII,
)
_PROMO_WIDGET_HINT_RE = re.compile(
    r"\b(?:apply\s+for|get\s+a\s+bonus|offer\s+ends|sign\s+up|earn\s+\$|limited[- ]time\s+offer|instant\s+gift|get\s+approved)\b",
    re.IGNORECASE,
)
_WIDGET_ALLOWED_HREF_PREFIXES: tuple[str, ...] = (
    "/cpe/yourpayments",
    "/gp/your-account/order-details",
    "/your-orders/order-details",
    "/uff/your-account/order-details",
    "/gp/css/summary/print.html",
    "/gp/digital/your-account/order-summary.html",
)
_PAYMENT_HEADING_RE = re.compile(r"\Apayment\s+(?:methods?|information)\s*:?\Z", re.IGNORECASE)


def _needs_hydration_wait(html: str) -> bool:
    """Return True when Amazon client-side widgets appear visibly unhydrated immediately after load.

    Inspects ONLY visible DOM content inside the specific target widgets (ignoring `<script>`,
    `<style>`, page footer, and URLs), with a fast-path string check so non-widget pages incur
    zero parsing overhead.
    """
    if (
        "csd-encrypted-sensitive" not in html
        and "cpefront-mpo-widget" not in html
        and "upx-nextjs-scripts" not in html
    ):
        return False

    try:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)
            warnings.filterwarnings("ignore", category=MarkupResemblesLocatorWarning)
            soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return False

    for node in list(soup.descendants):
        if isinstance(node, (Comment, CData, ProcessingInstruction, Declaration)):
            node.extract()

    for tag in list(soup.find_all(True)):
        if tag.decomposed:
            continue
        if tag.name in {"script", "style", "noscript", "template"} or _is_hidden_element(tag):
            tag.decompose()

    # 1. Order-history `.csd-encrypted-sensitive` placeholders inside order cards
    for csd in soup.select(".order-card .csd-encrypted-sensitive, .js-order-card .csd-encrypted-sensitive, .csd-encrypted-sensitive"):
        if not csd.get_text(" ", strip=True):
            return True

    # 2. 2026 Your Payments widget (`#cpefront-mpo-widget`):
    #    Match parser row discovery closely:
    #    - Wait if NO visible valid tx row (or explicit empty state) exists yet, OR
    #    - Wait if any visible anchor row carries an order ID (in text OR allowlisted href) without a money field yet!
    tx_widget = soup.select_one("#cpefront-mpo-widget")
    if tx_widget is not None:
        w_text = " ".join(tx_widget.get_text(" ", strip=True).split())
        if _EMPTY_TX_HINT_RE.search(w_text) is None:
            has_rendered_row = False
            has_loading_order_row = False
            for cand_a in tx_widget.find_all("a"):
                href = str(cand_a.get("href", "")).strip()
                href_path = ""
                href_has_oid = False
                if href and href != "#":
                    try:
                        parts = urlsplit(href)
                        href_path = (parts.path or "").lower()
                        if href_path == "/gp/css/order-details" or any(
                            href_path.startswith(p) for p in _WIDGET_ALLOWED_HREF_PREFIXES
                        ):
                            href_has_oid = _ORDER_ID_HINT_RE.search(parts.query or "") is not None
                    except ValueError:
                        href_path = ""

                has_money = False
                for cell in cand_a.find_all(["div", "span"]):
                    c_txt = " ".join(cell.get_text(" ", strip=True).split())
                    if c_txt and _SIGNED_MONEY_HINT_RE.fullmatch(c_txt) is not None:
                        has_money = True
                        break

                has_oid = href_has_oid or (
                    _ORDER_ID_HINT_RE.search(" ".join(cand_a.get_text(" ", strip=True).split())) is not None
                )
                if has_oid:
                    if has_money:
                        has_rendered_row = True
                    else:
                        has_loading_order_row = True
                    continue

                if not has_money:
                    continue
                if href_path and not any(href_path.startswith(p) for p in _WIDGET_ALLOWED_HREF_PREFIXES):
                    continue
                cand_txt = " ".join(cand_a.get_text(" ", strip=True).split())
                if _PROMO_WIDGET_HINT_RE.search(cand_txt):
                    continue
                date_ids: set[int] = set()
                tender_ids: set[int] = set()
                for leaf in cand_a.find_all(["div", "span"]):
                    if leaf.find(["div", "span", "table", "tr", "td"]) is not None:
                        continue
                    l_txt = " ".join(leaf.get_text(" ", strip=True).split())
                    if not l_txt:
                        continue
                    if _EXACT_DATE_HINT_RE.fullmatch(l_txt) is not None:
                        date_ids.add(id(leaf))
                    if len(l_txt) <= 48 and _TENDER_HINT_RE.search(l_txt) is not None:
                        tender_ids.add(id(leaf))
                if any(d != t for d in date_ids for t in tender_ids):
                    has_rendered_row = True
            if has_loading_order_row or not has_rendered_row:
                return True

    # 3. 2026 Order Details Payment Method Next.js widget (scoped strictly to the Payment Method section!)
    od_root = soup.select_one("#orderDetails")
    if od_root is not None and od_root.select_one("#upx-nextjs-scripts") is not None:
        for heading in od_root.find_all(["h2", "h3", "h4", "h5", "h6"]):
            h_txt = " ".join(heading.get_text(" ", strip=True).split())
            if not _PAYMENT_HEADING_RE.fullmatch(h_txt):
                continue
            sib = heading.next_sibling
            while sib is not None and not isinstance(sib, Tag):
                if isinstance(sib, (Comment, CData, ProcessingInstruction, Declaration)):
                    sib = sib.next_sibling
                    continue
                if str(sib).strip():
                    sib = None
                    break
                sib = sib.next_sibling
            if isinstance(sib, Tag) and sib.select_one("#upx-nextjs-scripts") is not None:
                sec_text = " ".join(sib.get_text(" ", strip=True).split())
                if _TENDER_HINT_RE.search(sec_text) is None:
                    return True

    return False


def _extract_retry_after_header(headers: Any) -> str | None:
    """Extract only the `Retry-After` response header; never read cookies or other headers."""
    if not isinstance(headers, dict):
        return None
    for raw_key, raw_val in headers.items():
        if not isinstance(raw_key, str) or raw_key.lower() != "retry-after":
            continue
        if not isinstance(raw_val, str):
            return None
        if "\x00" in raw_val or "\r" in raw_val or "\n" in raw_val:
            return None
        cleaned = raw_val.strip()
        if not cleaned or len(cleaned) > 128:
            return None
        return cleaned
    return None


def _reduce_lifecycle_event(msg: dict[str, Any]) -> dict[str, Any]:
    """Keep only the identifiers the page-load loop needs from a non-network CDP event."""
    params = msg.get("params")
    kept = (
        {k: params[k] for k in ("sessionId", "targetId") if isinstance(params.get(k), str)}
        if isinstance(params, dict)
        else {}
    )
    return {"method": msg["method"], "sessionId": msg.get("sessionId"), "params": kept}


class _MainDocumentHttpTracker:
    """Track only HTTP status, explicit CAPTCHA/checkpoint-URL objection, and `Retry-After` for one tab.

    The first main-document objection (HTTP 429/503 or explicit Amazon CAPTCHA/checkpoint path) is latched,
    so nothing that happens later in the load can hide it. A response is attributed to the main
    document only once its frame ID is known. Raw URLs, request headers, and cookies are never stored.

    While `scrolling` is set, an HTTP 429/503 answer from the marketplace to any request of the tab counts
    like one for the main document.

    `unrecognized_redirect` says whether the tab's latest known page is an unrecognized marketplace page,
    and `page_address` is that page's redacted address.
    """

    def __init__(self, *, session_id: str | None = None, main_frame_id: str | None = None) -> None:
        self.session_id = session_id
        self.main_frame_id = main_frame_id
        self.http_status: int | None = None
        self.retry_after: str | None = None
        self.marketplace: str | None = None
        self.unrecognized_redirect = False
        self.page_address: str | None = None
        self.scrolling = False
        self._objection_code: str | None = None
        self._known_main_request_ids: set[str] = set()
        self._main_request_ids: set[str] = set()
        self._open_marketplace_request_ids: dict[str, None] = {}  # not yet answered; the oldest go first
        self._extra_retry_after_by_req: dict[str, str] = {}
        self._extra_status_by_req: dict[str, int] = {}

    @property
    def objection(self) -> AmazonObjectionError | None:
        if self._objection_code is None:
            return None
        return make_objection(self._objection_code, self.retry_after)

    def note_page(self, url: str, html: str = "", *, max_html_chars: int = 0) -> None:
        """Remember whether the tab is now on an unrecognized page, and which, in case the load fails later."""
        if not url.strip().lower().startswith(("http:", "https:")):
            return  # `about:blank` or a browser error page says nothing about where Amazon sent the tab
        self.unrecognized_redirect = self.marketplace is not None and is_unrecognized_redirect(
            url, html, marketplace=self.marketplace, max_html_chars=max_html_chars
        )
        self.page_address = redacted_page_address(url) if self.unrecognized_redirect else None

    def observe(self, ev: dict[str, Any]) -> None:
        if self.session_id is None or ev.get("sessionId") != self.session_id:
            return
        params = ev.get("params")
        if not isinstance(params, dict):
            return
        raw_req_id = params.get("requestId")
        req_id = raw_req_id if isinstance(raw_req_id, str) and raw_req_id else None
        method = ev.get("method")
        if method == "Network.requestWillBeSent" and req_id is not None:
            self._observe_request(params, req_id)
        elif method == "Network.responseReceived":
            self._observe_response(params, req_id)
        elif method == "Network.responseReceivedExtraInfo" and req_id is not None:
            self._observe_extra_info(params, req_id)
        elif method in ("Network.loadingFinished", "Network.loadingFailed") and req_id is not None:
            self._open_marketplace_request_ids.pop(req_id, None)

    def _observe_request(self, params: dict[str, Any], req_id: str) -> None:
        req = params.get("request")
        req_url = req.get("url") if isinstance(req, dict) else None
        is_main = (
            params.get("type") == "Document"
            and self.main_frame_id is not None
            and params.get("frameId") == self.main_frame_id
        )
        # A redirect keeps the request ID, so a request that leaves the marketplace is dropped here.
        self._open_marketplace_request_ids.pop(req_id, None)
        if self._is_marketplace_url(req_url):
            self._open_marketplace_request_ids[req_id] = None
            if len(self._open_marketplace_request_ids) > _MAX_OPEN_REQUESTS:
                del self._open_marketplace_request_ids[next(iter(self._open_marketplace_request_ids))]
        if not is_main and not (self.scrolling and self._is_marketplace_url(req_url)):
            return
        if isinstance(req_url, str) and req_url.strip().lower() == "about:blank":
            return
        if is_main and len(self._known_main_request_ids) < _MAX_EXTRA_RETRY_AFTER_ENTRIES:
            self._known_main_request_ids.add(req_id)
        buffered_status = self._extra_status_by_req.pop(req_id, None)
        if http_objection(buffered_status, None) is not None:
            buffered_retry = self._extra_retry_after_by_req.pop(req_id, None)
            assert buffered_status is not None
            self._record_main_response(
                status=buffered_status,
                incoming_objection=http_objection(buffered_status, buffered_retry),
                retry_after=buffered_retry,
                req_id=req_id,
            )

    def _record_main_response(
        self,
        *,
        status: int,
        incoming_objection: AmazonObjectionError | None,
        retry_after: str | None,
        req_id: str | None,
    ) -> None:
        if self._objection_code is None:
            self.http_status = status
            self.retry_after = retry_after
            if incoming_objection is not None:
                self._objection_code = incoming_objection.code
            self._main_request_ids = set()
        elif incoming_objection is not None:
            # Another objection: it can lengthen the requested wait, never clear or shorten it.
            self.retry_after = later_retry_after(self.retry_after, retry_after)
        else:
            return
        if req_id is not None:
            self._main_request_ids.add(req_id)

    def _is_marketplace_url(self, url: Any) -> bool:
        if self.marketplace is None or not isinstance(url, str):
            return False
        # Not `urlsplit`: it caches the addresses it parses, and request addresses must not be kept.
        return re.match(rf"https?://{re.escape(self.marketplace)}(:\d+)?([/?#]|$)", url, re.IGNORECASE) is not None

    def _observe_response(self, params: dict[str, Any], req_id: str | None) -> None:
        if req_id is not None:
            self._open_marketplace_request_ids.pop(req_id, None)
        resp = params.get("response")
        if not isinstance(resp, dict):
            return
        resp_url = resp.get("url")
        is_main = (
            params.get("type") == "Document"
            and self.main_frame_id is not None
            and params.get("frameId") == self.main_frame_id
        )
        if not is_main and not (self.scrolling and self._is_marketplace_url(resp_url)):
            return
        if isinstance(resp_url, str) and resp_url.strip().lower() == "about:blank":
            return
        status = resp.get("status")
        if isinstance(status, bool) or not isinstance(status, int) or not (100 <= status <= 599):
            return
        if not is_main and http_objection(status, None) is None:
            return
        if is_main and isinstance(resp_url, str):
            self.note_page(resp_url)

        retry_after = _extract_retry_after_header(resp.get("headers"))
        if req_id is not None:
            self._extra_status_by_req.pop(req_id, None)
            retry_after = later_retry_after(
                retry_after, self._extra_retry_after_by_req.pop(req_id, None)
            )
        incoming_objection = http_objection(status, retry_after) or url_objection(
            resp_url if isinstance(resp_url, str) else None,
            retry_after,
        )
        self._record_main_response(
            status=status,
            incoming_objection=incoming_objection,
            retry_after=retry_after,
            req_id=req_id,
        )

    def _observe_extra_info(self, params: dict[str, Any], req_id: str) -> None:
        retry_after = _extract_retry_after_header(params.get("headers"))
        raw_status = params.get("statusCode")
        status = (
            raw_status
            if not isinstance(raw_status, bool)
            and isinstance(raw_status, int)
            and 100 <= raw_status <= 599
            else None
        )
        if req_id in self._main_request_ids:
            if retry_after is not None:
                self.retry_after = later_retry_after(self.retry_after, retry_after)
            if status is not None:
                incoming = http_objection(status, retry_after)
                if incoming is not None:
                    self._record_main_response(
                        status=status,
                        incoming_objection=incoming,
                        retry_after=retry_after,
                        req_id=req_id,
                    )
            return
        if req_id in self._known_main_request_ids or (
            self.scrolling and req_id in self._open_marketplace_request_ids
        ):
            if http_objection(status, None) is not None:
                merged_retry = later_retry_after(
                    retry_after, self._extra_retry_after_by_req.pop(req_id, None)
                )
                assert status is not None
                self._record_main_response(
                    status=status,
                    incoming_objection=http_objection(status, merged_retry),
                    retry_after=merged_retry,
                    req_id=req_id,
                )
            elif retry_after is not None and len(self._extra_retry_after_by_req) < _MAX_EXTRA_RETRY_AFTER_ENTRIES:
                self._extra_retry_after_by_req[req_id] = later_retry_after(
                    self._extra_retry_after_by_req.get(req_id), retry_after
                ) or retry_after
            return
        if retry_after is not None and len(self._extra_retry_after_by_req) < _MAX_EXTRA_RETRY_AFTER_ENTRIES:
            self._extra_retry_after_by_req[req_id] = later_retry_after(
                self._extra_retry_after_by_req.get(req_id), retry_after
            ) or retry_after
        if (
            http_objection(status, None) is not None
            and status is not None
            and len(self._extra_status_by_req) < _MAX_EXTRA_RETRY_AFTER_ENTRIES
        ):
            self._extra_status_by_req[req_id] = status


class CdpBrowserTransport:
    """Loopback-only Chrome DevTools Protocol transport implementing `BrowserTransport`."""

    def __init__(
        self,
        cdp_url: str = DEFAULT_CDP_URL,
        *,
        connect_timeout_seconds: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        navigation_timeout_seconds: float = DEFAULT_NAVIGATION_TIMEOUT_SECONDS,
        max_html_bytes: int = DEFAULT_MAX_HTML_BYTES,
        browser_path: str | None = None,
        own_browser: bool = False,
    ) -> None:
        """`browser_path` is the only browser to accept at `cdp_url` (any by default).

        `own_browser` says that the browser is only for this tool. `fetch_and_scroll` then uses a visible window
        instead of a background tab, and every other page is closed before a window for a page opens.
        """
        self._cdp_endpoint = validate_cdp_url(cdp_url)
        self._browser_path = browser_path
        self._own_browser = own_browser
        self._connect_timeout = _validate_positive_timeout(
            connect_timeout_seconds, name="connect_timeout_seconds"
        )
        self._navigation_timeout = _validate_positive_timeout(
            navigation_timeout_seconds, name="navigation_timeout_seconds"
        )
        if isinstance(max_html_bytes, bool) or not isinstance(max_html_bytes, int) or max_html_bytes < 1:
            raise BrowserFetchError(
                "invalid_config",
                "max_html_bytes must be a positive integer.",
            ) from None
        self._max_html_bytes = max_html_bytes
        # Allow worst-case JSON \uXXXX escaping (6x) + CDP envelope while keeping frames strictly bounded
        self._max_ws_message_bytes = max(max_html_bytes * 6 + 1_048_576, 4 * 1024 * 1024)
        self._ws: _LoopbackWebSocket | None = None
        self._tracker: _MainDocumentHttpTracker | None = None
        self._next_cmd_id = 1
        self._closed = False

    def __repr__(self) -> str:
        return (
            f"CdpBrowserTransport(port={self._cdp_endpoint.port!r}, "
            f"navigation_timeout_seconds={self._navigation_timeout!r})"
        )

    def __enter__(self) -> CdpBrowserTransport:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close any open CDP WebSocket connection idempotently."""
        self._closed = True
        ws = self._ws
        self._ws = None
        if ws is not None:
            ws.close()

    def _reset_ws(self) -> None:
        ws = self._ws
        self._ws = None
        if ws is not None:
            ws.close()

    def _ensure_connected(
        self, *, timeout_override: float | None = None, deadline: float = math.inf
    ) -> _LoopbackWebSocket:
        if self._closed:
            raise BrowserFetchError(
                "transport_closed",
                "Browser transport has already been closed.",
            ) from None
        if self._ws is not None and not self._ws.closed:
            return self._ws
        timeout = self._connect_timeout if timeout_override is None else timeout_override
        ws_endpoint = _discover_browser_ws_endpoint(
            self._cdp_endpoint,
            timeout=min(timeout, _time_left(deadline)),
        )
        if self._browser_path is not None and ws_endpoint.path != self._browser_path:
            raise BrowserFetchError(
                "browser_replaced",
                "The expected browser is no longer running at the local browser CDP endpoint.",
            ) from None
        self._ws = _LoopbackWebSocket(
            ws_endpoint,
            connect_timeout=min(timeout, _time_left(deadline)),
            max_message_bytes=self._max_ws_message_bytes,
        )
        return self._ws

    def connect(self, *, deadline: float) -> None:
        """Connect to the browser now instead of at the first page load."""
        self._ensure_connected(deadline=deadline)

    def open_window(self, url: str, *, check_page: Callable[[FetchedPage], object]) -> None:
        """Load `url` like `fetch_url`, but in a visible window that stays open unless the load or check fails."""
        self._fetch(url, check_page=check_page, keep_open=True)

    def is_gone(self, *, deadline: float) -> bool:
        """Return whether the browser's port refuses connections. No other failure proves that it quit."""
        address = (self._cdp_endpoint.host, self._cdp_endpoint.port)
        try:
            socket.create_connection(address, timeout=_time_left(deadline)).close()
        except ConnectionRefusedError:
            return True
        except OSError:
            pass
        return False

    def quit_browser(self, *, timeout: float) -> bool:
        """Ask the browser to quit, and return whether it was gone within `timeout` seconds."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                ws = self._ensure_connected(deadline=deadline)
                self._send_command(ws, "Browser.close", deadline=deadline)
                while True:  # until the browser drops the connection
                    self._recv_json_message(ws, deadline=deadline)
            except BrowserFetchError as exc:
                if exc.code == "browser_replaced":
                    return True
            if self.is_gone(deadline=deadline):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(min(_QUIT_POLL_SECONDS, _time_left(deadline)))

    def ensure_window(self) -> None:
        """Open a blank background window if the browser has none, so that no page load opens one of its own."""
        deadline = time.monotonic() + self._navigation_timeout
        for page_id in self._page_ids(deadline=deadline):
            try:
                self._send_command(
                    self._ensure_connected(deadline=deadline),
                    "Browser.getWindowForTarget",
                    {"targetId": page_id},
                    deadline=deadline,
                )
            except BrowserFetchError as exc:
                if exc.code != "cdp_command_failed":
                    raise
            else:
                return
        self._create_target(self._ensure_connected(deadline=deadline), "about:blank", window=True, deadline=deadline)

    def _page_ids(self, *, deadline: float) -> list[Any]:
        targets = self._send_command(
            self._ensure_connected(deadline=deadline), "Target.getTargets", deadline=deadline
        ).get("targetInfos")
        return [
            target.get("targetId")
            for target in (targets if isinstance(targets, list) else [])
            if isinstance(target, dict) and target.get("type") == "page"
        ]

    def _close_other_pages(self) -> None:
        """Close every open page, such as the blank first window, because it could cover the window opened next.

        Amazon loads no older charges in a covered page, and a covered sign-in is hard to find. The run goes on
        if a page cannot be closed.
        """
        deadline = time.monotonic() + _CLOSE_TARGET_TIMEOUT_SECONDS
        try:
            page_ids = self._page_ids(deadline=deadline)
        except BrowserFetchError:
            return
        for page_id in page_ids:
            try:
                self._send_command(
                    self._ensure_connected(deadline=deadline),
                    "Target.closeTarget",
                    {"targetId": page_id},
                    deadline=deadline,
                )
            except BrowserFetchError:
                continue

    def _create_target(self, ws: _LoopbackWebSocket, url: str, *, window: bool, deadline: float) -> str:
        """Open a background tab, or a window that is visible but does not take the focus."""
        params: dict[str, Any] = {"url": url, "background": True}
        if window:
            params["newWindow"] = True
        target_id = self._send_command(ws, "Target.createTarget", params, deadline=deadline).get("targetId")
        if not isinstance(target_id, str) or not target_id:
            raise BrowserFetchError(
                "cdp_protocol_error",
                "Local browser failed to create an ephemeral tab.",
            ) from None
        return target_id

    def _recv_json_message(self, ws: _LoopbackWebSocket, *, deadline: float) -> dict[str, Any]:
        """Read one CDP message, reducing every event on arrival so headers are never buffered.

        Network events go straight to the current page's tracker and come back as `{}`.
        """
        raw_text = ws.recv_text(deadline=deadline)
        try:
            msg = json.loads(raw_text)
        except (ValueError, RecursionError):
            self._reset_ws()
            raise BrowserFetchError(
                "cdp_protocol_error",
                "Local browser CDP returned malformed JSON.",
            ) from None
        if not isinstance(msg, dict):
            self._reset_ws()
            raise BrowserFetchError(
                "cdp_protocol_error",
                "Local browser CDP returned a non-object JSON message.",
            ) from None
        method = msg.get("method")
        if "id" in msg:
            return msg
        if not isinstance(method, str):
            return {}
        if method.startswith("Network."):
            if self._tracker is not None:
                self._tracker.observe(msg)
            return {}
        return _reduce_lifecycle_event(msg)

    def _raise_if_objected(self, ws: _LoopbackWebSocket) -> None:
        """Stop the page load as soon as the tracker has seen an HTTP 429 or 503 answer that counts."""
        tracker = self._tracker
        if tracker is None or tracker.objection is None:
            return
        if tracker.retry_after is None:
            # `Retry-After` can arrive separately, right after the status.
            settle_deadline = time.monotonic() + _RETRY_AFTER_SETTLE_SECONDS
            try:
                while tracker.retry_after is None:
                    msg = self._recv_json_message(ws, deadline=settle_deadline)
                    if msg.get("method") == "Page.loadEventFired":
                        break
            except BrowserFetchError:
                pass
        objection = tracker.objection
        assert objection is not None  # the tracker never clears an objection
        raise objection

    def _send_command(
        self,
        ws: _LoopbackWebSocket,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        session_id: str | None = None,
        deadline: float,
        event_sink: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        cmd_id = self._next_cmd_id
        self._next_cmd_id += 1
        payload: dict[str, Any] = {"id": cmd_id, "method": method}
        if params is not None:
            payload["params"] = params
        if session_id is not None:
            payload["sessionId"] = session_id

        ws.send_text(json.dumps(payload, separators=(",", ":")), deadline=deadline)

        while True:
            msg = self._recv_json_message(ws, deadline=deadline)
            if msg.get("id") == cmd_id:
                if "error" in msg:
                    raise BrowserFetchError(
                        "cdp_command_failed",
                        f"Local browser CDP command {method} failed.",
                    ) from None
                result = msg.get("result")
                if not isinstance(result, dict):
                    raise BrowserFetchError(
                        "cdp_protocol_error",
                        f"Local browser CDP command {method} returned a non-object result.",
                    ) from None
                return result
            if "method" in msg and event_sink is not None:
                event_sink.append(msg)
            if session_id is not None:  # page commands only: closing the tab must always finish
                self._raise_if_objected(ws)

    def _wait_for_load_event(
        self,
        ws: _LoopbackWebSocket,
        *,
        session_id: str,
        target_id: str,
        pending_events: list[dict[str, Any]],
        deadline: float,
    ) -> None:
        def _inspect_event(ev: dict[str, Any]) -> bool:
            method = ev.get("method")
            ev_session = ev.get("sessionId")
            ev_params = ev.get("params") if isinstance(ev.get("params"), dict) else {}
            if method == "Page.loadEventFired" and ev_session == session_id:
                return True
            if method == "Inspector.targetCrashed" and ev_session == session_id:
                raise BrowserFetchError(
                    "target_crashed",
                    "Ephemeral browser tab crashed while loading page.",
                ) from None
            if method == "Target.targetCrashed" and ev_params.get("targetId") == target_id:
                raise BrowserFetchError(
                    "target_crashed",
                    "Ephemeral browser tab crashed while loading page.",
                ) from None
            if method == "Target.detachedFromTarget" and ev_params.get("sessionId") == session_id:
                raise BrowserFetchError(
                    "target_detached",
                    "Ephemeral browser tab detached unexpectedly while loading page.",
                ) from None
            return False

        while pending_events:
            ev = pending_events.pop(0)
            if _inspect_event(ev):
                return

        while True:
            msg = self._recv_json_message(ws, deadline=deadline)
            self._raise_if_objected(ws)
            if "method" in msg and _inspect_event(msg):
                return

    def _await_http_status(
        self,
        ws: _LoopbackWebSocket,
        tracker: _MainDocumentHttpTracker,
        *,
        deadline: float,
    ) -> None:
        settle_deadline = min(deadline, time.monotonic() + _RESPONSE_STATUS_SETTLE_SECONDS)
        try:
            while tracker.http_status is None:
                self._recv_json_message(ws, deadline=settle_deadline)
        except BrowserFetchError:
            return
        self._raise_if_objected(ws)

    def _close_target_verified(self, target_id: str) -> None:
        """Close an ephemeral tab, reconnecting best-effort if the WebSocket dropped."""
        cleanup_timeout = min(self._connect_timeout, _CLOSE_TARGET_TIMEOUT_SECONDS)
        close_deadline = time.monotonic() + _CLOSE_TARGET_TIMEOUT_SECONDS
        ws = self._ws
        if ws is None or ws.closed:
            ws = self._ensure_connected(timeout_override=cleanup_timeout)
        res = self._send_command(
            ws,
            "Target.closeTarget",
            {"targetId": target_id},
            deadline=close_deadline,
        )
        if res.get("success") is not True:
            raise BrowserFetchError(
                "tab_cleanup_failed",
                "Local browser did not confirm closing the ephemeral tab.",
            ) from None

    def _evaluate(
        self,
        ws: _LoopbackWebSocket,
        expression: str,
        *,
        session_id: str,
        deadline: float,
        event_sink: list[dict[str, Any]],
    ) -> Any:
        eval_res = self._send_command(
            ws,
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": False,
            },
            session_id=session_id,
            deadline=deadline,
            event_sink=event_sink,
        )
        if "exceptionDetails" in eval_res:
            raise BrowserFetchError(
                "dom_extract_failed",
                "Local browser failed to extract rendered DOM content.",
            ) from None

        remote_obj = eval_res.get("result")
        return remote_obj.get("value") if isinstance(remote_obj, dict) else None

    def _extract_dom(
        self,
        ws: _LoopbackWebSocket,
        *,
        session_id: str,
        deadline: float,
        event_sink: list[dict[str, Any]],
    ) -> tuple[str, str]:
        value = self._evaluate(
            ws, _EXTRACT_DOM_JS, session_id=session_id, deadline=deadline, event_sink=event_sink
        )
        if (
            not isinstance(value, dict)
            or not isinstance(value.get("url"), str)
            or not isinstance(value.get("html"), str)
        ):
            raise BrowserFetchError(
                "dom_extract_failed",
                "Local browser returned an unexpected DOM extraction payload.",
            ) from None
        return value["url"], value["html"]

    def fetch_url(self, url: str) -> FetchedPage:
        """Open an ephemeral background tab, navigate to `url`, extract DOM HTML, and close the tab."""
        return self._fetch(url)

    def fetch_and_scroll(
        self,
        url: str,
        *,
        check_page: Callable[[FetchedPage], object],
        should_scroll: Callable[[FetchedPage, bool], bool],
    ) -> FetchedPage:
        """Like `fetch_url`, but scroll the transactions list to its end while `should_scroll` agrees.

        Each scroll is one plain scroll of the list's own box, followed by a bounded wait for new rows.
        """
        return self._fetch(url, check_page=check_page, should_scroll=should_scroll)

    def _fetch(
        self,
        url: str,
        *,
        check_page: Callable[[FetchedPage], object] = lambda _page: None,
        should_scroll: Callable[[FetchedPage, bool], bool] | None = None,
        keep_open: bool = False,
    ) -> FetchedPage:
        safe_url = _validate_navigation_target_url(url)
        tracker = _MainDocumentHttpTracker()
        host = (urlsplit(safe_url).hostname or "").lower()
        tracker.marketplace = host if host in KNOWN_MARKETPLACE_HOSTS else None
        self._tracker = tracker
        try:
            page = self._fetch_in_ephemeral_tab(safe_url, tracker, check_page, should_scroll, keep_open)
        except BaseException as exc:
            # Single exit for failures: an HTTP 429/503 seen at any point outranks whatever ended
            # the load (navigation error, timeout, crash, oversized page, tab cleanup, Ctrl-C).
            if tracker.objection is not None:
                raise tracker.objection from None
            # An unrecognized page may be a human check, so it outranks a later load failure too,
            # but not a human check that was already found.
            if (
                tracker.unrecognized_redirect
                and isinstance(exc, BrowserFetchError)
                and not isinstance(exc, AmazonObjectionError)
            ):
                raise make_objection(
                    "unrecognized_redirect", tracker.retry_after, page_address=tracker.page_address
                ) from None
            raise
        finally:
            self._tracker = None
        if tracker.objection is not None:
            raise tracker.objection
        return page

    def _fetch_in_ephemeral_tab(
        self,
        safe_url: str,
        tracker: _MainDocumentHttpTracker,
        check_page: Callable[[FetchedPage], object],
        should_scroll: Callable[[FetchedPage, bool], bool] | None,
        keep_open: bool,
    ) -> FetchedPage:
        window = keep_open or (self._own_browser and should_scroll is not None)
        if window and self._own_browser:
            self._close_other_pages()
        ws = self._ensure_connected()
        deadline = time.monotonic() + self._navigation_timeout

        target_id = self._create_target(ws, "about:blank", window=window, deadline=deadline)

        primary_error: BaseException | None = None
        try:
            attach_res = self._send_command(
                ws,
                "Target.attachToTarget",
                {"targetId": target_id, "flatten": True},
                deadline=deadline,
            )
            session_id = attach_res.get("sessionId")
            if not isinstance(session_id, str) or not session_id:
                raise BrowserFetchError(
                    "cdp_protocol_error",
                    "Local browser failed to attach to the ephemeral tab.",
                ) from None
            tracker.session_id = session_id

            self._send_command(
                ws,
                "Page.enable",
                {},
                session_id=session_id,
                deadline=deadline,
            )
            # Learn the main frame ID before navigating: Chrome reports the document's response
            # before it answers `Page.navigate`, and only the main frame's status counts.
            tree_res = self._send_command(
                ws,
                "Page.getFrameTree",
                {},
                session_id=session_id,
                deadline=deadline,
            )
            frame_tree = tree_res.get("frameTree")
            frame = frame_tree.get("frame") if isinstance(frame_tree, dict) else None
            main_frame_id = frame.get("id") if isinstance(frame, dict) else None
            if not isinstance(main_frame_id, str) or not main_frame_id:
                raise BrowserFetchError(
                    "cdp_protocol_error",
                    "Local browser did not identify the ephemeral tab's main frame.",
                ) from None
            tracker.main_frame_id = main_frame_id

            # Observe top-level document HTTP status and Retry-After without buffering bodies.
            self._send_command(
                ws,
                "Network.enable",
                {
                    "maxTotalBufferSize": 0,
                    "maxResourceBufferSize": 0,
                    "maxPostDataSize": 0,
                },
                session_id=session_id,
                deadline=deadline,
            )

            pending_events: list[dict[str, Any]] = []
            nav_res = self._send_command(
                ws,
                "Page.navigate",
                {"url": safe_url},
                session_id=session_id,
                deadline=deadline,
                event_sink=pending_events,
            )
            self._raise_if_objected(ws)
            error_text = nav_res.get("errorText")
            if error_text:
                if "ERR_HTTP_RESPONSE_CODE_FAILURE" in str(error_text):
                    # Chrome's result for an error status with an empty body: make sure the status
                    # itself has been seen before reporting a plain navigation failure.
                    self._await_http_status(ws, tracker, deadline=deadline)
                raise BrowserFetchError(
                    "navigation_failed",
                    "Local browser failed to navigate to the requested Amazon page.",
                ) from None

            nav_host = (urlsplit(safe_url).hostname or "").lower()

            # Wait for navigation load completion; if a stale about:blank load event raced
            # ahead of the real navigation, wait for the subsequent load event within deadline.
            final_url = ""
            html_text = ""
            for _attempt in range(3):
                try:
                    self._wait_for_load_event(
                        ws,
                        session_id=session_id,
                        target_id=target_id,
                        pending_events=pending_events,
                        deadline=deadline,
                    )
                except BrowserFetchError as wait_exc:
                    if (
                        wait_exc.code == "browser_timeout"
                        and tracker.objection is None
                        and nav_host in KNOWN_MARKETPLACE_HOSTS
                        and not ws.closed
                    ):
                        # A challenge page whose subresource hung may still be readable in the DOM.
                        probe_deadline = time.monotonic() + _TIMEOUT_DOM_PROBE_SECONDS
                        try:
                            probe_url, probe_html = self._extract_dom(
                                ws,
                                session_id=session_id,
                                deadline=probe_deadline,
                                event_sink=pending_events,
                            )
                        except BrowserFetchError:
                            pass
                        else:
                            tracker.note_page(
                                probe_url, probe_html, max_html_chars=self._max_html_bytes
                            )
                            check_human_verification_bounded(
                                probe_url,
                                probe_html,
                                max_html_chars=self._max_html_bytes,
                                retry_after=tracker.retry_after,
                            )
                    raise
                final_url, html_text = self._extract_dom(
                    ws,
                    session_id=session_id,
                    deadline=deadline,
                    event_sink=pending_events,
                )
                if final_url.strip().lower() != "about:blank":
                    break

            if final_url.strip().lower() == "about:blank":
                raise BrowserFetchError(
                    "navigation_failed",
                    "Ephemeral browser tab did not leave about:blank after navigation.",
                ) from None

            def _check_pending_terminal_events() -> None:
                while pending_events:
                    ev = pending_events.pop(0)
                    method = ev.get("method")
                    ev_session = ev.get("sessionId")
                    ev_params = ev.get("params") if isinstance(ev.get("params"), dict) else {}
                    if (method == "Inspector.targetCrashed" and ev_session == session_id) or (
                        method == "Target.targetCrashed" and ev_params.get("targetId") == target_id
                    ):
                        raise BrowserFetchError(
                            "target_crashed",
                            "Ephemeral browser tab crashed while loading page.",
                        ) from None
                    if method == "Target.detachedFromTarget" and ev_params.get("sessionId") == session_id:
                        raise BrowserFetchError(
                            "target_detached",
                            "Ephemeral browser tab detached unexpectedly while loading page.",
                        ) from None

            def _check_extracted_page(url_val: str, html_val: str) -> None:
                tracker.note_page(url_val, html_val, max_html_chars=self._max_html_bytes)
                # A human-verification page outranks anything else that can fail the load.
                if nav_host in KNOWN_MARKETPLACE_HOSTS:
                    check_human_verification_bounded(
                        url_val,
                        html_val,
                        max_html_chars=self._max_html_bytes,
                        retry_after=tracker.retry_after,
                    )
                _check_pending_terminal_events()
                _validate_html_utf8_and_size(html_val)

            def _is_gate_or_redirect(url_val: str, html_val: str) -> bool:
                if nav_host not in KNOWN_MARKETPLACE_HOSTS:
                    return False
                try:
                    check_fetched_page(
                        FetchedPage(
                            url=url_val,
                            html=html_val,
                            observed_at=_utc_now_rfc3339(),
                            http_status=tracker.http_status,
                            retry_after=tracker.retry_after,
                        ),
                        marketplace=nav_host,
                    )
                except BrowserFetchError:
                    return True
                return False

            def _validate_html_utf8_and_size(raw_html: str) -> None:
                try:
                    byte_len = len(raw_html.encode("utf-8", errors="strict"))
                except UnicodeEncodeError:
                    raise BrowserFetchError(
                        "dom_extract_failed",
                        "Extracted DOM HTML contains invalid UTF-8 surrogates.",
                    ) from None
                if byte_len > self._max_html_bytes:
                    raise BrowserFetchError(
                        "page_too_large",
                        f"Fetched HTML page exceeds maximum supported size of {self._max_html_bytes} bytes.",
                    ) from None

            def _finish_page(final_url: str, html_text: str, *, deadline: float) -> FetchedPage:
                """Check the extracted page, wait for its widgets to fill in, and return it."""
                _check_extracted_page(final_url, html_text)
                if _needs_hydration_wait(html_text) and not _is_gate_or_redirect(final_url, html_text):
                    hydration_deadline = min(
                        deadline,
                        time.monotonic() + _DEFAULT_HYDRATION_WAIT_SECONDS,
                    )
                    while _needs_hydration_wait(html_text):
                        _check_pending_terminal_events()
                        now = time.monotonic()
                        if now >= deadline:
                            raise BrowserFetchError(
                                "browser_timeout",
                                "Timed out waiting for local browser page hydration within navigation deadline.",
                            ) from None
                        remaining_hydration = hydration_deadline - now
                        if remaining_hydration <= 0:
                            break
                        time.sleep(min(_HYDRATION_POLL_INTERVAL_SECONDS, remaining_hydration))
                        now_after_sleep = time.monotonic()
                        if now_after_sleep >= deadline:
                            raise BrowserFetchError(
                                "browser_timeout",
                                "Timed out waiting for local browser page hydration within navigation deadline.",
                            ) from None
                        step_deadline = min(deadline, hydration_deadline)
                        if step_deadline <= now_after_sleep:
                            break
                        try:
                            final_url, html_text = self._extract_dom(
                                ws,
                                session_id=session_id,
                                deadline=step_deadline,
                                event_sink=pending_events,
                            )
                        except BrowserFetchError as poll_exc:
                            _check_pending_terminal_events()
                            if (
                                poll_exc.code == "browser_timeout"
                                and hydration_deadline < deadline
                                and time.monotonic() < deadline
                            ):
                                break
                            raise
                        _check_extracted_page(final_url, html_text)
                        if _is_gate_or_redirect(final_url, html_text):
                            break

                _check_pending_terminal_events()
                _validate_html_utf8_and_size(html_text)

                return FetchedPage(
                    url=final_url,
                    html=html_text,
                    observed_at=_utc_now_rfc3339(),
                    http_status=tracker.http_status,
                    retry_after=tracker.retry_after,
                )

            def _list_state(*, scroll: bool = False) -> dict[str, Any]:
                try:
                    state = self._evaluate(
                        ws,
                        _TRANSACTION_LIST_JS % ("true" if scroll else "false"),
                        session_id=session_id,
                        deadline=time.monotonic() + self._navigation_timeout,
                        event_sink=pending_events,
                    )
                except BrowserFetchError as exc:
                    if exc.code != "cdp_command_failed":
                        raise
                    state = None  # the tab is moving to another page
                _check_pending_terminal_events()
                return state if isinstance(state, dict) else {}

            def _wait_for_list(min_rows: int, url: Any, *, wait: float) -> dict[str, Any]:
                """Wait until the page is loaded and, for up to `wait` seconds, until it has `min_rows` or moved."""
                rows_deadline = time.monotonic() + wait
                while True:
                    state = _list_state()
                    now = time.monotonic()
                    if state.get("ready") is True and (
                        (state.get("rows") or 0) >= min_rows or state.get("url") != url or now >= rows_deadline
                    ):
                        return state
                    if now >= rows_deadline + self._navigation_timeout:
                        _check_extracted_page(*_read_dom())
                        raise BrowserFetchError(
                            "browser_timeout",
                            "Timed out waiting for the page to load while scrolling the transactions list.",
                        ) from None
                    time.sleep(_HYDRATION_POLL_INTERVAL_SECONDS)

            def _read_dom() -> tuple[str, str]:
                return self._extract_dom(
                    ws,
                    session_id=session_id,
                    deadline=time.monotonic() + self._navigation_timeout,
                    event_sink=pending_events,
                )

            def _read_again() -> FetchedPage:
                page = _finish_page(*_read_dom(), deadline=time.monotonic() + self._navigation_timeout)
                check_page(page)
                return page

            page = _finish_page(final_url, html_text, deadline=deadline)
            if keep_open:
                check_page(page)
            if should_scroll is None:
                return page
            state = _list_state()
            if state.get("rows") is None:
                return page
            list_url = state.get("url")
            check_page(page)
            while should_scroll(page, False):
                # The tab may have changed or moved during the delay, so read, check and decide again.
                state = _wait_for_list(0, list_url, wait=0.0)
                tracker.scrolling = True
                page = _read_again()
                if not should_scroll(page, True) or state.get("rows") is None or state.get("url") != list_url:
                    break
                _list_state(scroll=True)
                _wait_for_list(state["rows"] + 1, list_url, wait=_SCROLL_ROWS_WAIT_SECONDS)
                page = _read_again()
            return page
        except BaseException as exc:
            primary_error = exc
            raise
        finally:
            try:
                if primary_error is not None or not keep_open:
                    self._close_target_verified(target_id)
            except Exception as cleanup_exc:
                self._reset_ws()
                if primary_error is None:
                    if isinstance(cleanup_exc, BrowserFetchError):
                        raise
                    raise BrowserFetchError(
                        "tab_cleanup_failed",
                        "Local browser failed to close the ephemeral tab.",
                    ) from None


__all__ = [
    "CdpBrowserTransport",
    "DEFAULT_CONNECT_TIMEOUT_SECONDS",
    "DEFAULT_NAVIGATION_TIMEOUT_SECONDS",
]
