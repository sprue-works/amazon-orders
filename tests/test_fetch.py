"""Strictly offline unit and loopback-CDP integration tests for `amazon_orders.fetch`."""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import sys
import threading
from typing import Any

import pytest

from amazon_orders.fetch import (
    BrowserFetchError,
    BrowserPageFetcher,
    BrowserTransport,
    CdpBrowserTransport,
    DEFAULT_COOLDOWN_HOURS,
    DEFAULT_MAX_PAGES,
    DEFAULT_PAGE_DELAY_SECONDS,
    FetchedPage,
    MAX_PAGES_CEILING,
    MIN_PAGE_DELAY_SECONDS,
    check_cooldown,
    check_fetched_page,
    compute_cooldown_expiry,
    parse_retry_after,
    resolve_default_cooldown_path,
    validate_amazon_order_id,
    validate_amazon_url,
    validate_cdp_url,
    validate_cdp_ws_url,
    validate_marketplace,
    write_cooldown,
)
from amazon_orders.fetch.cdp import _MainDocumentHttpTracker
from amazon_orders.fetch.guards import make_objection, redacted_page_address
from amazon_orders.query import get_order_snapshots, list_snapshots
from amazon_orders.sources import PageFetcher

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "html"
OBS_T1 = "2026-03-15T12:00:00Z"
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _cli_cmd() -> list[str]:
    script_path = Path(sys.executable).parent / "amazon-orders"
    if script_path.is_file():
        return [str(script_path)]
    return [sys.executable, "-m", "amazon_orders.cli"]


def _validate_cmd() -> list[str]:
    script_path = Path(sys.executable).parent / "amazon-orders-validate"
    if script_path.is_file():
        return [str(script_path)]
    return [sys.executable, "-m", "amazon_orders.contract.cli"]


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"AMAZON_ORDERS_HTML_DIR", "AMAZON_ORDERS_CDP_URL"}
    }
    if extra:
        env.update(extra)
    return env


def _fixture_html(name: str) -> str:
    return (FIXTURES_DIR / name).read_text(encoding="utf-8")


U_DIGITAL_LIST = "https://www.amazon.com/your-orders/orders?orderFilter=digital"
EMPTY_DIGITAL_LIST_HTML = (
    '<html lang="en"><head><title>Your Orders</title></head><body>'
    '<main id="ordersContainer" class="order-history"><p>0 orders</p></main></body></html>'
)


# ---------------------------------------------------------------------------
# Mock In-Process Transport
# ---------------------------------------------------------------------------


class FakeClock:
    """Deterministic monotonic + UTC wall clock and sleeper for fast offline pacing/cooldown tests."""

    def __init__(
        self,
        *,
        start_monotonic: float = 1000.0,
        start_wall: _dt.datetime | None = None,
    ) -> None:
        self.now_monotonic: float = start_monotonic
        self.now_wall: _dt.datetime = (
            _dt.datetime(2026, 3, 15, 12, 0, 0, tzinfo=_dt.timezone.utc)
            if start_wall is None
            else start_wall
        )
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now_monotonic

    def wall(self) -> _dt.datetime:
        return self.now_wall

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.advance(seconds)

    def advance(self, seconds: float) -> None:
        self.now_monotonic += seconds
        self.now_wall = self.now_wall + _dt.timedelta(seconds=seconds)


def _fast_fetcher(*args: Any, **kwargs: Any) -> BrowserPageFetcher:
    """Construct a `BrowserPageFetcher` with an injected `FakeClock` for instantaneous unit tests."""
    clock = FakeClock()
    kwargs.setdefault("monotonic_clock", clock.monotonic)
    kwargs.setdefault("wall_clock", clock.wall)
    kwargs.setdefault("sleeper", clock.sleep)
    return BrowserPageFetcher(*args, **kwargs)


class MockBrowserTransport:
    """In-process deterministic `BrowserTransport` double for unit tests.

    The Digital Orders list, which every `list` run reads, is empty unless a route says otherwise.
    """

    def __init__(
        self,
        routes: dict[str, FetchedPage | Exception],
        *,
        clock: FakeClock | None = None,
        load_duration: float = 0.0,
    ) -> None:
        self._routes: dict[str, FetchedPage | Exception] = {
            U_DIGITAL_LIST: FetchedPage(url=U_DIGITAL_LIST, html=EMPTY_DIGITAL_LIST_HTML, observed_at=OBS_T1),
            **routes,
        }
        self._clock = clock
        self._load_duration = load_duration
        self.visited_urls: list[str] = []
        self.load_spans: list[tuple[str, float, float]] = []
        self.closed = False

    def __enter__(self) -> MockBrowserTransport:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close(self) -> None:
        self.closed = True

    def fetch_url(self, url: str) -> FetchedPage:
        start_t = self._clock.monotonic() if self._clock is not None else 0.0
        self.visited_urls.append(url)
        if self._clock is not None and self._load_duration > 0.0:
            self._clock.advance(self._load_duration)
        end_t = self._clock.monotonic() if self._clock is not None else 0.0
        self.load_spans.append((url, start_t, end_t))
        if url not in self._routes:
            raise AssertionError(f"Unexpected transport navigation to unmocked URL: {url}")
        outcome = self._routes[url]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


# ---------------------------------------------------------------------------
# Real Localhost Loopback Fake CDP HTTP + RFC 6455 WebSocket Server
# ---------------------------------------------------------------------------


def _ws_send_server_frame(conn: socket.socket, opcode: int, payload: bytes, *, fin: bool = True) -> None:
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    length = len(payload)
    if length < 126:
        header = bytes([b0, length])
    elif length <= 0xFFFF:
        header = bytes([b0, 126]) + struct.pack("!H", length)
    else:
        header = bytes([b0, 127]) + struct.pack("!Q", length)
    conn.sendall(header + payload)


def _ws_recv_client_frame(
    conn: socket.socket,
    buf: bytearray,
    *,
    stop_event: threading.Event | None = None,
) -> tuple[int, bytes, bool]:
    def _read_n(n: int) -> bytes:
        while len(buf) < n:
            try:
                chunk = conn.recv(65536)
            except TimeoutError:
                if stop_event is not None and not stop_event.is_set():
                    continue
                raise
            if not chunk:
                raise EOFError("client closed socket")
            buf.extend(chunk)
        out = bytes(buf[:n])
        del buf[:n]
        return out

    hdr = _read_n(2)
    b0, b1 = hdr[0], hdr[1]
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    if length == 126:
        length = struct.unpack("!H", _read_n(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _read_n(8))[0]
    if not masked:
        raise AssertionError("RFC 6455 violation: client frame was not masked!")
    mask = _read_n(4)
    raw = _read_n(length)
    unmasked = bytes(b ^ mask[i & 3] for i, b in enumerate(raw))
    return opcode, unmasked, masked


class FakeLoopbackCdpServer:
    """Offline loopback HTTP + RFC 6455 WebSocket fake CDP server for real socket testing."""

    def __init__(
        self,
        pages: dict[str, tuple[str, str]],
        *,
        page_responses: dict[str, tuple[int, dict[str, str]]] | None = None,
        extra_info_headers: dict[str, dict[str, str]] | None = None,
        subresource_responses: dict[str, list[tuple[str, int, dict[str, str]]]] | None = None,
        subframe_responses: dict[str, list[tuple[str, int, dict[str, str]]]] | None = None,
        version_redirect_to: str | None = None,
        override_ws_url: str | None = None,
        fragment_eval_bytes: int = 0,
        send_ping_before_eval: bytes | None = None,
        nav_error_urls: set[str] | None = None,
        eval_exception_urls: set[str] | None = None,
        close_target_returns_false: bool = False,
        close_target_raw_result: Any = "__DEFAULT__",
        slow_version_chunk_delay: float = 0.0,
        corrupt_eval_frame_urls: set[str] | None = None,
        crash_urls: set[str] | None = None,
        stale_about_blank_urls: set[str] | None = None,
        nav_error_text: str = "net::ERR_CONNECTION_REFUSED",
        response_order: str = "after_reply",
        no_load_event_urls: set[str] | None = None,
        network_noise: list[dict[str, Any]] | None = None,
        omit_frame_id: bool = False,
        scroll_steps: dict[str, list[dict[str, Any]]] | None = None,
        browser_id: str = "fake-browser-id",
        ignore_quit: bool = False,
    ) -> None:
        self.browser_path = f"/devtools/browser/{browser_id}"
        self._ignore_quit = ignore_quit
        self.quit_requests: int = 0
        self.has_quit: bool = False
        self.created_params: list[dict[str, Any]] = []  # of each `Target.createTarget`
        # What a page with a scrollable list looks like after the load and after each scroll. Each step has
        # `html` and `rows`, and may have `url`, `ready` (false while loading) and `events` that the scroll causes.
        # `next_after` ("html" or "state") moves on to the next step by itself once that has been read.
        self._scroll_steps = dict(scroll_steps or {})
        self.scrolls: list[str] = []
        self._pages = {U_DIGITAL_LIST: (U_DIGITAL_LIST, EMPTY_DIGITAL_LIST_HTML), **pages}
        self._page_responses = dict(page_responses or {})
        self._extra_info_headers = dict(extra_info_headers or {})
        self._subresource_responses = dict(subresource_responses or {})
        self._subframe_responses = dict(subframe_responses or {})
        self._version_redirect_to = version_redirect_to
        self._override_ws_url = override_ws_url
        self._fragment_eval_bytes = fragment_eval_bytes
        self._send_ping_before_eval = send_ping_before_eval
        self._nav_error_urls = set(nav_error_urls or ())
        self._eval_exception_urls = set(eval_exception_urls or ())
        self._close_target_returns_false = close_target_returns_false
        self._close_target_raw_result = close_target_raw_result
        self._slow_version_chunk_delay = slow_version_chunk_delay
        self._corrupt_eval_frame_urls = set(corrupt_eval_frame_urls or ())
        self._crash_urls = set(crash_urls or ())
        self._stale_about_blank_urls = set(stale_about_blank_urls or ())
        self._nav_error_text = nav_error_text
        # Full Chrome sends the document's response before the `Page.navigate` reply.
        self._response_before_reply = response_order == "before_reply"
        self._no_load_event_urls = set(no_load_event_urls or ())
        self._network_noise = list(network_noise or ())
        self._omit_frame_id = omit_frame_id

        self.connections_accepted: int = 0
        self.methods_seen: list[str] = []
        self.created_targets: list[str] = []
        self.closed_targets: list[str] = []
        self.windowless_targets: set[str] = set()  # listed as pages, but in no window
        self.tabs_without_window: list[str] = []  # tabs opened when there was no window, so Chrome opens one
        self.pongs_received: list[bytes] = []
        self.all_client_frames_masked: bool = True
        self.server_errors: list[str] = []
        self._target_counter = 0
        self._lock = threading.Lock()

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port: int = self._sock.getsockname()[1]
        self.cdp_url: str = f"http://127.0.0.1:{self.port}"

        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._accept_thread.join(timeout=3.0)
        for t in self._threads:
            t.join(timeout=2.0)

    def __enter__(self) -> FakeLoopbackCdpServer:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with self._lock:
                self.connections_accepted += 1
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()
            self._threads.append(t)

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf.extend(chunk)
            sep = buf.find(b"\r\n\r\n")
            header_text = bytes(buf[:sep]).decode("iso-8859-1")
            del buf[: sep + 4]

            lines = header_text.split("\r\n")
            req_parts = lines[0].split(" ")
            path = req_parts[1] if len(req_parts) >= 2 else "/"
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if path == "/json/version":
                self._serve_version(conn)
                return

            if path.startswith("/devtools/browser/"):
                ws_key = headers.get("sec-websocket-key", "")
                accept = base64.b64encode(
                    hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()
                ).decode("ascii")
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n"
                    "\r\n"
                ).encode("ascii")
                conn.sendall(resp)
                self._serve_ws(conn, buf)
                return

            conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except (EOFError, OSError, TimeoutError):
            pass
        except Exception as exc:
            with self._lock:
                self.server_errors.append(f"{type(exc).__name__}: {exc}")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _serve_version(self, conn: socket.socket) -> None:
        if self._version_redirect_to is not None:
            resp = (
                "HTTP/1.1 302 Found\r\n"
                f"Location: {self._version_redirect_to}\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii")
            conn.sendall(resp)
            return

        ws_url = (
            self._override_ws_url
            if self._override_ws_url is not None
            else f"ws://127.0.0.1:{self.port}{self.browser_path}"
        )
        body = json.dumps(
            {"Browser": "FakeChrome/130.0", "webSocketDebuggerUrl": ws_url}
        ).encode("utf-8")
        resp_head = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")
        if self._slow_version_chunk_delay > 0:
            import time

            conn.sendall(resp_head)
            for idx in range(0, len(body), 4):
                if self._stop.is_set():
                    return
                time.sleep(self._slow_version_chunk_delay)
                conn.sendall(body[idx : idx + 4])
            return
        conn.sendall(resp_head + body)

    def _send_json_text(self, conn: socket.socket, obj: dict[str, Any], *, fragment_size: int = 0) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        if fragment_size > 0 and len(raw) > fragment_size:
            chunks = [raw[i : i + fragment_size] for i in range(0, len(raw), fragment_size)]
            for idx, chunk in enumerate(chunks):
                is_first = idx == 0
                is_last = idx == len(chunks) - 1
                opcode = 0x1 if is_first else 0x0
                _ws_send_server_frame(conn, opcode, chunk, fin=is_last)
                if is_first and self._send_ping_before_eval is not None:
                    # Interleave a Ping frame right in the middle of a fragmented message!
                    _ws_send_server_frame(conn, 0x9, self._send_ping_before_eval, fin=True)
        else:
            _ws_send_server_frame(conn, 0x1, raw, fin=True)

    def _send_document_response(
        self, conn: socket.socket, session_id: str, tid: str, req_url: str
    ) -> None:
        status_code, resp_headers = self._page_responses.get(req_url, (200, {}))
        self._send_json_text(
            conn,
            {
                "method": "Network.responseReceived",
                "sessionId": session_id,
                "params": {
                    "requestId": f"req-{tid}",
                    "frameId": "F1",
                    "type": "Document",
                    "response": {
                        "url": self._pages.get(req_url, (req_url, ""))[0],
                        "status": status_code,
                        "headers": dict(resp_headers),
                    },
                },
            },
        )
        if req_url in self._extra_info_headers:
            self._send_json_text(
                conn,
                {
                    "method": "Network.responseReceivedExtraInfo",
                    "sessionId": session_id,
                    "params": {
                        "requestId": f"req-{tid}",
                        "headers": dict(self._extra_info_headers[req_url]),
                    },
                },
            )

    def _serve_ws(self, conn: socket.socket, buf: bytearray) -> None:
        conn.settimeout(0.5)
        sessions_to_target: dict[str, str] = {}
        target_urls: dict[str, str] = {}
        stale_emitted: set[str] = set()
        scroll_positions: dict[str, int] = {}

        while not self._stop.is_set():
            try:
                opcode, payload, masked = _ws_recv_client_frame(conn, buf, stop_event=self._stop)
            except (EOFError, TimeoutError, OSError):
                break
            if not masked:
                with self._lock:
                    self.all_client_frames_masked = False
            if opcode == 0x8:  # Close
                _ws_send_server_frame(conn, 0x8, struct.pack("!H", 1000), fin=True)
                break
            if opcode == 0xA:  # Pong
                with self._lock:
                    self.pongs_received.append(payload)
                continue
            if opcode != 0x1:
                continue

            msg = json.loads(payload.decode("utf-8"))
            cmd_id = msg["id"]
            method = msg["method"]
            params = msg.get("params") or {}
            session_id = msg.get("sessionId")

            with self._lock:
                self.methods_seen.append(method)

            if method == "Target.createTarget":
                with self._lock:
                    self._target_counter += 1
                    tid = f"target-{self._target_counter}"
                    in_windows = set(self.created_targets) - set(self.closed_targets) - self.windowless_targets
                    if not params.get("newWindow") and not in_windows:
                        self.tabs_without_window.append(tid)
                    self.created_targets.append(tid)
                    self.created_params.append(params)
                target_urls[tid] = params.get("url", "about:blank")
                self._send_json_text(conn, {"id": cmd_id, "result": {"targetId": tid}})

            elif method == "Target.getTargets":
                with self._lock:
                    still_open = [tid for tid in self.created_targets if tid not in self.closed_targets]
                infos = [{"targetId": tid, "type": "page"} for tid in still_open]
                infos.append({"targetId": "worker", "type": "service_worker"})
                self._send_json_text(conn, {"id": cmd_id, "result": {"targetInfos": infos}})

            elif method == "Browser.getWindowForTarget":
                if params["targetId"] in self.windowless_targets:
                    reply: dict[str, Any] = {"error": {"code": -32000, "message": "Browser window not found"}}
                else:
                    reply = {"result": {"windowId": 1, "bounds": {}}}
                self._send_json_text(conn, {"id": cmd_id, **reply})

            elif method == "Target.attachToTarget":
                tid = params["targetId"]
                sid = f"session-{tid}"
                sessions_to_target[sid] = tid
                self._send_json_text(conn, {"id": cmd_id, "result": {"sessionId": sid}})

            elif method in {"Page.enable", "Network.enable"}:
                self._send_json_text(conn, {"id": cmd_id, "sessionId": session_id, "result": {}})

            elif method == "Page.getFrameTree":
                frame = {} if self._omit_frame_id else {"id": "F1", "url": "about:blank"}
                self._send_json_text(
                    conn,
                    {"id": cmd_id, "sessionId": session_id, "result": {"frameTree": {"frame": frame}}},
                )

            elif method == "Page.navigate":
                tid = sessions_to_target[session_id]
                req_url = params["url"]
                target_urls[tid] = req_url
                for noise in self._network_noise:
                    self._send_json_text(conn, {**noise, "sessionId": session_id})
                if self._response_before_reply:
                    self._send_document_response(conn, session_id, tid, req_url)
                if req_url in self._nav_error_urls:
                    self._send_json_text(
                        conn,
                        {
                            "id": cmd_id,
                            "sessionId": session_id,
                            "result": {"frameId": "F1", "errorText": self._nav_error_text},
                        },
                    )
                    if not self._response_before_reply and req_url in self._page_responses:
                        self._send_document_response(conn, session_id, tid, req_url)
                elif req_url in self._crash_urls:
                    self._send_json_text(
                        conn,
                        {"id": cmd_id, "sessionId": session_id, "result": {"frameId": "F1"}},
                    )
                    self._send_json_text(
                        conn,
                        {"method": "Inspector.targetCrashed", "sessionId": session_id, "params": {}},
                    )
                else:
                    self._send_json_text(
                        conn,
                        {"id": cmd_id, "sessionId": session_id, "result": {"frameId": "F1"}},
                    )
                    if not self._response_before_reply:
                        self._send_document_response(conn, session_id, tid, req_url)
                    for idx, (res_type, res_status, res_headers) in enumerate(
                        self._subresource_responses.get(req_url, ())
                    ):
                        self._send_json_text(
                            conn,
                            {
                                "method": "Network.responseReceived",
                                "sessionId": session_id,
                                "params": {
                                    "requestId": f"subres-{tid}-{idx}",
                                    "frameId": "F1",
                                    "type": res_type,
                                    "response": {
                                        "url": "https://www.amazon.com/static/widget.js",
                                        "status": res_status,
                                        "headers": dict(res_headers),
                                    },
                                },
                            },
                        )
                    for idx, (sf_id, sf_status, sf_headers) in enumerate(
                        self._subframe_responses.get(req_url, ())
                    ):
                        self._send_json_text(
                            conn,
                            {
                                "method": "Network.responseReceived",
                                "sessionId": session_id,
                                "params": {
                                    "requestId": f"subframe-{tid}-{idx}",
                                    "frameId": sf_id,
                                    "type": "Document",
                                    "response": {
                                        "url": "https://www.amazon.com/iframe/ad",
                                        "status": sf_status,
                                        "headers": dict(sf_headers),
                                    },
                                },
                            },
                        )
                    if req_url in self._no_load_event_urls:
                        continue
                    self._send_json_text(
                        conn,
                        {"method": "Page.domContentEventFired", "sessionId": session_id, "params": {"timestamp": 1.0}},
                    )
                    self._send_json_text(
                        conn,
                        {"method": "Page.loadEventFired", "sessionId": session_id, "params": {"timestamp": 1.1}},
                    )

            elif method == "Runtime.evaluate":
                tid = sessions_to_target[session_id]
                req_url = target_urls[tid]
                if req_url in self._corrupt_eval_frame_urls:
                    # Send a protocol-violating RSV1 frame and drop socket to test reconnect cleanup
                    conn.sendall(bytes([0xC1, 0x02]) + b"hi")
                    break
                if req_url in self._eval_exception_urls:
                    self._send_json_text(
                        conn,
                        {
                            "id": cmd_id,
                            "sessionId": session_id,
                            "result": {"exceptionDetails": {"text": "CANARY_EVAL_SECRET_ERR"}},
                        },
                    )
                    continue
                if req_url in self._stale_about_blank_urls and tid not in stale_emitted:
                    stale_emitted.add(tid)
                    self._send_json_text(
                        conn,
                        {
                            "id": cmd_id,
                            "sessionId": session_id,
                            "result": {"result": {"type": "object", "value": {"url": "about:blank", "html": "<html></html>"}}},
                        },
                    )
                    # Follow up with the real page load event
                    self._send_json_text(
                        conn,
                        {"method": "Page.loadEventFired", "sessionId": session_id, "params": {"timestamp": 1.5}},
                    )
                    continue
                if self._send_ping_before_eval is not None and self._fragment_eval_bytes == 0:
                    _ws_send_server_frame(conn, 0x9, self._send_ping_before_eval, fin=True)
                final_url, html = self._pages.get(
                    req_url,
                    (req_url, "<html><head><title>Not Found</title></head><body>Unknown</body></html>"),
                )
                value: Any = {"url": final_url, "html": html}
                if req_url in self._scroll_steps:
                    steps = self._scroll_steps[req_url]
                    is_list_script = "scrollTo" in params["expression"]
                    if is_list_script and "list && true" in params["expression"]:
                        with self._lock:
                            self.scrolls.append(tid)
                        scroll_positions[tid] = min(scroll_positions.get(tid, 0) + 1, len(steps) - 1)
                        for event in steps[scroll_positions[tid]].get("events", ()):
                            self._send_json_text(conn, {"sessionId": session_id, **event})
                    step = steps[scroll_positions.get(tid, 0)]
                    page_url = step.get("url", final_url)
                    value = (
                        {"url": page_url, "ready": step.get("ready", True), "rows": step["rows"]}
                        if is_list_script
                        else {"url": page_url, "html": step["html"]}
                    )
                    if step.get("next_after") == ("state" if is_list_script else "html"):
                        scroll_positions[tid] = scroll_positions.get(tid, 0) + 1
                self._send_json_text(
                    conn,
                    {
                        "id": cmd_id,
                        "sessionId": session_id,
                        "result": {"result": {"type": "object", "value": value}},
                    },
                    fragment_size=self._fragment_eval_bytes,
                )

            elif method == "Browser.close":
                self._send_json_text(conn, {"id": cmd_id, "result": {}})
                with self._lock:
                    self.quit_requests += 1
                    self.has_quit = not self._ignore_quit
                if self.has_quit:
                    self._stop.set()
                    self._sock.close()

            elif method == "Target.closeTarget":
                tid = params["targetId"]
                with self._lock:
                    self.closed_targets.append(tid)
                if self._close_target_raw_result != "__DEFAULT__":
                    self._send_json_text(
                        conn,
                        {"id": cmd_id, "result": self._close_target_raw_result},
                    )
                else:
                    self._send_json_text(
                        conn,
                        {"id": cmd_id, "result": {"success": not self._close_target_returns_false}},
                    )

            else:
                self._send_json_text(
                    conn,
                    {"id": cmd_id, "error": {"code": -32601, "message": "Method not found"}},
                )


# ---------------------------------------------------------------------------
# 1. URL, Loopback CDP, Marketplace & Order ID Validation Tests
# ---------------------------------------------------------------------------


def test_validate_cdp_url_loopback_only_and_redacted() -> None:
    ep_v4 = validate_cdp_url("http://127.0.0.1:9222")
    assert (ep_v4.host, ep_v4.port) == ("127.0.0.1", 9222)
    ep_lh = validate_cdp_url("http://localhost:9333/")
    assert (ep_lh.host, ep_lh.port) == ("localhost", 9333)
    ep_v6 = validate_cdp_url("http://[::1]:9222")
    assert (ep_v6.host, ep_v6.port) == ("::1", 9222)
    assert ep_v6.host_header == "[::1]:9222"

    bad_urls = [
        "https://127.0.0.1:9222",
        "ws://127.0.0.1:9222/devtools/browser/1",
        "http://192.168.1.10:9222",
        "http://example.com:9222",
        "http://0.0.0.0:9222",
        "http://[::]:9222",
        "http://127.0.0.2:9222",
        "http://user:CANARY_PASS_111@127.0.0.1:9222",
        "http://127.0.0.1:9222/CANARY_PATH_222",
        "http://127.0.0.1:9222?token=CANARY_QUERY_333",
        "http://127.0.0.1:9222#CANARY_FRAG_444",
        "http://127.0.0.1",
        "http://127.0.0.1:0",
        "http://127.0.0.1:70000",
        "http://127.0.0.1:9222\n",
        "http://127.0.0.1:9222\\evil",
        "",
    ]
    for bad in bad_urls:
        with pytest.raises(BrowserFetchError) as exc_info:
            validate_cdp_url(bad)
        msg = str(exc_info.value)
        for canary in ("CANARY_PASS_111", "CANARY_PATH_222", "CANARY_QUERY_333", "CANARY_FRAG_444", "192.168.1.10"):
            assert canary not in msg


def test_validate_cdp_ws_url_loopback_and_same_port() -> None:
    ep = validate_cdp_ws_url("ws://127.0.0.1:9222/devtools/browser/abc-123", expected_port=9222)
    assert ep.host == "127.0.0.1"
    assert ep.port == 9222
    assert ep.path == "/devtools/browser/abc-123"

    for bad in (
        "wss://127.0.0.1:9222/devtools/browser/1",
        "ws://evil.example:9222/devtools/browser/1",
        "ws://127.0.0.1:9223/devtools/browser/1",
        "ws://user:pass@127.0.0.1:9222/devtools/browser/1",
        "ws://127.0.0.1:9222/devtools/browser/1?tok=secret",
        "ws://127.0.0.1:9222/not-devtools/1",
        "ws://127.0.0.1:9222/devtools/../secret",
    ):
        with pytest.raises(BrowserFetchError):
            validate_cdp_ws_url(bad, expected_port=9222)


def test_cdp_connect_rejects_dns_rebinding_to_non_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    connect_attempted = False

    def _fake_getaddrinfo(host: str, port: int, type: int = 0) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    def _forbid_socket(*args: Any, **kwargs: Any) -> Any:
        nonlocal connect_attempted
        connect_attempted = True
        raise AssertionError("socket() must not be called for non-loopback resolved IP")

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    monkeypatch.setattr(socket, "socket", _forbid_socket)

    transport = CdpBrowserTransport("http://localhost:9222")
    with pytest.raises(BrowserFetchError) as exc_info:
        transport.fetch_url("https://www.amazon.com/your-orders/orders")
    assert exc_info.value.code == "non_loopback_cdp"
    assert connect_attempted is False


def test_validate_marketplace_order_id_and_amazon_url() -> None:
    assert validate_marketplace("www.amazon.com") == "www.amazon.com"
    assert validate_marketplace("WWW.AMAZON.CO.UK") == "www.amazon.co.uk"
    for bad_host in (
        "amazon.com",
        "evil.example",
        "www.amazon.com.evil.example",
        "https://www.amazon.com",
        "www.amazon.com:443",
        "www.amazon.com/orders",
        "CANARY_HOST_999",
    ):
        with pytest.raises(BrowserFetchError) as exc_info:
            validate_marketplace(bad_host)
        assert exc_info.value.code == "invalid_marketplace"
        assert "CANARY_HOST_999" not in str(exc_info.value)

    assert validate_amazon_order_id("111-0000001-0000001") == "111-0000001-0000001"
    assert validate_amazon_order_id("D01-0000005-0000004") == "D01-0000005-0000004"
    for bad_oid in (
        "111-0000001-0000001&evil=1",
        "../ap/signin",
        "111-0000001-0000001#frag",
        "CANARY_OID_SECRET_123",
        "",
    ):
        with pytest.raises(BrowserFetchError) as exc_info:
            validate_amazon_order_id(bad_oid)
        assert exc_info.value.code == "invalid_order_id"
        assert "CANARY_OID_SECRET_123" not in str(exc_info.value)

    assert (
        validate_amazon_url(
            "https://www.amazon.com/gp/css/summary/print.html?orderID=111-0000001-0000001#top",
            marketplace="www.amazon.com",
            allowed_kinds=("printable_invoice",),
        )
        == "https://www.amazon.com/gp/css/summary/print.html?orderID=111-0000001-0000001"
    )
    for bad_url in (
        "http://www.amazon.com/gp/css/summary/print.html",
        "https://evil.example/gp/css/summary/print.html",
        "https://www.amazon.co.uk/gp/css/summary/print.html",
        "https://www.amazon.com/gp/css/summary/../../ap/signin",
        "https://www.amazon.com/ap/signin",
        "javascript:alert(1)",
    ):
        with pytest.raises(BrowserFetchError) as exc_info:
            validate_amazon_url(
                bad_url,
                marketplace="www.amazon.com",
                allowed_kinds=("printable_invoice",),
            )
        assert exc_info.value.code == "disallowed_url"


# ---------------------------------------------------------------------------
# 2. Fail-Closed Auth, CAPTCHA, Redirect & Privacy Guard Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "html", "expected_code"),
    [
        (
            "https://www.amazon.com/ap/signin?openid.return_to=CANARY_SIGNIN_URL",
            "<html><body><h1>Sign in</h1><p>CANARY_HTML_BODY_1</p></body></html>",
            "auth_required",
        ),
        (
            "https://www.amazon.com/ap/cvf/request?arb=CANARY_CVF",
            "<html><body>Verify your account</body></html>",
            "auth_required",
        ),
        (
            "https://www.amazon.com/ap/mfa?arb=CANARY_MFA",
            "<html><body>Two-Step Verification</body></html>",
            "auth_required",
        ),
        (
            "https://www.amazon.com/your-orders/orders",
            '<html><head><title>Amazon Sign-In</title></head><body><form name="signIn" action="/ap/signin"><input id="ap_email" name="email"><input id="ap_password" type="password"></form></body></html>',
            "auth_required",
        ),
        (
            "https://www.amazon.com/errors/validateCaptcha?amzn=CANARY_CAP_TOK",
            "<html><body>Enter characters</body></html>",
            "captcha_detected",
        ),
        (
            "https://www.amazon.com/your-orders/orders",
            '<html><head><title>Robot Check</title></head><body><form action="/errors/validateCaptcha"><input id="captchacharacters" name="field-keywords"><p>Enter the characters you see below</p><p>CANARY_CAPTCHA_BODY</p></form></body></html>',
            "captcha_detected",
        ),
        (
            "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001",
            "<html><body><p>Sorry, we just need to make sure you're not a robot. Type the characters you see in this image.</p></body></html>",
            "captcha_detected",
        ),
        (
            "https://evil.example/gp/your-account/order-details?orderID=111-0000001-0000001",
            "<html><body>Spoofed page CANARY_OFF_HOST</body></html>",
            "off_marketplace_redirect",
        ),
        (
            "https://www.amazon.co.uk/your-orders/orders",
            "<html><body>Wrong marketplace</body></html>",
            "off_marketplace_redirect",
        ),
        (
            "http://www.amazon.com/your-orders/orders",
            "<html><body>Insecure HTTP downgrade</body></html>",
            "off_marketplace_redirect",
        ),
    ],
)
def test_fail_closed_auth_captcha_and_redirect_guards_redacted(
    url: str,
    html: str,
    expected_code: str,
) -> None:
    page = FetchedPage(url=url, html=html, observed_at=OBS_T1)
    # repr() must never leak raw URL or raw HTML
    rep = repr(page)
    for canary in ("CANARY_SIGNIN_URL", "CANARY_HTML_BODY_1", "CANARY_CAP_TOK", "CANARY_CAPTCHA_BODY", "CANARY_OFF_HOST"):
        assert canary not in rep

    with pytest.raises(BrowserFetchError) as exc_info:
        check_fetched_page(page, marketplace="www.amazon.com")
    assert exc_info.value.code == expected_code
    msg = str(exc_info.value)
    for canary in ("CANARY_SIGNIN_URL", "CANARY_HTML_BODY_1", "CANARY_CAP_TOK", "CANARY_CAPTCHA_BODY", "CANARY_OFF_HOST", "evil.example"):
        assert canary not in msg


def test_guards_allow_valid_order_pages_including_privacy_canaries_fixture() -> None:
    # privacy_canaries_order_details.html contains an anonymous <input type="password"> inside #orderDetails
    priv_html = _fixture_html("privacy_canaries_order_details.html")
    page = FetchedPage(
        url="https://www.amazon.com/gp/your-account/order-details?orderID=111-0000008-0000008",
        html=priv_html,
        observed_at=OBS_T1,
    )
    check_fetched_page(page, marketplace="www.amazon.com")

    # Order containing "Robot Vacuum" and nav bar <a href="/ap/signin"> must NOT false-positive
    normal_html = _fixture_html("order_details_standard.html").replace(
        "Ceramic Mug",
        "Robot Vacuum Cleaner",
    ).replace(
        "<h1>Order Details</h1>",
        '<nav><a href="/ap/signin">Switch account</a></nav><h1>Order Details</h1>',
    )
    check_fetched_page(
        FetchedPage(
            url="https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001",
            html=normal_html,
            observed_at=OBS_T1,
        ),
        marketplace="www.amazon.com",
    )


# ---------------------------------------------------------------------------
# 3. BrowserPageFetcher Unit & Integration Tests (Mocked Transport)
# ---------------------------------------------------------------------------


def test_browser_fetcher_get_order_follows_allowlisted_invoice_and_rejects_malicious_links() -> None:
    details_with_links = _fixture_html("order_details_standard.html").replace(
        "</main>",
        """
        <a href="https://evil.example/gp/css/summary/print.html?orderID=111-0000001-0000001">Evil Invoice</a>
        <a href="http://www.amazon.com/gp/css/summary/print.html?orderID=111-0000001-0000001">HTTP Invoice</a>
        <a href="javascript:alert(1)">JS Invoice</a>
        <a href="/gp/css/summary/print.html?orderID=111-9999999-9999999">Wrong Order Invoice</a>
        <a href="/gp/css/summary/print.html?ie=UTF8&amp;orderID=111-0000001-0000001#print">View or Print invoice</a>
        <a href="https://evil.example/cpe/yourpayments/transactions">Evil Transactions</a>
        <a href="/cpe/yourpayments/transactions">Related transactions</a>
        </main>
        """,
    )
    invoice_html = _fixture_html("printable_invoice_standard.html")
    tx_html = _fixture_html("related_transactions_multi_group.html")

    url_details = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001"
    url_invoice = "https://www.amazon.com/gp/css/summary/print.html?ie=UTF8&orderID=111-0000001-0000001"
    url_tx = "https://www.amazon.com/cpe/yourpayments/transactions"

    transport = MockBrowserTransport(
        {
            url_details: FetchedPage(url=url_details, html=details_with_links, observed_at=OBS_T1),
            url_invoice: FetchedPage(url=url_invoice, html=invoice_html, observed_at=OBS_T1),
            url_tx: FetchedPage(url=url_tx, html=tx_html, observed_at=OBS_T1),
        }
    )
    assert isinstance(transport, BrowserTransport)

    with _fast_fetcher(transport) as fetcher:
        assert isinstance(fetcher, PageFetcher)
        records = get_order_snapshots(fetcher, "111-0000001-0000001")

    assert transport.closed is True
    assert transport.visited_urls == [url_details, url_invoice, url_tx]
    assert [r.kind for r in records] == ["order", "charge"]
    assert records[0].id == "111-0000001-0000001"
    # Invoice merged cleanly with details & transactions
    assert records[0].data.merchant is not None


FRESH_URL = "https://www.amazon.com/uff/your-account/order-details?orderID=111-0000007-0000007"
FRESH_HISTORY_HTML = """<html lang="en-us"><head><title>Your Orders</title></head><body><div id="ordersContainer">
<div class="order-card"><span>Order placed February 15, 2026</span><span>Order # 111-0000007-0000007</span>
<a href="/uff/your-account/order-details?orderID=111-9999999-9999999">Wrong order</a>
<a href="/uff/your-account/order-details?orderID=111-0000007-0000007&amp;page=itemmod&amp;ref=ppx_view">View order details</a>
</div></div></body></html>"""


def test_fresh_details_url_uses_the_strict_details_allowlist() -> None:
    def _validate(url: str) -> str:
        return validate_amazon_url(url, marketplace="www.amazon.com", allowed_kinds=("order_details",))

    assert _validate(FRESH_URL + "&page=itemmod") == FRESH_URL + "&page=itemmod"
    for bad_url in (
        "http://www.amazon.com/uff/your-account/order-details",
        "https://evil.example/uff/your-account/order-details",
        "https://www.amazon.com/uff/your-account/order-details-extra",
        "https://www.amazon.com/uff/your-account/order-details/cancel",
        "https://www.amazon.com/uff/your-account/../order-details",
        "https://www.amazon.com/uff/your-account",
    ):
        with pytest.raises(BrowserFetchError) as exc_info:
            _validate(bad_url)
        assert exc_info.value.code == "disallowed_url"


def test_fresh_order_followed_from_history_link() -> None:
    history_url = "https://www.amazon.com/your-orders/orders"
    details_url = FRESH_URL + "&page=itemmod&ref=ppx_view"
    tx_url = "https://www.amazon.com/cpe/yourpayments/transactions"
    transport = MockBrowserTransport(
        {
            history_url: FetchedPage(url=history_url, html=FRESH_HISTORY_HTML, observed_at=OBS_T1),
            details_url: FetchedPage(url=details_url, html=_fixture_html("grocery_order_fresh.html"), observed_at=OBS_T1),
            tx_url: FetchedPage(
                url=tx_url, html=_fixture_html("related_transactions_multi_group.html"), observed_at=OBS_T1
            ),
        }
    )
    with BrowserPageFetcher(transport) as fetcher:
        records = list_snapshots(fetcher)
    assert details_url in transport.visited_urls
    order = next(r for r in records if r.id == "111-0000007-0000007")
    assert [ln.quantity for ln in order.data.lines] == [4, 2, 1, 2]
    assert order.data.coverage.lines.state == "complete"


def test_fresh_order_redirect_from_regular_details_url_over_fake_cdp() -> None:
    regular = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000007-0000007"
    tx_url = "https://www.amazon.com/cpe/yourpayments/transactions"
    fresh_html = _fixture_html("grocery_order_fresh.html")
    tx_html = _fixture_html("related_transactions_multi_group.html")
    with FakeLoopbackCdpServer({regular: (FRESH_URL, fresh_html), tx_url: (tx_url, tx_html)}) as server:
        with BrowserPageFetcher(cdp_url=server.cdp_url) as fetcher:
            records = get_order_snapshots(fetcher, "111-0000007-0000007")
    assert records[0].id == "111-0000007-0000007"
    assert records[0].data.coverage.lines.state == "complete"

    # The page that comes back must still be the requested order.
    other = regular.replace("111-0000007-0000007", "111-0000008-0000008")
    transport = MockBrowserTransport({other: FetchedPage(url=FRESH_URL, html=fresh_html, observed_at=OBS_T1)})
    with BrowserPageFetcher(transport) as fetcher, pytest.raises(BrowserFetchError) as exc_info:
        get_order_snapshots(fetcher, "111-0000008-0000008")
    assert exc_info.value.code == "order_mismatch"


def test_fresh_details_page_with_hidden_alerts_does_not_start_a_cooldown(tmp_path: Path) -> None:
    regular = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000007-0000007"
    tx_url = "https://www.amazon.com/cpe/yourpayments/transactions"
    cooldown_path = tmp_path / "cooldown.json"

    def _fetch(html: str) -> list[Any]:
        routes: dict[str, FetchedPage | Exception] = {
            regular: FetchedPage(url=FRESH_URL, html=html, observed_at=OBS_T1, http_status=200),
            tx_url: FetchedPage(
                url=tx_url, html=_fixture_html("related_transactions_multi_group.html"), observed_at=OBS_T1
            ),
        }
        with _fast_fetcher(MockBrowserTransport(routes), cooldown_path=cooldown_path) as fetcher:
            return list(get_order_snapshots(fetcher, "111-0000007-0000007"))

    fresh_html = _fixture_html("grocery_order_fresh.html")
    assert "a-alert aok-hidden" in fresh_html and "a-alert-error aok-hidden" in fresh_html
    assert _fetch(fresh_html)[0].data.coverage.lines.state == "complete"
    # Hidden alerts and product names may even use the words of a challenge.
    worded = fresh_html.replace("Sourdough Bread Loaf", "Are You a Robot? Lunch Box").replace(
        "Your order was cancelled.", "Verify you are human."
    )
    assert worded.count("Verify you are human.") == 1
    assert _fetch(worded)[0].data.coverage.lines.state == "complete"
    assert not cooldown_path.exists()

    # The same alert shown on the page is a real objection.
    with pytest.raises(BrowserFetchError) as exc_info:
        _fetch(worded.replace('a-alert aok-hidden">Verify', 'a-alert">Verify'))
    assert exc_info.value.code == "captcha_detected"
    assert cooldown_path.exists()


def test_fresh_order_link_counts_as_a_transaction_order_link() -> None:
    from amazon_orders.fetch.cdp import _needs_hydration_wait

    href = "/uff/your-account/order-details?orderID=111-0000007-0000007"
    loading = f'<div id="cpefront-mpo-widget"><a href="{href}"><div>Loading...</div></a></div>'
    assert _needs_hydration_wait(loading) is True
    ready = f'<div id="cpefront-mpo-widget"><a href="{href}"><div>Visa</div><div>-$37.73</div></a></div>'
    assert _needs_hydration_wait(ready) is False


def test_browser_fetcher_list_pagination_early_stopping_and_tx_deduplication() -> None:
    page1_html = """<!DOCTYPE html>
    <html lang="en"><head><title>Your Orders</title></head><body>
      <main id="ordersContainer" class="order-history">
        <h1>Your Orders</h1>
        <article class="order-card">
          <div class="order-header">
            <span class="order-date">Order Placed: March 10, 2026</span>
            <span class="order-total">Total: $20.00</span>
            <span class="order-id">Order # 111-0000012-0000001</span>
          </div>
          <div class="delivery-status">Delivered</div>
        </article>
        <div class="a-pagination">
          <ul>
            <li class="a-last"><a href="https://evil.example/your-orders/orders?startIndex=10">Evil Next</a></li>
            <li class="a-last"><a rel="next" href="/your-orders/orders?startIndex=10">Next →</a></li>
          </ul>
        </div>
      </main>
    </body></html>"""

    page2_html = """<!DOCTYPE html>
    <html lang="en"><head><title>Your Orders</title></head><body>
      <main id="ordersContainer" class="order-history">
        <h1>Your Orders</h1>
        <article class="order-card">
          <div class="order-header">
            <span class="order-date">Order Placed: February 8, 2026</span>
            <span class="order-total">Total: $14.99</span>
            <span class="order-id">Order # D01-0000005-0000004</span>
          </div>
          <div class="delivery-status">Delivered</div>
          <a href="/gp/digital/your-account/order-summary.html?orderID=D01-0000005-0000004">Order details</a>
        </article>
        <article class="order-card">
          <div class="order-header">
            <span class="order-date">Order Placed: February 1, 2026</span>
            <span class="order-total">Total: $20.00</span>
            <span class="order-id">Order # 111-0000004-0000004</span>
          </div>
          <div class="delivery-status">Delivered</div>
        </article>
        <article class="order-card">
          <div class="order-header">
            <span class="order-date">Order Placed: January 10, 2026</span>
            <span class="order-total">Total: $43.20</span>
            <span class="order-id">Order # 111-0000001-0000001</span>
          </div>
          <div class="delivery-status">Delivered</div>
        </article>
        <div class="a-pagination">
          <ul>
            <li class="a-last"><a rel="next" href="/your-orders/orders?startIndex=20">Next →</a></li>
          </ul>
        </div>
      </main>
    </body></html>"""

    u_hist1 = "https://www.amazon.com/your-orders/orders"
    u_hist2 = "https://www.amazon.com/your-orders/orders?startIndex=10"
    u_hist3 = "https://www.amazon.com/your-orders/orders?startIndex=20"
    u_dig = "https://www.amazon.com/gp/digital/your-account/order-summary.html?orderID=D01-0000005-0000004"
    u_twin = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000004-0000004"
    u_tx = "https://www.amazon.com/cpe/yourpayments/transactions"

    transport = MockBrowserTransport(
        {
            u_hist1: FetchedPage(url=u_hist1, html=page1_html, observed_at=OBS_T1),
            u_hist2: FetchedPage(url=u_hist2, html=page2_html, observed_at=OBS_T1),
            # u_hist3 intentionally omitted: early stopping MUST prevent fetching page 3!
            u_dig: FetchedPage(url=u_dig, html=_fixture_html("order_details_digital.html"), observed_at=OBS_T1),
            u_twin: FetchedPage(url=u_twin, html=_fixture_html("order_details_twin_debits.html"), observed_at=OBS_T1),
            u_tx: FetchedPage(url=u_tx, html=_fixture_html("related_transactions_twin_debits.html"), observed_at=OBS_T1),
        }
    )

    with _fast_fetcher(transport) as fetcher:
        records = list_snapshots(fetcher, since="2026-02-01", before="2026-03-01")

    # Early stop: page 3 never fetched; Jan 10 and Mar 10 details never fetched; transactions fetched ONCE!
    assert u_hist3 not in transport.visited_urls
    assert transport.visited_urls == [u_hist1, u_hist2, U_DIGITAL_LIST, u_dig, u_twin, u_tx]
    assert [r.id for r in records if r.kind == "order"] == [
        "111-0000004-0000004",
        "D01-0000005-0000004",
    ]
    assert len([r for r in records if r.kind == "charge"]) == 2
    assert len([r for r in records if r.kind == "refund"]) == 1


def test_browser_fetcher_mixed_linked_and_default_transactions_urls() -> None:
    hist_html = """<!DOCTYPE html>
    <html lang="en"><head><title>Your Orders</title></head><body>
      <main id="ordersContainer" class="order-history">
        <article class="order-card">
          <div class="order-header">
            <span class="order-date">Order Placed: March 10, 2026</span>
            <span class="order-id">Order # 111-0000012-0000001</span>
          </div>
        </article>
        <article class="order-card">
          <div class="order-header">
            <span class="order-date">Order Placed: March 10, 2026</span>
            <span class="order-id">Order # 111-0000012-0000002</span>
          </div>
        </article>
      </main>
    </body></html>"""

    details_a = _fixture_html("order_details_shared_a.html").replace(
        "</main>",
        '<a href="/cpe/yourpayments/transactions?orderId=111-0000012-0000001">Order TX</a></main>',
    )
    details_b = _fixture_html("order_details_shared_b.html")
    tx_html = _fixture_html("related_transactions_shared_charge.html")

    u_hist = "https://www.amazon.com/your-orders/orders"
    u_a = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000012-0000001"
    u_b = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000012-0000002"
    u_tx_a = "https://www.amazon.com/cpe/yourpayments/transactions?orderId=111-0000012-0000001"
    u_tx_default = "https://www.amazon.com/cpe/yourpayments/transactions"

    transport = MockBrowserTransport(
        {
            u_hist: FetchedPage(url=u_hist, html=hist_html, observed_at=OBS_T1),
            u_a: FetchedPage(url=u_a, html=details_a, observed_at=OBS_T1),
            u_b: FetchedPage(url=u_b, html=details_b, observed_at=OBS_T1),
            u_tx_a: FetchedPage(url=u_tx_a, html=tx_html, observed_at=OBS_T1),
            u_tx_default: FetchedPage(url=u_tx_default, html=tx_html, observed_at=OBS_T1),
        }
    )

    with _fast_fetcher(transport) as fetcher:
        docs = fetcher.fetch_pages()

    assert transport.visited_urls == [u_hist, U_DIGITAL_LIST, u_a, u_b, u_tx_a, u_tx_default]
    assert len(docs) == 6


def test_browser_fetcher_bounded_max_pages_and_byte_limits() -> None:
    p1 = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <article class="order-card"><div class="order-header">
        <span class="order-date">Order Placed: February 8, 2026</span>
        <span class="order-total">Total: $14.99</span>
        <span class="order-id">Order # D01-0000005-0000004</span>
      </div><a href="/gp/your-account/order-details?orderID=D01-0000005-0000004">Order details</a></article>
      <a rel="next" href="/your-orders/orders?startIndex=10">Next</a>
    </main></body></html>"""

    u_hist1 = "https://www.amazon.com/your-orders/orders"
    u_dig = "https://www.amazon.com/gp/your-account/order-details?orderID=D01-0000005-0000004"
    u_tx = "https://www.amazon.com/cpe/yourpayments/transactions"
    empty_tx = """<!DOCTYPE html><html><head><title>Your Payments - Transactions</title></head>
    <body><main class="transactions-container"><h1>Related Transactions</h1><p>0 transactions</p></main></body></html>"""

    # 1. max_pages=1 fails closed with page_limit_exceeded when next link remains (never silently truncates!)
    t_pages = MockBrowserTransport(
        {
            u_hist1: FetchedPage(url=u_hist1, html=p1, observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t_pages, max_pages=1) as fetcher:
        with pytest.raises(BrowserFetchError) as page_lim_exc:
            fetcher.fetch_pages()
    assert page_lim_exc.value.code == "page_limit_exceeded"
    assert "--since" in page_lim_exc.value.message
    assert t_pages.visited_urls == [u_hist1]

    # 2. max_html_bytes exceeded fails closed
    t_big = MockBrowserTransport(
        {
            u_dig: FetchedPage(url=u_dig, html=_fixture_html("order_details_digital.html"), observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t_big, max_html_bytes=100) as fetcher:
        with pytest.raises(BrowserFetchError) as exc_info:
            fetcher.fetch_order_pages("D01-0000005-0000004")
    assert exc_info.value.code == "page_too_large"

    # 3. max_total_bytes exceeded across multiple pages fails closed
    dig_html = _fixture_html("order_details_digital.html")
    t_total = MockBrowserTransport(
        {
            u_dig: FetchedPage(url=u_dig, html=dig_html, observed_at=OBS_T1),
            u_tx: FetchedPage(url=u_tx, html=empty_tx, observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t_total, max_html_bytes=len(dig_html) + 100, max_total_bytes=len(dig_html) + 5) as fetcher:
        with pytest.raises(BrowserFetchError) as total_exc:
            fetcher.fetch_order_pages("D01-0000005-0000004")
    assert total_exc.value.code == "total_size_exceeded"

    # 4. Empty half-open window [d, d) makes zero browser calls (even when order_ids supplied)
    t_empty = MockBrowserTransport({})
    with _fast_fetcher(t_empty) as fetcher:
        assert fetcher.fetch_list_pages(since=_dt.date(2026, 2, 1), before=_dt.date(2026, 2, 1)) == ()
        assert (
            fetcher.fetch_pages(
                order_ids=["D01-0000005-0000004"],
                since=_dt.date(2026, 2, 1),
                before=_dt.date(2026, 2, 1),
            )
            == ()
        )
    assert t_empty.visited_urls == []

    # 5. Pagination cycle fails closed with pagination_cycle (never silently truncates!)
    p_cycle = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <article class="order-card"><div class="order-header">
        <span class="order-date">Order Placed: February 8, 2026</span>
        <span class="order-total">Total: $14.99</span>
        <span class="order-id">Order # D01-0000005-0000004</span>
      </div><a href="/gp/your-account/order-details?orderID=D01-0000005-0000004">Order details</a></article>
      <a rel="next" href="/your-orders/orders">Loop Back</a>
    </main></body></html>"""
    t_cycle = MockBrowserTransport(
        {
            u_hist1: FetchedPage(url=u_hist1, html=p_cycle, observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t_cycle, max_pages=5) as fetcher:
        with pytest.raises(BrowserFetchError) as cyc_exc:
            fetcher.fetch_pages()
    assert cyc_exc.value.code == "pagination_cycle"

    # 6. fetch_pages(order_ids=...) rejects bare string, deduplicates IDs, and enforces date bounds
    t_oids = MockBrowserTransport(
        {
            u_dig: FetchedPage(url=u_dig, html=_fixture_html("order_details_digital.html"), observed_at=OBS_T1),
            u_tx: FetchedPage(url=u_tx, html=empty_tx, observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t_oids, max_pages=2) as fetcher:
        with pytest.raises(BrowserFetchError) as bare_exc:
            fetcher.fetch_pages(order_ids="D01-0000005-0000004")  # type: ignore[arg-type]
        assert bare_exc.value.code == "invalid_filter"
        # Duplicate IDs deduplicated before fetching -> 2 pages total (details + tx) fits max_pages=2
        oid_docs = fetcher.fetch_pages(order_ids=["D01-0000005-0000004", "D01-0000005-0000004"])
        assert len(oid_docs) == 2
        # Combined order_ids + out-of-window date filter returns ()
        assert (
            fetcher.fetch_pages(
                order_ids=["D01-0000005-0000004"],
                since=_dt.date(2026, 3, 1),
            )
            == ()
        )


# ---------------------------------------------------------------------------
# 4. Real Localhost Loopback Fake CDP HTTP + RFC 6455 WebSocket Tests
# ---------------------------------------------------------------------------


def test_real_loopback_cdp_transport_fragmented_frames_ping_pong_and_tab_cleanup() -> None:
    u_details = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001"
    u_tx = "https://www.amazon.com/cpe/yourpayments/transactions"
    # Pad HTML with harmless whitespace > 70 KiB to exercise 16-bit extended lengths + fragmentation
    large_details = _fixture_html("order_details_standard.html") + (" " * 70_000)
    tx_html = _fixture_html("related_transactions_multi_group.html")

    with FakeLoopbackCdpServer(
        {
            u_details: (u_details, large_details),
            u_tx: (u_tx, tx_html),
        },
        fragment_eval_bytes=16_384,
        send_ping_before_eval=b"ping-canary-42",
    ) as server:
        with _fast_fetcher(cdp_url=server.cdp_url) as fetcher:
            records = get_order_snapshots(fetcher, "111-0000001-0000001")

        assert [r.kind for r in records] == ["order", "charge"]
        assert records[0].id == "111-0000001-0000001"
        assert server.all_client_frames_masked is True
        # Interleaved mid-fragmentation Ping received exact masked Pong reply
        assert server.pongs_received == [b"ping-canary-42"]
        # Every created ephemeral tab was closed!
        assert len(server.created_targets) == 2
        assert server.closed_targets == server.created_targets
        # NEVER requests cookies, storage, request headers, or response bodies (only Network.enable)!
        assert not any("cookie" in m.lower() for m in server.methods_seen)
        network_methods = {m for m in server.methods_seen if m.startswith("Network.")}
        assert network_methods == {"Network.enable"}

    # Also test a single unfragmented > 65535-byte frame (64-bit RFC 6455 extended length)
    with FakeLoopbackCdpServer(
        {
            u_details: (u_details, large_details),
            u_tx: (u_tx, tx_html),
        },
        fragment_eval_bytes=0,
    ) as server_64:
        with _fast_fetcher(cdp_url=server_64.cdp_url) as fetcher:
            records_64 = get_order_snapshots(fetcher, "111-0000001-0000001")
        assert [r.kind for r in records_64] == ["order", "charge"]
        assert server_64.closed_targets == server_64.created_targets


def test_real_loopback_cdp_transport_closes_ephemeral_tab_on_failure() -> None:
    u_nav_err = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001"
    u_eval_err = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000002-0000002"

    with FakeLoopbackCdpServer(
        {},
        nav_error_urls={u_nav_err},
        eval_exception_urls={u_eval_err},
    ) as server:
        with CdpBrowserTransport(server.cdp_url) as transport:
            with pytest.raises(BrowserFetchError) as nav_exc:
                transport.fetch_url(u_nav_err)
            assert nav_exc.value.code == "navigation_failed"

            with pytest.raises(BrowserFetchError) as eval_exc:
                transport.fetch_url(u_eval_err)
            assert eval_exc.value.code == "dom_extract_failed"
            assert "CANARY_EVAL_SECRET_ERR" not in str(eval_exc.value)

        # Both failed fetches STILL closed their ephemeral tabs!
        assert len(server.created_targets) == 2
        assert server.closed_targets == server.created_targets


def test_real_loopback_cdp_rejects_redirects_bad_ws_url_and_ignores_proxy_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. HTTP redirect from /json/version rejected
    with FakeLoopbackCdpServer({}, version_redirect_to="http://evil.example:9222/json/version") as srv_redir:
        with CdpBrowserTransport(srv_redir.cdp_url) as t:
            with pytest.raises(BrowserFetchError) as exc_info:
                t.fetch_url("https://www.amazon.com/your-orders/orders")
        assert exc_info.value.code == "cdp_redirect_rejected"

    # 2. Non-loopback webSocketDebuggerUrl rejected
    with FakeLoopbackCdpServer({}, override_ws_url="ws://evil.example:9222/devtools/browser/1") as srv_badws:
        with CdpBrowserTransport(srv_badws.cdp_url) as t:
            with pytest.raises(BrowserFetchError) as exc_info:
                t.fetch_url("https://www.amazon.com/your-orders/orders")
        assert exc_info.value.code == "non_loopback_cdp"

    # 3. HTTP_PROXY / ALL_PROXY env vars completely bypassed for loopback CDP
    monkeypatch.setenv("HTTP_PROXY", "http://192.0.2.1:3128")
    monkeypatch.setenv("ALL_PROXY", "http://192.0.2.1:3128")
    u_dig = "https://www.amazon.com/gp/your-account/order-details?orderID=D01-0000005-0000004"
    with FakeLoopbackCdpServer({u_dig: (u_dig, _fixture_html("order_details_digital.html"))}) as srv_ok:
        with CdpBrowserTransport(srv_ok.cdp_url) as t:
            page = t.fetch_url(u_dig)
        assert page.url == u_dig
        assert srv_ok.closed_targets == srv_ok.created_targets


def test_cli_get_and_list_over_real_loopback_cdp_piped_to_validator(
    monkeypatch: pytest.MonkeyPatch,
    capfdbinary: pytest.CaptureFixture[bytes],
) -> None:
    import amazon_orders.cli as cli_mod

    # Multi-page runs go through `main()` in-process, so pacing uses a fake clock and never sleeps.
    clock = FakeClock()

    class _FakeClockFetcher(BrowserPageFetcher):
        def __init__(self, **kwargs: Any) -> None:
            super().__init__(
                monotonic_clock=clock.monotonic,
                wall_clock=clock.wall,
                sleeper=clock.sleep,
                **kwargs,
            )

    monkeypatch.setattr(cli_mod, "BrowserPageFetcher", _FakeClockFetcher)
    monkeypatch.delenv("AMAZON_ORDERS_HTML_DIR", raising=False)
    monkeypatch.delenv("AMAZON_ORDERS_CDP_URL", raising=False)

    def _run(*argv: str) -> tuple[bytes, str, list[float]]:
        clock.sleeps.clear()
        with pytest.raises(SystemExit) as exit_info:
            cli_mod.main(argv)
        assert exit_info.value.code == 0
        captured = capfdbinary.readouterr()
        return captured.out, captured.err.decode("utf-8"), list(clock.sleeps)

    u_hist = "https://www.amazon.com/your-orders/orders"
    u_det = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001"
    u_inv = "https://www.amazon.com/gp/css/summary/print.html?orderID=111-0000001-0000001"
    u_tx = "https://www.amazon.com/cpe/yourpayments/transactions"

    det_with_inv = _fixture_html("order_details_standard.html").replace(
        "</main>",
        '<a href="/gp/css/summary/print.html?orderID=111-0000001-0000001">View or Print invoice</a></main>',
    )
    hist_one = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <article class="order-card">
        <div class="order-header">
          <span class="order-date">Order Placed: January 10, 2026</span>
          <span class="order-total">Total: $43.20</span>
          <span class="order-id">Order # 111-0000001-0000001</span>
        </div>
        <div class="delivery-status">Delivered</div>
      </article>
    </main></body></html>"""

    with FakeLoopbackCdpServer(
        {
            u_hist: (u_hist, hist_one),
            u_det: (u_det, det_with_inv),
            u_inv: (u_inv, _fixture_html("printable_invoice_standard.html")),
            u_tx: (u_tx, _fixture_html("related_transactions_multi_group.html")),
        }
    ) as server:
        get_out, get_err, get_sleeps = _run("get", "111-0000001-0000001", "--cdp-url", server.cdp_url)
        assert get_err == "fetched page 1/60\nfetched page 2/60\nfetched page 3/60\n"
        assert get_sleeps == [pytest.approx(5.0)] * 2

        list_out, list_err, list_sleeps = _run(
            "list", "--cdp-url", server.cdp_url, "--since", "2026-01-01", "--before", "2026-02-01"
        )
        five_pages = "".join(f"fetched page {n}/60\n" for n in range(1, 6))
        assert list_err == five_pages
        assert list_sleeps == [pytest.approx(5.0)] * 4

        monkeypatch.setenv("AMAZON_ORDERS_CDP_URL", server.cdp_url)
        env_out, env_err, _env_sleeps = _run("list")
        assert env_err == five_pages
        assert len(env_out.decode("utf-8").splitlines()) == 2

        for stream in (get_out, list_out):
            validated = subprocess.run(
                _validate_cmd() + ["--stream", "-", "--expect-source", "amazon"],
                input=stream,
                capture_output=True,
                check=False,
            )
            assert validated.returncode == 0, validated.stderr.decode("utf-8", errors="replace")
            summary = json.loads(validated.stdout.decode("utf-8"))
            assert summary["ok"] is True
            assert summary["records_validated"] == 2

        # Verify all ephemeral tabs across all 3 CLI invocations were closed cleanly!
        assert len(server.created_targets) > 0
        assert sorted(server.closed_targets) == sorted(server.created_targets)


def test_subprocess_cli_auth_captcha_and_unreachable_fail_closed_redacted(
    tmp_path: Path,
) -> None:
    u_hist = "https://www.amazon.com/your-orders/orders"

    # 1. Auth redirect fails closed with exit 1, zero stdout, zero canary leak, tab closed, NO cooldown
    auth_state = tmp_path / "state_auth"
    with FakeLoopbackCdpServer(
        {
            u_hist: (
                "https://www.amazon.com/ap/signin?openid.assoc_handle=CANARY_ASSOC_777",
                "<html><body>Sign in CANARY_SECRET_HTML_888</body></html>",
            )
        }
    ) as srv_auth:
        proc = subprocess.run(
            _cli_cmd() + ["list", "--cdp-url", srv_auth.cdp_url],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_clean_env({"XDG_STATE_HOME": str(auth_state)}),
            check=False,
        )
        assert proc.returncode == 1
        assert proc.stdout == b""
        err = proc.stderr.decode("utf-8")
        assert "error [auth_required]:" in err
        assert "CANARY_ASSOC_777" not in err
        assert "CANARY_SECRET_HTML_888" not in err
        assert "Traceback" not in err
        assert srv_auth.closed_targets == srv_auth.created_targets
        assert not (auth_state / "amazon-orders" / "cooldown.json").exists()

    # 2. CAPTCHA challenge fails closed with exit 1, zero stdout, zero canary leak, AND starts cooldown
    cap_state = tmp_path / "state_cap"
    with FakeLoopbackCdpServer(
        {
            u_hist: (
                "https://www.amazon.com/errors/validateCaptcha",
                "<html><head><title>Robot Check</title></head><body>Enter the characters you see below CANARY_CAP_999</body></html>",
            )
        }
    ) as srv_cap:
        proc = subprocess.run(
            _cli_cmd() + ["list", "--cdp-url", srv_cap.cdp_url],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_clean_env({"XDG_STATE_HOME": str(cap_state)}),
            check=False,
        )
        assert proc.returncode == 1
        assert proc.stdout == b""
        err = proc.stderr.decode("utf-8")
        assert "error [captcha_detected]:" in err
        assert "cooldown until" in err
        assert "CANARY_CAP_999" not in err
        assert srv_cap.closed_targets == srv_cap.created_targets
        cd_file = cap_state / "amazon-orders" / "cooldown.json"
        assert cd_file.is_file()
        cd_payload = json.loads(cd_file.read_text(encoding="utf-8"))
        assert cd_payload["reason"] == "captcha_detected"

    # 3. Unreachable local CDP port exits 1 cleanly with instant ECONNREFUSED
    down_state = tmp_path / "state_down"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        unused_port = s.getsockname()[1]
    proc_down = subprocess.run(
        _cli_cmd() + ["list", "--cdp-url", f"http://127.0.0.1:{unused_port}"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=_clean_env({"XDG_STATE_HOME": str(down_state)}),
        timeout=15,
        check=False,
    )
    assert proc_down.returncode == 1
    assert proc_down.stdout == b""
    assert "error [browser_unreachable]:" in proc_down.stderr.decode("utf-8")
    assert not (down_state / "amazon-orders" / "cooldown.json").exists()


# ---------------------------------------------------------------------------
# 5. Round 1 Cross-Model Review Regression Tests
# ---------------------------------------------------------------------------


def test_r1_related_transactions_pagination_and_unsupported_next_control() -> None:
    u_det = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001"
    u_tx1 = "https://www.amazon.com/cpe/yourpayments/transactions"
    u_tx2 = "https://www.amazon.com/cpe/yourpayments/transactions?page=2"

    tx_page1 = """<!DOCTYPE html><html lang="en"><head><title>Your Payments - Transactions</title></head><body>
    <main class="transactions-container"><h1>Related Transactions</h1>
      <section data-status="completed"><table class="transactions"><tbody>
        <tr class="transaction-row">
          <td class="tx-date">March 10, 2026</td>
          <td class="tx-tender">Visa ending in 9999</td>
          <td class="tx-orders">Order #111-9999999-9999999</td>
          <td class="tx-amount">-$9.00</td>
        </tr>
      </tbody></table></section>
      <div class="a-pagination"><ul><li class="a-last"><a rel="next" href="/cpe/yourpayments/transactions?page=2">Next</a></li></ul></div>
    </main></body></html>"""
    tx_page2 = _fixture_html("related_transactions_multi_group.html")

    transport = MockBrowserTransport(
        {
            u_det: FetchedPage(url=u_det, html=_fixture_html("order_details_standard.html"), observed_at=OBS_T1),
            u_tx1: FetchedPage(url=u_tx1, html=tx_page1, observed_at=OBS_T1),
            u_tx2: FetchedPage(url=u_tx2, html=tx_page2, observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(transport) as fetcher:
        recs = get_order_snapshots(fetcher, "111-0000001-0000001")
    assert transport.visited_urls == [u_det, u_tx1, u_tx2]
    assert [r.kind for r in recs] == ["order", "charge"]

    # Non-link form/button Next control fails closed instead of silently dropping page 2
    tx_form_next = tx_page1.replace(
        '<a rel="next" href="/cpe/yourpayments/transactions?page=2">Next</a>',
        '<form method="post"><input type="submit" value="Next Page"></form>',
    )
    t_unsup = MockBrowserTransport(
        {
            u_det: FetchedPage(url=u_det, html=_fixture_html("order_details_standard.html"), observed_at=OBS_T1),
            u_tx1: FetchedPage(url=u_tx1, html=tx_form_next, observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t_unsup) as fetcher:
        with pytest.raises(BrowserFetchError) as exc_info:
            fetcher.fetch_order_pages("111-0000001-0000001")
    assert exc_info.value.code == "unsupported_pagination"


def test_r1_time_filter_year_expansion_undated_cards_empty_pages_and_ascending_dates() -> None:
    u_hist = "https://www.amazon.com/your-orders/orders"
    u_y2026 = "https://www.amazon.com/your-orders/orders?timeFilter=year-2026"
    u_y2025 = "https://www.amazon.com/your-orders/orders?timeFilter=year-2025"
    u_y2025_p2 = "https://www.amazon.com/your-orders/orders?timeFilter=year-2025&startIndex=10"
    u_det = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001"
    u_tx = "https://www.amazon.com/cpe/yourpayments/transactions"

    # Initial page is rolling months-3 (observed 2026-03-15) with year-2026, year-2025, year-2024 options
    hist_months3 = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <select name="timeFilter">
        <option value="months-3" selected>past 3 months</option>
        <option value="year-2026">2026</option>
        <option value="year-2025">2025</option>
        <option value="year-2024">2024</option>
      </select>
      <p>0 orders placed in past 3 months</p>
    </main></body></html>"""

    # year-2026 page has an UNDATED card whose details page carries January 10, 2026!
    hist_2026 = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <article class="order-card"><div class="order-header">
        <span class="order-total">Total: $43.20</span>
        <span class="order-id">Order # 111-0000001-0000001</span>
      </div></article>
    </main></body></html>"""

    # year-2025 page 1 is empty WITH a valid next link -> must continue to page 2!
    hist_2025_empty = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <p>0 orders</p>
      <a rel="next" href="/your-orders/orders?timeFilter=year-2025&amp;startIndex=10">Next</a>
    </main></body></html>"""
    hist_2025_p2 = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history"><p>0 orders</p></main></body></html>"""

    t = MockBrowserTransport(
        {
            u_hist: FetchedPage(url=u_hist, html=hist_months3, observed_at=OBS_T1),
            u_y2026: FetchedPage(url=u_y2026, html=hist_2026, observed_at=OBS_T1),
            u_y2025: FetchedPage(url=u_y2025, html=hist_2025_empty, observed_at=OBS_T1),
            u_y2025_p2: FetchedPage(url=u_y2025_p2, html=hist_2025_p2, observed_at=OBS_T1),
            u_det: FetchedPage(url=u_det, html=_fixture_html("order_details_standard.html"), observed_at=OBS_T1),
            u_tx: FetchedPage(url=u_tx, html=_fixture_html("related_transactions_multi_group.html"), observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t) as fetcher:
        recs = list_snapshots(fetcher, since="2025-06-01", before="2026-02-01")
    # Crawled months-3 -> year-2026 -> year-2025 -> year-2025 p2 (and skipped year-2024!),
    # recovered undated card's date from details page!
    assert t.visited_urls == [u_hist, u_y2026, u_y2025, u_y2025_p2, U_DIGITAL_LIST, u_det, u_tx]
    assert [r.id for r in recs if r.kind == "order"] == ["111-0000001-0000001"]

    # Ascending dates on page 1 must NOT early-stop before page 2!
    asc_p1 = _fixture_html("order_history_multi.html").replace(
        "</main>",
        '<a rel="next" href="/your-orders/orders?startIndex=10">Next</a></main>',
    )
    asc_p2 = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <article class="order-card"><div class="order-header">
        <span class="order-date">Order Placed: February 8, 2026</span>
        <span class="order-total">Total: $14.99</span>
        <span class="order-id">Order # D01-0000005-0000004</span>
      </div><a href="/gp/your-account/order-details?orderID=D01-0000005-0000004">Order details</a></article>
    </main></body></html>"""
    u_p2 = "https://www.amazon.com/your-orders/orders?startIndex=10"
    u_dig = "https://www.amazon.com/gp/your-account/order-details?orderID=D01-0000005-0000004"
    t_asc = MockBrowserTransport(
        {
            u_hist: FetchedPage(url=u_hist, html=asc_p1, observed_at=OBS_T1),
            u_p2: FetchedPage(url=u_p2, html=asc_p2, observed_at=OBS_T1),
            u_dig: FetchedPage(url=u_dig, html=_fixture_html("order_details_digital.html"), observed_at=OBS_T1),
            u_tx: FetchedPage(
                url=u_tx,
                html='<!DOCTYPE html><html lang="en"><head><title>Your Payments - Transactions</title></head><body><main class="transactions-container"><h1>Related Transactions</h1><p>0 transactions</p></main></body></html>',
                observed_at=OBS_T1,
            ),
        }
    )
    with _fast_fetcher(t_asc) as fetcher:
        asc_recs = list_snapshots(fetcher, since="2026-01-19", before="2026-03-01")
    assert u_p2 in t_asc.visited_urls
    assert [r.id for r in asc_recs if r.kind == "order"] == ["D01-0000005-0000004"]


def test_r1_view_and_order_mismatch_and_popover_invoice_and_scoped_tx_preference() -> None:
    u_det = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001"
    u_inv = "https://www.amazon.com/gp/css/summary/print.html?orderID=111-0000001-0000001"
    u_tx_scoped = "https://www.amazon.com/cpe/yourpayments/transactions?orderId=111-0000001-0000001"

    # 1. Invoice inside `.a-popover-preload` IS discovered, and order-scoped tx link beats earlier generic link!
    det_popover = _fixture_html("order_details_standard.html").replace(
        "</main>",
        """
        <div class="a-popover-preload" id="a-popover-invoice">
          <a href="/gp/css/summary/print.html?orderID=111-0000001-0000001">Printable Order Summary</a>
        </div>
        <a href="/cpe/yourpayments/transactions">Your payments</a>
        <a href="/cpe/yourpayments/transactions?orderId=111-0000001-0000001">Related transactions</a>
        </main>
        """,
    )
    t_ok = MockBrowserTransport(
        {
            u_det: FetchedPage(url=u_det, html=det_popover, observed_at=OBS_T1),
            u_inv: FetchedPage(url=u_inv, html=_fixture_html("printable_invoice_standard.html"), observed_at=OBS_T1),
            u_tx_scoped: FetchedPage(
                url=u_tx_scoped,
                html=_fixture_html("related_transactions_multi_group.html"),
                observed_at=OBS_T1,
            ),
        }
    )
    with _fast_fetcher(t_ok) as fetcher:
        recs = get_order_snapshots(fetcher, "111-0000001-0000001")
    assert t_ok.visited_urls == [u_det, u_inv, u_tx_scoped]
    assert [r.kind for r in recs] == ["order", "charge"]

    # 2. Details returning a DIFFERENT order fails closed with order_mismatch!
    t_wrong_ord = MockBrowserTransport(
        {
            u_det: FetchedPage(url=u_det, html=_fixture_html("order_details_digital.html"), observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t_wrong_ord) as fetcher:
        with pytest.raises(BrowserFetchError) as mismatch_exc:
            fetcher.fetch_order_pages("111-0000001-0000001")
    assert mismatch_exc.value.code == "order_mismatch"

    # 3. Transactions redirecting to order history fails closed with unexpected_redirect!
    t_bad_redir = MockBrowserTransport(
        {
            u_det: FetchedPage(url=u_det, html=_fixture_html("order_details_standard.html"), observed_at=OBS_T1),
            "https://www.amazon.com/cpe/yourpayments/transactions": FetchedPage(
                url="https://www.amazon.com/your-orders/orders",
                html=_fixture_html("order_history_multi.html"),
                observed_at=OBS_T1,
            ),
        }
    )
    with _fast_fetcher(t_bad_redir) as fetcher:
        with pytest.raises(BrowserFetchError) as redir_exc:
            fetcher.fetch_order_pages("111-0000001-0000001")
    assert redir_exc.value.code == "unexpected_redirect"


def test_r1_visibility_aware_guards_inline_mfa_dialog_and_broader_auth_paths() -> None:
    # 1. Hidden challenge help text does NOT false-positive on a legitimate order page
    html_hidden_help = _fixture_html("order_details_standard.html").replace(
        "</main>",
        '<div class="a-hidden">If you see Enter the characters you see below, refresh your browser.</div></main>',
    )
    check_fetched_page(
        FetchedPage(
            url="https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001",
            html=html_hidden_help,
            observed_at=OBS_T1,
        ),
        marketplace="www.amazon.com",
    )

    # 2. Visible inline two-step verification dialog on an order page DOES fail closed
    html_inline_mfa = _fixture_html("order_details_standard.html").replace(
        "</main>",
        '<div role="dialog"><h2>Two-Step Verification</h2><p>Enter your verification code</p><input type="text"><button>Continue</button></div></main>',
    )
    with pytest.raises(BrowserFetchError) as mfa_exc:
        check_fetched_page(
            FetchedPage(
                url="https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001",
                html=html_inline_mfa,
                observed_at=OBS_T1,
            ),
            marketplace="www.amazon.com",
        )
    assert mfa_exc.value.code == "auth_required"

    # 3. Broader /ap/* and /ax/* paths fail closed
    for auth_url in (
        "https://www.amazon.com/ap/accountfixup/step",
        "https://www.amazon.com/ax/account/verify",
    ):
        with pytest.raises(BrowserFetchError) as path_exc:
            check_fetched_page(
                FetchedPage(url=auth_url, html="<html><body>Step</body></html>", observed_at=OBS_T1),
                marketplace="www.amazon.com",
            )
        assert path_exc.value.code == "auth_required"


def test_r1_cdp_cleanup_verification_reconnect_after_desync_crash_and_stale_blank() -> None:
    u_ok = "https://www.amazon.com/gp/your-account/order-details?orderID=D01-0000005-0000004"

    # 1. Target.closeTarget returning success=False fails closed with tab_cleanup_failed!
    with FakeLoopbackCdpServer(
        {u_ok: (u_ok, _fixture_html("order_details_digital.html"))},
        close_target_returns_false=True,
    ) as srv_bad_close:
        with CdpBrowserTransport(srv_bad_close.cdp_url) as t:
            with pytest.raises(BrowserFetchError) as close_exc:
                t.fetch_url(u_ok)
        assert close_exc.value.code == "tab_cleanup_failed"
        assert srv_bad_close.server_errors == []

    # 2. Protocol error mid-eval closes WS, then best-effort reconnect STILL closes the ephemeral tab!
    with FakeLoopbackCdpServer(
        {u_ok: (u_ok, _fixture_html("order_details_digital.html"))},
        corrupt_eval_frame_urls={u_ok},
    ) as srv_desync:
        with CdpBrowserTransport(srv_desync.cdp_url) as t:
            with pytest.raises(BrowserFetchError) as proto_exc:
                t.fetch_url(u_ok)
        assert proto_exc.value.code == "cdp_protocol_error"
        assert len(srv_desync.created_targets) == 1
        assert srv_desync.closed_targets == srv_desync.created_targets
        assert srv_desync.server_errors == []

    # 3. Inspector.targetCrashed fails fast with target_crashed and closes tab
    with FakeLoopbackCdpServer({}, crash_urls={u_ok}) as srv_crash:
        with CdpBrowserTransport(srv_crash.cdp_url) as t:
            with pytest.raises(BrowserFetchError) as crash_exc:
                t.fetch_url(u_ok)
        assert crash_exc.value.code == "target_crashed"
        assert srv_crash.closed_targets == srv_crash.created_targets
        assert srv_crash.server_errors == []

    # 4. Stale about:blank load event followed by real load event succeeds cleanly
    with FakeLoopbackCdpServer(
        {u_ok: (u_ok, _fixture_html("order_details_digital.html"))},
        stale_about_blank_urls={u_ok},
    ) as srv_stale:
        with CdpBrowserTransport(srv_stale.cdp_url) as t:
            page = t.fetch_url(u_ok)
        assert page.url == u_ok
        assert srv_stale.closed_targets == srv_stale.created_targets
        assert srv_stale.server_errors == []


# ---------------------------------------------------------------------------
# 6. Round 2 Cross-Model Review Regression Tests
# ---------------------------------------------------------------------------


def test_r2_split_twin_debits_preserved_across_paginated_transactions() -> None:
    """GPT H1: identical twin debits on consecutive paginated tx pages must NOT collapse into one."""
    u_det = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000004-0000004"
    u_tx1 = "https://www.amazon.com/cpe/yourpayments/transactions"
    u_tx2 = "https://www.amazon.com/cpe/yourpayments/transactions?page=2"

    tx_p1 = """<!DOCTYPE html><html lang="en"><head><title>Your Payments - Transactions</title></head><body>
    <main class="transactions-container"><h1>Related Transactions</h1>
      <section data-status="completed"><table class="transactions"><tbody>
        <tr class="transaction-row">
          <td class="tx-date">February 2, 2026</td>
          <td class="tx-tender">Mastercard ending in 3333</td>
          <td class="tx-orders">Order #111-0000004-0000004</td>
          <td class="tx-amount">-$10.00</td>
        </tr>
      </tbody></table></section>
      <a rel="next" href="/cpe/yourpayments/transactions?page=2">Next page</a>
    </main></body></html>"""

    tx_p2 = """<!DOCTYPE html><html lang="en"><head><title>Your Payments - Transactions</title></head><body>
    <main class="transactions-container"><h1>Related Transactions</h1>
      <section data-status="completed"><table class="transactions"><tbody>
        <tr class="transaction-row">
          <td class="tx-date">February 2, 2026</td>
          <td class="tx-tender">Mastercard ending in 3333</td>
          <td class="tx-orders">Order #111-0000004-0000004</td>
          <td class="tx-amount">-$10.00</td>
        </tr>
      </tbody></table></section>
      <section data-status="pending"><table class="transactions"><tbody>
        <tr class="transaction-row">
          <td class="tx-date">February 14, 2026</td>
          <td class="tx-tender">Mastercard ending in 3333</td>
          <td class="tx-orders">Order #111-0000004-0000004</td>
          <td class="tx-amount">+$10.00</td>
        </tr>
      </tbody></table></section>
    </main></body></html>"""

    t = MockBrowserTransport(
        {
            u_det: FetchedPage(url=u_det, html=_fixture_html("order_details_twin_debits.html"), observed_at=OBS_T1),
            u_tx1: FetchedPage(url=u_tx1, html=tx_p1, observed_at=OBS_T1),
            u_tx2: FetchedPage(url=u_tx2, html=tx_p2, observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t) as fetcher:
        recs = get_order_snapshots(fetcher, "111-0000004-0000004")

    charges = [r for r in recs if r.kind == "charge"]
    refunds = [r for r in recs if r.kind == "refund"]
    assert len(charges) == 2
    assert charges[0].id != charges[1].id
    assert len(refunds) == 1


def test_r2_continuation_controls_amazon_payment_widget_and_hidden_carousel_exclusions() -> None:
    """GPT H2 + Claude M1 + GPT L1 + Claude L1."""
    u_hist = "https://www.amazon.com/your-orders/orders"
    u_hist_p2 = "https://www.amazon.com/your-orders/orders?page=2"
    u_det = "https://www.amazon.com/gp/your-account/order-details?orderID=D01-0000005-0000004"
    u_tx = "https://www.amazon.com/cpe/yourpayments/transactions"
    empty_tx = '<!DOCTYPE html><html lang="en"><head><title>Your Payments - Transactions</title></head><body><main class="transactions-container"><h1>Related Transactions</h1><p>0 transactions</p></main></body></html>'

    # 1. Standalone `<a href="?page=2">Next page</a>` IS followed cleanly!
    hist_standalone_p1 = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history"><p>0 orders</p>
      <a href="?page=2">Next page</a>
    </main></body></html>"""
    hist_p2 = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <article class="order-card"><div class="order-header">
        <span class="order-date">Order Placed: February 8, 2026</span>
        <span class="order-total">Total: $14.99</span>
        <span class="order-id">Order # D01-0000005-0000004</span>
      </div><a href="/gp/your-account/order-details?orderID=D01-0000005-0000004">Order details</a></article>
      <button class="a-hidden">Next</button>
      <div class="a-carousel-container"><button>Next</button></div>
    </main></body></html>"""

    t_ok = MockBrowserTransport(
        {
            u_hist: FetchedPage(url=u_hist, html=hist_standalone_p1, observed_at=OBS_T1),
            u_hist_p2: FetchedPage(url=u_hist_p2, html=hist_p2, observed_at=OBS_T1),
            u_det: FetchedPage(url=u_det, html=_fixture_html("order_details_digital.html"), observed_at=OBS_T1),
            u_tx: FetchedPage(url=u_tx, html=empty_tx, observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t_ok) as fetcher:
        recs = list_snapshots(fetcher)
    # Followed ?page=2 AND ignored hidden/carousel Next buttons on final page!
    assert t_ok.visited_urls == [u_hist, u_hist_p2, U_DIGITAL_LIST, u_det, u_tx]
    assert [r.id for r in recs if r.kind == "order"] == ["D01-0000005-0000004"]

    # 2. Active unsupported continuation controls MUST fail closed with unsupported_pagination
    unsupported_snippets = [
        '<div class="a-pagination"><ul><li class="a-last"><a href="#">Next</a></li></ul></div>',
        '<button type="button">Load more</button>',
        '<a rel="next" href="/unsupported/orders?page=2">Next</a>',
        '<span class="a-button"><span class="a-button-inner"><input name="ppw-widgetEvent:DefaultNextPageNavigationEvent" type="submit"><span class="a-button-text">Next Page</span></span></span>',
    ]
    for snippet in unsupported_snippets:
        html_unsup = f"""<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
        <main id="ordersContainer" class="order-history"><p>0 orders</p>{snippet}</main></body></html>"""
        t_bad = MockBrowserTransport({u_hist: FetchedPage(url=u_hist, html=html_unsup, observed_at=OBS_T1)})
        with _fast_fetcher(t_bad) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_list_pages()
        assert exc_info.value.code == "unsupported_pagination", f"snippet={snippet!r}"


def test_r2_time_filter_fail_closed_redirect_verification_and_budget_efficiency() -> None:
    """GPT M1 + Claude M2 + Claude L2."""
    u_hist = "https://www.amazon.com/your-orders/orders"
    u_y2025 = "https://www.amazon.com/your-orders/orders?timeFilter=year-2025"

    # 1. year-2025 redirecting back to months-3 fails closed with incomplete_history_window
    hist_months3_with_next = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <select name="timeFilter">
        <option value="months-3" selected>past 3 months</option>
        <option value="year-2025">2025</option>
      </select>
      <p>0 orders</p>
      <a rel="next" href="/your-orders/orders?startIndex=10">Next</a>
    </main></body></html>"""
    t_redir = MockBrowserTransport(
        {
            u_hist: FetchedPage(url=u_hist, html=hist_months3_with_next, observed_at=OBS_T1),
            # Redirects back to default rolling URL!
            u_y2025: FetchedPage(url=u_hist, html=hist_months3_with_next, observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t_redir) as fetcher:
        with pytest.raises(BrowserFetchError) as exc_info:
            fetcher.fetch_list_pages(since=_dt.date(2025, 1, 1), before=_dt.date(2026, 1, 1))
    assert exc_info.value.code == "incomplete_history_window"
    # Also confirms rolling page 2 (?startIndex=10) was NOT wasted before expanding!
    assert "https://www.amazon.com/your-orders/orders?startIndex=10" not in t_redir.visited_urls

    # 2. Placeholder empty first option, unrecognized selected option, and rolling text without <select> all fail closed!
    bad_tf_pages = [
        """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
        <main id="ordersContainer" class="order-history">
          <select name="timeFilter"><option value="">Choose</option><option value="year-2025">2025</option></select>
          <p>0 orders</p>
        </main></body></html>""",
        """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
        <main id="ordersContainer" class="order-history">
          <select name="timeFilter"><option value="archived" selected>Archived</option></select>
          <p>0 orders</p>
        </main></body></html>""",
        """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
        <main id="ordersContainer" class="order-history">
          <p>0 orders placed in past 3 months</p>
        </main></body></html>""",
    ]
    for bad_html in bad_tf_pages:
        t_tf = MockBrowserTransport({u_hist: FetchedPage(url=u_hist, html=bad_html, observed_at=OBS_T1)})
        with _fast_fetcher(t_tf) as fetcher:
            with pytest.raises(BrowserFetchError) as tf_exc:
                fetcher.fetch_list_pages(since=_dt.date(2020, 1, 1))
        assert tf_exc.value.code == "incomplete_history_window"


def test_r2_singleton_early_stop_scoped_tx_mismatch_and_invoice_dated_fetch_pages() -> None:
    """GPT M2 + GPT M3 + GPT M4."""
    u_hist = "https://www.amazon.com/your-orders/orders"
    u_hist_p2 = "https://www.amazon.com/your-orders/orders?startIndex=10"
    u_dig = "https://www.amazon.com/gp/your-account/order-details?orderID=D01-0000005-0000004"
    u_tx = "https://www.amazon.com/cpe/yourpayments/transactions"
    empty_tx = '<!DOCTYPE html><html lang="en"><head><title>Your Payments - Transactions</title></head><body><main class="transactions-container"><h1>Related Transactions</h1><p>0 transactions</p></main></body></html>'

    # 1. GPT M2: Singleton page 1 (Jan 10) must NOT early-stop before page 2 (Feb 8) under since=2026-02-01!
    p1_single = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <article class="order-card"><div class="order-header">
        <span class="order-date">Order Placed: January 10, 2026</span>
        <span class="order-total">Total: $43.20</span>
        <span class="order-id">Order # 111-0000001-0000001</span>
      </div></article>
      <a rel="next" href="/your-orders/orders?startIndex=10">Next</a>
    </main></body></html>"""
    p2_feb = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <article class="order-card"><div class="order-header">
        <span class="order-date">Order Placed: February 8, 2026</span>
        <span class="order-total">Total: $14.99</span>
        <span class="order-id">Order # D01-0000005-0000004</span>
      </div><a href="/gp/your-account/order-details?orderID=D01-0000005-0000004">Order details</a></article>
    </main></body></html>"""
    t_sing = MockBrowserTransport(
        {
            u_hist: FetchedPage(url=u_hist, html=p1_single, observed_at=OBS_T1),
            u_hist_p2: FetchedPage(url=u_hist_p2, html=p2_feb, observed_at=OBS_T1),
            u_dig: FetchedPage(url=u_dig, html=_fixture_html("order_details_digital.html"), observed_at=OBS_T1),
            u_tx: FetchedPage(url=u_tx, html=empty_tx, observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t_sing) as fetcher:
        recs = list_snapshots(fetcher, since="2026-02-01", before="2026-03-01")
    assert u_hist_p2 in t_sing.visited_urls
    assert [r.id for r in recs if r.kind == "order"] == ["D01-0000005-0000004"]

    # 2. GPT M3: Order-scoped transaction link returning a different order's tx URL/scope fails closed!
    u_det_a = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001"
    u_tx_a = "https://www.amazon.com/cpe/yourpayments/transactions?orderId=111-0000001-0000001"
    u_tx_b = "https://www.amazon.com/cpe/yourpayments/transactions?orderId=111-0000002-0000002"
    det_with_scoped_tx = _fixture_html("order_details_standard.html").replace(
        "</main>",
        '<a href="/cpe/yourpayments/transactions?orderId=111-0000001-0000001">TX</a></main>',
    )
    t_tx_mismatch = MockBrowserTransport(
        {
            u_det_a: FetchedPage(url=u_det_a, html=det_with_scoped_tx, observed_at=OBS_T1),
            u_tx_a: FetchedPage(
                url=u_tx_b,
                html=_fixture_html("related_transactions_multi_group.html"),
                observed_at=OBS_T1,
            ),
        }
    )
    with _fast_fetcher(t_tx_mismatch) as fetcher:
        with pytest.raises(BrowserFetchError) as tx_mm_exc:
            fetcher.fetch_order_pages("111-0000001-0000001")
    assert tx_mm_exc.value.code == "order_mismatch"

    # 3. GPT M4: fetch_pages(order_ids=..., since=..., before=...) uses linked invoice placement date!
    u_inv_a = "https://www.amazon.com/gp/css/summary/print.html?orderID=111-0000001-0000001"
    det_no_date = (
        _fixture_html("order_details_standard.html")
        .replace('<span class="order-date">Ordered on January 10, 2026</span>', "")
        .replace(
            "</main>",
            '<a href="/gp/css/summary/print.html?orderID=111-0000001-0000001">Print invoice</a></main>',
        )
    )
    t_inv_date = MockBrowserTransport(
        {
            u_det_a: FetchedPage(url=u_det_a, html=det_no_date, observed_at=OBS_T1),
            u_inv_a: FetchedPage(url=u_inv_a, html=_fixture_html("printable_invoice_standard.html"), observed_at=OBS_T1),
            u_tx: FetchedPage(url=u_tx, html=_fixture_html("related_transactions_multi_group.html"), observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t_inv_date) as fetcher:
        docs = fetcher.fetch_pages(
            order_ids=["111-0000001-0000001"],
            since=_dt.date(2026, 1, 1),
            before=_dt.date(2026, 2, 1),
        )
    assert len(docs) == 3


def test_r2_cdp_version_overall_deadline_and_malformed_close_acknowledgements() -> None:
    """GPT M5 + GPT M6."""
    u_ok = "https://www.amazon.com/gp/your-account/order-details?orderID=D01-0000005-0000004"

    # 1. GPT M5: Slow-dripping /json/version fails promptly within overall connect_timeout_seconds!
    with FakeLoopbackCdpServer({}, slow_version_chunk_delay=0.08) as srv_slow:
        with CdpBrowserTransport(srv_slow.cdp_url, connect_timeout_seconds=0.15) as t:
            with pytest.raises(BrowserFetchError) as slow_exc:
                t.fetch_url(u_ok)
        assert slow_exc.value.code == "browser_timeout"

    # 2. GPT M6: Target.closeTarget returning null or {} (missing success: true) fails closed!
    for bad_result, expected_code in (
        (None, "cdp_protocol_error"),
        ({}, "tab_cleanup_failed"),
    ):
        with FakeLoopbackCdpServer(
            {u_ok: (u_ok, _fixture_html("order_details_digital.html"))},
            close_target_raw_result=bad_result,
        ) as srv_bad_ack:
            with CdpBrowserTransport(srv_bad_ack.cdp_url) as t:
                with pytest.raises(BrowserFetchError) as ack_exc:
                    t.fetch_url(u_ok)
            assert ack_exc.value.code == expected_code
            assert srv_bad_ack.server_errors == []


# ---------------------------------------------------------------------------
# 7. Round 3 Cross-Model Review Polish Regression Tests
# ---------------------------------------------------------------------------


def test_r3_year_subpage_redirect_text_30d_aria_next_standalone_btn_dup_oid_and_partial_send() -> None:
    """Verify all 5 Round 3 findings (GPT + Claude partial-write timeout)."""
    u_hist = "https://www.amazon.com/your-orders/orders"
    u_y2025 = "https://www.amazon.com/your-orders/orders?timeFilter=year-2025"
    u_y2025_p2 = "https://www.amazon.com/your-orders/orders?timeFilter=year-2025&startIndex=10"

    # 1. Subsequent page of expanded year stream redirecting to rolling view fails closed
    hist_m3 = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <select name="timeFilter"><option value="months-3" selected>past 3 months</option><option value="year-2025">2025</option></select>
      <p>0 orders</p>
    </main></body></html>"""
    hist_2025_p1 = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <select name="timeFilter"><option value="months-3">past 3 months</option><option value="year-2025" selected>2025</option></select>
      <p>0 orders</p>
      <a rel="next" href="/your-orders/orders?timeFilter=year-2025&amp;startIndex=10">Next</a>
    </main></body></html>"""
    t_sub = MockBrowserTransport(
        {
            u_hist: FetchedPage(url=u_hist, html=hist_m3, observed_at=OBS_T1),
            u_y2025: FetchedPage(url=u_y2025, html=hist_2025_p1, observed_at=OBS_T1),
            u_y2025_p2: FetchedPage(url=u_hist, html=hist_m3, observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t_sub) as fetcher:
        with pytest.raises(BrowserFetchError) as sub_exc:
            fetcher.fetch_list_pages(since=_dt.date(2025, 1, 1), before=_dt.date(2026, 1, 1))
    assert sub_exc.value.code == "incomplete_history_window"

    # 2. Text-only "last 30 days" window rejects a 59-day query (OBS_T1 is 2026-03-15 -> 59 days earlier is 2026-01-15)
    hist_30d = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history"><p>0 orders placed in last 30 days</p></main></body></html>"""
    t_30d = MockBrowserTransport({u_hist: FetchedPage(url=u_hist, html=hist_30d, observed_at=OBS_T1)})
    with _fast_fetcher(t_30d) as fetcher:
        with pytest.raises(BrowserFetchError) as d30_exc:
            fetcher.fetch_list_pages(since=_dt.date(2026, 1, 15))
    assert d30_exc.value.code == "incomplete_history_window"

    # 3. Icon-only `<a aria-label="Next page" href="?page=2">→</a>` IS followed; standalone `<button>Next</button>` fails closed
    u_p2 = "https://www.amazon.com/your-orders/orders?page=2"
    hist_aria = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history"><p>0 orders</p>
      <nav aria-label="pagination"><a aria-label="Next page" href="?page=2">→</a></nav>
    </main></body></html>"""
    hist_done = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history"><p>0 orders</p></main></body></html>"""
    t_aria = MockBrowserTransport(
        {
            u_hist: FetchedPage(url=u_hist, html=hist_aria, observed_at=OBS_T1),
            u_p2: FetchedPage(url=u_p2, html=hist_done, observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(t_aria) as fetcher:
        fetcher.fetch_list_pages()
    assert t_aria.visited_urls == [u_hist, u_p2, U_DIGITAL_LIST]

    hist_btn_next = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history"><p>0 orders</p><button>Next</button></main></body></html>"""
    t_btn = MockBrowserTransport({u_hist: FetchedPage(url=u_hist, html=hist_btn_next, observed_at=OBS_T1)})
    with _fast_fetcher(t_btn) as fetcher:
        with pytest.raises(BrowserFetchError) as btn_exc:
            fetcher.fetch_list_pages()
    assert btn_exc.value.code == "unsupported_pagination"

    # 4. Conflicting duplicate orderId query params on final tx URL fail closed
    u_det = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001"
    u_tx_scoped = "https://www.amazon.com/cpe/yourpayments/transactions?orderId=111-0000001-0000001"
    det_scoped = _fixture_html("order_details_standard.html").replace(
        "</main>",
        '<a href="/cpe/yourpayments/transactions?orderId=111-0000001-0000001">TX</a></main>',
    )
    t_dup_oid = MockBrowserTransport(
        {
            u_det: FetchedPage(url=u_det, html=det_scoped, observed_at=OBS_T1),
            u_tx_scoped: FetchedPage(
                url="https://www.amazon.com/cpe/yourpayments/transactions?orderId=111-0000001-0000001&orderId=111-0000002-0000002",
                html=_fixture_html("related_transactions_multi_group.html"),
                observed_at=OBS_T1,
            ),
        }
    )
    with _fast_fetcher(t_dup_oid) as fetcher:
        with pytest.raises(BrowserFetchError) as dup_exc:
            fetcher.fetch_order_pages("111-0000001-0000001")
    assert dup_exc.value.code == "order_mismatch"

    # 5. Deadline expiring between partial WebSocket writes closes socket cleanly
    import time
    from amazon_orders.fetch.cdp import _LoopbackWebSocket

    class _PartialWriteSocket:
        def __init__(self) -> None:
            self.closed = False
            self.calls = 0

        def settimeout(self, _t: float) -> None:
            return None

        def send(self, _data: memoryview) -> int:
            self.calls += 1
            time.sleep(0.05)
            return 1

        def close(self) -> None:
            self.closed = True

    ws = object.__new__(_LoopbackWebSocket)
    ws._sock = _PartialWriteSocket()  # type: ignore[assignment]
    ws._buf = bytearray()
    ws._closed = False
    ws._in_frame = False
    with pytest.raises(BrowserFetchError) as send_exc:
        ws._send_all(b"abcdef", deadline=time.monotonic() + 0.03)
    assert send_exc.value.code == "browser_timeout"
    assert ws.closed is True
    assert ws._sock.closed is True  # type: ignore[attr-defined]


def test_cdp_hydration_wait_and_2026_max_pages_defaults() -> None:
    from amazon_orders.fetch.cdp import _needs_hydration_wait

    assert DEFAULT_MAX_PAGES == 60
    assert MAX_PAGES_CEILING == 200
    assert MIN_PAGE_DELAY_SECONDS == 5.0
    assert DEFAULT_PAGE_DELAY_SECONDS == 5.0

    # Unhydrated Amazon client-side widgets trigger wait; hydrated widgets and normal pages do not.
    # Scripts, footers, promo links, and partial rows without amounts MUST NOT suppress waiting!
    assert _needs_hydration_wait('<div class="order-card"><div class="csd-encrypted-sensitive">   </div></div>') is True
    assert _needs_hydration_wait('<div class="order-card"><div class="csd-encrypted-sensitive"><span>Order #111-0000001-0000001</span></div></div>') is False
    assert _needs_hydration_wait('<script>var x="111-0000001-0000001";</script><div id="cpefront-mpo-widget"><a href="/promo"><span>Bonus</span><span>+$5.00</span></a></div>') is True
    assert _needs_hydration_wait('<div id="cpefront-mpo-widget"><a role="link"><div>Order # 111-0000001-0000001</div><div>Loading...</div></a></div>') is True
    assert _needs_hydration_wait('<div id="cpefront-mpo-widget"><a role="link"><div>Order # 111-0000001-0000001</div><div>-$9.77</div></a></div>') is False
    assert _needs_hydration_wait('<div id="cpefront-mpo-widget"><div>No transactions found</div></div>') is False
    assert _needs_hydration_wait('<div id="orderDetails"><h5>Payment method</h5><!--$--><div><div id="upx-nextjs-scripts"></div></div></div><footer>Amazon Visa</footer>') is True
    assert _needs_hydration_wait('<div id="orderDetails"><h5>Payment method</h5><!--$--><div><div id="upx-nextjs-scripts"></div><span hidden>Prime Visa ending in 4242</span></div></div>') is True
    assert _needs_hydration_wait('<div id="cpefront-mpo-widget"><a hidden><div>Order # 111-0000001-0000001</div><div>-$9.77</div></a></div>') is True
    assert _needs_hydration_wait('<div id="cpefront-mpo-widget"><a><div>Order # 111-0000001-0000001</div><div>-$9.77</div></a><a><div>Order # 111-0000002-0000002</div><div>Loading...</div></a></div>') is True
    assert _needs_hydration_wait('<div id="cpefront-mpo-widget"><a href="/promo"><span>Dec 18, 2026</span><span>Prime Visa</span><span>+$50.00</span></a></div>') is True
    assert _needs_hydration_wait('<div id="cpefront-mpo-widget"><a><div>Order # 111-0000001-0000001</div><div>-$9.77</div></a><a href="/gp/your-account/order-details?orderID=111-0000002-0000002"><div>Loading...</div></a></div>') is True
    assert _needs_hydration_wait('<div id="cpefront-mpo-widget"><a><div>Order # 111-0000001-0000001</div><div>-$25.00<span></span></div></a></div>') is False
    assert _needs_hydration_wait('<div id="orderDetails"><h5>Payment method</h5><div><div id="upx-nextjs-scripts"></div><span>Prime Visa ending in 4242</span></div></div>') is False
    assert _needs_hydration_wait(_fixture_html("order_details_standard.html")) is False

    # Verify CdpBrowserTransport.fetch_url retries _extract_dom until widget hydrates
    transport = CdpBrowserTransport("http://127.0.0.1:9222", navigation_timeout_seconds=5.0)
    extract_calls = 0

    class _DummyWs:
        closed = False

        def close(self) -> None:
            self.closed = True

    dummy_ws = _DummyWs()
    transport._ws = dummy_ws  # type: ignore[assignment]

    def _fake_send(_ws: object, method: str, _params: object = None, **_kwargs: object) -> dict[str, object]:
        if method == "Target.createTarget":
            return {"targetId": "t-1"}
        if method == "Target.attachToTarget":
            return {"sessionId": "s-1"}
        if method == "Page.getFrameTree":
            return {"frameTree": {"frame": {"id": "f-1"}}}
        if method == "Target.closeTarget":
            return {"success": True}
        return {}

    def _fake_wait(*_args: object, **_kwargs: object) -> None:
        return None

    def _fake_extract(*_args: object, **_kwargs: object) -> tuple[str, str]:
        nonlocal extract_calls
        extract_calls += 1
        if extract_calls == 1:
            return (
                "https://www.amazon.com/cpe/yourpayments/transactions",
                '<div id="cpefront-mpo-widget"><span class="spinner"></span></div>',
            )
        return (
            "https://www.amazon.com/cpe/yourpayments/transactions",
            '<div id="cpefront-mpo-widget"><a role="link"><div>Order # 111-0000001-0000001</div><div>-$9.77</div></a></div>',
        )

    transport._send_command = _fake_send  # type: ignore[method-assign]
    transport._wait_for_load_event = _fake_wait  # type: ignore[method-assign]
    transport._extract_dom = _fake_extract  # type: ignore[method-assign]

    fetched = transport.fetch_url("https://www.amazon.com/cpe/yourpayments/transactions")
    assert extract_calls == 2
    assert "-$9.77" in fetched.html

    # GPT H5: Observed auth gate / off-marketplace redirect NEVER gets polled away during hydration!
    gate_calls = 0

    def _fake_gate_extract(*_args: object, **_kwargs: object) -> tuple[str, str]:
        nonlocal gate_calls
        gate_calls += 1
        if gate_calls == 1:
            return (
                "https://www.amazon.com/ap/signin?openid.assoc_handle=x",
                '<div id="cpefront-mpo-widget"><span class="spinner"></span></div>',
            )
        return (
            "https://www.amazon.com/cpe/yourpayments/transactions",
            '<div id="cpefront-mpo-widget"><a role="link"><div>Order # 111-0000001-0000001</div><div>-$9.77</div></a></div>',
        )

    transport._extract_dom = _fake_gate_extract  # type: ignore[method-assign]
    gate_page = transport.fetch_url("https://www.amazon.com/cpe/yourpayments/transactions")
    assert gate_calls == 1
    assert "/ap/signin" in gate_page.url

    # GPT M7: Pending detach event during extraction is detected and raises target_detached
    def _fake_detach_extract(
        _ws: object, *, session_id: str, deadline: float, event_sink: list[dict[str, object]]
    ) -> tuple[str, str]:
        del deadline
        event_sink.append({"method": "Target.detachedFromTarget", "params": {"sessionId": session_id}})
        return (
            "https://www.amazon.com/cpe/yourpayments/transactions",
            '<div id="cpefront-mpo-widget"><span class="spinner"></span></div>',
        )

    transport._extract_dom = _fake_detach_extract  # type: ignore[method-assign]
    with pytest.raises(BrowserFetchError) as detach_exc:
        transport.fetch_url("https://www.amazon.com/cpe/yourpayments/transactions")
    assert detach_exc.value.code == "target_detached"


# ---------------------------------------------------------------------------
# 8. Issue #27: Pacing, Shared Budget, Stop-on-Objection & Cooldown Tests
# ---------------------------------------------------------------------------


def test_paced_delay_between_page_loads_across_kinds_and_cached_pages_free(tmp_path: Path) -> None:
    u_hist = "https://www.amazon.com/your-orders/orders"
    u_det = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001"
    u_inv = "https://www.amazon.com/gp/css/summary/print.html?orderID=111-0000001-0000001"
    u_tx = "https://www.amazon.com/cpe/yourpayments/transactions"

    hist_one = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <article class="order-card"><div class="order-header">
        <span class="order-date">Order Placed: January 10, 2026</span>
        <span class="order-total">Total: $43.20</span>
        <span class="order-id">Order # 111-0000001-0000001</span>
      </div></article>
    </main></body></html>"""
    det_with_inv = _fixture_html("order_details_standard.html").replace(
        "</main>",
        '<a href="/gp/css/summary/print.html?orderID=111-0000001-0000001">Print invoice</a></main>',
    )

    clock = FakeClock()
    transport = MockBrowserTransport(
        {
            u_hist: FetchedPage(url=u_hist, html=hist_one, observed_at=OBS_T1),
            u_det: FetchedPage(url=u_det, html=det_with_inv, observed_at=OBS_T1),
            u_inv: FetchedPage(url=u_inv, html=_fixture_html("printable_invoice_standard.html"), observed_at=OBS_T1),
            u_tx: FetchedPage(url=u_tx, html=_fixture_html("related_transactions_multi_group.html"), observed_at=OBS_T1),
        },
        clock=clock,
        load_duration=1.25,
    )
    progress: list[tuple[int, int]] = []
    with BrowserPageFetcher(
        transport,
        cooldown_path=tmp_path / "cooldown.json",
        monotonic_clock=clock.monotonic,
        wall_clock=clock.wall,
        sleeper=clock.sleep,
        progress_callback=lambda loaded, limit: progress.append((loaded, limit)),
    ) as fetcher:
        docs = fetcher.fetch_list_pages()

    assert len(docs) == 5
    assert progress == [(1, 60), (2, 60), (3, 60), (4, 60), (5, 60)]
    # 5 page loads -> 4 inter-page waits, each exactly 5.0 seconds (no random jitter)
    assert clock.sleeps == [5.0, 5.0, 5.0, 5.0]
    # Strictly sequential: start of load i+1 is >= end of load i + 5.0
    for i in range(len(transport.load_spans) - 1):
        _url_a, _start_a, end_a = transport.load_spans[i]
        _url_b, start_b, _end_b = transport.load_spans[i + 1]
        assert start_b - end_a == pytest.approx(5.0)

    # Raised custom delay (12.5s) is deterministic and exact
    clock2 = FakeClock()
    transport2 = MockBrowserTransport(
        {
            u_det: FetchedPage(url=u_det, html=det_with_inv, observed_at=OBS_T1),
            u_inv: FetchedPage(url=u_inv, html=_fixture_html("printable_invoice_standard.html"), observed_at=OBS_T1),
            u_tx: FetchedPage(url=u_tx, html=_fixture_html("related_transactions_multi_group.html"), observed_at=OBS_T1),
        },
        clock=clock2,
        load_duration=0.4,
    )
    with BrowserPageFetcher(
        transport2,
        page_delay_seconds=12.5,
        cooldown_path=tmp_path / "cooldown2.json",
        monotonic_clock=clock2.monotonic,
        wall_clock=clock2.wall,
        sleeper=clock2.sleep,
    ) as fetcher2:
        fetcher2.fetch_order_pages("111-0000001-0000001")
    assert clock2.sleeps == [12.5, 12.5]

    # Cached page costs zero delay, zero budget, and zero progress callbacks
    clock3 = FakeClock()
    t_cache = MockBrowserTransport(
        {
            u_det: FetchedPage(url=u_det, html=_fixture_html("order_details_standard.html"), observed_at=OBS_T1),
        },
        clock=clock3,
    )
    progress3: list[tuple[int, int]] = []
    with BrowserPageFetcher(
        t_cache,
        max_pages=1,
        cooldown_path=tmp_path / "cooldown3.json",
        monotonic_clock=clock3.monotonic,
        wall_clock=clock3.wall,
        sleeper=clock3.sleep,
        progress_callback=lambda loaded, limit: progress3.append((loaded, limit)),
    ) as fetcher3:
        session = fetcher3._new_session()
        first = session.fetch(u_det, allowed_kinds=("order_details",), expected_order_id="111-0000001-0000001")
        second = session.fetch(u_det, allowed_kinds=("order_details",), expected_order_id="111-0000001-0000001")
        assert first is second
    assert t_cache.visited_urls == [u_det]
    assert clock3.sleeps == []
    assert progress3 == [(1, 1)]


def test_delay_and_budget_config_validation() -> None:
    t = MockBrowserTransport({})
    for bad_delay in (0, 4, 4.999, -5.0, float("nan"), float("inf"), 3600.1, True, "5"):
        with pytest.raises(BrowserFetchError) as exc_info:
            BrowserPageFetcher(t, page_delay_seconds=bad_delay)  # type: ignore[arg-type]
        assert exc_info.value.code == "invalid_config"

    for bad_max_pages in (0, -1, 201, 1000, True, "60"):
        with pytest.raises(BrowserFetchError) as exc_info:
            BrowserPageFetcher(t, max_pages=bad_max_pages)  # type: ignore[arg-type]
        assert exc_info.value.code == "invalid_config"


def test_shared_page_budget_covers_all_page_kinds_without_extra_sleep(tmp_path: Path) -> None:
    u_hist = "https://www.amazon.com/your-orders/orders"
    u_det = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001"
    u_inv = "https://www.amazon.com/gp/css/summary/print.html?orderID=111-0000001-0000001"
    u_tx = "https://www.amazon.com/cpe/yourpayments/transactions"

    hist_one = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <article class="order-card"><div class="order-header">
        <span class="order-date">Order Placed: January 10, 2026</span>
        <span class="order-total">Total: $43.20</span>
        <span class="order-id">Order # 111-0000001-0000001</span>
      </div></article>
    </main></body></html>"""
    det_with_inv = _fixture_html("order_details_standard.html").replace(
        "</main>",
        '<a href="/gp/css/summary/print.html?orderID=111-0000001-0000001">Print invoice</a></main>',
    )

    # Full list needs 5 pages (history + digital list + details + invoice + tx). With max_pages=4 it stops
    # before loading transactions, without wasting a 4th sleep!
    clock = FakeClock()
    transport = MockBrowserTransport(
        {
            u_hist: FetchedPage(url=u_hist, html=hist_one, observed_at=OBS_T1),
            u_det: FetchedPage(url=u_det, html=det_with_inv, observed_at=OBS_T1),
            u_inv: FetchedPage(url=u_inv, html=_fixture_html("printable_invoice_standard.html"), observed_at=OBS_T1),
            # u_tx intentionally omitted: must NOT be requested!
        },
        clock=clock,
    )
    with BrowserPageFetcher(
        transport,
        max_pages=4,
        cooldown_path=tmp_path / "cooldown.json",
        monotonic_clock=clock.monotonic,
        wall_clock=clock.wall,
        sleeper=clock.sleep,
    ) as fetcher:
        with pytest.raises(BrowserFetchError) as exc_info:
            fetcher.fetch_list_pages()
    assert exc_info.value.code == "page_limit_exceeded"
    assert "--since" in exc_info.value.message
    assert "--before" in exc_info.value.message
    assert transport.visited_urls == [u_hist, U_DIGITAL_LIST, u_det, u_inv]
    assert clock.sleeps == [5.0, 5.0, 5.0]
    assert not (tmp_path / "cooldown.json").exists()

    # Subprocess CLI reaching --max-pages 1 exits 1 with empty stdout and date-range advice
    with FakeLoopbackCdpServer({u_hist: (u_hist, hist_one)}) as server:
        proc = subprocess.run(
            _cli_cmd() + ["list", "--cdp-url", server.cdp_url, "--max-pages", "1"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_clean_env({"XDG_STATE_HOME": str(tmp_path / "cli_budget_state")}),
            check=False,
        )
        assert proc.returncode == 1
        assert proc.stdout == b""
        err = proc.stderr.decode("utf-8")
        assert "fetched page 1/1\n" in err
        assert "error [page_limit_exceeded]:" in err
        assert "--since" in err
        assert len(server.created_targets) == 1
        assert server.closed_targets == server.created_targets


@pytest.mark.parametrize(
    ("status_code", "html", "expected_code"),
    [
        (429, "<html><body>Too Many Requests</body></html>", "http_429"),
        (429, "", "http_429"),
        (503, "<html><body>Service Unavailable</body></html>", "http_503"),
        (503, "", "http_503"),
        (
            200,
            '<html><head><title>Human Verification</title></head><body><p>Solve this puzzle to protect your account</p></body></html>',
            "captcha_detected",
        ),
        (
            200,
            '<html><body><div id="captcha-container"><button id="amzn-captcha-verify-button">Verify</button></div></body></html>',
            "captcha_detected",
        ),
        (
            200,
            "<html><body><p>Let's confirm you are human</p></body></html>",
            "captcha_detected",
        ),
    ],
)
def test_stop_on_objection_no_further_loads_and_cooldown_written(
    tmp_path: Path,
    status_code: int,
    html: str,
    expected_code: str,
) -> None:
    u_hist = "https://www.amazon.com/your-orders/orders"
    u_det = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001"
    u_det2 = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000099-0000099"

    hist_two = _fixture_html("order_history_multi.html")
    cd_path = tmp_path / "amazon-orders" / "cooldown.json"
    clock = FakeClock(start_wall=_dt.datetime(2026, 3, 15, 12, 0, 0, tzinfo=_dt.timezone.utc))

    # Both lists succeed, page 3 (order 1 details) returns objection -> order 2 NEVER loaded!
    transport = MockBrowserTransport(
        {
            u_hist: FetchedPage(url=u_hist, html=hist_two, observed_at=OBS_T1, http_status=200),
            u_det: FetchedPage(url=u_det, html=html, observed_at=OBS_T1, http_status=status_code),
            # u_det2 intentionally absent: must NEVER be fetched after objection!
        },
        clock=clock,
    )
    with BrowserPageFetcher(
        transport,
        cooldown_path=cd_path,
        monotonic_clock=clock.monotonic,
        wall_clock=clock.wall,
        sleeper=clock.sleep,
    ) as fetcher:
        with pytest.raises(BrowserFetchError) as exc_info:
            fetcher.fetch_list_pages()

    assert exc_info.value.code == expected_code
    assert "2026-03-16T12:00:10Z" in exc_info.value.message
    assert transport.visited_urls == [u_hist, U_DIGITAL_LIST, u_det]
    assert u_det2 not in transport.visited_urls

    # Cooldown file exists with owner-only 0600 permissions and ONLY expires_at + reason
    assert cd_path.is_file()
    mode = stat.S_IMODE(os.lstat(cd_path).st_mode)
    assert mode == 0o600
    raw_text = cd_path.read_text(encoding="utf-8")
    payload = json.loads(raw_text)
    assert set(payload.keys()) == {"expires_at", "reason"}
    assert payload == {"expires_at": "2026-03-16T12:00:10Z", "reason": expected_code}
    # Never stores order IDs, URLs, or page HTML
    assert "111-0000001-0000001" not in raw_text
    assert "amazon.com" not in raw_text

    # Before expiry: browser fetcher refuses to start BEFORE touching transport!
    refuse_transport = MockBrowserTransport({})
    with BrowserPageFetcher(
        refuse_transport,
        cooldown_path=cd_path,
        monotonic_clock=clock.monotonic,
        wall_clock=clock.wall,
        sleeper=clock.sleep,
    ) as blocked_fetcher:
        with pytest.raises(BrowserFetchError) as cd_exc:
            blocked_fetcher.fetch_order_pages("111-0000001-0000001")
    assert cd_exc.value.code == "cooldown_active"
    assert "2026-03-16T12:00:10Z" in cd_exc.value.message
    assert refuse_transport.visited_urls == []

    # Advance wall clock past expiry -> fetching is permitted again and expired file is removed!
    clock.advance(DEFAULT_COOLDOWN_HOURS * 3600)
    u_tx = "https://www.amazon.com/cpe/yourpayments/transactions"
    ok_transport = MockBrowserTransport(
        {
            u_det: FetchedPage(url=u_det, html=_fixture_html("order_details_standard.html"), observed_at=OBS_T1),
            u_tx: FetchedPage(url=u_tx, html=_fixture_html("related_transactions_multi_group.html"), observed_at=OBS_T1),
        },
        clock=clock,
    )
    with BrowserPageFetcher(
        ok_transport,
        cooldown_path=cd_path,
        monotonic_clock=clock.monotonic,
        wall_clock=clock.wall,
        sleeper=clock.sleep,
    ) as resumed_fetcher:
        docs = resumed_fetcher.fetch_order_pages("111-0000001-0000001")
    assert len(docs) == 2
    assert not cd_path.exists()


def test_retry_after_parsing_and_cdp_top_level_status_vs_subresource_and_subframe(
    tmp_path: Path,
) -> None:
    now = _dt.datetime(2026, 3, 15, 12, 0, 0, tzinfo=_dt.timezone.utc)
    # Short Retry-After (60s) -> 24h floor wins
    assert compute_cooldown_expiry(now=now, retry_after="60") == _dt.datetime(
        2026, 3, 16, 12, 0, 0, tzinfo=_dt.timezone.utc
    )
    # Longer Retry-After (48h in seconds) -> 48h wins
    assert compute_cooldown_expiry(now=now, retry_after="172800") == _dt.datetime(
        2026, 3, 17, 12, 0, 0, tzinfo=_dt.timezone.utc
    )
    # Longer Retry-After HTTP-date (36h later) -> HTTP-date wins
    assert compute_cooldown_expiry(
        now=now, retry_after="Tue, 17 Mar 2026 00:00:00 GMT"
    ) == _dt.datetime(2026, 3, 17, 0, 0, 0, tzinfo=_dt.timezone.utc)
    # Past or malformed Retry-After -> 24h floor wins
    assert parse_retry_after("not-a-date", now=now) is None
    assert compute_cooldown_expiry(now=now, retry_after="not-a-date") == _dt.datetime(
        2026, 3, 16, 12, 0, 0, tzinfo=_dt.timezone.utc
    )

    u_det = "https://www.amazon.com/gp/your-account/order-details?orderID=D01-0000005-0000004"
    u_tx = "https://www.amazon.com/cpe/yourpayments/transactions"
    empty_tx = '<!DOCTYPE html><html lang="en"><head><title>Your Payments - Transactions</title></head><body><main class="transactions-container"><h1>Related Transactions</h1><p>0 transactions</p></main></body></html>'

    # 1. Subresource 429 and subframe 503 are IGNORED when main document is HTTP 200
    with FakeLoopbackCdpServer(
        {
            u_det: (u_det, _fixture_html("order_details_digital.html")),
            u_tx: (u_tx, empty_tx),
        },
        page_responses={
            u_det: (200, {"Set-Cookie": "CANARY_COOKIE_NEVER_READ=1"}),
            u_tx: (200, {}),
        },
        subresource_responses={u_det: [("Script", 429, {"Retry-After": "999999"})]},
        subframe_responses={u_det: [("SUBFRAME_2", 503, {"Retry-After": "999999"})]},
    ) as srv_ok:
        with _fast_fetcher(cdp_url=srv_ok.cdp_url, cooldown_path=tmp_path / "cd_ok.json") as fetcher:
            docs = fetcher.fetch_order_pages("D01-0000005-0000004")
        assert len(docs) == 2
        assert not (tmp_path / "cd_ok.json").exists()

    # 2. Top-level Document HTTP 429 with Retry-After in responseReceivedExtraInfo sets 48h cooldown
    clock = FakeClock(start_wall=now)
    cd_429 = tmp_path / "cd_429.json"
    with FakeLoopbackCdpServer(
        {u_det: (u_det, "<html><body>Rate limited</body></html>")},
        page_responses={u_det: (429, {"Set-Cookie": "CANARY_SECRET_COOKIE=xyz"})},
        extra_info_headers={u_det: {"Retry-After": "172800", "Set-Cookie": "CANARY_EXTRA_COOKIE=1"}},
    ) as srv_429:
        with BrowserPageFetcher(
            cdp_url=srv_429.cdp_url,
            cooldown_path=cd_429,
            monotonic_clock=clock.monotonic,
            wall_clock=clock.wall,
            sleeper=clock.sleep,
        ) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_429:
                fetcher.fetch_order_pages("D01-0000005-0000004")
        assert exc_429.value.code == "http_429"
        assert "2026-03-17T12:00:00Z" in exc_429.value.message
        assert "CANARY_SECRET_COOKIE" not in exc_429.value.message
        assert "CANARY_EXTRA_COOKIE" not in exc_429.value.message
        assert srv_429.closed_targets == srv_429.created_targets
    payload_429 = json.loads(cd_429.read_text(encoding="utf-8"))
    assert payload_429 == {"expires_at": "2026-03-17T12:00:00Z", "reason": "http_429"}

    # 3. Top-level Document HTTP 503 with HTTP-date Retry-After extends cooldown to that date
    cd_503 = tmp_path / "cd_503.json"
    with FakeLoopbackCdpServer(
        {u_det: (u_det, "")},
        page_responses={u_det: (503, {"Retry-After": "Tue, 17 Mar 2026 00:00:00 GMT"})},
    ) as srv_503:
        with BrowserPageFetcher(
            cdp_url=srv_503.cdp_url,
            cooldown_path=cd_503,
            monotonic_clock=clock.monotonic,
            wall_clock=clock.wall,
            sleeper=clock.sleep,
        ) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_503:
                fetcher.fetch_order_pages("D01-0000005-0000004")
        assert exc_503.value.code == "http_503"
        assert "2026-03-17T00:00:00Z" in exc_503.value.message
    assert json.loads(cd_503.read_text(encoding="utf-8")) == {
        "expires_at": "2026-03-17T00:00:00Z",
        "reason": "http_503",
    }


def test_cooldown_persistence_across_subprocesses_expiry_and_local_mode_unaffected(
    tmp_path: Path,
) -> None:
    u_hist = "https://www.amazon.com/your-orders/orders"
    state_home = tmp_path / "xdg_state_shared"
    cd_file = state_home / "amazon-orders" / "cooldown.json"

    # Process 1 hits HTTP 429 -> writes cooldown file under XDG_STATE_HOME
    with FakeLoopbackCdpServer(
        {u_hist: (u_hist, "<html><body>Too Many Requests</body></html>")},
        page_responses={u_hist: (429, {})},
    ) as srv_429:
        p1 = subprocess.run(
            _cli_cmd() + ["list", "--cdp-url", srv_429.cdp_url],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_clean_env({"XDG_STATE_HOME": str(state_home)}),
            check=False,
        )
        assert p1.returncode == 1
        assert p1.stdout == b""
        assert "error [http_429]:" in p1.stderr.decode("utf-8")
        assert srv_429.connections_accepted > 0
        assert cd_file.is_file()
        assert stat.S_IMODE(os.lstat(cd_file).st_mode) == 0o600
        assert stat.S_IMODE(os.lstat(cd_file.parent).st_mode) == 0o700
        expires_at = json.loads(cd_file.read_text(encoding="utf-8"))["expires_at"]

    # Process 2 (fresh process) refuses BEFORE connecting to CDP and reports expiry time
    empty_hist = '<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body><main id="ordersContainer" class="order-history"><p>0 orders</p></main></body></html>'
    with FakeLoopbackCdpServer({u_hist: (u_hist, empty_hist)}) as srv_blocked:
        p2 = subprocess.run(
            _cli_cmd() + ["list", "--cdp-url", srv_blocked.cdp_url],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_clean_env({"XDG_STATE_HOME": str(state_home)}),
            check=False,
        )
        assert p2.returncode == 1
        assert p2.stdout == b""
        err2 = p2.stderr.decode("utf-8")
        assert "error [cooldown_active]:" in err2
        assert expires_at in err2
        # Cooldown check ran BEFORE any socket connection to the browser!
        assert srv_blocked.connections_accepted == 0

    # Local mode (--from and --html-dir) is completely unaffected by active cooldown!
    p_local_from = subprocess.run(
        _cli_cmd() + ["list", "--from", str(FIXTURES_DIR / "order_details_digital.html")],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=_clean_env({"XDG_STATE_HOME": str(state_home)}),
        check=False,
    )
    assert p_local_from.returncode == 0
    assert p_local_from.stderr == b""
    assert len(p_local_from.stdout.decode("utf-8").splitlines()) == 1

    local_dir = tmp_path / "local_html"
    local_dir.mkdir()
    (local_dir / "digital.html").write_text(_fixture_html("order_details_digital.html"), encoding="utf-8")
    p_local_dir = subprocess.run(
        _cli_cmd() + ["list", "--html-dir", str(local_dir)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=_clean_env({"XDG_STATE_HOME": str(state_home)}),
        check=False,
    )
    assert p_local_dir.returncode == 0
    assert p_local_dir.stderr == b""
    assert len(p_local_dir.stdout.decode("utf-8").splitlines()) == 1

    # Process 3: once cooldown has expired, browser mode runs again cleanly!
    cd_file.write_text('{"expires_at":"2020-01-01T00:00:00Z","reason":"http_429"}\n', encoding="utf-8")
    with FakeLoopbackCdpServer({u_hist: (u_hist, empty_hist)}) as srv_resumed:
        p3 = subprocess.run(
            _cli_cmd() + ["list", "--cdp-url", srv_resumed.cdp_url],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_clean_env({"XDG_STATE_HOME": str(state_home)}),
            check=False,
        )
        assert p3.returncode == 0, p3.stderr.decode("utf-8", errors="replace")
        assert p3.stdout == b""
        assert p3.stderr.decode("utf-8") == "fetched page 1/60\nfetched page 2/60\n"
        assert srv_resumed.connections_accepted > 0
        assert not cd_file.exists()


def test_corrupt_unreadable_and_unwritable_cooldown_state_fails_closed(
    tmp_path: Path,
) -> None:
    # 1. Corrupt cooldown payloads fail closed BEFORE connecting to browser
    corrupt_cases = [
        b"not json at all",
        b"{}",
        b'{"expires_at":"2099-01-01T00:00:00Z","reason":"http_429","extra":"bad"}',
        b'{"expires_at":"2099-01-01T00:00:00Z","reason":"unknown_reason"}',
        b'{"expires_at":"not-a-timestamp","reason":"http_429"}',
        b" " * 2048,
    ]
    for idx, bad_bytes in enumerate(corrupt_cases):
        bad_path = tmp_path / f"corrupt_{idx}" / "cooldown.json"
        bad_path.parent.mkdir(parents=True)
        bad_path.write_bytes(bad_bytes)
        t_unused = MockBrowserTransport({})
        with _fast_fetcher(t_unused, cooldown_path=bad_path) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_list_pages()
        assert exc_info.value.code == "cooldown_state_corrupt"
        assert t_unused.visited_urls == []

    # 2. Symlink cooldown file fails closed BEFORE connecting to browser
    real_target = tmp_path / "real_cd.json"
    real_target.write_text('{"expires_at":"2020-01-01T00:00:00Z","reason":"http_429"}\n', encoding="utf-8")
    sym_cd = tmp_path / "sym_dir" / "cooldown.json"
    sym_cd.parent.mkdir()
    sym_cd.symlink_to(real_target)
    t_sym = MockBrowserTransport({})
    with _fast_fetcher(t_sym, cooldown_path=sym_cd) as fetcher:
        with pytest.raises(BrowserFetchError) as sym_exc:
            fetcher.fetch_list_pages()
    assert sym_exc.value.code == "cooldown_state_corrupt"
    assert t_sym.visited_urls == []

    # 3. Local mode is STILL unaffected even when browser cooldown state is corrupt!
    corrupt_xdg = tmp_path / "corrupt_xdg"
    (corrupt_xdg / "amazon-orders").mkdir(parents=True)
    (corrupt_xdg / "amazon-orders" / "cooldown.json").write_text("{corrupt", encoding="utf-8")
    p_local = subprocess.run(
        _cli_cmd() + ["list", "--from", str(FIXTURES_DIR / "order_details_digital.html")],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=_clean_env({"XDG_STATE_HOME": str(corrupt_xdg)}),
        check=False,
    )
    assert p_local.returncode == 0
    assert p_local.stderr == b""

    # 4. Unreadable cooldown file fails closed (skip if running as root)
    if os.geteuid() != 0:
        unreadable_cd = tmp_path / "unreadable_dir" / "cooldown.json"
        unreadable_cd.parent.mkdir()
        unreadable_cd.write_text('{"expires_at":"2020-01-01T00:00:00Z","reason":"http_429"}\n', encoding="utf-8")
        unreadable_cd.chmod(0)
        try:
            with pytest.raises(BrowserFetchError) as unread_exc:
                check_cooldown(unreadable_cd)
            assert unread_exc.value.code == "cooldown_state_unreadable"
        finally:
            unreadable_cd.chmod(stat.S_IRUSR | stat.S_IWUSR)

        # 5. Unwritable cooldown state directory reports the write failure without leaking paths!
        ro_dir = tmp_path / "CANARY_RO_STATE_DIR_777"
        ro_dir.mkdir()
        ro_dir.chmod(stat.S_IRUSR | stat.S_IXUSR)
        try:
            u_hist = "https://www.amazon.com/your-orders/orders"
            t_429 = MockBrowserTransport(
                {u_hist: FetchedPage(url=u_hist, html="<html>429</html>", observed_at=OBS_T1, http_status=429)}
            )
            with _fast_fetcher(t_429, cooldown_path=ro_dir / "cooldown.json") as fetcher:
                with pytest.raises(BrowserFetchError) as unwritable_exc:
                    fetcher.fetch_list_pages()
            assert unwritable_exc.value.code == "http_429"
            assert "failed to write cooldown state file" in unwritable_exc.value.message
            assert "CANARY_RO_STATE_DIR_777" not in unwritable_exc.value.message
        finally:
            ro_dir.chmod(stat.S_IRWXU)


def test_ordinary_signin_and_off_marketplace_do_not_start_cooldown(tmp_path: Path) -> None:
    u_hist = "https://www.amazon.com/your-orders/orders"
    cd_path = tmp_path / "no_cooldown.json"

    for bad_page, expected_code in (
        (
            FetchedPage(
                url="https://www.amazon.com/ap/signin",
                html="<html><head><title>Amazon Sign-In</title></head><body>Sign in</body></html>",
                observed_at=OBS_T1,
                http_status=200,
            ),
            "auth_required",
        ),
        (
            FetchedPage(
                url="https://evil.example/your-orders/orders",
                html="<html><body>Spoofed</body></html>",
                observed_at=OBS_T1,
                http_status=200,
            ),
            "off_marketplace_redirect",
        ),
        (
            FetchedPage(
                url="https://evil.example/your-orders/orders",
                html="<html><head><title>Robot Check</title></head><body>Verify you are human</body></html>",
                observed_at=OBS_T1,
                http_status=200,
            ),
            "off_marketplace_redirect",
        ),
        (
            FetchedPage(
                url="https://www.amazon.com/ap/cvf/request?arb=x",
                html="<html><body><form>Enter OTP <input id='cvf-input-code'></form></body></html>",
                observed_at=OBS_T1,
                http_status=200,
            ),
            "auth_required",
        ),
    ):
        t = MockBrowserTransport({u_hist: bad_page})
        with _fast_fetcher(t, cooldown_path=cd_path) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_list_pages()
        assert exc_info.value.code == expected_code
        assert not cd_path.exists()


# ---------------------------------------------------------------------------
# 9. Issue #27 Round 1 Review Regressions: Objections, Event Filtering & Cooldown State
# ---------------------------------------------------------------------------

U_HIST = "https://www.amazon.com/your-orders/orders"
U_DIG = "https://www.amazon.com/gp/your-account/order-details?orderID=D01-0000005-0000004"
WALL_T0 = _dt.datetime(2026, 3, 15, 12, 0, 0, tzinfo=_dt.timezone.utc)
RETRY_48H = {"Retry-After": "172800"}
EXPIRY_48H = "2026-03-17T12:00:00Z"
PLAIN_BODY = "<html><body>Too Many Requests</body></html>"


def _history_html(card_text: str = "", *, beside_cards: str = "", next_link: bool = False) -> str:
    nav = '<a rel="next" href="/your-orders/orders?startIndex=10">Next</a>' if next_link else ""
    return f"""<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <article class="order-card"><div class="order-header">
        <span class="order-date">Order Placed: January 10, 2026</span>
        <span class="order-total">Total: $43.20</span>
        <span class="order-id">Order # 111-0000001-0000001</span>
      </div>{card_text}</article>{beside_cards}{nav}
    </main></body></html>"""


@pytest.mark.parametrize("status_code", [429, 503])
@pytest.mark.parametrize(
    ("server_kwargs", "fetcher_kwargs"),
    [
        pytest.param(
            {
                "nav_error_urls": {U_DIG},
                "nav_error_text": "net::ERR_HTTP_RESPONSE_CODE_FAILURE",
                "response_order": "before_reply",
            },
            {},
            id="empty-body-as-sent-by-chrome",
        ),
        pytest.param(
            {"nav_error_urls": {U_DIG}, "nav_error_text": "net::ERR_HTTP_RESPONSE_CODE_FAILURE"},
            {},
            id="empty-body-status-after-reply",
        ),
        pytest.param(
            {"nav_error_urls": {U_DIG}, "nav_error_text": "net::ERR_ABORTED", "response_order": "before_reply"},
            {},
            id="other-navigation-error",
        ),
        pytest.param({"no_load_event_urls": {U_DIG}}, {}, id="load-never-finishes"),
        pytest.param({"crash_urls": {U_DIG}, "response_order": "before_reply"}, {}, id="tab-crash"),
        pytest.param({"close_target_returns_false": True}, {}, id="tab-cleanup-failure"),
        pytest.param({}, {"max_html_bytes": 5}, id="oversized-page"),
        pytest.param({"pages": {U_DIG: ("chrome-error://chromewebdata/", "")}}, {}, id="error-url"),
        pytest.param({"pages": {U_DIG: ("https://www.amazon.co.uk/", PLAIN_BODY)}}, {}, id="other-marketplace"),
        pytest.param({"pages": {U_DIG: ("https://www.amazon.com/ap/signin", PLAIN_BODY)}}, {}, id="sign-in-url"),
    ],
)
def test_http_objection_outranks_every_other_load_failure(
    tmp_path: Path,
    status_code: int,
    server_kwargs: dict[str, Any],
    fetcher_kwargs: dict[str, Any],
) -> None:
    kwargs = {"pages": {U_DIG: (U_DIG, PLAIN_BODY)}, **server_kwargs}
    cd_path = tmp_path / "cooldown.json"
    with FakeLoopbackCdpServer(page_responses={U_DIG: (status_code, RETRY_48H)}, **kwargs) as server:
        with _fast_fetcher(cdp_url=server.cdp_url, cooldown_path=cd_path, **fetcher_kwargs) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_order_pages("D01-0000005-0000004")
        assert server.methods_seen.count("Page.navigate") == 1
        assert server.closed_targets == server.created_targets
        assert server.server_errors == []
    assert exc_info.value.code == f"http_{status_code}"
    assert json.loads(cd_path.read_text(encoding="utf-8")) == {
        "expires_at": EXPIRY_48H,
        "reason": f"http_{status_code}",
    }


@pytest.mark.parametrize("final_url", ["https://www.amazon.co.uk/", "chrome-error://chromewebdata/", "https://www.amazon.com/ap/signin"])
def test_http_objection_on_returned_page_outranks_url_and_size_checks(tmp_path: Path, final_url: str) -> None:
    for idx, limits in enumerate(({}, {"max_html_bytes": 5}, {"max_total_bytes": 5})):
        cd_path = tmp_path / f"cooldown_{idx}.json"
        page = FetchedPage(url=final_url, html=PLAIN_BODY, observed_at=OBS_T1, http_status=503, retry_after="172800")
        with _fast_fetcher(MockBrowserTransport({U_HIST: page}), cooldown_path=cd_path, **limits) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_list_pages()
        assert exc_info.value.code == "http_503"
        assert json.loads(cd_path.read_text(encoding="utf-8"))["expires_at"] == EXPIRY_48H


def test_http_objection_survives_interrupt_during_tab_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    def _interrupted(_self: CdpBrowserTransport, _target_id: str) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(CdpBrowserTransport, "_close_target_verified", _interrupted)
    with FakeLoopbackCdpServer(
        {U_DIG: (U_DIG, PLAIN_BODY)}, page_responses={U_DIG: (429, RETRY_48H)}
    ) as server:
        with CdpBrowserTransport(server.cdp_url) as transport:
            with pytest.raises(BrowserFetchError) as exc_info:
                transport.fetch_url(U_DIG)
    assert exc_info.value.code == "http_429"


def test_non_objection_status_with_empty_body_starts_no_cooldown(tmp_path: Path) -> None:
    cd_path = tmp_path / "cooldown.json"
    with FakeLoopbackCdpServer(
        {},
        nav_error_urls={U_DIG},
        nav_error_text="net::ERR_HTTP_RESPONSE_CODE_FAILURE",
        response_order="before_reply",
        page_responses={U_DIG: (404, RETRY_48H)},
    ) as server:
        with _fast_fetcher(cdp_url=server.cdp_url, cooldown_path=cd_path) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_order_pages("D01-0000005-0000004")
    assert exc_info.value.code == "navigation_failed"
    assert not cd_path.exists()


def test_network_events_are_reduced_on_arrival_and_never_buffered(monkeypatch: pytest.MonkeyPatch) -> None:
    from amazon_orders.fetch.cdp import _MainDocumentHttpTracker

    canary = "CANARY_COOKIE_AND_HEADER_VALUE"
    noise = [
        {
            "method": "Network.requestWillBeSentExtraInfo",
            "params": {
                "requestId": "r1",
                "headers": {"Cookie": canary},
                "associatedCookies": [{"cookie": {"value": canary}}],
            },
        },
        {"method": "Network.requestWillBeSent", "params": {"requestId": "r1", "request": {"headers": {"X": canary}}}},
        {"method": "Network.responseReceivedExtraInfo", "params": {"requestId": "r1", "headers": {"Set-Cookie": canary}}},
        {"method": "Page.frameNavigated", "params": {"frame": {"url": canary}}},
    ]
    received: list[dict[str, Any]] = []
    trackers: list[_MainDocumentHttpTracker] = []
    real_recv = CdpBrowserTransport._recv_json_message

    def _spy(self: CdpBrowserTransport, ws: Any, *, deadline: float) -> dict[str, Any]:
        msg = real_recv(self, ws, deadline=deadline)
        received.append(msg)
        if self._tracker is not None and self._tracker not in trackers:
            trackers.append(self._tracker)
        return msg

    monkeypatch.setattr(CdpBrowserTransport, "_recv_json_message", _spy)
    with FakeLoopbackCdpServer(
        {U_DIG: (U_DIG, _fixture_html("order_details_digital.html"))},
        page_responses={U_DIG: (200, {"Set-Cookie": canary})},
        extra_info_headers={U_DIG: {"Set-Cookie": canary}},
        network_noise=noise,
    ) as server:
        with CdpBrowserTransport(server.cdp_url) as transport:
            assert transport.fetch_url(U_DIG).http_status == 200
    assert len(trackers) == 1
    assert canary not in repr(received)
    assert canary not in repr(vars(trackers[0]))
    assert not any(str(msg.get("method", "")).startswith("Network.") for msg in received)


def test_main_document_tracker_attribution_and_retry_after_latching() -> None:
    from amazon_orders.fetch.cdp import _MainDocumentHttpTracker

    def _response(req: str, frame: str, status: int, headers: dict[str, str] | None = None) -> dict[str, Any]:
        return {
            "method": "Network.responseReceived",
            "sessionId": "S",
            "params": {
                "requestId": req,
                "frameId": frame,
                "type": "Document",
                "response": {"url": U_HIST, "status": status, "headers": headers or {}},
            },
        }

    def _extra(req: str, headers: dict[str, str]) -> dict[str, Any]:
        return {
            "method": "Network.responseReceivedExtraInfo",
            "sessionId": "S",
            "params": {"requestId": req, "headers": headers},
        }

    # No known main frame: a status is attributed to nothing.
    unknown = _MainDocumentHttpTracker(session_id="S")
    unknown.observe(_response("r1", "F1", 503, RETRY_48H))
    assert (unknown.http_status, unknown.objection) == (None, None)

    # An iframe document or another tab's session never counts.
    tracker = _MainDocumentHttpTracker(session_id="S", main_frame_id="F1")
    tracker.observe(_response("r1", "IFRAME", 503, RETRY_48H))
    tracker.observe({**_response("r1", "F1", 503), "sessionId": "OTHER"})
    assert tracker.objection is None

    # The first objection is latched; later ones only ever lengthen `Retry-After`.
    tracker.observe(_response("r2", "F1", 429, RETRY_48H))
    tracker.observe(_response("r3", "F1", 503))
    tracker.observe(_response("r4", "F1", 503, {"Retry-After": "60"}))
    tracker.observe(_response("r5", "F1", 200, {"Retry-After": "900000"}))
    assert (tracker.http_status, tracker.retry_after) == (429, "172800")
    tracker.observe(_extra("r3", {"Retry-After": "259200"}))
    assert (tracker.http_status, tracker.retry_after) == (429, "259200")
    tracker.observe(_extra("unrelated", {"Retry-After": "900000"}))
    assert tracker.retry_after == "259200"


def test_unidentified_main_frame_fails_before_navigating() -> None:
    with FakeLoopbackCdpServer({U_DIG: (U_DIG, "")}, omit_frame_id=True) as server:
        with CdpBrowserTransport(server.cdp_url) as transport:
            with pytest.raises(BrowserFetchError) as exc_info:
                transport.fetch_url(U_DIG)
        assert exc_info.value.code == "cdp_protocol_error"
        assert "Page.navigate" not in server.methods_seen
        assert server.closed_targets == server.created_targets


@pytest.mark.parametrize(
    ("url", "html"),
    [
        ("https://www.amazon.com/ap/cvf/request?arb=x", "<p>Solve this puzzle to protect your account</p>"),
        ("https://www.amazon.com/ap/signin", "<p>Enter the characters you see</p><input id='ap_password'>"),
        ("https://www.amazon.com/ap/cvf/verify", "<div id='captcha-container'></div>"),
        ("https://www.amazon.com/ax/claim", "<title>Human Verification</title>"),
        ("https://account.amazon.com/challenge", "<p>Verify you are human</p>"),
        (U_HIST, "<main id='ordersContainer'><p>Confirm you\u2019re not a robot</p><button>Go</button></main>"),
        (U_HIST, _history_html(beside_cards="<div>Verify that you are human <button>Continue</button></div>")),
        (
            U_HIST,
            _history_html(
                card_text='<div role="dialog"><p>Verify that you are human</p><button>Continue</button></div>',
                next_link=True,
            ),
        ),
    ],
)
def test_human_verification_starts_cooldown_on_auth_paths_and_order_pages(
    tmp_path: Path, url: str, html: str
) -> None:
    for name, limits in (("normal", {}), ("oversized", {"max_total_bytes": 5})):
        cd_path = tmp_path / f"{name}.json"
        transport = MockBrowserTransport({U_HIST: FetchedPage(url=url, html=html, observed_at=OBS_T1)})
        with _fast_fetcher(transport, cooldown_path=cd_path, **limits) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_list_pages()
        assert exc_info.value.code == "captcha_detected"
        assert "stopped immediately with no retry" in exc_info.value.message
        assert "and retry" not in exc_info.value.message
        assert json.loads(cd_path.read_text(encoding="utf-8"))["reason"] == "captcha_detected"
        assert transport.visited_urls == [U_HIST]


@pytest.mark.parametrize(
    "phrase",
    [
        "Verify that you are human",
        "Verify that you are a human",
        "Please verify you are a human.",
        "Verifying you are human. This may take a few seconds.",
        "Confirm that you're not a robot",
        "Prove you are a real person",
        "Make sure you're not a bot",
        "Let\u2019s confirm you are human",
    ],
)
def test_human_verification_phrase_variants(phrase: str) -> None:
    page = FetchedPage(url=U_HIST, html=f"<html><body><p>{phrase}</p></body></html>", observed_at=OBS_T1)
    with pytest.raises(BrowserFetchError) as exc_info:
        check_fetched_page(page, marketplace="www.amazon.com")
    assert exc_info.value.code == "captcha_detected"


def test_human_verification_outranks_oversized_page_and_failed_tab_cleanup(tmp_path: Path) -> None:
    challenge = "<html><head><title>Robot Check</title></head><body>" + "x" * 500 + "</body></html>"
    for idx, (server_kwargs, limits) in enumerate(
        (({}, {"max_html_bytes": 200}), ({"close_target_returns_false": True}, {}))
    ):
        cd_path = tmp_path / f"cooldown_{idx}.json"
        with FakeLoopbackCdpServer({U_HIST: (U_HIST, challenge)}, **server_kwargs) as server:
            with _fast_fetcher(cdp_url=server.cdp_url, cooldown_path=cd_path, **limits) as fetcher:
                with pytest.raises(BrowserFetchError) as exc_info:
                    fetcher.fetch_list_pages()
        assert exc_info.value.code == "captcha_detected"
        assert cd_path.is_file()


def test_human_check_phrases_in_order_content_do_not_start_cooldown() -> None:
    title = "Funny T-Shirt: Verify You Are Human"
    details = _fixture_html("order_details_standard.html")
    assert "Ceramic Mug" in details
    invoice = _fixture_html("printable_invoice_standard.html")
    assert "Ceramic Mug" in invoice
    pages = [
        _history_html(card_text=f"<div>{title}</div>"),
        _history_html(card_text=f"<div>{title}</div><button>Buy it again</button>"),
        _history_html(beside_cards=f'<a href="/dp/B000FIX01A">{title}</a>'),
        _history_html().replace("</body>", f'<div class="a-carousel-container">{title}</div></body>'),
        details.replace("Ceramic Mug", title),
        invoice.replace("Ceramic Mug", title),
        f"<header>Order # 111-0000001-0000001</header><div id='orderDetails'><p>{title}</p></div>",
    ]
    for html in pages:
        assert title in html
        check_fetched_page(FetchedPage(url=U_HIST, html=html, observed_at=OBS_T1), marketplace="www.amazon.com")


def test_retry_after_cap_applies_to_both_forms_and_expiry_never_ends_early(tmp_path: Path) -> None:
    one_year = WALL_T0 + _dt.timedelta(days=365)
    for raw in ("34560000", "9" * 100, "Fri, 31 Dec 9999 23:59:59 GMT"):
        assert parse_retry_after(raw, now=WALL_T0) == one_year
        assert compute_cooldown_expiry(now=WALL_T0, retry_after=raw) == one_year

    # Sub-second times: the stored expiry rounds up and the check uses the exact current time.
    cd_path = tmp_path / "cooldown.json"
    expires, written = write_cooldown(
        "http_429", cooldown_path=cd_path, wall_clock=lambda: WALL_T0 + _dt.timedelta(milliseconds=900)
    )
    assert (expires, written) == ("2026-03-16T12:00:01Z", True)
    just_before = WALL_T0 + _dt.timedelta(days=1, milliseconds=1)
    with pytest.raises(BrowserFetchError) as exc_info:
        check_cooldown(cd_path, wall_clock=lambda: just_before)
    assert exc_info.value.code == "cooldown_active"


def test_cooldown_writes_only_extend_the_expiry(tmp_path: Path) -> None:
    cd_path = tmp_path / "cooldown.json"

    def _write(reason: str, retry_after: str | None) -> tuple[str, bool]:
        return write_cooldown(reason, cooldown_path=cd_path, wall_clock=lambda: WALL_T0, retry_after=retry_after)

    assert _write("http_429", "864000") == ("2026-03-25T12:00:00Z", True)
    # A later, shorter objection keeps the longer cooldown and reports the one in effect.
    assert _write("captcha_detected", None) == ("2026-03-25T12:00:00Z", True)
    assert json.loads(cd_path.read_text(encoding="utf-8")) == {
        "expires_at": "2026-03-25T12:00:00Z",
        "reason": "http_429",
    }
    assert _write("http_503", "1728000") == ("2026-04-04T12:00:00Z", True)
    assert json.loads(cd_path.read_text(encoding="utf-8"))["reason"] == "http_503"

    # Corrupt state already blocks every run, so it is never replaced by a shorter known expiry.
    cd_path.write_text("{corrupt", encoding="utf-8")
    assert _write("http_429", None) == ("2026-03-16T12:00:00Z", False)
    assert cd_path.read_text(encoding="utf-8") == "{corrupt"


def test_concurrent_process_cooldown_writes_keep_the_longest(tmp_path: Path) -> None:
    cd_path = tmp_path / "state" / "cooldown.json"
    script = (
        "import datetime as dt, pathlib, sys\n"
        "from amazon_orders.fetch import write_cooldown\n"
        "now = dt.datetime(2026, 3, 15, 12, tzinfo=dt.timezone.utc)\n"
        "print('ready', flush=True); sys.stdin.readline()\n"
        "for days in map(int, sys.argv[2:]):\n"
        "    _, ok = write_cooldown('http_429', cooldown_path=pathlib.Path(sys.argv[1]),\n"
        "                           wall_clock=lambda: now, retry_after=str(days * 86400))\n"
        "    assert ok\n"
    )
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", script, str(cd_path), *map(str, days)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            env=_clean_env(),
        )
        for days in ([30, 2, 5], [3, 20, 4], [10, 9, 8], [2, 2, 2])
    ]
    for proc in procs:
        assert proc.stdout is not None and proc.stdout.readline() == b"ready\n"
    for proc in procs:
        assert proc.stdin is not None
        proc.stdin.write(b"go\n")
        proc.stdin.flush()
    for proc in procs:
        proc.communicate(timeout=30)
        assert proc.returncode == 0
    assert json.loads(cd_path.read_text(encoding="utf-8"))["expires_at"] == "2026-04-14T12:00:00Z"
    assert [p.name for p in cd_path.parent.iterdir()] == ["cooldown.json"]


def test_expired_cooldown_removal_never_deletes_a_newer_cooldown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from contextlib import contextmanager

    from amazon_orders.fetch import cooldown as cooldown_mod

    cd_path = tmp_path / "cooldown.json"
    cd_path.write_text('{"expires_at":"2020-01-01T00:00:00Z","reason":"http_429"}\n', encoding="utf-8")
    real_lock = cooldown_mod._state_lock
    raced = False

    @contextmanager
    def _racing_lock(parent: Path) -> Any:
        # Another process records a new objection between the expired read and the removal.
        nonlocal raced
        if not raced:
            raced = True
            assert write_cooldown("http_503", cooldown_path=cd_path, wall_clock=lambda: WALL_T0)[1]
        with real_lock(parent):
            yield

    monkeypatch.setattr(cooldown_mod, "_state_lock", _racing_lock)
    with pytest.raises(BrowserFetchError) as exc_info:
        check_cooldown(cd_path, wall_clock=lambda: WALL_T0)
    assert exc_info.value.code == "cooldown_active"
    assert json.loads(cd_path.read_text(encoding="utf-8"))["reason"] == "http_503"


def test_cooldown_lock_is_exclusive_and_a_stuck_holder_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from amazon_orders.fetch import cooldown as cooldown_mod

    monkeypatch.setattr(cooldown_mod, "_LOCK_TIMEOUT_SECONDS", 0.0)
    cd_path = tmp_path / "cooldown.json"
    with cooldown_mod._state_lock(tmp_path):
        assert write_cooldown("http_429", cooldown_path=cd_path, wall_clock=lambda: WALL_T0) == (
            "2026-03-16T12:00:00Z",
            False,
        )
    assert write_cooldown("http_429", cooldown_path=cd_path, wall_clock=lambda: WALL_T0)[1] is True


def test_duplicate_keys_and_fifo_cooldown_state_fail_closed(tmp_path: Path) -> None:
    dup = tmp_path / "dup.json"
    dup.write_text(
        '{"expires_at":"2099-01-01T00:00:00Z","expires_at":"2000-01-01T00:00:00Z","reason":"http_429"}',
        encoding="utf-8",
    )
    with pytest.raises(BrowserFetchError) as dup_exc:
        check_cooldown(dup)
    assert dup_exc.value.code == "cooldown_state_corrupt"

    # Opening a FIFO with no writer would block forever, so probe it in a thread with a deadline.
    fifo = tmp_path / "fifo.json"
    os.mkfifo(fifo)
    codes: list[str] = []

    def _check() -> None:
        try:
            check_cooldown(fifo)
        except BrowserFetchError as exc:
            codes.append(exc.code)

    worker = threading.Thread(target=_check, daemon=True)
    worker.start()
    worker.join(timeout=5.0)
    assert codes == ["cooldown_state_corrupt"]


def test_page_budget_boundary_and_command_specific_advice(tmp_path: Path) -> None:
    empty_tx = (
        "<html><head><title>Your Payments - Transactions</title></head><body>"
        '<main class="transactions-container"><h1>Related Transactions</h1><p>0 transactions</p></main></body></html>'
    )
    u_tx = "https://www.amazon.com/cpe/yourpayments/transactions"
    routes: dict[str, FetchedPage | Exception] = {
        U_DIG: FetchedPage(url=U_DIG, html=_fixture_html("order_details_digital.html"), observed_at=OBS_T1),
        u_tx: FetchedPage(url=u_tx, html=empty_tx, observed_at=OBS_T1),
    }
    # `get` needs two pages: exactly two is enough, one is not.
    with _fast_fetcher(MockBrowserTransport(routes), max_pages=2) as fetcher:
        assert len(fetcher.fetch_order_pages("D01-0000005-0000004")) == 2
    with _fast_fetcher(MockBrowserTransport(routes), max_pages=1) as fetcher:
        with pytest.raises(BrowserFetchError) as get_exc:
            fetcher.fetch_order_pages("D01-0000005-0000004")
    assert get_exc.value.code == "page_limit_exceeded"
    assert "needs more than the run limit of 1 pages" in get_exc.value.message
    assert "--max-pages" in get_exc.value.message
    assert "--since" not in get_exc.value.message  # `get` has no date flags

    # Same boundary through the CLI: completing on the last allowed page exits 0.
    empty_history = (
        "<html><head><title>Your Orders</title></head><body>"
        '<main id="ordersContainer" class="order-history"><p>0 orders</p></main></body></html>'
    )
    with FakeLoopbackCdpServer({U_HIST: (U_HIST, empty_history)}) as server:
        proc = subprocess.run(
            _cli_cmd() + ["list", "--cdp-url", server.cdp_url, "--max-pages", "2"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_clean_env({"XDG_STATE_HOME": str(tmp_path / "state")}),
            check=False,
        )
    assert (proc.returncode, proc.stdout) == (0, b"")
    assert proc.stderr == b"fetched page 1/2\nfetched page 2/2\n"


def test_progress_tolerates_closed_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    from amazon_orders.cli import _write_stderr_progress

    monkeypatch.setattr(sys, "stderr", None)
    _write_stderr_progress(1, 60)
    closed = io.StringIO()
    closed.close()
    monkeypatch.setattr(sys, "stderr", closed)
    _write_stderr_progress(2, 60)



# ---------------------------------------------------------------------------
# 10. Issue #27 Round 2 Review Regressions
# ---------------------------------------------------------------------------


def test_r2_verification_form_inside_order_details_stops_before_transactions(tmp_path: Path) -> None:
    cd_path = tmp_path / "cooldown.json"
    details_with_form = _fixture_html("order_details_digital.html").replace(
        "</main>",
        "<form><p>Verify that you are human</p><button>Continue</button></form></main>",
    )
    transport = MockBrowserTransport(
        {U_DIG: FetchedPage(url=U_DIG, html=details_with_form, observed_at=OBS_T1)}
    )
    with _fast_fetcher(transport, cooldown_path=cd_path) as fetcher:
        with pytest.raises(BrowserFetchError) as exc_info:
            fetcher.fetch_order_pages("D01-0000005-0000004")
    assert exc_info.value.code == "captcha_detected"
    assert transport.visited_urls == [U_DIG]
    assert json.loads(cd_path.read_text(encoding="utf-8"))["reason"] == "captcha_detected"


def test_r2_explicit_captcha_url_survives_load_timeout_with_retry_after(tmp_path: Path) -> None:
    cd_path = tmp_path / "cooldown.json"
    cap_url = "https://www.amazon.com/errors/validateCaptcha"
    with FakeLoopbackCdpServer(
        {U_DIG: (cap_url, "<html><body>Captcha</body></html>")},
        page_responses={U_DIG: (200, RETRY_48H)},
        no_load_event_urls={U_DIG},
    ) as server:
        with _fast_fetcher(
            cdp_url=server.cdp_url,
            cooldown_path=cd_path,
            navigation_timeout_seconds=0.15,
        ) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_order_pages("D01-0000005-0000004")
        assert server.closed_targets == server.created_targets
    assert exc_info.value.code == "captcha_detected"
    assert json.loads(cd_path.read_text(encoding="utf-8")) == {
        "expires_at": EXPIRY_48H,
        "reason": "captcha_detected",
    }


@pytest.mark.parametrize(
    "html",
    [
        "<html><head><title>Amazon.com</title></head><body><h1>Human verification</h1><p>Are you a robot?</p><button>Continue</button></body></html>",
        "<html><body><h1>Robot Check</h1><button>Continue</button></body></html>",
        "<html><body><main id='orderDetails'><h1>Order Details</h1><span>Order # 111-0000001-0000001</span><form><h2>Human Verification</h2><button>Continue</button></form></main></body></html>",
    ],
)
def test_r2_standalone_human_verification_heading_triggers_cooldown(tmp_path: Path, html: str) -> None:
    cd_path = tmp_path / "cooldown.json"
    transport = MockBrowserTransport({U_HIST: FetchedPage(url=U_HIST, html=html, observed_at=OBS_T1)})
    with _fast_fetcher(transport, cooldown_path=cd_path) as fetcher:
        with pytest.raises(BrowserFetchError) as exc_info:
            fetcher.fetch_list_pages()
    assert exc_info.value.code == "captcha_detected"
    assert json.loads(cd_path.read_text(encoding="utf-8"))["reason"] == "captcha_detected"


def test_r2_product_titles_across_all_parser_layouts_never_start_cooldown(tmp_path: Path) -> None:
    title = "Funny T-Shirt: Verify You Are Human"
    details = _fixture_html("order_details_standard.html")
    cd_path = tmp_path / "cooldown.json"

    # Guard-level checks across every parser-accepted layout & product-quoting dialog/form.
    pages = [
        f"<html><body><table class='invoice-summary'><tr><td>Order # 111-0000001-0000001</td><td>{title}</td></tr></table></body></html>",
        f"<html><body><div data-component='printable-invoice'><span>Order # 111-0000001-0000001</span><p>{title}</p></div></body></html>",
        f"<html><body><div data-component='order-details'><span>Order # 111-0000001-0000001</span><p>{title}</p></div></body></html>",
        f"<html><body><div class='digital-order-details' data-order-id='D01-0000005-0000004'><span class='item-title'>{title} (eBook)</span></div></body></html>",
        f"<html><head><title>Amazon.com</title></head><body><h1>Final Details for Order #111-0000001-0000001</h1><div>{title}</div></body></html>",
        details.replace(
            "</main>",
            f'<div role="dialog"><span class="item-title">{title}</span><button>Close</button></div></main>',
        ),
        details.replace(
            "</main>",
            f'<div role="dialog"><a href="/dp/B000FIX01A">{title}</a><button>Close</button></div></main>',
        ),
        f"<html><body><form action='/cart'>{details.replace('Ceramic Mug', title)}</form></body></html>",
    ]
    for html in pages:
        assert title in html
        check_fetched_page(FetchedPage(url=U_HIST, html=html, observed_at=OBS_T1), marketplace="www.amazon.com")

    # End-to-end check: heading-only invoice with no #printable-invoice container loads cleanly.
    u_det = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001"
    u_inv = "https://www.amazon.com/gp/css/summary/print.html?orderID=111-0000001-0000001"
    u_tx = "https://www.amazon.com/cpe/yourpayments/transactions"
    det_with_inv = details.replace("Ceramic Mug", title).replace(
        "</main>",
        '<a href="/gp/css/summary/print.html?orderID=111-0000001-0000001">Print invoice</a></main>',
    )
    heading_only_invoice = (
        _fixture_html("printable_invoice_standard.html")
        .replace('class="printable-invoice"', "")
        .replace('id="printable-invoice"', "")
        .replace("Printable Order Summary", "Final Details for Order #111-0000001-0000001")
        .replace("Ceramic Mug", title)
    )
    from bs4 import BeautifulSoup
    from amazon_orders.fetch.guards import _KNOWN_ORDER_PAGE_SELECTOR

    assert BeautifulSoup(heading_only_invoice, "html.parser").select_one(_KNOWN_ORDER_PAGE_SELECTOR) is None
    transport = MockBrowserTransport(
        {
            u_det: FetchedPage(url=u_det, html=det_with_inv, observed_at=OBS_T1),
            u_inv: FetchedPage(url=u_inv, html=heading_only_invoice, observed_at=OBS_T1),
            u_tx: FetchedPage(url=u_tx, html=_fixture_html("related_transactions_multi_group.html"), observed_at=OBS_T1),
        }
    )
    with _fast_fetcher(transport, cooldown_path=cd_path) as fetcher:
        docs = fetcher.fetch_order_pages("111-0000001-0000001")
    assert len(docs) == 3
    assert not cd_path.exists()


def test_r2_cooldown_lock_fallback_when_flock_unsupported_and_no_unlocked_unlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno as _errno

    from amazon_orders.fetch import cooldown as cooldown_mod

    def _enotsup(_fd: int, _op: int) -> None:
        raise OSError(_errno.ENOTSUP, "Operation not supported")

    monkeypatch.setattr(cooldown_mod.fcntl, "flock", _enotsup)
    monkeypatch.setattr(cooldown_mod, "_LOCK_TIMEOUT_SECONDS", 0.0)

    cd_path = tmp_path / "state" / "cooldown.json"
    cd_path.parent.mkdir()

    # 1. Fallback atomic lockfile serializes writes when flock raises ENOTSUP, leaving no lockfile behind.
    assert write_cooldown("http_429", cooldown_path=cd_path, wall_clock=lambda: WALL_T0, retry_after="864000") == (
        "2026-03-25T12:00:00Z",
        True,
    )
    assert [p.name for p in cd_path.parent.iterdir()] == ["cooldown.json"]

    # 2. When the fallback lockfile is held, a concurrent writer fails cleanly instead of racing unlocked.
    with cooldown_mod._state_lock(cd_path.parent):
        assert write_cooldown("http_429", cooldown_path=cd_path, wall_clock=lambda: WALL_T0) == (
            "2026-03-16T12:00:00Z",
            False,
        )
    assert json.loads(cd_path.read_text(encoding="utf-8"))["expires_at"] == "2026-03-25T12:00:00Z"

    # 3. Expired cooldown is NOT unlinked when lock acquisition fails (never unlinks unlocked).
    cd_path.write_text('{"expires_at":"2020-01-01T00:00:00Z","reason":"http_429"}\n', encoding="utf-8")
    with cooldown_mod._state_lock(cd_path.parent):
        check_cooldown(cd_path, wall_clock=lambda: WALL_T0)
    assert cd_path.is_file()


def test_r2_extra_info_only_status_code_on_main_request_triggers_cooldown() -> None:
    from amazon_orders.fetch.cdp import _MainDocumentHttpTracker

    tracker = _MainDocumentHttpTracker(session_id="S", main_frame_id="F1")
    # Subframe request + extra-info 503 must be ignored.
    tracker.observe(
        {
            "method": "Network.requestWillBeSent",
            "sessionId": "S",
            "params": {"requestId": "iframe-req", "frameId": "IFRAME", "type": "Document", "request": {"url": U_HIST}},
        }
    )
    tracker.observe(
        {
            "method": "Network.responseReceivedExtraInfo",
            "sessionId": "S",
            "params": {"requestId": "iframe-req", "statusCode": 503, "headers": RETRY_48H},
        }
    )
    assert tracker.objection is None

    # Main-frame request + extra-info-only 503 latches objection and Retry-After.
    tracker.observe(
        {
            "method": "Network.requestWillBeSent",
            "sessionId": "S",
            "params": {"requestId": "main-req", "frameId": "F1", "type": "Document", "request": {"url": U_HIST}},
        }
    )
    tracker.observe(
        {
            "method": "Network.responseReceivedExtraInfo",
            "sessionId": "S",
            "params": {"requestId": "main-req", "statusCode": 503, "headers": RETRY_48H},
        }
    )
    assert tracker.objection is not None
    assert (tracker.objection.code, tracker.objection.retry_after) == ("http_503", "172800")


def test_r2_oversized_page_structural_captcha_beyond_prefix_triggers_cooldown(tmp_path: Path) -> None:
    padded_captcha = (
        "<html><head><style>"
        + ("a{color:red;}" * 30)
        + '</style></head><body><form action="/errors/validateCaptcha">'
        + '<input id="captchacharacters" name="field-keywords"></form></body></html>'
    )
    assert len(padded_captcha) > 200

    cd_mock = tmp_path / "cd_mock.json"
    t = MockBrowserTransport({U_HIST: FetchedPage(url=U_HIST, html=padded_captcha, observed_at=OBS_T1)})
    with _fast_fetcher(t, max_html_bytes=200, cooldown_path=cd_mock) as fetcher:
        with pytest.raises(BrowserFetchError) as mock_exc:
            fetcher.fetch_list_pages()
    assert mock_exc.value.code == "captcha_detected"
    assert json.loads(cd_mock.read_text(encoding="utf-8"))["reason"] == "captcha_detected"

    cd_cdp = tmp_path / "cd_cdp.json"
    with FakeLoopbackCdpServer({U_HIST: (U_HIST, padded_captcha)}) as server:
        with _fast_fetcher(cdp_url=server.cdp_url, max_html_bytes=200, cooldown_path=cd_cdp) as fetcher:
            with pytest.raises(BrowserFetchError) as cdp_exc:
                fetcher.fetch_list_pages()
    assert cdp_exc.value.code == "captcha_detected"
    assert json.loads(cd_cdp.read_text(encoding="utf-8"))["reason"] == "captcha_detected"


def test_r2_stalled_captcha_page_without_load_event_triggers_cooldown(tmp_path: Path) -> None:
    cd_cap = tmp_path / "cd_cap.json"
    captcha_html = "<html><head><title>Robot Check</title></head><body><p>Enter the characters you see</p></body></html>"
    with FakeLoopbackCdpServer(
        {U_HIST: (U_HIST, captcha_html)},
        no_load_event_urls={U_HIST},
    ) as srv_cap:
        with _fast_fetcher(
            cdp_url=srv_cap.cdp_url,
            cooldown_path=cd_cap,
            navigation_timeout_seconds=0.15,
        ) as fetcher:
            with pytest.raises(BrowserFetchError) as cap_exc:
                fetcher.fetch_list_pages()
        assert srv_cap.closed_targets == srv_cap.created_targets
    assert cap_exc.value.code == "captcha_detected"
    assert json.loads(cd_cap.read_text(encoding="utf-8"))["reason"] == "captcha_detected"

    # A stalled ordinary page still raises browser_timeout with no cooldown.
    cd_ok = tmp_path / "cd_ok.json"
    with FakeLoopbackCdpServer(
        {U_HIST: (U_HIST, _history_html())},
        no_load_event_urls={U_HIST},
    ) as srv_ok:
        with _fast_fetcher(
            cdp_url=srv_ok.cdp_url,
            cooldown_path=cd_ok,
            navigation_timeout_seconds=0.15,
        ) as fetcher:
            with pytest.raises(BrowserFetchError) as to_exc:
                fetcher.fetch_list_pages()
        assert srv_ok.closed_targets == srv_ok.created_targets
    assert to_exc.value.code == "browser_timeout"
    assert not cd_ok.exists()



# ---------------------------------------------------------------------------
# 11. Issue #27 Round 3 Final Fix Regressions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("early_status", [200, 302])
def test_r3_extra_info_non_objection_does_not_mask_late_503(
    tmp_path: Path, early_status: int
) -> None:
    cd_path = tmp_path / f"cooldown_{early_status}.json"
    noise = [
        {
            "method": "Network.requestWillBeSent",
            "params": {
                "requestId": "req-target-1",
                "frameId": "F1",
                "type": "Document",
                "request": {"url": U_DIG},
            },
        },
        {
            "method": "Network.responseReceivedExtraInfo",
            "params": {
                "requestId": "req-target-1",
                "statusCode": early_status,
                "headers": {},
            },
        },
    ]
    with FakeLoopbackCdpServer(
        {U_DIG: (U_DIG, "")},
        nav_error_urls={U_DIG},
        nav_error_text="net::ERR_HTTP_RESPONSE_CODE_FAILURE",
        page_responses={U_DIG: (503, RETRY_48H)},
        network_noise=noise,
    ) as server:
        with _fast_fetcher(cdp_url=server.cdp_url, cooldown_path=cd_path) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_order_pages("D01-0000005-0000004")
        assert server.closed_targets == server.created_targets
    assert exc_info.value.code == "http_503"
    assert json.loads(cd_path.read_text(encoding="utf-8")) == {
        "expires_at": EXPIRY_48H,
        "reason": "http_503",
    }


@pytest.mark.parametrize(
    ("final_url", "html"),
    [
        pytest.param(
            "https://www.amazon.com/errors/validateCaptcha",
            "<html><body>Captcha</body></html>",
            id="captcha-url",
        ),
        pytest.param(
            U_DIG,
            "<html><head><title>Robot Check</title></head><body><p>Enter the characters you see</p></body></html>",
            id="captcha-dom",
        ),
    ],
)
def test_r3_early_200_extra_info_retry_after_survives_captcha_response(
    tmp_path: Path, final_url: str, html: str
) -> None:
    cd_path = tmp_path / "cooldown.json"
    noise = [
        {
            "method": "Network.requestWillBeSent",
            "params": {
                "requestId": "req-target-1",
                "frameId": "F1",
                "type": "Document",
                "request": {"url": U_DIG},
            },
        },
        {
            "method": "Network.responseReceivedExtraInfo",
            "params": {
                "requestId": "req-target-1",
                "statusCode": 200,
                "headers": RETRY_48H,
            },
        },
    ]
    with FakeLoopbackCdpServer(
        {U_DIG: (final_url, html)},
        page_responses={U_DIG: (200, {})},
        network_noise=noise,
    ) as server:
        with _fast_fetcher(cdp_url=server.cdp_url, cooldown_path=cd_path) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_order_pages("D01-0000005-0000004")
        assert server.closed_targets == server.created_targets
    assert exc_info.value.code == "captcha_detected"
    assert json.loads(cd_path.read_text(encoding="utf-8")) == {
        "expires_at": EXPIRY_48H,
        "reason": "captcha_detected",
    }


@pytest.mark.parametrize(
    "dialog_markup",
    [
        pytest.param(
            "<dialog open><h2>Human verification</h2><p>Verify that you are human</p><button>Continue</button></dialog>",
            id="native-open-dialog",
        ),
        pytest.param(
            '<div role="dialog"><p>Verifying you are human. This may take a few seconds.</p></div>',
            id="controlless-role-dialog",
        ),
        pytest.param(
            "<dialog open><p>Verifying you are human. Please wait.</p></dialog>",
            id="controlless-native-open-dialog",
        ),
    ],
)
def test_r3_native_open_and_controlless_verification_dialogs_inside_order_details(
    tmp_path: Path, dialog_markup: str
) -> None:
    cd_path = tmp_path / "cooldown.json"
    details_with_dialog = _fixture_html("order_details_digital.html").replace(
        "</main>",
        f"{dialog_markup}</main>",
    )
    transport = MockBrowserTransport(
        {U_DIG: FetchedPage(url=U_DIG, html=details_with_dialog, observed_at=OBS_T1)}
    )
    with _fast_fetcher(transport, cooldown_path=cd_path) as fetcher:
        with pytest.raises(BrowserFetchError) as exc_info:
            fetcher.fetch_order_pages("D01-0000005-0000004")
    assert exc_info.value.code == "captcha_detected"
    assert transport.visited_urls == [U_DIG]
    assert json.loads(cd_path.read_text(encoding="utf-8"))["reason"] == "captcha_detected"


def test_r3_ordinary_closed_and_item_row_dialogs_do_not_start_cooldown() -> None:
    base = _fixture_html("order_details_digital.html")
    harmless_pages = [
        base.replace(
            "</main>",
            "<dialog open><h2>Order help</h2><p>Need help with your digital order?</p><button>Close</button></dialog></main>",
        ),
        base.replace(
            "</main>",
            '<div role="dialog"><p>Loading order summary...</p></div></main>',
        ),
        base.replace(
            "</main>",
            "<dialog><h2>Human verification</h2><p>Verify that you are human</p><button>Continue</button></dialog></main>",
        ),
        base.replace(
            "</main>",
            '<div class="order-item"><div role="dialog"><p>Funny T-Shirt: Verify You Are Human</p></div></div></main>',
        ),
    ]
    for html in harmless_pages:
        check_fetched_page(FetchedPage(url=U_DIG, html=html, observed_at=OBS_T1), marketplace="www.amazon.com")


# ---------------------------------------------------------------------------
# 12. Issue #34: Checkpoint Pages & Unrecognized Redirects
# ---------------------------------------------------------------------------

U_DET = "https://www.amazon.com/gp/your-account/order-details?orderID=111-0000001-0000001"
U_UNKNOWN = "https://www.amazon.com/some/new-page?token=CANARY_URL_TOKEN"
ADDRESS_NOTE = "The page was www.amazon.com/some/new-page. "
CHECKPOINT_CANARIES = ("CANARY", "checkpoint", "tmms", "amazon.com", "I am human", "Check the box")
NAV = '<header id="navbar"><form action="/s" name="site-search"><input name="field-keywords"></form></header>'
# Synthetic page with only the structure described in issue #34: no title, iframe, or CAPTCHA wording.
CHECKPOINT_PAGE = f"""<html><head></head><body>{NAV}
  <div id="tmms-challenge"><h4>Check the box to continue.</h4>
    <form method="POST" action="/checkpoint/validate" id="checkpointForm">
      <input type="hidden" name="token" value="CANARY_FORM_TOKEN">
      <input type="checkbox" id="continueCheck"><label for="continueCheck">I am human</label>
      <button type="submit" disabled>Continue shopping</button>
    </form></div></body></html>"""
PLAIN_PAGE = f"<html><body>{NAV}<h1>Hello</h1><p>CANARY_PAGE_TEXT</p></body></html>"
SIGN_IN_PAGE = '<html><body><form name="signIn" action="/ap/signin"><input id="ap_password" type="password"></form></body></html>'


def _fetch_error(cooldown_path: Path, page: FetchedPage, **limits: Any) -> BrowserFetchError:
    """Load `page` as the answer to the first order-history request and return the error."""
    transport = MockBrowserTransport({U_HIST: page})
    with _fast_fetcher(transport, cooldown_path=cooldown_path, **limits) as fetcher:
        with pytest.raises(BrowserFetchError) as exc_info:
            fetcher.fetch_list_pages()
    assert transport.visited_urls == [U_HIST]
    return exc_info.value


def _cdp_fetch_error(cooldown_path: Path, final_url: str, html: str, *, stalled: bool = False, **limits: Any) -> BrowserFetchError:
    if stalled:
        limits["navigation_timeout_seconds"] = 0.15
    with FakeLoopbackCdpServer(
        {U_HIST: (final_url, html)}, no_load_event_urls={U_HIST} if stalled else None
    ) as server:
        with _fast_fetcher(cdp_url=server.cdp_url, cooldown_path=cooldown_path, **limits) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_list_pages()
        assert len(server.created_targets) == 1
        assert server.closed_targets == server.created_targets
    return exc_info.value


def _assert_cooldown(cooldown_path: Path, exc: BrowserFetchError, code: str) -> None:
    raw = cooldown_path.read_text(encoding="utf-8")
    assert exc.code == code
    assert json.loads(raw) == {"expires_at": "2026-03-16T12:00:00Z", "reason": code}
    assert "cooldown until 2026-03-16T12:00:00Z" in exc.message
    # Issue #46: only this one message shows an address, and only a cleaned one.
    assert (ADDRESS_NOTE in str(exc)) == (code == "unrecognized_redirect")
    shown = str(exc).replace(ADDRESS_NOTE, "")
    for canary in CHECKPOINT_CANARIES:
        assert canary not in shown
        assert canary not in raw


@pytest.mark.parametrize(
    ("final_url", "html", "code"),
    [
        pytest.param(U_UNKNOWN, CHECKPOINT_PAGE, "captcha_detected", id="checkpoint"),
        pytest.param(U_UNKNOWN, PLAIN_PAGE, "unrecognized_redirect", id="unrecognized"),
    ],
)
def test_i34_stop_writes_cooldown_and_next_run_never_connects(
    tmp_path: Path, final_url: str, html: str, code: str
) -> None:
    cd_path = tmp_path / "cooldown.json"
    _assert_cooldown(cd_path, _cdp_fetch_error(cd_path, final_url, html), code)

    with FakeLoopbackCdpServer({U_HIST: (U_HIST, _history_html())}) as server:
        with _fast_fetcher(cdp_url=server.cdp_url, cooldown_path=cd_path) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_list_pages()
        assert server.connections_accepted == 0
    assert exc_info.value.code == "cooldown_active"
    assert f"until 2026-03-16T12:00:00Z (reason: {code})" in exc_info.value.message


@pytest.mark.parametrize(
    ("url", "html"),
    [
        (U_HIST, CHECKPOINT_PAGE),
        (U_HIST, '<form action="/checkpoint/validate"></form>'),
        (U_HIST, '<form action=" HTTPS://www.amazon.com/Checkpoint/validate?x=1"></form>'),
        (U_HIST, '<form action="/%63heckpoint/validate"></form>'),
        (U_HIST, '<form action="/-/en/checkpoint/validate"></form>'),
        ("https://www.amazon.com/ap/signin", '<base href="/checkpoint/"><form action="validate"></form>'),
        ("https://www.amazon.com/ap/signin", '<base href="http://["><form action="/checkpoint/validate"></form>'),
        ("https://www.amazon.com/signin", '<form action="checkpoint/validate"></form>'),
        (U_HIST, '<div id="tmms-challenge"></div>'),
        (U_HIST, '<form id="checkpointForm"></form>'),
        (U_HIST, '<input type="checkbox" id="c"><label for="c">I am <b>human</b></label>'),
        (U_HIST, '<label><input type="checkbox"><span>I am human.</span></label>'),
        (U_HIST, '<input type="checkbox" aria-label="I am human">'),
        ("https://www.amazon.com/checkpoint/validate?x=1", PLAIN_PAGE),
        ("https://www.amazon.com/checkpoint", PLAIN_PAGE),
        ("https://www.amazon.com/-/en/checkpoint/validate", ""),
        ("https://www.amazon.com/ap/signin", CHECKPOINT_PAGE),
        (U_HIST, CHECKPOINT_PAGE + SIGN_IN_PAGE),
    ],
)
def test_i34_each_checkpoint_marker_starts_the_cooldown(tmp_path: Path, url: str, html: str) -> None:
    for name, limits in (("normal", {}), ("over_total", {"max_total_bytes": 1})):
        cd_path = tmp_path / f"{name}.json"
        exc = _fetch_error(cd_path, FetchedPage(url=url, html=html, observed_at=OBS_T1), **limits)
        _assert_cooldown(cd_path, exc, "captcha_detected")


@pytest.mark.parametrize(
    "marker",
    [
        '<form method="POST" action="/checkpoint/validate">',
        "<form action='https://www.amazon.com/checkpoint/validate'>",
        '<div id="tmms-challenge">',
        '<form id="checkpointForm">',
    ],
)
def test_i34_checkpoint_markers_beyond_the_oversized_prefix(tmp_path: Path, marker: str) -> None:
    html = f"<html><body>{'x' * 300}{marker}</body></html>"
    page = FetchedPage(url=U_HIST, html=html, observed_at=OBS_T1)
    mock_path, cdp_path = tmp_path / "mock.json", tmp_path / "cdp.json"
    _assert_cooldown(mock_path, _fetch_error(mock_path, page, max_html_bytes=200), "captcha_detected")
    _assert_cooldown(cdp_path, _cdp_fetch_error(cdp_path, U_HIST, html, max_html_bytes=200), "captcha_detected")


def test_i34_oversized_ordinary_page_starts_no_cooldown(tmp_path: Path) -> None:
    title = "I am human"
    html = _history_html(
        card_text=f'<label><input type="checkbox">{title}</label><input type="checkbox" aria-label="{title}">'
        '<form action="/gp/buyagain?next=/checkpoint/x"></form>' + "x" * 300
    )
    cd_path = tmp_path / "cooldown.json"
    for exc in (
        _fetch_error(cd_path, FetchedPage(url=U_HIST, html=html, observed_at=OBS_T1), max_html_bytes=200),
        _cdp_fetch_error(cd_path, U_HIST, html, max_html_bytes=200),
    ):
        assert exc.code == "page_too_large"
    assert not cd_path.exists()


def test_i34_checkpoint_survives_a_stalled_or_failed_load(tmp_path: Path) -> None:
    stalled = tmp_path / "stalled.json"
    _assert_cooldown(stalled, _cdp_fetch_error(stalled, U_HIST, CHECKPOINT_PAGE, stalled=True), "captcha_detected")

    # The page can't be read, so only the main document's address shows the check.
    failed = tmp_path / "failed.json"
    with FakeLoopbackCdpServer(
        {U_HIST: ("https://www.amazon.com/checkpoint/validate", CHECKPOINT_PAGE)},
        page_responses={U_HIST: (200, {})},
        eval_exception_urls={U_HIST},
    ) as server:
        with _fast_fetcher(cdp_url=server.cdp_url, cooldown_path=failed) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_list_pages()
    _assert_cooldown(failed, exc_info.value, "captcha_detected")


@pytest.mark.parametrize("title", ["I am human", "Check the box to continue"])
def test_i34_marker_text_in_order_content_or_hidden_does_not_count(title: str) -> None:
    checkbox = f'<label><input type="checkbox">{title}</label>'
    details = _fixture_html("order_details_standard.html")
    pages = [
        _history_html(card_text=checkbox),
        _history_html(card_text=f"<form>{checkbox}</form>"),
        _history_html(beside_cards=f'<input type="checkbox"><a href="/dp/B000FIX01A">{title}</a>'),
        _history_html(beside_cards=f'<div class="a-carousel">{checkbox}</div>'),
        _history_html(beside_cards=f'<div class="item">{checkbox}</div>'),
        _history_html(beside_cards=f'<input type="checkbox" aria-label="{title}">'),
        "<main id='orderDetails'>Order # 111-0000001-0000001"
        f"<form action='/returns'><div data-component='purchasedItems'>{checkbox}</div></form></main>",
        f"<table class='invoice-summary'><tr><td>{checkbox}</td></tr></table>",
        f"<div class='order-item'>{checkbox}</div>",
        f"<form><label><input type='checkbox'><a href='/dp/B000FIX01A'>{title}</a></label></form>",
        details.replace("Ceramic Mug", title),
        details.replace("Ceramic Mug", checkbox),
        f"<form>{details.replace('Ceramic Mug', checkbox)}</form>",
        f"<main id='orderDetails'>Order # 111-0000001-0000001 {checkbox}</main>",
        f"<h1>Order Details</h1><p>Order # 111-0000001-0000001</p>{checkbox}",
        f"<p>{title}</p>",
        f'<label><input type="checkbox">{title}: the novel</label>',
        f'<div style="display:none">{CHECKPOINT_PAGE}</div>',
        f"<script>const page = '{CHECKPOINT_PAGE}'</script>",
        '<form action="/gp/buyagain?next=/checkpoint/validate"></form>',
        '<form action="/gp/checkpoint-guide/"></form>',
        '<form action="checkpoint/save"><button>Save</button></form>',
        '<base href="/checkpoint/"><form><button>Save</button></form>',
    ]
    for html in pages:
        check_fetched_page(FetchedPage(url=U_HIST, html=html, observed_at=OBS_T1), marketplace="www.amazon.com")


@pytest.mark.parametrize(
    ("html", "limits"),
    [
        pytest.param(PLAIN_PAGE, {}, id="plain"),
        pytest.param("", {}, id="empty"),
        pytest.param(PLAIN_PAGE, {"max_html_bytes": 50}, id="oversized"),
        pytest.param(PLAIN_PAGE, {"max_total_bytes": 50}, id="over-total"),
    ],
)
def test_i34_unrecognized_redirect_starts_the_cooldown(tmp_path: Path, html: str, limits: dict[str, int]) -> None:
    cd_path = tmp_path / "cooldown.json"
    exc = _fetch_error(cd_path, FetchedPage(url=U_UNKNOWN, html=html, observed_at=OBS_T1), **limits)
    _assert_cooldown(cd_path, exc, "unrecognized_redirect")
    assert "does not recognize, which may be a human check" in exc.message


def test_i34_unrecognized_redirect_survives_oversized_and_stalled_loads(tmp_path: Path) -> None:
    oversized, stalled = tmp_path / "oversized.json", tmp_path / "stalled.json"
    exc = _cdp_fetch_error(oversized, U_UNKNOWN, PLAIN_PAGE, max_html_bytes=50)
    _assert_cooldown(oversized, exc, "unrecognized_redirect")
    exc = _cdp_fetch_error(stalled, U_UNKNOWN, PLAIN_PAGE, stalled=True)
    _assert_cooldown(stalled, exc, "unrecognized_redirect")


@pytest.mark.parametrize(
    ("html", "server_kwargs", "limits"),
    [
        pytest.param(PLAIN_PAGE, {"close_target_returns_false": True}, {}, id="cleanup"),
        pytest.param(
            '<div class="csd-encrypted-sensitive"></div>', {}, {"navigation_timeout_seconds": 0.25}, id="hydration"
        ),
        pytest.param(
            PLAIN_PAGE, {"eval_exception_urls": {U_HIST}, "page_responses": {U_HIST: (200, {})}}, {}, id="read"
        ),
        pytest.param(
            PLAIN_PAGE,
            {"corrupt_eval_frame_urls": {U_HIST}, "page_responses": {U_HIST: (200, {})}},
            {},
            id="connection",
        ),
    ],
)
@pytest.mark.parametrize(
    ("final_url", "cooldown"),
    [
        (U_UNKNOWN, True),
        (U_HIST, False),
        (U_DET, False),
        ("https://www.amazon.com/ap/signin", False),
        ("https://www.amazon.co.uk/some/page", False),
        ("https://evil.example/some/page", False),
    ],
)
def test_i34_unrecognized_address_outranks_later_load_failures(
    tmp_path: Path, final_url: str, cooldown: bool, html: str, server_kwargs: dict[str, Any], limits: dict[str, Any]
) -> None:
    cd_path = tmp_path / "cooldown.json"
    with FakeLoopbackCdpServer({U_HIST: (final_url, html)}, **server_kwargs) as server:
        with _fast_fetcher(cdp_url=server.cdp_url, cooldown_path=cd_path, **limits) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_list_pages()
    if cooldown:
        _assert_cooldown(cd_path, exc_info.value, "unrecognized_redirect")
    else:
        assert exc_info.value.code != "unrecognized_redirect"
        assert not cd_path.exists()


def test_i34_blank_reading_does_not_hide_an_unrecognized_address(tmp_path: Path) -> None:
    cd_path = tmp_path / "cooldown.json"
    with FakeLoopbackCdpServer(
        {U_HIST: (U_UNKNOWN, PLAIN_PAGE)},
        page_responses={U_HIST: (200, {})},
        response_order="before_reply",
        no_load_event_urls={U_HIST},
        stale_about_blank_urls={U_HIST},
    ) as server:
        with _fast_fetcher(
            cdp_url=server.cdp_url, cooldown_path=cd_path, navigation_timeout_seconds=0.25
        ) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_list_pages()
    _assert_cooldown(cd_path, exc_info.value, "unrecognized_redirect")


def test_i34_human_check_outranks_unrecognized_address_when_cleanup_fails(tmp_path: Path) -> None:
    cd_path = tmp_path / "cooldown.json"
    with FakeLoopbackCdpServer({U_HIST: (U_UNKNOWN, CHECKPOINT_PAGE)}, close_target_returns_false=True) as server:
        with _fast_fetcher(cdp_url=server.cdp_url, cooldown_path=cd_path) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_list_pages()
    _assert_cooldown(cd_path, exc_info.value, "captcha_detected")


@pytest.mark.parametrize("action", ["/challenge/validate", "/account/verify"])
def test_i34_verification_words_alone_are_sign_in_only_at_a_recognized_address(tmp_path: Path, action: str) -> None:
    # The usual header offers sign-in on every page, so it says nothing about this one.
    header = '<header><a href="/ap/signin">Hello, sign in</a></header>'
    html = f'{header}<h1>One more step</h1><form action="{action}"><input name="answer"><button>Continue</button></form>'
    unknown, known = tmp_path / "unknown.json", tmp_path / "known.json"
    exc = _fetch_error(unknown, FetchedPage(url=U_UNKNOWN, html=html, observed_at=OBS_T1))
    _assert_cooldown(unknown, exc, "unrecognized_redirect")
    assert _fetch_error(known, FetchedPage(url=U_HIST, html=html, observed_at=OBS_T1)).code == "auth_required"
    assert not known.exists()


@pytest.mark.parametrize(
    "html",
    [
        SIGN_IN_PAGE,
        '<form action="/ax/claim"><button>Go</button></form>',
        '<form action="/verify"><input name="email" type="email"></form>',
        '<form action="/verify"><input autocomplete="one-time-code"></form>',
        '<form action="/verify">Enter the verification code <input name="code"></form>',
        "<title>Amazon Sign-In</title><p>Hello</p>",
        '<form action="/challenge"><h1>Sign in</h1><input name="user"><button>Continue</button></form>',
        '<form action="/challenge"><input type="email" autocomplete="username"><button>Continue</button></form>',
        '<form action="/challenge"><label>Username <input name="username"></label><button>Go</button></form>',
        '<form action="/challenge"><input name="who"><input type="submit" value="Sign in"></form>',
        '<form action="/verify">Enter the OTP we sent <input name="code"><button>Continue</button></form>',
        '<form action="/verify"><input name="otp" inputmode="numeric"><button>Continue</button></form>',
        '<h1>Two-Step Verification</h1><form action="/verify"><label>Enter the code we sent to your phone'
        '<input name="code" inputmode="numeric"></label><button>Continue</button></form>',
    ],
)
def test_i34_real_sign_in_at_an_unrecognized_address_starts_no_cooldown(tmp_path: Path, html: str) -> None:
    cd_path = tmp_path / "cooldown.json"
    exc = _fetch_error(cd_path, FetchedPage(url=U_UNKNOWN, html=html, observed_at=OBS_T1))
    assert exc.code == "auth_required"
    assert not cd_path.exists()


def test_i34_unrecognized_redirect_honors_a_longer_retry_after(tmp_path: Path) -> None:
    cd_path = tmp_path / "cooldown.json"
    _fetch_error(cd_path, FetchedPage(url=U_UNKNOWN, html=PLAIN_PAGE, observed_at=OBS_T1, retry_after="172800"))
    assert json.loads(cd_path.read_text(encoding="utf-8"))["expires_at"] == EXPIRY_48H


@pytest.mark.parametrize(
    ("url", "html", "code"),
    [
        ("https://www.amazon.com/ap/signin", SIGN_IN_PAGE, "auth_required"),
        ("https://www.amazon.com/ap/mfa", "<p>Two-Step Verification</p>", "auth_required"),
        ("https://www.amazon.com/gp/some-sign-in", SIGN_IN_PAGE, "auth_required"),
        (U_DET, _history_html(), "unexpected_redirect"),
        ("https://www.amazon.com/gp/css/summary/print.html?orderID=x", "<p>Invoice</p>", "unexpected_redirect"),
        ("https://www.amazon.com/cpe/yourpayments/transactions", "<p>Hi</p>", "unexpected_redirect"),
        ("https://www.amazon.co.uk/some/page", PLAIN_PAGE, "off_marketplace_redirect"),
        ("https://evil.example/checkpoint/validate", CHECKPOINT_PAGE, "off_marketplace_redirect"),
        ("http://www.amazon.com/some/page", PLAIN_PAGE, "off_marketplace_redirect"),
        (U_HIST, "", "empty_page"),
    ],
)
def test_i34_ordinary_redirects_start_no_cooldown(tmp_path: Path, url: str, html: str, code: str) -> None:
    cd_path = tmp_path / "cooldown.json"
    assert _fetch_error(cd_path, FetchedPage(url=url, html=html, observed_at=OBS_T1)).code == code
    # The same redirects stay cooldown-free when a size limit ends the load first.
    if html:
        page = FetchedPage(url=url, html=html, observed_at=OBS_T1)
        assert _fetch_error(cd_path, page, max_total_bytes=1).code == "total_size_exceeded"
    assert not cd_path.exists()


@pytest.mark.parametrize("reason", ["http_429", "http_503", "captcha_detected", "unrecognized_redirect"])
def test_i34_cooldown_file_with_any_reason_blocks_until_it_expires(tmp_path: Path, reason: str) -> None:
    cd_path = tmp_path / "cooldown.json"
    cd_path.write_text(json.dumps({"expires_at": "2026-03-16T12:00:00Z", "reason": reason}), encoding="utf-8")
    with pytest.raises(BrowserFetchError) as exc_info:
        check_cooldown(cd_path, wall_clock=lambda: WALL_T0)
    assert exc_info.value.code == "cooldown_active"
    assert f"(reason: {reason})" in exc_info.value.message
    check_cooldown(cd_path, wall_clock=lambda: WALL_T0 + _dt.timedelta(days=2))
    assert not cd_path.exists()


# ---------------------------------------------------------------------------
# 13. Issue #46: The Address of an Unrecognized Page
# ---------------------------------------------------------------------------

UNRECOGNIZED_MESSAGE = (
    "Amazon sent a page that this tool does not recognize, which may be a human check; "
    "stopped immediately with no retry."
)
COOLDOWN_NOTE = " Browser fetching is in cooldown until 2026-03-16T12:00:00Z."


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        ("https://www.amazon.com/gp/some-page", "www.amazon.com/gp/some-page"),
        ("https://WWW.Amazon.com:443/", "www.amazon.com/"),
        ("https://www.amazon.com", "www.amazon.com"),
        ("https://www.amazon.co.uk/-/en/gp/some_page.html", "www.amazon.co.uk/-/en/gp/some_page.html"),
        # Query, fragment, credentials and path parameters
        ("https://www.amazon.com/gp/a?token=CANARY#CANARY", "www.amazon.com/gp/a"),
        ("https://www.amazon.com?token=CANARY", "www.amazon.com"),
        ("https://CANARY:CANARY@www.amazon.com/gp/a", "www.amazon.com/gp/a"),
        ("https://www.amazon.com/gp/a;sid=CANARY/CANARY/b", "www.amazon.com/gp/a"),
        ("https://www.amazon.com/gp/a/;CANARY?b", "www.amazon.com/gp/a/"),
        # The same, percent-encoded
        ("https://www.amazon.com/gp/a%3Ftoken/canary/b", "www.amazon.com/gp/…"),
        ("https://www.amazon.com/gp/a%3Bsid=x/canary/b", "www.amazon.com/gp/…"),
        ("https://www.amazon.com/gp/a%253Bsid/canary;b", "www.amazon.com/gp/…"),
        ("https://www.amazon.com/canary%40example.com/b", "www.amazon.com/…"),
        # Order numbers and other digits
        ("https://www.amazon.com/gp/111-0000001-0000001/b", "www.amazon.com/gp/…/b"),
        ("https://www.amazon.com/gp/order-D01-0000001-0000001.html", "www.amazon.com/gp/…"),
        ("https://www.amazon.com/gp/111%2D0000001%2D0000001", "www.amazon.com/gp/…"),
        ("https://www.amazon.com/gp/%31%31%31%31%31%31", "www.amazon.com/gp/…"),
        ("https://www.amazon.com/gp/id12345x", "www.amazon.com/gp/…"),
        ("https://www.amazon.com/gp/1-2-3-4-5", "www.amazon.com/gp/…"),
        ("https://www.amazon.com/gp/111/0000001/0000001", "www.amazon.com/gp/…/…/…"),
        # Shorter tokens and account IDs
        ("https://www.amazon.com/gp/token/TvpmUSaq-4EtY4sPGboUi_thhHaoxjLQ", "www.amazon.com/gp/token/…"),
        ("https://www.amazon.com/gp/verify/AbCdEfGhIjKl/b", "www.amazon.com/gp/verify/…/b"),
        ("https://www.amazon.com/gp/profile/A2XYZABCDEFGHI", "www.amazon.com/gp/profile/…"),
        ("https://www.amazon.com/gp/token/jzaqhkednwkltxjusxgupdfvqdkymehw", "www.amazon.com/gp/token/…"),
        (f"https://www.amazon.com/gp/{'a' * 16}.html/a-{'a' * 17}", f"www.amazon.com/gp/{'a' * 16}.html/…"),
        ("https://www.amazon.com/gp/deadbeefcafe4f", "www.amazon.com/gp/…"),
        # Long segments
        (f"https://www.amazon.com/gp/{'page-' * 8}/b", f"www.amazon.com/gp/{'page-' * 8}/b"),
        (f"https://www.amazon.com/gp/{'page-' * 8}x/b", "www.amazon.com/gp/…/b"),
        # Anything but lowercase letters and a few signs
        ("https://www.amazon.com/token=CANARY/b", "www.amazon.com/…/b"),
        ("https://www.amazon.com/canary@example.com/b", "www.amazon.com/…/b"),
        ("https://www.amazon.com/a\x1b[31mCANARY\x07/b", "www.amazon.com/…/b"),
        ("https://www.amazon.com/a%0D%0ACANARY/b", "www.amazon.com/…"),
        ("https://www.amazon.com/caf\u00e9/\u202eCANARY/\u0661/b", "www.amazon.com/…/…/…/b"),
        ("https://www.amazon.com/a\u2028CANARY/a\ud800/b\\CANARY", "www.amazon.com/…/…/…"),
    ],
)
def test_i46_page_address_leaves_out_anything_that_could_be_private(url: str, shown: str) -> None:
    assert redacted_page_address(url) == shown


@pytest.mark.parametrize("url", ["", "not an address", "https://[", "/gp/a", "https://evil.example/a"])
def test_i46_an_unreadable_address_leaves_the_message_as_it_was(url: str) -> None:
    address = redacted_page_address(url)
    assert address is None
    assert make_objection("unrecognized_redirect", page_address=address).message == UNRECOGNIZED_MESSAGE


@pytest.mark.parametrize("path", ["/abcdefg" * 100, "/" * 5000, "/A" * 1000])
def test_i46_page_address_stays_short_and_on_one_line(path: str) -> None:
    address = redacted_page_address(f"https://www.amazon.com{path}")
    assert address is not None
    assert len(address) == 120
    assert address.startswith("www.amazon.com/") and address.endswith("…")
    assert address.replace("…", "").isascii() and address.isprintable()


def test_i46_a_failed_load_names_the_page_the_tab_was_on_last() -> None:
    tracker = _MainDocumentHttpTracker()
    tracker.marketplace = "www.amazon.com"
    for url, address in (
        ("https://www.amazon.com/first?token=CANARY", "www.amazon.com/first"),
        ("https://www.amazon.com/second", "www.amazon.com/second"),
        ("about:blank", "www.amazon.com/second"),
        (U_HIST, None),
    ):
        tracker.note_page(url)
        assert tracker.unrecognized_redirect == (address is not None)
        assert tracker.page_address == address


def test_i46_only_the_unrecognized_page_message_shows_an_address() -> None:
    for code in ("http_429", "http_503", "captcha_detected"):
        assert "CANARY" not in make_objection(code, page_address="CANARY").message


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param({}, id="loaded"),
        pytest.param({"no_load_event_urls": {U_HIST}}, id="timed-out"),
        pytest.param({"close_target_returns_false": True}, id="cleanup"),
        pytest.param({"eval_exception_urls": {U_HIST}, "page_responses": {U_HIST: (200, {})}}, id="unreadable"),
    ],
)
def test_i46_error_names_the_page_but_the_cooldown_does_not(tmp_path: Path, failure: dict[str, Any]) -> None:
    final_url = f"https://www.amazon.com/gp/some-page/111-0000001-0000001/{'CANARY' * 8};CANARY?token=CANARY#CANARY"
    cd_path = tmp_path / "cooldown.json"
    with FakeLoopbackCdpServer({U_HIST: (final_url, PLAIN_PAGE)}, **failure) as server:
        with _fast_fetcher(
            cdp_url=server.cdp_url, cooldown_path=cd_path, navigation_timeout_seconds=0.25
        ) as fetcher:
            with pytest.raises(BrowserFetchError) as exc_info:
                fetcher.fetch_list_pages()
    assert exc_info.value.code == "unrecognized_redirect"
    assert exc_info.value.message == (
        f"{UNRECOGNIZED_MESSAGE} The page was www.amazon.com/gp/some-page/…/….{COOLDOWN_NOTE}"
    )

    assert json.loads(cd_path.read_text(encoding="utf-8")) == {
        "expires_at": "2026-03-16T12:00:00Z",
        "reason": "unrecognized_redirect",
    }
    with pytest.raises(BrowserFetchError) as refused:
        check_cooldown(cd_path, wall_clock=lambda: WALL_T0)
    assert refused.value.code == "cooldown_active"
    assert "some-page" not in refused.value.message and "www." not in refused.value.message
