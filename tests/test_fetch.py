"""Strictly offline unit and loopback-CDP integration tests for `amazon_orders.fetch`."""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import os
from pathlib import Path
import socket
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
    FetchedPage,
    check_fetched_page,
    validate_amazon_order_id,
    validate_amazon_url,
    validate_cdp_url,
    validate_cdp_ws_url,
    validate_marketplace,
)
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


# ---------------------------------------------------------------------------
# Mock In-Process Transport
# ---------------------------------------------------------------------------


class MockBrowserTransport:
    """In-process deterministic `BrowserTransport` double for unit tests."""

    def __init__(self, routes: dict[str, FetchedPage | Exception]) -> None:
        self._routes = dict(routes)
        self.visited_urls: list[str] = []
        self.closed = False

    def __enter__(self) -> MockBrowserTransport:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close(self) -> None:
        self.closed = True

    def fetch_url(self, url: str) -> FetchedPage:
        self.visited_urls.append(url)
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


def _ws_recv_client_frame(conn: socket.socket, buf: bytearray) -> tuple[int, bytes, bool]:
    def _read_n(n: int) -> bytes:
        while len(buf) < n:
            chunk = conn.recv(65536)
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
    ) -> None:
        self._pages = dict(pages)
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

        self.methods_seen: list[str] = []
        self.created_targets: list[str] = []
        self.closed_targets: list[str] = []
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
            else f"ws://127.0.0.1:{self.port}/devtools/browser/fake-browser-id"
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

    def _serve_ws(self, conn: socket.socket, buf: bytearray) -> None:
        sessions_to_target: dict[str, str] = {}
        target_urls: dict[str, str] = {}
        stale_emitted: set[str] = set()

        while not self._stop.is_set():
            try:
                opcode, payload, masked = _ws_recv_client_frame(conn, buf)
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
                    self.created_targets.append(tid)
                target_urls[tid] = params.get("url", "about:blank")
                self._send_json_text(conn, {"id": cmd_id, "result": {"targetId": tid}})

            elif method == "Target.attachToTarget":
                tid = params["targetId"]
                sid = f"session-{tid}"
                sessions_to_target[sid] = tid
                self._send_json_text(conn, {"id": cmd_id, "result": {"sessionId": sid}})

            elif method == "Page.enable":
                self._send_json_text(conn, {"id": cmd_id, "sessionId": session_id, "result": {}})

            elif method == "Page.navigate":
                tid = sessions_to_target[session_id]
                req_url = params["url"]
                target_urls[tid] = req_url
                if req_url in self._nav_error_urls:
                    self._send_json_text(
                        conn,
                        {
                            "id": cmd_id,
                            "sessionId": session_id,
                            "result": {"frameId": "F1", "errorText": "net::ERR_CONNECTION_REFUSED"},
                        },
                    )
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
                self._send_json_text(
                    conn,
                    {
                        "id": cmd_id,
                        "sessionId": session_id,
                        "result": {"result": {"type": "object", "value": {"url": final_url, "html": html}}},
                    },
                    fragment_size=self._fragment_eval_bytes,
                )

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

    with BrowserPageFetcher(transport) as fetcher:
        assert isinstance(fetcher, PageFetcher)
        records = get_order_snapshots(fetcher, "111-0000001-0000001")

    assert transport.closed is True
    assert transport.visited_urls == [url_details, url_invoice, url_tx]
    assert [r.kind for r in records] == ["order", "charge"]
    assert records[0].id == "111-0000001-0000001"
    # Invoice merged cleanly with details & transactions
    assert records[0].data.merchant is not None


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

    with BrowserPageFetcher(transport) as fetcher:
        records = list_snapshots(fetcher, since="2026-02-01", before="2026-03-01")

    # Early stop: page 3 never fetched; Jan 10 and Mar 10 details never fetched; transactions fetched ONCE!
    assert u_hist3 not in transport.visited_urls
    assert transport.visited_urls == [u_hist1, u_hist2, u_dig, u_twin, u_tx]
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

    with BrowserPageFetcher(transport) as fetcher:
        docs = fetcher.fetch_pages()

    assert transport.visited_urls == [u_hist, u_a, u_b, u_tx_a, u_tx_default]
    assert len(docs) == 5


def test_browser_fetcher_bounded_max_pages_and_byte_limits() -> None:
    p1 = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history">
      <article class="order-card"><div class="order-header">
        <span class="order-date">Order Placed: February 8, 2026</span>
        <span class="order-total">Total: $14.99</span>
        <span class="order-id">Order # D01-0000005-0000004</span>
      </div></article>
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
    with BrowserPageFetcher(t_pages, max_pages=1) as fetcher:
        with pytest.raises(BrowserFetchError) as page_lim_exc:
            fetcher.fetch_pages()
    assert page_lim_exc.value.code == "page_limit_exceeded"
    assert t_pages.visited_urls == [u_hist1]

    # 2. max_html_bytes exceeded fails closed
    t_big = MockBrowserTransport(
        {
            u_dig: FetchedPage(url=u_dig, html=_fixture_html("order_details_digital.html"), observed_at=OBS_T1),
        }
    )
    with BrowserPageFetcher(t_big, max_html_bytes=100) as fetcher:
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
    with BrowserPageFetcher(t_total, max_html_bytes=len(dig_html) + 100, max_total_bytes=len(dig_html) + 5) as fetcher:
        with pytest.raises(BrowserFetchError) as total_exc:
            fetcher.fetch_order_pages("D01-0000005-0000004")
    assert total_exc.value.code == "total_size_exceeded"

    # 4. Empty half-open window [d, d) makes zero browser calls (even when order_ids supplied)
    t_empty = MockBrowserTransport({})
    with BrowserPageFetcher(t_empty) as fetcher:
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
      </div></article>
      <a rel="next" href="/your-orders/orders">Loop Back</a>
    </main></body></html>"""
    t_cycle = MockBrowserTransport(
        {
            u_hist1: FetchedPage(url=u_hist1, html=p_cycle, observed_at=OBS_T1),
        }
    )
    with BrowserPageFetcher(t_cycle, max_pages=5) as fetcher:
        with pytest.raises(BrowserFetchError) as cyc_exc:
            fetcher.fetch_pages()
    assert cyc_exc.value.code == "pagination_cycle"

    # 6. max_orders exceeded fails closed
    t_max_ord = MockBrowserTransport(
        {
            u_hist1: FetchedPage(url=u_hist1, html=_fixture_html("order_history_multi.html"), observed_at=OBS_T1),
        }
    )
    with BrowserPageFetcher(t_max_ord, max_orders=1) as fetcher:
        with pytest.raises(BrowserFetchError) as ord_exc:
            fetcher.fetch_list_pages()
    assert ord_exc.value.code == "order_limit_exceeded"

    # 7. fetch_pages(order_ids=...) rejects bare string, deduplicates BEFORE max_orders, and enforces date bounds
    t_oids = MockBrowserTransport(
        {
            u_dig: FetchedPage(url=u_dig, html=_fixture_html("order_details_digital.html"), observed_at=OBS_T1),
            u_tx: FetchedPage(url=u_tx, html=empty_tx, observed_at=OBS_T1),
        }
    )
    with BrowserPageFetcher(t_oids, max_orders=1) as fetcher:
        with pytest.raises(BrowserFetchError) as bare_exc:
            fetcher.fetch_pages(order_ids="D01-0000005-0000004")  # type: ignore[arg-type]
        assert bare_exc.value.code == "invalid_filter"
        # Duplicate IDs deduplicated before max_orders=1 check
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
        with BrowserPageFetcher(cdp_url=server.cdp_url) as fetcher:
            records = get_order_snapshots(fetcher, "111-0000001-0000001")

        assert [r.kind for r in records] == ["order", "charge"]
        assert records[0].id == "111-0000001-0000001"
        assert server.all_client_frames_masked is True
        # Interleaved mid-fragmentation Ping received exact masked Pong reply
        assert server.pongs_received == [b"ping-canary-42"]
        # Every created ephemeral tab was closed!
        assert len(server.created_targets) == 2
        assert server.closed_targets == server.created_targets
        # NEVER requests cookies or storage!
        assert not any("cookie" in m.lower() for m in server.methods_seen)
        assert not any(m.startswith("Network.") for m in server.methods_seen)

    # Also test a single unfragmented > 65535-byte frame (64-bit RFC 6455 extended length)
    with FakeLoopbackCdpServer(
        {
            u_details: (u_details, large_details),
            u_tx: (u_tx, tx_html),
        },
        fragment_eval_bytes=0,
    ) as server_64:
        with BrowserPageFetcher(cdp_url=server_64.cdp_url) as fetcher:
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


def test_subprocess_cli_get_and_list_over_real_loopback_cdp_piped_to_validator() -> None:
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
        # 1. `amazon-orders get ... --cdp-url ... | amazon-orders-validate --stream -`
        p_get = subprocess.run(
            _cli_cmd() + ["get", "111-0000001-0000001", "--cdp-url", server.cdp_url],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_clean_env(),
            check=False,
        )
        assert p_get.returncode == 0, p_get.stderr.decode("utf-8", errors="replace")
        assert p_get.stderr == b""
        val_get = subprocess.run(
            _validate_cmd() + ["--stream", "-", "--expect-source", "amazon"],
            input=p_get.stdout,
            capture_output=True,
            check=False,
        )
        assert val_get.returncode == 0, val_get.stderr.decode("utf-8", errors="replace")
        summary_get = json.loads(val_get.stdout.decode("utf-8"))
        assert summary_get["ok"] is True
        assert summary_get["records_validated"] == 2

        # 2. `amazon-orders list --cdp-url ... --since ... --before ... | amazon-orders-validate --stream -`
        p_list = subprocess.run(
            _cli_cmd()
            + ["list", "--cdp-url", server.cdp_url, "--since", "2026-01-01", "--before", "2026-02-01"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_clean_env(),
            check=False,
        )
        assert p_list.returncode == 0, p_list.stderr.decode("utf-8", errors="replace")
        assert p_list.stderr == b""
        val_list = subprocess.run(
            _validate_cmd() + ["--stream", "-", "--expect-source", "amazon"],
            input=p_list.stdout,
            capture_output=True,
            check=False,
        )
        assert val_list.returncode == 0, val_list.stderr.decode("utf-8", errors="replace")
        summary_list = json.loads(val_list.stdout.decode("utf-8"))
        assert summary_list["ok"] is True
        assert summary_list["records_validated"] == 2

        # 3. `AMAZON_ORDERS_CDP_URL` env var infers browser mode cleanly
        p_env = subprocess.run(
            _cli_cmd() + ["list"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_clean_env({"AMAZON_ORDERS_CDP_URL": server.cdp_url}),
            check=False,
        )
        assert p_env.returncode == 0, p_env.stderr.decode("utf-8", errors="replace")
        assert p_env.stderr == b""
        assert len(p_env.stdout.decode("utf-8").splitlines()) == 2

        # Verify all ephemeral tabs across all 3 CLI invocations were closed cleanly!
        assert len(server.created_targets) > 0
        assert server.closed_targets == server.created_targets


def test_subprocess_cli_auth_captcha_and_unreachable_fail_closed_redacted() -> None:
    u_hist = "https://www.amazon.com/your-orders/orders"

    # 1. Auth redirect fails closed with exit 1, zero stdout, zero canary leak, tab closed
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
            env=_clean_env(),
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

    # 2. CAPTCHA challenge fails closed with exit 1, zero stdout, zero canary leak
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
            env=_clean_env(),
            check=False,
        )
        assert proc.returncode == 1
        assert proc.stdout == b""
        err = proc.stderr.decode("utf-8")
        assert "error [captcha_detected]:" in err
        assert "CANARY_CAP_999" not in err
        assert srv_cap.closed_targets == srv_cap.created_targets

    # 3. Unreachable local CDP port exits 1 cleanly with instant ECONNREFUSED
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        unused_port = s.getsockname()[1]
    proc_down = subprocess.run(
        _cli_cmd() + ["list", "--cdp-url", f"http://127.0.0.1:{unused_port}"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=_clean_env(),
        timeout=15,
        check=False,
    )
    assert proc_down.returncode == 1
    assert proc_down.stdout == b""
    assert "error [browser_unreachable]:" in proc_down.stderr.decode("utf-8")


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
    with BrowserPageFetcher(transport) as fetcher:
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
    with BrowserPageFetcher(t_unsup) as fetcher:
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
    with BrowserPageFetcher(t) as fetcher:
        recs = list_snapshots(fetcher, since="2025-06-01", before="2026-02-01")
    # Crawled months-3 -> year-2026 -> year-2025 -> year-2025 p2 (and skipped year-2024!),
    # recovered undated card's date from details page!
    assert t.visited_urls == [u_hist, u_y2026, u_y2025, u_y2025_p2, u_det, u_tx]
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
      </div></article>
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
    with BrowserPageFetcher(t_asc) as fetcher:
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
    with BrowserPageFetcher(t_ok) as fetcher:
        recs = get_order_snapshots(fetcher, "111-0000001-0000001")
    assert t_ok.visited_urls == [u_det, u_inv, u_tx_scoped]
    assert [r.kind for r in recs] == ["order", "charge"]

    # 2. Details returning a DIFFERENT order fails closed with order_mismatch!
    t_wrong_ord = MockBrowserTransport(
        {
            u_det: FetchedPage(url=u_det, html=_fixture_html("order_details_digital.html"), observed_at=OBS_T1),
        }
    )
    with BrowserPageFetcher(t_wrong_ord) as fetcher:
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
    with BrowserPageFetcher(t_bad_redir) as fetcher:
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
    with BrowserPageFetcher(t) as fetcher:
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
      </div></article>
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
    with BrowserPageFetcher(t_ok) as fetcher:
        recs = list_snapshots(fetcher)
    # Followed ?page=2 AND ignored hidden/carousel Next buttons on final page!
    assert t_ok.visited_urls == [u_hist, u_hist_p2, u_det, u_tx]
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
        with BrowserPageFetcher(t_bad) as fetcher:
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
    with BrowserPageFetcher(t_redir) as fetcher:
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
        with BrowserPageFetcher(t_tf) as fetcher:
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
      </div></article>
    </main></body></html>"""
    t_sing = MockBrowserTransport(
        {
            u_hist: FetchedPage(url=u_hist, html=p1_single, observed_at=OBS_T1),
            u_hist_p2: FetchedPage(url=u_hist_p2, html=p2_feb, observed_at=OBS_T1),
            u_dig: FetchedPage(url=u_dig, html=_fixture_html("order_details_digital.html"), observed_at=OBS_T1),
            u_tx: FetchedPage(url=u_tx, html=empty_tx, observed_at=OBS_T1),
        }
    )
    with BrowserPageFetcher(t_sing) as fetcher:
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
    with BrowserPageFetcher(t_tx_mismatch) as fetcher:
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
    with BrowserPageFetcher(t_inv_date) as fetcher:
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
    with BrowserPageFetcher(t_sub) as fetcher:
        with pytest.raises(BrowserFetchError) as sub_exc:
            fetcher.fetch_list_pages(since=_dt.date(2025, 1, 1), before=_dt.date(2026, 1, 1))
    assert sub_exc.value.code == "incomplete_history_window"

    # 2. Text-only "last 30 days" window rejects a 59-day query (OBS_T1 is 2026-03-15 -> 59 days earlier is 2026-01-15)
    hist_30d = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history"><p>0 orders placed in last 30 days</p></main></body></html>"""
    t_30d = MockBrowserTransport({u_hist: FetchedPage(url=u_hist, html=hist_30d, observed_at=OBS_T1)})
    with BrowserPageFetcher(t_30d) as fetcher:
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
    with BrowserPageFetcher(t_aria) as fetcher:
        fetcher.fetch_list_pages()
    assert t_aria.visited_urls == [u_hist, u_p2]

    hist_btn_next = """<!DOCTYPE html><html lang="en"><head><title>Your Orders</title></head><body>
    <main id="ordersContainer" class="order-history"><p>0 orders</p><button>Next</button></main></body></html>"""
    t_btn = MockBrowserTransport({u_hist: FetchedPage(url=u_hist, html=hist_btn_next, observed_at=OBS_T1)})
    with BrowserPageFetcher(t_btn) as fetcher:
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
    with BrowserPageFetcher(t_dup_oid) as fetcher:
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
    from amazon_orders.fetch.fetcher import DEFAULT_MAX_HISTORY_PAGES, DEFAULT_MAX_ORDERS

    assert DEFAULT_MAX_HISTORY_PAGES == 100
    assert DEFAULT_MAX_ORDERS == 1000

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
