"""Issues #43 and #45: opening and closing the tool's own Chrome Beta (stand-in launcher, synthetic data only)."""

from __future__ import annotations

from collections.abc import Iterator
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from typing import Any

import pytest

import amazon_orders.cli as cli_mod
import amazon_orders.fetch.cdp as cdp
import amazon_orders.fetch.own_browser as own_browser
from amazon_orders.fetch import BrowserFetchError, BrowserPageFetcher, resolve_default_cooldown_path, write_cooldown
from amazon_orders.fetch.urls import build_order_history_url

from test_fetch import FakeClock, FakeLoopbackCdpServer
from test_scroll import R1, STEPS, U_MAIN, U_R1, U_TX, _details, _history

SIGN_IN_HTML = (
    '<html><head><title>Amazon Sign-In</title></head><body><form name="signIn">'
    '<input type="password" id="ap_password"></form></body></html>'
)
CAPTCHA_HTML = (
    "<html><head><title>Robot Check</title></head><body>"
    "<h4>Enter the characters you see below</h4></body></html>"
)
PAGES = {U_MAIN: _history(R1), U_R1: _details(), U_TX: STEPS[0]["html"]}
BACKGROUND_TAB = {"url": "about:blank", "background": True}
WINDOW = {"url": "about:blank", "background": True, "newWindow": True}


def _profile() -> Path:
    return resolve_default_cooldown_path().parent / "chrome-beta-profile"


class FakeBeta:
    """Stands in for `open`: each launch starts a fake browser that writes the port file, as Chrome does."""

    def __init__(self) -> None:
        self.pages = dict(PAGES)
        self.server_args: dict[str, Any] = {"scroll_steps": {U_TX: STEPS}}
        self.launches: list[list[str]] = []
        self.servers: list[FakeLoopbackCdpServer] = []
        self.error: BaseException | None = None
        self.writes_port_file = True

    def __call__(self, chrome_args: list[str]) -> None:
        self.launches.append(chrome_args)
        if self.error is not None:
            raise self.error
        self.start()

    def start(self) -> FakeLoopbackCdpServer:
        server = FakeLoopbackCdpServer(
            {url: (url, html) for url, html in self.pages.items()},
            browser_id=f"id-{len(self.servers) + 1}",
            **self.server_args,
        )
        self.servers.append(server)
        if self.writes_port_file:
            self.write_port_file(server.port, server.browser_path)
        return server

    @staticmethod
    def write_port_file(port: int, path: str) -> None:
        _profile().mkdir(parents=True, exist_ok=True)
        (_profile() / "DevToolsActivePort").write_text(f"{port}\n{path}")


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture(autouse=True)
def _normal_ctrl_c() -> Iterator[None]:
    """A test run started in the background ignores SIGINT, which would hide what Ctrl-C does."""
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    yield
    signal.signal(signal.SIGINT, previous)


@pytest.fixture
def beta(monkeypatch: pytest.MonkeyPatch, clock: FakeClock) -> Iterator[FakeBeta]:
    class _FakeClockFetcher(BrowserPageFetcher):
        def __init__(self, **kwargs: Any) -> None:
            super().__init__(monotonic_clock=clock.monotonic, wall_clock=clock.wall, sleeper=clock.sleep, **kwargs)

    fake = FakeBeta()
    monkeypatch.setattr(cli_mod, "BrowserPageFetcher", _FakeClockFetcher)
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(own_browser, "open_chrome_beta", fake)
    monkeypatch.setattr(own_browser, "_UNCLEAR_WAIT_SECONDS", 0.5)
    monkeypatch.setattr(own_browser, "_START_WAIT_SECONDS", 0.5)
    monkeypatch.setattr(own_browser, "_QUIT_WAIT_SECONDS", 1.0)
    monkeypatch.setattr(cdp, "_SCROLL_ROWS_WAIT_SECONDS", 0.2)
    monkeypatch.setattr(cdp, "_HYDRATION_POLL_INTERVAL_SECONDS", 0.01)
    monkeypatch.delenv("AMAZON_ORDERS_HTML_DIR", raising=False)
    monkeypatch.delenv("AMAZON_ORDERS_CDP_URL", raising=False)
    yield fake
    for server in fake.servers:
        server.close()
        assert server.server_errors == []


def _run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    capsys.readouterr()
    with pytest.raises(SystemExit) as exit_info:
        cli_mod.main(argv)
    captured = capsys.readouterr()
    return int(exit_info.value.code or 0), captured.out, captured.err


LIST = ("list", "--source", "browser", "--since", "2026-01-05")


# ---------------------------------------------------------------------------
# Opening
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("argv", [LIST, ("get", R1, "--source", "browser")])
def test_a_run_opens_the_browser_and_quits_it(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], argv: tuple[str, ...]
) -> None:
    code, out, err = _run(capsys, *argv)
    assert code == 0, err
    assert '"kind":"order"' in out
    # `list` also reads a pending charge of an older order, which has no date.
    warnings = [line.split(":")[0] for line in err.splitlines() if not line.startswith("fetched page")]
    assert warnings == (["warning [undated_transactions]"] if argv[0] == "list" else [])
    assert len(beta.launches) == 1
    [server] = beta.servers
    assert server.has_quit
    assert server.quit_requests == 1
    assert server.tabs_without_window == []
    # Every page is closed, except the blank first window when no other window opens (`get`): quitting closes that.
    assert set(server.created_targets) - set(server.closed_targets) == ({"target-1"} if argv[0] == "get" else set())


def test_the_browser_gets_only_the_expected_flags_and_a_private_profile(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str]
) -> None:
    old_umask = os.umask(0)
    try:
        assert _run(capsys, *LIST)[0] == 0
    finally:
        os.umask(old_umask)
    assert beta.launches == [
        [
            "--remote-debugging-port=0",
            f"--user-data-dir={_profile()}",
            "--no-first-run",
            "--no-default-browser-check",
            "--no-startup-window",
        ]
    ]
    assert stat.S_IMODE(_profile().stat().st_mode) == 0o700


def test_an_existing_profile_is_made_private_and_a_symlink_is_refused(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _profile().mkdir(parents=True)
    _profile().chmod(0o755)
    assert _run(capsys, *LIST)[0] == 0
    assert stat.S_IMODE(_profile().stat().st_mode) == 0o700

    beta.launches.clear()
    elsewhere = tmp_path / "elsewhere"
    _profile().rename(elsewhere)
    _profile().symlink_to(elsewhere)
    code, out, err = _run(capsys, *LIST)
    assert (code, out) == (1, "")
    assert "error [browser_profile_unusable]" in err
    assert beta.launches == []


def test_bad_arguments_and_a_cooldown_come_before_the_browser(
    beta: FakeBeta, clock: FakeClock, capsys: pytest.CaptureFixture[str]
) -> None:
    for argv in (
        [*LIST, "--max-pages", "0"],
        [*LIST, "--marketplace", "evil.example"],
        ["list", "--source", "browser", "--since", "2026-02-01", "--before", "2026-01-01"],
        ["get", "not-an-amazon-order", "--source", "browser"],
    ):
        assert _run(capsys, *argv)[0] == 2
    write_cooldown("http_503", wall_clock=clock.wall)
    code, _out, err = _run(capsys, *LIST)
    assert code == 1
    assert "error [cooldown_active]" in err
    assert beta.launches == []
    assert not _profile().exists()


@pytest.mark.parametrize("by_env", [False, True])
def test_with_a_cdp_url_no_browser_is_opened_or_quit(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, by_env: bool
) -> None:
    beta.writes_port_file = False
    server = beta.start()
    if by_env:
        monkeypatch.setenv("AMAZON_ORDERS_CDP_URL", server.cdp_url)
        argv = LIST
    else:
        argv = (*LIST, "--cdp-url", server.cdp_url)
    code, _out, err = _run(capsys, *argv)
    assert code == 0, err
    assert server.scrolls  # the list was scrolled, still in a background tab
    assert server.created_params == [BACKGROUND_TAB] * len(server.created_params)
    assert server.quit_requests == 0
    assert beta.launches == []
    assert not _profile().exists()


def test_with_a_cdp_url_a_sign_in_page_opens_nothing_more(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str]
) -> None:
    beta.writes_port_file = False
    beta.pages[U_MAIN] = SIGN_IN_HTML
    server = beta.start()
    code, _out, err = _run(capsys, *LIST, "--cdp-url", server.cdp_url)
    assert code == 1
    assert "sign in manually in your local browser and retry" in err
    assert server.created_params == [BACKGROUND_TAB]
    assert server.quit_requests == 0


def test_a_browser_still_running_on_the_profile_is_used_and_then_quit(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str]
) -> None:
    server = beta.start()
    assert _run(capsys, *LIST)[0] == 0
    assert beta.launches == []
    assert server.has_quit


@pytest.mark.parametrize("left", ["no_page", "page_without_window", "page_in_window"])
def test_a_running_browser_gets_a_window_only_if_it_has_none(beta: FakeBeta, left: str) -> None:
    server = beta.start()
    if left != "no_page":
        server.created_targets.append("left")
    if left == "page_without_window":
        server.windowless_targets.add("left")
    with own_browser.OwnBrowserTransport() as transport:
        transport.fetch_url(U_MAIN)
        transport.fetch_url(U_R1)
    first = [] if left == "page_in_window" else [WINDOW]
    assert server.created_params == [*first, BACKGROUND_TAB, BACKGROUND_TAB]
    assert beta.launches == []
    assert server.has_quit


def _fail_first_window(monkeypatch: pytest.MonkeyPatch, error: BaseException, failing: str) -> None:
    send = cdp.CdpBrowserTransport._send_command

    def _send(self: Any, ws: Any, method: str, params: Any = None, **kwargs: Any) -> dict[str, Any]:
        if method == failing:
            raise error
        return send(self, ws, method, params, **kwargs)

    monkeypatch.setattr(cdp.CdpBrowserTransport, "_send_command", _send)


@pytest.mark.parametrize("failing", ["Target.getTargets", "Target.createTarget"])
@pytest.mark.parametrize("running", [False, True])
def test_without_a_first_window_the_run_ends_and_the_browser_quits(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, running: bool, failing: str
) -> None:
    if running:
        beta.start()
    _fail_first_window(monkeypatch, BrowserFetchError("cdp_command_failed", "refused"), failing)
    code, out, err = _run(capsys, *LIST)
    assert (code, out) == (1, "")
    assert "error [browser_window_failed]: The tool could not open a window in Chrome Beta; run" in err
    assert "warning" not in err
    [server] = beta.servers
    assert "Page.navigate" not in server.methods_seen
    assert server.has_quit


def test_no_page_loads_after_the_first_window_failed(beta: FakeBeta, monkeypatch: pytest.MonkeyPatch) -> None:
    with own_browser.OwnBrowserTransport() as transport:
        with monkeypatch.context() as patch:
            _fail_first_window(patch, BrowserFetchError("cdp_command_failed", "refused"), "Target.createTarget")
            with pytest.raises(BrowserFetchError):
                transport.fetch_url(U_MAIN)
        transport.fetch_url(U_MAIN)
    assert beta.servers[0].created_params == [WINDOW, BACKGROUND_TAB]


def test_a_browser_that_goes_away_during_a_run_is_not_reported_as_a_window_problem(beta: FakeBeta) -> None:
    with own_browser.OwnBrowserTransport() as transport:
        transport.fetch_url(U_MAIN)
        beta.servers[0].close()
        with pytest.raises(BrowserFetchError) as exc_info:
            transport.fetch_url(U_R1)
    assert exc_info.value.code == "cdp_connection_closed"


def test_ctrl_c_before_the_first_window_opens_quits_the_browser(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _fail_first_window(monkeypatch, KeyboardInterrupt(), "Target.createTarget")
    assert _run(capsys, *LIST)[0] == 130
    assert beta.servers[0].has_quit


@pytest.mark.parametrize("answer", ["nothing", "other_browser", "not_a_browser"])
def test_a_leftover_port_file_never_leads_to_another_program(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], answer: str
) -> None:
    with FakeLoopbackCdpServer({}, browser_id="other") as other, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = {"nothing": listener.getsockname()[1], "other_browser": other.port}.get(answer)
        if answer == "not_a_browser":
            other._version_redirect_to = "http://127.0.0.1:1/"
            port = other.port
        beta.write_port_file(port, "/devtools/browser/gone")
        assert _run(capsys, *LIST)[0] == 0
        assert other.methods_seen == []
    assert len(beta.launches) == 1
    assert beta.servers[0].has_quit


@pytest.mark.parametrize(
    "content", ["", "123", "0\n/devtools/browser/x", "99999\n/devtools/browser/x", "80\n/other", "x\ny\nz", "\xff" * 9000]
)
def test_an_unreadable_port_file_counts_as_no_browser(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], content: str
) -> None:
    _profile().mkdir(parents=True)
    (_profile() / "DevToolsActivePort").write_text(content, encoding="latin-1")
    assert _run(capsys, *LIST)[0] == 0
    assert len(beta.launches) == 1


def test_a_reconnect_goes_only_to_the_same_browser(beta: FakeBeta) -> None:
    server = beta.start()
    transport = cdp.CdpBrowserTransport(server.cdp_url, browser_path="/devtools/browser/another")
    with pytest.raises(BrowserFetchError) as exc_info:
        transport.fetch_url(U_MAIN)
    assert exc_info.value.code == "browser_replaced"
    assert server.methods_seen == []


def test_a_second_run_stops_and_leaves_the_browser_alone(beta: FakeBeta, capsys: pytest.CaptureFixture[str]) -> None:
    first = own_browser.OwnBrowserTransport()
    first.fetch_url(U_MAIN)
    code, out, err = _run(capsys, *LIST)
    assert (code, out) == (1, "")
    assert "error [browser_busy]" in err
    assert "another run" in err.lower()
    assert beta.servers[0].quit_requests == 0
    assert len(beta.launches) == 1
    first.close()
    assert beta.servers[0].has_quit
    assert _run(capsys, *LIST)[0] == 0


def test_a_killed_run_does_not_block_the_next(beta: FakeBeta, capsys: pytest.CaptureFixture[str]) -> None:
    server = beta.start()
    script = (
        "import sys, time\n"
        "from amazon_orders.fetch.own_browser import OwnBrowserTransport\n"
        "sys.platform = 'darwin'\n"
        "OwnBrowserTransport(launcher=lambda _args: sys.exit('nothing to open')).fetch_url(sys.argv[1])\n"
        "print('ready', flush=True)\n"
        "time.sleep(60)\n"
    )
    proc = subprocess.Popen([sys.executable, "-c", script, U_MAIN], stdout=subprocess.PIPE, text=True)
    try:
        assert proc.stdout is not None
        assert proc.stdout.readline() == "ready\n"
        assert "browser_busy" in _run(capsys, *LIST)[2]
    finally:
        proc.send_signal(signal.SIGKILL)
        proc.communicate()
    assert not server.has_quit
    assert _run(capsys, *LIST)[0] == 0
    assert beta.launches == []
    assert server.has_quit


def test_a_browser_that_never_answers_ends_the_run(beta: FakeBeta, capsys: pytest.CaptureFixture[str]) -> None:
    beta.writes_port_file = False
    code, out, err = _run(capsys, *LIST)
    assert (code, out) == (1, "")
    assert "error [browser_timeout]" in err
    assert "warning [browser_maybe_open]" in err
    assert beta.servers[0].methods_seen == []


def test_the_launcher_opens_chrome_beta_by_its_bundle_id(monkeypatch: pytest.MonkeyPatch) -> None:
    commands: list[list[str]] = []

    def _open(command: list[str]) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(own_browser, "_run_open", _open)
    own_browser.open_chrome_beta(["--flag"])
    assert commands == [["/usr/bin/open", "-n", "-g", "-b", "com.google.Chrome.beta", "--args", "--flag"]]


def test_a_cooldown_that_starts_while_a_run_waits_for_the_profile_is_respected(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    waiting = beta.start()  # left open for a sign-in
    flock = own_browser.fcntl.flock

    def _flock(fd: int, operation: int) -> None:
        flock(fd, operation)
        monkeypatch.setattr(own_browser.fcntl, "flock", flock)
        write_cooldown("http_503")  # by the run that had the lock until now

    monkeypatch.setattr(own_browser.fcntl, "flock", _flock)
    code, _out, err = _run(capsys, *LIST)
    assert code == 1
    assert "error [cooldown_active]" in err
    assert beta.launches == []
    assert waiting.methods_seen == []


def test_another_system_never_touches_a_browser(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    server = beta.start()
    monkeypatch.setattr(sys, "platform", "win32")
    code, _out, err = _run(capsys, *LIST)
    assert code == 1
    assert "error [browser_unsupported]" in err
    assert server.connections_accepted == 0


@pytest.mark.parametrize("written", ["", "/devtools/browser/i"])
def test_a_port_file_that_is_still_being_written_does_not_cause_a_launch(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], written: str
) -> None:
    beta.writes_port_file = False
    server = beta.start()
    beta.write_port_file(server.port, written)
    timer = threading.Timer(0.2, beta.write_port_file, (server.port, server.browser_path))
    timer.start()
    assert _run(capsys, *LIST)[0] == 0
    timer.join()
    assert beta.launches == []
    assert server.has_quit


@pytest.mark.parametrize("failure", ["browser_timeout", "browser_unreachable", "invalid_cdp_response"])
def test_a_running_browser_that_fails_to_answer_once_is_used(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    server = beta.start()
    connect = cdp.CdpBrowserTransport.connect
    attempts: list[float] = []

    def _slow_first(self: cdp.CdpBrowserTransport, *, deadline: float) -> None:
        attempts.append(deadline)
        if len(attempts) == 1:
            raise BrowserFetchError(failure, "no answer")
        connect(self, deadline=deadline)

    monkeypatch.setattr(cdp.CdpBrowserTransport, "connect", _slow_first)
    assert _run(capsys, *LIST)[0] == 0
    assert beta.launches == []
    assert server.has_quit


def test_a_running_browser_that_never_answers_gives_a_warning(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def _frozen(_self: cdp.CdpBrowserTransport, *, deadline: float) -> None:
        raise BrowserFetchError("browser_timeout", "no answer")

    beta.start()
    beta.error = BrowserFetchError("browser_launch_failed", "not opened")
    monkeypatch.setattr(cdp.CdpBrowserTransport, "connect", _frozen)
    code, _out, err = _run(capsys, *LIST)
    assert code == 1
    assert "error [browser_launch_failed]" in err
    assert err.count("warning [browser_maybe_open]") == 1


def test_malformed_json_at_a_leftover_address_is_not_a_browser(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    with FakeLoopbackCdpServer({}, browser_id="gone") as other:
        beta.write_port_file(other.port, other.browser_path)
        loads = cdp.json.loads
        monkeypatch.setattr(other, "_override_ws_url", 0)
        monkeypatch.setattr(
            cdp.json,
            "loads",
            lambda raw, **kwargs: loads("9" * 5000 if '"webSocketDebuggerUrl": 0' in str(raw) else raw, **kwargs),
        )
        code, _out, err = _run(capsys, *LIST)
    assert code == 0, err
    assert len(beta.launches) == 1


NO_APP = (
    "LSCopyApplicationURLsForBundleIdentifier() failed while trying to determine the application with "
    "bundle identifier com.google.Chrome.beta."
)


@pytest.mark.parametrize(
    ("platform", "stderr", "code", "mentions"),
    [
        ("darwin", NO_APP, "browser_missing", ["brew install --cask google-chrome@beta", "--cdp-url"]),
        (
            "darwin",
            "Unable to find application named 'x'",
            "browser_missing",
            ["brew install --cask google-chrome@beta", "--cdp-url"],
        ),
        ("darwin", "The application cannot be opened. CANARY", "browser_launch_failed", []),
        ("linux", None, "browser_unsupported", ["macOS", "--cdp-url"]),
    ],
)
def test_a_browser_that_cannot_be_opened_ends_the_run(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    platform: str,
    stderr: str | None,
    code: str,
    mentions: list[str],
) -> None:
    monkeypatch.delenv("AMAZON_ORDERS_CDP_URL", raising=False)
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(own_browser, "_run_open", lambda cmd: subprocess.CompletedProcess(cmd, 1, "", stderr or ""))
    exit_code, out, err = _run(capsys, *LIST)
    assert (exit_code, out) == (1, "")
    assert f"error [{code}]" in err
    assert all(text in err for text in mentions)
    assert "warning" not in err
    assert "CANARY" not in err


# ---------------------------------------------------------------------------
# Closing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("page", "code"), [(CAPTCHA_HTML, "captcha_detected"), ("<html><body>Unknown</body></html>", None)]
)
def test_the_browser_quits_after_a_human_check_or_an_error(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], page: str, code: str | None
) -> None:
    beta.pages[U_MAIN] = page
    exit_code, out, err = _run(capsys, *LIST)
    assert (exit_code, out) == (1, "")
    assert code is None or f"error [{code}]" in err
    assert beta.servers[0].has_quit
    assert beta.servers[0].created_params == [WINDOW, BACKGROUND_TAB]


def test_the_browser_quits_after_ctrl_c(
    beta: FakeBeta, clock: FakeClock, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def _interrupt(_seconds: float) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(clock, "sleep", _interrupt)
    assert _run(capsys, *LIST)[0] == 130
    assert beta.servers[0].has_quit


def test_ctrl_c_while_the_browser_starts_still_quits_it(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def _interrupted_launch(_chrome_args: list[str]) -> None:
        beta.start()
        raise KeyboardInterrupt

    monkeypatch.setattr(own_browser, "open_chrome_beta", _interrupted_launch)
    assert _run(capsys, *LIST)[0] == 130
    assert beta.servers[0].has_quit


@pytest.mark.parametrize("fails", [False, True])
def test_a_browser_that_does_not_quit_leaves_the_result_and_a_warning(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], fails: bool
) -> None:
    beta.server_args["ignore_quit"] = True
    if fails:
        beta.pages[U_MAIN] = CAPTCHA_HTML
    code, out, err = _run(capsys, *LIST)
    assert code == (1 if fails else 0)
    assert bool(out) is not fails
    assert ("error [captcha_detected]" in err) is fails
    assert err.count("warning [browser_still_open]") == 1


def test_a_browser_the_user_already_quit_gives_no_warning(beta: FakeBeta) -> None:
    warnings: list[str] = []
    transport = own_browser.OwnBrowserTransport(warning_callback=lambda code, _message: warnings.append(code))
    transport.fetch_url(U_MAIN)
    beta.servers[0].close()
    transport.close()
    transport.close()
    assert warnings == []
    with pytest.raises(BrowserFetchError):
        transport.fetch_url(U_MAIN)
    assert len(beta.launches) == 1


def test_one_failed_connection_does_not_count_as_quit(beta: FakeBeta, monkeypatch: pytest.MonkeyPatch) -> None:
    transport = own_browser.OwnBrowserTransport()
    transport.fetch_url(U_MAIN)
    assert transport._browser is not None
    transport._browser._reset_ws()  # so that quitting has to connect again
    discover = cdp._discover_browser_ws_endpoint

    def _reset_once(*_args: Any, **_kwargs: Any) -> Any:
        monkeypatch.setattr(cdp, "_discover_browser_ws_endpoint", discover)
        raise BrowserFetchError("browser_unreachable", "connection reset")

    monkeypatch.setattr(cdp, "_discover_browser_ws_endpoint", _reset_once)
    transport.close()
    assert beta.servers[0].has_quit


@pytest.mark.parametrize("ignores", [False, True])
def test_only_a_refused_connection_counts_as_quit(
    beta: FakeBeta, monkeypatch: pytest.MonkeyPatch, ignores: bool
) -> None:
    beta.server_args["ignore_quit"] = ignores
    warnings: list[str] = []
    transport = own_browser.OwnBrowserTransport(warning_callback=lambda code, _message: warnings.append(code))
    transport.fetch_url(U_MAIN)
    connect = socket.socket.connect
    resets = iter([True] * (1000 if ignores else 1))

    class _ResettingSocket(socket.socket):
        def connect(self, address: Any) -> None:
            if next(resets, False):
                raise ConnectionResetError
            connect(self, address)

    monkeypatch.setattr(socket, "socket", _ResettingSocket)
    transport.close()
    assert beta.servers[0].quit_requests >= 1
    assert beta.servers[0].has_quit is not ignores
    assert warnings == (["browser_still_open"] if ignores else [])


def test_no_free_socket_while_quitting_gives_a_warning(beta: FakeBeta, monkeypatch: pytest.MonkeyPatch) -> None:
    warnings: list[str] = []
    transport = own_browser.OwnBrowserTransport(warning_callback=lambda code, _message: warnings.append(code))
    transport.fetch_url(U_MAIN)
    assert transport._browser is not None
    transport._browser._reset_ws()

    def _no_socket(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("no buffer space available")

    monkeypatch.setattr(socket, "socket", _no_socket)
    transport.close()
    assert warnings == ["browser_still_open"]


def _ctrl_c_during_quit(monkeypatch: pytest.MonkeyPatch) -> None:
    quit_browser = cdp.CdpBrowserTransport.quit_browser

    def _interrupted(self: cdp.CdpBrowserTransport, *, timeout: float) -> bool:
        os.kill(os.getpid(), signal.SIGINT)
        time.sleep(0.05)
        return quit_browser(self, timeout=timeout)

    monkeypatch.setattr(cdp.CdpBrowserTransport, "quit_browser", _interrupted)


def test_ctrl_c_while_quitting_does_not_stop_the_quit_or_lose_the_result(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _ctrl_c_during_quit(monkeypatch)
    code, out, _err = _run(capsys, *LIST)
    assert code == 0
    assert '"kind":"order"' in out
    assert beta.servers[0].has_quit
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


def test_a_second_ctrl_c_while_the_browser_starts_still_quits_it(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    timers = [
        threading.Timer(0.2, os.kill, (os.getpid(), signal.SIGINT)),
        threading.Timer(0.4, beta.start),
    ]

    def _interrupted_launch(_chrome_args: list[str]) -> None:
        for timer in timers:
            timer.start()
        raise KeyboardInterrupt

    monkeypatch.setattr(own_browser, "open_chrome_beta", _interrupted_launch)
    code, _out, err = _run(capsys, *LIST)
    for timer in timers:
        timer.join()
    assert code == 130
    assert beta.servers[0].has_quit
    assert "warning" not in err


def test_waiting_for_a_late_browser_and_quitting_it_share_one_limit(beta: FakeBeta) -> None:
    beta.server_args["ignore_quit"] = True
    warnings: list[str] = []

    def _interrupted_launch(_chrome_args: list[str]) -> None:
        threading.Timer(0.6, beta.start).start()
        raise KeyboardInterrupt

    transport = own_browser.OwnBrowserTransport(
        launcher=_interrupted_launch, warning_callback=lambda code, _message: warnings.append(code)
    )
    with pytest.raises(KeyboardInterrupt):
        transport.fetch_url(U_MAIN)
    started = time.monotonic()
    transport.close()
    assert time.monotonic() - started < 1.0 + own_browser._MIN_QUIT_SECONDS + 0.4
    assert warnings == ["browser_still_open"]


def test_only_a_sign_in_keeps_the_browser_open_and_the_next_run_quits_it(
    beta: FakeBeta, clock: FakeClock, capsys: pytest.CaptureFixture[str]
) -> None:
    beta.pages[U_MAIN] = SIGN_IN_HTML
    code, out, err = _run(capsys, *LIST)
    assert (code, out) == (1, "")
    assert "error [auth_required]" in err
    assert "stays open" in err and "run the command again" in err
    assert "click Chrome Beta in the Dock" in err  # its window may be behind others
    assert "warning" not in err
    [server] = beta.servers
    assert server.created_params == [WINDOW, BACKGROUND_TAB, WINDOW]
    # The blank first window is closed too, or it would cover the sign-in.
    assert server.closed_targets == ["target-2", "target-1"]
    assert clock.sleeps == [5.0]  # the usual delay before the window's page load
    assert server.quit_requests == 0
    assert not resolve_default_cooldown_path().exists()

    server._pages[U_MAIN] = (U_MAIN, PAGES[U_MAIN])
    code, _out, err = _run(capsys, *LIST)
    assert code == 0, err
    assert len(beta.launches) == 1
    assert server.has_quit


def test_a_sign_in_page_met_later_in_the_run_keeps_the_browser_open(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str]
) -> None:
    beta.pages[U_R1] = SIGN_IN_HTML
    code, _out, err = _run(capsys, *LIST)
    assert code == 1
    assert "stays open" in err
    assert beta.servers[0].created_params[-1] == WINDOW
    assert beta.servers[0].quit_requests == 0


@pytest.mark.parametrize(
    ("status", "html", "code"),
    [
        (429, "", "http_429"),
        (503, "", "http_503"),
        (200, CAPTCHA_HTML, "captcha_detected"),
    ],
)
def test_an_objection_in_the_sign_in_window_starts_the_cooldown_and_quits(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], status: int, html: str, code: str
) -> None:
    beta.pages[U_R1] = SIGN_IN_HTML
    beta.pages[U_MAIN] = html or PAGES[U_MAIN]
    beta.server_args["page_responses"] = {U_MAIN: (status, {})}
    exit_code, out, err = _run(capsys, "get", R1, "--source", "browser")
    assert (exit_code, out) == (1, "")
    assert f"error [{code}]" in err
    assert "in cooldown until" in err
    assert "stays open" not in err
    assert beta.servers[0].created_params == [WINDOW, BACKGROUND_TAB, WINDOW]
    assert beta.servers[0].has_quit


def test_an_unknown_page_in_the_sign_in_window_starts_the_cooldown_and_quits(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str]
) -> None:
    beta.pages[U_R1] = SIGN_IN_HTML
    server = beta.start()
    server._pages[U_MAIN] = ("https://www.amazon.com/some/unknown/page", "<html><body>Hello</body></html>")
    exit_code, _out, err = _run(capsys, "get", R1, "--source", "browser")
    assert exit_code == 1
    assert "error [unrecognized_redirect]" in err
    assert "The page was www.amazon.com/some/unknown/page. Browser fetching is in cooldown until" in err
    assert resolve_default_cooldown_path().exists()
    assert server.has_quit


@pytest.mark.parametrize(
    "page",
    [("https://other.example/sign-in", SIGN_IN_HTML), (U_MAIN, "")],
    ids=["another-site", "empty"],
)
def test_a_sign_in_window_without_an_amazon_page_quits_the_browser(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], page: tuple[str, str]
) -> None:
    beta.pages[U_R1] = SIGN_IN_HTML
    server = beta.start()
    server._pages[U_MAIN] = page
    code, _out, err = _run(capsys, "get", R1, "--source", "browser")
    assert code == 1
    assert "error [auth_required]" in err
    assert "stays open" not in err and "run the command again" in err
    assert server.has_quit
    assert not resolve_default_cooldown_path().exists()


def test_a_sign_in_window_may_show_the_order_list(beta: FakeBeta, capsys: pytest.CaptureFixture[str]) -> None:
    beta.pages[U_R1] = SIGN_IN_HTML
    _code, _out, err = _run(capsys, "get", R1, "--source", "browser")
    assert "stays open" in err
    assert beta.servers[0].quit_requests == 0


def test_ctrl_c_before_the_sign_in_window_opens_quits_the_browser(
    beta: FakeBeta, clock: FakeClock, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def _interrupt(_seconds: float) -> None:
        raise KeyboardInterrupt

    beta.pages[U_MAIN] = SIGN_IN_HTML
    monkeypatch.setattr(clock, "sleep", _interrupt)
    assert _run(capsys, *LIST)[0] == 130
    assert beta.servers[0].has_quit


def test_a_sign_in_window_that_does_not_open_quits_the_browser(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def _fail(_self: Any, _url: str, **_kwargs: Any) -> None:
        raise BrowserFetchError("cdp_command_failed", "no window")

    beta.pages[U_MAIN] = SIGN_IN_HTML
    monkeypatch.setattr(cdp.CdpBrowserTransport, "open_window", _fail)
    code, _out, err = _run(capsys, *LIST)
    assert code == 1
    assert "error [auth_required]" in err
    assert "stays open" not in err
    assert beta.servers[0].has_quit


# ---------------------------------------------------------------------------
# Transactions page
# ---------------------------------------------------------------------------


def test_only_the_scrolled_transactions_list_gets_a_window(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _out, err = _run(capsys, *LIST)
    assert code == 0, err
    [server] = beta.servers
    assert len(server.scrolls) == 2
    # The first window, then main list, digital list and details in it, then the transactions list.
    assert server.created_params == [WINDOW] + [BACKGROUND_TAB] * 3 + [WINDOW]
    # The blank first window is closed before the transactions window opens.
    assert server.closed_targets == ["target-2", "target-3", "target-4", "target-1", "target-5"]


def test_pages_loaded_after_the_transactions_window_share_one_new_window(beta: FakeBeta) -> None:
    with own_browser.OwnBrowserTransport() as transport:
        transport.fetch_url(U_MAIN)
        transport.fetch_and_scroll(U_TX, check_page=lambda _page: None, should_scroll=lambda _page, _again: False)
        transport.fetch_url(U_R1)  # such as the next page of a list that has a link to it
        transport.fetch_url(U_R1)
    [server] = beta.servers
    assert server.created_params == [WINDOW, BACKGROUND_TAB, WINDOW, WINDOW, BACKGROUND_TAB, BACKGROUND_TAB]
    assert server.tabs_without_window == []


def test_a_window_the_user_closes_during_a_run_is_replaced(beta: FakeBeta) -> None:
    with own_browser.OwnBrowserTransport() as transport:
        transport.fetch_url(U_MAIN)
        beta.servers[0].closed_targets.append("target-1")
        transport.fetch_url(U_R1)
    assert beta.servers[0].created_params == [WINDOW, BACKGROUND_TAB, WINDOW, BACKGROUND_TAB]
    assert beta.servers[0].tabs_without_window == []


def test_only_the_tools_own_browser_has_its_other_pages_closed(beta: FakeBeta) -> None:
    server = _leave_two_pages_open(beta)
    with cdp.CdpBrowserTransport(server.cdp_url) as transport:
        transport.open_window(U_MAIN, check_page=lambda _page: None)
    assert server.created_params == [WINDOW]
    assert server.closed_targets == []


def _leave_two_pages_open(beta: FakeBeta) -> FakeLoopbackCdpServer:
    """A running browser with a sign-in window and a page that the user opened."""
    server = beta.start()
    server.created_targets += ["sign-in", "other"]
    return server


def test_nothing_covers_the_transactions_window_after_a_sign_in(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str]
) -> None:
    server = _leave_two_pages_open(beta)
    code, _out, err = _run(capsys, *LIST)
    assert code == 0, err
    assert len(server.scrolls) == 2
    # The other pages are closed just before the window opens, after the three pages in background tabs.
    assert server.closed_targets == ["target-1", "target-2", "target-3", "sign-in", "other", "target-4"]
    before_window = server.methods_seen[: len(server.methods_seen) - server.methods_seen[::-1].index("Target.createTarget")]
    assert before_window[-4:] == ["Target.getTargets", "Target.closeTarget", "Target.closeTarget", "Target.createTarget"]


def test_without_the_transactions_window_other_pages_stay_open(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str]
) -> None:
    server = _leave_two_pages_open(beta)
    assert _run(capsys, "list", "--source", "browser")[0] == 0
    assert not {"sign-in", "other"} & set(server.closed_targets)


def test_with_a_cdp_url_other_pages_stay_open(beta: FakeBeta, capsys: pytest.CaptureFixture[str]) -> None:
    server = _leave_two_pages_open(beta)
    code, _out, err = _run(capsys, *LIST, "--cdp-url", server.cdp_url)
    assert code == 0, err
    assert len(server.scrolls) == 2
    assert "Target.getTargets" not in server.methods_seen
    assert not {"sign-in", "other"} & set(server.closed_targets)


@pytest.mark.parametrize("failing", ["Target.getTargets", "sign-in"])
def test_a_page_that_cannot_be_closed_does_not_stop_the_run(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, failing: str
) -> None:
    send = cdp.CdpBrowserTransport._send_command

    def _send(self: Any, ws: Any, method: str, params: Any = None, **kwargs: Any) -> dict[str, Any]:
        closing = server.methods_seen.count("Page.navigate") == 3  # all tabs are done, and the window is next
        if closing and failing in (method, (params or {}).get("targetId")):
            raise BrowserFetchError("cdp_command_failed", "refused")
        return send(self, ws, method, params, **kwargs)

    monkeypatch.setattr(cdp.CdpBrowserTransport, "_send_command", _send)
    server = _leave_two_pages_open(beta)
    code, _out, err = _run(capsys, *LIST)
    assert code == 0, err
    assert len(server.scrolls) == 2
    assert ("other" in server.closed_targets) is (failing == "sign-in")


@pytest.mark.parametrize("argv", [("list", "--source", "browser"), ("get", R1, "--source", "browser")])
def test_a_transactions_list_that_is_not_scrolled_stays_in_a_background_tab(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str], argv: tuple[str, ...]
) -> None:
    assert _run(capsys, *argv)[0] == 0
    [server] = beta.servers
    assert server.scrolls == []
    assert server.created_params == [WINDOW] + [BACKGROUND_TAB] * (len(server.created_params) - 1)


def test_a_list_that_loads_nothing_more_still_ends_with_the_usual_warning(
    beta: FakeBeta, capsys: pytest.CaptureFixture[str]
) -> None:
    beta.server_args = {"scroll_steps": {U_TX: STEPS[:1]}}
    code, out, err = _run(capsys, *LIST)
    assert code == 0
    assert out
    assert "warning [transactions_incomplete]" in err
    assert beta.servers[0].has_quit


def test_the_readme_names_the_real_profile_folder_and_no_second_copy_of_chrome() -> None:
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    assert f"~/.local/state/amazon-orders/{_profile().name}" in readme
    assert "brew install --cask google-chrome@beta" in readme
    assert re.search(r"/Applications/Google\\? Chrome\.app", readme) is None


@pytest.mark.parametrize("xdg_state_home", [True, False])
def test_the_readme_sign_in_command_makes_a_profile_that_the_tool_accepts(
    beta: FakeBeta,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    xdg_state_home: bool,
) -> None:
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    [command] = [block for block in re.findall(r"```sh\n(.*?)```", readme, re.DOTALL) if "\nopen " in block]
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    if not xdg_state_home:
        monkeypatch.delenv("XDG_STATE_HOME")
    assert _profile().is_relative_to(tmp_path)
    assert not _profile().parent.exists()

    # A shell function stands in for `open`, so that no app can start.
    script = f'open() {{ printf "%s\\n" "$@"; }}\n{command}'
    result = subprocess.run(["/bin/sh", "-euc", script], capture_output=True, text=True, check=True)
    assert result.stdout.splitlines() == [
        "-n",
        "-b",
        "com.google.Chrome.beta",
        "--args",
        f"--user-data-dir={_profile()}",
        "--no-first-run",
        "--no-default-browser-check",
        build_order_history_url("www.amazon.com"),
    ]
    assert stat.S_IMODE(_profile().stat().st_mode) == 0o700

    code, _out, err = _run(capsys, *LIST)
    assert code == 0, err
    assert len(beta.launches) == 1
