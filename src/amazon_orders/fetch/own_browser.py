"""The tool's own browser: Chrome Beta on a profile of its own, opened for one run and quit after it.

Chrome picks its debugging port and writes it to `DevToolsActivePort` in the profile, together with an ID that is
new each time. That is the only profile file read here. A leftover file does no harm, because only the browser with
that ID is accepted.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

from .cdp import CdpBrowserTransport
from .cooldown import _ensure_state_parent_dir, check_cooldown, fcntl, resolve_default_cooldown_path
from .errors import BrowserFetchError
from .transport import FetchedPage

_BUNDLE_ID = "com.google.Chrome.beta"
_PROFILE_DIR_NAME = "chrome-beta-profile"
_PORT_FILE_NAME = "DevToolsActivePort"
_PORT_FILE_RE = re.compile(rb"([1-9]\d{0,4})\n(/devtools/browser/[A-Za-z0-9-]{1,100})\n?")
_OPEN_TIMEOUT_SECONDS = 30.0
_START_WAIT_SECONDS = 30.0
_UNCLEAR_WAIT_SECONDS = 10.0  # for a running browser that is slow, or a port file still being written
_QUIT_WAIT_SECONDS = 10.0
_MIN_QUIT_SECONDS = 1.0  # left for quitting when the browser was found only at the end of that wait
_POLL_SECONDS = 0.1

_CDP_URL_HINT = "or start a browser yourself and pass --cdp-url"


def _run_open(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=_OPEN_TIMEOUT_SECONDS,
        check=False,
    )


def open_chrome_beta(chrome_args: list[str]) -> None:
    """Open a new instance of Chrome Beta with `chrome_args`.

    `-g` alone does not keep it in the background: Chrome comes to the front when it opens its startup window.
    """
    try:
        result = _run_open(["/usr/bin/open", "-n", "-g", "-b", _BUNDLE_ID, "--args", *chrome_args])
    except subprocess.TimeoutExpired:
        return  # Chrome may still be starting, and the wait for it decides
    except OSError:
        raise BrowserFetchError("browser_launch_failed", "Chrome Beta could not be opened.") from None
    if result.returncode == 0:
        return
    if "LSCopyApplicationURLsForBundleIdentifier" in result.stderr or "Unable to find application" in result.stderr:
        raise BrowserFetchError(
            "browser_missing",
            f"Chrome Beta is not installed; run `brew install --cask google-chrome@beta`, {_CDP_URL_HINT}.",
        ) from None
    raise BrowserFetchError(
        "browser_launch_failed",
        "macOS could not open Chrome Beta; check that it opens by hand.",
    ) from None


def _read_port_file(profile_dir: Path) -> tuple[int, str] | None:
    """Return the port and browser path that Chrome wrote, or `None` without a usable port file."""
    try:
        fd = os.open(profile_dir / _PORT_FILE_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            raw = os.read(fd, 1024)
        finally:
            os.close(fd)
    except OSError:
        return None
    match = _PORT_FILE_RE.fullmatch(raw)
    if match is None or int(match[1]) > 65535:
        return None
    return int(match[1]), match[2].decode("ascii")


@contextmanager
def _ignore_ctrl_c() -> Iterator[None]:
    """Let the bounded wait for the browser to quit finish, so that Ctrl-C does not leave it open."""
    try:
        previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    except ValueError:  # not the main thread, which gets no Ctrl-C either
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)


class OwnBrowserTransport:
    """Browser transport that opens Chrome Beta at the first page load and quits it in `close`.

    Opening it that late means that bad arguments and an active cooldown are reported before.
    """

    def __init__(
        self,
        *,
        launcher: Callable[[list[str]], None] | None = None,
        warning_callback: Callable[[str, str], None] | None = None,
    ) -> None:
        self._launcher = launcher
        self._warning_callback = warning_callback
        self._profile_dir: Path | None = None
        self._lock_fd: int | None = None  # the open profile folder, locked for this run
        self._browser: CdpBrowserTransport | None = None
        self._launched = False
        self._unanswered = False  # something listens at the browser's port, but does not answer as it should
        self._keep_open = False
        self._closed = False

    def fetch_url(self, url: str) -> FetchedPage:
        """Load `url` in a background tab, first opening a window for it if the browser has none.

        There is none after the launch and after the transactions window closed, or if the user closed it.
        """
        browser = self._connected()
        try:
            browser.ensure_window()
        except BrowserFetchError as exc:
            if exc.code != "cdp_command_failed":
                raise  # such as a lost connection
            raise BrowserFetchError(
                "browser_window_failed",
                "The tool could not open a window in Chrome Beta; run the command again.",
            ) from None
        return browser.fetch_url(url)

    def fetch_and_scroll(
        self,
        url: str,
        *,
        check_page: Callable[[FetchedPage], object],
        should_scroll: Callable[[FetchedPage, bool], bool],
    ) -> FetchedPage:
        """Load `url` in a visible window, because Amazon does not load older charges in a hidden tab."""
        return self._connected().fetch_and_scroll(url, check_page=check_page, should_scroll=should_scroll)

    def open_for_sign_in(self, url: str, *, check_page: Callable[[FetchedPage], object]) -> None:
        """Load `url` in a window and keep the browser open after this run, unless `check_page` raises."""
        self._connected().open_window(url, check_page=check_page)
        self._keep_open = True

    def close(self) -> None:
        """Quit the browser, unless it stays open for a sign-in, and let the next run use the profile."""
        self._closed = True
        try:
            if self._lock_fd is not None and not self._keep_open:
                with _ignore_ctrl_c():
                    self._quit()
        finally:
            if self._browser is not None:
                self._browser.close()
                self._browser = None
            if self._lock_fd is not None:
                os.close(self._lock_fd)
                self._lock_fd = None

    def __enter__(self) -> OwnBrowserTransport:
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()

    def _connected(self) -> CdpBrowserTransport:
        if self._closed:
            raise BrowserFetchError("transport_closed", "Browser transport has already been closed.") from None
        if self._browser is None:
            if sys.platform != "darwin":
                raise BrowserFetchError(
                    "browser_unsupported",
                    f"Opening Chrome Beta works only on macOS; use saved HTML pages, {_CDP_URL_HINT}.",
                ) from None
            self._lock_profile()
            if not self._find_browser(wait=_UNCLEAR_WAIT_SECONDS, starting=False):
                self._launch()
        assert self._browser is not None
        return self._browser

    def _lock_profile(self) -> None:
        """Create the profile folder if needed and lock it. The system drops the lock when this process ends."""
        if self._lock_fd is not None:
            return
        profile_dir = resolve_default_cooldown_path().parent / _PROFILE_DIR_NAME
        try:
            for folder in (profile_dir.parent, profile_dir):
                _ensure_state_parent_dir(folder, enforce_owner_mode=True)
            fd = os.open(profile_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fchmod(fd, 0o700)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                check_cooldown()  # again, because the run that had the lock may have started one
            except BaseException:
                os.close(fd)
                raise
        except BlockingIOError:
            raise BrowserFetchError(
                "browser_busy",
                "Another run is using the tool's Chrome Beta; wait for it to finish, then run the command again.",
            ) from None
        except OSError:
            raise BrowserFetchError(
                "browser_profile_unusable",
                "The browser profile folder in the user state directory cannot be used; check its permissions.",
            ) from None
        self._profile_dir = profile_dir
        self._lock_fd = fd

    def _launch(self) -> None:
        self._launched = True
        try:
            (self._launcher or open_chrome_beta)(
                [
                    "--remote-debugging-port=0",
                    f"--user-data-dir={self._profile_dir}",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--no-startup-window",  # it would take the focus; `ensure_window` opens one that does not
                ]
            )
        except BrowserFetchError:
            self._launched = False
            raise
        if not self._find_browser(wait=_START_WAIT_SECONDS, starting=True):
            raise BrowserFetchError(
                "browser_timeout",
                f"Chrome Beta did not answer within {_START_WAIT_SECONDS:g} seconds; "
                "quit the copy this tool opened, if there is one, and run the command again.",
            ) from None

    def _find_browser(self, *, wait: float, starting: bool) -> bool:
        """Connect to the browser named in the port file, trying for up to `wait` seconds.

        Unless it is `starting`, stop as soon as it is clear that no browser is running there: there is no
        port file, or nothing listens at its port.
        """
        assert self._profile_dir is not None
        deadline = time.monotonic() + wait
        while True:
            unclear = (self._profile_dir / _PORT_FILE_NAME).exists()
            found = _read_port_file(self._profile_dir)
            if found is not None:
                port, browser_path = found
                browser = CdpBrowserTransport(
                    f"http://127.0.0.1:{port}", browser_path=browser_path, own_browser=True
                )
                try:
                    browser.connect(deadline=deadline)
                except BrowserFetchError as exc:
                    browser.close()
                    unclear = not browser.is_gone(deadline=deadline)
                    self._unanswered = unclear and exc.code != "browser_replaced"
                else:
                    self._browser = browser
                    return True
            if time.monotonic() >= deadline or not (starting or unclear):
                return False
            time.sleep(_POLL_SECONDS)

    def _quit(self) -> None:
        deadline = time.monotonic() + _QUIT_WAIT_SECONDS
        if self._browser is None and not self._find_browser(wait=_QUIT_WAIT_SECONDS, starting=self._launched):
            if self._launched or self._unanswered:
                self._warn(
                    "browser_maybe_open",
                    "Chrome Beta did not answer and may still be starting or open; if it is, quit it by hand, "
                    "or the next run will use it.",
                )
            return
        assert self._browser is not None
        if not self._browser.quit_browser(timeout=max(_MIN_QUIT_SECONDS, deadline - time.monotonic())):
            self._warn(
                "browser_still_open",
                "the Chrome Beta that this tool uses did not quit; quit it by hand, or the next run will use it.",
            )

    def _warn(self, code: str, message: str) -> None:
        if self._warning_callback is not None:
            self._warning_callback(code, message)


__all__ = ["OwnBrowserTransport", "open_chrome_beta"]
