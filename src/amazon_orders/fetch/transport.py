"""Runtime-checkable browser transport protocol and immutable `FetchedPage` result."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from amazon_orders.sources import _normalize_observed_at

from .errors import BrowserFetchError


@dataclass(frozen=True)
class FetchedPage:
    """Single in-memory page fetched from a local browser session.

    `repr()` intentionally omits both `html` and `url` so tracebacks and logs never leak
    page bodies, query parameters, or session markers.
    """

    url: str
    html: str
    observed_at: str
    http_status: int | None = None
    retry_after: str | None = None

    def __post_init__(self) -> None:
        for field_name, val in (("url", self.url), ("html", self.html)):
            if not isinstance(val, str):
                raise BrowserFetchError(
                    "invalid_fetched_page",
                    f"Fetched page {field_name} must be a string.",
                ) from None
            try:
                val.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                raise BrowserFetchError(
                    "invalid_fetched_page",
                    f"Fetched page {field_name} contains invalid UTF-8 surrogates.",
                ) from None
            if "\x00" in val:
                raise BrowserFetchError(
                    "invalid_fetched_page",
                    f"Fetched page {field_name} must not contain NUL bytes.",
                ) from None

        if not self.url.strip():
            raise BrowserFetchError(
                "invalid_fetched_page",
                "Fetched page URL must be non-empty.",
            ) from None

        if self.http_status is not None:
            if (
                isinstance(self.http_status, bool)
                or not isinstance(self.http_status, int)
                or self.http_status < 100
                or self.http_status > 599
            ):
                raise BrowserFetchError(
                    "invalid_fetched_page",
                    "Fetched page http_status must be an HTTP status code between 100 and 599.",
                ) from None

        if self.retry_after is not None:
            if not isinstance(self.retry_after, str):
                raise BrowserFetchError(
                    "invalid_fetched_page",
                    "Fetched page retry_after must be a string.",
                ) from None
            try:
                self.retry_after.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                raise BrowserFetchError(
                    "invalid_fetched_page",
                    "Fetched page retry_after contains invalid UTF-8 surrogates.",
                ) from None
            if "\x00" in self.retry_after or "\r" in self.retry_after or "\n" in self.retry_after:
                raise BrowserFetchError(
                    "invalid_fetched_page",
                    "Fetched page retry_after must not contain control characters.",
                ) from None

        try:
            normalized_ts = _normalize_observed_at(self.observed_at)
        except Exception:
            raise BrowserFetchError(
                "invalid_fetched_page",
                "Fetched page observed_at must be a valid RFC 3339 UTC timestamp.",
            ) from None
        object.__setattr__(self, "observed_at", normalized_ts)

    def __repr__(self) -> str:
        return (
            f"FetchedPage(observed_at={self.observed_at!r}, "
            f"html_length={len(self.html)}, http_status={self.http_status!r})"
        )


@runtime_checkable
class BrowserTransport(Protocol):
    """Minimal browser transport boundary implemented by `CdpBrowserTransport` and test doubles."""

    def fetch_url(self, url: str) -> FetchedPage:
        """Navigate an ephemeral browser tab to `url`, extract final URL + DOM HTML, and close the tab."""
        ...

    def close(self) -> None:
        """Close the underlying browser connection idempotently."""
        ...

    def __enter__(self) -> BrowserTransport:
        ...

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        ...


@runtime_checkable
class ScrollingBrowserTransport(BrowserTransport, Protocol):
    """Optional extra: a transport that can scroll the transactions list before the page is read."""

    def fetch_and_scroll(
        self,
        url: str,
        *,
        check_page: Callable[[FetchedPage], object],
        should_scroll: Callable[[FetchedPage, bool], bool],
    ) -> FetchedPage:
        """Load `url` like `fetch_url`, then scroll its transactions list to the end while `should_scroll` agrees.

        `should_scroll(page, waited)` is asked twice for each scroll. The first time, `waited` is false, and it
        waits for the delay if it agrees. Then the page is read again, and it is asked about that one with
        `waited` true. `check_page` gets every page read and raises to end the load. Neither is called for a
        page without a scrollable transactions list.
        """
        ...


@runtime_checkable
class SignInBrowserTransport(BrowserTransport, Protocol):
    """Optional extra: a transport whose browser can stay open for the user to sign in."""

    def open_for_sign_in(self, url: str, *, check_page: Callable[[FetchedPage], object]) -> None:
        """Load `url` in a window and keep the browser open after `close`, unless `check_page` raises."""
        ...


__all__ = [
    "BrowserTransport",
    "FetchedPage",
    "ScrollingBrowserTransport",
    "SignInBrowserTransport",
]
