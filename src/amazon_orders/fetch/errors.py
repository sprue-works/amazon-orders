"""Strictly redacted error types for local browser-backed page fetching."""

from __future__ import annotations

from amazon_orders.sources import PageSourceError


class BrowserFetchError(PageSourceError):
    """Strictly redacted error raised by browser-backed page fetchers and transports.

    Subclasses `PageSourceError` so the CLI maps runtime browser failures to exit code 1
    without ever echoing raw HTML, URLs, cookies, credentials, or session tokens. Only the
    `unrecognized_redirect` message names a page, by its redacted address.
    """

    def __init__(
        self,
        code: str,
        message: str,
        *,
        source_label: str | None = None,
    ) -> None:
        super().__init__(code, message, source_label=source_label)


class AmazonObjectionError(BrowserFetchError):
    """Amazon objected (HTTP 429/503 or a human-verification page); the run must stop and cool down.

    `retry_after` carries only the raw `Retry-After` response header value, if one was seen.
    """

    def __init__(self, code: str, message: str, *, retry_after: str | None = None) -> None:
        super().__init__(code, message)
        self.retry_after = retry_after


__all__ = ["AmazonObjectionError", "BrowserFetchError"]
