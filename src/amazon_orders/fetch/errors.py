"""Strictly redacted error types for local browser-backed page fetching."""

from __future__ import annotations

from amazon_orders.sources import PageSourceError


class BrowserFetchError(PageSourceError):
    """Strictly redacted error raised by browser-backed page fetchers and transports.

    Subclasses `PageSourceError` so the CLI maps runtime browser failures to exit code 1
    without ever echoing raw HTML, URLs, cookies, credentials, or session tokens.
    """

    def __init__(
        self,
        code: str,
        message: str,
        *,
        source_label: str | None = None,
    ) -> None:
        super().__init__(code, message, source_label=source_label)


__all__ = ["BrowserFetchError"]
