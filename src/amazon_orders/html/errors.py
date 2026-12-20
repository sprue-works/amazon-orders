"""Redacted error types for stateless offline Amazon HTML parsing."""

from __future__ import annotations


class HtmlParseError(Exception):
    """Strictly redacted error raised on layout drift, malformed HTML, or validation failure.

    Never echoes raw HTML fragments, raw text nodes, file paths, card numbers, addresses,
    or session/cookie material.
    """

    def __init__(
        self,
        code: str,
        message: str,
        *,
        source_label: str | None = None,
        view: str | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.source_label = source_label
        self.view = view
        super().__init__(message)


__all__ = ["HtmlParseError"]
