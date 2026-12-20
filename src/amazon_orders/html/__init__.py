"""Stateless offline Amazon HTML parser and single-invocation view combiner."""

from .combiner import combine_views, parse_pages
from .detectors import detect_view
from .errors import HtmlParseError
from .parsers import parse_page
from .types import ParsedOrderLink, ParsedOrderView, ParsedPage, ParsedTransactionRow

__all__ = [
    "HtmlParseError",
    "ParsedOrderLink",
    "ParsedOrderView",
    "ParsedPage",
    "ParsedTransactionRow",
    "combine_views",
    "detect_view",
    "parse_page",
    "parse_pages",
]
