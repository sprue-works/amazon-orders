"""Stateless snapshot query layer over any pluggable `PageFetcher`.

Pure Python library module (independent of Cyclopts / CLI parsing) implementing
`get_order_snapshots` and `list_snapshots` with upfront argument validation,
deterministic ordering, deduplicated connected transactions, ContractValidator
verification, and strictly redacted error messages.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
import datetime as _dt
from typing import Any
import unicodedata

from amazon_orders.contract import (
    ChargeData,
    ContractValidator,
    OrderData,
    RefundData,
    SnapshotRecord,
    create_contract_validator,
    serialize_jsonl,
)
from amazon_orders.contract.models import _validate_namespace
from amazon_orders.contract.validator import _is_valid_rfc3339_date
from amazon_orders.html import parse_pages
from amazon_orders.sources import (
    LocalHtmlSource,
    PageDocument,
    PageFetcher,
    PageSourceError,
)

_VALIDATOR: ContractValidator | None = None


def _get_validator() -> ContractValidator:
    global _VALIDATOR
    if _VALIDATOR is None:
        _VALIDATOR = create_contract_validator()
    return _VALIDATOR


class QueryError(Exception):
    """Strictly redacted error raised by stateless snapshot query functions.

    Never echoes raw user tokens, raw order IDs, raw dates, file paths, or HTML.
    """

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


class QueryArgumentError(QueryError):
    """Redacted validation error for invalid query arguments (maps to CLI exit code 2)."""


class OrderNotFoundError(QueryError):
    """Redacted error raised when a requested order is absent from fetched pages."""


def _ensure_utf8_no_nul(value: str, *, error_code: str, message: str) -> str:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise QueryArgumentError(error_code, message) from None
    if "\x00" in value:
        raise QueryArgumentError(error_code, message) from None
    return value


def _has_disallowed_control_char(value: str) -> bool:
    for ch in value:
        cat = unicodedata.category(ch)
        if cat[0] == "C" or cat in {"Zl", "Zp"}:
            return True
    return False


def validate_order_id(order_id: str) -> str:
    """Validate and normalize a requested order identifier without echoing raw input."""
    msg = "Invalid order ID: expected a non-empty string without control characters."
    if not isinstance(order_id, str):
        raise QueryArgumentError("invalid_order_id", msg) from None
    _ensure_utf8_no_nul(order_id, error_code="invalid_order_id", message=msg)
    if _has_disallowed_control_char(order_id):
        raise QueryArgumentError("invalid_order_id", msg) from None
    if not order_id.strip():
        raise QueryArgumentError("invalid_order_id", msg) from None
    return order_id.strip(" ")


def parse_query_date(
    value: str | _dt.date | None,
    *,
    flag_name: str = "date",
) -> _dt.date | None:
    """Validate an optional RFC 3339 calendar date (`YYYY-MM-DD`) or `datetime.date`."""
    if value is None:
        return None
    msg = f"Invalid {flag_name} date: expected an RFC 3339 calendar date (YYYY-MM-DD)."
    if isinstance(value, bool) or isinstance(value, _dt.datetime):
        raise QueryArgumentError("invalid_date", msg) from None
    if isinstance(value, _dt.date):
        return value
    if not isinstance(value, str):
        raise QueryArgumentError("invalid_date", msg) from None
    _ensure_utf8_no_nul(value, error_code="invalid_date", message=msg)
    if not _is_valid_rfc3339_date(value):
        raise QueryArgumentError("invalid_date", msg) from None
    return _dt.date.fromisoformat(value)


def validate_date_range(
    since: str | _dt.date | None,
    before: str | _dt.date | None,
) -> tuple[_dt.date | None, _dt.date | None]:
    """Validate optional half-open `[since, before)` RFC 3339 calendar date bounds."""
    since_date = parse_query_date(since, flag_name="--since")
    before_date = parse_query_date(before, flag_name="--before")
    if since_date is not None and before_date is not None and since_date >= before_date:
        raise QueryArgumentError(
            "invalid_date_range",
            "Invalid date range: --since must be strictly earlier than --before "
            "(half-open [since, before)).",
        ) from None
    return since_date, before_date


def _validate_source_namespace(source: str) -> str:
    if not isinstance(source, str):
        raise QueryArgumentError(
            "invalid_source",
            "Invalid source: expected a valid v1 contract namespace identifier.",
        ) from None
    try:
        _validate_namespace(source)
    except ValueError:
        raise QueryArgumentError(
            "invalid_source",
            "Invalid source: expected a valid v1 contract namespace identifier.",
        ) from None
    return source


def _validate_fetcher(fetcher: Any) -> None:
    if not isinstance(fetcher, PageFetcher):
        raise QueryArgumentError(
            "invalid_fetcher",
            "fetcher must implement the PageFetcher protocol.",
        ) from None


def _coerce_page_documents(raw_docs: Any) -> tuple[PageDocument, ...]:
    if isinstance(raw_docs, (str, bytes, bytearray)) or not isinstance(raw_docs, Iterable):
        raise PageSourceError(
            "invalid_document",
            "PageFetcher returned an invalid page collection.",
        ) from None
    docs = tuple(raw_docs)
    for item in docs:
        if not isinstance(item, PageDocument):
            raise PageSourceError(
                "invalid_document",
                "PageFetcher returned a non-PageDocument item.",
            ) from None
    return docs


def _charge_connects_to_orders(record: SnapshotRecord, order_ids: set[str]) -> bool:
    if record.kind != "charge" or not isinstance(record.data, ChargeData):
        return False
    links = record.data.links
    if links.orders and any(link.order_id in order_ids for link in links.orders):
        return True
    if links.lines and any(link.order_id in order_ids for link in links.lines):
        return True
    if links.delivery_groups and any(link.order_id in order_ids for link in links.delivery_groups):
        return True
    return False


def _refund_connects_to_orders_or_charges(
    record: SnapshotRecord,
    order_ids: set[str],
    charge_ids: set[str],
) -> bool:
    if record.kind != "refund" or not isinstance(record.data, RefundData):
        return False
    links = record.data.links
    if links.orders and any(link.order_id in order_ids for link in links.orders):
        return True
    if links.lines and any(link.order_id in order_ids for link in links.lines):
        return True
    if links.delivery_groups and any(link.order_id in order_ids for link in links.delivery_groups):
        return True
    if links.charges and any(link.charge_id in charge_ids for link in links.charges):
        return True
    return False


def _select_connected_transactions(
    all_records: Sequence[SnapshotRecord],
    target_order_ids: set[str],
) -> tuple[list[SnapshotRecord], list[SnapshotRecord]]:
    """Select deduplicated charges and refunds connected to `target_order_ids`."""
    if not target_order_ids:
        return [], []

    seen_charges: set[tuple[str, str, str]] = set()
    selected_charges: list[SnapshotRecord] = []
    for rec in all_records:
        if rec.kind != "charge":
            continue
        key = (rec.source, rec.kind, rec.id)
        if key in seen_charges:
            continue
        if _charge_connects_to_orders(rec, target_order_ids):
            seen_charges.add(key)
            selected_charges.append(rec)

    selected_charge_ids = {rec.id for rec in selected_charges}

    seen_refunds: set[tuple[str, str, str]] = set()
    selected_refunds: list[SnapshotRecord] = []
    for rec in all_records:
        if rec.kind != "refund":
            continue
        key = (rec.source, rec.kind, rec.id)
        if key in seen_refunds:
            continue
        if _refund_connects_to_orders_or_charges(rec, target_order_ids, selected_charge_ids):
            seen_refunds.add(key)
            selected_refunds.append(rec)

    return selected_charges, selected_refunds


def _validate_emitted_stream(
    records: tuple[SnapshotRecord, ...],
    *,
    source: str,
) -> tuple[SnapshotRecord, ...]:
    stream_text = serialize_jsonl(records)
    validation = _get_validator().validate_stream(stream_text, expect_source=source)
    if not validation.ok:
        codes = ", ".join(sorted({err.code for err in validation.errors}))
        raise QueryError(
            "contract_validation_failed",
            f"Emitted snapshot stream failed ContractValidator checks ({codes}).",
        ) from None
    return records


def get_order_snapshots(
    fetcher: PageFetcher,
    order_id: str,
    *,
    source: str = "amazon",
) -> tuple[SnapshotRecord, ...]:
    """Fetch, parse, and return one matching order snapshot plus connected charges/refunds.

    Matches `order_id` against `record.id` first, then uniquely against `record.source_id`.
    Raises `OrderNotFoundError` if no matching order snapshot is present.
    """
    _validate_fetcher(fetcher)
    cleaned_id = validate_order_id(order_id)
    validated_source = _validate_source_namespace(source)

    if isinstance(fetcher, LocalHtmlSource):
        # Load the full local capture set before combining so drifted/malformed inputs
        # always fail closed and cross-order transaction clustering stays identical to `list`.
        docs = _coerce_page_documents(fetcher.fetch_pages())
    else:
        docs = _coerce_page_documents(fetcher.fetch_order_pages(cleaned_id))
    all_records = parse_pages(docs, source=validated_source) if docs else ()

    order_records = [rec for rec in all_records if rec.kind == "order"]
    id_matches = [rec for rec in order_records if rec.id == cleaned_id]
    if len(id_matches) == 1:
        matched_order = id_matches[0]
    elif len(id_matches) > 1:
        raise QueryError(
            "ambiguous_order_id",
            "Multiple order snapshots matched the requested identifier.",
        ) from None
    else:
        source_id_matches = [rec for rec in order_records if rec.source_id == cleaned_id]
        if len(source_id_matches) == 1:
            matched_order = source_id_matches[0]
        elif len(source_id_matches) > 1:
            raise QueryError(
                "ambiguous_order_id",
                "Multiple order snapshots matched the requested identifier.",
            ) from None
        else:
            raise OrderNotFoundError(
                "order_not_found",
                "Requested order was not found in the fetched HTML pages.",
            ) from None

    selected_charges, selected_refunds = _select_connected_transactions(
        all_records,
        {matched_order.id},
    )
    selected = (matched_order, *selected_charges, *selected_refunds)
    return _validate_emitted_stream(selected, source=validated_source)


def list_snapshots(
    fetcher: PageFetcher,
    *,
    since: str | _dt.date | None = None,
    before: str | _dt.date | None = None,
    source: str = "amazon",
    warning_callback: Callable[[str, str], None] | None = None,
) -> tuple[SnapshotRecord, ...]:
    """Fetch, parse, and return current snapshots, optionally filtered to `[since, before)`.

    - Without `since` or `before`: returns all parsed current `order`, `charge`, and `refund`
      snapshots in deterministic order (shared charges/refunds emitted once).
    - With `since` and/or `before`: includes orders with `placed` in `[since, before)`, every `charge`
      and `refund` connected to them, and every other `charge` and `refund` whose own `date` is in
      `[since, before)`. The order of such a transaction may be missing from the result.
      `warning_callback(code, message)` reports how many orders, and how many charges and refunds,
      were left out because they have no date.
    """
    _validate_fetcher(fetcher)
    validated_source = _validate_source_namespace(source)
    since_date, before_date = validate_date_range(since, before)

    if isinstance(fetcher, LocalHtmlSource):
        # Local offline directories/file lists may contain any mix of order details, invoices,
        # digital/grocery pages, order history, and related transactions whose settlement dates
        # fall outside the order placement window. Load all local pages so complementary views
        # and post-window connected payments are never prematurely dropped.
        docs = _coerce_page_documents(fetcher.fetch_pages())
    else:
        docs = _coerce_page_documents(
            fetcher.fetch_list_pages(since=since_date, before=before_date)
        )

    all_records = parse_pages(docs, source=validated_source) if docs else ()

    if since_date is None and before_date is None:
        return _validate_emitted_stream(all_records, source=validated_source)

    def _in_range(date: _dt.date) -> bool:
        return (since_date is None or date >= since_date) and (before_date is None or date < before_date)

    selected_orders: list[SnapshotRecord] = []
    undated_count = 0
    for rec in all_records:
        if rec.kind != "order" or not isinstance(rec.data, OrderData):
            continue
        placed = rec.data.placed
        if placed is None:
            undated_count += 1
            continue
        if _in_range(placed):
            selected_orders.append(rec)

    connected_charges, connected_refunds = _select_connected_transactions(
        all_records,
        {rec.id for rec in selected_orders},
    )
    connected = {(rec.kind, rec.id) for rec in connected_charges + connected_refunds}
    # Only a selected order brings in a transaction by link. A refund of a charge that is listed for
    # its date needs a date of its own.
    selected_transactions: list[SnapshotRecord] = []
    undated_transaction_count = 0
    for rec in all_records:
        if not isinstance(rec.data, (ChargeData, RefundData)):
            continue
        if (rec.kind, rec.id) in connected or (rec.data.date is not None and _in_range(rec.data.date)):
            selected_transactions.append(rec)
        elif rec.data.date is None:
            undated_transaction_count += 1

    selected = tuple(selected_orders + selected_transactions)
    validated = _validate_emitted_stream(selected, source=validated_source)
    if undated_count and warning_callback is not None:
        warning_callback(
            "undated_orders",
            f"{undated_count} order(s) were left out of the date range because their date could not be read.",
        )
    if undated_transaction_count and warning_callback is not None:
        warning_callback(
            "undated_transactions",
            f"{undated_transaction_count} charge(s) or refund(s) were left out of the date range because they "
            "have no date and belong to no order in it.",
        )
    return validated


__all__ = [
    "OrderNotFoundError",
    "QueryArgumentError",
    "QueryError",
    "get_order_snapshots",
    "list_snapshots",
    "parse_query_date",
    "validate_date_range",
    "validate_order_id",
]
