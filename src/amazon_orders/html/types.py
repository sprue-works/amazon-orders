"""Immutable intermediate parsed-view models used prior to single-invocation combining."""

from __future__ import annotations

from dataclasses import dataclass
import datetime as _dt
from typing import Any, Literal

from amazon_orders.contract.models import (
    DeliveryGroup,
    Merchant,
    MoneyCredit,
    MoneyDebit,
    MoneyMagnitude,
    OrderAdjustment,
    OrderCoverage,
    OrderLine,
    OrderTotal,
    PlannedTender,
    TenderHint,
    TransactionStatus,
)
from amazon_orders.sources import PageView


@dataclass(frozen=True)
class ParsedOrderLink:
    """Confirmed order link extracted from a transaction row."""

    order_id: str
    amount: MoneyMagnitude | None = None


@dataclass(frozen=True)
class ParsedTransactionRow:
    """Single signed transaction row extracted from a `related_transactions` page."""

    kind: Literal["charge", "refund"]
    status: TransactionStatus
    date: _dt.date | None
    amount: MoneyDebit | MoneyCredit
    tender: TenderHint | None
    order_links: tuple[ParsedOrderLink, ...]
    observed_at: str
    source_id: str | None = None
    view: str = "related_transactions"
    row_index: int = 0


@dataclass(frozen=True)
class ParsedOrderView:
    """Single-page extracted view of an order before cross-view merging."""

    order_id: str
    view: PageView
    observed_at: str
    placed: _dt.date | None
    status: str
    currency: str
    lines: tuple[OrderLine, ...] | None
    delivery_groups: tuple[DeliveryGroup, ...] | None
    adjustments: tuple[OrderAdjustment, ...] | None
    planned_tenders: tuple[PlannedTender, ...] | None
    totals: tuple[OrderTotal, ...] | None
    coverage: OrderCoverage
    merchant: Merchant | None = None
    extensions_amazon: tuple[tuple[str, Any], ...] = ()
    has_return_or_refund_status_link: bool = False
    placed_is_charge_date: bool = False  # `placed` follows a "Subscription charged on" label


@dataclass(frozen=True)
class ParsedPage:
    """Structured extraction output from a single HTML `PageDocument`."""

    view: PageView
    observed_at: str
    source_label: str | None = None
    orders: tuple[ParsedOrderView, ...] = ()
    transactions: tuple[ParsedTransactionRow, ...] = ()
    payments_partial_coverage: bool = False
    payments_covered_order_ids: frozenset[str] = frozenset()
    payments_scoped_order_ids: frozenset[str] = frozenset()
    has_pagination: bool = False  # a transactions page with controls for a next or previous page

    def __repr__(self) -> str:
        return (
            f"ParsedPage(view={self.view!r}, observed_at={self.observed_at!r}, "
            f"order_count={len(self.orders)}, transaction_count={len(self.transactions)}, "
            f"payments_partial_coverage={self.payments_partial_coverage!r})"
        )


__all__ = [
    "ParsedOrderLink",
    "ParsedOrderView",
    "ParsedPage",
    "ParsedTransactionRow",
]
