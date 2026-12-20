"""Pure single-invocation view combiner and ContractValidator-verified parser entry points."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
import datetime as _dt
import hashlib
from typing import Any

from pydantic import ValidationError

from amazon_orders.contract import (
    ChargeData,
    ChargeLinks,
    ContractValidator,
    CoverageEntry,
    DeliveryGroup,
    MoneyMagnitude,
    OrderAdjustment,
    OrderCoverage,
    OrderData,
    OrderLine,
    OrderLink,
    OrderTotal,
    PlannedTender,
    RefundData,
    RefundLinks,
    SnapshotRecord,
    TenderHint,
    create_contract_validator,
    format_model_validation_error,
    serialize_jsonl,
)
from amazon_orders.contract.models import _validate_namespace
from amazon_orders.sources import PageDocument, PageFetcher, PageView

from .errors import HtmlParseError
from .parsers import parse_page
from .types import ParsedOrderLink, ParsedOrderView, ParsedPage, ParsedTransactionRow

_VIEW_PRECEDENCE: dict[PageView, int] = {
    "order_details": 3,
    "digital_order_details": 3,
    "printable_invoice": 2,
    "order_history": 1,
    "grocery_order_details": 0,
    "related_transactions": 0,
}

_COVERAGE_RANK: dict[str, int] = {
    "unknown": 0,
    "partial": 1,
    "complete": 2,
}

_VALIDATOR: ContractValidator | None = None


def _get_validator() -> ContractValidator:
    global _VALIDATOR
    if _VALIDATOR is None:
        _VALIDATOR = create_contract_validator()
    return _VALIDATOR


def _parse_utc_sort_key(ts: str) -> tuple[int, _dt.datetime, str]:
    """Parse an RFC 3339 UTC timestamp string for deterministic chronological comparison."""
    # Handle leap second `:60` safely by clamping to `:59.999999` with leap flag=1
    if ":60" in ts:
        clamped = ts.replace(":60", ":59", 1)
        try:
            dt = _dt.datetime.fromisoformat(clamped.replace("Z", "+00:00"))
            return (1, dt, ts)
        except ValueError:
            return (0, _dt.datetime.min.replace(tzinfo=_dt.timezone.utc), ts)
    try:
        dt = _dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return (0, dt, ts)
    except ValueError:
        return (0, _dt.datetime.min.replace(tzinfo=_dt.timezone.utc), ts)


def _max_timestamp(timestamps: Iterable[str]) -> str:
    best: str | None = None
    best_key: tuple[int, _dt.datetime, str] | None = None
    for ts in timestamps:
        key = _parse_utc_sort_key(ts)
        if best_key is None or key > best_key:
            best = ts
            best_key = key
    assert best is not None
    return best


def _section_rank(view: ParsedOrderView, entry: CoverageEntry | None) -> tuple[int, int, tuple[int, _dt.datetime, str]]:
    cov_rank = _COVERAGE_RANK[entry.state] if entry is not None else 0
    view_rank = _VIEW_PRECEDENCE.get(view.view, 0)
    ts_key = _parse_utc_sort_key(entry.observed_at if entry is not None and entry.observed_at else view.observed_at)
    return (cov_rank, view_rank, ts_key)


def _pick_best_view_for_section(
    views: list[ParsedOrderView],
    section_name: str,
) -> ParsedOrderView:
    return max(
        views,
        key=lambda v: _section_rank(v, getattr(v.coverage, section_name)),
    )


def _merge_order_views(
    order_id: str,
    views: list[ParsedOrderView],
    *,
    source: str,
    payments_coverage: CoverageEntry | None,
) -> SnapshotRecord:
    """Merge complementary views of the same order using explicit view & coverage precedence."""
    ordered_views = sorted(
        views,
        key=lambda v: (_VIEW_PRECEDENCE.get(v.view, 0), _parse_utc_sort_key(v.observed_at)),
        reverse=True,
    )
    primary = ordered_views[0]

    # Pick richest section winner: complete > partial > unknown, then view precedence, then observed_at
    lines_winner = _pick_best_view_for_section(ordered_views, "lines")
    dg_winner = _pick_best_view_for_section(ordered_views, "delivery_groups")
    adj_winner = _pick_best_view_for_section(ordered_views, "adjustments")
    tenders_winner = _pick_best_view_for_section(ordered_views, "planned_tenders")
    totals_winner = _pick_best_view_for_section(ordered_views, "totals")

    selected_lines: tuple[OrderLine, ...] | None = lines_winner.lines
    lines_cov: CoverageEntry = lines_winner.coverage.lines
    line_ids = {ln.id for ln in selected_lines} if selected_lines is not None else set()

    # Maintain same-snapshot referential integrity for delivery_groups -> lines
    selected_dgs: tuple[DeliveryGroup, ...] | None = dg_winner.delivery_groups
    dg_cov: CoverageEntry = dg_winner.coverage.delivery_groups or CoverageEntry(state="unknown")
    if selected_dgs is not None:
        dg_valid = all(
            gl.line_id in line_ids
            for dg in selected_dgs
            if dg.lines is not None
            for gl in dg.lines
        )
        if not dg_valid:
            selected_dgs = lines_winner.delivery_groups
            dg_cov = lines_winner.coverage.delivery_groups or CoverageEntry(state="unknown")
    group_ids = {dg.id for dg in selected_dgs} if selected_dgs is not None else set()

    # Maintain same-snapshot referential integrity for adjustments -> lines / delivery_groups
    selected_adjs: tuple[OrderAdjustment, ...] | None = adj_winner.adjustments
    adj_cov: CoverageEntry = adj_winner.coverage.adjustments or CoverageEntry(state="unknown")
    if selected_adjs is not None:
        adj_valid = all(
            (adj.line_id is None or adj.line_id in line_ids)
            and (adj.delivery_group_id is None or adj.delivery_group_id in group_ids)
            for adj in selected_adjs
        )
        if not adj_valid:
            selected_adjs = lines_winner.adjustments
            adj_cov = lines_winner.coverage.adjustments or CoverageEntry(state="unknown")

    # Selected planned tenders
    selected_tenders: tuple[PlannedTender, ...] | None = tenders_winner.planned_tenders
    tenders_cov: CoverageEntry = tenders_winner.coverage.planned_tenders
    tender_ids = {t.id for t in selected_tenders} if selected_tenders is not None else set()

    # Maintain same-snapshot referential integrity for totals -> delivery_groups / planned_tenders
    selected_totals: tuple[OrderTotal, ...] | None = totals_winner.totals
    totals_cov: CoverageEntry = totals_winner.coverage.totals or CoverageEntry(state="unknown")
    if selected_totals is not None:
        cleaned_totals: list[OrderTotal] = []
        for tot in selected_totals:
            if tot.scope == "delivery_group" and tot.delivery_group_id not in group_ids:
                continue
            if tot.applied_tender_ids is not None and not all(
                tid in tender_ids for tid in tot.applied_tender_ids
            ):
                tot_kwargs: dict[str, Any] = {
                    "label": tot.label,
                    "value": tot.value,
                    "scope": tot.scope,
                    "basis": tot.basis,
                    "applied_tender_ids": None,
                }
                if tot.delivery_group_id is not None:
                    tot_kwargs["delivery_group_id"] = tot.delivery_group_id
                tot = OrderTotal.model_validate(tot_kwargs)
            cleaned_totals.append(tot)
        selected_totals = tuple(cleaned_totals) if cleaned_totals else None
        if selected_totals is None:
            totals_cov = CoverageEntry(state="unknown")

    # Scalars by view precedence (filling missing values from complementary views)
    placed = next((v.placed for v in ordered_views if v.placed is not None), None)
    status = next((v.status for v in ordered_views if v.status != "unknown"), primary.status)
    merchant = next((v.merchant for v in ordered_views if v.merchant is not None), None)
    currency = primary.currency

    # Merge Amazon extensions (higher precedence wins on overlapping keys)
    ext_amazon: dict[str, Any] = {}
    for v in reversed(ordered_views):
        for k, val in v.extensions_amazon:
            ext_amazon[k] = val
    # If a higher-precedence non-grocery view supplied complete lines, drop unsupported_layout marker
    if selected_lines is not None and ext_amazon.get("unsupported_layout") == "grocery":
        ext_amazon.pop("unsupported_layout", None)

    pay_cov = payments_coverage if payments_coverage is not None else CoverageEntry(state="unknown")
    ts_candidates = [v.observed_at for v in ordered_views]
    if pay_cov.observed_at is not None:
        ts_candidates.append(pay_cov.observed_at)
    record_observed_at = _max_timestamp(ts_candidates)

    coverage = OrderCoverage(
        lines=lines_cov,
        payments=pay_cov,
        planned_tenders=tenders_cov,
        delivery_groups=dg_cov,
        adjustments=adj_cov,
        totals=totals_cov,
    )

    try:
        order_data_kwargs: dict[str, Any] = {
            "placed": placed,
            "status": status,
            "currency": currency,
            "lines": selected_lines,
            "delivery_groups": selected_dgs,
            "adjustments": selected_adjs,
            "planned_tenders": selected_tenders,
            "totals": selected_totals,
            "coverage": coverage,
        }
        if merchant is not None:
            order_data_kwargs["merchant"] = merchant
        order_data = OrderData.model_validate(order_data_kwargs)
        record_kwargs: dict[str, Any] = {
            "v": 1,
            "source": source,
            "kind": "order",
            "id": order_id,
            "source_id": order_id,
            "observed_at": record_observed_at,
            "data": order_data,
        }
        if ext_amazon:
            record_kwargs["extensions"] = {"amazon": ext_amazon}
        return SnapshotRecord.model_validate(record_kwargs)
    except ValidationError as exc:
        raise HtmlParseError(
            "contract_validation_failed",
            f"Merged order snapshot failed contract validation: {format_model_validation_error(exc)}",
        ) from None


@dataclass
class _TransactionCluster:
    base_key: tuple[Any, ...]
    occ: int
    kind: str
    status: str
    date: _dt.date | None
    amount: Any
    tender: TenderHint | None
    source_id: str | None
    view: str
    observed_at: str
    order_links: dict[str, MoneyMagnitude | None] = field(default_factory=dict)
    page_indices: set[int] = field(default_factory=set)


def _tx_base_key(row: ParsedTransactionRow) -> tuple[Any, ...]:
    if row.source_id is not None:
        return ("sid", row.kind, row.source_id)
    tender_key = (
        (row.tender.type, row.tender.network, row.tender.last4)
        if row.tender is not None
        else None
    )
    return (
        "sig",
        row.kind,
        row.status,
        row.date.isoformat() if row.date is not None else None,
        format(row.amount.amount, "f"),
        row.amount.currency,
        tender_key,
    )


def _combine_transactions(
    pages: list[ParsedPage],
    *,
    source: str,
) -> list[SnapshotRecord]:
    """Combine transaction rows across pages while preserving twin debits within a page."""
    clusters: list[_TransactionCluster] = []

    for page_idx, page in enumerate(pages):
        if not page.transactions:
            continue
        per_page_counts: dict[tuple[Any, ...], int] = {}
        for row in page.transactions:
            bkey = _tx_base_key(row)
            occ = per_page_counts.get(bkey, 0)
            per_page_counts[bkey] = occ + 1

            incoming_order_ids = {ol.order_id for ol in row.order_links}

            matched: _TransactionCluster | None = None
            for cluster in clusters:
                if cluster.base_key != bkey or cluster.occ != occ:
                    continue
                if page_idx in cluster.page_indices:
                    # NEVER collapse two identical rows from the SAME transactions page!
                    continue
                if bkey[0] == "sid":
                    matched = cluster
                    break
                existing_oids = set(cluster.order_links.keys())
                if (existing_oids & incoming_order_ids) or (not existing_oids and not incoming_order_ids):
                    matched = cluster
                    break

            if matched is not None:
                matched.page_indices.add(page_idx)
                is_newer = _parse_utc_sort_key(row.observed_at) > _parse_utc_sort_key(matched.observed_at)
                if is_newer:
                    matched.observed_at = row.observed_at
                    if bkey[0] == "sid":
                        matched.status = row.status
                        if row.date is not None:
                            matched.date = row.date
                        matched.amount = row.amount
                if matched.tender is None and row.tender is not None:
                    matched.tender = row.tender
                if matched.source_id is None and row.source_id is not None:
                    matched.source_id = row.source_id
                for ol in row.order_links:
                    if ol.order_id not in matched.order_links or (
                        matched.order_links[ol.order_id] is None and ol.amount is not None
                    ):
                        matched.order_links[ol.order_id] = ol.amount
            else:
                links_map: dict[str, MoneyMagnitude | None] = {}
                for ol in row.order_links:
                    if ol.order_id not in links_map or (
                        links_map[ol.order_id] is None and ol.amount is not None
                    ):
                        links_map[ol.order_id] = ol.amount
                clusters.append(
                    _TransactionCluster(
                        base_key=bkey,
                        occ=occ,
                        kind=row.kind,
                        status=row.status,
                        date=row.date,
                        amount=row.amount,
                        tender=row.tender,
                        source_id=row.source_id,
                        view=row.view,
                        observed_at=row.observed_at,
                        order_links=links_map,
                        page_indices={page_idx},
                    )
                )

    used_ids: set[tuple[str, str]] = set()
    records: list[SnapshotRecord] = []

    for cluster in clusters:
        sorted_oids = sorted(cluster.order_links.keys())
        prefix = "chg" if cluster.kind == "charge" else "ref"
        if cluster.source_id is not None:
            id_material = f"{source}|{cluster.kind}|sid|{cluster.source_id}"
        else:
            tender_str = (
                f"{cluster.tender.type}:{cluster.tender.network or ''}:{cluster.tender.last4 or ''}"
                if cluster.tender is not None
                else "none"
            )
            id_material = (
                f"{source}|{cluster.kind}|{cluster.status}|"
                f"{cluster.date.isoformat() if cluster.date else 'none'}|"
                f"{format(cluster.amount.amount, 'f')}|{cluster.amount.currency}|"
                f"{tender_str}|{','.join(sorted_oids)}|{cluster.occ}"
            )
        digest = hashlib.sha256(id_material.encode("utf-8")).hexdigest()[:16]
        entity_id = f"{prefix}_{digest}"
        suffix = 2
        while (cluster.kind, entity_id) in used_ids:
            entity_id = f"{prefix}_{digest}_{suffix}"
            suffix += 1
        used_ids.add((cluster.kind, entity_id))

        order_link_models: tuple[OrderLink, ...] | None = (
            tuple(
                OrderLink(
                    order_id=oid,
                    state="confirmed",
                    basis=cluster.view,
                    amount=cluster.order_links[oid],
                )
                for oid in sorted_oids
            )
            if sorted_oids
            else None
        )

        try:
            if cluster.kind == "charge":
                data: ChargeData | RefundData = ChargeData(
                    status=cluster.status,  # type: ignore[arg-type]
                    date=cluster.date,
                    amount=cluster.amount,
                    tender=cluster.tender,
                    view=cluster.view,
                    links=ChargeLinks(
                        orders=order_link_models,
                        lines=None,
                        delivery_groups=None,
                    ),
                )
            else:
                data = RefundData(
                    status=cluster.status,  # type: ignore[arg-type]
                    date=cluster.date,
                    amount=cluster.amount,
                    tender=cluster.tender,
                    view=cluster.view,
                    links=RefundLinks(
                        orders=order_link_models,
                        lines=None,
                        delivery_groups=None,
                        charges=None,
                    ),
                )
            rec = SnapshotRecord(
                v=1,
                source=source,
                kind=cluster.kind,  # type: ignore[arg-type]
                id=entity_id,
                source_id=cluster.source_id,
                observed_at=cluster.observed_at,
                data=data,
            )
            records.append(rec)
        except ValidationError as exc:
            raise HtmlParseError(
                "contract_validation_failed",
                f"Transaction snapshot failed contract validation: {format_model_validation_error(exc)}",
            ) from None

    return records


def combine_views(
    views: Iterable[ParsedPage],
    *,
    source: str = "amazon",
) -> tuple[SnapshotRecord, ...]:
    """Pure single-invocation combiner from parsed HTML pages to ContractValidator-verified snapshots."""
    try:
        _validate_namespace(source)
    except ValueError:
        raise HtmlParseError(
            "invalid_source",
            "source must be a valid v1 contract namespace identifier.",
        ) from None

    parsed_pages = list(views)
    for item in parsed_pages:
        if not isinstance(item, ParsedPage):
            raise HtmlParseError(
                "invalid_input",
                "combine_views expects an iterable of ParsedPage objects.",
            ) from None

    if not parsed_pages:
        return ()

    # Group order views by Amazon order ID
    orders_by_id: dict[str, list[ParsedOrderView]] = {}
    for page in parsed_pages:
        for order_view in page.orders:
            orders_by_id.setdefault(order_view.order_id, []).append(order_view)

    # Determine per-order payment coverage from related_transactions pages
    tx_pages_by_order: dict[str, list[ParsedPage]] = {}
    for page in parsed_pages:
        if page.view == "related_transactions":
            for oid in page.payments_covered_order_ids:
                tx_pages_by_order.setdefault(oid, []).append(page)

    order_records: list[SnapshotRecord] = []
    for order_id, order_views in orders_by_id.items():
        pay_cov: CoverageEntry | None = None
        covering_tx_pages = tx_pages_by_order.get(order_id)
        if covering_tx_pages:
            latest_tx = max(covering_tx_pages, key=lambda p: _parse_utc_sort_key(p.observed_at))
            is_partial = latest_tx.payments_partial_coverage or any(
                p.payments_partial_coverage for p in covering_tx_pages
            )
            pay_cov = CoverageEntry(
                state="partial" if is_partial else "complete",
                scope=order_id,
                view="related_transactions",
                observed_at=latest_tx.observed_at,
            )
        order_records.append(
            _merge_order_views(
                order_id,
                order_views,
                source=source,
                payments_coverage=pay_cov,
            )
        )

    tx_records = _combine_transactions(parsed_pages, source=source)

    # Deterministic emission ordering: orders, then charges, then refunds
    order_records.sort(
        key=lambda r: (
            r.data.placed.isoformat() if isinstance(r.data, OrderData) and r.data.placed is not None else "",
            r.id,
        )
    )
    charge_records = sorted(
        (r for r in tx_records if r.kind == "charge"),
        key=lambda r: (
            r.data.date.isoformat() if isinstance(r.data, ChargeData) and r.data.date is not None else "",
            r.id,
        ),
    )
    refund_records = sorted(
        (r for r in tx_records if r.kind == "refund"),
        key=lambda r: (
            r.data.date.isoformat() if isinstance(r.data, RefundData) and r.data.date is not None else "",
            r.id,
        ),
    )

    all_records = tuple(order_records + charge_records + refund_records)

    # Mandatory end-to-end validation against ContractValidator
    stream_text = serialize_jsonl(all_records)
    validation = _get_validator().validate_stream(stream_text, expect_source=source)
    if not validation.ok:
        codes = ", ".join(sorted({err.code for err in validation.errors}))
        raise HtmlParseError(
            "contract_validation_failed",
            f"Emitted snapshot stream failed ContractValidator checks ({codes}).",
        ) from None

    return all_records


def parse_pages(
    pages: Iterable[PageDocument] | PageFetcher,
    *,
    source: str = "amazon",
) -> tuple[SnapshotRecord, ...]:
    """Parse one or more `PageDocument`s (or a `PageFetcher`) into validated v1 `SnapshotRecord`s."""
    if isinstance(pages, PageFetcher):
        page_docs: Iterable[PageDocument] = pages.fetch_pages()
    else:
        page_docs = pages

    parsed_pages = [parse_page(doc) for doc in page_docs]
    return combine_views(parsed_pages, source=source)


__all__ = [
    "combine_views",
    "parse_pages",
]
