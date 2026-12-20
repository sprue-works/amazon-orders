"""Pure single-invocation view combiner and ContractValidator-verified parser entry points."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
import datetime as _dt
from decimal import Decimal
import hashlib
import re
from typing import Any

from pydantic import ValidationError

from amazon_orders.contract import (
    ChargeData,
    ChargeLinks,
    ContractValidator,
    CoverageEntry,
    DeliveryGroup,
    DeliveryGroupLine,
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
from .types import ParsedOrderView, ParsedPage, ParsedTransactionRow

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

_UTC_TS_RE = re.compile(
    r"\A(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z\Z",
    re.ASCII,
)

_VALIDATOR: ContractValidator | None = None


def _get_validator() -> ContractValidator:
    global _VALIDATOR
    if _VALIDATOR is None:
        _VALIDATOR = create_contract_validator()
    return _VALIDATOR


def _parse_utc_sort_key(ts: str) -> tuple[int, int, int, int, int, int, Decimal, str]:
    """Exact chronological sort key for RFC 3339 UTC timestamps (leap-second and arbitrary-fraction safe)."""
    m = _UTC_TS_RE.fullmatch(ts)
    if m is None:
        return (0, 0, 0, 0, 0, 0, Decimal("0"), ts)
    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    frac_str = m.group(7)
    frac = Decimal(f"0.{frac_str}") if frac_str else Decimal("0")
    return (year, month, day, hour, minute, second, frac, ts)


def _max_timestamp(timestamps: Iterable[str]) -> str:
    best: str | None = None
    best_key: tuple[int, int, int, int, int, int, Decimal, str] | None = None
    for ts in timestamps:
        key = _parse_utc_sort_key(ts)
        if best_key is None or key > best_key:
            best = ts
            best_key = key
    assert best is not None
    return best


def _canonical_decimal_str(dec: Decimal) -> str:
    """Return a numerically canonical string (e.g. 10 and 10.00 -> '10') without scientific notation."""
    if dec == 0:
        return "0"
    norm = dec.normalize()
    rendered = format(norm, "f")
    if "." in rendered:
        rendered = rendered.rstrip("0").rstrip(".")
    return rendered


def _order_view_tiebreak_key(view: ParsedOrderView) -> tuple[int, int, int, int, int, int, str]:
    """Deterministic, input-order-independent richness & content digest tiebreaker."""
    line_count = len(view.lines) if view.lines is not None else -1
    priced_lines = (
        sum(1 for ln in view.lines if ln.unit_price is not None or ln.extended_price is not None)
        if view.lines is not None
        else 0
    )
    dg_count = len(view.delivery_groups) if view.delivery_groups is not None else -1
    adj_count = len(view.adjustments) if view.adjustments is not None else -1
    tender_count = len(view.planned_tenders) if view.planned_tenders is not None else -1
    total_count = len(view.totals) if view.totals is not None else -1
    # Canonical content digest for deterministic tiebreak when richness counts are equal
    parts = [
        view.order_id,
        view.view,
        view.placed.isoformat() if view.placed else "",
        view.status,
        view.currency,
        view.merchant.name if view.merchant else "",
        str(line_count),
        str(dg_count),
        str(adj_count),
        str(tender_count),
        str(total_count),
    ]
    if view.lines:
        for ln in view.lines:
            pids = ",".join(f"{p.namespace}:{p.value}" for p in (ln.product_ids or ()))
            parts.append(
                f"{ln.title or ''}|{ln.quantity}|{ln.cancelled_quantity}|"
                f"{ln.unit_price.amount if ln.unit_price else ''}|{pids}"
            )
    if view.totals:
        for tot in view.totals:
            parts.append(f"{tot.label}|{tot.value.amount}|{tot.value.currency}|{tot.basis}")
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    return (line_count, priced_lines, dg_count, adj_count, tender_count, total_count, digest)


def _section_rank(
    view: ParsedOrderView,
    entry: CoverageEntry | None,
) -> tuple[int, int, tuple[int, int, int, int, int, int, Decimal, str], tuple[int, int, int, int, int, int, str]]:
    cov_rank = _COVERAGE_RANK[entry.state] if entry is not None else 0
    view_rank = _VIEW_PRECEDENCE.get(view.view, 0)
    ts_key = _parse_utc_sort_key(
        entry.observed_at if entry is not None and entry.observed_at else view.observed_at
    )
    return (cov_rank, view_rank, ts_key, _order_view_tiebreak_key(view))


def _pick_best_view_for_section(
    views: list[ParsedOrderView],
    section_name: str,
) -> ParsedOrderView:
    return max(
        views,
        key=lambda v: _section_rank(v, getattr(v.coverage, section_name)),
    )


def _remap_delivery_groups_to_lines(
    src_lines: tuple[OrderLine, ...] | None,
    src_dgs: tuple[DeliveryGroup, ...],
    dst_lines: tuple[OrderLine, ...] | None,
) -> tuple[DeliveryGroup, ...] | None:
    """Unambiguously remap delivery-group line IDs from `src_lines` onto `dst_lines`, or return None."""
    if not src_dgs:
        return ()
    if src_lines is None or dst_lines is None:
        return None

    src_by_id = {ln.id: ln for ln in src_lines}

    # Build unambiguous identity keys (exact ASIN tuple first, else exact normalized title)
    def _asin_key(ln: OrderLine) -> tuple[str, ...] | None:
        if not ln.product_ids:
            return None
        return tuple(sorted(f"{p.namespace}:{p.value}" for p in ln.product_ids))

    def _title_key(ln: OrderLine) -> str | None:
        if not ln.title:
            return None
        return ln.title.strip().casefold()

    dst_by_asin: dict[tuple[str, ...], list[str]] = {}
    dst_by_title: dict[str, list[str]] = {}
    for ln in dst_lines:
        ak = _asin_key(ln)
        if ak is not None:
            dst_by_asin.setdefault(ak, []).append(ln.id)
        tk = _title_key(ln)
        if tk is not None:
            dst_by_title.setdefault(tk, []).append(ln.id)

    src_asin_counts: dict[tuple[str, ...], int] = {}
    src_title_counts: dict[str, int] = {}
    for ln in src_lines:
        ak = _asin_key(ln)
        if ak is not None:
            src_asin_counts[ak] = src_asin_counts.get(ak, 0) + 1
        tk = _title_key(ln)
        if tk is not None:
            src_title_counts[tk] = src_title_counts.get(tk, 0) + 1

    id_map: dict[str, str] = {}
    for src_id, src_ln in src_by_id.items():
        ak = _asin_key(src_ln)
        if ak is not None and src_asin_counts.get(ak) == 1 and len(dst_by_asin.get(ak, ())) == 1:
            id_map[src_id] = dst_by_asin[ak][0]
            continue
        tk = _title_key(src_ln)
        if tk is not None and src_title_counts.get(tk) == 1 and len(dst_by_title.get(tk, ())) == 1:
            id_map[src_id] = dst_by_title[tk][0]
            continue

    remapped_groups: list[DeliveryGroup] = []
    for dg in src_dgs:
        if dg.lines is None:
            remapped_groups.append(dg)
            continue
        new_dg_lines: list[DeliveryGroupLine] = []
        for gl in dg.lines:
            target_id = id_map.get(gl.line_id)
            if target_id is None:
                return None  # Ambiguous or unmappable line reference -> fail safe (do NOT cross-wire!)
            new_dg_lines.append(DeliveryGroupLine(line_id=target_id, quantity=gl.quantity))
        remapped_groups.append(
            DeliveryGroup(id=dg.id, status=dg.status, lines=tuple(new_dg_lines))
        )
    return tuple(remapped_groups)


def _merge_planned_tenders(
    order_id: str,
    ordered_views: list[ParsedOrderView],
) -> tuple[tuple[PlannedTender, ...] | None, CoverageEntry, dict[str, str]]:
    """Merge planned tenders across views without erasing gift cards/rewards when an invoice adds card amount.

    Returns (merged_tenders, coverage_entry, old_id_to_new_id_map_for_totals).
    """
    views_with_tenders = [v for v in ordered_views if v.planned_tenders is not None]
    if not views_with_tenders:
        return None, CoverageEntry(state="unknown"), {}

    merged: list[PlannedTender] = []
    id_remap: dict[str, str] = {}
    contributing_views: list[ParsedOrderView] = []

    def _alloc_id(preferred: str, tender_type: str) -> str:
        used = {t.id for t in merged}
        if preferred not in used:
            return preferred
        base = {"gift_card": "pt_gift", "rewards_points": "pt_rewards", "card": "pt_card"}.get(
            tender_type, "pt"
        )
        if base not in used and base != "pt":
            return base
        n = 2 if base != "pt" else 1
        while f"{base}_{n}" in used:
            n += 1
        return f"{base}_{n}"

    # Start from highest-precedence / richest view with planned tenders, then enrich from others
    for v in views_with_tenders:
        assert v.planned_tenders is not None
        contributing_views.append(v)
        for t in v.planned_tenders:
            matched_idx: int | None = None
            for idx, existing in enumerate(merged):
                if (existing.type, existing.network, existing.last4) == (t.type, t.network, t.last4):
                    if existing.amount is None or t.amount is None or existing.amount == t.amount:
                        matched_idx = idx
                        break
            if matched_idx is not None:
                existing = merged[matched_idx]
                id_remap[t.id] = existing.id
                if existing.amount is None and t.amount is not None:
                    kwargs: dict[str, Any] = {
                        "id": existing.id,
                        "type": existing.type,
                        "amount": t.amount,
                    }
                    if existing.network is not None:
                        kwargs["network"] = existing.network
                    if existing.last4 is not None:
                        kwargs["last4"] = existing.last4
                    merged[matched_idx] = PlannedTender.model_validate(kwargs)
            else:
                new_id = _alloc_id(t.id, t.type)
                id_remap[t.id] = new_id
                kwargs = {
                    "id": new_id,
                    "type": t.type,
                    "amount": t.amount,
                }
                if t.network is not None:
                    kwargs["network"] = t.network
                if t.last4 is not None:
                    kwargs["last4"] = t.last4
                merged.append(PlannedTender.model_validate(kwargs))

    all_priced = all(t.amount is not None for t in merged)
    # Coverage is "complete" ONLY if every merged tender is priced AND at least one view
    # with "complete" planned_tenders coverage covered all merged tenders (not a partial enrichment).
    merged_keys = {(t.type, t.network, t.last4) for t in merged}
    any_full_complete_view = any(
        v.coverage.planned_tenders.state == "complete"
        and v.planned_tenders is not None
        and {(t.type, t.network, t.last4) for t in v.planned_tenders} >= merged_keys
        for v in views_with_tenders
    )
    # Pick provenance from the highest-ranked view that contributed pricing (or primary tender view)
    best_tender_view = _pick_best_view_for_section(views_with_tenders, "planned_tenders")
    cov_state = "complete" if (all_priced and any_full_complete_view) else "partial"
    cov = CoverageEntry(
        state=cov_state,
        scope=order_id,
        view=best_tender_view.coverage.planned_tenders.view or best_tender_view.view,
        observed_at=best_tender_view.coverage.planned_tenders.observed_at or best_tender_view.observed_at,
    )
    return tuple(merged), cov, id_remap


def _merge_order_views(
    order_id: str,
    views: list[ParsedOrderView],
    *,
    source: str,
    payments_coverage: CoverageEntry | None,
    has_non_card_tx_for_order: bool,
) -> SnapshotRecord:
    """Merge complementary views of the same order using explicit, order-independent precedence."""
    ordered_views = sorted(
        views,
        key=lambda v: (
            _VIEW_PRECEDENCE.get(v.view, 0),
            _parse_utc_sort_key(v.observed_at),
            _order_view_tiebreak_key(v),
        ),
        reverse=True,
    )
    primary = ordered_views[0]

    lines_winner = _pick_best_view_for_section(ordered_views, "lines")
    dg_winner = _pick_best_view_for_section(ordered_views, "delivery_groups")
    adj_winner = _pick_best_view_for_section(ordered_views, "adjustments")
    totals_winner = _pick_best_view_for_section(ordered_views, "totals")

    selected_lines: tuple[OrderLine, ...] | None = lines_winner.lines
    lines_cov: CoverageEntry = lines_winner.coverage.lines

    # Keep dependent sections (lines + delivery_groups) consistent: NEVER cross-wire positional IDs!
    selected_dgs: tuple[DeliveryGroup, ...] | None = dg_winner.delivery_groups
    dg_cov: CoverageEntry = dg_winner.coverage.delivery_groups or CoverageEntry(state="unknown")
    if dg_winner is not lines_winner and selected_dgs is not None and len(selected_dgs) > 0:
        remapped = _remap_delivery_groups_to_lines(dg_winner.lines, selected_dgs, selected_lines)
        if remapped is not None:
            selected_dgs = remapped
        elif (
            dg_winner.lines is not None
            and _COVERAGE_RANK[dg_winner.coverage.lines.state] >= _COVERAGE_RANK[lines_cov.state]
        ):
            # Prefer keeping complete lines + delivery_groups coherent from the same view
            lines_winner = dg_winner
            selected_lines = dg_winner.lines
            lines_cov = dg_winner.coverage.lines
        else:
            selected_dgs = lines_winner.delivery_groups
            dg_cov = lines_winner.coverage.delivery_groups or CoverageEntry(state="unknown")

    line_ids = {ln.id for ln in selected_lines} if selected_lines is not None else set()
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

    # Field-level merged planned tenders (preserves gift card/rewards when invoice enriches card amount)
    selected_tenders, tenders_cov, tender_id_remap = _merge_planned_tenders(order_id, ordered_views)
    tender_ids = {t.id for t in selected_tenders} if selected_tenders is not None else set()

    # Maintain same-snapshot referential integrity for totals -> delivery_groups / planned_tenders
    selected_totals: tuple[OrderTotal, ...] | None = totals_winner.totals
    totals_cov: CoverageEntry = totals_winner.coverage.totals or CoverageEntry(state="unknown")
    if selected_totals is not None:
        cleaned_totals: list[OrderTotal] = []
        for tot in selected_totals:
            if tot.scope == "delivery_group" and tot.delivery_group_id not in group_ids:
                continue
            if tot.applied_tender_ids is not None:
                remapped_tids = tuple(tender_id_remap.get(tid, tid) for tid in tot.applied_tender_ids)
                if all(tid in tender_ids for tid in remapped_tids):
                    if remapped_tids != tot.applied_tender_ids:
                        tot_kwargs: dict[str, Any] = {
                            "label": tot.label,
                            "value": tot.value,
                            "scope": tot.scope,
                            "basis": tot.basis,
                            "applied_tender_ids": remapped_tids,
                        }
                        if tot.delivery_group_id is not None:
                            tot_kwargs["delivery_group_id"] = tot.delivery_group_id
                        tot = OrderTotal.model_validate(tot_kwargs)
                else:
                    tot_kwargs = {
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

    # Downgrade payments coverage from complete -> partial if order uses gift card/rewards
    # and no gift-card/rewards payment transaction was observed in related_transactions!
    pay_cov = payments_coverage if payments_coverage is not None else CoverageEntry(state="unknown")
    if (
        pay_cov.state == "complete"
        and selected_tenders is not None
        and any(t.type in {"gift_card", "rewards_points"} for t in selected_tenders)
        and not has_non_card_tx_for_order
    ):
        pay_cov = CoverageEntry(
            state="partial",
            scope=pay_cov.scope,
            view=pay_cov.view,
            observed_at=pay_cov.observed_at,
        )

    # Scalars by view precedence (filling missing/unknown values from complementary views)
    placed = next((v.placed for v in ordered_views if v.placed is not None), None)
    status = next((v.status for v in ordered_views if v.status != "unknown"), primary.status)
    merchant = next((v.merchant for v in ordered_views if v.merchant is not None), None)
    currency = primary.currency

    # Merge Amazon extensions (higher precedence wins on overlapping keys)
    ext_amazon: dict[str, Any] = {}
    for v in reversed(ordered_views):
        for k, val in v.extensions_amazon:
            ext_amazon[k] = val
    if selected_lines is not None and ext_amazon.get("unsupported_layout") == "grocery":
        ext_amazon.pop("unsupported_layout", None)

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


# ---------------------------------------------------------------------------
# Order-Independent, Indexed, Transitive Transaction Combiner
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _TxObservation:
    page_idx: int
    row: ParsedTransactionRow
    sig_key: tuple[Any, ...]
    order_ids: frozenset[str]


@dataclass
class _TransactionCluster:
    kind: str
    sig_key: tuple[Any, ...]
    source_id: str | None
    observations: list[_TxObservation] = field(default_factory=list)
    page_indices: set[int] = field(default_factory=set)
    order_ids: set[str] = field(default_factory=set)


def _tx_sig_key(row: ParsedTransactionRow) -> tuple[Any, ...]:
    """Status-independent, numerically normalized matching signature for a transaction row."""
    tender_key = (
        (row.tender.type, row.tender.network, row.tender.last4)
        if row.tender is not None
        else None
    )
    return (
        row.kind,
        row.date.isoformat() if row.date is not None else None,
        _canonical_decimal_str(row.amount.amount),
        row.amount.currency,
        tender_key,
    )


def _obs_canonical_sort_key(obs: _TxObservation) -> tuple[Any, ...]:
    """Input-order-independent canonical ordering for transaction observations."""
    row = obs.row
    sorted_oids = tuple(sorted(obs.order_ids))
    return (
        0 if row.source_id is not None else 1,
        -len(sorted_oids),
        row.source_id or "",
        sorted_oids,
        obs.sig_key,
        row.status,
        _parse_utc_sort_key(row.observed_at),
    )


def _obs_recency_key(obs: _TxObservation) -> tuple[Any, ...]:
    """Sort key picking newest observation first with deterministic tiebreak."""
    row = obs.row
    return (
        _parse_utc_sort_key(row.observed_at),
        1 if row.status != "unknown" else 0,
        1 if row.source_id is not None else 0,
        len(obs.order_ids),
        tuple(sorted(obs.order_ids)),
        row.status,
    )


def _clusters_compatible_for_merge(c1: _TransactionCluster, c2: _TransactionCluster) -> bool:
    if c1.kind != c2.kind:
        return False
    # Authoritative explicit source_id: two different non-null IDs never merge; same ID always merges
    if c1.source_id is not None and c2.source_id is not None:
        return c1.source_id == c2.source_id
    # Never collapse two distinct observations from the SAME page without matching source_id
    if not c1.page_indices.isdisjoint(c2.page_indices):
        return False
    if c1.sig_key != c2.sig_key:
        return False
    # Overlapping order links (or one side unlinked) bridge compatible observations across pages
    if c1.order_ids & c2.order_ids:
        return True
    if not c1.order_ids or not c2.order_ids:
        return True
    return False


def _combine_transactions(
    pages: list[ParsedPage],
    *,
    source: str,
) -> tuple[list[SnapshotRecord], set[str]]:
    """Combine transaction rows order-independently while preserving same-page twin debits.

    Returns (transaction_records, orders_with_non_card_transactions).
    """
    observations: list[_TxObservation] = []

    for page_idx, page in enumerate(pages):
        if not page.transactions:
            continue
        # Within a single page, deduplicate rows carrying the exact same explicit source_id
        seen_same_page_sid: dict[tuple[str, str], _TxObservation] = {}
        for row in page.transactions:
            obs = _TxObservation(
                page_idx=page_idx,
                row=row,
                sig_key=_tx_sig_key(row),
                order_ids=frozenset(ol.order_id for ol in row.order_links),
            )
            if row.source_id is not None:
                sid_k = (row.kind, row.source_id)
                if sid_k in seen_same_page_sid:
                    # Merge duplicate same-page explicit source_id row by keeping both in observations
                    # (the cluster step merges all matching source_ids cleanly!)
                    pass
                else:
                    seen_same_page_sid[sid_k] = obs
            observations.append(obs)

    # Sort canonically so clustering is 100% invariant to input page order & row order
    observations.sort(key=_obs_canonical_sort_key)

    clusters: list[_TransactionCluster] = []
    clusters_by_sid: dict[tuple[str, str], _TransactionCluster] = {}
    clusters_by_sig: dict[tuple[Any, ...], list[_TransactionCluster]] = {}

    for obs in observations:
        row = obs.row
        matched: _TransactionCluster | None = None

        # 1. Exact explicit source_id match (authoritative across pages AND within same page!)
        if row.source_id is not None:
            matched = clusters_by_sid.get((row.kind, row.source_id))

        # 2. Indexed signature-bucket match (O(bucket) rather than O(N^2))
        if matched is None:
            bucket = clusters_by_sig.get(obs.sig_key, ())
            best_score: tuple[int, int, int] | None = None
            for cand in bucket:
                if row.source_id is not None and cand.source_id is not None and cand.source_id != row.source_id:
                    continue
                if obs.page_idx in cand.page_indices:
                    # NEVER collapse two distinct rows from the SAME transactions page!
                    continue
                overlap = len(cand.order_ids & obs.order_ids)
                if overlap > 0:
                    score = (2, overlap, -len(cand.page_indices))
                elif not cand.order_ids or not obs.order_ids:
                    score = (1, 0, -len(cand.page_indices))
                else:
                    continue
                if best_score is None or score > best_score:
                    best_score = score
                    matched = cand

        if matched is not None:
            matched.observations.append(obs)
            matched.page_indices.add(obs.page_idx)
            matched.order_ids.update(obs.order_ids)
            if matched.source_id is None and row.source_id is not None:
                matched.source_id = row.source_id
                clusters_by_sid[(row.kind, row.source_id)] = matched
        else:
            new_cluster = _TransactionCluster(
                kind=row.kind,
                sig_key=obs.sig_key,
                source_id=row.source_id,
                observations=[obs],
                page_indices={obs.page_idx},
                order_ids=set(obs.order_ids),
            )
            clusters.append(new_cluster)
            if row.source_id is not None:
                clusters_by_sid[(row.kind, row.source_id)] = new_cluster
            clusters_by_sig.setdefault(obs.sig_key, []).append(new_cluster)

    # 3. Fixed-point transitive cluster reconciliation within each signature bucket
    for bucket in clusters_by_sig.values():
        if len(bucket) < 2:
            continue
        merged_any = True
        while merged_any:
            merged_any = False
            i = 0
            while i < len(bucket):
                c1 = bucket[i]
                j = i + 1
                while j < len(bucket):
                    c2 = bucket[j]
                    # Only bridge transitively on explicit order overlap or shared source_id
                    can_bridge = (
                        (c1.source_id is not None and c1.source_id == c2.source_id)
                        or (
                            _clusters_compatible_for_merge(c1, c2)
                            and bool(c1.order_ids & c2.order_ids)
                        )
                    )
                    if can_bridge:
                        c1.observations.extend(c2.observations)
                        c1.page_indices.update(c2.page_indices)
                        c1.order_ids.update(c2.order_ids)
                        if c1.source_id is None and c2.source_id is not None:
                            c1.source_id = c2.source_id
                        bucket.pop(j)
                        clusters.remove(c2)
                        merged_any = True
                    else:
                        j += 1
                i += 1

    # 4. Resolve per-field newest-observation state for each cluster
    @dataclass(frozen=True)
    class _ResolvedTx:
        kind: str
        status: str
        date: _dt.date | None
        amount: Any
        tender: TenderHint | None
        source_id: str | None
        view: str
        observed_at: str
        order_links: tuple[tuple[str, MoneyMagnitude | None], ...]
        base_id_key: str

    resolved_list: list[_ResolvedTx] = []
    orders_with_non_card_tx: set[str] = set()

    for cluster in clusters:
        obs_newest_first = sorted(cluster.observations, key=_obs_recency_key, reverse=True)
        newest = obs_newest_first[0].row

        status = next(
            (o.row.status for o in obs_newest_first if o.row.status != "unknown"),
            "unknown",
        )
        tx_date = next((o.row.date for o in obs_newest_first if o.row.date is not None), None)
        tender = next((o.row.tender for o in obs_newest_first if o.row.tender is not None), None)
        source_id = next((o.row.source_id for o in obs_newest_first if o.row.source_id is not None), None)
        observed_at = _max_timestamp(o.row.observed_at for o in obs_newest_first)

        # Per-order allocation amount: newest observation with non-null amount wins!
        sorted_oids = sorted(cluster.order_ids)
        resolved_links: list[tuple[str, MoneyMagnitude | None]] = []
        for oid in sorted_oids:
            amt_for_oid: MoneyMagnitude | None = None
            for o in obs_newest_first:
                for ol in o.row.order_links:
                    if ol.order_id == oid and ol.amount is not None:
                        amt_for_oid = ol.amount
                        break
                if amt_for_oid is not None:
                    break
            resolved_links.append((oid, amt_for_oid))

        if tender is not None and tender.type in {"gift_card", "rewards_points"}:
            orders_with_non_card_tx.update(sorted_oids)

        # Stable, status-free base ID material (so pending -> completed preserves entity ID!)
        if source_id is not None:
            base_id_key = f"{source}|{cluster.kind}|sid|{source_id}"
        else:
            tender_str = (
                f"{tender.type}:{tender.network or ''}:{tender.last4 or ''}"
                if tender is not None
                else "none"
            )
            base_id_key = (
                f"{source}|{cluster.kind}|"
                f"{tx_date.isoformat() if tx_date else 'none'}|"
                f"{_canonical_decimal_str(newest.amount.amount)}|{newest.amount.currency}|"
                f"{tender_str}"
            )

        resolved_list.append(
            _ResolvedTx(
                kind=cluster.kind,
                status=status,
                date=tx_date,
                amount=newest.amount,
                tender=tender,
                source_id=source_id,
                view=newest.view,
                observed_at=observed_at,
                order_links=tuple(resolved_links),
                base_id_key=base_id_key,
            )
        )

    # Sort canonically so twin ranks are 100% deterministic & order-independent
    resolved_list.sort(
        key=lambda r: (
            r.base_id_key,
            tuple((oid, format(amt.amount, "f") if amt else "") for oid, amt in r.order_links),
            r.status,
            r.observed_at,
        )
    )

    twin_counts: dict[str, int] = {}
    used_ids: set[tuple[str, str]] = set()
    records: list[SnapshotRecord] = []

    for rtx in resolved_list:
        twin_rank = twin_counts.get(rtx.base_id_key, 0)
        twin_counts[rtx.base_id_key] = twin_rank + 1

        prefix = "chg" if rtx.kind == "charge" else "ref"
        if rtx.source_id is not None and twin_rank == 0:
            id_material = rtx.base_id_key
        else:
            id_material = f"{rtx.base_id_key}|{twin_rank}"
        digest = hashlib.sha256(id_material.encode("utf-8")).hexdigest()[:16]
        entity_id = f"{prefix}_{digest}"
        suffix = 2
        while (rtx.kind, entity_id) in used_ids:
            entity_id = f"{prefix}_{digest}_{suffix}"
            suffix += 1
        used_ids.add((rtx.kind, entity_id))

        order_link_models: tuple[OrderLink, ...] | None = (
            tuple(
                OrderLink(
                    order_id=oid,
                    state="confirmed",
                    basis=rtx.view,
                    amount=amt,
                )
                for oid, amt in rtx.order_links
            )
            if rtx.order_links
            else None
        )

        try:
            if rtx.kind == "charge":
                data: ChargeData | RefundData = ChargeData(
                    status=rtx.status,  # type: ignore[arg-type]
                    date=rtx.date,
                    amount=rtx.amount,
                    tender=rtx.tender,
                    view=rtx.view,
                    links=ChargeLinks(
                        orders=order_link_models,
                        lines=None,
                        delivery_groups=None,
                    ),
                )
            else:
                data = RefundData(
                    status=rtx.status,  # type: ignore[arg-type]
                    date=rtx.date,
                    amount=rtx.amount,
                    tender=rtx.tender,
                    view=rtx.view,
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
                kind=rtx.kind,  # type: ignore[arg-type]
                id=entity_id,
                source_id=rtx.source_id,
                observed_at=rtx.observed_at,
                data=data,
            )
            records.append(rec)
        except ValidationError as exc:
            raise HtmlParseError(
                "contract_validation_failed",
                f"Transaction snapshot failed contract validation: {format_model_validation_error(exc)}",
            ) from None

    return records, orders_with_non_card_tx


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

    tx_records, orders_with_non_card_tx = _combine_transactions(parsed_pages, source=source)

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
            has_complete_scoped = any(
                not p.payments_partial_coverage and order_id in p.payments_scoped_order_ids
                for p in covering_tx_pages
            )
            any_partial_notice = any(p.payments_partial_coverage for p in covering_tx_pages)
            is_complete = has_complete_scoped and not any_partial_notice
            pay_cov = CoverageEntry(
                state="complete" if is_complete else "partial",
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
                has_non_card_tx_for_order=(order_id in orders_with_non_card_tx),
            )
        )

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
