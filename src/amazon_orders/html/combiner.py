"""Pure single-invocation view combiner and ContractValidator-verified parser entry points."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
import datetime as _dt
from decimal import Decimal
import hashlib
from itertools import combinations
import re
from typing import Any, TypeVar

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
from .parsers import breakdown_reconciles, line_totals_contradict, parse_page
from .types import ParsedOrderView, ParsedPage, ParsedTransactionRow

_TModel = TypeVar("_TModel")

_VIEW_PRECEDENCE: dict[PageView, int] = {
    "order_details": 3,
    "digital_order_details": 3,
    "grocery_order_details": 3,
    "printable_invoice": 2,
    "order_history": 1,
    "related_transactions": 0,
}

_COVERAGE_RANK: dict[str, int] = {
    "unknown": 0,
    "partial": 1,
    "complete": 2,
}


def _is_unsupported(view: ParsedOrderView) -> bool:
    return any(key == "unsupported_layout" for key, _ in view.extensions_amazon)


def _view_rank(view: ParsedOrderView) -> int:
    """Rank a view for merging. An unsupported page ranks last, so it only fills what no other page has."""
    return 0 if _is_unsupported(view) else _VIEW_PRECEDENCE.get(view.view, 0)


_UTC_TS_RE = re.compile(
    r"\A(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z\Z",
    re.ASCII,
)
_PAGINATED_TX_STREAM_LABEL_RE = re.compile(r"\Abrowser-tx(\d+)-p\d+\Z", re.ASCII)

# Amazon can move a charge's date, for example when a pending charge completes.
_MAX_DATE_SHIFT = _dt.timedelta(days=14)

_VALIDATOR: ContractValidator | None = None


def _get_validator() -> ContractValidator:
    global _VALIDATOR
    if _VALIDATOR is None:
        _VALIDATOR = create_contract_validator()
    return _VALIDATOR


def _build_contract(model_cls: type[_TModel], payload: Any, *, context: str) -> _TModel:
    """Validate and build a contract model inside the redacted HtmlParseError boundary."""
    try:
        return model_cls.model_validate(payload)  # type: ignore[attr-defined]
    except ValidationError as exc:
        raise HtmlParseError(
            "contract_validation_failed",
            f"{context} failed contract validation: {format_model_validation_error(exc)}",
        ) from None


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
    """Context-independent numerically canonical string (e.g. -10.00 -> '-10', -0.00 -> '0')."""
    if dec == 0:
        return "0"
    rendered = format(dec, "f")
    if "." in rendered:
        rendered = rendered.rstrip("0").rstrip(".")
    if rendered in {"-0", ""}:
        return "0"
    return rendered


def _order_view_tiebreak_key(view: ParsedOrderView) -> tuple[int, int, int, int, int, int, str]:
    """Deterministic, input-order-independent richness & full content digest tiebreaker."""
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

    parts: list[str] = [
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
                f"L:{ln.title or ''}|{ln.quantity}|{ln.cancelled_quantity}|"
                f"{format(ln.unit_price.amount, 'f') if ln.unit_price else ''}|"
                f"{format(ln.extended_price.amount, 'f') if ln.extended_price else ''}|{pids}"
            )
    if view.delivery_groups:
        for dg in view.delivery_groups:
            dgls = ",".join(f"{gl.line_id}:{gl.quantity}" for gl in (dg.lines or ()))
            parts.append(f"DG:{dg.id}|{dg.status}|{dgls}")
    if view.adjustments:
        for adj in view.adjustments:
            parts.append(
                f"A:{adj.type}|{format(adj.amount.amount, 'f')}|{adj.amount.currency}|"
                f"{adj.line_id or ''}|{adj.delivery_group_id or ''}"
            )
    if view.planned_tenders:
        for pt in view.planned_tenders:
            parts.append(
                f"PT:{pt.type}|{pt.network or ''}|{pt.last4 or ''}|"
                f"{format(pt.amount.amount, 'f') if pt.amount else ''}|"
                f"{pt.amount.currency if pt.amount else ''}"
            )
    if view.totals:
        for tot in view.totals:
            atids = ",".join(tot.applied_tender_ids or ())
            parts.append(
                f"T:{tot.label}|{format(tot.value.amount, 'f')}|{tot.value.currency}|"
                f"{tot.scope}|{tot.delivery_group_id or ''}|{tot.basis}|{atids}"
            )
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    return (line_count, priced_lines, dg_count, adj_count, tender_count, total_count, digest)


def _section_rank(
    view: ParsedOrderView,
    entry: CoverageEntry | None,
) -> tuple[int, int, tuple[int, int, int, int, int, int, Decimal, str], tuple[int, int, int, int, int, int, str]]:
    cov_rank = _COVERAGE_RANK[entry.state] if entry is not None else 0
    view_rank = _view_rank(view)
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


def _build_injective_line_map(
    src_lines: tuple[OrderLine, ...] | None,
    dst_lines: tuple[OrderLine, ...] | None,
) -> dict[str, str]:
    """Build a strictly injective 1-to-1 line_id mapping (`src_id -> dst_id`).

    When explicit ASINs exist on a line, ONLY ASIN matching is allowed (never falls back to
    title when explicit ASINs conflict!). Duplicate ASINs/titles are never matched ambiguously.
    """
    if not src_lines or not dst_lines:
        return {}

    def _asin_key(ln: OrderLine) -> tuple[str, ...] | None:
        if not ln.product_ids:
            return None
        return tuple(sorted(f"{p.namespace}:{p.value}" for p in ln.product_ids))

    def _title_key(ln: OrderLine) -> str | None:
        if not ln.title:
            return None
        return ln.title.strip().casefold()

    src_asin_counts: dict[tuple[str, ...], int] = {}
    src_title_counts: dict[str, int] = {}
    for ln in src_lines:
        ak = _asin_key(ln)
        if ak is not None:
            src_asin_counts[ak] = src_asin_counts.get(ak, 0) + 1
        tk = _title_key(ln)
        if tk is not None:
            src_title_counts[tk] = src_title_counts.get(tk, 0) + 1

    dst_by_asin: dict[tuple[str, ...], list[str]] = {}
    dst_by_title: dict[str, list[str]] = {}
    dst_has_asin: dict[str, bool] = {}
    for ln in dst_lines:
        ak = _asin_key(ln)
        dst_has_asin[ln.id] = ak is not None
        if ak is not None:
            dst_by_asin.setdefault(ak, []).append(ln.id)
        tk = _title_key(ln)
        if tk is not None:
            dst_by_title.setdefault(tk, []).append(ln.id)

    id_map: dict[str, str] = {}
    used_dst: set[str] = set()

    # Pass 1: Match lines with explicit ASINs strictly by unique ASIN
    for src_ln in src_lines:
        ak = _asin_key(src_ln)
        if ak is None:
            continue
        if src_asin_counts.get(ak) == 1 and len(dst_by_asin.get(ak, ())) == 1:
            target = dst_by_asin[ak][0]
            if target not in used_dst:
                id_map[src_ln.id] = target
                used_dst.add(target)

    # Pass 2: Match lines WITHOUT explicit ASINs by unique title (only to unmatched dst lines)
    for src_ln in src_lines:
        if src_ln.id in id_map or _asin_key(src_ln) is not None:
            continue
        tk = _title_key(src_ln)
        if tk is None:
            continue
        if src_title_counts.get(tk) == 1 and len(dst_by_title.get(tk, ())) == 1:
            target = dst_by_title[tk][0]
            if target not in used_dst:
                id_map[src_ln.id] = target
                used_dst.add(target)

    return id_map


def _remap_delivery_groups_to_lines(
    src_lines: tuple[OrderLine, ...] | None,
    src_dgs: tuple[DeliveryGroup, ...],
    dst_lines: tuple[OrderLine, ...] | None,
) -> tuple[DeliveryGroup, ...] | None:
    """Unambiguously and injectively remap delivery-group line IDs onto `dst_lines`, or return None."""
    if not src_dgs:
        return ()
    id_map = _build_injective_line_map(src_lines, dst_lines)
    if not id_map:
        return None

    remapped_groups: list[DeliveryGroup] = []
    for dg in src_dgs:
        if dg.lines is None:
            remapped_groups.append(dg)
            continue
        new_dg_lines: list[DeliveryGroupLine] = []
        for gl in dg.lines:
            target_id = id_map.get(gl.line_id)
            if target_id is None:
                return None
            new_dg_lines.append(
                _build_contract(
                    DeliveryGroupLine,
                    {"line_id": target_id, "quantity": gl.quantity},
                    context="Remapped delivery group line",
                )
            )
        remapped_groups.append(
            _build_contract(
                DeliveryGroup,
                {"id": dg.id, "status": dg.status, "lines": tuple(new_dg_lines)},
                context="Remapped delivery group",
            )
        )
    return tuple(remapped_groups)


def _enrich_lines_from_complementary_views(
    base_lines: tuple[OrderLine, ...],
    ordered_views: list[ParsedOrderView],
    *,
    base_view: ParsedOrderView,
) -> tuple[OrderLine, ...]:
    """Enrich missing unit_price/extended_price/quantity on `base_lines` from compatible views (e.g. invoice)."""
    if all(
        ln.unit_price is not None and ln.extended_price is not None and ln.quantity is not None
        for ln in base_lines
    ):
        return base_lines

    enriched = list(base_lines)
    idx_by_id = {ln.id: idx for idx, ln in enumerate(enriched)}

    for other in ordered_views:
        if other is base_view or not other.lines:
            continue
        other_to_base = _build_injective_line_map(other.lines, base_lines)
        for other_ln in other.lines:
            dst_id = other_to_base.get(other_ln.id)
            if dst_id is None:
                continue
            dst_idx = idx_by_id[dst_id]
            cur = enriched[dst_idx]
            changed = False
            kwargs: dict[str, Any] = {
                "id": cur.id,
                "title": cur.title or other_ln.title,
                "quantity": cur.quantity if cur.quantity is not None else other_ln.quantity,
            }
            if kwargs["title"] != cur.title or kwargs["quantity"] != cur.quantity:
                changed = True
            if cur.cancelled_quantity is not None:
                kwargs["cancelled_quantity"] = cur.cancelled_quantity
            elif other_ln.cancelled_quantity is not None:
                if kwargs["quantity"] is None or other_ln.cancelled_quantity <= kwargs["quantity"]:
                    kwargs["cancelled_quantity"] = other_ln.cancelled_quantity
                    changed = True
            if cur.unit_price is not None:
                kwargs["unit_price"] = cur.unit_price
            elif other_ln.unit_price is not None:
                kwargs["unit_price"] = other_ln.unit_price
                changed = True
            if cur.extended_price is not None:
                kwargs["extended_price"] = cur.extended_price
            elif other_ln.extended_price is not None:
                # Only import extended_price when quantities match (never import qty=3 extended price onto qty=1!)
                if cur.quantity is None or other_ln.quantity is None or cur.quantity == other_ln.quantity:
                    kwargs["extended_price"] = other_ln.extended_price
                    changed = True
            if cur.product_ids is not None:
                kwargs["product_ids"] = cur.product_ids
            elif other_ln.product_ids is not None:
                kwargs["product_ids"] = other_ln.product_ids
                changed = True
            if changed:
                enriched[dst_idx] = _build_contract(OrderLine, kwargs, context="Enriched order line")
    return tuple(enriched)


def _remap_delivery_group_id_map(
    src_view: ParsedOrderView,
    dst_lines: tuple[OrderLine, ...] | None,
    dst_dgs: tuple[DeliveryGroup, ...] | None,
) -> dict[str, str]:
    """Map `src_view`'s delivery_group IDs to `dst_dgs` IDs strictly by matched line-membership sets."""
    if not src_view.delivery_groups or not dst_dgs:
        return {}
    line_map = _build_injective_line_map(src_view.lines, dst_lines)

    dst_by_lineset: dict[frozenset[str], list[str]] = {}
    for dg in dst_dgs:
        if dg.lines:
            lset = frozenset(gl.line_id for gl in dg.lines)
            dst_by_lineset.setdefault(lset, []).append(dg.id)

    dg_map: dict[str, str] = {}
    used_dst: set[str] = set()
    for src_dg in src_view.delivery_groups:
        if not src_dg.lines:
            continue
        mapped_lids = [line_map.get(gl.line_id) for gl in src_dg.lines]
        if any(lid is None for lid in mapped_lids):
            continue
        lset = frozenset(lid for lid in mapped_lids if lid is not None)
        candidates = dst_by_lineset.get(lset, ())
        if len(candidates) == 1 and candidates[0] not in used_dst:
            dg_map[src_dg.id] = candidates[0]
            used_dst.add(candidates[0])
    return dg_map


def _merge_planned_tenders(
    order_id: str,
    ordered_views: list[ParsedOrderView],
) -> tuple[tuple[PlannedTender, ...] | None, CoverageEntry, dict[tuple[int, str], str]]:
    """Merge planned tenders across views preserving same-view multiplicity and per-view ID provenance.

    - Within the primary tender view, identical-type/value deductions (e.g. two -$10 gift cards)
      stay distinct.
    - Across views, matching is strictly 1-to-1 per tender key `(type, network, last4)`.
    - If a secondary view carries a DIFFERENT amount for a funding type already present with a
      concrete amount in a higher-precedence / newer view, the authoritative view's amount wins
      rather than duplicating both old and new deductions.
    - Returns `(merged_tenders, coverage_entry, {(id(view), old_tid): new_tid})`.
    """
    views_with_tenders = [v for v in ordered_views if v.planned_tenders is not None]
    if not views_with_tenders:
        return None, CoverageEntry(state="unknown"), {}

    # Order tender views by (observed_at desc, view_precedence desc, richness desc) so newer
    # changed deductions supersede older deductions cleanly, while ties keep view precedence.
    ranked_tender_views = sorted(
        views_with_tenders,
        key=lambda v: (
            _parse_utc_sort_key(v.observed_at),
            _view_rank(v),
            _order_view_tiebreak_key(v),
        ),
        reverse=True,
    )

    merged: list[PlannedTender] = []
    # Track which tender keys already had concrete amounts established by a higher-ranked view
    priced_keys_from_higher: set[tuple[str, str | None, str | None]] = set()
    scoped_id_remap: dict[tuple[int, str], str] = {}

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

    # Seed from highest-ranked view preserving its FULL multiplicity verbatim!
    first_view = ranked_tender_views[0]
    assert first_view.planned_tenders is not None
    for t in first_view.planned_tenders:
        new_id = _alloc_id(t.id, t.type)
        scoped_id_remap[(id(first_view), t.id)] = new_id
        kwargs: dict[str, Any] = {"id": new_id, "type": t.type, "amount": t.amount}
        if t.network is not None:
            kwargs["network"] = t.network
        if t.last4 is not None:
            kwargs["last4"] = t.last4
        merged.append(_build_contract(PlannedTender, kwargs, context="Merged planned tender"))
        if t.amount is not None:
            priced_keys_from_higher.add((t.type, t.network, t.last4))

    # Enrich from complementary views strictly 1-to-1 (never collapsing same-view multiplicity!)
    for v in ranked_tender_views[1:]:
        assert v.planned_tenders is not None
        used_merged_indices: set[int] = set()
        newly_priced_keys: set[tuple[str, str | None, str | None]] = set()
        for t in v.planned_tenders:
            key = (t.type, t.network, t.last4)
            matched_idx: int | None = None
            # Prefer exact-amount match first, then unpriced match
            for idx, existing in enumerate(merged):
                if idx in used_merged_indices:
                    continue
                if (existing.type, existing.network, existing.last4) == key and existing.amount == t.amount:
                    matched_idx = idx
                    break
            if matched_idx is None:
                for idx, existing in enumerate(merged):
                    if idx in used_merged_indices:
                        continue
                    if (existing.type, existing.network, existing.last4) == key and (
                        existing.amount is None or t.amount is None
                    ):
                        matched_idx = idx
                        break

            if matched_idx is not None:
                used_merged_indices.add(matched_idx)
                existing = merged[matched_idx]
                scoped_id_remap[(id(v), t.id)] = existing.id
                if existing.amount is None and t.amount is not None:
                    kwargs = {"id": existing.id, "type": existing.type, "amount": t.amount}
                    if existing.network is not None:
                        kwargs["network"] = existing.network
                    if existing.last4 is not None:
                        kwargs["last4"] = existing.last4
                    merged[matched_idx] = _build_contract(
                        PlannedTender,
                        kwargs,
                        context="Enriched planned tender",
                    )
                    newly_priced_keys.add(key)
            elif key in priced_keys_from_higher:
                # An older/lower view has a conflicting deduction amount for a tender key already
                # authoritatively priced by a newer/higher view -> do NOT append stale duplicate!
                continue
            else:
                # Complementary tender absent in higher view -> preserve it!
                new_id = _alloc_id(t.id, t.type)
                scoped_id_remap[(id(v), t.id)] = new_id
                kwargs = {"id": new_id, "type": t.type, "amount": t.amount}
                if t.network is not None:
                    kwargs["network"] = t.network
                if t.last4 is not None:
                    kwargs["last4"] = t.last4
                merged.append(_build_contract(PlannedTender, kwargs, context="Complementary planned tender"))
                used_merged_indices.add(len(merged) - 1)
                if t.amount is not None:
                    newly_priced_keys.add(key)
        priced_keys_from_higher.update(newly_priced_keys)

    all_priced = all(t.amount is not None for t in merged)
    merged_keys = {(t.type, t.network, t.last4) for t in merged}
    any_full_complete_view = any(
        v.coverage.planned_tenders.state == "complete"
        and v.planned_tenders is not None
        and {(t.type, t.network, t.last4) for t in v.planned_tenders} >= merged_keys
        for v in views_with_tenders
    )
    best_tender_view = _pick_best_view_for_section(views_with_tenders, "planned_tenders")
    cov_state = "complete" if (all_priced and any_full_complete_view) else "partial"
    cov = CoverageEntry(
        state=cov_state,
        scope=order_id,
        view=best_tender_view.coverage.planned_tenders.view or best_tender_view.view,
        observed_at=best_tender_view.coverage.planned_tenders.observed_at or best_tender_view.observed_at,
    )
    return tuple(merged), cov, scoped_id_remap


def _merge_order_views(
    order_id: str,
    views: list[ParsedOrderView],
    *,
    source: str,
    payments_coverage: CoverageEntry | None,
    observed_debit_tender_types: set[str],
) -> SnapshotRecord:
    """Merge complementary views of the same order using explicit, order-independent precedence."""
    ordered_views = sorted(
        views,
        key=lambda v: (
            _view_rank(v),
            _parse_utc_sort_key(v.observed_at),
            _order_view_tiebreak_key(v),
        ),
        reverse=True,
    )
    primary = ordered_views[0]

    # An item table nobody could read (`()`) must not hide lines another view has.
    lines_winner = _pick_best_view_for_section([v for v in ordered_views if v.lines] or ordered_views, "lines")
    # A Fresh page checks its lines against its own item count and subtotal, and flags weights. Another view
    # that merely lists items must not replace those lines or their coverage, only fill gaps in them.
    fresh_views = [v for v in ordered_views if v.view == "grocery_order_details" and v.lines]
    if fresh_views:
        lines_winner = max(
            fresh_views,
            key=lambda v: (
                _parse_utc_sort_key(v.observed_at),
                len(v.lines or ()),
                -_COVERAGE_RANK[v.coverage.lines.state],
            ),
        )
    dg_winner = _pick_best_view_for_section(ordered_views, "delivery_groups")
    adj_winner = _pick_best_view_for_section(ordered_views, "adjustments")
    if adj_winner.coverage.adjustments is not None and adj_winner.coverage.adjustments.state == "partial":
        # No view has a complete breakdown: prefer one whose rows add up to its own final total, so a
        # view that omits a deduction never hides a view that has it. Ties keep the normal precedence.
        adj_winner = max(
            (
                v
                for v in ordered_views
                if v.coverage.adjustments is not None and v.coverage.adjustments.state == "partial"
            ),
            key=lambda v: (
                breakdown_reconciles(v.adjustments, v.totals, v.planned_tenders) is True,
                _section_rank(v, v.coverage.adjustments),
            ),
        )
    totals_winner = _pick_best_view_for_section(ordered_views, "totals")

    selected_lines: tuple[OrderLine, ...] | None = lines_winner.lines
    lines_cov: CoverageEntry = lines_winner.coverage.lines

    # Keep dependent sections (lines + delivery_groups) coherent; NEVER cross-wire positional IDs!
    selected_dgs: tuple[DeliveryGroup, ...] | None = dg_winner.delivery_groups
    dg_cov: CoverageEntry = dg_winner.coverage.delivery_groups or CoverageEntry(state="unknown")
    dgs_source_view: ParsedOrderView = dg_winner
    if dg_winner is not lines_winner and selected_dgs is not None and len(selected_dgs) > 0:
        remapped = _remap_delivery_groups_to_lines(dg_winner.lines, selected_dgs, selected_lines)
        if remapped is not None:
            selected_dgs = remapped
            dgs_source_view = dg_winner
        elif (
            not fresh_views
            and dg_winner.lines is not None
            and _COVERAGE_RANK[dg_winner.coverage.lines.state] >= _COVERAGE_RANK[lines_cov.state]
        ):
            lines_winner = dg_winner
            selected_lines = dg_winner.lines
            lines_cov = dg_winner.coverage.lines
            dgs_source_view = dg_winner
        else:
            selected_dgs = lines_winner.delivery_groups
            dg_cov = lines_winner.coverage.delivery_groups or CoverageEntry(state="unknown")
            dgs_source_view = lines_winner

    # Enrich unpriced lines on details from compatible richer invoice lines
    if selected_lines is not None:
        selected_lines = _enrich_lines_from_complementary_views(
            selected_lines,
            ordered_views,
            base_view=lines_winner,
        )

    # Never call lines complete beside another snapshot's different subtotal, or when an equally recent
    # Fresh page was not sure of them.
    if (
        fresh_views
        and lines_cov.state == "complete"
        and (
            line_totals_contradict(lines_winner.lines or (), totals_winner.totals)
            or any(
                v.coverage.lines.state != "complete"
                for v in fresh_views
                if _parse_utc_sort_key(v.observed_at) == _parse_utc_sort_key(lines_winner.observed_at)
            )
        )
    ):
        lines_cov = CoverageEntry(
            state="partial",
            scope=lines_cov.scope,
            view=lines_cov.view,
            observed_at=lines_cov.observed_at,
        )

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

    # Field-level merged planned tenders with per-view scoped ID remapping
    selected_tenders, tenders_cov, scoped_tender_id_remap = _merge_planned_tenders(order_id, ordered_views)
    tender_ids = {t.id for t in selected_tenders} if selected_tenders is not None else set()

    # Remap delivery_group totals through matched shipment membership (NEVER positional dg1 == dg1!)
    selected_totals: tuple[OrderTotal, ...] | None = totals_winner.totals
    totals_cov: CoverageEntry = totals_winner.coverage.totals or CoverageEntry(state="unknown")
    if selected_totals is not None:
        dg_id_remap = (
            {dg.id: dg.id for dg in selected_dgs}
            if (totals_winner is dgs_source_view and selected_dgs is not None)
            else _remap_delivery_group_id_map(totals_winner, selected_lines, selected_dgs)
        )
        dropped_group_total = False
        cleaned_totals: list[OrderTotal] = []
        for tot in selected_totals:
            target_dg_id = tot.delivery_group_id
            if tot.scope == "delivery_group":
                mapped_dg = dg_id_remap.get(tot.delivery_group_id or "")
                if mapped_dg is None or mapped_dg not in group_ids:
                    dropped_group_total = True
                    continue
                target_dg_id = mapped_dg

            target_atids = tot.applied_tender_ids
            if tot.applied_tender_ids is not None:
                remapped_tids = tuple(
                    scoped_tender_id_remap.get((id(totals_winner), tid), "")
                    for tid in tot.applied_tender_ids
                )
                if all(tid and tid in tender_ids for tid in remapped_tids):
                    target_atids = remapped_tids
                else:
                    target_atids = None

            if target_dg_id != tot.delivery_group_id or target_atids != tot.applied_tender_ids:
                tot_kwargs: dict[str, Any] = {
                    "label": tot.label,
                    "value": tot.value,
                    "scope": tot.scope,
                    "basis": tot.basis,
                }
                if target_dg_id is not None:
                    tot_kwargs["delivery_group_id"] = target_dg_id
                if tot.basis == "remaining_due" or target_atids is not None:
                    tot_kwargs["applied_tender_ids"] = target_atids
                tot = _build_contract(OrderTotal, tot_kwargs, context="Remapped order total")
            cleaned_totals.append(tot)

        selected_totals = tuple(cleaned_totals) if cleaned_totals else None
        if selected_totals is None:
            totals_cov = CoverageEntry(state="unknown")
        elif dropped_group_total and totals_cov.state == "complete":
            totals_cov = CoverageEntry(
                state="partial",
                scope=totals_cov.scope,
                view=totals_cov.view,
                observed_at=totals_cov.observed_at,
            )

    # Adjustments and totals can come from different views: never call a mismatched pair complete.
    if (
        adj_cov.state == "complete"
        and breakdown_reconciles(selected_adjs, selected_totals, selected_tenders) is False
    ):
        adj_cov = CoverageEntry(
            state="partial",
            scope=adj_cov.scope,
            view=adj_cov.view,
            observed_at=adj_cov.observed_at,
        )

    # Downgrade payments coverage from complete -> partial if ANY non-card planned tender type
    # (e.g. gift_card or rewards_points) lacks a matching observed DEBIT (charge) tender type!
    pay_cov = payments_coverage if payments_coverage is not None else CoverageEntry(state="unknown")
    if pay_cov.state == "complete" and selected_tenders is not None:
        required_non_card_types = {
            t.type for t in selected_tenders if t.type in {"gift_card", "rewards_points"}
        }
        if not required_non_card_types.issubset(observed_debit_tender_types):
            pay_cov = CoverageEntry(
                state="partial",
                scope=pay_cov.scope,
                view=pay_cov.view,
                observed_at=pay_cov.observed_at,
            )

    # Time-varying `status` picks newest non-unknown observation across views; other scalars follow precedence
    # A subscription charge date outranks any other date, whichever page shows it.
    placed = next(
        (v.placed for v in ordered_views if v.placed is not None and v.placed_is_charge_date),
        next((v.placed for v in ordered_views if v.placed is not None), None),
    )
    views_newest_first = sorted(
        ordered_views,
        key=lambda v: (
            _parse_utc_sort_key(v.observed_at),
            _view_rank(v),
            _order_view_tiebreak_key(v),
        ),
        reverse=True,
    )
    status = next((v.status for v in views_newest_first if v.status != "unknown"), primary.status)
    merchant = next((v.merchant for v in ordered_views if v.merchant is not None), None)
    currency = primary.currency

    # Merge Amazon extensions (higher precedence wins on overlapping keys)
    ext_amazon: dict[str, Any] = {}
    for v in reversed(ordered_views):
        for k, val in v.extensions_amazon:
            ext_amazon[k] = val
    if selected_lines and not _is_unsupported(lines_winner) and lines_winner.view != "order_history":
        ext_amazon.pop("unsupported_layout", None)

    ts_candidates = [v.observed_at for v in ordered_views]
    if pay_cov.observed_at is not None:
        ts_candidates.append(pay_cov.observed_at)
    record_observed_at = _max_timestamp(ts_candidates)

    coverage = _build_contract(
        OrderCoverage,
        {
            "lines": lines_cov,
            "payments": pay_cov,
            "planned_tenders": tenders_cov,
            "delivery_groups": dg_cov,
            "adjustments": adj_cov,
            "totals": totals_cov,
        },
        context="Merged order coverage",
    )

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
    order_data = _build_contract(OrderData, order_data_kwargs, context="Merged order snapshot")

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
    return _build_contract(SnapshotRecord, record_kwargs, context="Merged order record")


# ---------------------------------------------------------------------------
# Order-Independent, Indexed, Transitive Transaction Combiner
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _TxObservation:
    page_idx: int
    page_digest: str
    row: ParsedTransactionRow
    sig_key: tuple[Any, ...]
    order_ids: frozenset[str]
    maybe_split_list: bool  # from a saved page that can be one part of a longer list


@dataclass
class _TransactionCluster:
    kind: str
    sig_keys: set[tuple[Any, ...]]
    source_id: str | None
    observations: list[_TxObservation] = field(default_factory=list)
    page_indices: set[int] = field(default_factory=set)
    order_ids: set[str] = field(default_factory=set)


def _comparable_tender_key(tender: TenderHint | None) -> tuple[int, str, str, str]:
    """Fully comparable tagged tuple for optional TenderHint (never mixes None with str/tuple)."""
    if tender is None:
        return (0, "", "", "")
    return (1, tender.type, tender.network or "", tender.last4 or "")


def _tenders_conflict(a: TenderHint | None, b: TenderHint | None) -> bool:
    """A missing tender, card network or last 4 digits never conflicts with a known one."""
    if a is None or b is None:
        return False
    return (
        a.type != b.type
        or (a.network is not None and b.network is not None and a.network != b.network)
        or (a.last4 is not None and b.last4 is not None and a.last4 != b.last4)
    )


def _resolve_tender(newest_first: list[TenderHint]) -> TenderHint | None:
    """Take the newest tender, and fill what it does not name from older ones that agree with it."""
    if not newest_first:
        return None
    tender = newest_first[0]
    for older in newest_first[1:]:
        if not _tenders_conflict(tender, older):
            known = {"network": tender.network or older.network, "last4": tender.last4 or older.last4}
            tender = TenderHint(type=tender.type, **{k: v for k, v in known.items() if v is not None})
    return tender


def _tx_sig_key(row: ParsedTransactionRow) -> tuple[Any, ...]:
    """Status-independent, context-independent, fully comparable matching signature."""
    date_tag = (1, row.date.isoformat()) if row.date is not None else (0, "")
    return (
        row.kind,
        date_tag,
        _canonical_decimal_str(row.amount.amount),
        row.amount.currency,
        _comparable_tender_key(row.tender),
    )


def _obs_alloc_tuple(row: ParsedTransactionRow) -> tuple[tuple[str, int, str, str], ...]:
    return tuple(
        sorted(
            (
                ol.order_id,
                1 if ol.amount is not None else 0,
                _canonical_decimal_str(ol.amount.amount) if ol.amount else "",
                format(ol.amount.amount, "f") if ol.amount else "",
            )
            for ol in row.order_links
        )
    )


def _obs_canonical_sort_key(obs: _TxObservation) -> tuple[Any, ...]:
    """Input-order-independent, fully comparable canonical ordering for transaction observations."""
    row = obs.row
    sorted_oids = tuple(sorted(obs.order_ids))
    return (
        0 if row.source_id is not None else 1,
        -len(sorted_oids),
        row.source_id or "",
        sorted_oids,
        obs.sig_key,
        _obs_alloc_tuple(row),
        row.status,
        format(row.amount.amount, "f"),
        _parse_utc_sort_key(row.observed_at),
        obs.maybe_split_list,
        obs.page_digest,
    )


def _obs_recency_key(obs: _TxObservation) -> tuple[Any, ...]:
    """Sort key picking newest observation first with deterministic full-content & spelling tiebreak."""
    row = obs.row
    return (
        _parse_utc_sort_key(row.observed_at)[:-1],  # without the spelling, so equal times are equal
        {"unknown": 0, "completed": 2}.get(row.status, 1),
        row.date or _dt.date.min,
        1 if row.source_id is not None else 0,
        len(obs.order_ids),
        tuple(sorted(obs.order_ids)),
        _obs_alloc_tuple(row),
        obs.sig_key,
        len(format(row.amount.amount, "f")),
        format(row.amount.amount, "f"),
        row.status,
        row.observed_at,
        obs.page_digest,
    )


def _clusters_compatible_for_merge(c1: _TransactionCluster, c2: _TransactionCluster) -> bool:
    if c1.kind != c2.kind:
        return False
    if c1.source_id is not None and c2.source_id is not None:
        return c1.source_id == c2.source_id
    if not c1.page_indices.isdisjoint(c2.page_indices):
        return False
    if not (c1.sig_keys & c2.sig_keys):
        return False
    if c1.order_ids & c2.order_ids:
        return True
    if not c1.order_ids or not c2.order_ids:
        return True
    return False


def _moved_date_distance(c1: _TransactionCluster, c2: _TransactionCluster) -> _dt.timedelta | None:
    """Return the closest distance between the dates of two clusters, or None if they can't be one charge."""
    if c1.order_ids.isdisjoint(c2.order_ids) or not c1.page_indices.isdisjoint(c2.page_indices):
        return None
    if c1.source_id is not None and c2.source_id is not None:
        return None
    if all(any(obs.maybe_split_list for obs in c.observations) for c in (c1, c2)):
        return None
    if any(_tenders_conflict(a.row.tender, b.row.tender) for a in c1.observations for b in c2.observations):
        return None
    dates1, dates2 = ([obs.row.date for obs in c.observations if obs.row.date] for c in (c1, c2))
    if len(dates1) + len(dates2) < len(c1.observations) + len(c2.observations):
        return None
    if max(dates1 + dates2) - min(dates1 + dates2) > _MAX_DATE_SHIFT:
        return None
    return min(abs(d1 - d2) for d1 in dates1 for d2 in dates2)


def _merge_moved_dates(clusters: list[_TransactionCluster]) -> list[_TransactionCluster]:
    """Merge what is left of each charge whose date or card differs between pages, closest dates first.

    All rows of one charge lie within `_MAX_DATE_SHIFT`, so the result does not depend on the page order.
    """
    same_amount: dict[tuple[str, str, str], list[_TransactionCluster]] = {}
    for cluster in clusters:
        # A charge with Amazon's own reference can have had other amounts before.
        amount = max(cluster.observations, key=_obs_recency_key).row.amount
        key = (cluster.kind, _canonical_decimal_str(amount.amount), amount.currency)
        same_amount.setdefault(key, []).append(cluster)

    def _tie_key(c1: _TransactionCluster, c2: _TransactionCluster) -> tuple[Any, ...]:
        rows = sorted(sorted(_obs_canonical_sort_key(o) for o in c.observations) for c in (c1, c2))
        first_date = min(o.row.date for c in (c1, c2) for o in c.observations if o.row.date is not None)
        return (len(c1.order_ids ^ c2.order_ids), first_date, rows)

    merged: list[_TransactionCluster] = []
    for group in same_amount.values():
        left = dict(enumerate(group))
        pairs = {
            (i, j): distance
            for (i, c1), (j, c2) in combinations(left.items(), 2)
            if (distance := _moved_date_distance(c1, c2)) is not None
        }
        while pairs:
            # Of equally close pairs, take the rows with the fewest matches on each other's pages first, so
            # that a row without a card doesn't use up the only match of a row with one.
            matches = Counter(
                (a, page) for pair in pairs for a, b in (pair, pair[::-1]) for page in left[b].page_indices
            )
            closest = min(pairs.values())
            rank = {
                (i, j): max(matches[i, page] for page in left[j].page_indices)
                + max(matches[j, page] for page in left[i].page_indices)
                for (i, j), distance in pairs.items()
                if distance == closest
            }
            best = min(rank.values())
            i, j = min((p for p in rank if rank[p] == best), key=lambda p: _tie_key(left[p[0]], left[p[1]]))
            target, other = left[i], left.pop(j)
            target.observations.extend(other.observations)
            target.page_indices |= other.page_indices
            target.order_ids |= other.order_ids
            pairs = {pair: distance for pair, distance in pairs.items() if i not in pair and j not in pair}
            for k, cluster in left.items():
                if k != i and (distance := _moved_date_distance(target, cluster)) is not None:
                    pairs[min(i, k), max(i, k)] = distance
        merged.extend(left.values())
    return merged


def _combine_transactions(
    pages: list[ParsedPage],
    *,
    source: str,
) -> tuple[list[SnapshotRecord], dict[str, set[str]]]:
    """Combine transaction rows order-independently while preserving same-page twin debits.

    Returns `(transaction_records, debit_tender_types_by_order)`.
    """
    rows_by_page: dict[int, list[ParsedTransactionRow]] = {}
    maybe_split_lists: set[int] = set()
    tx_stream_page_idx: dict[str, int] = {}
    next_logical_page_idx = 0
    for page in pages:
        if not page.transactions:
            continue
        # Pages from the same paginated browser transaction stream (`browser-tx<N>-p<M>`)
        # represent disjoint slices of one continuous ledger, so they share one logical
        # page index to preserve twin debits split across consecutive pages while still
        # deduplicating overlapping observations from distinct streams or local captures.
        label_match = (
            _PAGINATED_TX_STREAM_LABEL_RE.fullmatch(page.source_label)
            if page.source_label is not None
            else None
        )
        if label_match is not None:
            stream_key = label_match.group(1)
            if stream_key not in tx_stream_page_idx:
                tx_stream_page_idx[stream_key] = next_logical_page_idx
                next_logical_page_idx += 1
            page_idx = tx_stream_page_idx[stream_key]
        else:
            page_idx = next_logical_page_idx
            next_logical_page_idx += 1
            if page.has_pagination:
                maybe_split_lists.add(page_idx)

        rows_by_page.setdefault(page_idx, []).extend(page.transactions)

    observations: list[_TxObservation] = []
    for page_idx, rows in rows_by_page.items():
        # Only pages with the same rows share a digest, so sorting by it never depends on the input order.
        page_digest = hashlib.sha256("|".join(sorted(map(repr, rows))).encode("utf-8")).hexdigest()[:16]
        for row in rows:
            observations.append(
                _TxObservation(
                    page_idx=page_idx,
                    page_digest=page_digest,
                    row=row,
                    sig_key=_tx_sig_key(row),
                    order_ids=frozenset(ol.order_id for ol in row.order_links),
                    maybe_split_list=page_idx in maybe_split_lists,
                )
            )

    observations.sort(key=_obs_canonical_sort_key)

    clusters: list[_TransactionCluster] = []
    clusters_by_sid: dict[tuple[str, str], _TransactionCluster] = {}
    clusters_by_sig: dict[tuple[Any, ...], list[_TransactionCluster]] = {}

    def _register_cluster_sig(cluster: _TransactionCluster, sig_key: tuple[Any, ...]) -> None:
        if sig_key not in cluster.sig_keys:
            cluster.sig_keys.add(sig_key)
        bucket = clusters_by_sig.setdefault(sig_key, [])
        if cluster not in bucket:
            bucket.append(cluster)

    for obs in observations:
        row = obs.row
        matched: _TransactionCluster | None = None

        # 1. Exact explicit source_id match (authoritative across pages AND within same page!)
        if row.source_id is not None:
            matched = clusters_by_sid.get((row.kind, row.source_id))

        # 2. Indexed signature-bucket match (covers updated-date sid clusters registered under all observed sigs!)
        if matched is None:
            bucket = clusters_by_sig.get(obs.sig_key, ())
            best_score: tuple[int, int, int] | None = None
            for cand in bucket:
                if row.source_id is not None and cand.source_id is not None and cand.source_id != row.source_id:
                    continue
                if obs.page_idx in cand.page_indices:
                    continue
                overlap = len(cand.order_ids & obs.order_ids)
                if overlap > 0:
                    # Keep equal rows of many pages together: spread out, they block pairs with moved dates later.
                    pages = len(cand.page_indices)
                    score = (2, overlap, pages if cand.order_ids == obs.order_ids else -pages)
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
            _register_cluster_sig(matched, obs.sig_key)
            if matched.source_id is None and row.source_id is not None:
                matched.source_id = row.source_id
                clusters_by_sid[(row.kind, row.source_id)] = matched
        else:
            new_cluster = _TransactionCluster(
                kind=row.kind,
                sig_keys={obs.sig_key},
                source_id=row.source_id,
                observations=[obs],
                page_indices={obs.page_idx},
                order_ids=set(obs.order_ids),
            )
            clusters.append(new_cluster)
            if row.source_id is not None:
                clusters_by_sid[(row.kind, row.source_id)] = new_cluster
            _register_cluster_sig(new_cluster, obs.sig_key)

    # 3. Fixed-point transitive cluster reconciliation within signature buckets
    for bucket in clusters_by_sig.values():
        if len(bucket) < 2:
            continue
        merged_any = True
        while merged_any:
            merged_any = False
            i = 0
            while i < len(bucket):
                c1 = bucket[i]
                if c1 not in clusters:
                    bucket.pop(i)
                    continue
                j = i + 1
                while j < len(bucket):
                    c2 = bucket[j]
                    if c2 not in clusters or c1 is c2:
                        bucket.pop(j)
                        continue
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
                        for sk in c2.sig_keys:
                            _register_cluster_sig(c1, sk)
                        if c1.source_id is None and c2.source_id is not None:
                            c1.source_id = c2.source_id
                        bucket.pop(j)
                        clusters.remove(c2)
                        merged_any = True
                    else:
                        j += 1
                i += 1

    # 4. Pair the rows that are still left over because their date or card differs between pages
    clusters = _merge_moved_dates(clusters)

    # 5. Resolve per-field newest-observation state for each cluster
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
    debit_tender_types_by_order: dict[str, set[str]] = {}

    for cluster in clusters:
        obs_newest_first = sorted(cluster.observations, key=_obs_recency_key, reverse=True)
        newest = obs_newest_first[0].row

        status = next(
            (o.row.status for o in obs_newest_first if o.row.status != "unknown"),
            "unknown",
        )
        tx_date = next((o.row.date for o in obs_newest_first if o.row.date is not None), None)
        tender = _resolve_tender([o.row.tender for o in obs_newest_first if o.row.tender is not None])
        source_id = next((o.row.source_id for o in obs_newest_first if o.row.source_id is not None), None)
        observed_at = _max_timestamp(o.row.observed_at for o in obs_newest_first)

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

        if cluster.kind == "charge" and tender is not None:
            for oid in sorted_oids:
                debit_tender_types_by_order.setdefault(oid, set()).add(tender.type)

        # Stable, status-free, order-scoped fallback entity key so unrelated orders never collide
        # across separate vs combined invocations. Amazon can move the date of a charge, so the date
        # is part of the key only when no order names the charge.
        if source_id is not None:
            base_id_key = f"{source}|{cluster.kind}|sid|{source_id}"
        else:
            tender_str = (
                f"{tender.type}:{tender.network or ''}:{tender.last4 or ''}"
                if tender is not None
                else "none"
            )
            orders_str = ",".join(sorted_oids)
            date_str = "" if sorted_oids else tx_date.isoformat() if tx_date else "none"
            base_id_key = (
                f"{source}|{cluster.kind}|"
                f"{date_str}|"
                f"{_canonical_decimal_str(newest.amount.amount)}|{newest.amount.currency}|"
                f"{tender_str}|{orders_str}"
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

    resolved_list.sort(
        key=lambda r: (
            r.base_id_key,
            r.date or _dt.date.max,
            tuple((oid, _canonical_decimal_str(amt.amount) if amt else "") for oid, amt in r.order_links),
            # Pending and completed sort last, so a declined charge keeps its ID when its retry completes.
            r.status in ("pending", "completed"),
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
                _build_contract(
                    OrderLink,
                    {
                        "order_id": oid,
                        "state": "confirmed",
                        "basis": rtx.view,
                        "amount": amt,
                    },
                    context="Transaction order link",
                )
                for oid, amt in rtx.order_links
            )
            if rtx.order_links
            else None
        )

        if rtx.kind == "charge":
            data: ChargeData | RefundData = _build_contract(
                ChargeData,
                {
                    "status": rtx.status,
                    "date": rtx.date,
                    "amount": rtx.amount,
                    "tender": rtx.tender,
                    "view": rtx.view,
                    "links": {
                        "orders": order_link_models,
                        "lines": None,
                        "delivery_groups": None,
                    },
                },
                context="Charge snapshot",
            )
        else:
            data = _build_contract(
                RefundData,
                {
                    "status": rtx.status,
                    "date": rtx.date,
                    "amount": rtx.amount,
                    "tender": rtx.tender,
                    "view": rtx.view,
                    "links": {
                        "orders": order_link_models,
                        "lines": None,
                        "delivery_groups": None,
                        "charges": None,
                    },
                },
                context="Refund snapshot",
            )
        rec = _build_contract(
            SnapshotRecord,
            {
                "v": 1,
                "source": source,
                "kind": rtx.kind,
                "id": entity_id,
                "source_id": rtx.source_id,
                "observed_at": rtx.observed_at,
                "data": data,
            },
            context="Transaction record",
        )
        records.append(rec)

    return records, debit_tender_types_by_order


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

    tx_records, debit_tender_types_by_order = _combine_transactions(parsed_pages, source=source)

    orders_by_id: dict[str, list[ParsedOrderView]] = {}
    for page in parsed_pages:
        for order_view in page.orders:
            orders_by_id.setdefault(order_view.order_id, []).append(order_view)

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
                observed_debit_tender_types=debit_tender_types_by_order.get(order_id, set()),
            )
        )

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
