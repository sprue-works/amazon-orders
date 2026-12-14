# Offline v1 Order and Payment Lifecycle Fixture Suite

This document describes the language-neutral offline fixture suite for the `v1` retailer-neutral JSON Lines contract ([`docs/contract-v1.md`](contract-v1.md)). Every fixture uses invented synthetic data only and executes completely offline with no live account or network access, before any normalizer, store, or HTML reader exists.

## Directory Layout

All fixture data is plain UTF-8 JSON and LF-terminated JSON Lines under [`fixtures/v1/`](../fixtures/v1/) so non-Python consumers (for example `orders-ynab`) and downstream producer tickets can consume the same corpus without duplicating test vectors:

```text
fixtures/v1/
├── manifest.json                   # Ordered index of all 15 cases
├── suite-manifest.schema.json      # Draft 2020-12 schema for manifest.json
├── fixture-case.schema.json        # Draft 2020-12 schema for each case.json
├── expected-snapshots.schema.json  # Draft 2020-12 schema for each expected-snapshots.json
└── cases/
    └── <NN>-<slug>/
        ├── case.json                   # Metadata, sanitized observations, assertions, replay/negative checks
        ├── expected-stream*.jsonl      # Ordered v1 JSON Lines change stream(s) (UTF-8, LF, no BOM)
        ├── expected-stream-info*.json  # Matching v1 stream-info metadata
        └── expected-snapshots.json     # Expected active & retracted entity snapshots after full replay
```

### Evidence Classification

The suite `manifest.json` top level and every `case.json` carry `synthetic_only: true`, and each case separates Phase 0 observations from unverified hypotheses and contract-level invariants:

- **`observed_pattern`** (`phase0_observed: true`) — Cases `01`–`03`. Structural patterns directly observed in the read-only Phase 0 browser study, rendered with invented synthetic values.
- **`hypothesis`** (`phase0_observed: false`, non-empty `hypothesis_notes`) — Cases `04`–`06` and `11`–`13`. Unverified retailer or payment-link behaviors (multi-debit orders, multi-order debits, gift/rewards funding splits, digital orders, repeated ASINs, partial cancellations, pending-to-posted transitions, late link corrections, refund-before-parent) encoded as testable hypotheses until real captures confirm or refine them.
- **`contract_invariant`** (`phase0_observed: false`) — Cases `07`–`10`, `14`, and `15`. Producer/consumer guarantees defined by the v1 contract (recovery, privacy canaries, cross-source portability, sparse receipts, withdrawal/tombstone/restoration, and empty replacement streams).

## Case Inventory and Assertions

| # | Case ID | Classification | Observations & Expected Stream | Facts That Must Stay Unknown & Key Assertions |
| --- | --- | --- | --- | --- |
| 01 | `01-delivery-groups` | `observed_pattern` | 3 lines in 3 separate delivery groups (`order o1`, `seq 1`) + 1 completed debit (`charge c1`, `seq 2`). | Exactly 1 charge (never 3); `c1.links.delivery_groups`, `c1.links.lines`, `c1.links.orders[0].amount`, and `o1.planned_tenders[0].amount` stay `null`. |
| 02 | `02-subscription` | `observed_pattern` | Subscribe & Save order (`20.00` subtotal, `-2.00` discount, `1.44` tax, `19.44` grand total, masked card) with no visible transaction (`seq 1` only). | `0` charges emitted; `coverage.payments.state == "unknown"`; `planned_tenders[0].amount`, `delivery_groups` stay `null`; Grand Total `basis` stays `"unknown"`. |
| 03 | `03-replacement-vs-refund` | `observed_pattern` | Replacement order + original debit + return-status link (`noop`, no credit) alongside refunded order (`before_tenders` + `refund_total`), original debit, and separate completed credit (`seq 1..5`), plus duplicate replay (`noop`). | `1` refund only (`r_refund` linked to `o_refund`, never `o_replace`); both original debits and completed credit survive exact replay; `r_refund.links.charges` and `links.lines` stay `null`. |
| 04 | `04-ambiguous-twins` | `hypothesis` | 2 identical units (`30.00` total, `10.00` gift, `20.00` remaining), 2 identical same-day `-10.00` card debits (`c1`, `c2`) in one capture, duplicate reparse (`noop`), stale summary (`noop`), late `+10.00` credit (`r1`, `seq 1..4`). | Both twin charges (`c1`, `c2`) and `r1` survive without duplication; stale summary does not regress `status`; `r1.links.charges` stays `null` (no confirmed link to `c1` or `c2`); planned card amount stays `null`. |
| 05 | `05-mixed-coverage` | `hypothesis` | Shared debit linked to 2 orders emitted once (`c_multi`), gift-only order (`0.00` remaining), digital order (`delivery_groups: []`), explicit funding (`50.00` gross, `20.00` gift, `5.00` rewards, `25.00` card, `25.00` remaining due), `25.00` remaining due with unknown funding coverage, and partially known planned tenders (`50.00` gross, `20.00` gift, `null` card, `30.00` remaining due) (`seq 1..8`). | Only `1` charge (`c_multi`) across the entire stream; `c_multi` per-order shares stay `null`; digital `delivery_groups == []`; exact `Decimal` checks enforce zero double deduction of gift/rewards and zero inferred card charges; unknown/partial funding preserves `null` tender amounts and coverage states. |
| 06 | `06-changing-quantities` | `hypothesis` | Repeated ASIN split across distinct lines `l1` (qty 3) and `l2` (qty 2), pending charge `c1` (`-40.00`), partial cancellation (`l1.cancelled_quantity: 1`, `o1 rev 2`), then `c1 rev 2` transitions from `pending` to `completed` (`-32.00`) (`seq 1..4`). | Pending transaction updates in place (`1` active charge, never `2`); `l1.quantity == 3` and `l1.cancelled_quantity == 1` preserved; repeated ASIN keeps `l1`/`l2` distinct; `c1.links.lines` stays `null`. |
| 07 | `07-recovery` | `contract_invariant` | Tied `observed_at` timestamps across separate order and transaction observations (`seq 1..3`), `o1 rev 2` (`delivered`), out-of-order stale observation (`noop`), malformed money rejection (`"$18.00"`, `"-0.00"`, float `18.0`), and manual refresh discovering late refund `r1` on unchanged old order `o1` (`seq 5`). | Two independent readers with overlapping retry batches process every published `seq` and converge identically; partial final record rejected (`partial_final_record`); out-of-order unseen `seq`, duplicate/conflicting `rev`, conflicting `seq`, and future cursor all fail without mutating state; `r1.links.charges` stays `null`. |
| 08 | `08-privacy` | `contract_invariant` | Raw capture samples contain synthetic address, full card PAN, session/cookie markers, and raw HTML; allowlisted observations emit sanitized `o1` and `c1` with masked `last4` only (`seq 1..2`). | Zero canary substrings appear in decoded JSON keys/strings or raw wire text across sanitized observations, snapshots, streams, `stream-info`, validator error diagnostics (`message` and `details`), and CLI output; `planned_tenders[0].amount` stays `null`. |
| 09 | `09-portability` | `contract_invariant` | Two streams sharing `store_id: "demo"`, entity IDs (`o1`, `c1`, `r1`), and `seq 1..3`: `amazon_reference` (byte-identical to `examples/reference-stream.jsonl`) and `receipts_colliding` (distinct merchant, leading-zero GTIN `00012345678905`, no `extensions`). | Both streams stay completely isolated in one `StreamSession` with independent checkpoints; leading zeros in GTIN preserved; `extensions` absent on `receipts`; `r1.links.charges` stays `null`. |
| 10 | `10-sparse-receipt` | `contract_invariant` | Synthetic `receipts` order (`rcpt-001`) with local ID, merchant, date, and total only (`seq 1`), alongside a second source (`card_alerts`) with matching merchant, date, and total. | `0` charges emitted; `source_id`, `lines`, `delivery_groups`, `adjustments`, and `planned_tenders` stay `null`; all non-total coverage states and `totals[0].basis` stay `"unknown"`; separate sources are never merged. |
| 11 | `11-late-correction` | `hypothesis` | Three orders (`oA`, `oB`, `oC`); charge `c1` moves from `candidate` `oA` (`rev 1`) to `confirmed` `oB` (`rev 2`) to `confirmed` `oC` (`rev 3`) (`seq 1..6`). | Candidate-only state at `seq 4` asserts `0` confirmed links; `seq 5` asserts confirmed `oB`; replacing `links` leaves only confirmed `oC` linked at `seq 6`; `reconsidered_order_ids` equals `["oA", "oB", "oC"]` (all old and new targets touched by any `links` replacement) and `invalidated_order_ids` equals `["oA", "oB"]` (prior linked orders no longer linked in the final snapshot); `c1.links.lines` stays `null`. |
| 12 | `12-shared-charge` | `hypothesis` | Orders `oA` and `oB` both have local line `id: "l1"`; shared `-30.00` charge `c1` confirms `12.00` for `oA` and `null` for `oB` (`rev 1`, `seq 3`), then confirms `18.00` for `oB` (`rev 2`, `seq 4`). | `1` shared charge emitted once; `oA` (`12.00` confirmed) and `oB` (`null` confirmed) identities/states/amounts asserted together at `seq 3` and `seq 4`; `reconsidered_order_ids` equals `["oA", "oB"]`; both `oA` and `oB` explicitly assert local `l1`; `c1.links.lines` and `links.delivery_groups` stay `null`. |
| 13 | `13-refund-first` | `hypothesis` | Credit `r1` (`+15.00`) arrives at `seq 1` before `o1` (`seq 2`) and `c1` (`seq 3`), gains confirmed charge link to `c1` at `rev 2` (`seq 4`), and corrects amount to `14.50` at `rev 3` (`seq 5`). | Forward reference to `o1` is tracked as unresolved at `seq 1` and resolves at `seq 2`; `seq 4` asserts confirmed parent charge `c1` with unchanged `15.00` amount before rev 3; `1` credit entity survives at `rev 3` (`14.50`, confirmed link to `c1`); `reconsidered_order_ids` equals `["o1"]` and `reconsidered_charge_ids` equals `["c1"]`; `r1.links.charges[0].amount` and `links.lines` stay `null`. |
| 14 | `14-restoration` | `contract_invariant` | Charge `c1` linked to `o1` (`rev 1`, `seq 2`), sparse observation preserves link (`noop`), explicit correction withdraws link to `[]` (`rev 2`, `seq 3`), tombstone retracts (`rev 3`, `seq 4`), explicit `retracted: false` restores same `id` (`rev 4`, `seq 5`). | Initial confirmed `o1` link asserted at `seq 2`; withdrawal at `seq 3` emits `[]` (not `null`); tombstone deactivates `c1` at `seq 4`; omitting `retracted: false` after tombstone is rejected (`implicit_restoration`); `reconsidered_order_ids` equals `["o1"]`; restoration preserves `c1.links.lines == null`. |
| 15 | `15-empty-replacement-stream` | `contract_invariant` | Empty replacement store (`amazon`/`store-new`, `high_water: 0`, 0-byte JSONL) alongside unaffected `receipts`/`receipts-main` (`seq 1..2`). | Expecting `store-old` at `after_seq: 0` fails with `store_id_mismatch`; omitting `stream-info` fails closed (`unverified_stream_identity`); bootstrapping `store-new` at `after_seq: 0` succeeds with `0` records while `receipts` resumes cleanly after `seq 1`. |

## Running Offline Validation

Run the full offline contract + fixture test suite via `uv`:

```sh
uv run --frozen pytest
```

Reusing the fixture loader and validator from Python code (for normalizer, storage, CLI, or consumer tests):

```python
from amazon_orders.fixtures import load_fixture_suite, validate_fixture_suite

assert validate_fixture_suite() == ()
suite = load_fixture_suite()
case = suite.get_case("12-shared-charge")
```

> **Note:** `default_fixtures_dir()` resolves `fixtures/v1/` relative to a source repository checkout. Callers running against an installed wheel (where `fixtures/` and `examples/` are not packaged) should pass an explicit `fixtures_dir=...` path, and pass `repo_root=...` if `examples/` is not located at `fixtures_dir.parents[1]/examples` (required by Case 09's byte-exact comparison against `examples/reference-stream.jsonl`).
