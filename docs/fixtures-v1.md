# Offline v1 Stateless Snapshot Fixture Suite

This document describes the language-neutral offline fixture suite for the stateless `v1` retailer-neutral JSON Lines snapshot contract ([`docs/contract-v1.md`](contract-v1.md)). Every fixture uses invented synthetic data only and executes completely offline with no account or network access.

## Directory Layout

All fixture data is plain UTF-8 JSON and LF-terminated JSON Lines under [`fixtures/v1/`](../fixtures/v1/) so downstream producers and independent consumers (such as `orders-ynab`) can share the same synthetic test corpus:

```text
fixtures/v1/
├── manifest.json                # Ordered index of positive snapshot cases and negative vectors
├── suite-manifest.schema.json   # Draft 2020-12 schema for manifest.json
├── fixture-case.schema.json     # Draft 2020-12 schema for each case.json
├── cases/
│   └── <NN>-<slug>/
│       ├── case.json            # Metadata, evidence classification, and declarative assertions
│       └── snapshots*.jsonl     # Stateless v1 JSON Lines snapshot emission(s) (UTF-8, LF, no BOM)
└── negative/
    └── <slug>.jsonl             # Invalid JSONL / schema / semantic / wire-framing vectors
```

### Evidence Classification

`manifest.json` and every `case.json` carry `synthetic_only: true`, and each positive case separates Phase 0 observations from unverified hypotheses and contract invariants:

- **`observed_pattern`** (`phase0_observed: true`) — Cases `01`–`03`: structural patterns observed in the read-only Phase 0 study, rendered with invented synthetic values.
- **`hypothesis`** (`phase0_observed: false`, non-empty `hypothesis_notes`) — Cases `04`–`06` and `10`: unverified retailer or payment-link patterns encoded as testable hypotheses until real captures confirm or refine them.
- **`contract_invariant`** (`phase0_observed: false`) — Cases `07`–`09`: producer/consumer guarantees defined by the v1 contract (privacy allowlist & diagnostic redaction, cross-source portability, sparse receipts).

## Positive Snapshot Cases

| # | Case ID | Classification | Snapshot Coverage & Key Assertions |
| --- | --- | --- | --- |
| 01 | `01-delivery-groups` | `observed_pattern` | 3 lines in 3 delivery groups (`o1`) + 1 completed debit (`c1`). Asserts 1 charge (never 3); `links.delivery_groups`, `links.lines`, `links.orders[0].amount`, and `planned_tenders[0].amount` stay `null`. |
| 02 | `02-subscription` | `observed_pattern` | Subscribe & Save order (`20.00` subtotal, `-2.00` discount, `1.44` tax, `19.44` grand total, masked card, `extensions.amazon.subscribe_and_save: true`) with 0 charges. Asserts `coverage.payments.state == "unknown"`, Grand Total `basis == "unknown"`, and `planned_tenders[0].amount == null`. |
| 03 | `03-replacement-vs-refund` | `observed_pattern` | Replacement order (`o_replace`) + debit (`c_replace`, no refund) alongside refunded order (`o_refund` with `before_tenders` + `refund_total`), debit (`c_refund`), and completed refund (`r_refund`). Asserts 1 refund linked only to `o_refund` with `links.charges == null` and `links.lines == null`. |
| 04 | `04-ambiguous-twins` | `hypothesis` | 2 identical units (`30.00` total, `10.00` gift, `20.00` remaining), 2 identical same-day `-10.00` card charges (`c1`, `c2`), and 1 `+10.00` refund (`r1`). Asserts both twin charges survive and `r1.links.charges` stays `null`. |
| 05 | `05-mixed-coverage` | `hypothesis` | Shared multi-order charge (`c_multi`), gift-only order (`0.00` remaining), digital order (`delivery_groups: []`), explicit gift+rewards+card split (`50.00` gross, `25.00` remaining), unknown funding (`planned_tenders: null`), and partial funding (`null` card amount). |
| 06 | `06-changing-quantities` | `hypothesis` | Repeated ASIN across distinct lines `l1` (`quantity: 3`, `cancelled_quantity: 1`) and `l2` (`quantity: 2`, `cancelled_quantity: 0`) with completed charge `c1` (`-32.00`). |
| 07 | `07-privacy` | `contract_invariant` | Sanitized `o1` and `c1` carrying only masked `last4: "4242"`, paired with synthetic privacy canaries (address, PAN, session/cookie tokens, raw HTML) verified absent from snapshots, validator diagnostics, and CLI output. |
| 08 | `08-portability` | `contract_invariant` | Two sources sharing entity IDs (`o1`, `c1`, `r1`): `amazon` (byte-identical to `examples/reference-stream.jsonl`) and `receipts` (leading-zero GTIN `00012345678905`, no `extensions`). Verifies clean cross-source isolation even when combined into one emission. |
| 09 | `09-sparse-receipt` | `contract_invariant` | Sparse `receipts` order (`rcpt-001`) with `source_id`, `lines`, `delivery_groups`, `adjustments`, and `planned_tenders` all `null` and `totals[0].basis == "unknown"`, alongside a separate `card_alerts` order (`alert-001`) with matching merchant, date, and total. |
| 10 | `10-shared-charge` | `hypothesis` | Orders `oA` and `oB` (both with local line `id: "l1"`) linked to a single shared `-30.00` charge `c1` with confirmed per-order amounts (`12.00` and `18.00`) and `links.lines == null`, `links.delivery_groups == null`. |

## Negative Validation Vectors

`fixtures/v1/negative/` holds 13 raw invalid JSONL files covering bad money formatting (`"$18.00"`, `"-0.00"`, float `18.0`), unsupported version (`v: 2`), legacy stateful envelope fields (`store_id`/`seq`/`rev`/`retracted`), duplicate `(source, kind, id)` within one emission, duplicate JSON object keys, dangling same-snapshot `line_id` and `delivery_group_id` references, unrecognized ISO 4217 currency (`"ZZZ"`), CRLF line endings, UTF-8 BOM, and unterminated partial final records.

## Running Offline Validation

```sh
uv run --frozen pytest
```

Reusing the fixture loader and validator from Python code:

```python
from amazon_orders.fixtures import load_fixture_suite, validate_fixture_suite

assert validate_fixture_suite() == ()
suite = load_fixture_suite()
case = suite.get_case("10-shared-charge")
```
