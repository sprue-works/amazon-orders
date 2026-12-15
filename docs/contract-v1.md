# Retailer-Neutral Orders v1 JSON Lines Contract

This document defines the version 1 (`v: 1`) public data contract, JSON Schemas, compatibility rules, stream identity and replay guarantees, and semantic checks beyond JSON Schema for `amazon-orders` and independent consumers such as `orders-ynab`.

## Artifacts

- Record schema: [`schemas/orders-v1.schema.json`](../schemas/orders-v1.schema.json)
- Stream metadata schema: [`schemas/stream-info-v1.schema.json`](../schemas/stream-info-v1.schema.json)
- Reference JSON Lines stream: [`examples/reference-stream.jsonl`](../examples/reference-stream.jsonl)
- Matching stream metadata: [`examples/reference-stream-info.json`](../examples/reference-stream-info.json)
- Offline validator library and CLI: [`src/amazon_orders/contract/validator.py`](../src/amazon_orders/contract/validator.py), [`src/amazon_orders/contract/cli.py`](../src/amazon_orders/contract/cli.py)

## 1. Wire Format and Schema Compilation

1. **JSON Schema Draft 2020-12 with format assertions enabled.** Both schemas target `https://json-schema.org/draft/2020-12/schema` and must be compiled with explicit `date` and `date-time` format assertions enabled (for example, Python `jsonschema.Draft202012Validator` with an explicit `FormatChecker` backed by strict RFC 3339 date and UTC leap-second-aware RFC 3339 date-time checks).
2. **UTF-8 JSON Lines framing.** Streams are encoded as valid UTF-8 with no BOM and no unpaired UTF-16 surrogate code points (including escaped lone surrogates such as `\ud800`), one JSON object per line, with unique member names at every nesting depth (including Unicode escape equivalents such as `"a"` and `"\u0061"`).
3. **Line termination and channel hygiene.** Writers terminate every record with LF (`\n`). Consumers reject CRLF line endings, blank lines, malformed JSON, non-object lines, and unterminated partial final records. Diagnostics go only to `stderr`; `stream-info` metadata is never emitted on the record channel.
4. **Reference-validator resource limits.** As defensive parser/validator bounds, the reference Python implementation enforces a maximum container nesting depth (`MAX_JSON_DEPTH = 128`), a maximum JSON node count per document (`MAX_JSON_NODES = 100,000`), and an integer magnitude bound (`MAX_INTEGER_BITS = 14,000`). Two distinct integer limits apply with different units and scopes (both report `malformed_json` when triggered during parsing or schema validation):
   - **Validator bit-length bound (`MAX_INTEGER_BITS = 14,000`, binary bits):** enforced unconditionally during value safety checks on both parsed JSON documents and direct Python inputs. Any integer value with `|n| >= 2^14,000` (more than 14,000 binary bits; the maximum allowed integer `2^14,000 - 1` is roughly `2.63 × 10^4214`, 4,215 decimal digits) is rejected, covering both Python `int` values and finite integral `Decimal` values (such as scientific-notation or `.0`-suffixed JSON integers like `1e5000`, which are parsed via `Decimal` rather than `int`).
   - **Python integer string-conversion limit (`sys.get_int_max_str_digits()`, default `4,300`, decimal digits):** a separate, process-configurable CPython guard (adjustable via `sys.set_int_max_str_digits()` or `PYTHONINTMAXSTRDIGITS`, or disabled with `0`) measured in base-10 digits rather than bits. During JSON decoding, `json.loads` rejects plain base-10 JSON integer tokens (without `.`, `e`, or `E`) exceeding the configured decimal-digit limit before safety checks run; the same CPython guard also applies to any `int`↔decimal-string conversion in the process (for example, if `jsonschema` formats a validation error on a direct Python `int` that passes the 14,000-bit check). Integral `Decimal` values (including wire `.0` and scientific-notation JSON tokens) do not go through Python `int` string conversion and are bounded solely by `MAX_INTEGER_BITS = 14,000`. Under CPython's default 4,300-decimal-digit setting, `json.loads` rejects plain integer tokens exceeding 4,300 decimal digits first, while the validator's stricter 14,000-bit bound (`<= 4,215` decimal digits) rejects plain integers between `2^14,000` and `10^4300 - 1`, integral scientific-notation/`.0` `Decimal` tokens, direct Python inputs, and any oversized integer even if Python's decimal-digit limit is raised or disabled. Conversely, if a host process lowers `sys.set_int_max_str_digits()` below 4,215 decimal digits, plain JSON integer tokens exceeding that decimal-digit threshold fail in `json.loads` first, and direct Python `int` values that pass the 14,000-bit check but exceed the lowered decimal-digit limit can still fail CPython's conversion guard during schema validation.
   - Producers should keep optional `extensions` shallow and bounded; other conformant consumers may choose different defensive resource limits.

## 2. Namespaces, Identity, and Time

- **Source namespace (`source`).** Required on every record (including tombstones) and on `stream-info`, matching `^[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)*$`. Identifies the producer/system that assigns record identity, independent of capture method (for example, `amazon` for both manual HTML and browser captures, or `receipts` for a multi-merchant receipt producer).
- **Store identity (`store_id`).** Nonempty case-sensitive string identifying a specific durable history instance. Never compare sequence numbers across different `(source, store_id)` streams, and never merge records from different sources solely because merchant, order number, or amount match.
- **Entity and revision identity.** Each line replaces the prior snapshot of one entity identified by the tuple `(source, store_id, kind, id)`. Public `kind` values are `order`, `charge`, and `refund`.
  - `id` is a nonempty case-sensitive opaque producer identifier. Never reuse entity IDs.
  - `source_id` is nullable (a nonempty string when an external reference exists, or `null` when absent).
  - `seq` (minimum `1`) and `rev` (minimum `1`) are safe JSON integers (`<= 9007199254740991`).
  - Optional order-level `merchant` (`{ "name": "..." }`) describes the retailer when known without conflating retailer with `source`.
- **Timestamps and date precision.**
  - `observed_at` (on the envelope and on `partial`/`complete` coverage entries) is an RFC 3339 UTC `date-time` ending in uppercase `Z` (producers emit uppercase `T` and uppercase `Z`; `orders-v1.schema.json` enforces `"format": "date-time"` and `"pattern": "Z$"`, and the reference Python validator additionally requires uppercase `T` and accepts valid UTC leap seconds `23:59:60Z` on pinned historical IERS Bulletin C dates through `2026-12-31` and UTC month-end dates thereafter).
  - Event dates (`order.placed`, `charge.date`, `refund.date`) preserve source calendar precision as RFC 3339 `date` (`YYYY-MM-DD`) or `null` when unknown.
- **Namespaced product IDs (`product_ids`).** Optional/nullable array on order lines with `{ "namespace", "value" }`. `namespace` follows the same identifier pattern as `source` (for example, `amazon.asin`, `gtin`, or merchant-scoped SKU namespaces). `value` is a nonempty string so leading zeros are preserved. Product identifiers do not identify order lines.
- **Optional extensions (`extensions`).** Optional top-level object keyed by namespace, with JSON object values. Consumers ignore unknown extensions. Producers must never place required core semantics, raw source captures, or private data in `extensions`.

## 3. Snapshot Replacement, Coverage, and Unknown vs. Empty

- **Full snapshot replacement.** Producers merge partial observations into accumulated entity state before publishing. Every active output revision replaces the entire prior snapshot for `(source, store_id, kind, id)`.
- **Three-way absence semantics:**
  - **Omitted optional property:** carries no assertion and is not inherited by readers from earlier revisions.
  - **`null`:** explicitly unknown (not observed or unavailable).
  - **`[]`:** affirmatively observed empty collection within the declared coverage scope.
- **Section coverage (`order.coverage`).** Required keys are `lines`, `payments`, and `planned_tenders`; optional keys are `delivery_groups`, `adjustments`, and `totals`.
  - `state: "unknown"` requires no additional provenance fields.
  - `state: "partial"` or `state: "complete"` requires nonempty `scope`, nonempty `view`, and UTC `observed_at`.
  - When `lines` is `null`, `coverage.lines.state` must be `"unknown"`; when `lines` is an array (including `[]`), `coverage.lines.state` must be `"partial"` or `"complete"`. The same coupling applies to `planned_tenders` (enforced by JSON Schema) and to optional `delivery_groups`, `adjustments`, and `totals` coverage entries when present (enforced semantically).

## 4. Money, Totals, and Planned Funding

- **Exact decimal strings.** Money is represented as `{ "amount": "<decimal>", "currency": "<ISO-4217>" }`. Never use binary floating-point numbers, scientific notation/exponents, leading `+` signs, leading zeros on multi-digit integers (`01.00`), trailing/leading decimal points (`1.`, `.50`), or negative zero (`-0`, `-0.00`).
- **Sign conventions:**
  - `magnitude` (line prices, totals, planned tender amounts, observed link shares): nonnegative (`>= 0`). A zero-dollar order (`"0.00"`) is valid.
  - `adjustment` (`order.adjustments[].amount`): signed decimal (negative, zero, or positive; no `-0`).
  - `debit` (`charge.amount`): strictly negative (`< 0`).
  - `credit` (`refund.amount`): strictly positive (`> 0`).
- **Currency membership and cross-field policy.** JSON Schema enforces 3-letter uppercase syntax (`^[A-Z]{3}$`). Validators additionally verify active ISO 4217 currency membership (against a pinned offline ISO 4217 List One snapshot of active circulating, fund/unit, and precious-metal codes, excluding bond/sentinel codes `XBA`–`XBD`/`XTS`/`XXX` and withdrawn historical codes) separately from syntax. Version 1 intentionally does **not** restrict decimal precision to currency-specific minor-unit exponents or require every money object within an order or charge link to share one currency, so fractional unit prices and multi-currency/FX retailer exports remain representable; downstream consumers normalize minor-unit rounding and FX conversion explicitly.
- **Order totals (`totals[]`).** Each entry carries `label`, nonnegative `value`, `scope`, `basis` (`before_tenders`, `remaining_due`, `refund_total`, or `unknown`), and optional nullable `applied_tender_ids`.
  - `scope: "order"` **forbids** `delivery_group_id`.
  - `scope: "delivery_group"` **requires** a nonempty `delivery_group_id`.
  - Preserve `basis: "unknown"` rather than inferring basis from a display label. Do not force order arithmetic to balance.
- **Planned tenders (`planned_tenders[]`).** Each entry carries local `id`, descriptive `type`, optional `network` and 4-digit `last4`, and nullable nonnegative `amount`. Only populate a planned card contribution when explicitly observed. Never infer an actual charge from an order total, and never deduct gift cards or rewards twice when combining `remaining_due` totals with `planned_tenders`.

## 5. Charges, Refunds, and Typed Links

- **Closed transaction status vs. open descriptive labels.** `charge.status` and `refund.status` use the closed enum `["pending", "completed", "failed", "cancelled", "unknown"]`. Open-ended order, delivery, adjustment, and tender labels are descriptive only; an unfamiliar label provides no evidence for a financial action.
- **Relationship ownership.** Every `charge` and `refund` owns its `links` object and is emitted once even when associated with multiple orders.
  - `charge.links` requires nullable `orders`, `lines`, and `delivery_groups`, and **forbids** `charges`.
  - `refund.links` requires nullable `orders`, `lines`, `delivery_groups`, and `charges` (zero or more parent charges).
- **Order-qualified targets.** Line IDs and delivery group IDs are local to an order, so `links.lines[]` requires both `order_id` and `line_id`, and `links.delivery_groups[]` requires both `order_id` and `delivery_group_id`.
- **Confirmed vs. candidate links.** Every link specifies `state` (`"confirmed"` or `"candidate"`) and nonempty `basis` (evidence source), plus optional nullable nonnegative `amount` (and positive integer `quantity` on line links) recording only an explicitly observed share.
  - Never treat `candidate` links as `confirmed`.
  - A confirmed association with `amount: null` (or omitted) does not authorize deriving an allocation share.
  - Never sum overlapping granularities (order + delivery group + line).
  - Cross-record links inherit the record's `(source, store_id)` and may arrive before their target entity.
  - Replacing `links` on a higher revision invalidates prior associations; consumers must reconsider both old and new targets and derive reverse links.

## 6. Tombstones and Restoration

- **Retraction (tombstone).** To withdraw an entity, emit a higher `rev` and higher `seq` for the same `(source, store_id, kind, id)` with `"retracted": true` and `"data": null`. Remove the entity from active facts. Never retract an entity by omission.
- **Restoration.** Only the same entity may be restored, by emitting a higher `rev` and higher `seq` with an **explicit** `"retracted": false` and a complete active `data` snapshot. Omitting `retracted` after a tombstone is an invalid implicit restoration and must be rejected.
- **No implicit financial deletion.** Neither a corrective revision nor a tombstone authorizes deleting a financial entry in downstream consumers.

## 7. Additive Compatibility and Versioning

- **Compatible within v1:** adding new optional properties or new namespaced entries under `extensions` while preserving the meaning of every existing field. Consumers must skip unknown optional properties and unknown extensions; producers must never hide required semantics in them.
- **Requires a new major version (`v >= 2`):** any new required behavior, new entity `kind`, incompatible type change, unit or sign change, new value in a closed enum (such as transaction `status`, link `state`, total `basis`, or coverage `state`), or changed identity/replay semantics.
- **Fail-closed version handling:** consumers must reject any record or `stream-info` with `v !== 1` (or missing/non-integer `v`) and halt **before** advancing their checkpoint.

## 8. Stream Identity, Cursors, and Immutable Replay

- **`stream-info` metadata.** `stream-info-v1.schema.json` requires `v: 1`, `source`, `store_id`, and `high_water` (safe integer `>= 0`). Read stream identity and `high_water` from one consistent snapshot. An empty new stream reports `high_water: 0`.
- **Expected stream identity checks.** Incremental reads supply `--expect-source` and `--expect-store-id`, verified against the snapshot even when zero records are returned (an empty stream with identity expectations and no `stream-info` metadata fails closed as unverifiable). Replacement stores and divergent clones must assign a fresh unique `store_id` before writing; never resume an older restored history under a reused `(source, store_id)`.
- **Cursor rules (`--after-seq N`).** Sequence `0` bootstraps the full stream (or fails explicitly with `expired_cursor` / resync required when retained history is truncated, i.e., `min_available_seq > 1`). Incremental reads emit records strictly after `N` (`seq > N`) up to the snapshot's `high_water`. Because `stream-info-v1.schema.json` does not carry retention bounds, validators accept `min_available_seq` (CLI `--min-available-seq`) as an out-of-band store retention parameter alongside `stream-info` (and reject inconsistent `min_available_seq > high_water + 1`). An empty stream with `after_seq > 0` and no `stream-info` fails closed as unverifiable against `high_water`. Reject invalid, expired, future (`N > high_water`), or mismatched-identity cursors before emitting records. Filtered reads (`get`, `--since`/`--before`, `--updated-since`) must never advance an incremental checkpoint.
- **Immutable replay:**
  - Within each `(source, store_id)` stream, new `seq` values strictly increase (gaps are permitted).
  - Replaying an already-seen `seq` with semantically identical content (ignoring JSON object key order) is a safe no-op.
  - Replaying an existing `seq` with different content is a fatal conflict.
  - Per entity `(source, store_id, kind, id)`, new `rev` values strictly increase. Reassigning a previous `rev` to a different `seq` or changing the content of an existing `rev` is a fatal conflict.
  - Receiving an unseen `seq` lower than the stream's maximum observed `seq` is an out-of-order error.

## 9. Semantic Checks Beyond JSON Schema

Single-document JSON Schema validation is necessary but not sufficient. Conformant validators and consumers additionally enforce:

1. **Wire framing:** strict UTF-8 without BOM, LF line endings, no blank lines or partial final records, unique JSON object member names at every nesting depth, and no non-record objects on the JSONL channel (plus defensive nesting-depth, node-count, and integer-magnitude bounds in the reference Python validator: `MAX_JSON_DEPTH = 128`, `MAX_JSON_NODES = 100,000`, and `MAX_INTEGER_BITS = 14,000` binary bits, distinct from Python's configurable `sys.get_int_max_str_digits()` decimal-digit limit for `int`↔decimal-string conversions; see §1.4).
2. **ISO 4217 currency membership:** reject syntactically valid 3-letter codes that are not active ISO 4217 currencies.
3. **Order-local uniqueness and bounds:** unique `lines[].id`, `delivery_groups[].id`, and `planned_tenders[].id`; `cancelled_quantity <= quantity` whenever both are non-null.
4. **Same-snapshot references within an order:** every `delivery_groups[].lines[].line_id` and `adjustments[].line_id` exists in `lines[].id`; every `adjustments[].delivery_group_id` and group-scoped `totals[].delivery_group_id` exists in `delivery_groups[].id`; every `totals[].applied_tender_ids[]` entry exists in `planned_tenders[].id`.
5. **Optional section coverage consistency:** when optional `coverage.delivery_groups`, `coverage.adjustments`, or `coverage.totals` is present, `null` data pairs with `state: "unknown"` and array data pairs with `state: "partial"` or `"complete"`.
6. **Stream identity, cursor, and replay invariants:** expected `(source, store_id)` verification (including on empty streams), `seq <= high_water`, `seq > after_seq`, strict sequence/revision monotonicity, immutable replay equality ignoring key order, rejection of conflicting content or reassigned revisions, and explicit `retracted: false` on restoration.
7. **Cross-record reference visibility:** resolve `charge`/`refund` links strictly within `(source, store_id)`, allow forward references, preserve unresolved targets and discrepancies for review, and never promote unresolved or candidate links to confirmed allocations.
8. **Producer privacy allowlist:** because v1 permits additive optional properties and `extensions`, schema validation alone cannot exclude sensitive fields. Producers must apply a strict field allowlist before building records so credentials, session tokens, addresses, full payment numbers, and raw pages never enter storage, logs, or output.
