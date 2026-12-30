# Retailer-Neutral Orders v1 Stateless Snapshot Contract

This document defines the version 1 (`v: 1`) public stateless snapshot data contract, JSON Schema, shared Pydantic domain models, compatibility rules, and semantic checks beyond JSON Schema for `amazon-orders` and independent consumers such as `orders-ynab`.

`amazon-orders` is a **stateless snapshot producer**: it emits current `order`, `charge`, and `refund` JSON Lines snapshots directly to `stdout` on demand without local SQLite storage, sequence numbers, revisions, tombstones, or cursors. Downstream consumers own incremental diffing, persistence, and reconciliation state.

## Artifacts

- Record schema: [`schemas/orders-v1.schema.json`](../schemas/orders-v1.schema.json)
- Reference JSON Lines snapshot stream: [`examples/reference-stream.jsonl`](../examples/reference-stream.jsonl)
- Shared strict Pydantic v2 models: [`src/amazon_orders/contract/models.py`](../src/amazon_orders/contract/models.py)
- Offline validator library and CLI: [`src/amazon_orders/contract/validator.py`](../src/amazon_orders/contract/validator.py), [`src/amazon_orders/contract/cli.py`](../src/amazon_orders/contract/cli.py)

## 1. Wire Format and Schema Compilation

1. **JSON Schema Draft 2020-12 with format assertions enabled.** [`schemas/orders-v1.schema.json`](../schemas/orders-v1.schema.json) targets `https://json-schema.org/draft/2020-12/schema` and must be compiled with explicit `date` and `date-time` format assertions enabled (for example, Python `jsonschema.Draft202012Validator` with an explicit `FormatChecker` backed by strict RFC 3339 date and UTC leap-second-aware RFC 3339 date-time checks).
2. **UTF-8 JSON Lines framing.** Emissions are encoded as valid UTF-8 with no BOM and no unpaired UTF-16 surrogate code points (including escaped lone surrogates such as `\ud800`), one JSON object per line, with unique member names at every nesting depth (including Unicode escape equivalents such as `"a"` and `"\u0061"`).
3. **Line termination and channel hygiene.** Writers terminate every record with LF (`\n`). An empty snapshot emission is 0 bytes (`""`). Consumers reject CRLF line endings, stray CR bytes, blank lines, malformed JSON, non-object lines, and unterminated partial final records. Diagnostics go only to `stderr`; only valid v1 JSON Lines snapshot records go to `stdout`.
4. **Reference-validator resource limits.** As defensive parser/validator bounds, the reference Python implementation enforces a maximum container nesting depth (`MAX_JSON_DEPTH = 128`), a maximum JSON node count per document (`MAX_JSON_NODES = 100,000`), and an integer magnitude bound (`MAX_INTEGER_BITS = 14,000` binary bits on both Python `int` values and finite integral `Decimal` values, independent of CPython's configurable `sys.get_int_max_str_digits()` decimal-digit guard). Producers should keep optional `extensions` shallow and bounded.

## 2. Envelope, Namespaces, Identity, and Time

Every JSON Lines record carries a lean stateless snapshot envelope:

| Field | Required | Type / Format | Meaning |
| --- | --- | --- | --- |
| `v` | yes | `1` (const integer) | Contract major version. |
| `source` | yes | namespace string | Producer/system namespace matching `^[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)*$` (e.g., `amazon`, `receipts`). |
| `kind` | yes | `"order" \| "charge" \| "refund"` | Entity kind discriminating `data`. |
| `id` | yes | nonempty string | Case-sensitive opaque producer entity identifier, unique per `(source, kind)` within one emission. |
| `source_id` | yes | nonempty string or `null` | External retailer/system reference (e.g., Amazon order number) when known, or `null` when absent. |
| `observed_at` | yes | RFC 3339 UTC `date-time` (`...Z`) | UTC observation timestamp ending in uppercase `Z`. |
| `data` | yes | typed `order` / `charge` / `refund` object | Full current snapshot payload for the entity. |
| `extensions` | no | object (`namespace -> object`) | Optional namespaced extension objects; consumers ignore unknown extensions. |

- **Entity identity.** An entity is identified by `(source, kind, id)`. Never merge records from different `source` namespaces solely because merchant, order number, date, or amount match. Within a single snapshot emission, `(source, kind, id)` must be unique.
- **Charge and refund IDs from Amazon pages.** `id` stays opaque: compare it, never parse it. The producer builds it like this:
  - With Amazon's own reference (`source_id`): from that reference only.
  - With at least one order number: from the kind, amount, currency, payment method (type, network, last 4 digits) and order numbers, but not from the date or status. A pending charge that completes with a new date keeps its ID.
  - With neither: from the same fields and the date.
  - Equal charges are numbered by date, earliest first and undated last, so a later equal charge does not change the ID of an earlier one.
  - An ID can still change when Amazon changes the amount, when a page names the payment method or order numbers differently or leaves some out, when Amazon starts or stops showing its own reference, or when equal charges change their date order, get new statuses on one date, or an earlier one appears or disappears.
  - Charge and refund IDs from versions before this rule change once, except those without an order number and those built from Amazon's reference.
- **Optional merchant (`order.merchant`).** `{ "name": "..." }` describes the retailer when known without conflating retailer with `source`.
- **Timestamps and date precision.**
  - `observed_at` (envelope and `partial`/`complete` coverage entries) is an RFC 3339 UTC `date-time` ending in uppercase `Z` (producers emit uppercase `T` and `Z`; the reference validator also accepts valid UTC leap seconds `23:59:60Z` on pinned historical IERS Bulletin C dates through `2026-12-31` and UTC month-end dates thereafter).
  - Event dates (`order.placed`, `charge.date`, `refund.date`) preserve source calendar precision as RFC 3339 `date` (`YYYY-MM-DD`) or `null` when unknown.
- **Namespaced product IDs (`product_ids`).** Optional/nullable array on order lines with `{ "namespace", "value" }`. `namespace` follows the `source` identifier pattern (e.g., `amazon.asin`, `gtin`); `value` is a nonempty string so leading zeros are preserved. Product identifiers do not identify order lines.
- **Optional extensions (`extensions`).** Producers must never place required core semantics, raw source captures, or private data in `extensions`.

## 3. Coverage and Unknown vs. Empty Semantics

- **Three-way absence semantics:**
  - **Omitted optional property:** carries no assertion.
  - **`null`:** explicitly unknown (not observed or unavailable).
  - **`[]`:** affirmatively observed empty collection within the declared coverage scope (e.g., `delivery_groups: []` on a digital order).
- **Section coverage (`order.coverage`).** Required keys are `lines`, `payments`, and `planned_tenders`; optional keys are `delivery_groups`, `adjustments`, and `totals`.
  - `state: "unknown"` forbids `scope`, `view`, and `observed_at` (while permitting unrelated additive optional properties).
  - `state: "partial"` or `state: "complete"` requires nonempty `scope`, nonempty `view`, and UTC `observed_at`.
  - When `lines` is `null`, `coverage.lines.state` must be `"unknown"`; when `lines` is an array (including `[]`), `coverage.lines.state` must be `"partial"` or `"complete"`. The same coupling applies to `planned_tenders` (enforced by JSON Schema) and to optional `delivery_groups`, `adjustments`, and `totals` coverage entries when present (enforced semantically).

## 4. Money, Totals, and Planned Funding

- **Exact decimal strings.** Money is represented as `{ "amount": "<decimal>", "currency": "<ISO-4217>" }`. Never use binary floats, scientific notation, leading `+`, leading zeros on multi-digit integers (`01.00`), trailing/leading decimal points (`1.`, `.50`), or negative zero (`-0`, `-0.00`).
- **Sign conventions:**
  - `magnitude` (line prices, totals, planned tender amounts, observed link shares): nonnegative (`>= 0`). A zero-dollar order (`"0.00"`) is valid.
  - `adjustment` (`order.adjustments[].amount`): signed decimal (negative, zero, or positive; no `-0`).
  - `debit` (`charge.amount`): strictly negative (`< 0`).
  - `credit` (`refund.amount`): strictly positive (`> 0`).
- **ISO 4217 currency membership.** JSON Schema enforces 3-letter uppercase syntax (`^[A-Z]{3}$`). Validators additionally verify active ISO 4217 List One membership (circulating, fund/unit, and precious-metal codes; excluding sentinel codes `XBA`–`XBD`/`XTS`/`XXX` and withdrawn codes). v1 intentionally does not restrict decimal precision to minor-unit exponents or force a single currency across an order so fractional unit prices and FX orders stay representable.
- **Order totals (`totals[]`).** Each entry carries `label`, nonnegative `value`, `scope`, `basis` (`before_tenders`, `remaining_due`, `refund_total`, or `unknown`), and optional nullable `applied_tender_ids`.
  - `scope: "order"` **forbids** `delivery_group_id`.
  - `scope: "delivery_group"` **requires** a nonempty `delivery_group_id`.
  - Preserve `basis: "unknown"` rather than guessing from display labels. Do not force order arithmetic to balance.
- **Planned tenders (`planned_tenders[]`).** Each entry carries local `id`, descriptive `type`, optional `network` and 4-digit `last4`, and nullable nonnegative `amount`. Only populate a planned card contribution when explicitly observed. Never infer an actual charge from an order total, and never double-deduct gift cards or rewards when combining `remaining_due` totals with `planned_tenders`.

## 5. Charges, Refunds, and Typed Links

- **Closed transaction status vs. open descriptive labels.** `charge.status` and `refund.status` use the closed enum `["pending", "completed", "failed", "cancelled", "unknown"]`. Order, delivery, adjustment, and tender labels are descriptive only.
  - Order and delivery group status `arriving` means that Amazon gives an arrival date but does not say that the package has shipped. `shipped` is used only when Amazon says so ("Shipped" or "In transit").
- **Relationship ownership.** Every `charge` and `refund` owns its `links` object and is emitted once even when linked to multiple orders.
  - `charge.links` requires nullable `orders`, `lines`, and `delivery_groups`, and **forbids** `charges`.
  - `refund.links` requires nullable `orders`, `lines`, `delivery_groups`, and `charges`.
- **Order-qualified targets.** Line IDs and delivery group IDs are local to an order, so `links.lines[]` requires both `order_id` and `line_id`, and `links.delivery_groups[]` requires both `order_id` and `delivery_group_id`.
- **Confirmed vs. candidate links.** Every link specifies `state` (`"confirmed"` or `"candidate"`) and nonempty `basis`, plus optional nullable nonnegative `amount` (and positive integer `quantity` on line links) recording only an explicitly observed share.
  - Never treat `candidate` links as `confirmed`.
  - A confirmed association with `amount: null` (or omitted) does not authorize inventing an allocation share.
  - Never sum overlapping granularities (order + delivery group + line).
  - Cross-record links resolve strictly within the record's `source` namespace. A charge or refund may appear before its target order/charge in the emission, or reference a target outside a filtered emission window; validators surface unresolved links for consumer review rather than failing the snapshot.

## 6. Additive Compatibility and Fail-Closed Versioning

- **Compatible within v1:** adding new optional properties or new namespaced entries under `extensions` while preserving the meaning of every existing field. Consumers must ignore unknown optional properties and unknown extensions; producers must never place required semantics in them. The removed legacy stateful envelope properties (`store_id`, `seq`, `rev`, `retracted`) are explicitly forbidden at the record root so stale stateful emissions fail closed.
- **Requires a new major version (`v >= 2`):** any new required behavior, new entity `kind`, incompatible type/unit/sign change, new value in a closed enum (`status`, link `state`, total `basis`, coverage `state`), or changed identity semantics.
- **Fail-closed version handling:** consumers and validators reject any record where `v !== 1` (or missing/non-integer `v`).

## 7. Semantic Checks Beyond JSON Schema

Conformant validators and consumers enforce these checks in addition to Draft 2020-12 JSON Schema validation:

1. **Wire framing:** strict UTF-8 without BOM, LF line endings, no blank lines or partial final records, unique JSON object member names at every nesting depth, and defensive depth/node/integer bounds (`MAX_JSON_DEPTH = 128`, `MAX_JSON_NODES = 100,000`, `MAX_INTEGER_BITS = 14,000`).
2. **ISO 4217 currency membership:** reject syntactically valid 3-letter codes not in active ISO 4217 List One.
3. **Order-local uniqueness and bounds:** unique `lines[].id`, `delivery_groups[].id`, and `planned_tenders[].id`; `cancelled_quantity <= quantity` whenever both are non-null.
4. **Same-snapshot references within an order:** every `delivery_groups[].lines[].line_id` and `adjustments[].line_id` exists in `lines[].id`; every `adjustments[].delivery_group_id` and group-scoped `totals[].delivery_group_id` exists in `delivery_groups[].id`; every `totals[].applied_tender_ids[]` entry exists in `planned_tenders[].id`.
5. **Optional section coverage coupling:** when optional `coverage.delivery_groups`, `coverage.adjustments`, or `coverage.totals` is present, `null` data pairs with `state: "unknown"` and array data pairs with `state: "partial"` or `"complete"`.
6. **Snapshot-set uniqueness and source filtering:** reject duplicate `(source, kind, id)` within one emission (`duplicate_entity`) and reject records whose `source` differs from an explicit `expect_source` (`source_mismatch`).
7. **Cross-record reference visibility:** resolve `charge`/`refund` links strictly within `source` (order-independent across the emission) and surface unresolved targets without promoting them to confirmed allocations.
8. **Producer privacy allowlist:** because v1 permits additive optional properties and `extensions`, producers must apply a strict field allowlist so credentials, session tokens, addresses, full payment numbers, and raw pages never enter output or diagnostics.

## 8. Shared Pydantic v2 Domain Models

[`src/amazon_orders/contract/models.py`](../src/amazon_orders/contract/models.py) provides **sealed, closed-world strict producer models** (`frozen=True`, `extra="forbid"`, `hide_input_in_errors=True`, strict nested-instance revalidation, zero floats, deeply frozen picklable/hashable `extensions`, and fixed-point `Decimal` money serialization up to `MAX_DECIMAL_DIGITS = 1,000` rendered digits).

- **Producer construction vs. consumer wire parsing:** `SnapshotRecord` enforces closed-world strictness (`extra="forbid"`, required `v: 1` and `source_id`, rejecting explicit `null` for optional non-nullable properties and non-integer literals like `1.0`). Extension values in strict producer models permit exact JSON scalars (`null`, `bool`, `int`, `str`) plus nested arrays and objects (no floats or raw `Decimal` numbers; represent decimal extension metrics as exact strings). Consumers reading external wire streams must validate with `ContractValidator` (which enforces Draft 2020-12 open additive compatibility for unknown optional properties per §6).
- **Serialization and diagnostics:** Every model exposes `to_public_dict()` and wraps `model_dump()` / `model_dump_json()` (honoring caller `include` and `exclude` filters, including nested filters inside `extensions`) to emit schema-valid JSON with identical types across `to_public_dict()`, `model_dump()`, `model_dump_json()`, and `to_jsonl_line()` / `serialize_jsonl()`. Note that Pydantic's default `exc.errors()` and `exc.json()` still include raw `input` values; always log via `format_model_validation_error(exc)` (or pass `include_input=False, include_context=False`) so sensitive values never reach logs.
- **Validation note:** Contract models are sealed against subclassing after module load, and nested instances are strictly revalidated when attached to a parent model. Standard Pydantic `model_copy(update=...)` and `model_construct(...)` bypass validation on the root instance; re-check a constructed root with `SnapshotRecord.model_validate(instance.to_public_dict())`.
