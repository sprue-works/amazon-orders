# amazon-orders

Local, retailer-neutral order history producer and public `v1` JSON Lines data contract for independently replaceable consumers such as `orders-ynab`.

## Local Offline Validation

Requires Node.js `>= 20` and installed devDependencies (`npm ci` or `npm install` once). All validation and tests run completely offline with synthetic data and no account or network access:

```sh
npm run validate
```

`npm run validate` performs both checks in one command:
1. Compiles [`schemas/orders-v1.schema.json`](schemas/orders-v1.schema.json) and [`schemas/stream-info-v1.schema.json`](schemas/stream-info-v1.schema.json) as JSON Schema Draft 2020-12 in strict mode with format assertions enabled, then validates [`examples/reference-stream.jsonl`](examples/reference-stream.jsonl) and [`examples/reference-stream-info.json`](examples/reference-stream-info.json) (wire framing, schema, semantics, stream identity, and cross-record links).
2. Runs the full positive, negative, and replay/sequence contract test suite (`npm test`).

To validate an external JSON Lines stream and metadata file offline:

```sh
node src/contract/cli.mjs \
  --stream examples/reference-stream.jsonl \
  --stream-info examples/reference-stream-info.json \
  --expect-source amazon \
  --expect-store-id demo
```

## Repository Layout

- [`schemas/orders-v1.schema.json`](schemas/orders-v1.schema.json) — Draft 2020-12 schema for `order`, `charge`, `refund`, and tombstone JSON Lines records.
- [`schemas/stream-info-v1.schema.json`](schemas/stream-info-v1.schema.json) — Draft 2020-12 schema for `stream-info` metadata.
- [`examples/reference-stream.jsonl`](examples/reference-stream.jsonl) — Three-record synthetic reference stream (`order`, `charge`, `refund`).
- [`examples/reference-stream-info.json`](examples/reference-stream-info.json) — Matching `stream-info` metadata (`high_water: 3`).
- [`docs/contract-v1.md`](docs/contract-v1.md) — Normative v1 contract specification, compatibility rules, replay guarantees, and semantic checks beyond JSON Schema.
- [`src/contract/validator.mjs`](src/contract/validator.mjs) & [`src/contract/cli.mjs`](src/contract/cli.mjs) — Offline schema compiler, strict JSONL framing parser, and semantic/replay validator.
- [`test/contract.test.mjs`](test/contract.test.mjs) — Executable positive and negative contract test suite.
