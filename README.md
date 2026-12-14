# amazon-orders

Local, retailer-neutral order history producer and public `v1` JSON Lines data contract for independently replaceable consumers such as `orders-ynab`.

## Local Offline Validation

Requires Python `>= 3.12` and [`uv`](https://docs.astral.sh/uv/). Once dependencies are synced (`uv sync`), all schema compilation, contract validation, and tests run completely offline with synthetic data and no account or network access:

```sh
uv run --frozen pytest
```

`uv run --frozen pytest` compiles [`schemas/orders-v1.schema.json`](schemas/orders-v1.schema.json) and [`schemas/stream-info-v1.schema.json`](schemas/stream-info-v1.schema.json) against JSON Schema Draft 2020-12 with explicit RFC 3339 format assertions (`jsonschema` + `rfc3339-validator`), validates [`examples/reference-stream.jsonl`](examples/reference-stream.jsonl) and [`examples/reference-stream-info.json`](examples/reference-stream-info.json), executes the contract test suite, and validates all 15 language-neutral lifecycle fixture cases under [`fixtures/v1/`](fixtures/v1/).

To validate an external JSON Lines stream and metadata file offline via the Cyclopts command wrapper:

```sh
uv run amazon-orders-validate \
  --stream examples/reference-stream.jsonl \
  --stream-info examples/reference-stream-info.json \
  --expect-source amazon \
  --expect-store-id demo
```

To reuse the validator directly from Python code (for example in fixture suites, normalization, storage, or consumers):

```python
from pathlib import Path
from amazon_orders.contract import create_contract_validator

validator = create_contract_validator()
result = validator.validate_stream(
    Path("examples/reference-stream.jsonl").read_bytes(),
    stream_info=Path("examples/reference-stream-info.json").read_bytes(),
    expect_source="amazon",
    expect_store_id="demo",
)
assert result.ok
```

## Repository Layout

- [`schemas/orders-v1.schema.json`](schemas/orders-v1.schema.json) — Draft 2020-12 schema for `order`, `charge`, `refund`, and tombstone JSON Lines records.
- [`schemas/stream-info-v1.schema.json`](schemas/stream-info-v1.schema.json) — Draft 2020-12 schema for `stream-info` metadata.
- [`examples/reference-stream.jsonl`](examples/reference-stream.jsonl) — Three-record synthetic reference stream (`order`, `charge`, `refund`).
- [`examples/reference-stream-info.json`](examples/reference-stream-info.json) — Matching `stream-info` metadata (`high_water: 3`).
- [`fixtures/v1/`](fixtures/v1/) — Language-neutral 15-case offline order and payment lifecycle fixture suite (`manifest.json`, fixture schemas, sanitized observations, expected streams, `stream-info`, snapshots, and declarative assertions).
- [`docs/contract-v1.md`](docs/contract-v1.md) — Normative v1 contract specification, compatibility rules, replay guarantees, and semantic checks beyond JSON Schema.
- [`docs/fixtures-v1.md`](docs/fixtures-v1.md) — Offline fixture suite layout, `observed_pattern` vs. `hypothesis` vs. `contract_invariant` labeling, and per-case assertions.
- [`src/amazon_orders/contract/`](src/amazon_orders/contract/) — Reusable Python contract validation library (`validator.py`, `currencies.py`) and Cyclopts offline validation wrapper (`cli.py`).
- [`src/amazon_orders/fixtures/`](src/amazon_orders/fixtures/) — Reusable Python loader and offline validator for the 15-case fixture suite (`suite.py`).
- [`tests/test_contract.py`](tests/test_contract.py) — Executable pytest suite covering positive, negative, framing, semantic, and cross-record replay contract scenarios.
- [`tests/test_fixtures.py`](tests/test_fixtures.py) — Executable pytest suite validating all 15 lifecycle fixture cases, CLI stream checks, privacy redaction, and validator regression checks.
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — Minimal GitHub Actions CI running `uv run --frozen pytest` on pull requests and pushes to `main`.
