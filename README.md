# amazon-orders

Local, retailer-neutral order history producer and public `v1` JSON Lines data contract for independently replaceable consumers such as `orders-ynab`.

## Local Offline Validation

Requires Python `>= 3.12` and [`uv`](https://docs.astral.sh/uv/). Once dependencies are synced (`uv sync`), all schema compilation, contract validation, and tests run completely offline with synthetic data and no account or network access:

```sh
uv run pytest
```

`uv run pytest` compiles [`schemas/orders-v1.schema.json`](schemas/orders-v1.schema.json) and [`schemas/stream-info-v1.schema.json`](schemas/stream-info-v1.schema.json) against JSON Schema Draft 2020-12 with explicit RFC 3339 format assertions (`jsonschema` + `rfc3339-validator`), validates [`examples/reference-stream.jsonl`](examples/reference-stream.jsonl) and [`examples/reference-stream-info.json`](examples/reference-stream-info.json), and executes the positive, negative, wire-framing, semantic, and replay contract test suite.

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
- [`docs/contract-v1.md`](docs/contract-v1.md) — Normative v1 contract specification, compatibility rules, replay guarantees, and semantic checks beyond JSON Schema.
- [`src/amazon_orders/contract/`](src/amazon_orders/contract/) — Reusable Python contract validation library (`validator.py`, `currencies.py`) and Cyclopts offline validation wrapper (`cli.py`).
- [`tests/test_contract.py`](tests/test_contract.py) — Executable pytest suite covering all positive, negative, framing, semantic, and cross-record replay scenarios.
