# amazon-orders

Local, retailer-neutral order history producer and public `v1` JSON Lines data contract for independently replaceable consumers such as `orders-ynab`.

## Local Offline Validation

Requires Python `>= 3.12` and [`uv`](https://docs.astral.sh/uv/). Once dependencies are synced (`uv sync`), all schema compilation, contract validation, and tests run completely offline with synthetic data and no account or network access:

```sh
uv run --frozen pytest
```

`uv run --frozen pytest` compiles [`schemas/orders-v1.schema.json`](schemas/orders-v1.schema.json) and [`schemas/stream-info-v1.schema.json`](schemas/stream-info-v1.schema.json) against JSON Schema Draft 2020-12 with explicit RFC 3339 format assertions (`jsonschema` + `rfc3339-validator`), validates [`examples/reference-stream.jsonl`](examples/reference-stream.jsonl) and [`examples/reference-stream-info.json`](examples/reference-stream-info.json), executes the contract test suite, validates all 15 language-neutral lifecycle fixture cases under [`fixtures/v1/`](fixtures/v1/), and exercises the in-memory Pydantic normalization boundary (`amazon_orders.normalize`) against all 15 fixture cases.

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

## Offline HTML Sanitization

To sanitize locally saved Amazon HTML pages (order details, printable invoices, related transactions, grocery/returns) completely offline before inspecting real DOM structure for HTML extraction (`#7`):

```sh
uv run amazon-orders-sanitize \
  --out /tmp/sanitized-amazon \
  --redact-term "Your Name" \
  ~/Downloads/order-details.html \
  ~/Downloads/printable-invoice.html \
  ~/Downloads/related-transactions.html
```

### Keep-Only (Default-Deny) Design & Guarantees

`amazon-orders-sanitize` uses a **default-deny (keep-only)** allowlist rather than case-by-case PII hunting: every text node and every attribute value is dropped or replaced with a placeholder unless an explicit rule keeps it. An unrecognized Amazon layout loses text data instead of leaking it.

**What the output keeps:**
- **DOM structure & safe selectors**: HTML element tags (valid lowercase structural/custom tags passing the selector token check), nesting, order, and `class` / `id` tokens matching a conservative CSS selector pattern (explicit known Amazon camelCase selectors plus lowercase-led tokens with segment length `<= 20`, no TitleCase/PascalCase names, no 3+ digit runs, no order-ID/ASIN/email/hex/base64/ALL-CAPS token shapes; untrusted tokens become `san-cls` / `san-id`).
- **Closed structural attributes**: `role`, `colspan`, `rowspan`, `scope`, `dir`, `lang`, and safe `type` values on `<button>`/`<input>`/`<ol>`. All other attributes (`title`, `aria-label`, `alt`, `value`, `data-*`, `src`, `srcset`, `action`, `style`, inline `on*` handlers, etc.) are removed outright.
- **Structural `<a href>` shapes**: product links emit `/dp/<SYNTHETIC_ASIN>` or `/gp/product/<SYNTHETIC_ASIN>` (stable within one run); known Amazon view paths (e.g. `/gp/your-account/order-details`, `/gp/css/summary/print.html`, `/cpe/yourpayments/transactions`, `/spr/returns/status`) are kept with query strings/fragments stripped; all other links become `#`.
- **Exact Amazon UI labels**: whole normalized text nodes matching a fixed vocabulary of known Amazon UI chrome (`Order Total`, `Grand Total`, `Item(s) Subtotal`, `Shipping & Handling`, `Qty`, `Refund`, `View or Print invoice`, `View return/refund status`, `Gift Card`, etc.). Nodes that merely contain a label plus extra text are replaced whole with `[TEXT]`.
- **Strict full-node typed values**:
  - **Currency amounts & calendar dates**: kept **as-is** (not shifted) when the entire node (or exact `<LABEL>: <VALUE>` pair) matches the strict full-node currency (`<= 7` integer digits, consistent separators) or real calendar date grammar (`datetime.date`-validated; yearless `Month Day` validated against leap year `2024`), so `#7` can verify exact totals, signed charges/refunds, and timelines.
  - **Explicit quantities**: `Qty: N`, `Quantity: N`, `N of:`, `xN` (`1..999`).
  - **Masked card hints**: reduced to `<Network> ending in <SYNTHETIC_LAST4>` (e.g. `Visa ending in 4242`), pseudonymized consistently across files in one run.
  - **Synthetic order IDs & ASINs**: valid-format placeholders (`111-0000001-0000001`, `D01-0000001-0000001`, `P01-0000001-0000001`, `B000SYN001`) consistent across all files in one run.
- **Everything else**: replaced with `[TEXT]`. Active/non-content elements (`<script>`, `<style>`, `<iframe>`, `<link>`, `<noscript>`, `<meta>`, `<template>`, `<svg>`, `<math>`, HTML comments, `<input type="hidden">`) are removed outright.
- **Neutral filenames & fail-closed independent audit**: outputs are written to `page-001.html`, `page-002.html`, ... (carrying nothing from input filenames), never mutating inputs and refusing paths inside a git repository unless `--allow-repo-output` is passed. Pass `--` before any input filename starting with `-`. Before any file is written, an independent audit (stdlib `HTMLParser` + `BeautifulSoup`) re-parses the output and fails nonzero (with strictly redacted stderr and no stdout success JSON) if any duplicate attribute, node, or attribute violates the allowlist invariant or matches a repeatable `--redact-term` check.

**What it does NOT guarantee:**
- **Real amounts and dates remain visible**: exact currency amounts and calendar dates are kept as-is (so sanitized pages must still stay local and never be committed to git; repository fixtures remain hand-written synthetic data).
- **Conservative CSS selector tokens**: lowercase-led CSS `class`/`id` tokens (up to 20 chars per hyphen/underscore-separated segment, e.g. `x-new-layout`, `custom-card-v2`) are kept for selector discovery on unseen layouts; if a page hypothetically placed a lowercase identifier matching that shape inside a `class` or `id` token, it is not distinguishable from a layout class unless caught by `--redact-term`.

To reuse the keep-only sanitizer directly from Python code (independent of Cyclopts):

```python
from pathlib import Path
from amazon_orders.sanitize import SanitizeOptions, sanitize_files

result = sanitize_files(
    [Path("/path/to/order-details.html"), Path("/path/to/printable-invoice.html")],
    out_dir=Path("/tmp/sanitized-amazon"),
    options=SanitizeOptions(extra_redact_terms=("Your Name",)),
)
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
- [`src/amazon_orders/normalize/`](src/amazon_orders/normalize/) — In-memory Pydantic v2 normalization boundary (`inputs.py`, `types.py`, `engine.py`, `errors.py`) deriving revision-safe v1 snapshots from per-slot latest manual observations without importing Cyclopts or opening a database.
- [`src/amazon_orders/sanitize/`](src/amazon_orders/sanitize/) — Reusable offline HTML sanitizer and fail-closed audit library (`sanitizer.py`) and Cyclopts CLI wrapper (`cli.py`).
- [`tests/test_contract.py`](tests/test_contract.py) — Executable pytest suite covering positive, negative, framing, semantic, and cross-record replay contract scenarios.
- [`tests/test_fixtures.py`](tests/test_fixtures.py) — Executable pytest suite validating all 15 lifecycle fixture cases, CLI stream checks, privacy redaction, and validator regression checks.
- [`tests/test_normalize.py`](tests/test_normalize.py) — Unit, allowlist/privacy-redaction, exact-decimal, deterministic-slot-derivation, permutation, continuity, tombstone/restoration, and Cyclopts/SQLite isolation tests for `amazon_orders.normalize`.
- [`tests/test_normalize_fixtures.py`](tests/test_normalize_fixtures.py) — End-to-end normalization tests driving all 15 `fixtures/v1/` lifecycle cases through `NormalizationEngine`, `StreamSequencer`, and `ContractValidator`.
- [`tests/test_sanitize.py`](tests/test_sanitize.py) — Executable offline pytest suite covering HTML DOM preservation, multi-file deterministic pseudonymization, planted privacy canary redaction, fail-closed auditing, non-in-place path safety, and subprocess CLI behavior.
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — Minimal GitHub Actions CI running `uv run --frozen pytest` on pull requests and pushes to `main`.
