# amazon-orders

Stateless, retailer-neutral order history snapshot producer and public `v1` JSON Lines data contract for independently replaceable consumers such as `orders-ynab`.

## Local Offline Validation

Requires Python `>= 3.12` and [`uv`](https://docs.astral.sh/uv/). Once dependencies are synced (`uv sync`), all schema compilation, contract validation, Pydantic model round-trips, and tests run completely offline with synthetic data and no account or network access:

```sh
uv run --frozen pytest
```

`uv run --frozen pytest` compiles [`schemas/orders-v1.schema.json`](schemas/orders-v1.schema.json) against JSON Schema Draft 2020-12 with explicit RFC 3339 format assertions (`jsonschema` + `rfc3339-validator`), validates [`examples/reference-stream.jsonl`](examples/reference-stream.jsonl), executes the contract and Pydantic model test suite, validates the synthetic snapshot fixture suite under [`fixtures/v1/`](fixtures/v1/), and runs the offline HTML sanitizer tests.

To validate a JSON Lines snapshot file or stdin (`-`) offline via the Cyclopts command wrapper:

```sh
uv run --frozen amazon-orders-validate \
  --stream examples/reference-stream.jsonl \
  --expect-source amazon
```

```sh
cat examples/reference-stream.jsonl | uv run --frozen amazon-orders-validate --stream -
```

To reuse the validator and strict Pydantic v2 domain models directly from Python code:

```python
from pathlib import Path
from amazon_orders.contract import SnapshotRecord, create_contract_validator

validator = create_contract_validator()
result = validator.validate_stream(
    Path("examples/reference-stream.jsonl").read_bytes(),
    expect_source="amazon",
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

- [`schemas/orders-v1.schema.json`](schemas/orders-v1.schema.json) — Draft 2020-12 schema for stateless `order`, `charge`, and `refund` JSON Lines snapshot records.
- [`examples/reference-stream.jsonl`](examples/reference-stream.jsonl) — Three-record synthetic stateless snapshot example (`order`, `charge`, `refund`).
- [`fixtures/v1/`](fixtures/v1/) — Language-neutral offline synthetic snapshot fixture suite (`manifest.json`, schemas, 10 positive domain snapshot cases, and negative validation vectors).
- [`docs/contract-v1.md`](docs/contract-v1.md) — Normative v1 stateless snapshot contract specification, compatibility rules, and semantic checks beyond JSON Schema.
- [`docs/fixtures-v1.md`](docs/fixtures-v1.md) — Offline synthetic snapshot fixture suite layout, evidence classification, and per-case assertions.
- [`src/amazon_orders/contract/`](src/amazon_orders/contract/) — Reusable Python contract library (`models.py`, `validator.py`, `currencies.py`) and Cyclopts offline validation CLI (`cli.py`).
- [`src/amazon_orders/fixtures/`](src/amazon_orders/fixtures/) — Reusable Python loader and offline validator for the synthetic snapshot fixture suite (`suite.py`).
- [`src/amazon_orders/sanitize/`](src/amazon_orders/sanitize/) — Reusable offline HTML sanitizer and fail-closed audit library (`sanitizer.py`) and Cyclopts CLI wrapper (`cli.py`).
- [`tests/test_contract.py`](tests/test_contract.py) — Executable pytest suite covering schema compilation, Pydantic model round-trips, wire framing, semantic checks, snapshot-set validation, and CLI behavior (including stdin `-`).
- [`tests/test_fixtures.py`](tests/test_fixtures.py) — Executable pytest suite validating all positive snapshot cases, negative vectors, CLI checks, and privacy canary redaction.
- [`tests/test_sanitize.py`](tests/test_sanitize.py) — Executable offline pytest suite covering HTML DOM preservation, multi-file deterministic pseudonymization, planted privacy canary redaction, fail-closed auditing, non-in-place path safety, and subprocess CLI behavior.
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — Minimal GitHub Actions CI running `uv run --frozen pytest` on pull requests and pushes to `main`.
