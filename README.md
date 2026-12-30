# amazon-orders

Stateless, retailer-neutral order history snapshot producer and public `v1` JSON Lines data contract for independently replaceable consumers such as `orders-ynab`.

## Stateless CLI (`amazon-orders`)

Requires Python `>= 3.12` and [`uv`](https://docs.astral.sh/uv/) (zero Node/npm dependencies, zero local database or order cache; live browser mode keeps only its Chrome Beta profile under the user state directory, and a small cooldown marker if Amazon objects).

### Development Usage (`uv run`)

```sh
# Emit all current order, charge, and refund snapshots from saved HTML files
uv run --frozen amazon-orders list \
  --from tests/fixtures/html/order_details_shared_a.html \
         tests/fixtures/html/order_details_shared_b.html \
         tests/fixtures/html/related_transactions_shared_charge.html

# Only orders placed, and charges and refunds dated, in half-open [since, before) (inclusive start,
# exclusive end), plus every charge and refund of those orders
uv run --frozen amazon-orders list \
  --since 2026-02-01 \
  --before 2026-03-01 \
  --html-dir /path/to/saved-html

# Retrieve one order snapshot plus all connected charge and refund snapshots
uv run --frozen amazon-orders get 111-0000001-0000001 \
  --from tests/fixtures/html/order_details_standard.html \
         tests/fixtures/html/related_transactions_multi_group.html

# Or point AMAZON_ORDERS_HTML_DIR at a local directory when --from / --html-dir are omitted
AMAZON_ORDERS_HTML_DIR=/path/to/saved-html uv run --frozen amazon-orders list
```

### Live Runs in Chrome Beta (macOS)

For a live run, `amazon-orders` opens **Chrome Beta** with a profile of its own, reads your order pages there, and quits it. Chrome Beta is a separate app from Google Chrome, with its own Dock icon, so your normal browsing is not affected. The tool stores no passwords or cookies itself and writes no page content to disk.

1. Install Chrome Beta once:

```sh
brew install --cask google-chrome@beta
```

2. Sign in to Amazon before the first run. This opens Chrome Beta on your order list, with the profile that the tool uses:

```sh
profile="${XDG_STATE_HOME:-$HOME/.local/state}/amazon-orders/chrome-beta-profile"
(umask 077 && mkdir -p "$profile")
open -n -b com.google.Chrome.beta --args --user-data-dir="$profile" \
  --no-first-run --no-default-browser-check \
  "https://www.amazon.com/your-orders/orders"
```

   Sign in there, then **quit that Chrome Beta with Cmd-Q**. Closing its window is not enough: a Chrome Beta left open this way keeps the next run from starting, because the tool cannot connect to it or open a second one with the same profile. For another marketplace, change the host in the address. If you set `XDG_STATE_HOME`, use the same absolute path here and for the tool's runs; the tool ignores a relative one.

3. Run `list` or `get` with `--source browser`:

```sh
# Fetch orders placed in [2026-02-01, 2026-03-01) with their charges and refunds, plus other charges
# and refunds dated in that range
uv run --frozen amazon-orders list \
  --source browser \
  --since 2026-02-01 \
  --before 2026-03-01

# Specify a marketplace, shared page budget, or inter-page delay
uv run --frozen amazon-orders get 111-0000001-0000001 \
  --source browser \
  --marketplace www.amazon.co.uk \
  --max-pages 60 \
  --delay 5
```

4. **If Amazon asks for a sign-in during a run**, the run ends with `error [auth_required]`, and Chrome Beta stays open with your orders page in a window, which may be behind your other windows. Click Chrome Beta in the Dock to find it, sign in there, then run the command again. That run uses the open browser and quits it. The profile keeps the sign-in, so you only repeat this when Amazon asks again. If the orders page turns out to be a human check or an HTTP `429` or `503`, the cooldown starts and Chrome Beta quits instead of staying open.

**How the browser is used:**
- **Opening and quitting:** Chrome Beta opens only after your arguments and the [cooldown](#pacing-limits-and-cooldown) have been checked, and stays behind the app you are using. In a check with macOS 27.3 and Chrome Beta 161 it never took the focus. It is asked to quit after success, an error, a human check, or `Ctrl-C`. `Ctrl-C` does not interrupt this last step. If the browser does not quit within about 10 seconds, the run keeps its result and writes `warning [browser_still_open]`. The next run then uses that browser and quits it. `warning [browser_maybe_open]` means that Chrome Beta never answered and may still be starting or open.
- **One run at a time:** a second run exits `1` with `error [browser_busy]` and leaves the browser alone.
- **Windows:** pages load in background tabs of one window, except the general transactions list when it is scrolled for [older charges](#older-charges-in-the-transactions-list). Amazon only loads those in a visible page, so that list gets a window of its own, near the end of the run. That window also opens behind the app you are using. **Keep part of it visible:** if it is minimized or fully covered by others, older charges may not load. To find it, click Chrome Beta in the Dock; you can then go back to another app that leaves part of it uncovered. Just before this window or one for a sign-in opens, the tool closes every other page in this Chrome Beta, so that none covers it.
- **Profile:** it is in `~/.local/state/amazon-orders/chrome-beta-profile` (or `$XDG_STATE_HOME/amazon-orders/chrome-beta-profile`), readable only by you. The tool reads nothing in it except the file where Chrome writes its debugging port. To remove the profile and its Amazon sign-in, quit that Chrome Beta and delete the folder.
- **Automation is visible:** the tool lets Chrome pick its debugging port, and Chrome then tells web pages that it is automated (`navigator.webdriver`). The tool does not hide this, so Amazon may show a human check more often. A run then stops and starts the cooldown as usual.

> **Security note:** While this browser is open, any process running as your macOS user can control it through its debugging port. That includes the time it stays open for a sign-in.

#### Using a Browser You Started

With `--cdp-url` or `AMAZON_ORDERS_CDP_URL`, the tool connects to a browser you started, and opens and quits nothing. All pages load in background tabs, so older charges may not load.

Use an app other than your everyday browser, because macOS treats a second copy of the same app as one app, and clicking its Dock icon may switch to the wrong copy. Give it a dedicated `--user-data-dir`, which Chrome 136+ requires for `--remote-debugging-port`, and sign in to Amazon there:

```sh
# Chrome Beta
/Applications/Google\ Chrome\ Beta.app/Contents/MacOS/Google\ Chrome\ Beta \
  --remote-debugging-port=9222 \
  --user-data-dir="$HOME/.cache/amazon-orders-chrome-beta-profile"

# Chromium
/Applications/Chromium.app/Contents/MacOS/Chromium \
  --remote-debugging-port=9222 \
  --user-data-dir="$HOME/.cache/amazon-orders-chromium-profile"
```

```sh
uv run --frozen amazon-orders list --cdp-url http://127.0.0.1:9222 --since 2026-02-01

# Or set AMAZON_ORDERS_CDP_URL when --from / --html-dir are omitted
AMAZON_ORDERS_CDP_URL=http://127.0.0.1:9222 uv run --frozen amazon-orders list \
  --since 2026-02-01 \
  | uv run --frozen amazon-orders-validate --stream - --expect-source amazon
```

Quit that browser when you are done, since its port stays open as long as it runs.

#### Pacing, Limits, and Cooldown

These apply to every live run:

- **Fixed sequential pacing (`--delay`):** Pages are loaded strictly one at a time with at least `5` seconds between the end of one page load and the start of the next across every page kind (history, details, invoices, and transactions). In-memory cached pages within a run cost no delay. You can raise the delay with `--delay SECONDS` (up to `3600`), but cannot go below `5` seconds. Timing is fixed (no random jitter, fingerprint modification, or proxy rotation).
- **Shared page budget (`--max-pages`):** One shared budget covers every page loaded in a run (default `60`, hard ceiling `200`). The window opened for a sign-in waits for the usual delay but does not count. A run that completes using exactly that many pages succeeds. A run that needs one more page exits `1` with empty `stdout` and a diagnostic: `list` suggests a narrower `--since` / `--before` window, and `get` suggests a higher `--max-pages` or saved pages.
- **Progress on `stderr`:** Because paced runs can take minutes, browser mode writes page-count-only progress lines (`fetched page N/M`) to `stderr` while keeping `stdout` strictly UTF-8 JSON Lines.
- **Stop on objection & 24-hour cooldown:** The first HTTP `429`, HTTP `503`, CAPTCHA, or other human-verification page (including Amazon's "Check the box to continue" checkpoint page) stops the run immediately with no retry and starts a 24-hour cooldown (or until `Retry-After` if later, capped at one year from now). This holds however the page load ends, including on a failed or timed-out load or a sign-in (`/ap/`) address. A later objection can only extend a cooldown, never shorten it. Challenge wording inside order content, such as a product title, does not count. An "I am human" checkbox label counts only on a page with no order content, and pages over the size limit are checked only for a few fixed markers. The cooldown is checked before opening or connecting to the browser, has no bypass flag, and reports when it ends. A redirect to a marketplace page that is not a recognized order, invoice, or transactions page may also be a human check, so it stops the run and starts the same cooldown with the reason `unrecognized_redirect`; a harmless redirect can trigger this too. This is the only message that shows a page's address, so that you can tell what Amazon sent. It shows only the host and path (at most 120 characters), never the query, the fragment, a user name or password, or anything after a `;`. A path segment is shown as `…` if it has more than 40 characters, more than 16 letters in a row, or anything other than lowercase letters, `.`, `_` and `-`, because it could be an order number, an ID or a token. Nothing is shown after a segment with a `%`. The cooldown file and later runs do not repeat the address. Ordinary sign-in/MFA redirects, redirects off the marketplace, and redirects to a different kind of order page than requested fail closed with exit `1` but do **not** start a cooldown. A redirect to another address for the same kind of order page is followed normally. Cooldown state stores only the UTC expiry timestamp and reason code in an owner-only (`0600`) file at `$XDG_STATE_HOME/amazon-orders/cooldown.json` (default `~/.local/state/amazon-orders/cooldown.json`), written atomically; a corrupt or unreadable file fails closed.
- **Local mode unaffected:** `--from` and `--html-dir` never apply pacing delays, page budgets, progress lines, or cooldown checks.
- **Older history & terms note:** For older or bulk order history, prefer saved HTML pages (`--from` / `--html-dir`) or Amazon's own data export (*Request Your Data*) rather than large live browser crawls. Slower fetching is intended to keep load light and stop promptly when Amazon objects; it does not by itself make automated access permitted under Amazon's terms of use.

**Security & fail-closed guarantees:**
- **Loopback-only CDP:** `--cdp-url` / `AMAZON_ORDERS_CDP_URL` accept only loopback HTTP endpoints (`http://127.0.0.1:<port>`, `http://localhost:<port>`, `http://[::1]:<port>`), bypass `HTTP_PROXY`/`ALL_PROXY`, reject redirects, and verify resolved IPs are loopback.
- **No credential or cookie handling:** Sign-in and MFA stay strictly inside your local browser; `amazon-orders` never prompts for passwords/MFA codes, never calls `Network.getCookies`, never retains or logs request headers or cookies (Chrome includes them in its network events, which are reduced on arrival to the main document's status and `Retry-After`, plus those of any `429`/`503` answer from Amazon while the transactions list is being scrolled), and never writes raw HTML to disk.
- **Ephemeral tabs & fail-closed gates:** Each page fetch opens a temporary background tab (or a window for the scrolled transactions list in the tool's own browser), captures only the top-level document's HTTP status and `Retry-After` (and a `429`/`503` answer to any request to Amazon while [scrolling](#older-charges-in-the-transactions-list)) alongside rendered DOM HTML, and closes the tab in a `finally` block (including best-effort reconnect if the WebSocket dropped, failing closed if the browser refuses tab cleanup). HTTP `429`/`503`, CAPTCHA/human-verification challenges, sign-in/MFA prompts, off-marketplace redirects, pagination caps/cycles, and unexpected page views immediately fail closed with exit code `1` and a redacted `stderr` message (never attempting to bypass or solve CAPTCHAs).

### Installed Tool Usage (`uv tool install`) & Unix Pipeline Validation

```sh
uv tool install .
set -o pipefail
amazon-orders list --html-dir /path/to/saved-html \
  | amazon-orders-validate --stream - --expect-source amazon
```

> Use `set -o pipefail` (Bash/Zsh) when piping into `amazon-orders-validate --stream -`, because an empty `stdout` stream from a failed producer is itself a valid zero-record JSON Lines stream.

### CLI Hygiene & Exit Codes

- **Streams:** Validated UTF-8 LF-terminated v1 JSON Lines are written exclusively to `stdout`; strictly redacted diagnostics are written exclusively to `stderr` (never echoing raw HTML, filesystem paths, raw user tokens, or Python tracebacks). A successful run may write `warning [partial_adjustments]` to `stderr` with a count of orders whose order summary had unrecognized rows or did not add up to its grand total; an unfamiliar discount (such as "Prime Savings") or charge is still emitted as an adjustment of type `other`. When `--since` or `--before` leaves out orders whose date could not be read, `warning [undated_orders]` gives their count, for saved pages too. `warning [undated_transactions]` does the same for [charges and refunds without a date](#what-a-date-range-selects). Browser mode can also warn about [digital orders](#digital-orders-and-subscriptions) and [older charges](#older-charges-in-the-transactions-list). Warnings never identify an order and never change the exit code.
- **Upfront validation:** Invalid RFC 3339 calendar dates, reversed/empty ranges (`--since >= --before`), missing input sources, unreadable paths, and layout drift fail before writing any bytes to `stdout`.
- **Exit codes:**
  - `0` — success
  - `1` — runtime, source I/O, broken pipe, HTML parse/layout drift, or order-not-found error
  - `2` — CLI usage or argument validation error
  - `130` — interrupted by `SIGINT` (`Ctrl-C`)

### What a Date Range Selects

With `--since`, `--before` or both, `list` returns:

- **Orders** placed in the range.
- **Charges and refunds of those orders**, whatever their own date.
- **Every other charge and refund dated in the range**, pending or completed. Examples are a refund for an order from last month, or an order that was charged when it shipped.

Both ends work the same for all of them: `--since` is included and `--before` is not.

- **The order may be missing from the output.** An older order is not added, and its pages are not opened. The charge or refund still has the order number in its `links`. To keep only the charges of the listed orders, filter on `links`.
- **No date:** a charge or refund without a date, such as many pending ones, is listed only if it belongs to a listed order. `warning [undated_transactions]` gives the number left out.
- **Saved pages** can only supply the charges and refunds they contain. To get those of older orders, include a saved copy of the general transactions list that goes back to `--since`.
- **Browser mode:** with `--since`, `list` always reads the [general transactions list](#older-charges-in-the-transactions-list). With only `--before`, it opens that list only if an order in the range needs it, so charges of other orders may be missing.

### Order Summary Charges

- **Bottle deposits and beverage surcharges** are adjustments of type `fee`, one per row. They count toward the Grand Total.
- **Any other unfamiliar charge** is an adjustment of type `other` with a positive amount. Coverage stays `partial` even if the numbers add up. Rows that name a total, refund, balance, payment, card, points or savings are not reported as charges.
- **`other` rows are left out** when the recognized rows already explain the final total, because they probably repeat amounts already listed. Unfamiliar charges are also left out when the summary only adds up without them.
- The page's own label for a `fee` or `other` row is never written to the output.

### Digital Orders and Subscriptions

Amazon keeps digital purchases and subscriptions in a separate Digital Orders list. In browser mode, `list` reads it right after the main list, with the same date range, delay, page budget, progress lines and cooldown rules. `get` loads the same pages as before.

- **Extra page loads:** at least one page per run, plus one or more for each year in the date range when the default view (the past 3 months) does not cover it, plus the page of each digital order found. `list` does not open the invoices of digital orders, because their own pages already show the date and all amounts. Without `--since`, every year in the menu is read. An order in both lists is opened and reported once.
- **Dates:** a subscription's `placed` date is the "Subscription charged on" date.
- **`digital_orders_skipped` warning:** a digital order is opened only through the link on its own card, never at a guessed address. If the card has no usable link, or the order's page cannot be read, the order is left out and counted.
- **`digital_orders_incomplete` warning:** if the Digital Orders list cannot be read, or Amazon does not show the requested year, the run continues with the main list's orders and any digital orders already found. Sign-in pages, human checks, HTTP `429`/`503`, unrecognized redirects and the page budget still end the run.

### Older Charges in the Transactions List

Amazon's general transactions page first shows only the latest charges and loads older ones as its list is scrolled. In browser mode, `list` with `--since` always opens this page, also when every order links to its own transactions page or no order was placed in the range. It scrolls the list to its end, again and again, until the last row is dated before `--since`. The page is read once, after the last scroll.

- **Cost:** the page itself counts as one page toward `--max-pages`, and a run without room for it fails like any other run that needs one more page. Each scroll then waits for the usual delay, counts as one more page, and prints a progress line. If the list has "Next page" links instead, each page opened counts, back to `--since`. The general transactions page is loaded last, so scrolling never uses up pages that an order needs. It is loaded once, unless an order's own link already led to a copy at another address that does not go back far enough.
- **`transactions_incomplete` warning:** scrolling also stops when no new rows appear within 10 seconds, when the last row has no date, or when the page limit is reached. The warning also appears when the address of the general list leads to the page of one order. The run still succeeds with the charges it has, and warns that older ones may be missing. An account with no charges before `--since` gets this warning too.
- **Visible window:** Amazon loads older charges only in a visible page. The tool's own Chrome Beta therefore shows this list in a window, which opens behind the app you are using; keep part of it visible. With `--cdp-url` it stays in a background tab, where older charges may not load at all. The warning then appears.
- **Objections:** after each scroll the page is checked like a newly loaded one. While scrolling, an HTTP `429` or `503` answer to any request the tab makes to Amazon ends the run and starts the cooldown.
- **What is not scrolled:** `list` without `--since`, `get`, transactions pages for one order, and pages without this scrolling list. If an order's own link already led to the general list at the same address, that copy is used as it is, and the warning appears if it does not go back far enough.

### When Amazon Changes a Charge's Date

Amazon can show one charge with different dates on different pages, and it can move the date when a pending charge completes. Rows from different pages count as one charge (or one refund) when they have:

- the same amount and currency,
- at least one order number in common,
- no conflicting payment method (a missing card, network or last 4 digits is not a conflict), and
- dates at most 14 days apart. This holds for all rows of the charge, also when it is on three or more pages.

Rows with the same date are paired first, then the closest dates. Of equally close rows, those with the fewest possible matches on the other page go first. When Amazon shows its own reference for a transaction, that reference decides instead: the same one is always the same charge, and different ones never are. Other rows from the same page, or from one list that a browser run reads page by page, always stay separate charges.

Three cases can still give a wrong number of charges:

- **Equal charges for one order with moved dates.** If the closest dates belong to different charges, the rows left over can be more than 14 days apart or name different cards. They then stay separate, and one charge can appear twice. This needs dates that moved by many days, for example when old saved pages are mixed with new ones, or a page that leaves out a card. Three pages that each pair up on a different date can do the same.
- **Each page shows a different one of two equal charges.** Nothing on the pages shows that they are two, so they become one.
- **A list saved as several files.** The files do not show that they belong to one list. Two saved pages that both have page controls the tool recognizes, such as "Next page" or "Load more", are therefore paired only by the same date: a charge with a moved date appears twice, and two equal charges with the same date, split over the two files, become one. Without recognized controls on both files, the rules above apply, so two equal charges split over them can become one.

The record takes its status and date from the newest page. If the pages were read at the same time, completed wins over pending, then the later date wins.

A charge that names an order keeps its `id` when its date or status changes. Charge and refund IDs from earlier versions change once, except those without an order number or from Amazon's own reference. [What the ID is built from](docs/contract-v1.md#2-envelope-namespaces-identity-and-time) lists when it can still change.

### Amazon Fresh Orders

Amazon Fresh order pages (`/uff/your-account/order-details`) produce ordinary `order` records:

- **Status** comes from the main heading if it is a known one, otherwise from the line below it. As for any order, `arriving` means that Amazon gives an arrival date but does not say that the package has shipped.
- **Lines** have a title, ASIN, quantity and `extended_price` (the line total). The page shows no unit price, so none is emitted.
- **Delivery fee** is an adjustment of type `shipping`, using the amount charged (`0.00` when waived), never the struck-through original.
- **Driver tip** is an adjustment of type `tip`, also while the page still offers to edit it. It counts toward the Grand Total.
- **Line coverage** is `complete` only when the quantities add up to the page's item count and the line totals add up to the item subtotal. An item with a weight, or a row that is not fully understood, makes it `partial`. Other pages of the same order, such as the invoice, can only fill in missing fields.
- **Unclear products** have no title or ASIN, for example when the title cell also mentions a substitution.

Other grocery layouts, such as Whole Foods Market, are not parsed. Their records carry `extensions.amazon.unsupported_layout: "grocery"` with unknown coverage.

### Pluggable `PageFetcher` Interface

All querying, date-range filtering, transaction linking, and contract validation live in [`src/amazon_orders/query.py`](src/amazon_orders/query.py) (independent of Cyclopts) over the [`PageFetcher`](src/amazon_orders/sources.py) protocol (`fetch_pages`, `fetch_order_pages`, `fetch_list_pages`). Both offline local captures (`LocalHtmlSource`) and the live loopback CDP browser fetcher (`BrowserPageFetcher` under [`src/amazon_orders/fetch/`](src/amazon_orders/fetch/)) implement `PageFetcher` and plug directly into `get_order_snapshots` and `list_snapshots`, which enforce authoritative `[since, before)` filtering, deduplication, and `ContractValidator` verification:

```python
from amazon_orders.fetch import BrowserPageFetcher
from amazon_orders.query import get_order_snapshots, list_snapshots
from amazon_orders.sources import LocalHtmlSource

# Offline local HTML captures
source = LocalHtmlSource("/path/to/saved-html")
# Orders placed in January with their charges and refunds, plus other charges and refunds dated in January
records = list_snapshots(source, since="2026-01-01", before="2026-02-01")

# A signed-in browser that you started (pass transport=OwnBrowserTransport() to use Chrome Beta instead)
with BrowserPageFetcher(cdp_url="http://127.0.0.1:9222") as browser:
    one_order = get_order_snapshots(browser, "111-0000001-0000001")
```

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
- **Exact Amazon UI labels**: whole normalized text nodes matching a fixed vocabulary of known Amazon UI chrome (`Order Total`, `Grand Total`, `Item(s) Subtotal`, `Shipping & Handling`, `Qty`, `Refund`, `View or Print invoice`, `View return/refund status`, `Gift Card`, `Delivery Fee`, `Driver tip`, etc.). Nodes that merely contain a label plus extra text are replaced whole with `[TEXT]`.
- **Strict full-node typed values**:
  - **Currency amounts & calendar dates**: kept **as-is** (not shifted) when the entire node (or exact `<LABEL>: <VALUE>` pair) matches the strict full-node currency (`<= 7` integer digits, consistent separators) or real calendar date grammar (`datetime.date`-validated; yearless `Month Day` validated against leap year `2024`), so `#7` can verify exact totals, signed charges/refunds, and timelines.
  - **Explicit quantities**: `Qty: N`, `Quantity: N`, `N of:`, `xN` (`1..999`).
  - **Amazon Fresh order line & counts**: the whole `Ordered <date> <time>` line (real calendar dates only), plus plain integers (`1..999`) in the Fresh item table's quantity cells and item count. Plain integers anywhere else become `[TEXT]`.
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
- [`src/amazon_orders/sources.py`](src/amazon_orders/sources.py) — Pluggable `PageFetcher` protocol, `PageDocument`, and offline `LocalHtmlSource`.
- [`src/amazon_orders/fetch/`](src/amazon_orders/fetch/) — Zero-dependency stdlib loopback CDP transport (`CdpBrowserTransport`), `BrowserTransport` protocol, the tool's own Chrome Beta (`OwnBrowserTransport`), fail-closed auth/CAPTCHA guards, and `BrowserPageFetcher`.
- [`src/amazon_orders/html/`](src/amazon_orders/html/) — Stateless offline Amazon HTML view detectors, parsers, and single-invocation view combiner (`combiner.py`, `parsers.py`, `detectors.py`, `errors.py`, `types.py`).
- [`src/amazon_orders/query.py`](src/amazon_orders/query.py) — Pure Python stateless snapshot query layer (`get_order_snapshots`, `list_snapshots`) over any `PageFetcher`.
- [`src/amazon_orders/cli.py`](src/amazon_orders/cli.py) — Stateless Cyclopts `amazon-orders` CLI (`get`, `list`).
- [`src/amazon_orders/fixtures/`](src/amazon_orders/fixtures/) — Reusable Python loader and offline validator for the synthetic snapshot fixture suite (`suite.py`).
- [`src/amazon_orders/sanitize/`](src/amazon_orders/sanitize/) — Reusable offline HTML sanitizer and fail-closed audit library (`sanitizer.py`) and Cyclopts CLI wrapper (`cli.py`).
- [`tests/test_contract.py`](tests/test_contract.py) — Executable pytest suite covering schema compilation, Pydantic model round-trips, wire framing, semantic checks, snapshot-set validation, and CLI behavior (including stdin `-`).
- [`tests/test_fixtures.py`](tests/test_fixtures.py) — Executable pytest suite validating all positive snapshot cases, negative vectors, CLI checks, and privacy canary redaction.
- [`tests/test_sanitize.py`](tests/test_sanitize.py) — Executable offline pytest suite covering HTML DOM preservation, multi-file deterministic pseudonymization, planted privacy canary redaction, fail-closed auditing, non-in-place path safety, and subprocess CLI behavior.
- [`tests/test_html.py`](tests/test_html.py) — Executable offline pytest suite covering `PageFetcher`/`LocalHtmlSource`, HTML view detection/parsing, multi-view combining, transaction deduplication, layout drift, and privacy canary redaction.
- [`tests/test_charge_identity.py`](tests/test_charge_identity.py) — Offline pytest suite covering one record and one stable ID per charge when Amazon changes its date.
- [`tests/test_cli.py`](tests/test_cli.py) — Executable unit and subprocess pytest suite covering `query.py`, `amazon-orders get`/`list`, `[since, before)` boundary semantics, shared-payment deduplication, Unix piping into `amazon-orders-validate`, exit codes `0`/`1`/`2`, and privacy canary redaction on `stderr`.
- [`tests/test_fetch.py`](tests/test_fetch.py) — Strictly offline unit and localhost loopback fake-CDP HTTP/WebSocket integration tests covering `CdpBrowserTransport`, `BrowserPageFetcher`, pagination, date-window early stopping, link allowlisting, sign-in/CAPTCHA fail-closed guards, tab cleanup, and end-to-end CLI piping.
- [`tests/test_charges_by_date.py`](tests/test_charges_by_date.py) — Offline tests for the charges and refunds that a date range selects, and for reading the general transactions list.
- [`tests/test_scroll.py`](tests/test_scroll.py) — Offline tests for scrolling the transactions list, against the fake CDP server.
- [`tests/test_own_browser.py`](tests/test_own_browser.py) — Offline tests for opening and quitting Chrome Beta, with a stand-in launcher and the fake CDP server.
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — Minimal GitHub Actions CI running `uv run --frozen pytest` on pull requests and pushes to `main`.
