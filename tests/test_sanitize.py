"""Offline tests for the keep-only (default-deny) Amazon HTML sanitizer and CLI."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import random
import string
import subprocess
import sys

from bs4 import BeautifulSoup, NavigableString
import pytest

from amazon_orders.html import parse_page
from amazon_orders.sanitize import (
    CLASS_PLACEHOLDER,
    ID_PLACEHOLDER,
    TEXT_PLACEHOLDER,
    SanitizationAuditError,
    SanitizationContext,
    SanitizationError,
    SanitizeOptions,
    UnsafeOutputPathError,
    audit_sanitized_html,
    is_path_inside_git_repo,
    is_safe_selector_token,
    sanitize_files,
    sanitize_html,
)
from amazon_orders.sources import PageDocument

# ---------------------------------------------------------------------------
# Purely Synthetic Amazon HTML Fixtures with Planted Privacy Canaries
# ---------------------------------------------------------------------------

CANARY_SECRETS: tuple[str, ...] = (
    # Real-format order IDs
    "114-3941689-8772232",
    "D01-9876543-1234567",
    # Real-format ASINs
    "B08N5WRWNW",
    "B09XYZ1234",
    # Product titles & URL slugs
    "Private Medical Device Monitor XL",
    "Private-Medical-Device-Monitor-XL",
    "Secret Specialty Coffee Beans 2lb",
    # Personal names, account headers, addresses, phone, email
    "Morgan Canary",
    "Morgan's Amazon",
    "Metropolis 90210",
    "742 Synthetic Maple Ave",
    "Apt 9C",
    "Testville, ZZ 00000",
    "888 Billing Blvd",
    "Billington, YY 11111",
    "867-5309",
    "morgan.canary@private.example",
    # Gift messages, delivery notes, sellers, tracking
    "Happy birthday Morgan",
    "Gate code #4821",
    "Leave behind side porch",
    "Local Private Apothecary LLC",
    "TBA123456789012",
    "1Z999AA10123456784",
    # Full PANs, claim codes, masked real last4s
    "4111-1111-1111-8912",
    "4111111111118912",
    "AQ23-4B5C6D-7E8F",
    "8912",
    "3456",
    # Scripts, tokens, cookies, CSRF, comments, tracking payloads
    "CANARY_JS_SECRET_111",
    "CANARY_ASTATE_CSRF",
    "CANARY_CSS_TOK",
    "CANARY_IFRAME",
    "CANARY_LINK",
    "CANARY_NOSCRIPT",
    "CANARY_HTML_COMMENT_SECRET",
    "CANARY_HIDDEN_CSRF",
    "CANARY_ONCLICK",
    "CANARY_DATA_CUST",
    "CANARY_CSA",
    "CANARY_DATA_CSRF",
    "CANARY_INLINE_STYLE",
    "CANARY_PIXEL",
    "eyJhbGciOiJIUzI1NiJ9",
    "CANARY_SYNTH_SESS_99887766",
    "132-9999999-8888888",
    "deadbeef0123456789abcdef0123456789abcdef",
    "Q0FOQVJZX0JBU0U2NF9TRUNSRVRfVE9LRU5fMTIzNA==",
    "Atza|IwEBICANARYOAUTHTOKEN123456",
    "amzn1.account.AHCANARYACCOUNT99",
    "CANARY_QUERY_SECRET",
)

SYNTHETIC_ORDER_DETAILS_HTML = """<!DOCTYPE html>
<html lang="en-us">
<head>
  <meta charset="utf-8">
  <meta name="anti-csrftoken-a2z" content="CANARY_META_CSRF_TOKEN">
  <title>Order Details - 114-3941689-8772232</title>
  <link rel="canonical" href="https://www.amazon.com/dp/B08N5WRWNW?secret=CANARY_LINK">
  <style>
    .hero { background-image: url("https://fls-na.amazon.com/pixel?tok=CANARY_CSS_TOK"); }
  </style>
  <script>window.ue_sid = "CANARY_JS_SECRET_111";</script>
  <script type="a-state">{"csrf":"CANARY_ASTATE_CSRF"}</script>
</head>
<body onclick="trackClick('CANARY_ONCLICK')">
  <!-- CANARY_HTML_COMMENT_SECRET -->
  <iframe src="https://ads.example.com/frame?sid=CANARY_IFRAME"></iframe>
  <noscript><img src="https://fls-na.amazon.com/1/batch/1/OP?cid=CANARY_NOSCRIPT"></noscript>
  <svg><title>CANARY_SVG</title></svg>

  <header id="navbar" role="banner">
    <a id="nav-link-accountList" href="/gp/css/homepage.html?ref=nav_ya&token=CANARY_QUERY_SECRET">
      <span id="nav-link-accountList-nav-line-1">Hello, Morgan Canary</span>
    </a>
    <div id="glow-ingress-block">
      <span id="glow-ingress-line2">Delivering to Metropolis 90210</span>
    </div>
    <a id="nav-your-amazon-text" href="/gp/yourstore?tok=CANARY_QUERY_SECRET">Morgan's Amazon.com</a>
  </header>

  <form action="/gp/your-account/order-details?orderID=114-3941689-8772232&csrf=CANARY_QUERY_SECRET">
    <input type="hidden" name="anti-csrftoken-a2z" value="CANARY_HIDDEN_CSRF">
    <input type="text" value="CANARY_INPUT_VAL">
  </form>

  <main id="orderDetails" class="a-box-group CANARY_CLS_999" data-order-id="114-3941689-8772232"
        data-a-state='{"customerId":"CANARY_DATA_CUST"}'
        data-csa-c-id="CANARY_CSA"
        data-csrf-token="CANARY_DATA_CSRF"
        style="background-image:url(https://tracker.example/CANARY_INLINE_STYLE)">
    <div class="order-info">
      <span class="order-date-invoice-item">Ordered on March 3, 2026</span>
      <span class="order-date-invoice-item">Order# 114-3941689-8772232</span>
      <span class="digital-ref">Related Digital Order: D01-9876543-1234567</span>
      <a class="a-link-normal" href="https://www.amazon.com/gp/css/summary/print.html?orderID=114-3941689-8772232">View or Print invoice</a>
    </div>

    <div class="a-box od-shipping-address-container">
      <h5>Shipping Address</h5>
      <ul class="displayAddressUL">
        <li class="displayAddressLI displayAddressFullName">Morgan Canary</li>
        <li class="displayAddressLI displayAddressAddressLine1">742 Synthetic Maple Ave</li>
        <li class="displayAddressLI displayAddressAddressLine2">Apt 9C</li>
        <li class="displayAddressLI displayAddressCityStateOrRegionPostalCode">Testville, ZZ 00000</li>
        <li class="displayAddressLI displayAddressCountryName">United States</li>
        <li class="displayAddressLI displayAddressPhoneNumber">(555) 867-5309</li>
      </ul>
      <div class="contact-email">Contact: morgan.canary@private.example</div>
    </div>

    <div class="a-box">
      <h5>Payment Method</h5>
      <div class="pmts-instrument">Visa ending in 8912</div>
      <div class="pmts-instrument-alt">Mastercard **** 3456</div>
      <div class="pmts-raw-leak">Card: 4111-1111-1111-8912 (4111111111118912)</div>
      <div class="gift-claim">Claim Code: AQ23-4B5C6D-7E8F</div>
    </div>

    <div class="a-box od-subtotals">
      <h5>Order Summary</h5>
      <table class="summary-table">
        <tr><td scope="row">Item(s) Subtotal:</td><td>$45.99</td></tr>
        <tr><td scope="row">Promotional Credit:</td><td>-$5.00</td></tr>
        <tr><td scope="row">Subscribe &amp; Save:</td><td>($2.00)</td></tr>
        <tr><td scope="row">Estimated tax to be collected:</td><td>$3.28</td></tr>
        <tr><td scope="row">Grand Total:</td><td>$44.27</td></tr>
        <tr><td scope="row">Refund Issued:</td><td>+$12.50</td></tr>
      </table>
    </div>

    <section class="shipment">
      <div class="shipment-status">Delivered March 5, 2026</div>
      <div class="tracking-id">Tracking ID: TBA123456789012</div>
      <div class="ups-tracking">Secondary carrier: 1Z999AA10123456784</div>
      <div class="gift-message">
        <strong>Gift Message:</strong> Happy birthday Morgan! Gate code #4821
      </div>
      <div class="delivery-instructions">
        <strong>Delivery Instructions:</strong> Leave behind side porch, code 9944
      </div>

      <div class="yohtmlc-item" data-asin="B08N5WRWNW">
        <a class="a-link-normal"
           href="https://www.amazon.com/Private-Medical-Device-Monitor-XL/dp/B08N5WRWNW/ref=ppx_yo_dt_b_asin_title_o00_s00?ie=UTF8&psc=1"
           title="Private Medical Device Monitor XL"
           aria-label="Private Medical Device Monitor XL">
          Private Medical Device Monitor XL
        </a>
        <img src="https://m.media-amazon.com/images/I/secret.jpg" alt="Private Medical Device Monitor XL">
        <span class="item-qty">Qty: 1</span>
        <span class="item-price">$29.99</span>
        <div class="seller-row">
          Sold by: <a href="/gp/help/seller/at-a-glance.html?seller=A999">Local Private Apothecary LLC</a>
        </div>
        <a href="/dp/B08N5WRWNW?ref=buy_again">Buy it again</a>
      </div>

      <div class="yohtmlc-item" data-asin="B09XYZ1234">
        <a class="a-link-normal" href="/gp/product/B09XYZ1234?ref=abc&token=CANARY_QUERY_SECRET">
          Secret Specialty Coffee Beans 2lb
        </a>
        <span class="item-qty">Qty: 2</span>
        <span class="item-price">$16.00</span>
      </div>
    </section>

    <div class="debug-tokens">
      Cookie: session-token=CANARY_SYNTH_SESS_99887766; ubid-main=132-9999999-8888888
      JWT: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUllfSldUIn0.c2lnbmF0dXJlMTIzNDU2
      Hex: deadbeef0123456789abcdef0123456789abcdef
      B64: Q0FOQVJZX0JBU0U2NF9TRUNSRVRfVE9LRU5fMTIzNA==
      OAuth: Atza|IwEBICANARYOAUTHTOKEN123456
      Account: amzn1.account.AHCANARYACCOUNT99
    </div>
  </main>
</body>
</html>
"""

SYNTHETIC_PRINTABLE_INVOICE_HTML = """<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Amazon.com - Order 114-3941689-8772232</title>
</head>
<body>
  <table id="invoice-root">
    <tr>
      <td><b>Order Placed:</b> March 3, 2026</td>
    </tr>
    <tr>
      <td><b>Amazon.com order number:</b> 114-3941689-8772232</td>
    </tr>
    <tr>
      <td><b>Order Total: $44.27</b></td>
    </tr>
    <tr>
      <td>
        <b>Shipping Address:</b><br>
        Morgan Canary<br>
        742 Synthetic Maple Ave<br>
        Apt 9C<br>
        Testville, ZZ 00000<br>
        United States
      </td>
      <td>
        <b>Billing Address:</b><br>
        Morgan Canary<br>
        888 Billing Blvd<br>
        Billington, YY 11111<br>
        United States
      </td>
    </tr>
    <tr>
      <td><b>Items Ordered</b></td>
      <td><b>Price</b></td>
    </tr>
    <tr class="invoice-item-row">
      <td>
        1 of: <i>Private Medical Device Monitor XL</i><br>
        Sold by: Local Private Apothecary LLC (<a href="/gp/help/seller/at-a-glance.html?seller=A999">seller profile</a>)<br>
        Condition: New
      </td>
      <td>$29.99</td>
    </tr>
    <tr class="invoice-item-row">
      <td>
        2 of: <i>Secret Specialty Coffee Beans 2lb</i><br>
        Condition: New
      </td>
      <td>$16.00</td>
    </tr>
    <tr>
      <td>
        <b>Payment Method:</b><br>
        Visa | Last digits: 8912
      </td>
      <td>
        <b>Grand Total:</b> $44.27
      </td>
    </tr>
  </table>
</body>
</html>
"""

SYNTHETIC_TRANSACTIONS_HTML = """<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Your Payments - Transactions</title>
  <script>var csrf = "CANARY_JS_SECRET_111";</script>
</head>
<body>
  <table id="transactions-table" class="pmts-transactions">
    <thead>
      <tr><th scope="col">Date</th><th scope="col">Method</th><th scope="col">Order</th><th scope="col">Amount</th></tr>
    </thead>
    <tbody>
      <tr class="txn-row">
        <td>March 5, 2026</td>
        <td>Visa **** 8912</td>
        <td>
          <a href="https://www.amazon.com/gp/your-account/order-details?orderID=114-3941689-8772232&ref=tx">
            Order #114-3941689-8772232
          </a>
        </td>
        <td class="txn-amount">-$44.27</td>
      </tr>
      <tr class="txn-row">
        <td>March 8, 2026</td>
        <td>Mastercard ending in 3456</td>
        <td>Order #114-3941689-8772232</td>
        <td class="txn-amount">+$12.50</td>
      </tr>
      <tr class="txn-row">
        <td>March 9, 2026</td>
        <td>Gift Card</td>
        <td>Order #D01-9876543-1234567</td>
        <td class="txn-amount">-$5.00</td>
      </tr>
    </tbody>
  </table>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Core Keep-Only Multi-File & DOM Structure Tests
# ---------------------------------------------------------------------------


def test_keep_only_cross_file_determinism_structure_and_neutral_filenames(tmp_path: Path) -> None:
    in_dir = tmp_path / "raw_inputs"
    out_dir_1 = tmp_path / "sanitized_1"
    out_dir_2 = tmp_path / "sanitized_2"
    in_dir.mkdir()

    # Deliberately sensitive filenames (browser "Save Page As" style)
    f_order = in_dir / "Amazon.com - Order 114-3941689-8772232.html"
    f_invoice = in_dir / "morgan.canary@private.example_invoice.html"
    f_txns = in_dir / "shipTBA123456789012.html"
    f_order.write_text(SYNTHETIC_ORDER_DETAILS_HTML, encoding="utf-8")
    f_invoice.write_text(SYNTHETIC_PRINTABLE_INVOICE_HTML, encoding="utf-8")
    f_txns.write_text(SYNTHETIC_TRANSACTIONS_HTML, encoding="utf-8")

    input_hashes = {
        p: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in (f_order, f_invoice, f_txns)
    }

    res1 = sanitize_files([f_order, f_invoice, f_txns], out_dir=out_dir_1)
    res2 = sanitize_files([f_order, f_invoice, f_txns], out_dir=out_dir_2)

    # Neutral filenames carry zero characters from input filenames
    assert [r.output_path.name for r in res1.files] == [
        "page-001.html",
        "page-002.html",
        "page-003.html",
    ]
    assert res1.order_ids_mapped == 2
    assert res1.asins_mapped == 2
    assert res1.last4_mapped == 2
    assert res1.findings == ()

    # Inputs untouched
    for p, digest in input_hashes.items():
        assert hashlib.sha256(p.read_bytes()).hexdigest() == digest

    # Byte-for-byte determinism across runs
    for r1, r2 in zip(res1.files, res2.files, strict=True):
        assert r1.output_path.read_bytes() == r2.output_path.read_bytes()

    out_order = (out_dir_1 / "page-001.html").read_text(encoding="utf-8")
    out_invoice = (out_dir_1 / "page-002.html").read_text(encoding="utf-8")
    out_txns = (out_dir_1 / "page-003.html").read_text(encoding="utf-8")

    # Zero privacy canaries remain in ANY output file; independent audit passes
    for label, content in (
        ("page-001", out_order),
        ("page-002", out_invoice),
        ("page-003", out_txns),
    ):
        for canary in CANARY_SECRETS:
            assert canary.lower() not in content.lower(), f"Canary leaked into {label}: {canary!r}"
        assert audit_sanitized_html(content) == ()

    # Deterministic cross-file synthetic IDs
    for content in (out_order, out_invoice, out_txns):
        assert "111-0000001-0000001" in content
    assert "D01-0000001-0000001" in out_order
    assert "D01-0000001-0000001" in out_txns

    # Masked card hints reduced to canonical "<Network> ending in <SYNTHETIC_LAST4>"
    assert "Visa ending in 4242" in out_order
    assert "Mastercard ending in 5100" in out_order
    assert "Visa ending in 4242" in out_invoice
    assert "Visa ending in 4242" in out_txns
    assert "Mastercard ending in 5100" in out_txns
    assert "Gift Card" in out_txns

    # Verify DOM structure, safe selectors, exact labels, amounts, and stripped attributes for #7
    soup = BeautifulSoup(out_order, "html.parser")
    main = soup.find("main", id="orderDetails")
    assert main is not None
    assert main.get("class") == ["a-box-group", CLASS_PLACEHOLDER]
    assert not main.has_attr("data-order-id")
    assert not main.has_attr("data-a-state")
    assert not main.has_attr("data-csa-c-id")
    assert not main.has_attr("data-csrf-token")
    assert not main.has_attr("style")

    # All stripped tags completely gone (including meta, svg, script, style, iframe, link, noscript)
    for forbidden in ("script", "style", "iframe", "link", "noscript", "meta", "svg", "math"):
        assert soup.find(forbidden) is None
    assert soup.find("input", attrs={"type": "hidden"}) is None

    # Text input kept structurally, value attribute dropped
    text_input = soup.find("input", attrs={"type": "text"})
    assert text_input is not None
    assert not text_input.has_attr("value")

    # Summary table intact with exact labels and amounts in original semantic cells
    summary_table = soup.find("table", class_="summary-table")
    assert summary_table is not None
    rows = {
        tr.find_all("td")[0].get_text(strip=True): tr.find_all("td")[1].get_text(strip=True)
        for tr in summary_table.find_all("tr")
    }
    assert rows == {
        "Item(s) Subtotal:": "$45.99",
        "Promotional Credit:": "-$5.00",
        "Subscribe & Save:": "($2.00)",
        "Estimated tax to be collected:": "$3.28",
        "Grand Total:": "$44.27",
        "Refund Issued:": "+$12.50",
    }

    # Product links keep structural /dp/<SYNTHETIC_ASIN> and /gp/product/<SYNTHETIC_ASIN>
    # while product titles become [TEXT] and title/aria-label/alt attributes are removed
    dp_links = [a for a in soup.find_all("a") if a.get("href") == "/dp/B000SYN001"]
    assert {a.get_text(strip=True) for a in dp_links} == {TEXT_PLACEHOLDER, "Buy it again"}
    for link in dp_links:
        assert not link.has_attr("title")
        assert not link.has_attr("aria-label")
    assert any(
        a.get("href") == "/gp/product/B000SYN002" and a.get_text(strip=True) == TEXT_PLACEHOLDER
        for a in soup.find_all("a")
    )
    assert any(
        a.get("href") == "/gp/css/summary/print.html"
        and a.get_text(strip=True) == "View or Print invoice"
        for a in soup.find_all("a")
    )
    # Non-allowlisted URLs become '#'
    assert soup.find("a", id="nav-link-accountList").get("href") == "#"

    # Address lines become [TEXT] while keeping <ul>/<li> structure and safe classes
    addr_ul = soup.find("ul", class_="displayAddressUL")
    assert addr_ul is not None
    for li in addr_ul.find_all("li"):
        assert li.get_text(strip=True) == TEXT_PLACEHOLDER

    # Printable invoice preserves table structure, quantities (1 of:, 2 of:), amounts, and Condition: New
    inv_soup = BeautifulSoup(out_invoice, "html.parser")
    assert inv_soup.find("table", id="invoice-root") is not None
    item_rows = inv_soup.find_all("tr", class_="invoice-item-row")
    assert len(item_rows) == 2
    assert "1 of:" in item_rows[0].get_text()
    assert "$29.99" in item_rows[0].get_text()
    assert "Condition: New" in item_rows[0].get_text()
    assert "2 of:" in item_rows[1].get_text()
    assert "$16.00" in item_rows[1].get_text()

    # Related transactions preserves table structure, dates, card hints, order IDs, signed amounts
    txn_soup = BeautifulSoup(out_txns, "html.parser")
    txn_rows = txn_soup.find_all("tr", class_="txn-row")
    assert [tr.find("td", class_="txn-amount").get_text(strip=True) for tr in txn_rows] == [
        "-$44.27",
        "+$12.50",
        "-$5.00",
    ]


# ---------------------------------------------------------------------------
# Delta Verification Regression Tests (All 10 High/Medium + 1 Low)
# ---------------------------------------------------------------------------


def test_delta_verification_11_findings_pass_by_construction(tmp_path: Path) -> None:
    # 1. Multi-paragraph delivery instructions & gift notes
    doc1 = sanitize_html(
        "<h3>Delivery Instructions</h3><p>Leave by door</p><p>Gate code 4471</p>"
        "<h3>Gift message</h3><p>Dear Josephine,</p><p>Love always, Mari Q</p>"
    )
    assert doc1.html == (
        "<h3>Delivery Instructions</h3><p>[TEXT]</p><p>[TEXT]</p>"
        "<h3>Gift Message</h3><p>[TEXT]</p><p>[TEXT]</p>\n"
    )

    # 2. Embedded order ID inside delivery note (whole node disqualified -> [TEXT])
    doc2 = sanitize_html(
        "<h3>Delivery Instructions</h3>For order 114-3941689-8772232 use gate code 4471"
    )
    assert "4471" not in doc2.html
    assert "114-3941689-8772232" not in doc2.html
    assert doc2.html == "<h3>Delivery Instructions</h3>[TEXT]\n"

    # 3. Digits adjacent to PANs (phone + PAN, expiry + PAN, two PANs)
    doc3 = sanitize_html(
        "<p>212-555-0123 4111 1111 1111 8912</p>"
        "<p>4111 1111 1111 8912 212-555-0123</p>"
        "<p>12-2026 4111 1111 1111 8912</p>"
        "<p>Card: 4111 1111 1111 1111 12-2026</p>"
        "<p>Cards: 3782 822463 10005 4111 1111 1111 1111</p>"
    )
    for leaked in ("212", "555", "0123", "4111", "1111", "8912", "3782", "822463", "10005", "12-2026"):
        assert leaked not in doc3.html
    assert doc3.html.count("[TEXT]") == 5

    # 4. Sensitive title / aria-label attributes on label-value <dd> elements
    doc4 = sanitize_html(
        '<dl><dt>Account Number</dt><dd title="1234567890">1234567890</dd></dl>'
        '<dl><dt>Claim Code</dt><dd aria-label="ABCD12345678">ABCD12345678</dd></dl>'
    )
    assert "1234567890" not in doc4.html
    assert "ABCD12345678" not in doc4.html
    assert "title=" not in doc4.html
    assert "aria-label=" not in doc4.html
    assert "<dd>[TEXT]</dd>" in doc4.html

    # 5. Multiple <dd> siblings under one <dt>
    doc5 = sanitize_html(
        "<dl><dt>Claim Code</dt><dd>ABCD12345678</dd><dd>WXYZ12345678</dd></dl>"
    )
    assert doc5.html == "<dl><dt>Claim Code</dt><dd>[TEXT]</dd><dd>[TEXT]</dd></dl>\n"

    # 6. Split-span recipient names & empty wrappers
    doc6 = sanitize_html(
        "<p>Recipient: <span></span><span>Elena Rostova</span></p>"
        "<p>Recipient: <span>Elena</span> <span>Rostova</span></p>"
    )
    assert "Elena" not in doc6.html
    assert "Rostova" not in doc6.html
    assert "<p>Recipient: <span></span><span>[TEXT]</span></p>" in doc6.html
    assert "<p>Recipient: <span>[TEXT]</span> <span>[TEXT]</span></p>" in doc6.html

    # 7. Duplicate / mixed last-4 hints + real card ending in 4242
    doc7a = sanitize_html(
        "<p><span>Visa ending in </span>4242 Mastercard **** 1234 Phone: 5558675309</p>"
    )
    assert "4242" not in doc7a.html
    assert "1234" not in doc7a.html
    assert "5558675309" not in doc7a.html
    assert doc7a.html == "<p><span>[TEXT] </span>[TEXT]</p>\n"

    ctx7 = SanitizationContext()
    doc7b = sanitize_html(
        "<p>Visa ending in 8912</p><p>Mastercard **** 4242</p><p>Visa **** 8912</p>",
        context=ctx7,
    )
    assert "8912" not in doc7b.html
    assert "4242" not in doc7b.html
    assert "Visa ending in 5100" in doc7b.html
    assert "Mastercard ending in 3782" in doc7b.html
    assert doc7b.html.count("Visa ending in 5100") == 2
    assert ctx7.last4_mapped == 2

    # 8. Placeholder tracking cell never corrupts synthetic order IDs
    doc8 = sanitize_html(
        "<dl><dt>Tracking ID</dt><dd>-</dd></dl><p>Order 114-3941689-8772232</p>"
    )
    assert doc8.html == "<dl><dt>Tracking ID</dt><dd>[TEXT]</dd></dl><p>Order 111-0000001-0000001</p>\n"

    # 9. Gift-note heading followed by unlabeled span with Total preserves Total
    doc9 = sanitize_html("<h3>Gift message</h3><p>Enjoy!</p><span>Total: $24.99</span>")
    assert doc9.html == "<h3>Gift Message</h3><p>[TEXT]</p><span>Total: $24.99</span>\n"

    # 10. Letter-adjacent tracking number in filename produces neutral page-001.html
    in_dir = tmp_path / "raw_track"
    out_dir = tmp_path / "out_track"
    in_dir.mkdir()
    src = in_dir / "shipTBA123456789012.html"
    src.write_text("<p>Order 114-3941689-8772232</p>", encoding="utf-8")
    res = sanitize_files([src], out_dir=out_dir)
    assert res.files[0].output_path.name == "page-001.html"
    assert "TBA123456789012" not in str(res.files[0].output_path)

    # 11 (Low). Label wording variants never leak values
    doc11 = sanitize_html(
        "<table>"
        "<tr><td>Gift Card Claim Code:</td><td>QWERTYUIOPAS</td></tr>"
        "<tr><td>Ship To:</td><td>Elena Rostova</td></tr>"
        "<tr><th>Name</th><td>Elena Rostova</td></tr>"
        "</table>"
    )
    assert "QWERTYUIOPAS" not in doc11.html
    assert "Elena" not in doc11.html
    assert "Rostova" not in doc11.html


# ---------------------------------------------------------------------------
# Property-Style Random Canary Injection Test
# ---------------------------------------------------------------------------


def _random_canary(rng: random.Random) -> str:
    """Generate a high-entropy canary string in varied realistic secret/PII shapes."""
    kind = rng.randrange(5)
    if kind == 0:
        # High-entropy mixed token
        body = "".join(rng.choices(string.ascii_letters + string.digits, k=12))
        return f"CNRY{body}99"
    if kind == 1:
        # Synthetic email
        user = "".join(rng.choices(string.ascii_lowercase, k=8))
        return f"{user}@canary{rng.randint(100, 999)}.invalid"
    if kind == 2:
        # Hex blob
        return "".join(rng.choices("0123456789abcdef", k=16))
    if kind == 3:
        # Fake 16-digit PAN
        return " ".join(f"{rng.randint(1000, 9999)}" for _ in range(4))
    # Free-text person/address phrase
    w1 = "".join(rng.choices(string.ascii_lowercase, k=7)).capitalize()
    w2 = "".join(rng.choices(string.ascii_lowercase, k=8)).capitalize()
    return f"{w1} {w2} {rng.randint(10000, 99999)}"


def test_property_random_canaries_injected_anywhere_never_survive(tmp_path: Path) -> None:
    rng = random.Random(20261216)
    base_docs = (
        SYNTHETIC_ORDER_DETAILS_HTML,
        SYNTHETIC_PRINTABLE_INVOICE_HTML,
        SYNTHETIC_TRANSACTIONS_HTML,
    )

    for trial in range(15):
        in_dir = tmp_path / f"trial_{trial}_in"
        out_dir = tmp_path / f"trial_{trial}_out"
        in_dir.mkdir()

        injected_canaries: list[str] = []
        input_files: list[Path] = []

        for idx, base_html in enumerate(base_docs):
            soup = BeautifulSoup(base_html, "html.parser")
            tags = [t for t in soup.find_all(True) if t.name not in {"script", "style", "head", "html"}]
            text_nodes = [
                n
                for n in soup.descendants
                if isinstance(n, NavigableString) and n.strip() and n.parent.name not in {"script", "style"}
            ]

            # Inject canaries into random text nodes (replacing or appending to existing text)
            for node in rng.sample(text_nodes, k=min(6, len(text_nodes))):
                c = _random_canary(rng)
                injected_canaries.append(c)
                if rng.random() < 0.5:
                    node.replace_with(NavigableString(c))
                else:
                    node.replace_with(NavigableString(f"{node} {c}"))

            # Inject canaries into random attributes (including class, id, href, title, aria-label, data-*)
            attr_choices = ("class", "id", "href", "title", "aria-label", "alt", "data-secret", "style", "onclick")
            for tag in rng.sample(tags, k=min(8, len(tags))):
                c = _random_canary(rng)
                injected_canaries.append(c)
                attr = rng.choice(attr_choices)
                if attr == "class":
                    existing = list(tag.get("class") or [])
                    existing.append(c.replace(" ", "_"))
                    tag["class"] = existing
                    injected_canaries.append(c.replace(" ", "_"))
                elif attr == "href":
                    tag["href"] = f"https://www.amazon.com/slug/{c.replace(' ', '-')}/path?tok={c}"
                else:
                    tag[attr] = c

            # Inject canary into filename too
            fn_canary = f"CNRY{rng.randint(100000, 999999)}"
            injected_canaries.append(fn_canary)
            f_path = in_dir / f"saved_{fn_canary}_{idx}.html"
            f_path.write_text(str(soup), encoding="utf-8")
            input_files.append(f_path)

        res = sanitize_files(input_files, out_dir=out_dir)
        assert len(res.files) == 3

        for item in res.files:
            out_name = item.output_path.name
            out_html = item.output_path.read_text(encoding="utf-8")
            assert audit_sanitized_html(out_html) == ()
            for canary in injected_canaries:
                assert canary.lower() not in out_name.lower(), f"Canary in filename: {canary!r}"
                assert canary.lower() not in out_html.lower(), f"Canary in HTML: {canary!r}"


# ---------------------------------------------------------------------------
# Unknown Layout, Selector Safety, & Disqualifier Tests
# ---------------------------------------------------------------------------


def test_unknown_layout_yields_structure_and_placeholders_only() -> None:
    unseen_html = """<!DOCTYPE html>
    <html><body>
      <amazon-next-card class="x-unseen-layout CANARY_BLOB_999" id="card-114-3941689-8772232"
                        data-secret="SECRET_VAL" title="Private Hover" aria-label="Private Aria">
        <x-mystery-header class="mystery-hdr-v2">Unrecognized Personal Header Jane Doe</x-mystery-header>
        <x-mystery-row class="row-item">
          <span class="label">Order Total:</span>
          <span class="val">$88.50</span>
          <span class="note">Order Total: $88.50 with private note</span>
        </x-mystery-row>
        <a href="/unseen/private/path/jane-doe?token=xyz">Unseen Link Label</a>
      </amazon-next-card>
    </body></html>
    """
    doc = sanitize_html(unseen_html)
    soup = BeautifulSoup(doc.html, "html.parser")

    card = soup.find("amazon-next-card")
    assert card is not None
    assert card.get("class") == ["x-unseen-layout", CLASS_PLACEHOLDER]
    assert card.get("id") == ID_PLACEHOLDER
    assert not card.has_attr("data-secret")
    assert not card.has_attr("title")
    assert not card.has_attr("aria-label")

    hdr = card.find("x-mystery-header", class_="mystery-hdr-v2")
    assert hdr is not None
    assert hdr.get_text(strip=True) == TEXT_PLACEHOLDER

    row = card.find("x-mystery-row", class_="row-item")
    assert row.find("span", class_="label").get_text(strip=True) == "Order Total:"
    assert row.find("span", class_="val").get_text(strip=True) == "$88.50"
    # Node merely containing a label ("Order Total: $88.50 with private note") is replaced whole!
    assert row.find("span", class_="note").get_text(strip=True) == TEXT_PLACEHOLDER

    link = card.find("a")
    assert link.get("href") == "#"
    assert link.get_text(strip=True) == TEXT_PLACEHOLDER

    for leaked in ("Jane Doe", "SECRET_VAL", "Private Hover", "Private Aria", "114-3941689", "xyz"):
        assert leaked not in doc.html


def test_selector_token_policy_and_strict_grammar_disqualifiers() -> None:
    # Safe structural Amazon & unknown layout selectors
    for good in (
        "a-box-group",
        "a-span12",
        "a-ws-span12",
        "displayAddressUL",
        "displayAddressCityStateOrRegionPostalCode",
        "orderDetails",
        "nav-link-accountList-nav-line-1",
        "x-unseen-layout",
        "mystery-card-v2",
    ):
        assert is_safe_selector_token(good), f"Expected safe selector token: {good!r}"

    # Untrusted / high-entropy / PII-shaped tokens rejected
    for bad in (
        "order-114-3941689-8772232",
        "item_B08N5WRWNW",
        "zip-98101",
        "last4-8912",
        "CANARY_SECRET",
        "deadbeef01",
        "eyJhbGciOiJIUzI1NiJ9",
        "aB3dE9fG",
        "morgan@example.com",
        "has space",
        "123leading",
    ):
        assert not is_safe_selector_token(bad), f"Expected rejected selector token: {bad!r}"

    # Strict full-node grammar disqualifiers (extra text or oversized numbers -> [TEXT])
    html = """<!DOCTYPE html>
    <html><body>
      <p id="p1">Order Total: $44.27 extra note</p>
      <p id="p2">Qty: 2 leave at porch</p>
      <p id="p3">$4111111111118912</p>
      <p id="p4">Visa -1234.56 USD</p>
      <p id="p5">Mastercard - 2026-03-05</p>
      <p id="p6">4471</p>
      <p id="p7">P01-5555555-6666666</p>
      <a href="/dp/0316769487">Book Title</a>
    </body></html>
    """
    doc = sanitize_html(html)
    soup = BeautifulSoup(doc.html, "html.parser")
    for pid in ("p1", "p2", "p3", "p4", "p5", "p6"):
        assert soup.find("p", id=pid).get_text(strip=True) == TEXT_PLACEHOLDER
    assert soup.find("p", id="p7").get_text(strip=True) == "P01-0000001-0000001"
    assert soup.find("a").get("href") == "/dp/B000SYN001"
    assert "0316769487" not in doc.html


def _fresh_html() -> str:
    return (Path(__file__).parent / "fixtures" / "html" / "grocery_order_fresh.html").read_text(encoding="utf-8")


def _texts(html: str) -> list[str]:
    return [" ".join(s.split()) for s in BeautifulSoup(html, "html.parser").stripped_strings]


def test_fresh_page_keeps_named_labels_quantities_and_still_parses() -> None:
    sanitized = sanitize_html(_fresh_html()).html
    texts = _texts(sanitized)
    for kept in ("Delivery Fee:", "Driver tip:", "Weight", "Items in your order", "(9)"):
        assert kept in texts
    summary = BeautifulSoup(sanitized, "html.parser").select_one("#order-summary dl")
    assert [" ".join(dt.get_text().split()) for dt in summary.select("dt")] == [
        "Item(s) Subtotal:",
        "Delivery Fee:",
        "Total before tax:",
        "Estimated tax to be collected:",
        "Driver tip:",
        "Grand Total:",
    ]
    assert "1234" not in sanitized
    assert "Ordered February 15, 2026 11:44PM" in texts
    assert "Organic Oat Milk, 64 fl oz" not in texts
    soup = BeautifulSoup(sanitized, "html.parser")
    # Carousel badges are not table quantity cells.
    assert {b.get_text() for b in soup.select(".line-item-quantity-bubble")} == {TEXT_PLACEHOLDER}

    order = parse_page(PageDocument(html=sanitized, observed_at="2026-03-01T00:00:00Z")).orders[0]
    assert [ln.quantity for ln in order.lines or ()] == [4, 2, 1, 2]
    assert order.coverage.lines.state == "complete"
    assert order.placed is not None and order.placed.isoformat() == "2026-02-15"
    assert [a.type for a in order.adjustments or ()] == ["shipping", "tax", "tip"]
    assert order.coverage.adjustments is not None and order.coverage.adjustments.state == "complete"
    assert order.coverage.totals is not None and order.coverage.totals.state == "complete"


@pytest.mark.parametrize(
    "text",
    [
        "Ordered February 30, 2026 11:44PM",
        "Ordered February 15, 2026 25:44PM",
        "Ordered February 15, 2026 11:44PM by Morgan",
        "Ordered by Morgan 11:44PM",
        "Items in your order for Morgan",
        "Weight 2.1 lb",
        "Driver tip for Morgan",
    ],
)
def test_fresh_label_grammar_stays_full_node(text: str) -> None:
    assert _texts(sanitize_html(f"<p>{text}</p>").html) == [TEXT_PLACEHOLDER]
    assert audit_sanitized_html(f"<p>{text}</p>")


def test_plain_integers_are_kept_only_in_fresh_quantity_cells_and_item_count() -> None:
    def _with(cell: int, value: str) -> BeautifulSoup:
        soup = BeautifulSoup(_fresh_html(), "html.parser")
        soup.find(id="synthetic-row-1").select("[role='gridcell']")[cell].string = value
        return soup

    def _cell(soup: BeautifulSoup, cell: int) -> str:
        out = BeautifulSoup(sanitize_html(str(soup)).html, "html.parser")
        return out.select(".ufpo-item-list-table [role='gridcell']")[cell].get_text(strip=True)

    assert _cell(_with(2, "12"), 2) == "12"
    for value in ("1234", "0", "007", "4 lb", "(4)"):
        assert _cell(_with(2, value), 2) == TEXT_PLACEHOLDER
    for cell in (1, 3, 4):
        assert _cell(_with(cell, "12"), cell) == TEXT_PLACEHOLDER

    # The same cell outside the item list, or under other column headings, is default-deny again.
    moved = _with(2, "12")
    moved.find(id="item-list-page")["id"] = "other-list"
    assert _cell(moved, 2) == TEXT_PLACEHOLDER
    renamed = _with(2, "12")
    renamed.select("[role='columnheader']")[1].string = "Apartment"
    assert _cell(renamed, 2) == TEXT_PLACEHOLDER
    # A cell with other content around the integer is not a plain quantity.
    mixed = _with(2, "")
    mixed.select(".ufpo-item-list-table [role='gridcell']")[2].append(
        BeautifulSoup("<span>12</span><span>Main St</span>", "html.parser")
    )
    assert "12" not in _cell(mixed, 2)

    for bad in ("<p>12</p>", '<span id="other">(9)</span>', '<div role="gridcell">4</div>'):
        assert [f.code for f in audit_sanitized_html(bad)] == ["disallowed_text_node"]
    count_id = "ufpo-item-details-total-ordered-quantity"
    for bad in ("(98101)", "123<b>[TEXT]</b>456", "(742)<br>98<br>101", "742 <b>[TEXT]</b>"):
        markup = f'<span id="{count_id}">{bad}</span>'
        assert not any(ch.isdigit() for text in _texts(sanitize_html(markup).html) for ch in text)
        assert audit_sanitized_html(markup)
    assert sanitize_html(f'<span id="{count_id}">\u2028(9)\x1c</span>').html.strip().endswith("> (9) </span>")


@pytest.mark.parametrize("problem", ["no_quantity_cell", "no_image_class", "extra_cell", "carousel"])
def test_integers_in_incomplete_fresh_rows_are_masked(problem: str) -> None:
    soup = BeautifulSoup(_fresh_html(), "html.parser")
    row = soup.find(id="synthetic-row-1")
    cells = row.select("[role='gridcell']")
    cells[2].string = "321"
    if problem == "no_quantity_cell":
        cells[2].decompose()
        cells[1].string = "321"
    elif problem == "no_image_class":
        cells[0]["class"] = ["a-column"]
    elif problem == "extra_cell":
        cells[4].insert_after(BeautifulSoup('<div role="gridcell"></div>', "html.parser"))
    else:
        row.wrap(soup.new_tag("div", attrs={"class": "a-carousel-card"}))
    sanitized = sanitize_html(str(soup)).html
    assert "321" not in sanitized
    # The audit reaches the same verdict on its own when the masked cell holds the integer again.
    out = BeautifulSoup(sanitized, "html.parser")
    out.select(".ufpo-item-list-table [role='gridcell']")[1 if problem == "no_quantity_cell" else 2].string = "321"
    assert [f.code for f in audit_sanitized_html(str(out))] == ["disallowed_text_node"]


@pytest.mark.parametrize("problem", ["nested_cell", "alert", "table", "list", "id"])
def test_integers_nested_in_fresh_quantity_cells_are_masked(problem: str) -> None:
    soup = BeautifulSoup(_fresh_html(), "html.parser")
    cells = soup.find(id="synthetic-row-1").select("[role='gridcell']")
    markup = {
        "nested_cell": '<span role="gridcell">742</span>',
        "alert": '<span class="a-alert">742</span>',
        "table": "<table><tr><td>742</td></tr></table>",
        "list": "<ul><li>742</li></ul>",
        "id": '<span id="delivery-destination">742</span>',
    }[problem]
    if problem == "nested_cell":
        cells[2].decompose()
        target = cells[1]
    else:
        target = cells[2]
        target.clear()
    target.append(BeautifulSoup(markup, "html.parser"))
    assert "742" not in sanitize_html(str(soup)).html
    # The same structure in otherwise clean output must fail the audit on its own.
    out = BeautifulSoup(sanitize_html(_fresh_html()).html, "html.parser")
    clean = out.select_one(".ufpo-item-list-table [role='gridcell']").find_parent(attrs={"role": "row"})
    out_cells = clean.select("[role='gridcell']")
    if problem == "nested_cell":
        out_cells[2].decompose()
        out_cells[1].append(BeautifulSoup(markup, "html.parser"))
    else:
        out_cells[2].clear()
        out_cells[2].append(BeautifulSoup(markup, "html.parser"))
    assert "disallowed_text_node" in [f.code for f in audit_sanitized_html(str(out))]


@pytest.mark.parametrize("wrapper", ["row", "gridcell", "dialog", "alertdialog", "alert"])
def test_integers_in_wrapped_fresh_rows_are_masked(wrapper: str) -> None:
    def _change(html: str) -> str:
        soup = BeautifulSoup(html, "html.parser")
        row = soup.select_one(".ufpo-item-list-table [role='gridcell']").find_parent(attrs={"role": "row"})
        row.select("[role='gridcell']")[2].string = "742"
        row.wrap(soup.new_tag("div", attrs={"role": wrapper}))
        return str(soup)

    assert "742" not in sanitize_html(_change(_fresh_html())).html
    clean = sanitize_html(_fresh_html()).html
    assert "disallowed_text_node" in [f.code for f in audit_sanitized_html(_change(clean))]


@pytest.mark.parametrize(
    "problem", ["native_table", "alert_cell", "table_in_carousel", "list_in_alert", "list_in_dialog"]
)
def test_integers_in_fresh_cells_surrounded_by_other_regions_are_masked(problem: str) -> None:
    def _change(html: str) -> str:
        soup = BeautifulSoup(html, "html.parser")
        table = soup.select_one(".ufpo-item-list-table")
        cell = table.select_one("[role='gridcell']").find_parent(attrs={"role": "row"}).select("[role='gridcell']")[2]
        cell.string = "742"
        if problem == "native_table":
            cell.replace_with(BeautifulSoup('<table><tr><td role="gridcell">742</td></tr></table>', "html.parser"))
        elif problem == "alert_cell":
            cell["class"] = "a-alert"
        elif problem == "table_in_carousel":
            table.wrap(soup.new_tag("div", attrs={"class": "a-carousel-card"}))
        elif problem == "list_in_alert":
            soup.find(id="item-list-page").wrap(soup.new_tag("div", attrs={"class": "a-alert"}))
        else:
            soup.find(id="item-list-page").wrap(soup.new_tag("div", attrs={"role": "dialog"}))
        return str(soup)

    assert "742" not in sanitize_html(_change(_fresh_html())).html
    clean = sanitize_html(_fresh_html()).html
    assert "disallowed_text_node" in [f.code for f in audit_sanitized_html(_change(clean))]


# ---------------------------------------------------------------------------
# Independent Allowlist Audit Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bad_html", "expected_code", "raw_secret"),
    [
        ("<p>Hello world SECRET_PROSE</p>", "disallowed_text_node", "SECRET_PROSE"),
        ("<p>Order Total: $10.00 SECRET_TAIL</p>", "disallowed_text_node", "SECRET_TAIL"),
        ('<div title="SECRET_TITLE">[TEXT]</div>', "disallowed_attribute", "SECRET_TITLE"),
        ('<div aria-label="SECRET_ARIA">[TEXT]</div>', "disallowed_attribute", "SECRET_ARIA"),
        ('<img alt="SECRET_ALT"/>', "disallowed_attribute", "SECRET_ALT"),
        ('<div data-asin="B000SYN001">[TEXT]</div>', "disallowed_attribute", "B000SYN001"),
        ('<div style="color:red">[TEXT]</div>', "disallowed_attribute", "color:red"),
        ('<div onclick="steal(SECRET_JS)">[TEXT]</div>', "disallowed_attribute", "SECRET_JS"),
        ('<div id="item_B08N5WRWNW">[TEXT]</div>', "disallowed_selector_token", "B08N5WRWNW"),
        ('<div class="deadbeef01">[TEXT]</div>', "disallowed_selector_token", "deadbeef01"),
        ('<a href="/shop/SECRET_PATH">[TEXT]</a>', "disallowed_href", "SECRET_PATH"),
        ('<a href="/dp/B000SYN001?q=SECRET_Q">[TEXT]</a>', "disallowed_href", "SECRET_Q"),
        ("<script>alert('SECRET_JS')</script>", "disallowed_tag", "SECRET_JS"),
        ('<meta charset="utf-8"/>', "disallowed_tag", "utf-8"),
        ("<svg><title>SECRET_SVG</title></svg>", "disallowed_tag", "SECRET_SVG"),
        ("<!-- SECRET_COMMENT -->", "disallowed_comment", "SECRET_COMMENT"),
        ('<input type="hidden" value="SECRET_HIDDEN_VAL"/>', "disallowed_tag", "SECRET_HIDDEN_VAL"),
        ("<p>114-3941689-8772232</p>", "disallowed_text_node", "114-3941689-8772232"),
    ],
)
def test_independent_audit_enforces_allowlist_invariant_without_echoing_content(
    bad_html: str,
    expected_code: str,
    raw_secret: str,
) -> None:
    findings = audit_sanitized_html(bad_html)
    codes = {f.code for f in findings}
    assert expected_code in codes
    for finding in findings:
        assert raw_secret not in finding.message
        assert raw_secret.lower() not in finding.message.lower()


def test_audit_enforces_context_synthetic_ids_and_redact_term_belt_and_braces(tmp_path: Path) -> None:
    ctx = SanitizationContext()
    ctx.map_order_id("114-3941689-8772232")
    ctx.map_asin("B08N5WRWNW")
    ctx.map_last4("8912")

    # Unregistered synthetic-looking order ID, ASIN, and last4 rejected when context is provided
    assert any(
        f.code == "disallowed_text_node"
        for f in audit_sanitized_html("<p>111-0000099-0000099</p>", context=ctx)
    )
    assert any(
        f.code == "disallowed_href"
        for f in audit_sanitized_html('<a href="/dp/B000SYN099">[TEXT]</a>', context=ctx)
    )
    assert any(
        f.code == "disallowed_text_node"
        for f in audit_sanitized_html("<p>Visa ending in 9999</p>", context=ctx)
    )

    # Belt-and-braces --redact-term fails closed if term survives in an allowlisted class or UI label!
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    src = in_dir / "page.html"
    src.write_text('<div class="custombox">Order Total</div>', encoding="utf-8")

    with pytest.raises(SanitizationAuditError) as exc_info:
        sanitize_files(
            [src],
            out_dir=out_dir,
            options=SanitizeOptions(extra_redact_terms=("custombox",)),
        )
    assert any(f.code == "forbidden_term_survived" for f in exc_info.value.findings)
    assert not out_dir.exists()  # Fail-closed: zero files written!


# ---------------------------------------------------------------------------
# Path Safety, Encoding, Library Independence, & Subprocess CLI Tests
# ---------------------------------------------------------------------------


def test_non_in_place_git_repo_and_symlink_safety(tmp_path: Path) -> None:
    in_dir = tmp_path / "pages"
    in_dir.mkdir()
    src = in_dir / "order.html"
    src.write_text("<p>Order Total: $10.00</p>", encoding="utf-8")

    # Same directory refused
    with pytest.raises(UnsafeOutputPathError, match="same directory"):
        sanitize_files([src], out_dir=in_dir)

    # Symlink destination pointing to tracked file in a git repo refused
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    tracked = repo / "tracked.html"
    tracked.write_text("ORIGINAL", encoding="utf-8")

    out_sym = tmp_path / "out_sym"
    out_sym.mkdir()
    (out_sym / "page-001.html").symlink_to(tracked)
    with pytest.raises(UnsafeOutputPathError, match="symlink"):
        sanitize_files([src], out_dir=out_sym)
    assert tracked.read_text(encoding="utf-8") == "ORIGINAL"

    # Standard .git dir AND worktree .git file refused unless allow_repo_output=True
    wt = tmp_path / "worktree"
    wt.mkdir()
    (wt / ".git").write_text("gitdir: /tmp/somewhere\n", encoding="utf-8")
    assert is_path_inside_git_repo(repo / "sub") is True
    assert is_path_inside_git_repo(wt / "sub") is True
    assert is_path_inside_git_repo(tmp_path / "outside") is False

    with pytest.raises(UnsafeOutputPathError, match="git repository"):
        sanitize_files([src], out_dir=wt / "sub")
    assert not (wt / "sub").exists()

    res = sanitize_files([src], out_dir=wt / "sub", allow_repo_output=True)
    assert res.files[0].output_path.name == "page-001.html"


def test_encodings_utf16_cp1252_and_nul_fail_closed(tmp_path: Path) -> None:
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    in_dir.mkdir()

    f_utf16 = in_dir / "utf16.html"
    f_utf16.write_bytes(
        "<p>Order 114-3941689-8772232</p><p>\u00a318.75</p><p>Private Morgan</p>".encode("utf-16")
    )
    f_cp1252 = in_dir / "cp1252.html"
    f_cp1252.write_bytes(
        "<p>Order Total: \u00a318.75</p><p>\u201cPrivate Note\u201d</p>".encode("cp1252")
    )

    res = sanitize_files([f_utf16, f_cp1252], out_dir=out_dir)
    out1 = res.files[0].output_path.read_text(encoding="utf-8")
    out2 = res.files[1].output_path.read_text(encoding="utf-8")
    assert "Order 111-0000001-0000001" in out1
    assert "£18.75" in out1
    assert "Private Morgan" not in out1
    assert "Order Total: £18.75" in out2
    assert "Private Note" not in out2

    f_bin = in_dir / "corrupt.html"
    f_bin.write_bytes(b"\x00\x01\x02not html\x00")
    with pytest.raises(SanitizationError, match="NUL|decode"):
        sanitize_files([f_bin], out_dir=tmp_path / "out_bin")


def test_sanitizer_library_is_independent_of_cyclopts() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; import amazon_orders.sanitize.sanitizer; assert 'cyclopts' not in sys.modules",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_cli_subprocess_end_to_end_redact_term_and_redacted_errors(tmp_path: Path) -> None:
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "clean"
    in_dir.mkdir()

    f_order = in_dir / "Amazon.com - Order 114-3941689-8772232.html"
    f_invoice = in_dir / "morgan@private.example.html"
    f_txns = in_dir / "txns.html"
    f_order.write_text(SYNTHETIC_ORDER_DETAILS_HTML, encoding="utf-8")
    f_invoice.write_text(SYNTHETIC_PRINTABLE_INVOICE_HTML, encoding="utf-8")
    f_txns.write_text(SYNTHETIC_TRANSACTIONS_HTML, encoding="utf-8")

    cli_bin = Path(sys.executable).parent / "amazon-orders-sanitize"
    cmd = (
        [str(cli_bin)]
        if cli_bin.exists()
        else [sys.executable, "-m", "amazon_orders.sanitize.cli"]
    )

    proc = subprocess.run(
        [*cmd, "--out", str(out_dir), str(f_order), str(f_invoice), str(f_txns)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr == ""

    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert payload["files_processed"] == 3
    assert payload["order_ids_mapped"] == 2
    assert payload["asins_mapped"] == 2
    assert payload["last4_mapped"] == 2
    assert [Path(p).name for p in payload["outputs"]] == [
        "page-001.html",
        "page-002.html",
        "page-003.html",
    ]
    for canary in CANARY_SECRETS:
        assert canary.lower() not in proc.stdout.lower()

    # --redact-term fails nonzero with NO stdout success JSON when term survives in a class token
    out_fail = tmp_path / "out_fail"
    f_cls = in_dir / "secret_owner_file.html"
    f_cls.write_text('<div class="ownerbox">Order Total</div>', encoding="utf-8")
    proc_rt = subprocess.run(
        [*cmd, "--out", str(out_fail), "--redact-term", "ownerbox", str(f_cls)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_rt.returncode != 0
    assert proc_rt.stdout == ""
    assert "audit error [forbidden_term_survived]" in proc_rt.stderr
    assert "ownerbox" not in proc_rt.stderr
    assert "secret_owner_file" not in proc_rt.stderr
    assert not out_fail.exists()

    # Refuses writing inside the real git repository without --allow-repo-output
    repo_root = Path(__file__).resolve().parents[1]
    bad_repo_out = repo_root / ".tmp_forbidden_sanitize_out"
    proc_repo = subprocess.run(
        [*cmd, "--out", str(bad_repo_out), str(f_order)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_repo.returncode != 0
    assert proc_repo.stdout == ""
    assert "git repository" in proc_repo.stderr.lower()
    assert not bad_repo_out.exists()

    # Missing file diagnostic never echoes raw input path
    proc_missing = subprocess.run(
        [*cmd, "--out", str(tmp_path / "m_out"), str(in_dir / "secret@private.example.html")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_missing.returncode != 0
    assert "input#1" in proc_missing.stderr
    assert "secret@private.example" not in proc_missing.stderr


def test_keep_only_round1_selector_custom_tag_smooth_and_lexical_fixes() -> None:
    # 1. Selector token tightening: TitleCase/PascalCase, long pure hex, alternating camelCase, >20-char segment
    for bad in (
        "Morgan",
        "Canary",
        "MorganCanary",
        "abcdefabcdefabcdefabcdefabcdefab",
        "deadbeefcafe",
        "hJkLmNoPq",
        "thisunknownsegmentiswaytoolong",
        "a-box-Morgan",
    ):
        assert not is_safe_selector_token(bad), f"Expected rejected selector token: {bad!r}"

    html_sel = '<div id="MorganCanary" class="a-box Morgan Canary abcdefabcdefabcdefabcdefabcdefab">Order Total</div>'
    doc_sel = sanitize_html(html_sel)
    assert "Morgan" not in doc_sel.html
    assert "Canary" not in doc_sel.html
    assert "abcdefabcdef" not in doc_sel.html
    assert 'id="san-id"' in doc_sel.html
    assert 'class="a-box san-cls"' in doc_sel.html

    # 2. Custom tag names checked against safe selector policy; <link-card>, <svg-icon>, and spaced DOCTYPE pass audit
    html_tags = (
        "<!DOCTYPE HTML >\n"
        "<html><body>"
        "<d01-1234567-7654321>Secret</d01-1234567-7654321>"
        "<b08n5wrwnw>Secret</b08n5wrwnw>"
        "<link-card>Order Total</link-card>"
        "<svg-icon>Subtotal</svg-icon>"
        "</body></html>"
    )
    doc_tags = sanitize_html(html_tags)
    assert "d01-1234567-7654321" not in doc_tags.html
    assert "b08n5wrwnw" not in doc_tags.html
    assert "<link-card>Order Total</link-card>" in doc_tags.html
    assert "<svg-icon>Subtotal</svg-icon>" in doc_tags.html
    assert audit_sanitized_html(doc_tags.html) == ()
    assert audit_sanitized_html("<!DOCTYPE HTML ><p>Total</p>") == ()

    # 3. Adjacent text nodes merged via soup.smooth() after removing comments/scripts
    doc_smooth = sanitize_html(
        "<p>Alice<!-- hidden -->Smith</p><p>Bob<script>alert(1)</script>Jones</p>"
    )
    assert "<p>[TEXT]</p><p>[TEXT]</p>" in doc_smooth.html
    assert "[TEXT][TEXT]" not in doc_smooth.html

    # 4. Control whitespace characters normalized in whitespace-only text nodes
    doc_ws = sanitize_html("<div>\x1c\u2028</div><p>Total</p>")
    assert "\x1c" not in doc_ws.html
    assert "\u2028" not in doc_ws.html


def test_keep_only_round1_batch_reservation_duplicate_attrs_and_ruby_redact_term(
    tmp_path: Path,
) -> None:
    # 1. Batch & single-doc raw synthetic-shaped ID reservation prevents audit collisions
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "clean"
    in_dir.mkdir()
    f1 = in_dir / "first.html"
    f2 = in_dir / "second.html"
    f1.write_text(
        '<p>114-1234567-9876543</p><a href="/dp/B08N5WRWNW">Item</a>',
        encoding="utf-8",
    )
    f2.write_text(
        '<p>111-0000001-0000001</p><a href="/dp/B000SYN001">Item</a>',
        encoding="utf-8",
    )

    ctx = SanitizationContext()
    res = sanitize_files([f1, f2], out_dir=out_dir, context=ctx)
    out1 = res.files[0].output_path.read_text(encoding="utf-8")
    out2 = res.files[1].output_path.read_text(encoding="utf-8")
    assert "111-0000001-0000001" not in out1
    assert "111-0000001-0000001" not in out2
    assert "B000SYN001" not in out1
    assert "B000SYN001" not in out2
    assert audit_sanitized_html(out1, context=ctx) == ()
    assert audit_sanitized_html(out2, context=ctx) == ()

    # Single-doc collision also resolved cleanly
    single = sanitize_html(
        '<p>114-1234567-9876543</p><p>111-0000001-0000001</p><a href="/dp/B08N5WRWNW">A</a><a href="/dp/B000SYN001">B</a>'
    )
    assert "111-0000001-0000001" not in single.html
    assert "B000SYN001" not in single.html

    # 2. Duplicate attributes caught by independent HTMLParser pass before BS4 merges dicts
    dup_id_findings = audit_sanitized_html('<div id="CANARY_999" id="a-box">[TEXT]</div>')
    assert any(f.code == "duplicate_attribute" for f in dup_id_findings)
    assert all("CANARY_999" not in f.message for f in dup_id_findings)

    dup_href_findings = audit_sanitized_html(
        '<a href="/dp/B000SYN001" href="https://evil.example/leak">[TEXT]</a>'
    )
    assert any(f.code == "duplicate_attribute" for f in dup_href_findings)
    assert all("evil.example" not in f.message for f in dup_href_findings)

    # 3. --redact-term checks ALL decoded NavigableStrings including <ruby><rt>
    out_ruby = tmp_path / "out_ruby"
    f_ruby = in_dir / "ruby.html"
    f_ruby.write_text("<ruby>Order<rt>Shipping &amp; Handling</rt></ruby>", encoding="utf-8")
    with pytest.raises(SanitizationAuditError) as exc_info:
        sanitize_files(
            [f_ruby],
            out_dir=out_ruby,
            options=SanitizeOptions(extra_redact_terms=("Shipping & Handling",)),
        )
    assert any(f.code == "forbidden_term_survived" for f in exc_info.value.findings)
    assert not out_ruby.exists()


def test_keep_only_round1_currency_date_financial_labels_and_turkish_case() -> None:
    html = """<!DOCTYPE html>
    <html><body>
      <!-- Invalid calendar dates -> [TEXT] -->
      <p id="d1">2026-02-29</p>
      <p id="d2">April 31, 2026</p>
      <p id="d3">02/30/2025</p>
      <p id="d4">Feb 30</p>
      <!-- Valid calendar dates -> kept -->
      <p id="d5">2024-02-29</p>
      <p id="d6">March 3, 2026</p>
      <p id="d7">Feb 29</p>
      <p id="d8">15 March 2026</p>
      <!-- Invalid currency amounts -> [TEXT] -->
      <p id="c1">$123,456,789.00</p>
      <p id="c2">¥12,345,678</p>
      <p id="c3">$1,234,56</p>
      <p id="c4">USD 999,999,999,99</p>
      <!-- Valid currency amounts -> kept -->
      <p id="c5">$1,234,567.89</p>
      <p id="c6">€1.234,56</p>
      <p id="c7">¥1,234,567</p>
      <p id="c8">($12.50)</p>
      <!-- Financial prefix labels -> kept; mixed prose -> [TEXT] -->
      <p id="f1">Rewards Points: -$3.00</p>
      <p id="f2">Gift Certificate/Card: -$5.00</p>
      <p id="f3">Coupon: -$1.20</p>
      <p id="f4">Coupon: -$1.20 Morgan</p>
      <!-- Turkish dotted I casefold does not raise KeyError -->
      <p id="t1">V\u0130SA **** 1234</p>
    </body></html>
    """
    doc = sanitize_html(html)
    soup = BeautifulSoup(doc.html, "html.parser")

    for pid in ("d1", "d2", "d3", "d4", "c1", "c2", "c3", "c4", "f4", "t1"):
        assert soup.find("p", id=pid).get_text(strip=True) == TEXT_PLACEHOLDER

    assert soup.find("p", id="d5").get_text(strip=True) == "2024-02-29"
    assert soup.find("p", id="d6").get_text(strip=True) == "March 3, 2026"
    assert soup.find("p", id="d7").get_text(strip=True) == "Feb 29"
    assert soup.find("p", id="d8").get_text(strip=True) == "15 March 2026"
    assert soup.find("p", id="c5").get_text(strip=True) == "$1,234,567.89"
    assert soup.find("p", id="c6").get_text(strip=True) == "€1.234,56"
    assert soup.find("p", id="c7").get_text(strip=True) == "¥1,234,567"
    assert soup.find("p", id="c8").get_text(strip=True) == "($12.50)"
    assert soup.find("p", id="f1").get_text(strip=True) == "Rewards Points: -$3.00"
    assert soup.find("p", id="f2").get_text(strip=True) == "Gift Certificate/Card: -$5.00"
    assert soup.find("p", id="f3").get_text(strip=True) == "Coupon: -$1.20"


def test_keep_only_round1_encodings_and_cli_redacted_arg_errors(tmp_path: Path) -> None:
    in_dir = tmp_path / "raw"
    in_dir.mkdir()

    # 1. Truncated UTF-16 BOM never leaks raw bytes in exception message
    f_trunc = in_dir / "trunc.html"
    f_trunc.write_bytes(b"\xff\xfeZ")
    with pytest.raises(SanitizationError) as exc_info:
        sanitize_files([f_trunc], out_dir=tmp_path / "out_trunc")
    assert "0x5a" not in str(exc_info.value).lower()
    assert "'Z'" not in str(exc_info.value)

    # 2. BOM-less UTF-32-LE and UTF-32-BE decode cleanly and scrub private data
    f_u32le = in_dir / "u32le.html"
    f_u32be = in_dir / "u32be.html"
    f_u32le.write_bytes("<p>Order Total: $9.99</p><p>Private Morgan</p>".encode("utf-32-le"))
    f_u32be.write_bytes("<p>Subtotal: $4.50</p><p>Private Canary</p>".encode("utf-32-be"))
    res_u32 = sanitize_files([f_u32le, f_u32be], out_dir=tmp_path / "out_u32")
    u32_out1 = res_u32.files[0].output_path.read_text(encoding="utf-8")
    u32_out2 = res_u32.files[1].output_path.read_text(encoding="utf-8")
    assert "Order Total: $9.99" in u32_out1
    assert "Private Morgan" not in u32_out1
    assert "Subtotal: $4.50" in u32_out2
    assert "Private Canary" not in u32_out2

    # 3. CLI rejects hyphen-leading filename without echoing filename in stderr; '--' works cleanly
    cli_bin = Path(sys.executable).parent / "amazon-orders-sanitize"
    cmd = (
        [str(cli_bin)]
        if cli_bin.exists()
        else [sys.executable, "-m", "amazon_orders.sanitize.cli"]
    )
    f_hyphen = in_dir / "-MorganCanary.html"
    f_hyphen.write_text("<p>Order Total: $12.34</p><p>Secret Morgan</p>", encoding="utf-8")

    proc_bad = subprocess.run(
        [*cmd, "--out", str(tmp_path / "out_bad_arg"), "-MorganCanary.html"],
        cwd=in_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad.returncode == 2
    assert proc_bad.stdout == ""
    assert "MorganCanary" not in proc_bad.stderr
    assert "--" in proc_bad.stderr

    out_dash = tmp_path / "out_dash"
    proc_ok = subprocess.run(
        [*cmd, "--out", str(out_dash), "--", "-MorganCanary.html"],
        cwd=in_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, proc_ok.stderr
    payload = json.loads(proc_ok.stdout)
    assert [Path(p).name for p in payload["outputs"]] == ["page-001.html"]
    assert "MorganCanary" not in proc_ok.stdout
    assert "Secret Morgan" not in (out_dash / "page-001.html").read_text(encoding="utf-8")


def test_keep_only_round2_entity_reservation_deep_nesting_doctype_and_closing_tags(
    tmp_path: Path,
) -> None:
    # 1. HTML-entity-encoded and percent-encoded synthetic-shaped IDs are reserved (single-doc & batch)
    doc_ent_asin = sanitize_html("<p>B012345678</p><p>B000SYN00&#49;.</p>")
    assert doc_ent_asin.html == "<p>B000SYN002</p><p>[TEXT]</p>\n"

    doc_ent_oid = sanitize_html("<p>111-1234567-7654321</p><p>111&#45;0000001&#45;0000001</p>")
    assert "111-0000001-0000001" not in doc_ent_oid.html
    assert "111-0000002-0000002" in doc_ent_oid.html
    assert "111-0000003-0000003" in doc_ent_oid.html

    doc_pct_asin = sanitize_html(
        '<a href="/dp/B012345678">Order</a><a href="/dp/B000SYN%30%30%31">Order</a>'
    )
    assert "B000SYN001" not in doc_pct_asin.html
    assert "/dp/B000SYN002" in doc_pct_asin.html
    assert "/dp/B000SYN003" in doc_pct_asin.html

    in_dir = tmp_path / "raw_r2"
    out_dir = tmp_path / "out_r2"
    in_dir.mkdir()
    bf1 = in_dir / "a.html"
    bf2 = in_dir / "b.html"
    bf1.write_text("<p>B012345678</p>", encoding="utf-8")
    bf2.write_text("<p>B000SYN00&#49;.</p>", encoding="utf-8")
    bres = sanitize_files([bf1, bf2], out_dir=out_dir)
    assert bres.files[0].output_path.read_text(encoding="utf-8") == "<p>B000SYN002</p>\n"
    assert bres.files[1].output_path.read_text(encoding="utf-8") == "<p>[TEXT]</p>\n"

    # 2. Raw card last-4 digits are reserved so no real last-4 is handed out to another card
    doc_l4 = sanitize_html("<p>Visa ending in 1111</p><p>Mastercard ending in 4242</p>")
    assert "1111" not in doc_l4.html
    assert "4242" not in doc_l4.html
    assert "Visa ending in 5100" in doc_l4.html
    assert "Mastercard ending in 3782" in doc_l4.html

    # 3. Multi-space DOCTYPE normalizes and passes both sanitizer and direct independent audit
    doc_dt = sanitize_html("<!DOCTYPE  html ><p>Total</p>")
    assert doc_dt.html == "<!DOCTYPE html>\n<p>Total</p>\n"
    assert audit_sanitized_html("<!DOCTYPE  html ><p>Total</p>") == ()

    # 4. Deeply nested HTML (depth 1500) succeeds iteratively without RecursionError
    deep_html = "<div>" * 1500 + "Morgan<!-- hidden -->Canary" + "</div>" * 1500
    doc_deep = sanitize_html(deep_html)
    assert "Morgan" not in doc_deep.html
    assert "Canary" not in doc_deep.html
    assert "[TEXT][TEXT]" not in doc_deep.html
    assert ">[TEXT]<" in doc_deep.html

    # 5. Unmatched disallowed closing tags caught by independent audit; non-standard non-hyphenated tags stripped
    endtag_findings = audit_sanitized_html("</b08n5wrwnw>")
    assert any(f.code == "disallowed_tag" for f in endtag_findings)

    doc_custom = sanitize_html(
        "<MorganCanary>Secret</MorganCanary><amazon-next-card>Order Total</amazon-next-card>"
    )
    assert "morgancanary" not in doc_custom.html.lower()
    assert "<amazon-next-card>Order Total</amazon-next-card>" in doc_custom.html


def test_keep_only_round3_merged_text_reservation_and_last4_exhaustion(tmp_path: Path) -> None:
    # 1. Identifiers reconstructed after comment removal & text merging are reserved before allocation
    doc_card = sanitize_html("<p>**1111</p><p>**42<!---->42</p>")
    assert "1111" not in doc_card.html
    assert "4242" not in doc_card.html
    assert "Card ending in 5100" in doc_card.html
    assert "Card ending in 3782" in doc_card.html

    doc_asin = sanitize_html("<p>B012345678</p><p>B000SYN00<!---->1</p>")
    assert "B000SYN001" not in doc_asin.html
    assert "B000SYN002" in doc_asin.html
    assert "B000SYN003" in doc_asin.html

    # Batch cross-file comment-split reservation works too
    in_dir = tmp_path / "raw_r3"
    out_dir = tmp_path / "out_r3"
    in_dir.mkdir()
    f1 = in_dir / "one.html"
    f2 = in_dir / "two.html"
    f1.write_text("<p>Mastercard ending in 1111</p><p>B012345678</p>", encoding="utf-8")
    f2.write_text("<p>Visa ending in 4<!---->242</p><p>B000SYN00<!---->1</p>", encoding="utf-8")
    res = sanitize_files([f1, f2], out_dir=out_dir)
    o1 = res.files[0].output_path.read_text(encoding="utf-8")
    o2 = res.files[1].output_path.read_text(encoding="utf-8")
    assert "4242" not in o1 and "4242" not in o2
    assert "B000SYN001" not in o1 and "B000SYN001" not in o2

    # 2. Exhausted synthetic last-4 space fails closed instead of reusing a reserved code
    ctx = SanitizationContext()
    ctx.reserve_raw_identifiers(" ".join(f"{n:04d}" for n in range(1, 10000)))
    with pytest.raises(SanitizationError, match="distinct synthetic card last-4"):
        ctx.map_last4("1111")


@pytest.mark.parametrize("text", ["Jan 09, 2026", "January 09, 2026", "Jan 09", "Date: Jan 09, 2026", "Charged"])
def test_leading_zero_dates_and_charged_status_are_kept(text: str) -> None:
    doc = sanitize_html(f"<html><body><p>{text}</p></body></html>")
    assert BeautifulSoup(doc.html, "html.parser").p.get_text() == text


@pytest.mark.parametrize(
    "text", ["Jan 00, 2026", "Jan 009, 2026", "Feb 030, 2026", "Jan 09, 2026 Morgan", "Charged to Morgan"]
)
def test_near_miss_dates_and_charged_prose_are_still_redacted(text: str) -> None:
    doc = sanitize_html(f"<html><body><p>{text}</p></body></html>")
    assert BeautifulSoup(doc.html, "html.parser").p.get_text() == TEXT_PLACEHOLDER
