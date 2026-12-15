"""Offline tests for the Amazon HTML sanitizer library and CLI."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

from bs4 import BeautifulSoup
import pytest

from amazon_orders.sanitize import (
    AuditFinding,
    SanitizationAuditError,
    SanitizationContext,
    SanitizeOptions,
    UnsafeOutputPathError,
    audit_sanitized_html,
    is_path_inside_git_repo,
    sanitize_files,
    sanitize_html,
)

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
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUllfSldUIn0.c2lnbmF0dXJlMTIzNDU2",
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
  <img width="1" height="1" src="https://fls-na.amazon.com/pixel?id=CANARY_PIXEL">

  <header id="navbar">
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
  </form>

  <main id="orderDetails" class="a-box-group" data-order-id="114-3941689-8772232"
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

    <div class="a-box od-shipping-address-container" data-component="shippingAddress">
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

    <div class="a-box" data-component="paymentMethod">
      <h5>Payment Method</h5>
      <div class="pmts-instrument">Visa ending in 8912</div>
      <div class="pmts-instrument-alt">Mastercard **** 3456</div>
      <div class="pmts-raw-leak">Card: 4111-1111-1111-8912 (4111111111118912)</div>
      <div class="gift-claim">Claim Code: AQ23-4B5C6D-7E8F</div>
    </div>

    <div class="a-box od-subtotals" data-component="orderSummary">
      <h5>Order Summary</h5>
      <table class="summary-table">
        <tr><td>Item(s) Subtotal:</td><td>$45.99</td></tr>
        <tr><td>Promotional Credit:</td><td>-$5.00</td></tr>
        <tr><td>Subscribe &amp; Save:</td><td>($2.00)</td></tr>
        <tr><td>Estimated tax to be collected:</td><td>$3.28</td></tr>
        <tr><td>Grand Total:</td><td>$44.27</td></tr>
        <tr><td>Refund Issued:</td><td>+$12.50</td></tr>
      </table>
    </div>

    <section class="shipment" data-component="shipment">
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
           title="Private Medical Device Monitor XL">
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
  <table id="invoice-root" width="90%">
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
      <tr><th>Date</th><th>Method</th><th>Order</th><th>Amount</th></tr>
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
# Core Library & Cross-File Determinism Tests
# ---------------------------------------------------------------------------


def test_cross_file_deterministic_sanitization_and_full_canary_redaction(tmp_path: Path) -> None:
    in_dir = tmp_path / "raw_inputs"
    out_dir_1 = tmp_path / "sanitized_1"
    out_dir_2 = tmp_path / "sanitized_2"
    in_dir.mkdir()

    f_order = in_dir / "order-details.html"
    f_invoice = in_dir / "printable-invoice.html"
    f_txns = in_dir / "related-transactions.html"
    f_order.write_text(SYNTHETIC_ORDER_DETAILS_HTML, encoding="utf-8")
    f_invoice.write_text(SYNTHETIC_PRINTABLE_INVOICE_HTML, encoding="utf-8")
    f_txns.write_text(SYNTHETIC_TRANSACTIONS_HTML, encoding="utf-8")

    # Record hashes of inputs to guarantee zero in-place mutation
    input_hashes = {
        p: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in (f_order, f_invoice, f_txns)
    }

    result_1 = sanitize_files([f_order, f_invoice, f_txns], out_dir=out_dir_1)
    result_2 = sanitize_files([f_order, f_invoice, f_txns], out_dir=out_dir_2)

    assert len(result_1.files) == 3
    assert result_1.order_ids_mapped == 2
    assert result_1.asins_mapped == 2
    assert result_1.titles_mapped == 2
    assert result_1.last4_mapped == 2
    assert result_1.tracking_numbers_mapped == 2
    assert result_1.sellers_mapped == 1

    # Inputs untouched
    for p, digest in input_hashes.items():
        assert hashlib.sha256(p.read_bytes()).hexdigest() == digest

    # Byte-for-byte determinism across repeated invocations
    for item1, item2 in zip(result_1.files, result_2.files, strict=True):
        assert item1.output_path.read_bytes() == item2.output_path.read_bytes()

    out_order = (out_dir_1 / "order-details.html").read_text(encoding="utf-8")
    out_invoice = (out_dir_1 / "printable-invoice.html").read_text(encoding="utf-8")
    out_txns = (out_dir_1 / "related-transactions.html").read_text(encoding="utf-8")

    # Zero privacy canaries remain in ANY output file
    for label, content in (
        ("order-details", out_order),
        ("printable-invoice", out_invoice),
        ("related-transactions", out_txns),
    ):
        for canary in CANARY_SECRETS:
            assert canary.lower() not in content.lower(), (
                f"Canary leaked into {label}: {canary!r}"
            )
        # Standalone audit also passes with zero findings
        assert audit_sanitized_html(content) == ()

    # Cross-file synthetic ID consistency
    for content in (out_order, out_invoice, out_txns):
        assert "111-0000001-0000001" in content
    assert "D01-0000001-0000001" in out_order
    assert "D01-0000001-0000001" in out_txns

    # Cross-file synthetic product titles and ASINs
    assert "Sample Item 1" in out_order
    assert "Sample Item 2" in out_order
    assert "1 of: <i>Sample Item 1</i>" in out_invoice
    assert "2 of: <i>Sample Item 2</i>" in out_invoice
    assert "Sample Seller 1" in out_order
    assert "Sample Seller 1" in out_invoice

    # Cross-file synthetic masked last-4 hints & preserved card networks / amounts
    assert "Visa ending in 4242" in out_order
    assert "Mastercard **** 5100" in out_order
    assert "Visa | Last digits: 4242" in out_invoice
    assert "Visa **** 4242" in out_txns
    assert "Mastercard ending in 5100" in out_txns
    assert "Gift Card" in out_txns

    # Signed and currency amount formatting preserved
    for amount in ("$45.99", "-$5.00", "($2.00)", "$3.28", "$44.27", "+$12.50", "$29.99", "$16.00"):
        assert amount in out_order
    assert "-$44.27" in out_txns
    assert "+$12.50" in out_txns
    assert "-$5.00" in out_txns

    # Tracking numbers deterministically mapped
    assert "TRACKSYN0001" in out_order
    assert "TRACKSYN0002" in out_order

    # Structural DOM tags, classes, ids, tables, and sanitized product URLs preserved for #7
    soup = BeautifulSoup(out_order, "html.parser")
    main = soup.find("main", id="orderDetails")
    assert main is not None
    assert "a-box-group" in (main.get("class") or [])
    assert main.get("data-order-id") == "111-0000001-0000001"
    assert not main.has_attr("data-a-state")
    assert not main.has_attr("data-csa-c-id")
    assert not main.has_attr("data-csrf-token")
    assert not main.has_attr("style")

    # Action link text preserved ("Buy it again", "View or Print invoice"), not clobbered as title
    hrefs = {a.get("href"): a.get_text(" ", strip=True) for a in soup.find_all("a")}
    assert hrefs.get("/dp/B000SYN001") in {"Sample Item 1", "Buy it again"}
    dp_links = [a for a in soup.find_all("a") if a.get("href") == "/dp/B000SYN001"]
    assert {a.get_text(" ", strip=True) for a in dp_links} == {"Sample Item 1", "Buy it again"}
    assert any(
        a.get("href") == "/gp/product/B000SYN002" and a.get_text(" ", strip=True) == "Sample Item 2"
        for a in soup.find_all("a")
    )
    assert any(
        a.get("href") == "/gp/css/summary/print.html"
        and a.get_text(" ", strip=True) == "View or Print invoice"
        for a in soup.find_all("a")
    )

    # All stripped elements are completely gone
    for forbidden_tag in ("script", "style", "iframe", "link", "noscript"):
        assert soup.find(forbidden_tag) is None
    assert soup.find("input", attrs={"type": "hidden"}) is None

    # Product item containers keep data-asin with synthetic ASINs
    items = soup.find_all("div", class_="yohtmlc-item")
    assert [el.get("data-asin") for el in items] == ["B000SYN001", "B000SYN002"]

    # Verify exact address placeholders in their semantic containers (no "Sample Sample City" mangling!)
    addr_ul = soup.find("ul", class_="displayAddressUL")
    assert addr_ul is not None
    assert addr_ul.find("li", class_="displayAddressFullName").get_text(strip=True) == "Sample Customer"
    assert addr_ul.find("li", class_="displayAddressAddressLine1").get_text(strip=True) == "100 Sample St"
    assert addr_ul.find("li", class_="displayAddressAddressLine2").get_text(strip=True) == "Unit 1"
    assert (
        addr_ul.find("li", class_="displayAddressCityStateOrRegionPostalCode").get_text(strip=True)
        == "Sample City, ST 00000"
    )
    assert addr_ul.find("li", class_="displayAddressPhoneNumber").get_text(strip=True) == "[REDACTED_PHONE]"
    assert "Sample Sample City" not in out_order
    assert "Sample Sample City" not in out_invoice

    # Summary table intact with exact monetary rows in semantic <td> cells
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

    # Printable invoice table intact
    inv_soup = BeautifulSoup(out_invoice, "html.parser")
    assert inv_soup.find("table", id="invoice-root") is not None
    assert len(inv_soup.find_all("tr", class_="invoice-item-row")) == 2


def test_reverse_file_order_still_unifies_titles_between_invoice_and_order_details() -> None:
    ctx = SanitizationContext()
    inv_doc = sanitize_html(SYNTHETIC_PRINTABLE_INVOICE_HTML, context=ctx)
    ord_doc = sanitize_html(SYNTHETIC_ORDER_DETAILS_HTML, context=ctx)

    assert "1 of: <i>Sample Item 1</i>" in inv_doc.html
    assert "Sample Item 1" in ord_doc.html
    assert "2 of: <i>Sample Item 2</i>" in inv_doc.html
    assert "Sample Item 2" in ord_doc.html
    assert ctx.titles_mapped == 2


def test_masked_last4_does_not_collide_when_real_card_ends_in_4242() -> None:
    html = """<!DOCTYPE html>
    <html><body>
      <div>Visa ending in 8912 — -$16.50</div>
      <div>Mastercard **** 4242 — -$22.10</div>
      <div>Visa **** 8912 — +$16.50</div>
      <div>Amex ending with 4242 — -$5.00</div>
      <div>Discover Last digits: 9012 — €12,34</div>
      <div>Prime Visa •••• 8912 — £10.00</div>
    </body></html>
    """
    ctx = SanitizationContext()
    doc = sanitize_html(html, context=ctx)

    # 8912 -> 4242, real 4242 -> 5100 (distinct, never collides!), 9012 -> 3782
    assert "Visa ending in 4242 — -$16.50" in doc.html
    assert "Mastercard **** 5100 — -$22.10" in doc.html
    assert "Visa **** 4242 — +$16.50" in doc.html
    assert "Amex ending with 5100 — -$5.00" in doc.html
    assert "Discover Last digits: 3782 — €12,34" in doc.html
    assert "Prime Visa •••• 4242 — £10.00" in doc.html
    assert "8912" not in doc.html
    assert "9012" not in doc.html
    assert ctx.last4_mapped == 3


def test_keep_titles_and_extra_redact_terms() -> None:
    html = """<!DOCTYPE html>
    <html><body>
      <div class="yohtmlc-item" data-asin="B08N5WRWNW">
        <a href="/dp/B08N5WRWNW?ref=abc">Archival Folder Pack</a>
      </div>
      <p>Custom note for SpecialUniqueOwnerName at SecretHamlet</p>
    </body></html>
    """
    doc = sanitize_html(
        html,
        options=SanitizeOptions(
            scrub_titles=False,
            extra_redact_terms=("SpecialUniqueOwnerName", "SecretHamlet"),
        ),
    )
    assert "Archival Folder Pack" in doc.html
    assert "/dp/B000SYN001" in doc.html
    assert "B08N5WRWNW" not in doc.html
    assert "SpecialUniqueOwnerName" not in doc.html
    assert "SecretHamlet" not in doc.html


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


# ---------------------------------------------------------------------------
# Fail-Closed Audit Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bad_html", "expected_code", "raw_secret"),
    [
        ("<script>alert('SECRET_JS_999')</script>", "residual_script_tag", "SECRET_JS_999"),
        ('<a href="javascript:steal(SECRET_JS)">x</a>', "residual_script_tag", "SECRET_JS"),
        ('<div onclick="leak(SECRET_EVT)">x</div>', "residual_script_tag", "SECRET_EVT"),
        ('<iframe src="https://evil.example/SECRET_IFR"></iframe>', "residual_active_tag", "SECRET_IFR"),
        ('<input type="hidden" value="SECRET_HID">', "residual_active_tag", "SECRET_HID"),
        ("<!-- SECRET_COMMENT_VAL -->", "residual_html_comment", "SECRET_COMMENT_VAL"),
        ("<p>Email: secret.person@private.example</p>", "residual_email", "secret.person@private.example"),
        ("<p>Card: 4111-1111-1111-4242</p>", "residual_pan", "4111-1111-1111-4242"),
        ("<p>Card: 4111111111114242</p>", "residual_pan", "4111111111114242"),
        ("<p>Order 114-3941689-8772232</p>", "unpseudonymized_order_id", "114-3941689-8772232"),
        ("<p>session-token=CANARY_SESS_5555</p>", "residual_session_or_csrf_marker", "CANARY_SESS_5555"),
        ("<p>anti-csrftoken-a2z: CANARY_CSRF_8888</p>", "residual_session_or_csrf_marker", "CANARY_CSRF_8888"),
        ("<p>Cookie: sid=CANARY_COOKIE_777</p>", "residual_session_or_csrf_marker", "CANARY_COOKIE_777"),
        (
            "<p>eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUlkifQ.c2lnbmF0dXJlMTIzNDU2</p>",
            "residual_session_or_csrf_marker",
            "eyJhbGciOiJIUzI1NiJ9",
        ),
        ('<div data-a-state="CANARY_STATE">x</div>', "residual_session_or_csrf_marker", "CANARY_STATE"),
        ("<p>Claim: AQ23-4B5C6D-7E8F</p>", "residual_claim_code", "AQ23-4B5C6D-7E8F"),
        ("<p>Track: TBA123456789012</p>", "residual_tracking_number", "TBA123456789012"),
        ('<a href="/dp/B000SYN001?tok=SECRET_Q">x</a>', "residual_query_string", "SECRET_Q"),
    ],
)
def test_audit_detects_residual_secrets_without_echoing_them(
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


def test_audit_flags_synthetic_format_order_id_not_registered_in_context() -> None:
    ctx = SanitizationContext()
    ctx.map_order_id("114-3941689-8772232")  # registers 111-0000001-0000001
    findings = audit_sanitized_html("<p>Order 111-0000099-0000099</p>", context=ctx)
    assert any(f.code == "unpseudonymized_order_id" for f in findings)
    for finding in findings:
        assert "111-0000099-0000099" not in finding.message


def test_sanitize_files_is_fail_closed_and_writes_zero_outputs_on_audit_failure(
    tmp_path: Path,
) -> None:
    in_dir = tmp_path / "inputs"
    out_dir = tmp_path / "outputs"
    in_dir.mkdir()

    # Include sensitive tokens in filename too, to verify even filenames aren't echoed raw
    f1 = in_dir / "clean.html"
    f2 = in_dir / "order-114-3941689-8772232-morgan@private.example.html"
    f1.write_text("<html><body><p>Order 114-3941689-8772232</p></body></html>", encoding="utf-8")
    f2.write_text("<html><body><p>Order 114-3941689-8772232</p></body></html>", encoding="utf-8")

    fake_finding = AuditFinding(
        code="residual_email",
        message="Residual email address detected near line 1 [REDACTED]",
        line=1,
        filename="input#2",
    )

    with patch(
        "amazon_orders.sanitize.sanitizer.audit_sanitized_html",
        side_effect=[(), (fake_finding,)],
    ):
        with pytest.raises(SanitizationAuditError) as exc_info:
            sanitize_files([f1, f2], out_dir=out_dir)

    # Zero output files created (fail-closed!)
    assert not out_dir.exists()
    assert len(exc_info.value.findings) == 1
    assert exc_info.value.findings[0].filename == "input#2"
    assert "morgan@private.example" not in str(exc_info.value.findings[0])
    assert "114-3941689-8772232" not in str(exc_info.value.findings[0])


# ---------------------------------------------------------------------------
# Non-In-Place & Git-Repository Path Safety Tests
# ---------------------------------------------------------------------------


def test_refuses_in_place_and_same_directory_output(tmp_path: Path) -> None:
    in_dir = tmp_path / "pages"
    in_dir.mkdir()
    src = in_dir / "order.html"
    src.write_text("<html><body><p>Order 114-3941689-8772232</p></body></html>", encoding="utf-8")

    with pytest.raises(UnsafeOutputPathError, match="same directory"):
        sanitize_files([src], out_dir=in_dir)


def test_refuses_symlink_overwrite_of_input_file(tmp_path: Path) -> None:
    in_dir = tmp_path / "pages"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    out_dir.mkdir()
    src = in_dir / "order.html"
    src.write_text("<html><body><p>Order 114-3941689-8772232</p></body></html>", encoding="utf-8")
    (out_dir / "order.html").symlink_to(src)

    with pytest.raises(UnsafeOutputPathError, match="symlink|in place"):
        sanitize_files([src], out_dir=out_dir)


def test_refuses_output_inside_git_repo_and_worktree_unless_allowed(tmp_path: Path) -> None:
    # Case 1: standard .git directory
    repo_dir = tmp_path / "fake_repo"
    (repo_dir / ".git").mkdir(parents=True)
    nested_out = repo_dir / "sanitized"

    # Case 2: git worktree where .git is a regular file
    wt_dir = tmp_path / "fake_worktree"
    wt_dir.mkdir()
    (wt_dir / ".git").write_text("gitdir: /tmp/somewhere\n", encoding="utf-8")
    wt_out = wt_dir / "sub" / "sanitized"

    in_dir = tmp_path / "external_inputs"
    in_dir.mkdir()
    src = in_dir / "order.html"
    src.write_text("<html><body><p>Order 114-3941689-8772232</p></body></html>", encoding="utf-8")

    assert is_path_inside_git_repo(nested_out) is True
    assert is_path_inside_git_repo(wt_out) is True
    assert is_path_inside_git_repo(tmp_path / "outside") is False

    with pytest.raises(UnsafeOutputPathError, match="git repository"):
        sanitize_files([src], out_dir=nested_out)
    assert not nested_out.exists()

    with pytest.raises(UnsafeOutputPathError, match="git repository"):
        sanitize_files([src], out_dir=wt_out)
    assert not wt_out.exists()

    # Explicit override succeeds
    result = sanitize_files([src], out_dir=wt_out, allow_repo_output=True)
    assert len(result.files) == 1
    assert result.files[0].output_path.exists()


def test_disambiguates_colliding_input_basenames(tmp_path: Path) -> None:
    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    out_dir = tmp_path / "out"
    dir_a.mkdir()
    dir_b.mkdir()

    f_a = dir_a / "order.html"
    f_b = dir_b / "order.html"
    f_a.write_text("<html><body>Order 114-3941689-8772232</body></html>", encoding="utf-8")
    f_b.write_text("<html><body>Order 114-3941689-8772232</body></html>", encoding="utf-8")

    res = sanitize_files([f_a, f_b], out_dir=out_dir)
    names = [item.output_path.name for item in res.files]
    assert names == ["order.html", "order-2.html"]


# ---------------------------------------------------------------------------
# Subprocess CLI Execution Tests
# ---------------------------------------------------------------------------


def test_cli_subprocess_end_to_end_and_error_handling(tmp_path: Path) -> None:
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "clean"
    in_dir.mkdir()

    f_order = in_dir / "order.html"
    f_invoice = in_dir / "invoice.html"
    f_txns = in_dir / "txns.html"
    f_order.write_text(SYNTHETIC_ORDER_DETAILS_HTML, encoding="utf-8")
    f_invoice.write_text(SYNTHETIC_PRINTABLE_INVOICE_HTML, encoding="utf-8")
    f_txns.write_text(SYNTHETIC_TRANSACTIONS_HTML, encoding="utf-8")

    # Test installed console script next to sys.executable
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
    assert payload["titles_mapped"] == 2
    assert payload["last4_mapped"] == 2
    assert len(payload["outputs"]) == 3

    # Verify zero privacy canaries in CLI stdout or outputs
    for canary in CANARY_SECRETS:
        assert canary.lower() not in proc.stdout.lower()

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
    assert "git repository" in proc_repo.stderr.lower()
    assert not bad_repo_out.exists()

    # Refuses writing into the same directory as inputs
    proc_inplace = subprocess.run(
        [*cmd, "--out", str(in_dir), str(f_order)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_inplace.returncode != 0
    assert "same directory" in proc_inplace.stderr.lower()

    # Refuses invocation with zero input files
    proc_empty = subprocess.run(
        [*cmd, "--out", str(tmp_path / "empty_out")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_empty.returncode != 0
    assert "at least one input" in proc_empty.stderr.lower()

    # Supports --keep-titles and --redact-term
    custom_out = tmp_path / "custom_out"
    custom_in = in_dir / "custom.html"
    custom_in.write_text(
        '<html><body><a href="/dp/B08N5WRWNW">Kept Item Title</a><p>OwnerSecretPhrase</p></body></html>',
        encoding="utf-8",
    )
    proc_custom = subprocess.run(
        [
            *cmd,
            "--out",
            str(custom_out),
            "--keep-titles",
            "--redact-term",
            "OwnerSecretPhrase",
            str(custom_in),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_custom.returncode == 0, proc_custom.stderr
    custom_html = (custom_out / "custom.html").read_text(encoding="utf-8")
    assert "Kept Item Title" in custom_html
    assert "/dp/B000SYN001" in custom_html
    assert "OwnerSecretPhrase" not in custom_html


def test_grocery_and_returns_html_and_cp1252_decoding(tmp_path: Path) -> None:
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    in_dir.mkdir()

    # Purely synthetic grocery + returns markup with Windows-1252 smart quotes / pound sign
    grocery_html = (
        "<!DOCTYPE html>\n"
        "<html><body>\n"
        '  <div id="uf-order-details" data-order-id="113-5555555-6666666">\n'
        '    <div class="uf-item-title">Fresh Organic Produce Basket \u201cLarge\u201d</div>\n'
        '    <span class="uf-price">\u00a318.75</span>\n'
        '    <div class="delivery-instructions">Call 555-234-5678 at gate 4411</div>\n'
        '    <a href="/spr/returns/status?orderId=113-5555555-6666666&tok=SECRET_RET">View return/refund status</a>\n'
        "  </div>\n"
        "</body></html>\n"
    )
    src = in_dir / "grocery-return.html"
    src.write_bytes(grocery_html.encode("cp1252"))

    res = sanitize_files([src], out_dir=out_dir)
    out = res.files[0].output_path.read_text(encoding="utf-8")

    assert "111-0000001-0000001" in out
    assert "113-5555555-6666666" not in out
    assert "Sample Item 1" in out
    assert "Fresh Organic Produce Basket" not in out
    assert "£18.75" in out
    assert "555-234-5678" not in out
    assert "gate 4411" not in out
    assert "SECRET_RET" not in out
    assert 'href="/spr/returns/status"' in out
    assert "View return/refund status" in out
    assert audit_sanitized_html(out) == ()


def test_cli_fail_closed_audit_exits_nonzero_with_redacted_stderr(tmp_path: Path) -> None:
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    in_dir.mkdir()

    # Input filename contains planted secret to verify CLI stderr never echoes it
    src = in_dir / "order-114-3941689-8772232-secret@private.example.html"
    src.write_text("<html><body><p>Order 114-3941689-8772232</p></body></html>", encoding="utf-8")

    runner = "\n".join(
        [
            "from unittest.mock import patch",
            "import sys",
            "from amazon_orders.sanitize import AuditFinding",
            "from amazon_orders.sanitize.cli import app",
            "finding = AuditFinding(",
            "    code='residual_email',",
            "    message='Residual email address detected near line 1 [REDACTED]',",
            "    line=1,",
            "    filename='input#1',",
            ")",
            "with patch('amazon_orders.sanitize.sanitizer.audit_sanitized_html', return_value=(finding,)):",
            "    app(['--out', sys.argv[1], sys.argv[2]])",
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-c", runner, str(out_dir), str(src)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "audit error [residual_email]" in proc.stderr
    assert "input#1" in proc.stderr
    assert proc.stderr.count("line 1") == 1
    assert "secret@private.example" not in proc.stderr
    assert "114-3941689-8772232" not in proc.stderr
    assert not out_dir.exists()


# ---------------------------------------------------------------------------
# Round 1 Hardening Regression Tests (Privacy, Fidelity, Audit, Path Safety)
# ---------------------------------------------------------------------------


def test_output_filenames_sanitize_raw_order_ids_and_emails(tmp_path: Path) -> None:
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    in_dir.mkdir()

    f1 = in_dir / "Amazon.com - Order 114-3941689-8772232.html"
    f2 = in_dir / "morgan.canary@private.example.html"
    f1.write_text("<html><body><p>Order 114-3941689-8772232</p></body></html>", encoding="utf-8")
    f2.write_text("<html><body><p>Order 114-3941689-8772232</p></body></html>", encoding="utf-8")

    res = sanitize_files([f1, f2], out_dir=out_dir)
    out_names = [item.output_path.name for item in res.files]

    assert out_names[0] == "Amazon.com - Order 111-0000001-0000001.html"
    assert "114-3941689-8772232" not in out_names[0]
    assert "morgan.canary@private.example" not in out_names[1]
    assert out_names[1] == "page-002.html"


def test_batch_filename_collisions_and_symlink_escape_to_git_repo(tmp_path: Path) -> None:
    d_a = tmp_path / "a"
    d_b = tmp_path / "b"
    d_c = tmp_path / "c"
    out_dir = tmp_path / "out"
    for d in (d_a, d_b, d_c):
        d.mkdir()

    f_a = d_a / "order.html"
    f_b = d_b / "order.html"
    f_c = d_c / "order-2.html"
    f_a.write_text("<html><body>Order 114-1111111-1111111</body></html>", encoding="utf-8")
    f_b.write_text("<html><body>Order 114-2222222-2222222</body></html>", encoding="utf-8")
    f_c.write_text("<html><body>Order 114-3333333-3333333</body></html>", encoding="utf-8")

    res = sanitize_files([f_a, f_b, f_c], out_dir=out_dir)
    assert [item.output_path.name for item in res.files] == [
        "order.html",
        "order-2.html",
        "order-2-2.html",
    ]
    assert "111-0000001-0000001" in (out_dir / "order.html").read_text(encoding="utf-8")
    assert "111-0000002-0000002" in (out_dir / "order-2.html").read_text(encoding="utf-8")
    assert "111-0000003-0000003" in (out_dir / "order-2-2.html").read_text(encoding="utf-8")

    # Symlink at destination pointing into a git repository must be refused
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    tracked = repo / "tracked.html"
    tracked.write_text("ORIGINAL_TRACKED", encoding="utf-8")

    out_symlink = tmp_path / "out_sym"
    out_symlink.mkdir()
    (out_symlink / "order.html").symlink_to(tracked)
    with pytest.raises(UnsafeOutputPathError, match="symlink"):
        sanitize_files([f_a], out_dir=out_symlink)
    assert tracked.read_text(encoding="utf-8") == "ORIGINAL_TRACKED"


def test_preserves_signed_amounts_dates_promotions_and_hard_drive_titles() -> None:
    html = """<!DOCTYPE html>
    <html><body>
      <p>Visa -1234.56 USD</p>
      <p>Mastercard - 2026-03-05</p>
      <p>Refund to Gift Card - 1234.99 USD</p>
      <p>Gift Card -1250.00</p>
      <p>Promotion ending in 2026</p>
      <p>Visa **** 8912 2026-12-05 12:45 -$15.99</p>
      <p>Seagate 2 TB Portable External Hard Drive</p>
      <p>Get it by 10 PM. Place your order</p>
      <p>Tracking ID provided by carrier</p>
    </body></html>
    """
    doc = sanitize_html(html, options=SanitizeOptions(scrub_titles=False))
    assert "Visa -1234.56 USD" in doc.html
    assert "Mastercard - 2026-03-05" in doc.html
    assert "Refund to Gift Card - 1234.99 USD" in doc.html
    assert "Gift Card -1250.00" in doc.html
    assert "Promotion ending in 2026" in doc.html
    assert "Visa **** 4242 2026-12-05 12:45 -$15.99" in doc.html
    assert "Seagate 2 TB Portable External Hard Drive" in doc.html
    assert "Get it by 10 PM. Place your order" in doc.html
    assert "Tracking ID provided by carrier" in doc.html


def test_preserves_shipment_status_prices_and_nested_link_metadata() -> None:
    html = """<!DOCTYPE html>
    <html><body>
      <div class="shipment">
        <span>Ship to</span>
        <span>Morgan Canary</span>
        <span class="status">Delivered</span>
        <span class="total">-$19.99</span>
      </div>
      <div class="item-title-row">
        <span>Row Label</span>
        <span class="price">$5.00</span>
        <span>Qty: 2</span>
      </div>
      <div class="shipping-address-and-speed">Standard Shipping $5.99</div>
      <a href="/dp/B012345678">
        <span class="title">Thermal Wool Socks</span>
        <span class="quantity">Qty: 3</span>
        <span class="price">$14.99</span>
      </a>
      <div>Sold by: Demo Private Store | Qty: 2 | $19.99</div>
      <div>2 of: Thermal Wool Socks - $14.99</div>
    </body></html>
    """
    doc = sanitize_html(html)
    soup = BeautifulSoup(doc.html, "html.parser")

    assert soup.find("span", class_="status").get_text(strip=True) == "Delivered"
    assert soup.find("span", class_="total").get_text(strip=True) == "-$19.99"
    assert "Morgan Canary" not in doc.html

    row = soup.find("div", class_="item-title-row")
    assert "$5.00" in row.get_text(" ")
    assert "Qty: 2" in row.get_text(" ")
    assert "Standard Shipping $5.99" in doc.html

    link = soup.find("a", href="/dp/B000SYN001")
    assert link is not None
    assert link.find("span", class_="title").get_text(strip=True) == "Sample Item 1"
    assert link.find("span", class_="quantity").get_text(strip=True) == "Qty: 3"
    assert link.find("span", class_="price").get_text(strip=True) == "$14.99"
    assert "Thermal Wool Socks" not in doc.html

    assert "Sold by: Sample Seller 1 | Qty: 2 | $19.99" in doc.html
    assert "2 of: Sample Item 1 - $14.99" in doc.html


def test_cross_node_split_values_and_flexible_redact_terms() -> None:
    html = """<!DOCTYPE html>
    <html><body>
      <div class="p1">Visa ending in <span>8912</span></div>
      <div class="p2"><span>Visa</span><span>****</span><span>8912</span></div>
      <div class="p3"><span>Phone:</span><span>5558675309</span></div>
      <div class="p4">Morgan\xa0Canary</div>
      <div class="p5">Morgan\n   Canary</div>
      <div class="p6">Morgan <b>Canary</b></div>
      <a href="/shop/morgancanary?x=1">Store</a>
      <p>PAN nbsp: 4111\xa01111\xa01111\xa08912 and en-dash: 4111\u20131111\u20131111\u20138912</p>
    </body></html>
    """
    doc = sanitize_html(
        html,
        options=SanitizeOptions(extra_redact_terms=("Morgan Canary",)),
    )
    assert "8912" not in doc.html
    assert "4242" in doc.html
    assert "5558675309" not in doc.html
    assert "[REDACTED_PHONE]" in doc.html
    assert "morgan" not in doc.html.lower()
    assert "canary" not in doc.html.lower()
    assert "4111" not in doc.html
    assert audit_sanitized_html(doc.html, extra_forbidden=("Morgan Canary",)) == ()

    # Verify audit catches split redact terms and nbsp/en-dash PANs directly
    assert any(
        f.code == "residual_forbidden_term"
        for f in audit_sanitized_html("<p>Morgan <b>Canary</b></p>", extra_forbidden=("Morgan Canary",))
    )
    assert any(
        f.code == "residual_pan"
        for f in audit_sanitized_html("<p>4111\xa01111\xa01111\xa08912</p>")
    )
    assert any(
        f.code == "residual_pan"
        for f in audit_sanitized_html("<p>4111\u20131111\u20131111\u20138912</p>")
    )


def test_two_pass_propagation_aria_label_and_popover_scrubbing(tmp_path: Path) -> None:
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    in_dir.mkdir()

    # File 1 has unlabeled popover + return heading BEFORE File 2 defines the address/product!
    f1 = in_dir / "returns.html"
    f2 = in_dir / "order.html"
    f1.write_text(
        """<!DOCTYPE html><html><body>
          <h2>Return Private Medical Device Monitor XL</h2>
          <div class="a-popover-preload"><span class="a-text-bold">Morgan Canary</span></div>
        </body></html>""",
        encoding="utf-8",
    )
    f2.write_text(
        """<!DOCTYPE html><html><body>
          <ul class="displayAddressUL">
            <li class="displayAddressFullName">Morgan Canary</li>
          </ul>
          <a href="/dp/B08N5WRWNW" aria-label="Private Medical Device Monitor XL">Private Medical Device Monitor XL</a>
          <div>Sold by: <a href="/gp/aag/main?seller=A123">Private Apothecary Co</a></div>
          <div>Sold by: <span>Secondary Local Seller</span></div>
        </body></html>""",
        encoding="utf-8",
    )

    sanitize_files([f1, f2], out_dir=out_dir)
    out1 = (out_dir / "returns.html").read_text(encoding="utf-8")
    out2 = (out_dir / "order.html").read_text(encoding="utf-8")

    assert "Private Medical Device Monitor XL" not in out1
    assert "Return Sample Item 1" in out1
    assert "Morgan Canary" not in out1
    assert "Sample Customer" in out1
    assert 'aria-label="Sample Item 1"' in out2
    assert "Private Apothecary Co" not in out2
    assert "Secondary Local Seller" not in out2
    assert "Sample Seller 1" in out2
    assert "Sample Seller 2" in out2


def test_card_network_img_alt_preserved_and_non_ascii_names_scrubbed() -> None:
    html = """<!DOCTYPE html>
    <html><body>
      <img alt="Visa" src="https://m.media-amazon.com/images/issuer-images/visa._CB1_.png">
      <span>ending in 8912</span>
      <img alt="Product Photo Secret" src="https://m.media-amazon.com/images/I/secret.jpg">
      <p>Hello, Jos\u00e9 Garc\u00eda</p>
      <p>San Jos\u00e9, CA 95112</p>
    </body></html>
    """
    doc = sanitize_html(html)
    soup = BeautifulSoup(doc.html, "html.parser")
    imgs = soup.find_all("img")
    assert imgs[0].get("alt") == "Visa"
    assert imgs[0].get("data-card-network") == "visa"
    assert not imgs[0].has_attr("src")
    assert imgs[1].get("alt") == "Sample Image"
    assert "Jos\u00e9" not in doc.html
    assert "Garc\u00eda" not in doc.html
    assert "95112" not in doc.html
    assert "Hello, Sample Customer" in doc.html
    assert "Sample City, ST 00000" in doc.html


def test_alternate_titles_action_links_isbn10_and_javascript_book_title() -> None:
    ctx = SanitizationContext()
    d_order = sanitize_html(
        '<html><body><a href="/dp/B012345678">Add to Cart</a><a href="/dp/B012345678">Socks</a>'
        '<a href="/dp/B087654321">Add to Cart</a><a href="/dp/B087654321">Boots</a></body></html>',
        context=ctx,
    )
    d_return = sanitize_html(
        '<html><body><a href="/dp/B012345678">Socks XL</a></body></html>',
        context=ctx,
    )
    d_invoice = sanitize_html(
        "<html><body><table><tr><td>2 of: <i>Socks XL</i></td></tr></table></body></html>",
        context=ctx,
    )
    assert "Sample Item 1" in d_order.html
    assert "Sample Item 2" in d_order.html
    assert "Sample Item 1" in d_return.html
    assert "2 of: <i>Sample Item 1</i>" in d_invoice.html

    # ISBN-10 in /dp/ link AND in body text, plus benign "JavaScript: The Good Parts" with --keep-titles
    isbn_doc = sanitize_html(
        '<html><body><a href="/dp/0316769487">JavaScript: The Good Parts</a>'
        "<p>ISBN-10: 0316769487 and ref 0316769487</p></body></html>",
        options=SanitizeOptions(scrub_titles=False),
    )
    assert "JavaScript: The Good Parts" in isbn_doc.html
    assert "0316769487" not in isbn_doc.html
    assert "/dp/B000SYN001" in isbn_doc.html


def test_utf16_decoding_charset_normalization_and_high_order_counters(tmp_path: Path) -> None:
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    in_dir.mkdir()

    # UTF-16 BOM input with sensitive data must be decoded and fully scrubbed
    utf16_html = (
        '<!DOCTYPE html><html><head><meta charset="windows-1252"></head>'
        "<body><p>Order 114-3941689-8772232, P01-5555555-6666666, "
        "email user@private.example, card 4111-1111-1111-8912, \u00a318.75</p></body></html>"
    )
    f_utf16 = in_dir / "utf16.html"
    f_utf16.write_bytes(utf16_html.encode("utf-16"))

    res = sanitize_files([f_utf16], out_dir=out_dir)
    raw_bytes = res.files[0].output_path.read_bytes()
    reparsed = BeautifulSoup(raw_bytes, "html.parser")
    assert reparsed.find("meta", attrs={"charset": "utf-8"}) is not None
    assert "£18.75" in reparsed.get_text()
    assert "111-0000001-0000001" in reparsed.get_text()
    assert "P01-0000001-0000001" in reparsed.get_text()
    assert "user@private.example" not in reparsed.get_text()
    assert "4111" not in reparsed.get_text()

    # Binary/NUL garbage fails closed
    f_bin = in_dir / "corrupt.html"
    f_bin.write_bytes(b"\x00\x01\x02\x00not valid html\x00")
    with pytest.raises(Exception, match="NUL|decode"):
        sanitize_files([f_bin], out_dir=tmp_path / "out_bin")

    # 10,000th order ID counter boundary
    ctx = SanitizationContext()
    ctx._prefix_order_counters["111"] = 9999
    doc_10k = sanitize_html("<p>Order 114-9999999-1234567</p>", context=ctx)
    assert "111-0010000-0010000" in doc_10k.html
    assert audit_sanitized_html(doc_10k.html, context=ctx) == ()


def test_active_payload_vectors_and_non_strict_batch_findings(tmp_path: Path) -> None:
    # SVG/Math/Meta-refresh/Base/entity-encoded javascript:
    tricky = """<!DOCTYPE html>
    <html><head>
      <base href="https://evil.example/">
      <meta http-equiv="refresh" content="0;url=https://evil.example/?s=CANARY">
      <meta http-equiv="Content-Type" content="text/html; charset=windows-1252">
    </head><body>
      <a href="&#106;avascript:alert('CANARY_ENT')">Click</a>
      <a href="order-details?orderID=114-3941689-8772232">Relative</a>
      <svg><use xlink:href="https://evil.example/#CANARY_SVG"></use></svg>
      <form formaction="https://evil.example/CANARY_FORM"><button>Go</button></form>
    </body></html>
    """
    doc = sanitize_html(tricky)
    assert "CANARY" not in doc.html
    assert "javascript:" not in doc.html.lower()
    assert 'href="order-details"' in doc.html
    assert '<meta charset="utf-8"/>' in doc.html

    # strict_audit=False returns findings on BatchSanitizationResult instead of discarding them
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    src = in_dir / "page.html"
    src.write_text("<html><body><p>Order 114-3941689-8772232</p></body></html>", encoding="utf-8")
    fake_finding = AuditFinding(
        code="residual_email",
        message="Residual email address detected near line 1 [REDACTED]",
        line=1,
        filename="input#1",
    )
    with patch("amazon_orders.sanitize.sanitizer.audit_sanitized_html", return_value=(fake_finding,)):
        res = sanitize_files(
            [src],
            out_dir=out_dir,
            options=SanitizeOptions(strict_audit=False),
        )
    assert res.findings == (fake_finding,)

    # Missing file diagnostic never echoes raw input path
    with pytest.raises(FileNotFoundError) as exc_info:
        sanitize_files(
            [tmp_path / "secret-114-3941689-8772232-user@private.example.html"],
            out_dir=tmp_path / "out2",
        )
    assert "input#1" in str(exc_info.value)
    assert "114-3941689-8772232" not in str(exc_info.value)
    assert "user@private.example" not in str(exc_info.value)


# ---------------------------------------------------------------------------
# Round 2 Hardening Regression Tests
# ---------------------------------------------------------------------------


def test_single_node_labeled_phone_account_and_claim_code_redaction() -> None:
    html = """<!DOCTYPE html>
    <html><body>
      <p>Phone: 5558675309</p>
      <p>Account Number: 1234567890</p>
      <p>Claim Code: ABCD12345678</p>
    </body></html>
    """
    doc = sanitize_html(html)
    assert "Phone: [REDACTED_PHONE]" in doc.html
    assert "Account Number: [REDACTED_ACCOUNT_NUMBER]" in doc.html
    assert "Claim Code: [REDACTED_CLAIM_CODE]" in doc.html
    for secret in ("5558675309", "1234567890", "ABCD12345678"):
        assert secret not in doc.html


def test_grouped_pan_adjacent_to_dates_and_order_ids_is_scrubbed_and_audited() -> None:
    html = """<!DOCTYPE html>
    <html><body>
      <p>2026-03-05 4111 1111 1111 1111</p>
      <p>4111 1111 1111 1111 2026-03-05</p>
      <p>114-3941689-8772232 4111 1111 1111 1111</p>
    </body></html>
    """
    doc = sanitize_html(html)
    assert "4111" not in doc.html
    assert "2026-03-05 [REDACTED_CARD_NUMBER]" in doc.html
    assert "[REDACTED_CARD_NUMBER] 2026-03-05" in doc.html
    assert "111-0000001-0000001 [REDACTED_CARD_NUMBER]" in doc.html

    # Audit must also catch PANs adjacent to dates or synthetic order IDs!
    assert any(
        f.code == "residual_pan"
        for f in audit_sanitized_html("<p>2026-03-05 4111 1111 1111 1111</p>")
    )
    assert any(
        f.code == "residual_pan"
        for f in audit_sanitized_html("<p>111-0000001-0000001 4111 1111 1111 1111</p>")
    )


def test_boundary_relaxed_filename_sanitization_for_underscore_and_suffix_stuck_ids(
    tmp_path: Path,
) -> None:
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    in_dir.mkdir()

    f1 = in_dir / "morgan@example.com_order.html"
    f2 = in_dir / "order-114-3941689-8772232copy.html"
    f1.write_text("<p>ok</p>", encoding="utf-8")
    f2.write_text("<p>ok</p>", encoding="utf-8")

    res = sanitize_files([f1, f2], out_dir=out_dir)
    names = [item.output_path.name for item in res.files]
    assert "morgan@example.com" not in names[0]
    assert "@" not in names[0]
    assert "114-3941689-8772232" not in names[1]
    assert "111-0000001-0000001" in names[1]


def test_mid_word_split_identifiers_bdi_tags_and_body_level_spans() -> None:
    html = """<!DOCTYPE html>
    <html><body>
      <span>Phone:</span><span>5558675309</span>
      <p><span>morgan</span>@example.com</p>
      <p><span>jane.doe</span><span>@example.com</span></p>
      <p>Contact: jane.doe<b>@example.com</b></p>
      <p>114-<span>3941689</span>-8772232</p>
      <p>Order # <span>114-3941689-</span><span>8772232</span></p>
      <p>B08N5<b>WRWNW</b></p>
      <p><bdi>Visa</bdi> <bdi>****</bdi><bdi>8912</bdi></p>
    </body></html>
    """
    doc = sanitize_html(html)
    for leaked in (
        "5558675309",
        "morgan",
        "jane.doe",
        "@example.com",
        "3941689",
        "8772232",
        "WRWNW",
        "8912",
    ):
        assert leaked not in doc.html
    assert "111-0000001-0000001" in doc.html
    assert "B000SYN001" in doc.html
    assert "4242" in doc.html

    # Audit directly catches mid-word split identifiers
    assert any(
        f.code == "residual_email"
        for f in audit_sanitized_html("<p><span>morgan</span>@example.com</p>")
    )
    assert any(
        f.code == "unpseudonymized_order_id"
        for f in audit_sanitized_html("<p>114-<span>3941689</span>-8772232</p>")
    )


def test_masked_card_span_not_double_mapped_including_real_4242() -> None:
    ctx1 = SanitizationContext()
    d1 = sanitize_html(
        "<div><p>Visa **** 8912</p><p><span>Visa</span><span>**** 8912</span></p></div>",
        context=ctx1,
    )
    assert ctx1.last4_mapped == 1
    assert d1.html.count("4242") == 2
    assert "5100" not in d1.html

    ctx2 = SanitizationContext()
    d2 = sanitize_html(
        "<div><span>Visa</span><span>**** 4242</span></div>",
        context=ctx2,
    )
    assert ctx2.last4_mapped == 1
    assert "5100" in d2.html
    assert "4242" not in d2.html


def test_account_headers_customer_name_recipient_and_partial_redact_term_propagation(
    tmp_path: Path,
) -> None:
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    in_dir.mkdir()

    # Nested nav-link-accountList greeting + .customer-name with title + Recipient label
    f1 = in_dir / "earlier.html"
    f2 = in_dir / "header.html"
    f1.write_text(
        "<p>Package for Mari left at door</p><p>Notes for Morgan Canary and Elena Rostova</p>",
        encoding="utf-8",
    )
    f2.write_text(
        """<!DOCTYPE html><html><body>
          <div id="nav-link-accountList">
            <span id="nav-link-accountList-nav-line-1">Hello, Mari</span>
            <span class="nav-line-2">Account &amp; Lists</span>
          </div>
          <span class="customer-name" title="Morgan Canary">Morgan Canary</span>
          <p>Recipient: Elena Rostova</p>
        </body></html>""",
        encoding="utf-8",
    )

    sanitize_files(
        [f1, f2],
        out_dir=out_dir,
        options=SanitizeOptions(extra_redact_terms=("Canary",)),
    )
    out1 = (out_dir / "earlier.html").read_text(encoding="utf-8")
    out2 = (out_dir / "header.html").read_text(encoding="utf-8")
    for leaked in ("Mari", "Morgan", "Canary", "Elena", "Rostova"):
        assert leaked not in out1
        assert leaked not in out2


def test_url_encoded_and_hyphenated_redact_terms_and_encoded_email() -> None:
    html = """<!DOCTYPE html>
    <html><body>
      <a href="/shop/Morgan%20Canary">Store 1</a>
      <a href="/shop/Morgan-Canary">Store 2</a>
      <a href="/shop/morgan%40example.com">Store 3</a>
    </body></html>
    """
    doc = sanitize_html(html, options=SanitizeOptions(extra_redact_terms=("Morgan Canary",)))
    assert "morgan" not in doc.html.lower()
    assert "canary" not in doc.html.lower()
    assert "example.com" not in doc.html.lower()
    assert audit_sanitized_html(doc.html, extra_forbidden=("Morgan Canary",)) == ()

    # Audit catches encoded email and encoded redact term in URL attribute
    assert any(
        f.code == "residual_email"
        for f in audit_sanitized_html('<a href="/shop/morgan%40example.com">x</a>')
    )
    assert any(
        f.code == "residual_forbidden_term"
        for f in audit_sanitized_html(
            '<a href="/shop/Morgan%20Canary">x</a>',
            extra_forbidden=("Morgan Canary",),
        )
    )


def test_nested_price_inside_title_gift_message_with_dollar_image_only_link_and_wrapped_seller() -> None:
    html = """<!DOCTYPE html>
    <html><body>
      <a href="/dp/B012345678">
        <span>Private Socks <span class="price">$19.99</span></span>
      </a>
      <div class="gift-message">Happy birthday Morgan! Enjoy the $25 credit.</div>
      <a href="/dp/B08N5WRWNW" title="Private Image Item" aria-label="Private Image Item">
        <img alt="Private Image Item">
      </a>
      <div><span>Sold by:</span><span>Private Wrapped Shop</span></div>
    </body></html>
    """
    doc = sanitize_html(html)
    assert "Private Socks" not in doc.html
    assert "Sample Item 1" in doc.html
    assert "$19.99" in doc.html
    assert "Happy birthday Morgan" not in doc.html
    assert "[REDACTED_GIFT_MESSAGE]" in doc.html
    assert "Private Image Item" not in doc.html
    assert 'title="Sample Item 2"' in doc.html
    assert 'aria-label="Sample Item 2"' in doc.html
    assert "Private Wrapped Shop" not in doc.html
    assert "Sample Seller 1" in doc.html


def test_invoice_first_alternate_title_reconciliation_and_keep_titles_brand_safety(
    tmp_path: Path,
) -> None:
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    in_dir.mkdir()

    # Invoice BEFORE order AND return that establishes "Socks XL" alias for B012345678
    f_inv = in_dir / "invoice.html"
    f_ord = in_dir / "order.html"
    f_ret = in_dir / "return.html"
    f_inv.write_text("<p>1 of: Socks XL</p>", encoding="utf-8")
    f_ord.write_text('<a href="/dp/B012345678">Socks</a>', encoding="utf-8")
    f_ret.write_text('<a href="/dp/B012345678">Socks XL</a>', encoding="utf-8")

    res = sanitize_files([f_inv, f_ord, f_ret], out_dir=out_dir)
    assert res.titles_mapped == 1
    assert "1 of: Sample Item 1" in (out_dir / "invoice.html").read_text(encoding="utf-8")
    assert ">Sample Item 1<" in (out_dir / "order.html").read_text(encoding="utf-8")
    assert ">Sample Item 1<" in (out_dir / "return.html").read_text(encoding="utf-8")

    # --keep-titles: single-word customer name "Jordan" does not corrupt kept product title
    doc = sanitize_html(
        """<!DOCTYPE html><html><body>
          <div id="nav-link-accountList"><span id="nav-link-accountList-nav-line-1">Hello, Jordan</span></div>
          <a href="/dp/B012345678">Nike Air Jordan 1 Mid</a>
          <p>Package for Jordan delivered</p>
        </body></html>""",
        options=SanitizeOptions(scrub_titles=False),
    )
    assert "Nike Air Jordan 1 Mid" in doc.html
    assert "Package for Sample Customer delivered" in doc.html


def test_permission_error_in_cli_does_not_leak_raw_input_path(tmp_path: Path) -> None:
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    src = in_dir / "morgan@example.com_114-3941689-8772232.html"
    src.write_text("<p>ok</p>", encoding="utf-8")

    runner = "\n".join(
        [
            "from pathlib import Path",
            "from unittest.mock import patch",
            "import sys",
            "from amazon_orders.sanitize.cli import app",
            "err = PermissionError(13, 'Permission denied', sys.argv[2])",
            "with patch.object(Path, 'read_bytes', side_effect=err):",
            "    app(['--out', sys.argv[1], sys.argv[2]])",
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-c", runner, str(out_dir), str(src)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "input#1" in proc.stderr
    assert "Permission denied" in proc.stderr
    assert "morgan@example.com" not in proc.stderr
    assert "114-3941689-8772232" not in proc.stderr


# ---------------------------------------------------------------------------
# Round 3 Hardening Regression Tests
# ---------------------------------------------------------------------------


def test_round3_pan_with_expiry_table_labels_mixed_last4_gift_notes_and_underscore_asin(
    tmp_path: Path,
) -> None:
    html = """<!DOCTYPE html>
    <html><body>
      <p>Card: 4111 1111 1111 1111 12-2026</p>
      <table>
        <tr><td>Account Number:</td><td>1234567890</td></tr>
        <tr><td>Phone:</td><td>5558675309</td></tr>
        <tr><td>Claim Code:</td><td>ABCD12345678</td></tr>
      </table>
      <p><span>Visa ending in </span>8912 and Mastercard **** 1234</p>
      <p>Recipient: <span>Elena Rostova</span></p>
      <div id="nav-link-accountList"><span class="customer-name">Morgan Canary</span></div>
      <p>Package for Morgan Canary and Elena Rostova</p>
      <table><tr><td><b>Gift Message:</b><br>Josephine, enjoy the $50, love Mari<br></td></tr></table>
      <h3>Gift message</h3><p>Happy birthday Josephine! Here is $50 love Mari</p>
      <div><span>Gift Message:</span><span>Josephine, here's $20 for coffee</span></div>
      <div><b>Delivery Instructions:</b><br>Gate code 4471, leave by back door, $5 tip</div>
      <p><b>Gift Message:</b> Enjoy the $25 credit, Morgan!</p>
      <div id="item_B08N5WRWNW">Details</div>
    </body></html>
    """
    doc = sanitize_html(html)
    for secret in (
        "4111",
        "1234567890",
        "5558675309",
        "ABCD12345678",
        "8912",
        "1234",
        "Elena Rostova",
        "Morgan Canary",
        "Josephine",
        "Mari",
        "4471",
        "B08N5WRWNW",
    ):
        assert secret not in doc.html, f"Round 3 secret leaked: {secret!r}"

    assert "Card: [REDACTED_CARD_NUMBER]" in doc.html
    assert "[REDACTED_ACCOUNT_NUMBER]" in doc.html
    assert "[REDACTED_PHONE]" in doc.html
    assert "[REDACTED_CLAIM_CODE]" in doc.html
    assert "4242" in doc.html
    assert "5100" in doc.html
    assert "<p>Recipient: <span>Sample Customer</span></p>" in doc.html
    assert '<div id="item_B000SYN001">Details</div>' in doc.html
    assert "[REDACTED_GIFT_MESSAGE]" in doc.html
    assert "[REDACTED_DELIVERY_INSTRUCTIONS]" in doc.html

    # Tracking number in filename (underscore-adjacent)
    in_dir = tmp_path / "raw"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    src = in_dir / "TBA123456789012_ship.html"
    src.write_text("<p>Tracking: TBA123456789012</p>", encoding="utf-8")
    res = sanitize_files([src], out_dir=out_dir)
    assert res.files[0].output_path.name == "TRACKSYN0001_ship.html"
    assert "TBA123456789012" not in res.files[0].output_path.name
