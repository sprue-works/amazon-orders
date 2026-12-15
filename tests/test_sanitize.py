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

    # Summary table intact
    summary_table = soup.find("table", class_="summary-table")
    assert summary_table is not None
    assert len(summary_table.find_all("tr")) == 6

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

    with pytest.raises(UnsafeOutputPathError, match="in place"):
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
    assert "secret@private.example" not in proc.stderr
    assert "114-3941689-8772232" not in proc.stderr
    assert not out_dir.exists()
