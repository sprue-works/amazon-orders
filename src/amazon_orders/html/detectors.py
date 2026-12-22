"""HTML preprocessing, privacy stripping, and Amazon view detection."""

from __future__ import annotations

import re
import warnings

from bs4 import (
    BeautifulSoup,
    CData,
    Comment,
    Declaration,
    MarkupResemblesLocatorWarning,
    ProcessingInstruction,
    Tag,
    XMLParsedAsHTMLWarning,
)

from amazon_orders.sources import KNOWN_PAGE_VIEWS, PageView

from .errors import HtmlParseError

_STRIP_TAGS: frozenset[str] = frozenset(
    {
        "script",
        "style",
        "iframe",
        "frame",
        "frameset",
        "object",
        "embed",
        "applet",
        "base",
        "link",
        "noscript",
        "template",
        "meta",
        "svg",
        "math",
        "canvas",
        "audio",
        "video",
        "source",
        "track",
        "portal",
        "param",
        "xmp",
        "listing",
        "plaintext",
        "noembed",
        "noframes",
        "address",
    }
)

# Normalized hyphenated tokens on id/class/data-testid/data-component marking private PII blocks.
# Underscores are normalized to hyphens before matching, so `gift_message` == `gift-message`.
_PRIVATE_BLOCK_TOKENS: tuple[str, ...] = (
    "shipping-address",
    "shippingaddress",
    "billing-address",
    "billingaddress",
    "delivery-address",
    "deliveryaddress",
    "displayaddress",
    "ship-to-address",
    "shiptoaddress",
    "recipient-address",
    "address-block",
    "gift-message",
    "giftmessage",
    "delivery-instructions",
    "deliveryinstructions",
    "session-token",
    "sessiontoken",
    "session-id",
    "sessionid",
    "csrf-token",
    "auth-token",
    "cookie-consent",
    "cookie-data",
    "tracking-number",
    "tracking-id",
    "customer-phone",
    "phone-number",
    "raw-pan",
    "full-pan",
    "card-full-number",
)

_HIDDEN_CLASS_TOKENS: frozenset[str] = frozenset(
    {
        "a-hidden",
        "aok-hidden",
        "a-popover-preload",
        "visually-hidden",
        "sr-only",
    }
)

_PRIVATE_HEADING_LABELS: frozenset[str] = frozenset(
    {
        "shipping address",
        "billing address",
        "delivery address",
        "gift message",
        "delivery instructions",
        "ship to",
        "shipped to",
    }
)

_HIDDEN_STYLE_RE = re.compile(r"(?:display\s*:\s*none|visibility\s*:\s*hidden)", re.IGNORECASE)
_DIGITAL_ORDER_ID_RE = re.compile(r"\bD\d{2}-\d{7}-\d{7}\b", re.ASCII)
_WS_RE = re.compile(r"\s+")


def _norm_space(text: str) -> str:
    return _WS_RE.sub(" ", text).strip()


def _tag_markers(tag: Tag) -> str:
    parts: list[str] = []
    for attr in ("id", "data-testid", "data-component", "data-view"):
        val = tag.get(attr)
        if isinstance(val, str) and val:
            parts.append(val.lower().replace("_", "-"))
    cls = tag.get("class")
    if isinstance(cls, list):
        parts.extend(str(c).lower().replace("_", "-") for c in cls if c)
    elif isinstance(cls, str) and cls:
        parts.append(cls.lower().replace("_", "-"))
    return " ".join(parts)


def _is_hidden_element(tag: Tag) -> bool:
    if tag.name in {"html", "head", "body", "title"}:
        return False
    if tag.has_attr("hidden"):
        return True
    aria_hidden = str(tag.get("aria-hidden", "")).strip().lower()
    if aria_hidden == "true":
        return True
    style = tag.get("style")
    if isinstance(style, str) and _HIDDEN_STYLE_RE.search(style):
        return True
    cls = tag.get("class")
    if isinstance(cls, list):
        if any(str(c).lower() in _HIDDEN_CLASS_TOKENS for c in cls):
            return True
    elif isinstance(cls, str):
        if any(c.lower() in _HIDDEN_CLASS_TOKENS for c in cls.split()):
            return True
    return False


def _is_only_shown_price(tag: Tag) -> bool:
    """Return True for the price a page displays when its `.a-offscreen` copy is missing or blank.

    Amazon marks the displayed price `aria-hidden`, which hides it from screen readers only.
    """
    price = tag.parent
    if not tag.has_attr("aria-hidden") or price is None or "a-price" not in (price.get("class") or []):
        return False
    return not any(re.search(r"\d", el.get_text()) for el in price.select(".a-offscreen"))


def _direct_private_heading_label(tag: Tag) -> str | None:
    direct = tag.find(["h2", "h3", "h4", "h5", "strong", "b", "dt", "th", "span", "label"], recursive=False)
    if direct is not None:
        return _norm_space(direct.get_text(" ", strip=True)).rstrip(":").lower()
    first_p = tag.find("p", recursive=False)
    if first_p is not None:
        inner = first_p.find(["strong", "b"], recursive=False)
        if inner is not None:
            p_text = _norm_space(first_p.get_text(" ", strip=True)).rstrip(":").lower()
            inner_text = _norm_space(inner.get_text(" ", strip=True)).rstrip(":").lower()
            if p_text == inner_text:
                return inner_text
    return None


def _is_private_container(tag: Tag) -> bool:
    if tag.name in {"html", "body", "main"}:
        return False
    markers = _tag_markers(tag)
    if markers:
        for tok in _PRIVATE_BLOCK_TOKENS:
            if tok in markers:
                return True
    # Strip self-contained section boxes whose direct heading is strictly a private label
    if tag.name in {"div", "section", "aside", "td", "tr"}:
        heading_text = _direct_private_heading_label(tag)
        if heading_text in _PRIVATE_HEADING_LABELS:
            if (
                tag.find(
                    class_=re.compile(r"order-summary|items|shipment|totals|payment|order-header", re.I)
                )
                is None
            ):
                return True
    return False


def _is_private_heading_only_div(tag: Tag) -> bool:
    if tag.name not in {"div", "header"}:
        return False
    txt = _norm_space(tag.get_text(" ", strip=True)).rstrip(":").lower()
    return txt in _PRIVATE_HEADING_LABELS


# Amazon Fresh order page: the only two sections lines and money are read from, by id and content.
FRESH_ITEM_SECTION = ("#item-list-page", ".ufpo-item-list-table")
FRESH_SUMMARY_SECTION = ("#order-summary", "dl.ufpo-order-summary-list")
FRESH_ORDER_SELECTOR = (
    f"#ufpo-od-main-section, {' '.join(FRESH_ITEM_SECTION)}, {' '.join(FRESH_SUMMARY_SECTION)}"
)
# Regions that show other products or messages, even when nested in a section.
FRESH_DECOY_SELECTOR = (
    "#ufpo-repeat-items-widget, [class*='a-alert'], [role='alert'], [role='alertdialog'], [role='dialog'], "
    ".a-carousel, .a-carousel-container, .a-carousel-card"
)


def select_outside_decoys(soup: BeautifulSoup, selector: str) -> list[Tag]:
    """Return matching elements that are not in a region for other products or messages."""
    decoys = {id(el) for el in soup.select(FRESH_DECOY_SELECTOR)}
    return [el for el in soup.select(selector) if not any(id(p) in decoys for p in (el, *el.parents))]


def select_fresh_sections(soup: BeautifulSoup, section: tuple[str, str]) -> list[Tag]:
    """Return the elements that are this Fresh section, leaving out empty shells and decoy regions."""
    selector, content = section
    return [el for el in select_outside_decoys(soup, selector) if el.select_one(content) is not None]


def _show_fresh_sections(soup: BeautifulSoup) -> None:
    """Move Fresh sections out of hidden holders, so the hidden-element rule can stay strict.

    The page ships both sections in a holder that its scripts empty later. Only the sections themselves
    are kept; their hidden siblings, and hidden elements inside them, are still removed.
    """
    # A hidden regular container is about to be removed, so it says nothing about the page.
    if any(
        not any(_is_hidden_element(p) for p in (el, *el.parents))
        for _, selector in _ROOT_VIEW_SELECTORS
        for el in soup.select(selector)
    ):
        return
    # Any weight, even a hidden one, means the item is priced by weight. Keep it as plain cell text, and
    # keep the column itself when it is hidden, because rows are read by position.
    for section_el in select_fresh_sections(soup, FRESH_ITEM_SECTION):
        for cell in section_el.select(".ufpo-item-weight-column:is([role='gridcell'], [role='columnheader'])"):
            cell.string = _norm_space(cell.get_text(" ", strip=True))
            cell.attrs = {"class": ["ufpo-item-weight-column"], "role": cell["role"]}
    if soup.select_one("#ufpo-od-main-section") is None:
        return
    for section in (FRESH_ITEM_SECTION, FRESH_SUMMARY_SECTION):
        for el in select_fresh_sections(soup, section):
            chain = (el, *el.parents)
            if any(p.name in _STRIP_TAGS for p in chain) or not any(_is_hidden_element(p) for p in chain):
                continue
            el.extract()
            el.attrs = {"id": el["id"]}
            (soup.body or soup).append(el)


def strip_private_and_active_nodes(soup: BeautifulSoup) -> BeautifulSoup:
    """Remove scripts, styles, comments, hidden elements, addresses, and gift messages in-place."""
    _show_fresh_sections(soup)
    for node in list(soup.descendants):
        if isinstance(node, (Comment, CData, ProcessingInstruction, Declaration)):
            node.extract()

    for tag in list(soup.find_all(True)):
        if tag.decomposed:
            continue
        if tag.name in _STRIP_TAGS:
            tag.decompose()
            continue
        if tag.name == "input":
            input_type = str(tag.get("type", "")).strip().lower()
            if input_type in {"hidden", "password"}:
                tag.decompose()
                continue
        if _is_only_shown_price(tag):
            del tag["aria-hidden"]
        if _is_hidden_element(tag):
            tag.decompose()
            continue
        if tag.name == "dt":
            dt_label = _norm_space(tag.get_text(" ", strip=True)).rstrip(":").lower()
            if dt_label in _PRIVATE_HEADING_LABELS:
                nxt = tag.find_next_sibling()
                while nxt is not None and nxt.name == "dd":
                    following = nxt.find_next_sibling()
                    nxt.decompose()
                    nxt = following
                tag.decompose()
                continue
        if _is_private_heading_only_div(tag):
            nxt = tag.find_next_sibling()
            if (
                nxt is not None
                and isinstance(nxt, Tag)
                and nxt.name in {"div", "p", "ul", "ol", "section"}
                and nxt.select_one(" ".join(FRESH_ITEM_SECTION)) is None
                and nxt.find(
                    class_=re.compile(r"order-summary|items|shipment|totals|payment|order-header", re.I)
                )
                is None
            ):
                nxt.decompose()
            tag.decompose()
            continue
        if _is_private_container(tag):
            tag.decompose()
            continue

    return soup


def parse_safe_soup(html: str, *, source_label: str | None = None) -> BeautifulSoup:
    """Parse HTML safely into a stripped BeautifulSoup tree, failing closed on empty/non-HTML."""
    if not isinstance(html, str):
        raise HtmlParseError(
            "malformed_html",
            "HTML input must be a string.",
            source_label=source_label,
        ) from None
    if "\x00" in html:
        raise HtmlParseError(
            "malformed_html",
            "HTML input contains NUL bytes.",
            source_label=source_label,
        ) from None
    try:
        html.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise HtmlParseError(
            "malformed_html",
            "HTML input contains unpaired UTF-16 surrogates.",
            source_label=source_label,
        ) from None

    if not html.strip() or "<" not in html:
        raise HtmlParseError(
            "malformed_html",
            "Input does not contain recognizable HTML markup.",
            source_label=source_label,
        ) from None

    try:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)
            warnings.filterwarnings("ignore", category=MarkupResemblesLocatorWarning)
            soup = BeautifulSoup(html, "html.parser")
    except Exception:
        raise HtmlParseError(
            "malformed_html",
            "Unable to parse HTML document.",
            source_label=source_label,
        ) from None

    if soup.find(True) is None:
        raise HtmlParseError(
            "malformed_html",
            "Input does not contain any HTML elements.",
            source_label=source_label,
        ) from None

    return strip_private_and_active_nodes(soup)


def _page_title_and_h1_text(soup: BeautifulSoup) -> str:
    """Return normalized lowercase text from `<title>` and `<h1>` only (ignoring promo subheadings)."""
    parts: list[str] = []
    if soup.title is not None:
        parts.append(_norm_space(soup.title.get_text(" ", strip=True)))
    for tag in soup.find_all("h1"):
        parts.append(_norm_space(tag.get_text(" ", strip=True)))
    return " | ".join(p for p in parts if p).lower()


def _tag_depth(tag: Tag) -> int:
    depth = 0
    cur = tag.parent
    while cur is not None:
        depth += 1
        cur = cur.parent
    return depth


def _data_view_attr(soup: BeautifulSoup) -> PageView | None:
    """Accept `data-view` only on root page containers (html/body/main or direct child of body)."""
    candidates: list[Tag] = []
    for tag in soup.find_all(attrs={"data-view": True}):
        parent_name = tag.parent.name if isinstance(tag.parent, Tag) else None
        if tag.name in {"html", "body", "main"} or parent_name in {None, "[document]", "html", "body"}:
            candidates.append(tag)
    candidates.sort(key=_tag_depth)
    for tag in candidates:
        val = str(tag.get("data-view", "")).strip()
        if val in KNOWN_PAGE_VIEWS:
            return val  # type: ignore[return-value]
    return None


_ORDER_ID_ANY_RE = re.compile(r"(?<![A-Za-z0-9])(?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7}(?![A-Za-z0-9])", re.ASCII)


def _primary_order_id_is_digital(root: Tag) -> bool:
    """Check whether the primary order ID (in header/.order-id or Order # sibling, NOT arbitrary body refs) is D01-."""
    root_attr_oid = root.get("data-order-id")
    if isinstance(root_attr_oid, str) and _ORDER_ID_ANY_RE.search(root_attr_oid):
        return _DIGITAL_ORDER_ID_RE.search(root_attr_oid) is not None
    oid_el = root.select_one(
        ".order-id, #order-id, [data-component='order-id'], [data-component='orderId'], "
        "[data-testid='order-id'], .order-header [data-order-id], "
        "#orderDetails[data-order-id], #printable-invoice[data-order-id]"
    )
    if oid_el is not None:
        attr_oid = oid_el.get("data-order-id")
        if isinstance(attr_oid, str) and _ORDER_ID_ANY_RE.search(attr_oid):
            return _DIGITAL_ORDER_ID_RE.search(attr_oid) is not None
        el_txt = oid_el.get_text(" ", strip=True)
        if _ORDER_ID_ANY_RE.search(el_txt):
            return _DIGITAL_ORDER_ID_RE.search(el_txt) is not None
    for tag in root.find_all(["span", "div", "p", "td", "th", "dt", "dd", "li", "b", "strong"]):
        if tag.find(["div", "section", "article", "table", "ul", "ol"]) is not None:
            continue
        txt = _norm_space(tag.get_text(" ", strip=True))
        m_inline = re.search(
            r"(?<!replacement\s)(?<!related\s)\border\s*(?:#|number|id)\s*:?\s*((?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7})\b",
            txt,
            re.IGNORECASE | re.ASCII,
        )
        if m_inline is not None:
            return _DIGITAL_ORDER_ID_RE.fullmatch(m_inline.group(1)) is not None
        if re.fullmatch(r"(?:amazon\.com\s+)?order\s*(?:#|number|id)\s*:?", txt, re.IGNORECASE | re.ASCII):
            # Reject when an enclosing ancestor is preceded by `related` / `replacement`
            disqualified = False
            anc: Tag | None = tag
            while isinstance(anc, Tag) and anc is not root:
                prev = anc.previous_sibling
                while prev is not None:
                    if isinstance(prev, (Comment, CData, ProcessingInstruction, Declaration)):
                        prev = prev.previous_sibling
                        continue
                    p_txt = _norm_space(prev.get_text(" ", strip=True) if isinstance(prev, Tag) else str(prev))
                    if p_txt:
                        if re.search(r"\b(?:replacement|related)\b", p_txt, re.IGNORECASE):
                            disqualified = True
                        break
                    prev = prev.previous_sibling
                if disqualified:
                    break
                anc = anc.parent if isinstance(anc.parent, Tag) else None
            if disqualified:
                continue
            cur: Tag = tag
            for _ in range(4):
                sib = cur.next_sibling
                while sib is not None and not isinstance(sib, Tag):
                    if isinstance(sib, (Comment, CData, ProcessingInstruction, Declaration)):
                        sib = sib.next_sibling
                        continue
                    if str(sib).strip():
                        sib = None
                        break
                    sib = sib.next_sibling
                if isinstance(sib, Tag):
                    sib_txt = _norm_space(sib.get_text(" ", strip=True))
                    if sib_txt:
                        if _ORDER_ID_ANY_RE.fullmatch(sib_txt):
                            return _DIGITAL_ORDER_ID_RE.fullmatch(sib_txt) is not None
                        break
                parent = cur.parent
                if not isinstance(parent, Tag) or parent is root or _norm_space(parent.get_text(" ", strip=True)) != txt:
                    break
                cur = parent
    return False


_ROOT_VIEW_SELECTORS: tuple[tuple[PageView, str], ...] = (
    # Never seen on a real page. Kept so other grocery pages are marked unsupported, not read as regular orders.
    (
        "grocery_order_details",
        "#grocery-order, .grocery-order, .fresh-order, .wfm-order, .ufg-order, "
        "[data-component='grocery-order'], [data-testid='grocery-order']",
    ),
    (
        "printable_invoice",
        "#printable-invoice, .printable-invoice, body.printable-invoice, "
        "[data-component='printable-invoice'], table.invoice-summary",
    ),
    (
        "order_details",
        "#orderDetails, .order-details, #od-subtotals, .od-order-summary, "
        "[data-component='order-details'], .digital-order-details",
    ),
    (
        "order_history",
        "#ordersContainer, .order-history, .orders-list, [data-component='order-history']",
    ),
    (
        "related_transactions",
        "#transactions-table, .transactions-container, .related-transactions, "
        "table.transactions, .apx-transactions-line-item-component-container, "
        "#cpefront-mpo-widget, #transaction-search, "
        "[data-component='transactions'], [data-component='transaction-row']",
    ),
)


def detect_view_from_soup(
    soup: BeautifulSoup,
    *,
    view_hint: PageView | None = None,
    source_label: str | None = None,
) -> PageView:
    """Detect the Amazon page view using shallowest root structural containers and `<title>`/`<h1>` headers."""
    if view_hint is not None:
        if view_hint not in KNOWN_PAGE_VIEWS:
            raise HtmlParseError(
                "invalid_view_hint",
                "Unrecognized view_hint provided.",
                source_label=source_label,
            ) from None
        return view_hint

    explicit_view = _data_view_attr(soup)
    if explicit_view is not None:
        return explicit_view

    page_titles = _page_title_and_h1_text(soup)

    # 1. Pick the outermost (shallowest DOM depth) root structural container so nested widgets cannot hijack
    matched_roots: list[tuple[int, int, PageView, Tag]] = []
    for priority_idx, (candidate_view, selector) in enumerate(_ROOT_VIEW_SELECTORS):
        for el in soup.select(selector):
            matched_roots.append((_tag_depth(el), priority_idx, candidate_view, el))

    if matched_roots:
        matched_roots.sort(key=lambda item: (item[0], item[1]))
        winner = matched_roots[0][2]
        winner_el = matched_roots[0][3]
        if winner == "order_details":
            scoped_h1s = [_norm_space(h.get_text(" ", strip=True)).lower() for h in winner_el.find_all("h1")]
            all_h1s = scoped_h1s or [_norm_space(h.get_text(" ", strip=True)).lower() for h in soup.find_all("h1")]
            has_order_details_h1 = any("order details" in h for h in all_h1s)
            has_digital_h1 = any("digital order" in h for h in all_h1s)
            is_exact_order_summary_h1 = any(h == "order summary" for h in all_h1s) and not has_order_details_h1
            has_scoped_print_ctrl = winner_el.select_one(".printOD-hide-print") is not None
            # 2026 `/gp/css/summary/print.html` reuses `#orderDetails` with `<h1>Order Summary</h1>` and `.printOD-hide-print`
            # (including for digital orders). Never flip an explicit `<h1>Order Details</h1>` or `<h1>Digital Order...</h1>` page.
            if is_exact_order_summary_h1 or (
                has_scoped_print_ctrl and not has_order_details_h1 and not has_digital_h1
            ):
                return "printable_invoice"
            if (
                winner_el.select_one(".digital-order-details, [data-order-type='digital']") is not None
                or "digital-order-details" in (winner_el.get("class") or [])
                or str(winner_el.get("data-order-type", "")).lower() == "digital"
                or "digital order" in page_titles
                or _primary_order_id_is_digital(winner_el)
            ):
                return "digital_order_details"
        return winner

    # 2. Amazon Fresh structure. Its <title> is a plain "Order Details", so check it before the titles.
    if soup.select_one(FRESH_ORDER_SELECTOR) is not None:
        return "grocery_order_details"

    # 3. Page-level <title> / <h1> classification (never arbitrary nested subheadings or promo text)
    if any(tok in page_titles for tok in ("amazon fresh", "whole foods", "grocery order", "fresh order")):
        return "grocery_order_details"

    if any(
        tok in page_titles
        for tok in (
            "related transactions",
            "your payments - transactions",
            "payment transactions",
            "credit card transactions",
        )
    ):
        return "related_transactions"

    if any(tok in page_titles for tok in ("printable order summary", "final details for order")):
        return "printable_invoice"

    if "invoice" in page_titles and "order" in page_titles:
        return "printable_invoice"

    if "digital order" in page_titles:
        return "digital_order_details"

    if "order details" in page_titles:
        if _primary_order_id_is_digital(soup):
            return "digital_order_details"
        return "order_details"

    if any(tok in page_titles for tok in ("your orders", "order history")) or (
        soup.select_one(".order-card, .js-order-card, [data-component='order-card']") is not None
    ):
        return "order_history"

    raise HtmlParseError(
        "unrecognized_layout",
        "HTML page does not match any supported Amazon order or transaction view.",
        source_label=source_label,
    ) from None


def detect_view(
    html: str,
    *,
    view_hint: PageView | None = None,
    source_label: str | None = None,
) -> PageView:
    """Detect the Amazon view type from raw HTML markup (fail closed on unrecognized markup)."""
    soup = parse_safe_soup(html, source_label=source_label)
    return detect_view_from_soup(soup, view_hint=view_hint, source_label=source_label)


__all__ = [
    "detect_view",
    "detect_view_from_soup",
    "parse_safe_soup",
    "strip_private_and_active_nodes",
]
