"""Fail-closed auth, CAPTCHA/anti-bot, and marketplace redirect guards for fetched pages."""

from __future__ import annotations

import re
import warnings
from urllib.parse import unquote, urljoin, urlsplit

from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning, NavigableString, Tag, XMLParsedAsHTMLWarning

from amazon_orders.html.detectors import (
    FRESH_ORDER_SELECTOR,
    _ROOT_VIEW_SELECTORS,
    _is_hidden_element,
    _page_title_and_h1_text,
)

from .errors import AmazonObjectionError, BrowserFetchError
from .transport import FetchedPage
from .urls import KNOWN_MARKETPLACE_HOSTS, is_recognized_page_url, validate_marketplace

_WS_RE = re.compile(r"\s+")

_CAPTCHA_PATH_MARKERS: tuple[str, ...] = (
    "/errors/validatecaptcha",
    "/ap/captcha",
    "/captcha",
)

# Matched against a decoded, lowercased path. Amazon can put a language prefix (`/-/en/`) before it.
_CHECKPOINT_PATH_RE = re.compile(r"\A(?:/-/[^/]+)?/+checkpoint(?:/|\Z)")

# The whole label of a "prove you're human" checkbox, so a longer product title never matches.
_HUMAN_CHECKBOX_LABEL_RE = re.compile(r"\Ai(?: a|')m human[\s.!]*\Z")

_AUTH_PATH_PREFIXES: tuple[str, ...] = (
    "/ap/",
    "/ax/",
)

_AUTH_FORM_ACTION_RE = re.compile(
    r"(?:^|/)(?:ap/|ax/|signin\b|cvf\b|mfa\b|verify\b|challenge\b)",
    re.IGNORECASE,
)

# Without the plain words `verify` and `challenge`, which a new human check could use too.
_SIGN_IN_FORM_ACTION_RE = re.compile(r"(?:^|/)(?:ap/|ax/|signin\b|cvf\b|mfa\b)", re.IGNORECASE)

# What tells a real sign-in form apart from a human check with one of those words.
_SIGN_IN_WORDING_RE = re.compile(
    r"\b(?:sign[ -]?in|log[ -]?in|otp|one[ -]time (?:password|passcode|code)|two[ -]step verification|"
    r"verification code|authentication required|your password|approve the notification|verify your identity)\b"
)
_SIGN_IN_FIELD_RE = re.compile(r"\b(?:user(?:name|id)?|e-?mail|password|passwd|otp\w*|one-time-code)\b")

# Matched against text whose curly apostrophes were normalized to "'".
_CAPTCHA_TEXT_PHRASES: tuple[str, ...] = (
    "type the characters you see",
    "enter the characters you see",
    "enter the characters shown",
    "we just need to make sure you're not a robot",
    "to discuss automated access to amazon data",
    "click the button below to continue shopping",
    "solve this puzzle to protect your account",
)

# "verify you are human", "confirm that you're not a robot", "prove you are a real person", ...
_HUMAN_CHECK_RE = re.compile(
    r"\b(?:verify(?:ing)?|confirm(?:ing)?|prove|check(?:ing)?|make sure|ensure)\s+(?:that\s+)?"
    r"you(?:\s+are|'re)\s+"
    r"(?:(?:a\s+)?(?:real\s+)?(?:human|person)|not\s+an?\s+(?:automated\s+)?(?:ro)?bot)\b"
)

_CAPTCHA_TITLE_PHRASES: tuple[str, ...] = (
    "robot check",
    "bot check",
    "amazon captcha",
    "human verification",
    "verify you are human",
    "are you a robot",
)

_CAPTCHA_ELEMENT_IDS: frozenset[str] = frozenset(
    {
        "captcha-container",
        "amzn-captcha-verify-button",
        "tmms-challenge",
        "checkpointform",
    }
)

_AUTH_TITLE_PHRASES: tuple[str, ...] = (
    "amazon sign-in",
    "amazon sign in",
    "two-step verification",
    "authentication required",
    "sign-in",
    "sign in",
)

_INLINE_AUTH_DIALOG_PHRASES: tuple[str, ...] = (
    "two-step verification",
    "enter otp",
    "one-time password",
    "one-time passcode",
    "verification code",
    "re-enter your password",
    "enter your password",
    "approve the notification",
    "verify your identity",
)

_AUTH_INPUT_IDS: frozenset[str] = frozenset(
    {
        "ap_email",
        "ap_email_login",
        "ap_password",
        "auth-mfa-otpcode",
        "cvf-input-code",
    }
)

_AUTH_INPUT_NAMES: frozenset[str] = frozenset(
    {
        "otpcode",
        "email",
        "password",
    }
)

_KNOWN_ORDER_PAGE_SELECTOR = ", ".join(
    [*(selector for _view, selector in _ROOT_VIEW_SELECTORS), FRESH_ORDER_SELECTOR]
)

# Order content that can quote arbitrary product titles. Order cards and item rows are excluded
# individually so a challenge shown next to them still counts; other order views are excluded as
# a whole while interactive challenge forms/dialogs inside them are still inspected.
_ORDER_CARD_SELECTOR = ".order-card, .js-order-card, [data-component='order-card'], article.order"
_ITEM_ROW_SELECTOR = (
    ".item-row, .order-item, [data-component='order-item'], "
    "table.items tbody tr, table.items-ordered tbody tr, tr.item-row, li.order-item"
)
_PRODUCT_TEXT_SELECTOR = (
    "a[href*='/dp/'], a[href*='/gp/product/'], a[href*='/gp/aw/d/'], "
    ".item-title, .product-title, .yohtmlc-product-title, [data-component='item-title'], "
    ".a-carousel-container, .a-carousel"
)
_DIALOG_CHALLENGE_SELECTOR = (
    "dialog[open], [role='dialog'], [role='alertdialog'], .a-modal-scroller"
)
_INTERACTIVE_CHALLENGE_SELECTOR = (
    f"{_DIALOG_CHALLENGE_SELECTOR}, .auth-workflow, form"
)
_ORDER_PAGE_TITLE_TOKENS: tuple[str, ...] = (
    "amazon fresh",
    "whole foods",
    "grocery order",
    "fresh order",
    "related transactions",
    "your payments - transactions",
    "payment transactions",
    "credit card transactions",
    "printable order summary",
    "final details for order",
    "digital order",
    "order details",
    "your orders",
    "order history",
)
_ORDER_ID_RE = re.compile(r"\b(?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7}\b", re.ASCII)

# Bounded-memory regex for structural CAPTCHA markers anywhere in an oversized HTML document.
_STRUCTURAL_CAPTCHA_HTML_RE = re.compile(
    r"(?is)(?:"
    r"<title\b[^>]*>[^<]{0,200}(?:robot\s+check|bot\s+check|amazon\s+captcha|"
    r"human\s+verification|verify\s+you\s+are\s+human|are\s+you\s+a\s+robot)[^<]{0,200}</title>"
    r"|<form\b[^>]{0,1000}\baction\s*=\s*[\"']?[^\"'\s>]{0,500}(?:validatecaptcha|/captcha)"
    r"|<input\b[^>]{0,1000}\b(?:id\s*=\s*[\"']?captchacharacters|name\s*=\s*[\"']?field-keywords-captcha)\b"
    r"|\bid\s*=\s*[\"']?(?:captcha-container|amzn-captcha-verify-button|tmms-challenge|checkpointform)\b"
    r"|<form\b[^>]{0,1000}\baction\s*=\s*[\"']?(?:https?://[^/\"'\s>]{1,200})?/checkpoint/"
    r")"
)

_CAPTCHA_MESSAGE = (
    "Amazon presented a CAPTCHA or human-verification challenge; stopped immediately with no retry."
)
_UNRECOGNIZED_REDIRECT_MESSAGE = (
    "Amazon sent a page that this tool does not recognize, which may be a human check; "
    "stopped immediately with no retry."
)
# What may be shown of a path: up to 40 characters of ordinary lowercase words. A digit, a capital letter, or
# a run of more than 16 letters could be part of an order number, an ID, or a token.
_PLAIN_SEGMENT_RE = re.compile(r"(?=.{0,40}\Z)[a-z]{0,16}(?:[._-][a-z]{0,16})*")
_MAX_ADDRESS_CHARS = 120
_HTTP_OBJECTIONS: dict[int, tuple[str, str]] = {
    429: (
        "http_429",
        "Amazon returned HTTP 429 (Too Many Requests); stopped immediately with no retry.",
    ),
    503: (
        "http_503",
        "Amazon returned HTTP 503 (Service Unavailable); stopped immediately with no retry.",
    ),
}


def http_objection(http_status: int | None, retry_after: str | None) -> AmazonObjectionError | None:
    """Return the objection for a main-document HTTP 429/503, or `None` for any other status."""
    if http_status is None or http_status not in _HTTP_OBJECTIONS:
        return None
    code, message = _HTTP_OBJECTIONS[http_status]
    return AmazonObjectionError(code, message, retry_after=retry_after)


def url_objection(url: str | None, retry_after: str | None = None) -> AmazonObjectionError | None:
    """Return `captcha_detected` if `url` is an explicit Amazon CAPTCHA or checkpoint path, else `None`."""
    if not isinstance(url, str) or not url:
        return None
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    if not _is_amazon_host(host):
        return None
    decoded_path = unquote(parts.path or "").lower()
    if any(marker in decoded_path for marker in _CAPTCHA_PATH_MARKERS) or (
        _CHECKPOINT_PATH_RE.match(decoded_path) is not None
    ):
        return AmazonObjectionError("captcha_detected", _CAPTCHA_MESSAGE, retry_after=retry_after)
    return None


def redacted_page_address(url: str) -> str | None:
    """Return the marketplace host and path of `url` for an error message, or `None` if it has none.

    The query, the fragment, any credentials and everything after a `;` are dropped. A path segment that is
    not short and plain is shown as `…`. One with a `%` also ends the address, as it may hide a `;` or `?`.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return None
    if host not in KNOWN_MARKETPLACE_HOSTS:
        return None
    path, encoded, _ = parts.path.partition(";")[0].partition("%")
    segments = path.split("/")
    if encoded:
        segments[-1] = "…"
    address = host + "/".join(segment if _PLAIN_SEGMENT_RE.fullmatch(segment) else "…" for segment in segments)
    return address if len(address) <= _MAX_ADDRESS_CHARS else address[: _MAX_ADDRESS_CHARS - 1] + "…"


def make_objection(
    code: str, retry_after: str | None = None, *, page_address: str | None = None
) -> AmazonObjectionError:
    """Construct an `AmazonObjectionError` from one of the closed `OBJECTION_ERROR_CODES`.

    `page_address`, from `redacted_page_address`, is shown only for `unrecognized_redirect`.
    """
    if code == "http_429":
        return AmazonObjectionError("http_429", _HTTP_OBJECTIONS[429][1], retry_after=retry_after)
    if code == "http_503":
        return AmazonObjectionError("http_503", _HTTP_OBJECTIONS[503][1], retry_after=retry_after)
    if code == "captcha_detected":
        return AmazonObjectionError("captcha_detected", _CAPTCHA_MESSAGE, retry_after=retry_after)
    if code == "unrecognized_redirect":
        message = _UNRECOGNIZED_REDIRECT_MESSAGE
        if page_address is not None:
            message += f" The page was {page_address}."
        return AmazonObjectionError(code, message, retry_after=retry_after)
    raise BrowserFetchError("invalid_config", "Unknown Amazon objection code.") from None


def _norm(text: str) -> str:
    return _WS_RE.sub(" ", text).strip().lower()


def _is_in_hidden_subtree(tag: Tag) -> bool:
    cur: Tag | None = tag
    while isinstance(cur, Tag):
        if _is_hidden_element(cur):
            return True
        cur = cur.parent if isinstance(cur.parent, Tag) else None
    return False


def _is_amazon_host(host: str) -> bool:
    """True for a known marketplace host or any other host under the same `amazon.<tld>` domain."""
    domains = {known.removeprefix("www.") for known in KNOWN_MARKETPLACE_HOSTS}
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def _parse_visible_soup(html: str) -> tuple[BeautifulSoup, str]:
    """Parse HTML, drop non-rendered and hidden elements, and return `(soup, normalized_title)`."""
    try:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)
            warnings.filterwarnings("ignore", category=MarkupResemblesLocatorWarning)
            soup = BeautifulSoup(html, "html.parser")
    except Exception:
        raise BrowserFetchError(
            "malformed_html",
            "Browser returned unreadable HTML markup.",
        ) from None

    # Strip active/non-rendered tags before inspecting DOM so inline scripts cannot false-positive.
    for tag in soup.find_all(["script", "style", "noscript", "template"]):
        tag.decompose()

    title_text = _norm(soup.title.get_text(" ", strip=True)) if soup.title is not None else ""

    # Remove hidden elements before extracting visible challenge/auth text so hidden help
    # tooltips or preloaded templates cannot false-positive on legitimate order pages.
    for tag in list(soup.find_all(True)):
        if tag.decomposed:
            continue
        if _is_hidden_element(tag):
            tag.decompose()
    return soup, title_text


def _text_without(root: Tag, excluded: set[int]) -> str:
    """Return normalized text under `root`, skipping subtrees whose `id()` is in `excluded`."""
    parts: list[str] = []
    stack: list[object] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, Tag):
            if id(node) not in excluded:
                stack.extend(reversed(node.contents))
        elif type(node) is NavigableString:
            parts.append(str(node))
    return _norm(" ".join(parts))


def _has_human_check_text(text: str) -> bool:
    text = text.replace("\u2019", "'")
    return any(phrase in text for phrase in _CAPTCHA_TEXT_PHRASES) or (
        _HUMAN_CHECK_RE.search(text) is not None
    )


def _has_order_id(soup: BeautifulSoup) -> bool:
    if _ORDER_ID_RE.search(soup.get_text(" ", strip=True)) is not None:
        return True
    for tag in soup.find_all(attrs={"data-order-id": True}):
        val = tag.get("data-order-id")
        if isinstance(val, str) and _ORDER_ID_RE.search(val) is not None:
            return True
    return False


def _is_title_recognized_order_page(soup: BeautifulSoup) -> bool:
    """True when the page carries an order ID and matches the view detector's title/h1 fallback."""
    if not _has_order_id(soup):
        return False
    page_titles = _page_title_and_h1_text(soup)
    if not page_titles:
        return False
    if any(tok in page_titles for tok in _ORDER_PAGE_TITLE_TOKENS):
        return True
    return "invoice" in page_titles and "order" in page_titles


def _has_challenge_heading(root: Tag, excluded: set[int]) -> bool:
    """Check visible h1/h2 headings under `root`, skipping subtrees in `excluded`."""
    for heading in root.find_all(["h1", "h2"]):
        cur: Tag | None = heading
        skip = False
        while isinstance(cur, Tag):
            if id(cur) in excluded:
                skip = True
                break
            if cur is root:
                break
            cur = cur.parent if isinstance(cur.parent, Tag) else None
        if skip:
            continue
        h_text = _text_without(heading, excluded)
        if any(phrase in h_text for phrase in _CAPTCHA_TITLE_PHRASES):
            return True
    return False


def _has_human_checkbox(soup: BeautifulSoup) -> bool:
    """Look for an "I am human" checkbox, only on a page with no order content that could quote a title."""
    order_content = f"{_KNOWN_ORDER_PAGE_SELECTOR}, {_ORDER_CARD_SELECTOR}, {_ITEM_ROW_SELECTOR}"
    if soup.select_one(order_content) is not None or _has_order_id(soup):
        return False
    product_text = {id(tag) for tag in soup.select(_PRODUCT_TEXT_SELECTOR)}
    for box in soup.select("input[type='checkbox' i]"):
        labels = [label for label in soup.find_all("label") if box.get("id") and label.get("for") == box["id"]]
        labels.extend(box.find_parents("label"))
        texts = [_norm(str(box.get("aria-label", "")))]
        texts.extend(_text_without(label, product_text) for label in labels)
        if any(_HUMAN_CHECKBOX_LABEL_RE.match(text.replace("\u2019", "'")) for text in texts):
            return True
    return False


def _has_human_check_prompt(soup: BeautifulSoup) -> bool:
    """Look for challenge wording outside order content, where a product title could contain it."""
    product_text = {id(tag) for tag in soup.select(_PRODUCT_TEXT_SELECTOR)}
    item_rows = {id(tag) for tag in soup.select(_ITEM_ROW_SELECTOR)}
    order_cards = {id(tag) for tag in soup.select(_ORDER_CARD_SELECTOR)}

    order_content: set[int] = set(order_cards)
    if not order_content and _has_order_id(soup):
        # Without an order ID on the page, a container may hold the challenge itself.
        order_content = {id(tag) for tag in soup.select(_KNOWN_ORDER_PAGE_SELECTOR)}

    outer_excluded = product_text | item_rows | order_content
    # Only skip the outer free-text check when a page with an order ID was recognized solely
    # via its <title>/<h1> fallback (with no structural order container or card to exclude).
    skip_outer_free_text = not order_content and _is_title_recognized_order_page(soup)
    if not skip_outer_free_text:
        if _has_human_check_text(_text_without(soup, outer_excluded)) or _has_challenge_heading(
            soup, outer_excluded
        ):
            return True

    # A challenge dialog or verification form can be rendered inside an order container
    # (or on a title-recognized order page). Exclude product titles, item rows, and nested
    # order containers inside it so product-quoting dialogs or outer forms never false-positive.
    # Open dialogs outside individual order items are checked even without buttons/inputs
    # (e.g. automatic verification interstitials); dialogs inside an item row keep the control check.
    inner_excluded = product_text | item_rows | order_cards | order_content
    dialog_ids = {id(tag) for tag in soup.select(_DIALOG_CHALLENGE_SELECTOR)}
    for container in soup.select(_INTERACTIVE_CHALLENGE_SELECTOR):
        if id(container) in inner_excluded:
            continue
        is_dialog = id(container) in dialog_ids
        inside_item_row = any(id(anc) in item_rows for anc in container.parents)
        if (not is_dialog or inside_item_row) and container.find(["input", "button", "iframe"]) is None:
            continue
        if _has_human_check_text(
            _text_without(container, inner_excluded)
        ) or _has_challenge_heading(container, inner_excluded):
            return True
    return False


def _document_base(soup: BeautifulSoup, url: str) -> str:
    """Return the address that relative form actions resolve against, ignoring a malformed `<base>`."""
    base = soup.find("base", href=True)
    try:
        return urljoin(url, str(base["href"]).strip()) if isinstance(base, Tag) else url
    except ValueError:
        return url


def _is_checkpoint_action(action: str, base_url: str) -> bool:
    if not action:
        return False  # submits to the page's own address, which is checked separately
    try:
        path = urlsplit(urljoin(base_url, action)).path
    except ValueError:
        return False
    return _CHECKPOINT_PATH_RE.match(unquote(path).lower()) is not None


def _is_human_check_dom(soup: BeautifulSoup, title_text: str, url: str) -> bool:
    if any(phrase in title_text for phrase in _CAPTCHA_TITLE_PHRASES):
        return True
    base_url = _document_base(soup, url)
    for form in soup.find_all("form"):
        action = str(form.get("action", "")).strip().lower()
        if "validatecaptcha" in action or "/captcha" in action or _is_checkpoint_action(action, base_url):
            return True
    for inp in soup.find_all("input"):
        inp_id = str(inp.get("id", "")).strip().lower()
        inp_name = str(inp.get("name", "")).strip().lower()
        if inp_id == "captchacharacters" or inp_name == "field-keywords-captcha":
            return True
    for tag in soup.find_all(id=True):
        if str(tag.get("id", "")).strip().lower() in _CAPTCHA_ELEMENT_IDS:
            return True
    return _has_human_checkbox(soup) or _has_human_check_prompt(soup)


def check_human_verification(
    url: str,
    html: str,
    *,
    retry_after: str | None = None,
) -> tuple[BeautifulSoup, str] | None:
    """Raise `captcha_detected` if an Amazon page is a CAPTCHA or human-verification challenge.

    Runs before every other page check, including the `/ap/` and `/ax/` sign-in result. Returns the
    parsed page for reuse, or `None` if the page is not on an Amazon host.
    """
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    if not _is_amazon_host(host):
        return None

    url_obj = url_objection(url, retry_after=retry_after)
    if url_obj is not None:
        raise url_obj
    soup, title_text = _parse_visible_soup(html)
    if _is_human_check_dom(soup, title_text, url):
        raise AmazonObjectionError("captcha_detected", _CAPTCHA_MESSAGE, retry_after=retry_after)
    return soup, title_text


def check_human_verification_bounded(
    url: str,
    html: str,
    *,
    max_html_chars: int,
    retry_after: str | None = None,
) -> None:
    """Check human verification using a bounded DOM parse plus O(1)-memory structural scan if oversized."""
    url_obj = url_objection(url, retry_after=retry_after)
    if url_obj is not None:
        raise url_obj
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return
    if not _is_amazon_host(host):
        return
    check_human_verification(url, html[:max_html_chars], retry_after=retry_after)
    if len(html) > max_html_chars and _STRUCTURAL_CAPTCHA_HTML_RE.search(html) is not None:
        raise AmazonObjectionError("captcha_detected", _CAPTCHA_MESSAGE, retry_after=retry_after)


def check_objection(page: FetchedPage, *, max_html_chars: int) -> None:
    """Raise if `page` is an Amazon objection, using bounded DOM parsing plus structural scan."""
    objection = http_objection(page.http_status, page.retry_after)
    if objection is not None:
        raise objection
    check_human_verification_bounded(
        page.url,
        page.html,
        max_html_chars=max_html_chars,
        retry_after=page.retry_after,
    )


def _check_final_url(url: str, *, expected_marketplace: str) -> None:
    try:
        parts = urlsplit(url)
    except ValueError:
        raise BrowserFetchError(
            "off_marketplace_redirect",
            "Browser navigated to a malformed final URL.",
        ) from None

    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = -1

    if scheme != "https" or host != expected_marketplace or (port is not None and port != 443):
        raise BrowserFetchError(
            "off_marketplace_redirect",
            "Browser navigated away from the configured Amazon marketplace.",
        ) from None

    decoded_path = unquote(parts.path or "").lower()
    if any(
        decoded_path.startswith(prefix) or decoded_path == prefix.rstrip("/")
        for prefix in _AUTH_PATH_PREFIXES
    ):
        raise BrowserFetchError(
            "auth_required",
            "Amazon browser session is signed out or requires sign-in/MFA; sign in manually in your local browser and retry.",
        ) from None


def _has_sign_in_prompt(soup: BeautifulSoup, form: Tag) -> bool:
    """True if `form` or a page heading mentions sign-in or MFA, or `form` asks for an account, password, or OTP."""
    texts = [tag.get_text(" ") for tag in [form, *soup.find_all(["h1", "h2", "h3", "h4"])]]
    for inp in form.find_all("input"):
        inp_type = str(inp.get("type", "")).strip().lower()
        if inp_type in {"submit", "button"}:
            texts.append(str(inp.get("value", "")))
        elif inp_type != "hidden":
            field = " ".join(str(inp.get(key, "")) for key in ("name", "id", "autocomplete")).lower()
            if inp_type in {"email", "password", "tel"} or _SIGN_IN_FIELD_RE.search(field) is not None:
                return True
    return any(_SIGN_IN_WORDING_RE.search(_norm(text)) is not None for text in texts)


def _check_auth_dom(soup: BeautifulSoup, title_text: str, *, recognized_url: bool) -> None:
    """Fail closed on sign-in/MFA/CVF gates, including visible inline verification dialogs.

    At an unrecognized address, a form action that only says `verify` or `challenge` is not enough.
    """
    for form in soup.find_all("form"):
        form_name = str(form.get("name", "")).strip().lower()
        form_id = str(form.get("id", "")).strip().lower()
        action = str(form.get("action", "")).strip().lower()
        if (
            form_name == "signin"
            or form_id in {"ap_signin_form", "auth-mfa-form"}
            or _SIGN_IN_FORM_ACTION_RE.search(action) is not None
            or (
                _AUTH_FORM_ACTION_RE.search(action) is not None
                and (recognized_url or _has_sign_in_prompt(soup, form))
            )
        ):
            raise BrowserFetchError(
                "auth_required",
                "Amazon browser session is signed out or requires sign-in/MFA; sign in manually in your local browser and retry.",
            ) from None

    for dialog in soup.select("[role='dialog'], [role='alertdialog'], .a-modal-scroller, .auth-workflow, form"):
        if _is_in_hidden_subtree(dialog):
            continue
        dialog_text = _norm(dialog.get_text(" ", strip=True))
        if any(phrase in dialog_text for phrase in _INLINE_AUTH_DIALOG_PHRASES):
            has_auth_control = dialog.find("input") is not None or dialog.find("button") is not None
            if has_auth_control:
                raise BrowserFetchError(
                    "auth_required",
                    "Amazon browser session is signed out or requires sign-in/MFA; sign in manually in your local browser and retry.",
                ) from None

    has_order_container = soup.select_one(_KNOWN_ORDER_PAGE_SELECTOR) is not None

    for inp in soup.find_all("input"):
        inp_type = str(inp.get("type", "")).strip().lower()
        inp_id = str(inp.get("id", "")).strip().lower()
        inp_name = str(inp.get("name", "")).strip().lower()
        inp_auto = str(inp.get("autocomplete", "")).strip().lower()
        if inp_id in _AUTH_INPUT_IDS or inp_auto == "one-time-code":
            raise BrowserFetchError(
                "auth_required",
                "Amazon browser session is signed out or requires sign-in/MFA; sign in manually in your local browser and retry.",
            ) from None
        if inp_type == "password":
            if not has_order_container or inp_name in {"password", "passwd", "pwd"}:
                raise BrowserFetchError(
                    "auth_required",
                    "Amazon browser session is signed out or requires sign-in/MFA; sign in manually in your local browser and retry.",
                ) from None
        if inp_name in _AUTH_INPUT_NAMES and inp_type in {"", "text", "email", "tel", "number"}:
            parent_form = inp.find_parent("form")
            if parent_form is not None:
                form_action = str(parent_form.get("action", "")).strip().lower()
                if _AUTH_FORM_ACTION_RE.search(form_action) is not None:
                    raise BrowserFetchError(
                        "auth_required",
                        "Amazon browser session is signed out or requires sign-in/MFA; sign in manually in your local browser and retry.",
                    ) from None

    if any(phrase in title_text for phrase in _AUTH_TITLE_PHRASES):
        if "order" not in title_text and "invoice" not in title_text and "transaction" not in title_text:
            raise BrowserFetchError(
                "auth_required",
                "Amazon browser session is signed out or requires sign-in/MFA; sign in manually in your local browser and retry.",
            ) from None


def is_unrecognized_redirect(url: str, html: str, *, marketplace: str, max_html_chars: int) -> bool:
    """True for a marketplace page that is not an order, invoice, transactions, sign-in, or MFA page.

    Such a page may be a human check. `html` may be empty if only the address is known.
    """
    if is_recognized_page_url(url, marketplace=marketplace):
        return False
    try:
        _check_final_url(url, expected_marketplace=marketplace)
        _check_auth_dom(*_parse_visible_soup(html[:max_html_chars]), recognized_url=False)
    except BrowserFetchError:
        return False
    return True


def check_fetched_page(page: FetchedPage, *, marketplace: str) -> None:
    """Inspect a fetched page's HTTP status, DOM, and final URL, failing closed on gates.

    Amazon's objections (HTTP 429/503, then human verification) always win over any other result.
    """
    expected_marketplace = validate_marketplace(marketplace)
    objection = http_objection(page.http_status, page.retry_after)
    if objection is not None:
        raise objection
    parsed = check_human_verification(page.url, page.html, retry_after=page.retry_after)
    _check_final_url(page.url, expected_marketplace=expected_marketplace)
    if not page.html.strip():
        raise BrowserFetchError(
            "empty_page",
            "Browser returned an empty HTML document.",
        ) from None
    soup, title_text = parsed if parsed is not None else _parse_visible_soup(page.html)
    recognized_url = is_recognized_page_url(page.url, marketplace=expected_marketplace)
    _check_auth_dom(soup, title_text, recognized_url=recognized_url)


__all__ = [
    "check_fetched_page",
    "check_human_verification",
    "check_human_verification_bounded",
    "check_objection",
    "http_objection",
    "is_unrecognized_redirect",
    "make_objection",
    "redacted_page_address",
    "url_objection",
]
