"""Fail-closed auth, CAPTCHA/anti-bot, and marketplace redirect guards for fetched pages."""

from __future__ import annotations

import re
import warnings
from urllib.parse import unquote, urlsplit

from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning, NavigableString, Tag, XMLParsedAsHTMLWarning

from amazon_orders.html.detectors import _is_hidden_element

from .errors import AmazonObjectionError, BrowserFetchError
from .transport import FetchedPage
from .urls import KNOWN_MARKETPLACE_HOSTS, validate_marketplace

_WS_RE = re.compile(r"\s+")

_CAPTCHA_PATH_MARKERS: tuple[str, ...] = (
    "/errors/validatecaptcha",
    "/ap/captcha",
    "/captcha",
)

_AUTH_PATH_PREFIXES: tuple[str, ...] = (
    "/ap/",
    "/ax/",
)

_AUTH_FORM_ACTION_RE = re.compile(
    r"(?:^|/)(?:ap/|ax/|signin\b|cvf\b|mfa\b|verify\b|challenge\b)",
    re.IGNORECASE,
)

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

_KNOWN_ORDER_PAGE_SELECTOR = (
    "#orderDetails, .order-details, #od-subtotals, .od-order-summary, "
    "#ordersContainer, .order-history, .orders-list, "
    "#printable-invoice, .printable-invoice, "
    "#transactions-table, .transactions-container, .related-transactions, "
    "#grocery-order, .grocery-order"
)


# Order content that can quote arbitrary product titles. Order cards are excluded individually so
# a challenge shown next to them still counts; other order views are excluded as a whole.
_ORDER_CARD_SELECTOR = ".order-card, .js-order-card, [data-component='order-card'], article.order"
_PRODUCT_TEXT_SELECTOR = (
    "a[href*='/dp/'], a[href*='/gp/product/'], a[href*='/gp/aw/d/'], "
    ".a-carousel-container, .a-carousel"
)
_DIALOG_SELECTOR = "[role='dialog'], [role='alertdialog'], .a-modal-scroller"
_ORDER_ID_RE = re.compile(r"\b(?:[A-Z]\d{2}|\d{3})-\d{7}-\d{7}\b", re.ASCII)

_CAPTCHA_MESSAGE = (
    "Amazon presented a CAPTCHA or human-verification challenge; stopped immediately with no retry."
)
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


def _has_human_check_prompt(soup: BeautifulSoup) -> bool:
    """Look for challenge wording outside order content, where a product title could contain it."""
    product_text = {id(tag) for tag in soup.select(_PRODUCT_TEXT_SELECTOR)}
    order_content = {id(tag) for tag in soup.select(_ORDER_CARD_SELECTOR)}
    if not order_content and _ORDER_ID_RE.search(soup.get_text(" ", strip=True)) is not None:
        # Without an order ID on the page, a container may hold the challenge itself.
        order_content = {id(tag) for tag in soup.select(_KNOWN_ORDER_PAGE_SELECTOR)}
    if _has_human_check_text(_text_without(soup, product_text | order_content)):
        return True

    # A challenge dialog can be rendered inside the order container.
    return any(
        dialog.find(["input", "button", "iframe"]) is not None
        and _has_human_check_text(_text_without(dialog, product_text | order_content))
        for dialog in soup.select(_DIALOG_SELECTOR)
    )


def _is_human_check_dom(soup: BeautifulSoup, title_text: str) -> bool:
    if any(phrase in title_text for phrase in _CAPTCHA_TITLE_PHRASES):
        return True
    for form in soup.find_all("form"):
        action = str(form.get("action", "")).strip().lower()
        if "validatecaptcha" in action or "/captcha" in action:
            return True
    for inp in soup.find_all("input"):
        inp_id = str(inp.get("id", "")).strip().lower()
        inp_name = str(inp.get("name", "")).strip().lower()
        if inp_id == "captchacharacters" or inp_name == "field-keywords-captcha":
            return True
    for tag in soup.find_all(id=True):
        if str(tag.get("id", "")).strip().lower() in _CAPTCHA_ELEMENT_IDS:
            return True
    return _has_human_check_prompt(soup)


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

    decoded_path = unquote(parts.path or "").lower()
    if any(marker in decoded_path for marker in _CAPTCHA_PATH_MARKERS):
        raise AmazonObjectionError("captcha_detected", _CAPTCHA_MESSAGE, retry_after=retry_after)
    soup, title_text = _parse_visible_soup(html)
    if _is_human_check_dom(soup, title_text):
        raise AmazonObjectionError("captcha_detected", _CAPTCHA_MESSAGE, retry_after=retry_after)
    return soup, title_text


def check_objection(page: FetchedPage, *, max_html_chars: int) -> None:
    """Raise if `page` is an Amazon objection, inspecting at most `max_html_chars` of its HTML."""
    objection = http_objection(page.http_status, page.retry_after)
    if objection is not None:
        raise objection
    check_human_verification(page.url, page.html[:max_html_chars], retry_after=page.retry_after)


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


def _check_auth_dom(soup: BeautifulSoup, title_text: str) -> None:
    """Fail closed on sign-in/MFA/CVF gates, including visible inline verification dialogs."""
    for form in soup.find_all("form"):
        form_name = str(form.get("name", "")).strip().lower()
        form_id = str(form.get("id", "")).strip().lower()
        action = str(form.get("action", "")).strip().lower()
        if (
            form_name == "signin"
            or form_id in {"ap_signin_form", "auth-mfa-form"}
            or _AUTH_FORM_ACTION_RE.search(action) is not None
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
    _check_auth_dom(soup, title_text)


__all__ = [
    "check_fetched_page",
    "check_human_verification",
    "check_objection",
    "http_objection",
]
