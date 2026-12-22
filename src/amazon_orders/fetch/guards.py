"""Fail-closed auth, CAPTCHA/anti-bot, and marketplace redirect guards for fetched pages."""

from __future__ import annotations

import re
import warnings
from urllib.parse import unquote, urlsplit

from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning, Tag, XMLParsedAsHTMLWarning

from amazon_orders.html.detectors import _is_hidden_element

from .errors import BrowserFetchError
from .transport import FetchedPage
from .urls import validate_marketplace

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

_CAPTCHA_TEXT_PHRASES: tuple[str, ...] = (
    "type the characters you see",
    "enter the characters you see",
    "enter the characters shown",
    "sorry, we just need to make sure you're not a robot",
    "sorry, we just need to make sure you’re not a robot",
    "to discuss automated access to amazon data",
    "click the button below to continue shopping",
    "solve this puzzle to protect your account",
    "let's confirm you are human",
    "let’s confirm you are human",
    "please verify you are a human",
    "verify that you are a human",
    "verify you are human",
    "verify you're human",
    "verify you’re human",
    "confirm you're human",
    "confirm you’re human",
    "confirm you're not a robot",
    "confirm you’re not a robot",
    "verify you're not a robot",
    "verify you’re not a robot",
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


def _norm(text: str) -> str:
    return _WS_RE.sub(" ", text).strip().lower()


def _is_in_hidden_subtree(tag: Tag) -> bool:
    cur: Tag | None = tag
    while isinstance(cur, Tag):
        if _is_hidden_element(cur):
            return True
        cur = cur.parent if isinstance(cur.parent, Tag) else None
    return False


def _check_final_url_and_status(
    url: str,
    *,
    http_status: int | None,
    expected_marketplace: str,
) -> None:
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

    if http_status == 429:
        raise BrowserFetchError(
            "http_429",
            "Amazon returned HTTP 429 (Too Many Requests); stopped immediately with no retry.",
        ) from None

    if http_status == 503:
        raise BrowserFetchError(
            "http_503",
            "Amazon returned HTTP 503 (Service Unavailable); stopped immediately with no retry.",
        ) from None

    decoded_path = unquote(parts.path or "").lower()
    # Check CAPTCHA paths before general /ap/ prefix so /ap/captcha reports captcha_detected.
    if any(marker in decoded_path for marker in _CAPTCHA_PATH_MARKERS):
        raise BrowserFetchError(
            "captcha_detected",
            "Amazon presented a CAPTCHA or human-verification challenge; stopped immediately with no retry.",
        ) from None

    if any(
        decoded_path.startswith(prefix) or decoded_path == prefix.rstrip("/")
        for prefix in _AUTH_PATH_PREFIXES
    ):
        raise BrowserFetchError(
            "auth_required",
            "Amazon browser session is signed out or requires sign-in/MFA; sign in manually in your local browser and retry.",
        ) from None


def _check_dom_gates(html: str) -> None:
    if not html.strip():
        raise BrowserFetchError(
            "empty_page",
            "Browser returned an empty HTML document.",
        ) from None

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

    visible_text = _norm(soup.get_text(" ", strip=True))

    # 1. CAPTCHA / anti-bot gates (checked before sign-in; never bypass or solve).
    if any(phrase in title_text for phrase in _CAPTCHA_TITLE_PHRASES):
        raise BrowserFetchError(
            "captcha_detected",
            "Amazon presented a CAPTCHA or anti-bot challenge; resolve it manually in your local browser and retry.",
        ) from None

    for form in soup.find_all("form"):
        action = str(form.get("action", "")).strip().lower()
        if "validatecaptcha" in action or "/captcha" in action:
            raise BrowserFetchError(
                "captcha_detected",
                "Amazon presented a CAPTCHA or anti-bot challenge; resolve it manually in your local browser and retry.",
            ) from None

    for inp in soup.find_all("input"):
        inp_id = str(inp.get("id", "")).strip().lower()
        inp_name = str(inp.get("name", "")).strip().lower()
        if inp_id == "captchacharacters" or inp_name == "field-keywords-captcha":
            raise BrowserFetchError(
                "captcha_detected",
                "Amazon presented a CAPTCHA or anti-bot challenge; resolve it manually in your local browser and retry.",
            ) from None

    for tag in soup.find_all(id=True):
        tag_id = str(tag.get("id", "")).strip().lower()
        if tag_id in _CAPTCHA_ELEMENT_IDS:
            raise BrowserFetchError(
                "captcha_detected",
                "Amazon presented a CAPTCHA or human-verification challenge; stopped immediately with no retry.",
            ) from None

    if any(phrase in visible_text for phrase in _CAPTCHA_TEXT_PHRASES):
        raise BrowserFetchError(
            "captcha_detected",
            "Amazon presented a CAPTCHA or human-verification challenge; stopped immediately with no retry.",
        ) from None

    # 2. Sign-in / MFA / CVF gates (including visible inline verification dialogs/modals).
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


def check_fetched_page_head(page: FetchedPage, *, marketplace: str) -> None:
    """Inspect a fetched page's final URL and main-document HTTP status before HTML parsing."""
    expected_marketplace = validate_marketplace(marketplace)
    _check_final_url_and_status(
        page.url,
        http_status=page.http_status,
        expected_marketplace=expected_marketplace,
    )


def check_fetched_page(page: FetchedPage, *, marketplace: str) -> None:
    """Inspect a fetched page's final URL, HTTP status, and DOM, failing closed on gates."""
    check_fetched_page_head(page, marketplace=marketplace)
    _check_dom_gates(page.html)


__all__ = ["check_fetched_page", "check_fetched_page_head"]
