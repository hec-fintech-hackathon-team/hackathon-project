import logging
import re

import httpx
import trafilatura
from sentence_transformers import SentenceTransformer

from api import vector_store

_model = SentenceTransformer("all-MiniLM-L6-v2")

_PHISHING_KEYWORDS = frozenset([
    # French
    "numéro de carte", "numéro de crédit", "code cvv", "code secret",
    "vérifiez votre compte", "vérification requise", "compte suspendu",
    "accès restreint", "mise à jour requise", "confirmez vos informations",
    "entrez votre mot de passe", "réinitialiser votre mot de passe",
    "votre compte a été piraté", "activité suspecte",
    # English
    "card number", "credit card", "cvv code", "security code",
    "verify your account", "account suspended", "account locked",
    "confirm your identity", "update your information", "enter your password",
    "reset your password", "unusual activity", "your account has been",
    "verify your identity", "click here to verify", "bank account",
    "social security", "date of birth", "mother's maiden name",
])

_SUSPICIOUS_PATHS = frozenset([
    "login", "signin", "verify", "confirm", "secure", "update", "account",
    "banking", "paypal", "webscr", "security", "authenticate", "validation",
    "recover", "restoration", "suspended",
])

_PHISHING_PATH_RE = re.compile(
    r"/(?:" + "|".join(_SUSPICIOUS_PATHS) + r")(?:[/-]|$)",
    re.IGNORECASE,
)


def _heuristic_score(url: str, text: str) -> float:
    """Score based on URL path + page content keyword matching."""
    score = 0.0

    # URL path check
    try:
        from urllib.parse import urlparse
        path = urlparse(url).path
        if _PHISHING_PATH_RE.search(path):
            score += 0.3
    except Exception:
        pass

    # Content keyword check
    if text:
        text_lower = text.lower()
        hits = sum(1 for kw in _PHISHING_KEYWORDS if kw in text_lower)
        if hits >= 3:
            score += 0.6
        elif hits >= 1:
            score += min(0.15 * hits, 0.45)

    return min(score, 1.0)


_HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
_PLAYWRIGHT_THRESHOLD = 200  # chars — below this, try JS rendering


async def _scrape_with_playwright(url: str) -> str:
    try:
        from playwright.async_api import async_playwright  # type: ignore
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True, args=["--no-sandbox"])
            page = await browser.new_page()
            await page.goto(url, wait_until="networkidle", timeout=12000)
            html = await page.content()
            await browser.close()
        return trafilatura.extract(html) or ""
    except Exception as exc:
        logging.warning("semantic: playwright failed for %s: %s", url, exc)
        return ""


async def score(url: str, **ctx) -> float:
    try:
        async with httpx.AsyncClient(timeout=8, follow_redirects=True, headers=_HEADERS) as client:
            response = await client.get(url)
        text = trafilatura.extract(response.text) or ""
        logging.debug("semantic: scraped %d chars from %s", len(text), url)

        # SPA fallback: if httpx got too little text, try Playwright
        if len(text) < _PLAYWRIGHT_THRESHOLD:
            logging.warning("semantic: text too short (%d chars), trying Playwright for %s", len(text), url)
            text = await _scrape_with_playwright(url) or text

        # Phase 1: vector similarity when corpus is populated
        if len(text) >= 50:
            try:
                vector = _model.encode(text).tolist()
                results = vector_store.search(vector, top_k=1)
                if results:
                    corpus_score = float(results[0]["score"])
                    logging.debug("semantic: top corpus score=%.4f for %s", corpus_score, url)
                    if corpus_score > 0.0:
                        return corpus_score
            except Exception as exc:
                logging.warning("semantic: vector search failed for %s: %s", url, exc)
        else:
            logging.warning("semantic: text too short after Playwright (%d chars) for %s", len(text), url)

        # Phase 2: heuristic fallback
        return _heuristic_score(url, text)

    except Exception as exc:
        logging.warning("semantic.score failed for %s: %s", url, exc)
        return _heuristic_score(url, "")
