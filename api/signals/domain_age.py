"""Domain age signal - checks how old the domain is via WHOIS."""

import asyncio
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import tldextract
import whois

# Cloud platforms commonly used for short-lived phishing deployments
_CLOUD_SUFFIXES = frozenset({
    "run.app", "web.app", "vercel.app", "netlify.app", "pages.dev",
    "workers.dev", "azurewebsites.net", "azurestaticapps.net",
    "herokuapp.com", "firebaseapp.com", "ngrok.io", "ngrok-free.app",
    "glitch.me", "surge.sh", "github.io", "onrender.com", "fly.dev",
})

_BRANDS = frozenset({
    "amazon", "amazone", "paypal", "apple", "google", "microsoft",
    "netflix", "facebook", "instagram", "ebay", "aliexpress", "stripe",
    "binance", "coinbase", "wellsfargo", "chase", "bankofamerica",
    "hsbc", "barclays", "dhl", "fedex", "ups", "laposte", "impots",
})


def _is_cloud_phishing(url: str) -> bool:
    """Return True if URL is on a cloud platform and impersonates a known brand."""
    try:
        hostname = urlparse(url).hostname or ""
    except Exception:
        return False
    h = hostname.lower()
    is_cloud = any(h.endswith("." + s) for s in _CLOUD_SUFFIXES)
    if not is_cloud:
        return False
    extracted = tldextract.extract(url)
    domain = extracted.domain.lower()
    return any(brand in h and domain != brand for brand in _BRANDS)

# Module-level cache for WHOIS results
_cache: dict[str, Any] = {}


def get_cache() -> dict[str, Any]:
    """Return the WHOIS cache for sharing with other signals."""
    return _cache


async def score(url: str, **ctx) -> float:
    """
    Score based on domain age.

    < 30 days: 1.0 (very suspicious)
    30-179 days: 0.6
    180-364 days: 0.3
    >= 365 days: 0.0 (established domain)
    WHOIS failure: 0.5
    """
    try:
        extracted = tldextract.extract(url)
        domain = f"{extracted.domain}.{extracted.suffix}"

        if domain in _cache:
            whois_data = _cache[domain]
        else:
            whois_data = await asyncio.to_thread(whois.whois, domain)
            _cache[domain] = whois_data

        if not whois_data or not whois_data.creation_date:
            # Cloud-hosted brand impersonation with no WHOIS → very suspicious
            return 0.9 if _is_cloud_phishing(url) else 0.5

        # Handle list of dates (some WHOIS return multiple)
        creation_date = whois_data.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        # Calculate age in days
        now = datetime.now(timezone.utc)
        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(tzinfo=timezone.utc)

        age_days = (now - creation_date).days

        # Score based on age
        if age_days < 30:
            return 1.0
        elif age_days < 180:
            return 0.6
        elif age_days < 365:
            return 0.3
        else:
            return 0.0

    except Exception:
        return 0.9 if _is_cloud_phishing(url) else 0.5
