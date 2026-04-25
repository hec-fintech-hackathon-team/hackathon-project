"""Domain age signal - checks how old the domain is via WHOIS."""

from datetime import datetime, timezone
from typing import Any

import tldextract
import whois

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

        # Check cache first
        if domain in _cache:
            whois_data = _cache[domain]
        else:
            # Query WHOIS and cache result
            whois_data = whois.whois(domain)
            _cache[domain] = whois_data

        if not whois_data or not whois_data.creation_date:
            return 0.5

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
        return 0.5
