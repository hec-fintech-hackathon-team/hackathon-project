"""WHOIS registrar risk signal - checks if registrar is high-risk."""

import tldextract
import whois

# High-risk registrars (case-insensitive matching)
HIGH_RISK_REGISTRARS = [
    "namecheap",
    "namesilo",
    "nicenic",
    "porkbun",
    "godaddy",
]


async def score(url: str, **ctx) -> float:
    """
    Score based on registrar reputation.

    High-risk registrar: 0.7
    Unknown/None: 0.5
    Trusted registrar: 0.0
    """
    try:
        extracted = tldextract.extract(url)
        domain = f"{extracted.domain}.{extracted.suffix}"

        # Try to get WHOIS from cache first
        whois_cache = ctx.get("whois_cache", {})
        whois_data = whois_cache.get(domain)

        if not whois_data:
            # Query WHOIS directly if not in cache
            whois_data = whois.whois(domain)

        if not whois_data or not whois_data.registrar:
            return 0.5

        registrar = whois_data.registrar.lower()

        # Check if registrar is in high-risk list
        for risky in HIGH_RISK_REGISTRARS:
            if risky in registrar:
                return 0.7

        return 0.0

    except Exception:
        return 0.5
