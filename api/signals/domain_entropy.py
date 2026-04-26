"""Domain entropy signal — DGA detection + brand impersonation + cloud phishing."""

import math
import re
from collections import Counter
from urllib.parse import urlparse

import tldextract

# Brands commonly impersonated in phishing (FR + EN)
_BRANDS = frozenset({
    # E-commerce
    "amazon", "amazone", "ebay", "aliexpress", "alibaba", "etsy",
    "walmart", "fnac", "cdiscount", "leboncoin",
    # Payments
    "paypal", "stripe", "visa", "mastercard",
    # Tech / social
    "google", "microsoft", "apple", "netflix", "facebook", "instagram",
    "twitter", "whatsapp", "telegram", "discord",
    # Banking FR
    "societegenerale", "socgen", "bnpparibas", "creditagricole", "lcl",
    "boursorama", "labanquepostale", "caissedepargne",
    # Banking EN / intl
    "wellsfargo", "chase", "bankofamerica", "citibank", "hsbc", "barclays",
    # Crypto
    "binance", "coinbase", "metamask", "ledger",
    # Logistics
    "dhl", "fedex", "ups", "colissimo", "chronopost", "laposte",
    # French gov
    "impots", "ameli", "cafonline",
})

# Cloud / serverless platforms used to host short-lived phishing pages
_CLOUD_SUFFIXES = frozenset({
    "run.app", "web.app", "vercel.app", "netlify.app",
    "pages.dev", "workers.dev", "azurewebsites.net",
    "azurestaticapps.net", "herokuapp.com", "firebaseapp.com",
    "ngrok.io", "ngrok-free.app", "glitch.me", "surge.sh", "github.io",
    "onrender.com", "fly.dev",
})


def _get_hostname(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except Exception:
        return ""


def _is_cloud_hosted(hostname: str) -> bool:
    h = hostname.lower()
    return any(h.endswith("." + s) or h == s for s in _CLOUD_SUFFIXES)


def _has_brand(hostname: str, domain: str) -> bool:
    """True if a known brand appears in the host but is NOT the legitimate brand domain."""
    h = hostname.lower()
    for brand in _BRANDS:
        if brand in h and domain.lower() != brand:
            return True
    return False


def _brand_impersonation_score(hostname: str, domain: str) -> float:
    h = hostname.lower()
    for brand in _BRANDS:
        if brand in h:
            if domain.lower() == brand:
                return 0.0  # amazon.com, paypal.com — legitimate
            return 0.7    # amazone-flash-deals.run.app — impersonation
    return 0.0


def _numeric_sequence_score(hostname: str) -> float:
    """Long numeric runs signal auto-generated / throwaway hostnames."""
    return 0.3 if re.search(r"\d{6,}", hostname) else 0.0


def _shannon_entropy(s: str) -> float:
    s = re.sub(r"[-._\d]", "", s)  # strip separators + digits
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


async def score(url: str, **ctx) -> float:
    """
    Multi-factor domain suspicion score.

    Combines:
    - Cloud hosting + brand impersonation  → 1.0 (hardcoded maximum)
    - Shannon entropy of domain labels (DGA detection)
    - Brand impersonation without cloud hosting
    - Long numeric sequences
    - Domain length penalty
    """
    try:
        extracted = tldextract.extract(url)
        domain = extracted.domain
        subdomain = extracted.subdomain or ""
        hostname = _get_hostname(url) or (f"{subdomain}.{domain}".lstrip(".") if subdomain else domain)

        # --- Cloud-hosted brand impersonation: maximum suspicion ---
        if _is_cloud_hosted(hostname) and _has_brand(hostname, domain):
            return 1.0

        # --- Brand impersonation (non-cloud) ---
        brand_s = _brand_impersonation_score(hostname, domain)

        # --- Numeric sequences ---
        numeric_s = _numeric_sequence_score(hostname)

        # --- Entropy: evaluate the most suspicious label ---
        labels = [p for p in hostname.split(".") if len(p) >= 4]
        if not labels and len(domain) >= 4:
            labels = [domain]

        if labels:
            max_entropy = max(_shannon_entropy(p) for p in labels)
            if max_entropy < 3.0:
                entropy_s = 0.0
            elif max_entropy < 4.0:
                entropy_s = 0.2
            elif max_entropy < 4.5:
                entropy_s = 0.5
            else:
                entropy_s = 1.0
        else:
            entropy_s = 0.0

        # --- Length penalty ---
        length_penalty = 0.2 if len(hostname) > 30 else 0.0

        # --- Combine ---
        combined = max(brand_s, entropy_s) + numeric_s + length_penalty
        return min(1.0, combined)

    except Exception:
        return 0.0
