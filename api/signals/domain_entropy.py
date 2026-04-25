"""Domain entropy signal - detects DGA-like domain names."""

import math
from collections import Counter

import tldextract


def _shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string."""
    s = s.replace("-", "").replace(".", "")
    if not s:
        return 0.0

    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


async def score(url: str, **ctx) -> float:
    """
    Score based on domain name entropy (DGA detection).

    Short domains (< 6 chars): 0.0 (not enough data)
    Entropy < 3.0: 0.0 (natural word)
    Entropy 3.0-3.9: 0.2
    Entropy 4.0-4.4: 0.5
    Entropy >= 4.5: 1.0 (DGA-like)

    Long domains (> 30 chars): +0.2 penalty (capped at 1.0)
    """
    try:
        extracted = tldextract.extract(url)
        domain = extracted.domain

        # Skip very short domains
        if len(domain) < 6:
            return 0.0

        entropy = _shannon_entropy(domain)

        # Base score from entropy
        if entropy < 3.0:
            base_score = 0.0
        elif entropy < 4.0:
            base_score = 0.2
        elif entropy < 4.5:
            base_score = 0.5
        else:
            base_score = 1.0

        # Add penalty for very long domains
        if len(domain) > 30:
            base_score += 0.2

        # Cap at 1.0
        return min(1.0, base_score)

    except Exception:
        return 0.0
