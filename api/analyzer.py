"""Analyzer module - orchestrates all signals and computes risk score."""

import asyncio
import os
from pathlib import Path
from typing import Any

import tldextract

from .signals import domain_age, whois_risk, tls, fuzzy_hash, redirects, domain_entropy

# ── Trusted domain whitelist ──────────────────────────────────────────────────
_WHITELIST_PATH = Path(__file__).parent.parent / "data" / "trusted_domains.txt"


def _load_whitelist() -> frozenset[str]:
    try:
        lines = _WHITELIST_PATH.read_text(encoding="utf-8").splitlines()
        return frozenset(
            line.strip().lower()
            for line in lines
            if line.strip() and not line.startswith("#")
        )
    except Exception:
        return frozenset()


_TRUSTED_DOMAINS: frozenset[str] = _load_whitelist()


def is_trusted(url: str) -> bool:
    """Return True if the URL's registered domain is in the whitelist."""
    try:
        ext = tldextract.extract(url)
        registered = f"{ext.domain}.{ext.suffix}".lower()
        return registered in _TRUSTED_DOMAINS
    except Exception:
        return False

# Default weights (must sum to 1.0)
DEFAULT_WEIGHTS = {
    "semantic_similarity":  0.10,  # requires corpus — minimised when empty
    "domain_age_days":      0.25,  # reliable signal from WHOIS
    "whois_registrar_risk": 0.10,
    "tls_cert_age_days":    0.15,
    "url_fuzzy_hash_score": 0.05,  # requires corpus — minimised when empty
    "redirect_chain_depth": 0.05,
    "domain_entropy":       0.30,  # brand impersonation + DGA — always available
}

# Env var mappings for weight overrides
WEIGHT_ENV_VARS = {
    "semantic_similarity": "W_SEMANTIC",
    "domain_age_days": "W_DOMAIN_AGE",
    "whois_registrar_risk": "W_WHOIS",
    "tls_cert_age_days": "W_TLS",
    "url_fuzzy_hash_score": "W_FUZZY",
    "redirect_chain_depth": "W_REDIRECT",
    "domain_entropy": "W_ENTROPY",
}


def _get_weights() -> dict[str, float]:
    """Get weights from environment or defaults, normalized to sum to 1.0."""
    weights = DEFAULT_WEIGHTS.copy()

    # Check for env var overrides
    has_overrides = False
    for signal, env_var in WEIGHT_ENV_VARS.items():
        value = os.environ.get(env_var)
        if value is not None and value != "":
            try:
                weights[signal] = float(value)
                has_overrides = True
            except ValueError:
                pass

    # Normalize if overrides were provided
    if has_overrides:
        total = sum(weights.values())
        if total > 0:
            weights = {k: v / total for k, v in weights.items()}

    return weights


def _compute_risk_level(score: int) -> str:
    """Convert numeric score to risk level."""
    if score < 30:
        return "LOW"
    elif score < 70:
        return "MEDIUM"
    else:
        return "HIGH"


async def analyze(url: str, semantic_score: float | None = None) -> dict[str, Any]:
    # Fast path: whitelisted domain — skip all signals
    if is_trusted(url):
        zero_signals = {k: 0.0 for k in DEFAULT_WEIGHTS}
        return {
            "url": str(url),
            "risk_score": 0,
            "risk_level": "LOW",
            "signals": zero_signals,
            "trusted": True,
        }
    """
    Analyze a URL and compute risk score.

    Args:
        url: The URL to analyze
        semantic_score: Optional pre-computed semantic similarity score
                       (provided by vector_store/semantic.py from Track B)

    Returns:
        Dict with url, risk_score, risk_level, signals (without explanation)
    """
    # Pre-compute WHOIS once to warm the cache shared between domain_age and whois_risk
    try:
        domain_age_score = await domain_age.score(url)
    except Exception:
        domain_age_score = 0.5
    whois_cache = domain_age.get_cache()
    ctx = {"whois_cache": whois_cache}

    # Run remaining signals concurrently
    results = await asyncio.gather(
        _get_semantic_score(url, semantic_score),
        whois_risk.score(url, **ctx),
        tls.score(url, **ctx),
        fuzzy_hash.score(url, **ctx),
        redirects.score(url, **ctx),
        domain_entropy.score(url, **ctx),
        return_exceptions=True,
    )

    signal_names = [
        "semantic_similarity",
        "whois_registrar_risk",
        "tls_cert_age_days",
        "url_fuzzy_hash_score",
        "redirect_chain_depth",
        "domain_entropy",
    ]

    signals = {"domain_age_days": float(domain_age_score) if not isinstance(domain_age_score, Exception) else 0.0}
    for name, result in zip(signal_names, results):
        if isinstance(result, Exception):
            signals[name] = 0.0
        else:
            signals[name] = float(result)

    # Compute weighted score
    weights = _get_weights()
    weighted_sum = sum(signals[k] * weights[k] for k in weights)

    # Scale to 0-100 and clamp
    risk_score = max(0, min(100, round(weighted_sum * 100)))

    # Rule override: extreme domain suspicion (brand impersonation + cloud hosting)
    # guarantees HIGH even without a seeded corpus.
    if signals.get("domain_entropy", 0) >= 0.95 and signals.get("domain_age_days", 0) >= 0.80:
        risk_score = max(risk_score, 75)

    risk_level = _compute_risk_level(risk_score)

    return {
        "url": str(url),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "signals": signals,
    }


async def _get_semantic_score(url: str, provided_score: float | None) -> float:
    """
    Get semantic similarity score.

    If provided_score is given, use it directly.
    Otherwise, try to import and use the semantic module from Track B.
    Falls back to 0.0 if not available.
    """
    if provided_score is not None:
        return provided_score

    try:
        from .signals import semantic
        return await semantic.score(url)
    except ImportError:
        # Track B module not available yet
        return 0.0
    except Exception:
        return 0.0
