"""Analyzer module - orchestrates all signals and computes risk score."""

import asyncio
import os
from typing import Any

from .signals import domain_age, whois_risk, tls, fuzzy_hash, redirects, domain_entropy

# Default weights (must sum to 1.0)
DEFAULT_WEIGHTS = {
    "semantic_similarity": 0.30,
    "domain_age_days": 0.20,
    "whois_registrar_risk": 0.10,
    "tls_cert_age_days": 0.10,
    "url_fuzzy_hash_score": 0.15,
    "redirect_chain_depth": 0.05,
    "domain_entropy": 0.10,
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
        if value:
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
    """
    Analyze a URL and compute risk score.

    Args:
        url: The URL to analyze
        semantic_score: Optional pre-computed semantic similarity score
                       (provided by vector_store/semantic.py from Track B)

    Returns:
        Dict with url, risk_score, risk_level, signals (without explanation)
    """
    # Pre-compute WHOIS for caching (shared between domain_age and whois_risk)
    # domain_age will cache it, whois_risk will read from ctx
    await domain_age.score(url)
    whois_cache = domain_age.get_cache()

    # Context for signals that need shared data
    ctx = {"whois_cache": whois_cache}

    # Run all signals concurrently
    results = await asyncio.gather(
        _get_semantic_score(url, semantic_score),
        domain_age.score(url, **ctx),
        whois_risk.score(url, **ctx),
        tls.score(url, **ctx),
        fuzzy_hash.score(url, **ctx),
        redirects.score(url, **ctx),
        domain_entropy.score(url, **ctx),
        return_exceptions=True,
    )

    # Map results to signal names, handle exceptions
    signal_names = [
        "semantic_similarity",
        "domain_age_days",
        "whois_registrar_risk",
        "tls_cert_age_days",
        "url_fuzzy_hash_score",
        "redirect_chain_depth",
        "domain_entropy",
    ]

    signals = {}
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
