"""LLM module - generates French explanations for risk scores."""

import asyncio
import json
import os
from typing import Any

import httpx

# French labels for signals (used in fallback)
SIGNAL_LABELS = {
    "semantic_similarity": "similarité avec des fraudes connues",
    "domain_age_days": "domaine très récent",
    "whois_registrar_risk": "registrar à risque",
    "tls_cert_age_days": "certificat TLS récent",
    "url_fuzzy_hash_score": "URL similaire à du phishing connu",
    "redirect_chain_depth": "chaîne de redirections suspecte",
    "domain_entropy": "nom de domaine à entropie élevée (DGA)",
}

# System prompt for Mistral
SYSTEM_PROMPT = """Tu es un analyste fraude expert. À partir des signaux d'analyse d'un site marchand,
rédige UNE seule phrase en français expliquant les principaux facteurs de risque.
Sois précis et factuel. Ne dis jamais "je ne peux pas".
Réponds uniquement avec du JSON valide : {"explanation": "..."}"""


def _fallback_explanation(risk_score: int, signals: dict[str, float]) -> str:
    """Generate a Python-based fallback explanation when LLM is unavailable."""
    # Sort signals by score descending, take top 2
    top_2 = sorted(signals.items(), key=lambda x: x[1], reverse=True)[:2]

    labels = [SIGNAL_LABELS.get(k, k) for k, _ in top_2]

    return f"Score de risque {risk_score}/100 — facteurs principaux : {' et '.join(labels)}."


async def _call_mistral(url: str, risk_score: int, signals: dict[str, float]) -> str:
    """Call Mistral API to generate explanation."""
    api_key = os.environ.get("MISTRAL_API_KEY")
    if not api_key:
        raise ValueError("MISTRAL_API_KEY not set")

    user_message = f"""URL analysée : {url}
Score de risque : {risk_score}/100
Signaux détaillés : {json.dumps(signals, indent=2)}"""

    payload = {
        "model": "mistral-small-latest",
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_message},
        ],
    }

    async with httpx.AsyncClient() as client:
        response = await client.post(
            "https://api.mistral.ai/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=3.0,
        )
        response.raise_for_status()

        data = response.json()
        content = data["choices"][0]["message"]["content"]

        # Parse JSON response
        result = json.loads(content)
        return result.get("explanation", _fallback_explanation(risk_score, signals))


async def _call_ollama(url: str, risk_score: int, signals: dict[str, float]) -> str:
    """Call Ollama as fallback LLM."""
    base_url = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
    model = os.environ.get("OLLAMA_MODEL", "mistral")

    user_message = f"""URL analysée : {url}
Score de risque : {risk_score}/100
Signaux détaillés : {json.dumps(signals, indent=2)}"""

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_message},
        ],
        "stream": False,
        "format": "json",
    }

    async with httpx.AsyncClient() as client:
        response = await client.post(
            f"{base_url}/api/chat",
            json=payload,
            timeout=3.0,
        )
        response.raise_for_status()

        data = response.json()
        content = data["message"]["content"]

        # Parse JSON response
        result = json.loads(content)
        return result.get("explanation", _fallback_explanation(risk_score, signals))


async def explain(url: str, risk_score: int, signals: dict[str, float]) -> str:
    """
    Generate a French explanation for the risk analysis.

    Tries Mistral API first, then Ollama, then Python fallback.
    Hard timeout of 3 seconds on LLM calls.
    """
    try:
        # Try Mistral with 3s timeout
        if os.environ.get("MISTRAL_API_KEY"):
            return await asyncio.wait_for(
                _call_mistral(url, risk_score, signals),
                timeout=3.0
            )

        # Try Ollama with 3s timeout
        if os.environ.get("OLLAMA_BASE_URL"):
            return await asyncio.wait_for(
                _call_ollama(url, risk_score, signals),
                timeout=3.0
            )

        # No LLM configured, use fallback
        return _fallback_explanation(risk_score, signals)

    except asyncio.TimeoutError:
        # LLM took too long, use fallback
        return _fallback_explanation(risk_score, signals)
    except Exception:
        # Any other error, use fallback
        return _fallback_explanation(risk_score, signals)
