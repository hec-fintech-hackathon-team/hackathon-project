"""LLM module - generates French explanations for risk scores."""

import asyncio
import json
import logging
import os

import httpx

log = logging.getLogger(__name__)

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

# System prompt for LLMs
SYSTEM_PROMPT = """Tu es un analyste fraude expert. À partir des signaux d'analyse d'un site marchand, rédige 2 à 3 phrases concrètes en français expliquant POURQUOI ce site est dangereux pour effectuer un paiement.

Règles strictes :
- Les scores sont des indicateurs de risque de 0% à 100% : 100% = très suspect, 0% = normal. Ne les interprète JAMAIS comme des durées, des distances ou des valeurs brutes.
- "Âge du domaine à 90%" signifie que le domaine est TRÈS RÉCENT (enregistré depuis peu), pas qu'il a 0,9 jour.
- "Certificat TLS à 60%" signifie que le certificat est récent et suspect, pas qu'il a 0,6 jour.
- "Entropie à 100%" signifie que le nom de domaine est très suspect (aléatoire ou imite une marque).
- Explique en langage simple, comme si tu prévenais un ami. Ne mentionne pas de pourcentages ni de chiffres.
- Réponds uniquement avec du JSON valide : {"explanation": "..."}"""


def _fallback_explanation(risk_score: int, signals: dict[str, float]) -> str:
    """Generate a Python-based fallback explanation when LLM is unavailable."""
    if risk_score == 0:
        return "Site reconnu comme fiable — aucun signal de fraude détecté."

    if risk_score < 30:
        return "Ce site ne présente pas de signal de fraude significatif. Le paiement semble sûr."

    # For medium/high risk: show the top signals that actually have non-zero values
    top = [(k, v) for k, v in sorted(signals.items(), key=lambda x: x[1], reverse=True) if v > 0.05][:2]
    if not top:
        return f"Score de risque {risk_score}/100 — plusieurs indicateurs suspects détectés."

    labels = [SIGNAL_LABELS.get(k, k) for k, _ in top]
    return f"Score de risque {risk_score}/100 — facteurs principaux : {' et '.join(labels)}."


async def _call_cerebras(url: str, risk_score: int, signals: dict[str, float]) -> str:
    api_key = os.environ.get("CEREBRAS_API_KEY")
    if not api_key:
        raise ValueError("CEREBRAS_API_KEY not set")

    top_signals = sorted(signals.items(), key=lambda x: x[1], reverse=True)[:3]
    top_str = ", ".join(f"{SIGNAL_LABELS.get(k, k)} ({v:.2f})" for k, v in top_signals)
    user_message = f"""URL analysée : {url}
Score de risque : {risk_score}/100
Signaux les plus élevés : {top_str}
Tous les signaux : {json.dumps(signals, indent=2)}"""

    payload = {
        "model": "llama3.1-8b",
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_message},
        ],
    }

    async with httpx.AsyncClient() as client:
        response = await client.post(
            "https://api.cerebras.ai/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=8.0,
        )
        response.raise_for_status()
        data = response.json()
        content = data["choices"][0]["message"]["content"]
        result = json.loads(content)
        return result.get("explanation", _fallback_explanation(risk_score, signals))


async def _call_mistral(url: str, risk_score: int, signals: dict[str, float]) -> str:
    """Call Mistral API to generate explanation."""
    api_key = os.environ.get("MISTRAL_API_KEY")
    if not api_key:
        raise ValueError("MISTRAL_API_KEY not set")

    signal_descriptions = {
        "domain_entropy":       ("Entropie / usurpation de marque", "nom de domaine aléatoire ou imitant une marque connue"),
        "domain_age_days":      ("Âge du domaine", "domaine très récemment enregistré (quelques jours/semaines)"),
        "whois_registrar_risk": ("Risque registrar", "registrar connu pour héberger des sites frauduleux"),
        "tls_cert_age_days":    ("Âge du certificat TLS", "certificat SSL émis très récemment"),
        "semantic_similarity":  ("Similarité sémantique", "contenu similaire à des sites de phishing connus"),
        "url_fuzzy_hash_score": ("Hash URL", "URL similaire à une URL de phishing référencée"),
        "redirect_chain_depth": ("Redirections", "chaîne de redirections anormalement longue"),
    }
    top_signals = sorted(signals.items(), key=lambda x: x[1], reverse=True)[:3]
    signal_lines = []
    for k, v in top_signals:
        label, meaning = signal_descriptions.get(k, (k, k))
        pct = int(v * 100)
        signal_lines.append(f"- {label} : {pct}% de risque ({meaning})")
    signal_context = "\n".join(signal_lines)
    user_message = f"""URL analysée : {url}
Score global : {risk_score}/100

ATTENTION : les valeurs sont des SCORES DE RISQUE normalisés (0% = aucun risque, 100% = risque maximal). Ce ne sont PAS des durées ou valeurs brutes.

Signaux déclenchés :
{signal_context}"""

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

    # Build human-readable signal descriptions with correct interpretation
    signal_descriptions = {
        "domain_entropy":       ("Entropie / usurpation de marque", "nom de domaine aléatoire ou imitant une marque connue"),
        "domain_age_days":      ("Âge du domaine", "domaine très récemment enregistré (quelques jours/semaines)"),
        "whois_registrar_risk": ("Risque registrar", "registrar connu pour héberger des sites frauduleux"),
        "tls_cert_age_days":    ("Âge du certificat TLS", "certificat SSL émis très récemment"),
        "semantic_similarity":  ("Similarité sémantique", "contenu similaire à des sites de phishing connus"),
        "url_fuzzy_hash_score": ("Hash URL", "URL similaire à une URL de phishing référencée"),
        "redirect_chain_depth": ("Redirections", "chaîne de redirections anormalement longue"),
    }

    top_signals = sorted(signals.items(), key=lambda x: x[1], reverse=True)[:3]
    signal_lines = []
    for k, v in top_signals:
        label, meaning = signal_descriptions.get(k, (k, k))
        pct = int(v * 100)
        signal_lines.append(f"- {label} : {pct}% de risque ({meaning})")
    signal_context = "\n".join(signal_lines)

    user_message = f"""Tu es un analyste fraude. En 2-3 phrases courtes en français, explique CONCRÈTEMENT pourquoi ce site est dangereux pour effectuer un paiement.

ATTENTION : les valeurs ci-dessous sont des SCORES DE RISQUE normalisés de 0% (aucun risque) à 100% (risque maximal). Ce ne sont PAS des valeurs brutes (pas des durées, pas des distances).

URL analysée : {url}
Score global : {risk_score}/100

Signaux déclenchés (les plus élevés) :
{signal_context}

Interprète correctement ces scores et explique le danger en français simple, comme si tu prévenais un ami. Ne mentionne jamais de valeurs numériques brutes. Réponds uniquement avec le texte de l'explication, sans JSON, sans titre, sans bullet points."""

    payload = {
        "model": model,
        "prompt": user_message,
        "stream": False,
    }

    async with httpx.AsyncClient() as client:
        response = await client.post(
            f"{base_url}/api/generate",
            json=payload,
            timeout=15.0,
        )
        response.raise_for_status()

        data = response.json()
        text = (data.get("response") or "").strip()
        if text:
            return text
        raise ValueError("empty response from Ollama")


async def explain(url: str, risk_score: int, signals: dict[str, float]) -> str:
    """
    Generate a French explanation for the risk analysis.

    Tries Mistral → Ollama → Python fallback, in that order.
    """
    # Skip LLM for low-risk sites — not worth the latency
    if risk_score < 30:
        return _fallback_explanation(risk_score, signals)

    # 1. Try Cerebras (fast inference, ~300 ms)
    if os.environ.get("CEREBRAS_API_KEY"):
        try:
            log.info("[llm] trying Cerebras for %s (score=%d)", url, risk_score)
            result = await asyncio.wait_for(
                _call_cerebras(url, risk_score, signals),
                timeout=8.0,
            )
            log.info("[llm] Cerebras OK")
            return result
        except Exception as e:
            log.warning("[llm] Cerebras failed: %s — trying Mistral", e)

    # 2. Try Mistral (3s hard timeout)
    if os.environ.get("MISTRAL_API_KEY"):
        try:
            log.info("[llm] trying Mistral for %s (score=%d)", url, risk_score)
            result = await asyncio.wait_for(
                _call_mistral(url, risk_score, signals),
                timeout=3.0,
            )
            log.info("[llm] Mistral OK")
            return result
        except Exception as e:
            log.warning("[llm] Mistral failed: %s — trying Ollama", e)

    # 2. Try Ollama on localhost:11434 (15s — local models are slow)
    ollama_url = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
    log.info("[llm] trying Ollama at %s (score=%d)", ollama_url, risk_score)
    try:
        result = await asyncio.wait_for(
            _call_ollama(url, risk_score, signals),
            timeout=15.0,
        )
        log.info("[llm] Ollama OK")
        return result
    except Exception as e:
        log.warning("[llm] Ollama failed: %s — using Python fallback", e)

    # 3. Python fallback
    log.info("[llm] using Python fallback")
    return _fallback_explanation(risk_score, signals)
