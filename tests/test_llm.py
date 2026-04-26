"""Tests for the LLM explanation layer (Mistral / Ollama / fallback)."""
import sys
import asyncio
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
from unittest.mock import patch, AsyncMock


SAMPLE_SIGNALS = {
    "semantic_similarity": 0.91,
    "domain_age_days": 0.85,
    "whois_registrar_risk": 0.40,
    "tls_cert_age_days": 0.55,
    "url_fuzzy_hash_score": 0.70,
    "redirect_chain_depth": 0.10,
    "domain_entropy": 0.65,
}


class TestFallbackExplanation:
    def test_contains_score(self):
        from api.llm import _fallback_explanation
        out = _fallback_explanation(87, SAMPLE_SIGNALS)
        assert "87" in out

    def test_is_french(self):
        from api.llm import _fallback_explanation
        out = _fallback_explanation(50, SAMPLE_SIGNALS)
        assert "Score" in out and "risque" in out

    def test_uses_top_signal_label(self):
        from api.llm import _fallback_explanation, SIGNAL_LABELS
        out = _fallback_explanation(80, SAMPLE_SIGNALS)
        # Top signal is semantic_similarity (0.91)
        assert SIGNAL_LABELS["semantic_similarity"] in out

    def test_handles_empty_signals(self):
        from api.llm import _fallback_explanation
        out = _fallback_explanation(0, {})
        assert isinstance(out, str) and len(out) > 0


_OLLAMA_UNAVAILABLE = AsyncMock(side_effect=ConnectionRefusedError("ollama not running"))


class TestExplainRouting:
    async def test_no_provider_uses_fallback(self):
        from api.llm import explain
        with patch.dict("os.environ", {}, clear=True), \
             patch("api.llm._call_ollama", new=_OLLAMA_UNAVAILABLE):
            out = await explain("https://x.com", 50, SAMPLE_SIGNALS)
        assert "50" in out

    async def test_mistral_exception_falls_to_ollama_then_fallback(self):
        from api.llm import explain
        with patch.dict("os.environ", {"MISTRAL_API_KEY": "fake"}, clear=True), \
             patch("api.llm._call_mistral", new=AsyncMock(side_effect=RuntimeError("boom"))), \
             patch("api.llm._call_ollama", new=_OLLAMA_UNAVAILABLE):
            out = await explain("https://x.com", 73, SAMPLE_SIGNALS)
        assert "73" in out and isinstance(out, str)

    async def test_mistral_timeout_falls_to_ollama_then_fallback(self):
        from api.llm import explain
        with patch.dict("os.environ", {"MISTRAL_API_KEY": "fake"}, clear=True), \
             patch("api.llm._call_mistral", new=AsyncMock(side_effect=asyncio.TimeoutError())), \
             patch("api.llm._call_ollama", new=_OLLAMA_UNAVAILABLE):
            out = await explain("https://x.com", 42, SAMPLE_SIGNALS)
        assert "42" in out

    async def test_mistral_success_returns_value(self):
        from api.llm import explain
        with patch.dict("os.environ", {"MISTRAL_API_KEY": "fake"}, clear=True), \
             patch("api.llm._call_mistral", new=AsyncMock(return_value="Phrase générée.")):
            out = await explain("https://x.com", 60, SAMPLE_SIGNALS)
        assert out == "Phrase générée."

    async def test_ollama_success_when_no_mistral(self):
        from api.llm import explain
        with patch.dict("os.environ", {}, clear=True), \
             patch("api.llm._call_ollama", new=AsyncMock(return_value="Ce site est dangereux.")):
            out = await explain("https://x.com", 80, SAMPLE_SIGNALS)
        assert out == "Ce site est dangereux."

    async def test_mistral_fails_ollama_succeeds(self):
        from api.llm import explain
        with patch.dict("os.environ", {"MISTRAL_API_KEY": "fake"}, clear=True), \
             patch("api.llm._call_mistral", new=AsyncMock(side_effect=RuntimeError())), \
             patch("api.llm._call_ollama", new=AsyncMock(return_value="Ollama a répondu.")):
            out = await explain("https://x.com", 70, SAMPLE_SIGNALS)
        assert out == "Ollama a répondu."
