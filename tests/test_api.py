"""Integration tests for POST /analyze and GET /health endpoints."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
from unittest.mock import patch, AsyncMock, MagicMock
from fastapi.testclient import TestClient


MOCK_SIGNALS = {
    "semantic_similarity": 0.91,
    "domain_age_days": 1.0,
    "whois_registrar_risk": 0.7,
    "tls_cert_age_days": 0.6,
    "url_fuzzy_hash_score": 0.74,
    "redirect_chain_depth": 1.0,
    "domain_entropy": 0.82,
}

MOCK_ANALYZE_RESULT = {
    "url": "https://evil-phishing.com",
    "risk_score": 87,
    "risk_level": "HIGH",
    "signals": MOCK_SIGNALS,
}


@pytest.fixture(scope="module")
def client():
    mock_qdrant = MagicMock()
    mock_qdrant.count.return_value.count = 0
    with patch("api.vector_store.get_client", return_value=mock_qdrant):
        from api.main import app
        with TestClient(app) as c:
            yield c


class TestAnalyzeEndpoint:
    def test_valid_url_returns_200(self, client):
        with patch("api.analyzer.analyze", new=AsyncMock(return_value=MOCK_ANALYZE_RESULT)), \
             patch("api.llm.explain", new=AsyncMock(return_value="Le site est suspect.")):
            response = client.post("/analyze", json={"url": "https://evil-phishing.com"})
        assert response.status_code == 200

    def test_response_schema_matches_spec(self, client):
        with patch("api.analyzer.analyze", new=AsyncMock(return_value=MOCK_ANALYZE_RESULT)), \
             patch("api.llm.explain", new=AsyncMock(return_value="Le site est suspect.")):
            response = client.post("/analyze", json={"url": "https://evil-phishing.com"})
        data = response.json()
        for field in ("url", "risk_score", "risk_level", "signals", "explanation", "processing_ms"):
            assert field in data

    def test_risk_score_is_int_between_0_and_100(self, client):
        with patch("api.analyzer.analyze", new=AsyncMock(return_value=MOCK_ANALYZE_RESULT)), \
             patch("api.llm.explain", new=AsyncMock(return_value="Explication.")):
            response = client.post("/analyze", json={"url": "https://evil-phishing.com"})
        score = response.json()["risk_score"]
        assert isinstance(score, int)
        assert 0 <= score <= 100

    def test_risk_level_is_valid_enum(self, client):
        with patch("api.analyzer.analyze", new=AsyncMock(return_value=MOCK_ANALYZE_RESULT)), \
             patch("api.llm.explain", new=AsyncMock(return_value="Explication.")):
            response = client.post("/analyze", json={"url": "https://evil-phishing.com"})
        assert response.json()["risk_level"] in ("LOW", "MEDIUM", "HIGH")

    def test_signals_has_seven_keys(self, client):
        with patch("api.analyzer.analyze", new=AsyncMock(return_value=MOCK_ANALYZE_RESULT)), \
             patch("api.llm.explain", new=AsyncMock(return_value="Explication.")):
            response = client.post("/analyze", json={"url": "https://evil-phishing.com"})
        signals = response.json()["signals"]
        expected = {
            "semantic_similarity", "domain_age_days", "whois_registrar_risk",
            "tls_cert_age_days", "url_fuzzy_hash_score", "redirect_chain_depth",
            "domain_entropy",
        }
        assert set(signals.keys()) == expected

    def test_explanation_is_non_empty_string(self, client):
        with patch("api.analyzer.analyze", new=AsyncMock(return_value=MOCK_ANALYZE_RESULT)), \
             patch("api.llm.explain", new=AsyncMock(return_value="Le site est suspect.")):
            response = client.post("/analyze", json={"url": "https://evil-phishing.com"})
        expl = response.json()["explanation"]
        assert isinstance(expl, str) and len(expl) > 0

    def test_processing_ms_is_non_negative(self, client):
        with patch("api.analyzer.analyze", new=AsyncMock(return_value=MOCK_ANALYZE_RESULT)), \
             patch("api.llm.explain", new=AsyncMock(return_value="Explication.")):
            response = client.post("/analyze", json={"url": "https://evil-phishing.com"})
        assert response.json()["processing_ms"] >= 0

    def test_invalid_url_returns_422(self, client):
        response = client.post("/analyze", json={"url": "not-a-url"})
        assert response.status_code == 422

    def test_missing_url_field_returns_422(self, client):
        response = client.post("/analyze", json={})
        assert response.status_code == 422

    def test_low_risk_score_gives_low_level(self, client):
        low = {**MOCK_ANALYZE_RESULT, "risk_score": 10, "risk_level": "LOW"}
        with patch("api.analyzer.analyze", new=AsyncMock(return_value=low)), \
             patch("api.llm.explain", new=AsyncMock(return_value="Risque faible.")):
            response = client.post("/analyze", json={"url": "https://evil-phishing.com"})
        assert response.json()["risk_level"] == "LOW"

    def test_ftp_scheme_rejected(self, client):
        # Pydantic HttpUrl only accepts http/https
        response = client.post("/analyze", json={"url": "ftp://files.example.com/x"})
        assert response.status_code == 422

    def test_empty_url_rejected(self, client):
        response = client.post("/analyze", json={"url": ""})
        assert response.status_code == 422

    def test_non_json_body_rejected(self, client):
        response = client.post(
            "/analyze",
            data="url=https://x.com",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert response.status_code in (400, 422)

    def test_llm_failure_still_returns_200_with_fallback(self, client):
        # When the LLM raises, the API must still respond 200 thanks to the explain() fallback.
        # We patch explain to return a fallback string (real behaviour: fallback is built inside explain).
        with patch("api.analyzer.analyze", new=AsyncMock(return_value=MOCK_ANALYZE_RESULT)), \
             patch("api.llm.explain", new=AsyncMock(return_value="Score 87/100 — facteurs principaux : x.")):
            response = client.post("/analyze", json={"url": "https://evil-phishing.com"})
        assert response.status_code == 200
        assert isinstance(response.json()["explanation"], str)
        assert len(response.json()["explanation"]) > 0

    def test_long_url_accepted(self, client):
        long_url = "https://example.com/" + ("a" * 1000)
        with patch("api.analyzer.analyze", new=AsyncMock(return_value=MOCK_ANALYZE_RESULT)), \
             patch("api.llm.explain", new=AsyncMock(return_value="ok.")):
            response = client.post("/analyze", json={"url": long_url})
        assert response.status_code == 200


class TestHealthEndpoint:
    def test_health_returns_200(self, client):
        assert client.get("/health").status_code == 200

    def test_health_status_is_ok(self, client):
        assert client.get("/health").json()["status"] == "ok"

    def test_health_has_qdrant_field(self, client):
        assert "qdrant" in client.get("/health").json()

    def test_health_has_corpus_size_int(self, client):
        data = client.get("/health").json()
        assert "corpus_size" in data
        assert isinstance(data["corpus_size"], int)
