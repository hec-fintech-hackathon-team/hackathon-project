"""Integration tests for FraudLens API endpoints."""

import pytest
from unittest.mock import patch, AsyncMock
from fastapi.testclient import TestClient

import respx
from httpx import Response


@pytest.fixture
def client():
    """Create test client with mocked dependencies."""
    from api.main import app
    return TestClient(app)


@pytest.fixture
def mock_all_signals():
    """Mock all signals to avoid network calls."""
    from api import analyzer

    with patch.object(analyzer.domain_age, "score", new=AsyncMock(return_value=0.8)), \
         patch.object(analyzer.whois_risk, "score", new=AsyncMock(return_value=0.5)), \
         patch.object(analyzer.tls, "score", new=AsyncMock(return_value=0.6)), \
         patch.object(analyzer.fuzzy_hash, "score", new=AsyncMock(return_value=0.3)), \
         patch.object(analyzer.redirects, "score", new=AsyncMock(return_value=0.2)), \
         patch.object(analyzer.domain_entropy, "score", new=AsyncMock(return_value=0.4)), \
         patch.object(analyzer.domain_age, "get_cache", return_value={}):
        yield


class TestHealthEndpoint:
    """Tests for GET /health."""

    def test_health_returns_ok(self, client):
        """Health endpoint should return status ok."""
        response = client.get("/health")

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert "qdrant" in data
        assert "corpus_size" in data


class TestAnalyzeEndpoint:
    """Tests for POST /analyze."""

    def test_analyze_valid_url_returns_response(self, client, mock_all_signals):
        """Valid URL should return proper response schema."""
        response = client.post(
            "/analyze",
            json={"url": "https://example.com"}
        )

        assert response.status_code == 200
        data = response.json()

        # Check required fields
        assert "url" in data
        assert "risk_score" in data
        assert "risk_level" in data
        assert "signals" in data
        assert "explanation" in data
        assert "processing_ms" in data

        # Check types
        assert isinstance(data["risk_score"], int)
        assert 0 <= data["risk_score"] <= 100
        assert data["risk_level"] in ["LOW", "MEDIUM", "HIGH"]
        assert isinstance(data["signals"], dict)
        assert len(data["signals"]) == 7

    def test_analyze_invalid_url_returns_422(self, client):
        """Invalid URL should return 422 validation error."""
        response = client.post(
            "/analyze",
            json={"url": "not-a-valid-url"}
        )

        assert response.status_code == 422

    def test_analyze_missing_url_returns_422(self, client):
        """Missing URL field should return 422."""
        response = client.post(
            "/analyze",
            json={}
        )

        assert response.status_code == 422

    def test_analyze_high_risk_url(self, client):
        """High risk signals should return HIGH risk level."""
        from api import analyzer

        # Mock high-risk signals (including semantic via _get_semantic_score)
        with patch.object(analyzer.domain_age, "score", new=AsyncMock(return_value=1.0)), \
             patch.object(analyzer.whois_risk, "score", new=AsyncMock(return_value=0.7)), \
             patch.object(analyzer.tls, "score", new=AsyncMock(return_value=1.0)), \
             patch.object(analyzer.fuzzy_hash, "score", new=AsyncMock(return_value=0.8)), \
             patch.object(analyzer.redirects, "score", new=AsyncMock(return_value=1.0)), \
             patch.object(analyzer.domain_entropy, "score", new=AsyncMock(return_value=0.9)), \
             patch.object(analyzer.domain_age, "get_cache", return_value={}), \
             patch.object(analyzer, "_get_semantic_score", new=AsyncMock(return_value=1.0)):

            response = client.post(
                "/analyze",
                json={"url": "https://apple-support-payments.xyz"}
            )

        assert response.status_code == 200
        data = response.json()
        assert data["risk_level"] == "HIGH"
        assert data["risk_score"] >= 70

    def test_analyze_low_risk_url(self, client):
        """Low risk signals should return LOW risk level."""
        from api import analyzer

        # Mock low-risk signals
        with patch.object(analyzer.domain_age, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.whois_risk, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.tls, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.fuzzy_hash, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.redirects, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.domain_entropy, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.domain_age, "get_cache", return_value={}):

            response = client.post(
                "/analyze",
                json={"url": "https://google.com"}
            )

        assert response.status_code == 200
        data = response.json()
        assert data["risk_level"] == "LOW"
        assert data["risk_score"] < 30

    def test_analyze_returns_all_signal_keys(self, client, mock_all_signals):
        """Response should include all 7 signal keys."""
        response = client.post(
            "/analyze",
            json={"url": "https://example.com"}
        )

        assert response.status_code == 200
        data = response.json()

        expected_keys = {
            "semantic_similarity",
            "domain_age_days",
            "whois_registrar_risk",
            "tls_cert_age_days",
            "url_fuzzy_hash_score",
            "redirect_chain_depth",
            "domain_entropy",
        }

        assert set(data["signals"].keys()) == expected_keys

    def test_analyze_returns_french_explanation(self, client, mock_all_signals):
        """Explanation should be in French (contains French keywords)."""
        response = client.post(
            "/analyze",
            json={"url": "https://example.com"}
        )

        assert response.status_code == 200
        data = response.json()

        # Check for French keywords in fallback explanation
        explanation = data["explanation"].lower()
        french_keywords = ["score", "risque", "facteurs", "domaine", "certificat"]
        assert any(kw in explanation for kw in french_keywords)


class TestCORS:
    """Tests for CORS configuration."""

    def test_cors_headers_present(self, client):
        """CORS headers should be present in response."""
        response = client.options(
            "/analyze",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "POST",
            }
        )

        # CORS should allow the origin (either * or the specific origin)
        cors_origin = response.headers.get("access-control-allow-origin")
        assert cors_origin is not None
        assert cors_origin in ["*", "http://localhost:3000"]


class TestResponseSchema:
    """Tests for response schema validation."""

    def test_response_matches_pydantic_model(self, client, mock_all_signals):
        """Response should match AnalyzeResponse schema."""
        from api.schema import AnalyzeResponse

        response = client.post(
            "/analyze",
            json={"url": "https://example.com"}
        )

        assert response.status_code == 200
        data = response.json()

        # Should be able to create a valid AnalyzeResponse from the data
        model = AnalyzeResponse(**data)

        assert model.url == "https://example.com/"
        assert 0 <= model.risk_score <= 100
        assert model.risk_level in ["LOW", "MEDIUM", "HIGH"]
        assert len(model.signals) == 7
        assert isinstance(model.explanation, str)
        assert isinstance(model.processing_ms, int)
