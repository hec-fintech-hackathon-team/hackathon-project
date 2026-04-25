"""Unit tests for score fusion logic in analyzer."""

import pytest
from unittest.mock import patch, AsyncMock
import os


class TestScoreFusion:
    """Tests for score fusion calculations."""

    @pytest.mark.asyncio
    async def test_all_signals_zero_returns_zero_score(self):
        """All signals at 0.0 should produce risk_score = 0."""
        from api import analyzer

        # Mock all signals to return 0.0
        with patch.object(analyzer.domain_age, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.whois_risk, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.tls, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.fuzzy_hash, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.redirects, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.domain_entropy, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.domain_age, "get_cache", return_value={}):

            result = await analyzer.analyze("https://example.com", semantic_score=0.0)

        assert result["risk_score"] == 0
        assert result["risk_level"] == "LOW"

    @pytest.mark.asyncio
    async def test_all_signals_one_returns_max_score(self):
        """All signals at 1.0 should produce risk_score = 100."""
        from api import analyzer

        # Mock all signals to return 1.0
        with patch.object(analyzer.domain_age, "score", new=AsyncMock(return_value=1.0)), \
             patch.object(analyzer.whois_risk, "score", new=AsyncMock(return_value=1.0)), \
             patch.object(analyzer.tls, "score", new=AsyncMock(return_value=1.0)), \
             patch.object(analyzer.fuzzy_hash, "score", new=AsyncMock(return_value=1.0)), \
             patch.object(analyzer.redirects, "score", new=AsyncMock(return_value=1.0)), \
             patch.object(analyzer.domain_entropy, "score", new=AsyncMock(return_value=1.0)), \
             patch.object(analyzer.domain_age, "get_cache", return_value={}):

            result = await analyzer.analyze("https://example.com", semantic_score=1.0)

        assert result["risk_score"] == 100
        assert result["risk_level"] == "HIGH"

    @pytest.mark.asyncio
    async def test_medium_signals_returns_medium_score(self):
        """Signals at 0.5 should produce medium risk_score (~50)."""
        from api import analyzer

        # Mock all signals to return 0.5
        with patch.object(analyzer.domain_age, "score", new=AsyncMock(return_value=0.5)), \
             patch.object(analyzer.whois_risk, "score", new=AsyncMock(return_value=0.5)), \
             patch.object(analyzer.tls, "score", new=AsyncMock(return_value=0.5)), \
             patch.object(analyzer.fuzzy_hash, "score", new=AsyncMock(return_value=0.5)), \
             patch.object(analyzer.redirects, "score", new=AsyncMock(return_value=0.5)), \
             patch.object(analyzer.domain_entropy, "score", new=AsyncMock(return_value=0.5)), \
             patch.object(analyzer.domain_age, "get_cache", return_value={}):

            result = await analyzer.analyze("https://example.com", semantic_score=0.5)

        assert result["risk_score"] == 50
        assert result["risk_level"] == "MEDIUM"

    @pytest.mark.asyncio
    async def test_weights_sum_to_one(self):
        """Default weights should sum to 1.0."""
        from api.analyzer import DEFAULT_WEIGHTS

        assert abs(sum(DEFAULT_WEIGHTS.values()) - 1.0) < 0.001

    def test_custom_weights_are_normalized(self):
        """Custom weights from env vars should be normalized."""
        from api import analyzer

        # Set custom weights that don't sum to 1.0
        with patch.dict(os.environ, {
            "W_SEMANTIC": "0.5",
            "W_DOMAIN_AGE": "0.5",
            "W_WHOIS": "0.5",
            "W_TLS": "0.5",
            "W_FUZZY": "0.5",
            "W_REDIRECT": "0.5",
            "W_ENTROPY": "0.5",
        }):
            weights = analyzer._get_weights()

        # Should be normalized to sum to 1.0
        assert abs(sum(weights.values()) - 1.0) < 0.001

    @pytest.mark.asyncio
    async def test_risk_level_boundaries(self):
        """Test risk level boundaries: <30=LOW, 30-69=MEDIUM, >=70=HIGH."""
        from api.analyzer import _compute_risk_level

        # LOW boundary
        assert _compute_risk_level(0) == "LOW"
        assert _compute_risk_level(29) == "LOW"

        # MEDIUM boundary
        assert _compute_risk_level(30) == "MEDIUM"
        assert _compute_risk_level(50) == "MEDIUM"
        assert _compute_risk_level(69) == "MEDIUM"

        # HIGH boundary
        assert _compute_risk_level(70) == "HIGH"
        assert _compute_risk_level(100) == "HIGH"

    @pytest.mark.asyncio
    async def test_signals_dict_has_all_keys(self):
        """Result signals dict should have all 7 signal keys."""
        from api import analyzer

        expected_keys = {
            "semantic_similarity",
            "domain_age_days",
            "whois_registrar_risk",
            "tls_cert_age_days",
            "url_fuzzy_hash_score",
            "redirect_chain_depth",
            "domain_entropy",
        }

        with patch.object(analyzer.domain_age, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.whois_risk, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.tls, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.fuzzy_hash, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.redirects, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.domain_entropy, "score", new=AsyncMock(return_value=0.0)), \
             patch.object(analyzer.domain_age, "get_cache", return_value={}):

            result = await analyzer.analyze("https://example.com", semantic_score=0.0)

        assert set(result["signals"].keys()) == expected_keys

    @pytest.mark.asyncio
    async def test_signal_values_are_floats(self):
        """All signal values should be floats between 0.0 and 1.0."""
        from api import analyzer

        with patch.object(analyzer.domain_age, "score", new=AsyncMock(return_value=0.5)), \
             patch.object(analyzer.whois_risk, "score", new=AsyncMock(return_value=0.5)), \
             patch.object(analyzer.tls, "score", new=AsyncMock(return_value=0.5)), \
             patch.object(analyzer.fuzzy_hash, "score", new=AsyncMock(return_value=0.5)), \
             patch.object(analyzer.redirects, "score", new=AsyncMock(return_value=0.5)), \
             patch.object(analyzer.domain_entropy, "score", new=AsyncMock(return_value=0.5)), \
             patch.object(analyzer.domain_age, "get_cache", return_value={}):

            result = await analyzer.analyze("https://example.com", semantic_score=0.5)

        for key, value in result["signals"].items():
            assert isinstance(value, float), f"{key} is not a float"
            assert 0.0 <= value <= 1.0, f"{key} is out of range: {value}"
