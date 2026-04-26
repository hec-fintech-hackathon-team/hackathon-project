"""Pure math tests for score fusion in analyzer.py. No network calls."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
from unittest.mock import patch, AsyncMock


# ── weight validation ─────────────────────────────────────────────────────────

class TestWeights:
    def test_default_weights_sum_to_one(self):
        from api.analyzer import DEFAULT_WEIGHTS
        assert sum(DEFAULT_WEIGHTS.values()) == pytest.approx(1.0)

    def test_seven_signals_defined(self):
        from api.analyzer import DEFAULT_WEIGHTS
        expected = {
            "semantic_similarity", "domain_age_days", "whois_registrar_risk",
            "tls_cert_age_days", "url_fuzzy_hash_score", "redirect_chain_depth",
            "domain_entropy",
        }
        assert set(DEFAULT_WEIGHTS.keys()) == expected

    def test_all_weights_are_positive(self):
        from api.analyzer import DEFAULT_WEIGHTS
        for key, val in DEFAULT_WEIGHTS.items():
            assert val > 0, f"Weight for '{key}' must be positive"

    def test_env_overrides_normalized_to_one(self):
        from api.analyzer import _get_weights
        env = {
            "W_SEMANTIC": "3.0", "W_DOMAIN_AGE": "1.0", "W_WHOIS": "1.0",
            "W_TLS": "1.0", "W_FUZZY": "1.0", "W_REDIRECT": "1.0", "W_ENTROPY": "1.0",
        }
        with patch.dict("os.environ", env):
            weights = _get_weights()
        assert sum(weights.values()) == pytest.approx(1.0)

    def test_partial_override_still_sums_to_one(self):
        from api.analyzer import _get_weights
        with patch.dict("os.environ", {"W_SEMANTIC": "0.99"}):
            weights = _get_weights()
        assert sum(weights.values()) == pytest.approx(1.0)

    def test_invalid_env_value_uses_default(self):
        from api.analyzer import _get_weights, DEFAULT_WEIGHTS
        with patch.dict("os.environ", {"W_SEMANTIC": "not-a-number"}):
            weights = _get_weights()
        assert weights["semantic_similarity"] == DEFAULT_WEIGHTS["semantic_similarity"]

    def test_empty_env_value_uses_default(self):
        from api.analyzer import _get_weights, DEFAULT_WEIGHTS
        with patch.dict("os.environ", {"W_SEMANTIC": ""}):
            weights = _get_weights()
        assert weights["semantic_similarity"] == DEFAULT_WEIGHTS["semantic_similarity"]

    def test_mixed_valid_and_invalid_overrides(self):
        from api.analyzer import _get_weights
        with patch.dict("os.environ", {"W_SEMANTIC": "0.5", "W_FUZZY": "abc"}):
            weights = _get_weights()
        assert sum(weights.values()) == pytest.approx(1.0)

    def test_zero_total_overrides_does_not_crash(self):
        from api.analyzer import _get_weights
        env = {k: "0" for k in [
            "W_SEMANTIC", "W_DOMAIN_AGE", "W_WHOIS",
            "W_TLS", "W_FUZZY", "W_REDIRECT", "W_ENTROPY",
        ]}
        with patch.dict("os.environ", env):
            weights = _get_weights()
        # When total == 0, normalization is skipped — weights remain at 0
        # but the call must not raise (no division by zero).
        assert all(w == 0 for w in weights.values())


# ── risk level thresholds ─────────────────────────────────────────────────────

class TestRiskLevel:
    def test_score_0_is_low(self):
        from api.analyzer import _compute_risk_level
        assert _compute_risk_level(0) == "LOW"

    def test_score_29_is_low(self):
        from api.analyzer import _compute_risk_level
        assert _compute_risk_level(29) == "LOW"

    def test_score_30_is_medium(self):
        from api.analyzer import _compute_risk_level
        assert _compute_risk_level(30) == "MEDIUM"

    def test_score_69_is_medium(self):
        from api.analyzer import _compute_risk_level
        assert _compute_risk_level(69) == "MEDIUM"

    def test_score_70_is_high(self):
        from api.analyzer import _compute_risk_level
        assert _compute_risk_level(70) == "HIGH"

    def test_score_100_is_high(self):
        from api.analyzer import _compute_risk_level
        assert _compute_risk_level(100) == "HIGH"


# ── score fusion math ─────────────────────────────────────────────────────────

class TestScoreFusion:
    async def _run(self, value: float) -> dict:
        from api.analyzer import analyze
        with patch("api.signals.domain_age.score", new=AsyncMock(return_value=value)), \
             patch("api.signals.whois_risk.score", new=AsyncMock(return_value=value)), \
             patch("api.signals.tls.score", new=AsyncMock(return_value=value)), \
             patch("api.signals.fuzzy_hash.score", new=AsyncMock(return_value=value)), \
             patch("api.signals.redirects.score", new=AsyncMock(return_value=value)), \
             patch("api.signals.domain_entropy.score", new=AsyncMock(return_value=value)), \
             patch("api.signals.semantic.score", new=AsyncMock(return_value=value)):
            return await analyze("https://fusion-test.com")

    async def test_all_signals_zero_gives_score_zero(self):
        assert (await self._run(0.0))["risk_score"] == 0

    async def test_all_signals_one_gives_score_100(self):
        assert (await self._run(1.0))["risk_score"] == 100

    async def test_all_signals_half_gives_score_50(self):
        assert (await self._run(0.5))["risk_score"] == 50

    async def test_score_is_integer(self):
        assert isinstance((await self._run(0.42))["risk_score"], int)

    async def test_weighted_sum_matches_formula(self):
        from api.analyzer import DEFAULT_WEIGHTS
        signal_val = 0.7
        expected = round(sum(w * signal_val for w in DEFAULT_WEIGHTS.values()) * 100)
        assert (await self._run(signal_val))["risk_score"] == expected

    async def test_result_has_all_signal_keys(self):
        from api.analyzer import DEFAULT_WEIGHTS
        result = await self._run(0.5)
        assert set(result["signals"].keys()) == set(DEFAULT_WEIGHTS.keys())

    async def test_score_clamped_when_signal_exceeds_one(self):
        # Signal returning >1.0 (out-of-spec) should still produce a score ≤ 100.
        result = await self._run(2.5)
        assert result["risk_score"] == 100

    async def test_score_clamped_when_signal_below_zero(self):
        result = await self._run(-0.5)
        assert result["risk_score"] == 0

    async def test_risk_level_consistent_with_score(self):
        from api.analyzer import _compute_risk_level
        result = await self._run(0.5)
        assert result["risk_level"] == _compute_risk_level(result["risk_score"])

    async def test_signal_exception_degrades_to_zero(self):
        from api.analyzer import analyze
        # whois_risk is inside asyncio.gather(return_exceptions=True) → exception → 0.0
        with patch("api.signals.domain_age.score", new=AsyncMock(return_value=0.0)), \
             patch("api.signals.whois_risk.score", new=AsyncMock(side_effect=Exception("fail"))), \
             patch("api.signals.tls.score", new=AsyncMock(return_value=0.0)), \
             patch("api.signals.fuzzy_hash.score", new=AsyncMock(return_value=0.0)), \
             patch("api.signals.redirects.score", new=AsyncMock(return_value=0.0)), \
             patch("api.signals.domain_entropy.score", new=AsyncMock(return_value=0.0)), \
             patch("api.signals.semantic.score", new=AsyncMock(return_value=0.0)):
            result = await analyze("https://exception-test.com")
        assert result["risk_score"] == 0
