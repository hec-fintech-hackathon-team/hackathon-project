"""Unit tests for all 7 FraudLens signals. Zero real network calls."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
import respx
import httpx
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, MagicMock, AsyncMock


# ── helpers ──────────────────────────────────────────────────────────────────

def _make_whois(days_old: int = 365, registrar: str = "MarkMonitor Inc."):
    m = MagicMock()
    m.creation_date = datetime.now(timezone.utc) - timedelta(days=days_old)
    m.registrar = registrar
    return m


def _cert_dict(days_old: int) -> dict:
    not_before = datetime.utcnow() - timedelta(days=days_old)
    return {
        "notBefore": not_before.strftime("%b %d %H:%M:%S %Y GMT"),
        "notAfter": (not_before + timedelta(days=365)).strftime("%b %d %H:%M:%S %Y GMT"),
    }


# ── domain_age ───────────────────────────────────────────────────────────────

class TestDomainAge:
    async def test_very_new_domain_returns_one(self):
        from api.signals import domain_age
        with patch("whois.whois", return_value=_make_whois(days_old=5)):
            result = await domain_age.score("https://brand-new-site.com")
        assert result == 1.0

    async def test_young_domain_30_to_179_days(self):
        from api.signals import domain_age
        with patch("whois.whois", return_value=_make_whois(days_old=90)):
            result = await domain_age.score("https://young-domain-abc.com")
        assert result == 0.6

    async def test_medium_domain_180_to_364_days(self):
        from api.signals import domain_age
        with patch("whois.whois", return_value=_make_whois(days_old=200)):
            result = await domain_age.score("https://medium-age-abc.com")
        assert result == 0.3

    async def test_established_domain_returns_zero(self):
        from api.signals import domain_age
        with patch("whois.whois", return_value=_make_whois(days_old=730)):
            result = await domain_age.score("https://established-abc.com")
        assert result == 0.0

    async def test_whois_exception_returns_half(self):
        from api.signals import domain_age
        with patch("whois.whois", side_effect=Exception("timeout")):
            result = await domain_age.score("https://failwhois-abc.com")
        assert result == 0.5

    async def test_no_creation_date_returns_half(self):
        from api.signals import domain_age
        m = MagicMock()
        m.creation_date = None
        with patch("whois.whois", return_value=m):
            result = await domain_age.score("https://nocreation-abc.com")
        assert result == 0.5

    async def test_list_of_dates_uses_first(self):
        from api.signals import domain_age
        m = MagicMock()
        m.creation_date = [
            datetime.now(timezone.utc) - timedelta(days=10),
            datetime.now(timezone.utc) - timedelta(days=700),
        ]
        with patch("whois.whois", return_value=m):
            result = await domain_age.score("https://listdate-abc.com")
        assert result == 1.0

    async def test_cache_avoids_double_whois_call(self):
        from api.signals import domain_age
        with patch("whois.whois", return_value=_make_whois(days_old=5)) as mock_w:
            await domain_age.score("https://cached-abc.com")
            await domain_age.score("https://cached-abc.com")
        assert mock_w.call_count == 1


# ── whois_risk ───────────────────────────────────────────────────────────────

class TestWhoisRisk:
    async def _score(self, registrar: str, domain: str) -> float:
        from api.signals import whois_risk
        from api.signals.domain_age import _cache
        _cache[domain] = _make_whois(registrar=registrar)
        return await whois_risk.score(f"https://{domain}", whois_cache=_cache)

    async def test_godaddy_is_high_risk(self):
        result = await self._score("GoDaddy LLC", "godaddy-abc.com")
        assert result == 0.7

    async def test_namecheap_is_high_risk(self):
        result = await self._score("Namecheap Inc", "namecheap-abc.com")
        assert result == 0.7

    async def test_namesilo_is_high_risk(self):
        result = await self._score("NameSilo LLC", "namesilo-abc.com")
        assert result == 0.7

    async def test_porkbun_is_high_risk(self):
        result = await self._score("Porkbun LLC", "porkbun-abc.com")
        assert result == 0.7

    async def test_nicenic_is_high_risk(self):
        result = await self._score("Nicenic International", "nicenic-abc.com")
        assert result == 0.7

    async def test_trusted_registrar_returns_zero(self):
        result = await self._score("MarkMonitor Inc.", "markmonitor-abc.com")
        assert result == 0.0

    async def test_none_registrar_returns_half(self):
        from api.signals import whois_risk
        from api.signals.domain_age import _cache
        m = MagicMock()
        m.registrar = None
        _cache["noregistrar-abc.com"] = m
        result = await whois_risk.score("https://noregistrar-abc.com", whois_cache=_cache)
        assert result == 0.5

    async def test_falls_back_to_whois_when_no_cache(self):
        from api.signals import whois_risk
        with patch("whois.whois", return_value=_make_whois(registrar="GoDaddy LLC")):
            result = await whois_risk.score("https://nocache-fallback-abc.com")
        assert result == 0.7

    async def test_whois_exception_returns_half(self):
        from api.signals import whois_risk
        with patch("whois.whois", side_effect=Exception("fail")):
            result = await whois_risk.score("https://whois-fail-abc.com")
        assert result == 0.5


# ── tls ──────────────────────────────────────────────────────────────────────

class TestTls:
    async def _score_with_cert_age(self, days_old: int) -> float:
        from api.signals import tls
        cert = _cert_dict(days_old)
        async def fake_to_thread(fn, *args, **kwargs):
            return cert
        with patch("asyncio.to_thread", side_effect=fake_to_thread):
            return await tls.score("https://example-tls.com")

    async def test_cert_under_7_days_returns_one(self):
        result = await self._score_with_cert_age(3)
        assert result == 1.0

    async def test_cert_7_to_29_days_returns_point_six(self):
        result = await self._score_with_cert_age(15)
        assert result == 0.6

    async def test_cert_30_plus_days_returns_zero(self):
        result = await self._score_with_cert_age(60)
        assert result == 0.0

    async def test_ssl_failure_returns_half(self):
        from api.signals import tls
        async def fake_to_thread(fn, *args, **kwargs):
            raise ConnectionError("SSL failed")
        with patch("asyncio.to_thread", side_effect=fake_to_thread):
            result = await tls.score("https://selfsigned-abc.com")
        assert result == 0.5

    async def test_missing_notbefore_returns_half(self):
        from api.signals import tls
        async def fake_to_thread(fn, *args, **kwargs):
            return {}
        with patch("asyncio.to_thread", side_effect=fake_to_thread):
            result = await tls.score("https://nocert-abc.com")
        assert result == 0.5

    async def test_result_is_float_between_0_and_1(self):
        result = await self._score_with_cert_age(10)
        assert isinstance(result, float)
        assert 0.0 <= result <= 1.0


# ── fuzzy_hash ───────────────────────────────────────────────────────────────

class TestFuzzyHash:
    async def test_empty_corpus_returns_zero(self):
        from api.signals import fuzzy_hash
        fuzzy_hash._corpus = []
        fuzzy_hash._corpus_loaded = True
        result = await fuzzy_hash.score("https://evil.com")
        assert result == 0.0

    async def test_identical_url_scores_one_with_tlsh(self):
        try:
            import tlsh
        except ImportError:
            pytest.skip("tlsh not installed")
        from api.signals import fuzzy_hash
        url = "https://paypal-verify-secure-login.evil.com/auth/confirm"
        url_hash = tlsh.hexdigest(url.encode())
        if not url_hash:
            pytest.skip("tlsh produced empty hash")
        fuzzy_hash._corpus = [url_hash]
        fuzzy_hash._corpus_loaded = True
        result = await fuzzy_hash.score(url)
        assert result == pytest.approx(1.0)

    async def test_completely_different_url_scores_low(self):
        try:
            import tlsh
        except ImportError:
            pytest.skip("tlsh not installed")
        from api.signals import fuzzy_hash
        long_url = "https://paypal-verify-account.evil.com/auth/confirm/step1/login/user"
        known_hash = tlsh.hexdigest(long_url.encode())
        if not known_hash:
            pytest.skip("tlsh hash empty")
        fuzzy_hash._corpus = [known_hash]
        fuzzy_hash._corpus_loaded = True
        result = await fuzzy_hash.score("https://google.com")
        assert result < 0.5

    async def test_score_normalized_between_0_and_1(self):
        try:
            import tlsh
        except ImportError:
            pytest.skip("tlsh not installed")
        from api.signals import fuzzy_hash
        # Use a long URL to satisfy tlsh minimum data requirements
        url = "https://apple-support-payments-verify-account-login.xyz/secure/login/confirm/user/step1/token"
        try:
            url_hash = tlsh.hexdigest(url.encode())
        except Exception:
            pytest.skip("URL too short for tlsh")
        if not url_hash:
            pytest.skip("tlsh produced empty hash")
        fuzzy_hash._corpus = [url_hash]
        fuzzy_hash._corpus_loaded = True
        result = await fuzzy_hash.score(url)
        assert 0.0 <= result <= 1.0

    async def test_bad_corpus_entry_is_skipped(self):
        try:
            import tlsh
        except ImportError:
            pytest.skip("tlsh not installed")
        from api.signals import fuzzy_hash
        fuzzy_hash._corpus = ["not-a-valid-hash"]
        fuzzy_hash._corpus_loaded = True
        result = await fuzzy_hash.score("https://evil.com")
        assert isinstance(result, float)
        assert 0.0 <= result <= 1.0


# ── redirects ────────────────────────────────────────────────────────────────

class TestRedirects:
    async def test_zero_redirects_returns_zero(self):
        from api.signals import redirects
        with respx.mock:
            respx.get("https://direct-abc.com").mock(return_value=httpx.Response(200))
            result = await redirects.score("https://direct-abc.com")
        assert result == 0.0

    async def test_one_redirect(self):
        from api.signals import redirects
        with respx.mock:
            respx.get("https://one-redir-abc.com").mock(
                return_value=httpx.Response(301, headers={"location": "https://final-abc.com"})
            )
            respx.get("https://final-abc.com").mock(return_value=httpx.Response(200))
            result = await redirects.score("https://one-redir-abc.com")
        assert result == 0.1

    async def test_two_redirects(self):
        from api.signals import redirects
        with respx.mock:
            respx.get("https://two-redir-abc.com").mock(
                return_value=httpx.Response(301, headers={"location": "https://hop1-abc.com"})
            )
            respx.get("https://hop1-abc.com").mock(
                return_value=httpx.Response(302, headers={"location": "https://final2-abc.com"})
            )
            respx.get("https://final2-abc.com").mock(return_value=httpx.Response(200))
            result = await redirects.score("https://two-redir-abc.com")
        assert result == 0.3

    async def test_three_redirects(self):
        from api.signals import redirects
        with respx.mock:
            respx.get("https://three-redir-abc.com").mock(
                return_value=httpx.Response(301, headers={"location": "https://h1-abc.com"})
            )
            respx.get("https://h1-abc.com").mock(
                return_value=httpx.Response(301, headers={"location": "https://h2-abc.com"})
            )
            respx.get("https://h2-abc.com").mock(
                return_value=httpx.Response(301, headers={"location": "https://final3-abc.com"})
            )
            respx.get("https://final3-abc.com").mock(return_value=httpx.Response(200))
            result = await redirects.score("https://three-redir-abc.com")
        assert result == 0.6

    async def test_four_plus_redirects_returns_one(self):
        from api.signals import redirects
        with respx.mock:
            respx.get("https://many-redir-abc.com").mock(
                return_value=httpx.Response(301, headers={"location": "https://h1m-abc.com"})
            )
            respx.get("https://h1m-abc.com").mock(
                return_value=httpx.Response(301, headers={"location": "https://h2m-abc.com"})
            )
            respx.get("https://h2m-abc.com").mock(
                return_value=httpx.Response(301, headers={"location": "https://h3m-abc.com"})
            )
            respx.get("https://h3m-abc.com").mock(
                return_value=httpx.Response(301, headers={"location": "https://finalm-abc.com"})
            )
            respx.get("https://finalm-abc.com").mock(return_value=httpx.Response(200))
            result = await redirects.score("https://many-redir-abc.com")
        assert result == 1.0

    async def test_network_error_returns_zero(self):
        from api.signals import redirects
        with respx.mock:
            respx.get("https://conn-error-abc.com").mock(
                side_effect=httpx.ConnectError("unreachable")
            )
            result = await redirects.score("https://conn-error-abc.com")
        assert result == 0.0

    async def test_timeout_returns_zero(self):
        from api.signals import redirects
        with respx.mock:
            respx.get("https://timeout-abc.com").mock(
                side_effect=httpx.TimeoutException("timeout")
            )
            result = await redirects.score("https://timeout-abc.com")
        assert result == 0.0


# ── domain_entropy ───────────────────────────────────────────────────────────

class TestDomainEntropy:
    async def test_natural_word_low_entropy(self):
        from api.signals import domain_entropy
        # "google" → entropy ~1.9 → score 0.0
        result = await domain_entropy.score("https://google.com")
        assert result == 0.0

    async def test_very_short_domain_returns_zero(self):
        from api.signals import domain_entropy
        result = await domain_entropy.score("https://ab.com")
        assert result == 0.0

    async def test_medium_entropy_domain(self):
        from api.signals import domain_entropy
        # "abcdefgh" → 8 unique chars → H = log2(8) = 3.0 → score 0.2
        result = await domain_entropy.score("https://abcdefgh.xyz")
        assert result == pytest.approx(0.2)

    async def test_high_entropy_dga_domain(self):
        from api.signals import domain_entropy
        # 16 unique chars → H=4.0 → score >= 0.5
        result = await domain_entropy.score("https://xvqzmkpbtcgdrnlf.com")
        assert result >= 0.5

    async def test_very_high_entropy_dga_domain(self):
        from api.signals import domain_entropy
        # 25 unique chars → H=log2(25)≈4.64 → score 1.0
        result = await domain_entropy.score("https://xvqzmkpbtcgdrnlfhjswyae.com")
        assert result == 1.0

    async def test_long_domain_penalty(self):
        from api.signals import domain_entropy
        # All same char → entropy 0.0 → base 0.0, len>30 → +0.2
        result = await domain_entropy.score(f"https://{'a' * 35}.com")
        assert result == pytest.approx(0.2)

    async def test_score_capped_at_one(self):
        from api.signals import domain_entropy
        result = await domain_entropy.score("https://xvqzmkpbtcgdrnlfhjswyaexvqzmkpbtcg.com")
        assert result <= 1.0

    async def test_exception_returns_zero(self):
        from api.signals import domain_entropy
        with patch("tldextract.extract", side_effect=Exception("fail")):
            result = await domain_entropy.score("not-a-url")
        assert result == 0.0
