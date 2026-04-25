"""Unit tests for signal modules."""

import pytest
from unittest.mock import patch, MagicMock, AsyncMock
from datetime import datetime, timedelta, timezone

import respx
from httpx import Response


class TestDomainAgeSignal:
    """Tests for domain_age signal."""

    @pytest.mark.asyncio
    async def test_new_domain_returns_high_score(self, mock_whois_data):
        """Domain < 30 days old should return 1.0."""
        from api.signals import domain_age

        mock_data = mock_whois_data(days_old=10)

        with patch("whois.whois", return_value=mock_data):
            score = await domain_age.score("https://example.com")

        assert score == 1.0

    @pytest.mark.asyncio
    async def test_medium_domain_returns_medium_score(self, mock_whois_data):
        """Domain 30-179 days old should return 0.6."""
        from api.signals import domain_age

        mock_data = mock_whois_data(days_old=60)

        with patch("whois.whois", return_value=mock_data):
            score = await domain_age.score("https://example.com")

        assert score == 0.6

    @pytest.mark.asyncio
    async def test_older_domain_returns_low_score(self, mock_whois_data):
        """Domain 180-364 days old should return 0.3."""
        from api.signals import domain_age

        mock_data = mock_whois_data(days_old=200)

        with patch("whois.whois", return_value=mock_data):
            score = await domain_age.score("https://example.com")

        assert score == 0.3

    @pytest.mark.asyncio
    async def test_established_domain_returns_zero(self, mock_whois_data):
        """Domain >= 365 days old should return 0.0."""
        from api.signals import domain_age

        mock_data = mock_whois_data(days_old=400)

        with patch("whois.whois", return_value=mock_data):
            score = await domain_age.score("https://example.com")

        assert score == 0.0

    @pytest.mark.asyncio
    async def test_whois_failure_returns_default(self):
        """WHOIS failure should return 0.5."""
        from api.signals import domain_age

        with patch("whois.whois", side_effect=Exception("WHOIS error")):
            score = await domain_age.score("https://example.com")

        assert score == 0.5


class TestWhoisRiskSignal:
    """Tests for whois_risk signal."""

    @pytest.mark.asyncio
    async def test_high_risk_registrar_returns_high_score(self, mock_whois_data):
        """High-risk registrar should return 0.7."""
        from api.signals import whois_risk

        mock_data = mock_whois_data(registrar="NameCheap, Inc.")

        with patch("whois.whois", return_value=mock_data):
            score = await whois_risk.score("https://example.com")

        assert score == 0.7

    @pytest.mark.asyncio
    async def test_trusted_registrar_returns_zero(self, mock_whois_data):
        """Trusted registrar should return 0.0."""
        from api.signals import whois_risk

        mock_data = mock_whois_data(registrar="Cloudflare, Inc.")

        with patch("whois.whois", return_value=mock_data):
            score = await whois_risk.score("https://example.com")

        assert score == 0.0

    @pytest.mark.asyncio
    async def test_unknown_registrar_returns_default(self, mock_whois_data):
        """Unknown/None registrar should return 0.5."""
        from api.signals import whois_risk

        mock_data = mock_whois_data(registrar=None)
        mock_data.registrar = None

        with patch("whois.whois", return_value=mock_data):
            score = await whois_risk.score("https://example.com")

        assert score == 0.5

    @pytest.mark.asyncio
    async def test_uses_cache_when_available(self, mock_whois_data):
        """Should use cached WHOIS data from ctx."""
        from api.signals import whois_risk

        mock_data = mock_whois_data(registrar="GoDaddy.com, LLC")
        cache = {"example.com": mock_data}

        # Should not call whois.whois since cache is provided
        with patch("whois.whois") as mock_whois:
            score = await whois_risk.score("https://example.com", whois_cache=cache)

        assert score == 0.7
        mock_whois.assert_not_called()


class TestTlsSignal:
    """Tests for tls signal."""

    @pytest.mark.asyncio
    async def test_new_cert_returns_high_score(self, mock_ssl_cert):
        """Certificate < 7 days old should return 1.0."""
        from api.signals import tls

        cert = mock_ssl_cert(days_old=3)

        with patch("socket.create_connection") as mock_conn, \
             patch("ssl.create_default_context") as mock_ctx:

            mock_ssock = MagicMock()
            mock_ssock.getpeercert.return_value = cert
            mock_ctx.return_value.wrap_socket.return_value.__enter__.return_value = mock_ssock
            mock_conn.return_value.__enter__.return_value = MagicMock()

            score = await tls.score("https://example.com")

        assert score == 1.0

    @pytest.mark.asyncio
    async def test_medium_cert_returns_medium_score(self, mock_ssl_cert):
        """Certificate 7-29 days old should return 0.6."""
        from api.signals import tls

        cert = mock_ssl_cert(days_old=15)

        with patch("socket.create_connection") as mock_conn, \
             patch("ssl.create_default_context") as mock_ctx:

            mock_ssock = MagicMock()
            mock_ssock.getpeercert.return_value = cert
            mock_ctx.return_value.wrap_socket.return_value.__enter__.return_value = mock_ssock
            mock_conn.return_value.__enter__.return_value = MagicMock()

            score = await tls.score("https://example.com")

        assert score == 0.6

    @pytest.mark.asyncio
    async def test_old_cert_returns_zero(self, mock_ssl_cert):
        """Certificate >= 30 days old should return 0.0."""
        from api.signals import tls

        cert = mock_ssl_cert(days_old=60)

        with patch("socket.create_connection") as mock_conn, \
             patch("ssl.create_default_context") as mock_ctx:

            mock_ssock = MagicMock()
            mock_ssock.getpeercert.return_value = cert
            mock_ctx.return_value.wrap_socket.return_value.__enter__.return_value = mock_ssock
            mock_conn.return_value.__enter__.return_value = MagicMock()

            score = await tls.score("https://example.com")

        assert score == 0.0

    @pytest.mark.asyncio
    async def test_ssl_failure_returns_default(self):
        """SSL connection failure should return 0.5."""
        from api.signals import tls

        with patch("socket.create_connection", side_effect=Exception("SSL error")):
            score = await tls.score("https://example.com")

        assert score == 0.5


class TestFuzzyHashSignal:
    """Tests for fuzzy_hash signal."""

    @pytest.mark.asyncio
    async def test_empty_corpus_returns_zero(self):
        """Empty corpus should return 0.0."""
        from api.signals import fuzzy_hash

        score = await fuzzy_hash.score("https://example.com")

        assert score == 0.0

    @pytest.mark.asyncio
    async def test_matching_url_returns_high_score(self):
        """URL matching corpus should return high score."""
        from api.signals import fuzzy_hash

        # Set up corpus with similar URL
        fuzzy_hash._corpus = ["https://example.com/login"]
        fuzzy_hash._corpus_loaded = True
        fuzzy_hash.TLSH_AVAILABLE = False  # Force SequenceMatcher fallback

        score = await fuzzy_hash.score("https://example.com/login")

        assert score > 0.9  # Should be very similar


class TestRedirectsSignal:
    """Tests for redirects signal."""

    @pytest.mark.asyncio
    @respx.mock
    async def test_no_redirects_returns_zero(self):
        """No redirects should return 0.0."""
        from api.signals import redirects

        respx.get("https://example.com/").mock(return_value=Response(200))

        score = await redirects.score("https://example.com/")

        assert score == 0.0

    @pytest.mark.asyncio
    @respx.mock
    async def test_one_redirect_returns_low_score(self):
        """1 redirect should return 0.1."""
        from api.signals import redirects

        respx.get("https://example.com/").mock(
            return_value=Response(302, headers={"Location": "https://example.com/home"})
        )
        respx.get("https://example.com/home").mock(return_value=Response(200))

        score = await redirects.score("https://example.com/")

        assert score == 0.1

    @pytest.mark.asyncio
    @respx.mock
    async def test_many_redirects_returns_high_score(self):
        """>= 4 redirects should return 1.0."""
        from api.signals import redirects

        # Create chain of 4 redirects
        respx.get("https://example.com/").mock(
            return_value=Response(302, headers={"Location": "https://example.com/r1"})
        )
        respx.get("https://example.com/r1").mock(
            return_value=Response(302, headers={"Location": "https://example.com/r2"})
        )
        respx.get("https://example.com/r2").mock(
            return_value=Response(302, headers={"Location": "https://example.com/r3"})
        )
        respx.get("https://example.com/r3").mock(
            return_value=Response(302, headers={"Location": "https://example.com/final"})
        )
        respx.get("https://example.com/final").mock(return_value=Response(200))

        score = await redirects.score("https://example.com/")

        assert score == 1.0

    @pytest.mark.asyncio
    @respx.mock
    async def test_timeout_returns_zero(self):
        """Timeout should return 0.0."""
        from api.signals import redirects
        import httpx

        respx.get("https://example.com/").mock(side_effect=httpx.TimeoutException("timeout"))

        score = await redirects.score("https://example.com/")

        assert score == 0.0


class TestDomainEntropySignal:
    """Tests for domain_entropy signal."""

    @pytest.mark.asyncio
    async def test_short_domain_returns_zero(self):
        """Domain < 6 chars should return 0.0."""
        from api.signals import domain_entropy

        score = await domain_entropy.score("https://abc.com")

        assert score == 0.0

    @pytest.mark.asyncio
    async def test_normal_domain_returns_low_score(self):
        """Normal domain like 'google' should return low score."""
        from api.signals import domain_entropy

        score = await domain_entropy.score("https://google.com")

        assert score <= 0.2

    @pytest.mark.asyncio
    async def test_high_entropy_domain_returns_high_score(self):
        """High entropy domain (DGA-like) should return high score."""
        from api.signals import domain_entropy

        # Random-looking DGA domain with more variation
        score = await domain_entropy.score("https://a1b2c3d4e5f6g7h8i9j0.com")

        # DGA-like domains should have elevated entropy score
        assert score >= 0.2

    @pytest.mark.asyncio
    async def test_long_domain_adds_penalty(self):
        """Domain > 30 chars should add +0.2 penalty."""
        from api.signals import domain_entropy

        # Long but low-entropy domain
        score = await domain_entropy.score(
            "https://this-is-a-very-long-domain-name-example.com"
        )

        # Should have some score due to length penalty
        assert score > 0.0
