"""Pytest configuration and fixtures."""

import pytest
from unittest.mock import MagicMock, patch

# Reset module-level caches between tests
@pytest.fixture(autouse=True)
def reset_caches():
    """Reset module-level caches before each test."""
    from api.signals import domain_age, fuzzy_hash

    # Reset WHOIS cache
    domain_age._cache.clear()

    # Reset fuzzy hash corpus
    fuzzy_hash._corpus = []
    fuzzy_hash._corpus_loaded = False

    yield


@pytest.fixture
def mock_whois_data():
    """Create mock WHOIS data."""
    from datetime import datetime, timedelta, timezone

    def create_whois(days_old: int = 10, registrar: str = "Example Registrar"):
        mock = MagicMock()
        mock.creation_date = datetime.now(timezone.utc) - timedelta(days=days_old)
        mock.registrar = registrar
        return mock

    return create_whois


@pytest.fixture
def mock_ssl_cert():
    """Create mock SSL certificate data."""
    from datetime import datetime, timedelta

    def create_cert(days_old: int = 5):
        not_before = datetime.utcnow() - timedelta(days=days_old)
        return {
            "notBefore": not_before.strftime("%b %d %H:%M:%S %Y GMT"),
            "notAfter": (not_before + timedelta(days=365)).strftime("%b %d %H:%M:%S %Y GMT"),
        }

    return create_cert
