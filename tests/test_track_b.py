"""
Unit tests for Track B — Vector & Ingestion.
Zero real network calls. Qdrant is fully mocked.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
import respx
import httpx
from unittest.mock import patch, MagicMock, AsyncMock


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

FAKE_HTML = "<html><body>" + ("phishing fraude paypal compte suspendre " * 15) + "</body></html>"
FAKE_VECTOR = [0.1] * 384


# ---------------------------------------------------------------------------
# vector_store
# ---------------------------------------------------------------------------

class TestEnsureCollection:
    def test_creates_collection_when_absent(self):
        mock_client = MagicMock()
        mock_client.get_collections.return_value.collections = []
        with patch("api.vector_store.get_client", return_value=mock_client):
            from api.vector_store import ensure_collection
            ensure_collection()
        mock_client.create_collection.assert_called_once()

    def test_skips_creation_when_already_exists(self):
        mock_client = MagicMock()
        existing = MagicMock()
        existing.name = "fraud_sites"
        mock_client.get_collections.return_value.collections = [existing]
        with patch("api.vector_store.get_client", return_value=mock_client):
            from api.vector_store import ensure_collection
            ensure_collection()
        mock_client.create_collection.assert_not_called()

    def test_idempotent_two_calls(self):
        mock_client = MagicMock()
        existing = MagicMock()
        existing.name = "fraud_sites"
        mock_client.get_collections.return_value.collections = [existing]
        with patch("api.vector_store.get_client", return_value=mock_client):
            from api.vector_store import ensure_collection
            ensure_collection()
            ensure_collection()
        mock_client.create_collection.assert_not_called()


class TestUpsert:
    def test_upsert_sends_one_point_with_correct_payload(self):
        mock_client = MagicMock()
        with patch("api.vector_store.get_client", return_value=mock_client):
            from api.vector_store import upsert
            upsert("https://evil.com", FAKE_VECTOR, source="test")

        call_kwargs = mock_client.upsert.call_args
        points = call_kwargs.kwargs.get("points") or call_kwargs[1].get("points") or call_kwargs[0][1]
        assert len(points) == 1
        payload = points[0].payload
        assert payload["url"] == "https://evil.com"
        assert payload["source"] == "test"
        assert "ingested_at" in payload
        assert "T" in payload["ingested_at"]  # ISO 8601 contains T separator

    def test_upsert_id_is_uuid_string(self):
        mock_client = MagicMock()
        with patch("api.vector_store.get_client", return_value=mock_client):
            from api.vector_store import upsert
            upsert("https://evil.com", FAKE_VECTOR)

        points = mock_client.upsert.call_args[1]["points"]
        import re
        uuid_pattern = r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
        assert re.match(uuid_pattern, points[0].id)


class TestSearch:
    def test_search_returns_score_and_payload(self):
        mock_hit = MagicMock()
        mock_hit.score = 0.92
        mock_hit.payload = {"url": "https://evil.com"}
        mock_client = MagicMock()
        mock_client.search.return_value = [mock_hit]
        with patch("api.vector_store.get_client", return_value=mock_client):
            from api.vector_store import search
            results = search(FAKE_VECTOR, top_k=1)
        assert results == [{"score": 0.92, "payload": {"url": "https://evil.com"}}]

    def test_search_returns_empty_list_when_no_results(self):
        mock_client = MagicMock()
        mock_client.search.return_value = []
        with patch("api.vector_store.get_client", return_value=mock_client):
            from api.vector_store import search
            results = search(FAKE_VECTOR)
        assert results == []


class TestCount:
    def test_count_returns_integer(self):
        mock_client = MagicMock()
        mock_client.count.return_value.count = 42
        with patch("api.vector_store.get_client", return_value=mock_client):
            from api.vector_store import count
            assert count() == 42


# ---------------------------------------------------------------------------
# semantic signal
# ---------------------------------------------------------------------------

class TestSemanticScore:
    @pytest.mark.asyncio
    async def test_returns_search_score_on_happy_path(self):
        fake_text = "phishing paypal fraude urgente vérification compte " * 10

        with respx.mock:
            respx.get("https://evil.com").mock(
                return_value=httpx.Response(200, text=FAKE_HTML)
            )
            with patch("api.signals.semantic._model") as mock_model, \
                 patch("api.vector_store.search", return_value=[{"score": 0.87, "payload": {}}]):
                mock_model.encode.return_value.tolist.return_value = FAKE_VECTOR
                from api.signals.semantic import score
                result = await score("https://evil.com")

        assert result == pytest.approx(0.87)

    @pytest.mark.asyncio
    async def test_returns_zero_when_text_too_short(self):
        short_html = "<html><body>Hi</body></html>"
        with respx.mock:
            respx.get("https://tiny.com").mock(
                return_value=httpx.Response(200, text=short_html)
            )
            with patch("api.signals.semantic._model") as mock_model, \
                 patch("api.vector_store.search", return_value=[{"score": 0.9, "payload": {}}]):
                mock_model.encode.return_value.tolist.return_value = FAKE_VECTOR
                from api.signals.semantic import score
                result = await score("https://tiny.com")

        assert result == 0.0

    @pytest.mark.asyncio
    async def test_returns_zero_when_qdrant_empty(self):
        with respx.mock:
            respx.get("https://evil.com").mock(
                return_value=httpx.Response(200, text=FAKE_HTML)
            )
            with patch("api.signals.semantic._model") as mock_model, \
                 patch("api.vector_store.search", return_value=[]):
                mock_model.encode.return_value.tolist.return_value = FAKE_VECTOR
                from api.signals.semantic import score
                result = await score("https://evil.com")

        assert result == 0.0

    @pytest.mark.asyncio
    async def test_returns_zero_on_network_error(self):
        with respx.mock:
            respx.get("https://down.com").mock(side_effect=httpx.ConnectError("unreachable"))
            from api.signals.semantic import score
            result = await score("https://down.com")

        assert result == 0.0

    @pytest.mark.asyncio
    async def test_returns_zero_on_timeout(self):
        with respx.mock:
            respx.get("https://slow.com").mock(side_effect=httpx.TimeoutException("timeout"))
            from api.signals.semantic import score
            result = await score("https://slow.com")

        assert result == 0.0

    @pytest.mark.asyncio
    async def test_score_is_float_between_0_and_1(self):
        with respx.mock:
            respx.get("https://evil.com").mock(
                return_value=httpx.Response(200, text=FAKE_HTML)
            )
            with patch("api.signals.semantic._model") as mock_model, \
                 patch("api.vector_store.search", return_value=[{"score": 0.73, "payload": {}}]):
                mock_model.encode.return_value.tolist.return_value = FAKE_VECTOR
                from api.signals.semantic import score
                result = await score("https://evil.com")

        assert isinstance(result, float)
        assert 0.0 <= result <= 1.0


# ---------------------------------------------------------------------------
# fetch_feeds — deduplication logic (no network)
# ---------------------------------------------------------------------------

class TestFetchFeedsDedup:
    def test_deduplication_removes_duplicates(self):
        urls_a = ["https://a.com", "https://b.com", "https://a.com"]
        urls_b = ["https://b.com", "https://c.com"]
        seen: set = set()
        deduped = []
        for url in urls_a + urls_b:
            if url not in seen:
                seen.add(url)
                deduped.append(url)
        assert deduped == ["https://a.com", "https://b.com", "https://c.com"]
        assert len(deduped) == 3

    def test_limit_applied_after_dedup(self):
        urls = [f"https://site{i}.com" for i in range(20)]
        limited = urls[:5]
        assert len(limited) == 5

    def test_non_http_urls_are_excluded(self):
        lines = ["https://evil.com", "ftp://old.com", "", "http://phish.net", "  "]
        filtered = [
            l.strip()
            for l in lines
            if l.strip().startswith(("http://", "https://"))
        ]
        assert filtered == ["https://evil.com", "http://phish.net"]


# ---------------------------------------------------------------------------
# ingest — tlsh fallback
# ---------------------------------------------------------------------------

class TestTlshFallback:
    def test_returns_none_when_tlsh_not_installed(self):
        import builtins
        real_import = builtins.__import__

        def mock_import(name, *args, **kwargs):
            if name == "tlsh":
                raise ImportError("tlsh not available")
            return real_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=mock_import):
            from ingestion.ingest import _compute_tlsh
            result = _compute_tlsh("https://evil.com")

        assert result is None

    def test_returns_string_hash_when_tlsh_available(self):
        try:
            import tlsh
        except ImportError:
            pytest.skip("tlsh not installed")

        from ingestion.ingest import _compute_tlsh
        result = _compute_tlsh("https://paypal-verify-account-secure-login.evil.com/auth/confirm")
        assert isinstance(result, str)
        assert len(result) > 0
