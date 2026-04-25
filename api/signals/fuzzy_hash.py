"""Fuzzy hash signal - compares URL against known phishing URL hashes."""

from difflib import SequenceMatcher
from pathlib import Path

# Try to import tlsh, fallback to SequenceMatcher if unavailable
try:
    import tlsh
    TLSH_AVAILABLE = True
except ImportError:
    TLSH_AVAILABLE = False

# Module-level corpus loaded at startup
_corpus: list[str] = []
_corpus_loaded = False


def _load_corpus() -> None:
    """Load phishing URL hashes from file."""
    global _corpus, _corpus_loaded

    if _corpus_loaded:
        return

    corpus_path = Path("data/phishing_url_hashes.txt")
    if corpus_path.exists():
        try:
            with open(corpus_path, "r", encoding="utf-8") as f:
                _corpus = [line.strip() for line in f if line.strip()]
        except Exception:
            _corpus = []

    _corpus_loaded = True


async def score(url: str, **ctx) -> float:
    """
    Score based on fuzzy hash similarity to known phishing URLs.

    Uses tlsh if available, falls back to SequenceMatcher.
    Returns max similarity across corpus (0.0-1.0).
    """
    try:
        _load_corpus()

        if not _corpus:
            return 0.0

        if TLSH_AVAILABLE:
            # Use tlsh for fuzzy hashing
            url_hash = tlsh.hash(url.encode())
            if not url_hash:
                return 0.0

            min_distance = float("inf")
            for corpus_hash in _corpus:
                try:
                    distance = tlsh.diff(url_hash, corpus_hash)
                    min_distance = min(min_distance, distance)
                except Exception:
                    continue

            if min_distance == float("inf"):
                return 0.0

            # Normalize: distance 0-300+ to score 0-1
            return max(0.0, 1.0 - min_distance / 300)
        else:
            # Fallback to SequenceMatcher on raw URLs
            max_similarity = 0.0
            for corpus_url in _corpus:
                similarity = SequenceMatcher(None, url, corpus_url).ratio()
                max_similarity = max(max_similarity, similarity)

            return max_similarity

    except Exception:
        return 0.0
