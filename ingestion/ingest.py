"""
ingest_urls(urls, source) — scrape → embed → upsert into Qdrant + write tlsh hashes.
"""
import logging
import os
import sys
from pathlib import Path

# Allow direct script invocation and import from project root
sys.path.insert(0, str(Path(__file__).parent.parent))

import httpx
import trafilatura
from dotenv import load_dotenv

load_dotenv()

_DEFAULT_DATA_DIR = str(Path(__file__).parent.parent / "data")
DATA_DIR = Path(os.getenv("DATA_DIR", _DEFAULT_DATA_DIR))
HASH_FILE = DATA_DIR / "phishing_url_hashes.txt"


def _compute_tlsh(url: str) -> str | None:
    try:
        import tlsh  # type: ignore
        h = tlsh.hash(url.encode())
        return h if h and h != "TNULL" else None
    except ImportError:
        return None


def ingest_urls(urls: list[str], source: str = "manual") -> None:
    # Import embedding singleton from semantic signal to avoid loading the model twice
    from api.signals.semantic import _model
    from api import vector_store

    vector_store.ensure_collection()

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    total = len(urls)
    processed = 0
    skipped = 0
    hashes: list[str] = []

    for i, url in enumerate(urls, start=1):
        try:
            with httpx.Client(timeout=3, follow_redirects=True) as client:
                response = client.get(url)
            text = trafilatura.extract(response.text) or ""
        except Exception as exc:
            logging.warning("Scrape failed for %s: %s", url, exc)
            skipped += 1
            _print_progress(i, total, processed, skipped)
            continue

        if len(text) < 50:
            skipped += 1
            _print_progress(i, total, processed, skipped)
            continue

        try:
            vector = _model.encode(text).tolist()
            vector_store.upsert(url=url, vector=vector, source=source)
        except Exception as exc:
            logging.warning("Upsert failed for %s: %s", url, exc)
            skipped += 1
            _print_progress(i, total, processed, skipped)
            continue

        h = _compute_tlsh(url)
        if h:
            hashes.append(h)

        processed += 1
        _print_progress(i, total, processed, skipped)

    if hashes:
        with HASH_FILE.open("a", encoding="utf-8") as f:
            f.write("\n".join(hashes) + "\n")

    print(f"\n[DONE] {processed}/{total} ingérés, {skipped} ignorés.")
    print(f"[INFO] {len(hashes)} hashes tlsh écrits dans {HASH_FILE}")


def _print_progress(current: int, total: int, processed: int, skipped: int) -> None:
    print(f"\r[{current}/{total}] traités={processed} ignorés={skipped}", end="", flush=True)
