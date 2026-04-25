"""
CLI: python ingestion/fetch_feeds.py [--limit N] [--dry-run]

Pulls URLs from OpenPhish and PhishTank, deduplicates, and passes them
to ingest.ingest_urls unless --dry-run is set.
"""
import argparse
import os
import sys
from pathlib import Path

# Allow direct script invocation from any working directory
sys.path.insert(0, str(Path(__file__).parent.parent))

import httpx
from dotenv import load_dotenv

load_dotenv()

OPENPHISH_URL = "https://openphish.com/feed.txt"
PHISHTANK_URL = "https://data.phishtank.com/data/online-valid.json"


def _fetch_openphish(client: httpx.Client) -> list[str]:
    try:
        r = client.get(OPENPHISH_URL, timeout=15)
        r.raise_for_status()
        return [
            line.strip()
            for line in r.text.splitlines()
            if line.strip().startswith(("http://", "https://"))
        ]
    except Exception as exc:
        print(f"[WARN] OpenPhish fetch failed: {exc}", file=sys.stderr)
        return []


def _fetch_phishtank(client: httpx.Client) -> list[str]:
    headers = {}
    api_key = os.getenv("PHISHTANK_API_KEY")
    if api_key:
        headers["App-Key"] = api_key
    try:
        r = client.get(PHISHTANK_URL, headers=headers, timeout=30)
        r.raise_for_status()
        entries = r.json()
        return [
            entry["url"]
            for entry in entries
            if isinstance(entry, dict) and entry.get("url", "").startswith(("http://", "https://"))
        ]
    except Exception as exc:
        print(f"[WARN] PhishTank fetch failed: {exc}", file=sys.stderr)
        return []


def main() -> None:
    parser = argparse.ArgumentParser(description="Pull phishing feeds into FraudLens")
    parser.add_argument("--limit", type=int, default=None, help="Max URLs to ingest")
    parser.add_argument("--dry-run", action="store_true", help="Print URLs without ingesting")
    args = parser.parse_args()

    with httpx.Client() as client:
        openphish_urls = _fetch_openphish(client)
        phishtank_urls = _fetch_phishtank(client)

    seen: set[str] = set()
    deduped: list[str] = []
    for url in openphish_urls + phishtank_urls:
        if url not in seen:
            seen.add(url)
            deduped.append(url)

    if args.limit:
        deduped = deduped[: args.limit]

    print(f"[INFO] {len(deduped)} unique URLs collected")

    if args.dry_run:
        for url in deduped:
            print(url)
        return

    from ingestion.ingest import ingest_urls

    source_label = "openphish+phishtank"
    ingest_urls(deduped, source=source_label)


if __name__ == "__main__":
    main()
