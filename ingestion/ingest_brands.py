"""
CLI: python ingestion/ingest_brands.py [--limit N] [--file PATH]

Reads data/trusted_domains.txt and ingests the homepage of each brand
into the corpus tagged source="brand". Lets the semantic signal flag
clones/impersonators of well-known sites — the real brand never gets
mis-flagged because the analyzer's whitelist short-circuits it first.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

DEFAULT_FILE = Path(__file__).parent.parent / "data" / "trusted_domains.txt"


def _load_domains(path: Path) -> list[str]:
    # utf-8-sig consumes any leading BOM (﻿) so the first comment line
    # is correctly recognised as a comment and not treated as a domain.
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    return [
        s
        for line in lines
        if (s := line.strip().lower()) and not s.startswith("#")
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest trusted brand homepages into FRAID corpus")
    parser.add_argument("--limit", type=int, default=None, help="Max domains to ingest")
    parser.add_argument("--file", type=Path, default=DEFAULT_FILE)
    args = parser.parse_args()

    domains = _load_domains(args.file)
    if args.limit:
        domains = domains[: args.limit]

    urls = [f"https://{d}/" for d in domains]
    print(f"[INFO] Ingesting {len(urls)} brand homepages from {args.file.name}")

    from ingestion.ingest import ingest_urls

    ingest_urls(urls, source="brand")


if __name__ == "__main__":
    main()
