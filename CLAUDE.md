# CLAUDE.md — FraudLens project context

This file is the source of truth for Claude Code on this project.
Read it entirely before writing any code. When in doubt, refer back here.

---

## What this project is

FraudLens is a fraud-detection API that scores a merchant website's risk level in real time.
Input: a URL. Output: a 0–100 risk score, a per-signal breakdown, and a one-sentence explanation in French.
A Chrome extension (MV3) demos the result visually with a color-coded banner injected into the page.

The full spec is in `FRAUDLENS_SPEC.md` at the root of the repo. This file gives you the working context on top of it.

---

## Stack at a glance

- **Backend:** Python 3.11, FastAPI, uvicorn (async throughout)
- **Vector store:** Qdrant via Docker (`qdrant/qdrant:latest`)
- **Embeddings:** `sentence-transformers` — model `all-MiniLM-L6-v2`, local, no API call
- **Scraping:** `httpx` (async) + `trafilatura`
- **LLM:** Mistral API (`mistral-small-latest`) with Ollama as local fallback
- **Fuzzy hash:** `tlsh-python` (not ssdeep — cross-platform)
- **WHOIS:** `python-whois` + `tldextract`
- **Chrome extension:** vanilla JS, MV3, no bundler
- **Infra:** `docker-compose.yml` at repo root

---

## Repo structure

```
fraudlens/
├── CLAUDE.md                  ← you are here
├── FRAUDLENS_SPEC.md          ← full spec, read this
├── .env.example
├── docker-compose.yml
├── requirements.txt
├── data/
│   └── phishing_url_hashes.txt   ← tlsh hashes, one per line, populated by ingestion
├── api/
│   ├── main.py
│   ├── analyzer.py
│   ├── schema.py
│   ├── vector_store.py
│   ├── llm.py
│   └── signals/
│       ├── __init__.py
│       ├── semantic.py
│       ├── domain_age.py
│       ├── whois_risk.py
│       ├── tls.py
│       ├── fuzzy_hash.py
│       ├── redirects.py
│       └── domain_entropy.py
├── ingestion/
│   ├── fetch_feeds.py
│   └── ingest.py
├── extension/
│   ├── manifest.json
│   ├── content.js
│   └── popup.html
└── tests/
    ├── test_signals.py
    ├── test_api.py
    └── test_score_fusion.py
```

---

## Architecture in one paragraph

`POST /analyze` hits `analyzer.py`, which fires all 7 signal coroutines concurrently with `asyncio.gather`. Each signal returns a float 0.0–1.0. The results are combined in a weighted sum (weights in `FRAUDLENS_SPEC.md §5`) scaled to 0–100. The score and signal dict are passed to `llm.py`, which calls Mistral with a 3-second hard timeout and falls back to a Python-generated sentence if the call fails or times out. The full response is returned as JSON matching the `AnalyzeResponse` Pydantic model.

---

## Signal layer — strict rules

There are exactly **7 signals**. Do not add or remove any.

| Signal | File | Returns |
|---|---|---|
| `semantic_similarity` | `signals/semantic.py` | Cosine sim vs Qdrant fraud corpus |
| `domain_age_days` | `signals/domain_age.py` | Normalized domain age score |
| `whois_registrar_risk` | `signals/whois_risk.py` | Registrar reputation score |
| `tls_cert_age_days` | `signals/tls.py` | Normalized TLS cert age score |
| `url_fuzzy_hash_score` | `signals/fuzzy_hash.py` | tlsh similarity vs phishing URL corpus |
| `redirect_chain_depth` | `signals/redirects.py` | Normalized redirect depth score |
| `domain_entropy` | `signals/domain_entropy.py` | Shannon entropy + length penalty |

**Every signal function signature must be:**
```python
async def score(url: str, **ctx) -> float:
```

**Every signal must catch all exceptions and return `0.0` on failure.** The pipeline must never crash because one signal errored.

`domain_age.py` and `whois_risk.py` share the WHOIS result — `domain_age.py` stores it in a module-level `dict` keyed by registered domain. `whois_risk.py` reads from that cache via `ctx.get("whois_cache")` passed by `analyzer.py`.

---

## Key constraints

**No IBAN anywhere.** There is no IBAN field in the request schema, no IBAN signal, no `schwifty` dependency. If you find a reference to IBAN in any code, delete it.

**French explanations only.** The LLM prompt is in French, the output sentence is in French, the Chrome banner text is in French.

**Weights must always sum to 1.0.** If env var overrides are provided, normalize them before use — never trust raw floats from the environment.

**`tlsh` over `ssdeep`.** Use `tlsh-python`. If import fails, fall back to normalized Levenshtein distance on the URL string, not ssdeep.

**Playwright is optional.** The default scraper is `httpx` + `trafilatura`. Only invoke Playwright if `trafilatura` returns fewer than 200 characters of text. Wrap the Playwright import in a try/except so the app starts even if Playwright is not installed.

**No hardcoded secrets.** All API keys and URLs come from environment variables via `python-dotenv`. The `.env` file is gitignored.

---

## Error handling conventions

- Signal failure → return `0.0`, log a warning (do not raise)
- LLM timeout (> 3 s) → return Python fallback explanation, log a warning
- Qdrant unreachable at startup → log error, continue (semantic signal will return 0.0)
- Scraping failure → return empty string for text, signal scores gracefully degrade
- Unknown URL scheme (not http/https) → return 400 immediately in the API layer

---

## Running locally

```bash
# 1. Start Qdrant
docker-compose up -d qdrant

# 2. Install dependencies
pip install -r requirements.txt

# 3. Copy and fill env
cp .env.example .env

# 4. Seed the fraud corpus (first run)
python ingestion/fetch_feeds.py --limit 100

# 5. Start the API
uvicorn api.main:app --reload --port 8000

# 6. Check health
curl http://localhost:8000/health
```

---

## Testing conventions

- Use `pytest` + `pytest-asyncio`
- Mock all HTTP calls with `respx`
- Mock WHOIS with `unittest.mock.patch`
- **Zero real network calls in tests** — if a test needs the network, it's an integration test and must be skipped in CI with `@pytest.mark.integration`
- Test file for each layer: signals, API, score fusion math

---

## Implementation order (recommended)

Follow this order to avoid circular dependencies and be able to test incrementally:

1. `docker-compose.yml` + `requirements.txt` + `.env.example`
2. `api/schema.py` — Pydantic models only
3. `api/vector_store.py` — Qdrant client wrapper
4. `api/signals/` — all 7 signals, one file at a time, each with its unit test
5. `api/analyzer.py` — orchestration + score fusion
6. `api/llm.py` — Mistral call + fallback
7. `api/main.py` — FastAPI app wiring everything together
8. `ingestion/fetch_feeds.py` + `ingestion/ingest.py`
9. `extension/` — manifest, content.js, popup.html
10. `tests/test_api.py` + `tests/test_score_fusion.py`

---

## What "done" looks like

- `docker-compose up` starts Qdrant and the API with no errors
- `python ingestion/fetch_feeds.py --limit 50` populates the corpus
- `GET /health` returns `{"status": "ok", "qdrant": "ok", "corpus_size": N}` with N > 0
- `POST /analyze` with a known phishing URL returns `risk_level: "HIGH"` and a French explanation
- Chrome extension installed from `/extension` injects a colored banner on a payment page within 2 seconds
- `pytest` passes with no network calls
