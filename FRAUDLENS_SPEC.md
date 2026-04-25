# FraudLens — Project Specification (Specs-Driven)

> **Usage :** Passe ce fichier à Claude Code avec ce prompt d'amorçage :
> *"Implement the FraudLens project according to this spec. Start with the repo structure and docker-compose, then implement the signal layer files one by one, then the FastAPI main.py and analyzer.py, then the ingestion pipeline, finally the Chrome extension. Ask me before making any architectural decision that deviates from the spec."*

---

## 0. Context & goal

FraudLens is a fraud-detection API that scores a merchant website's risk level in real time. A bank or payment processor calls `POST /analyze` with a URL and gets back a structured JSON with a 0–100 risk score, a per-signal breakdown, and a human-readable LLM explanation in French. A Chrome extension demos the flow visually to end-users during a pitch.

There is **no IBAN input** — scoring is URL-only.

---

## 1. Repository structure

```
fraudlens/
├── api/
│   ├── main.py            # FastAPI app, lifespan, CORS
│   ├── analyzer.py        # Orchestration: run all signals → fuse → explain
│   ├── schema.py          # Pydantic request/response models
│   ├── vector_store.py    # Qdrant client wrapper
│   ├── llm.py             # Mistral / Ollama explanation
│   └── signals/
│       ├── __init__.py
│       ├── semantic.py        # Semantic similarity vs fraud corpus
│       ├── domain_age.py      # WHOIS domain age
│       ├── whois_risk.py      # Registrar reputation
│       ├── tls.py             # TLS certificate age
│       ├── fuzzy_hash.py      # URL-level fuzzy hash vs phishing corpus
│       ├── redirects.py       # Redirect chain depth
│       └── domain_entropy.py  # Domain name entropy (DGA detection)
├── ingestion/
│   ├── fetch_feeds.py     # Pull OpenPhish + PhishTank feeds
│   └── ingest.py          # Scrape → embed → upsert into Qdrant
├── extension/
│   ├── manifest.json      # Chrome MV3
│   ├── content.js         # Inject banner on payment pages
│   └── popup.html         # Manual URL submission UI
├── tests/
│   ├── test_signals.py
│   ├── test_api.py
│   └── test_score_fusion.py
├── docker-compose.yml     # Qdrant + API
├── requirements.txt
└── .env.example
```

---

## 2. API contract

### Request

```
POST /analyze
Content-Type: application/json
```

```json
{
  "url": "https://apple-support-payments.xyz"
}
```

### Response

```json
{
  "url": "https://apple-support-payments.xyz",
  "risk_score": 84,
  "risk_level": "HIGH",
  "signals": {
    "semantic_similarity": 0.91,
    "domain_age_days": 3,
    "whois_registrar_risk": 0.80,
    "tls_cert_age_days": 3,
    "url_fuzzy_hash_score": 0.74,
    "redirect_chain_depth": 4,
    "domain_entropy": 0.82
  },
  "explanation": "Le site imite Apple mais le domaine a 3 jours, utilise un registrar anonyme, et son nom présente une entropie élevée caractéristique des domaines générés automatiquement.",
  "processing_ms": 1180
}
```

### Risk levels

| `risk_score` | `risk_level` |
|---|---|
| 0–29 | `LOW` |
| 30–69 | `MEDIUM` |
| ≥ 70 | `HIGH` |

### Additional endpoints

```
GET /health          → {"status": "ok", "qdrant": "ok", "corpus_size": 142}
GET /docs            → Swagger UI (auto, FastAPI)
```

---

## 3. Semantic engine (core IP)

**Vector store:** Qdrant running locally via Docker. Collection name: `fraud_sites`.

**Embedding model:** `all-MiniLM-L6-v2` (sentence-transformers). Dimension: 384. Distance: cosine.

**What gets embedded:** Concatenation of `<title>`, visible body text (first 2 000 chars stripped of boilerplate), and extracted form labels. Scraping via `httpx` (async, follow redirects) + `trafilatura` for text extraction.

**Similarity search:** Top-1 nearest neighbour in Qdrant. The cosine similarity of the result becomes `semantic_similarity` (0.0–1.0). A score ≥ 0.80 is considered a strong fraud match.

**Qdrant payload schema per point:**

```json
{
  "url": "https://...",
  "source": "openphish",
  "ingested_at": "2025-06-01T14:00:00Z"
}
```

---

## 4. Signal layer — 7 signals

Each signal lives in `signals/<name>.py` and exposes a single async function:

```python
async def score(url: str, **ctx) -> float:
    """Returns a fraud probability between 0.0 (clean) and 1.0 (highly suspect)."""
```

All signals must handle exceptions internally and return `0.0` on failure (fail-open, never crash the pipeline).

### Signal definitions

#### `semantic_similarity` — `signals/semantic.py`
- Scrape `url` with `httpx` + `trafilatura`, embed with `all-MiniLM-L6-v2`, query Qdrant top-1.
- Return cosine similarity of the nearest neighbour (0.0 if corpus empty).

#### `domain_age_days` — `signals/domain_age.py`
- Extract registered domain with `tldextract`, query with `python-whois`.
- Scoring:

| Domain age | Score |
|---|---|
| < 30 days | 1.0 |
| 30–179 days | 0.6 |
| 180–364 days | 0.3 |
| ≥ 365 days | 0.0 |

- Cache WHOIS results per domain in a module-level `dict` for the session lifetime.

#### `whois_registrar_risk` — `signals/whois_risk.py`
- Reuse cached WHOIS result from `domain_age.py` (pass via `ctx`).
- High-risk registrar list (hardcoded, extensible via env var `HIGH_RISK_REGISTRARS`):
  `["namecheap", "godaddy", "namesilo", "nicenic", "porkbun"]`
- Scoring:

| Registrar | Score |
|---|---|
| In high-risk list | 0.7 |
| Unknown / None | 0.5 |
| Other (trusted) | 0.0 |

#### `tls_cert_age_days` — `signals/tls.py`
- Connect via Python stdlib `ssl` to extract `notBefore` from the certificate.
- Scoring:

| Cert age | Score |
|---|---|
| < 7 days | 1.0 |
| 7–29 days | 0.6 |
| ≥ 30 days | 0.0 |

- Return 0.5 if TLS connection fails (self-signed or no HTTPS).

#### `url_fuzzy_hash_score` — `signals/fuzzy_hash.py`
- Compute a fuzzy hash of the full URL string using `tlsh` (cross-platform, preferred over `ssdeep`).
- Compare against a preloaded in-memory list of fuzzy hashes of known phishing URLs (loaded from `data/phishing_url_hashes.txt` at startup).
- Scoring: max similarity across corpus. `tlsh.diff()` returns a distance (lower = more similar); normalize to 0–1 as `score = max(0, 1 - distance / 300)`.
- Return 0.0 if corpus file is missing.

#### `redirect_chain_depth` — `signals/redirects.py`
- Follow redirects with `httpx` (max 10), count hops.
- Scoring:

| Depth | Score |
|---|---|
| 0 | 0.0 |
| 1 | 0.1 |
| 2 | 0.3 |
| 3 | 0.6 |
| ≥ 4 | 1.0 |

#### `domain_entropy` — `signals/domain_entropy.py`
- Extract the registered domain name (e.g. `apple-support-payments` from `apple-support-payments.xyz`) using `tldextract`.
- Compute Shannon entropy of the character distribution:

```python
import math
from collections import Counter

def shannon_entropy(s: str) -> float:
    s = s.replace("-", "").replace(".", "")
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())
```

- Normalize: entropy typically ranges 2.0–4.5 for natural words, and 4.5–5.5+ for DGA domains.
- Scoring:

| Entropy | Score |
|---|---|
| < 3.0 | 0.0 (natural word) |
| 3.0–3.9 | 0.2 |
| 4.0–4.4 | 0.5 |
| ≥ 4.5 | 1.0 (DGA-like) |

- **Constraint:** also flag if the domain length exceeds 30 characters — add +0.2 (capped at 1.0), as excessively long domains are a strong phishing indicator regardless of entropy.

---

## 5. Hybrid score fusion

Signals are combined in `analyzer.py` as a weighted sum, then scaled to 0–100.

```python
WEIGHTS = {
    "semantic_similarity":  0.30,
    "domain_age_days":      0.20,
    "whois_registrar_risk": 0.10,
    "tls_cert_age_days":    0.10,
    "url_fuzzy_hash_score": 0.15,
    "redirect_chain_depth": 0.05,
    "domain_entropy":       0.10,
}
# Sum = 1.00

risk_score = round(sum(signals[k] * WEIGHTS[k] for k in WEIGHTS) * 100)
```

Weights are overridable via environment variables (`W_SEMANTIC`, `W_DOMAIN_AGE`, etc.). If overrides are provided, normalize them so they always sum to 1.0 — never trust raw user input here.

---

## 6. LLM explanation — `llm.py`

**Primary:** Mistral API (`mistral-small-latest`).
**Fallback:** Ollama local (`OLLAMA_BASE_URL` + `OLLAMA_MODEL=mistral`).
**Hard timeout:** 3 seconds. If exceeded, return the Python fallback (no LLM call at all).

### System prompt

```
Tu es un analyste fraude expert. À partir des signaux d'analyse d'un site marchand, 
rédige UNE seule phrase en français expliquant les principaux facteurs de risque. 
Sois précis et factuel. Ne dis jamais "je ne peux pas".
Réponds uniquement avec du JSON valide : {"explanation": "..."}
```

### User message

```
URL analysée : {url}
Score de risque : {risk_score}/100
Signaux détaillés : {signals_json}
```

### Python fallback (no LLM)

```python
top_2 = sorted(signals.items(), key=lambda x: x[1], reverse=True)[:2]
labels = {"semantic_similarity": "similarité avec des fraudes connues",
          "domain_age_days": "domaine très récent",
          "whois_registrar_risk": "registrar à risque",
          "tls_cert_age_days": "certificat TLS récent",
          "url_fuzzy_hash_score": "URL similaire à du phishing connu",
          "redirect_chain_depth": "chaîne de redirections suspecte",
          "domain_entropy": "nom de domaine à entropie élevée (DGA)"}
explanation = f"Score de risque {risk_score}/100 — facteurs principaux : " \
              + " et ".join(labels.get(k, k) for k, _ in top_2) + "."
```

---

## 7. Auto-enrich pipeline — `ingestion/`

### Feeds

| Feed | URL | Format |
|---|---|---|
| OpenPhish | `https://openphish.com/feed.txt` | Plain text, one URL/line |
| PhishTank | `https://data.phishtank.com/data/online-valid.json` | JSON array (requires free API key) |

### `fetch_feeds.py`

```
python ingestion/fetch_feeds.py [--limit N] [--dry-run]
```

- Pulls both feeds, deduplicates URLs globally.
- `--limit N`: process only the first N URLs (default: 100).
- `--dry-run`: print URLs that would be ingested, write nothing.

### `ingest.py`

For each URL:
1. Scrape with `httpx` + `trafilatura` (3 s timeout, skip on error).
2. Embed with `all-MiniLM-L6-v2`.
3. Upsert into Qdrant with payload `{url, source, ingested_at}`.
4. Also compute `tlsh` hash of URL string and append to `data/phishing_url_hashes.txt`.

Target before demo: **50–200 seed entries**.

---

## 8. Chrome extension — MV3

### `manifest.json`

```json
{
  "manifest_version": 3,
  "name": "FraudLens",
  "version": "0.1.0",
  "permissions": ["activeTab", "storage"],
  "host_permissions": ["<all_urls>", "http://localhost:8000/*"],
  "content_scripts": [{
    "matches": ["<all_urls>"],
    "js": ["content.js"],
    "run_at": "document_idle"
  }],
  "action": { "default_popup": "popup.html" }
}
```

### `content.js`

1. Detect payment context: `input[autocomplete*="cc"], input[name*="card"], form[action*="pay"], form[action*="checkout"]`.
2. If found, `POST localhost:8000/analyze` with `{url: window.location.href}`.
3. Inject banner based on `risk_level`:
   - `LOW`: green `#22c55e`, text "✓ Site vérifié — risque faible"
   - `MEDIUM`: orange `#f59e0b`, text "⚠ Risque modéré — vérifiez l'URL"
   - `HIGH`: red `#ef4444`, text "✗ Site suspect — {explanation}"
4. Banner: fixed top, full width, z-index 2147483647, 48px height, dismissible with ×.
5. No external dependencies — vanilla JS only.

### `popup.html`

Manual submission form: text input for URL + "Analyser" button → displays score, risk level, and per-signal breakdown as a small table. Pure HTML/CSS/JS, no framework.

---

## 9. Environment variables

```bash
# Qdrant
QDRANT_URL=http://localhost:6333
QDRANT_COLLECTION=fraud_sites

# LLM (choose one)
MISTRAL_API_KEY=sk-...
# OLLAMA_BASE_URL=http://localhost:11434
# OLLAMA_MODEL=mistral

# PhishTank (optional)
PHISHTANK_API_KEY=...

# Signal weight overrides (optional, must sum to 1.0 — auto-normalized)
W_SEMANTIC=0.30
W_DOMAIN_AGE=0.20
W_WHOIS=0.10
W_TLS=0.10
W_FUZZY=0.15
W_REDIRECT=0.05
W_ENTROPY=0.10

# Extension
API_BASE_URL=http://localhost:8000
```

---

## 10. Tech stack

| Layer | Library | Notes |
|---|---|---|
| API framework | `fastapi` + `uvicorn` | Async, auto Swagger |
| HTTP client | `httpx` | Async, follow redirects |
| Text extraction | `trafilatura` | Strips boilerplate |
| Embeddings | `sentence-transformers` (`all-MiniLM-L6-v2`) | Local, no API cost |
| Vector store | `qdrant-client` + Qdrant Docker | REST + gRPC |
| WHOIS | `python-whois` | No API key needed |
| TLD parsing | `tldextract` | Reliable domain extraction |
| Fuzzy hash | `tlsh-python` | Cross-platform (prefer over ssdeep) |
| LLM | `mistralai` SDK or `httpx` to Ollama | Explanation layer |
| Chrome ext. | Vanilla JS MV3 | No bundler |
| Infra | `docker-compose` | Qdrant + API, one command |

---

## 11. `docker-compose.yml`

```yaml
version: "3.9"
services:
  qdrant:
    image: qdrant/qdrant:latest
    ports:
      - "6333:6333"
    volumes:
      - qdrant_data:/qdrant/storage

  api:
    build: ./api
    ports:
      - "8000:8000"
    env_file: .env
    depends_on:
      - qdrant
    volumes:
      - ./data:/app/data

volumes:
  qdrant_data:
```

---

## 12. Tests

### `tests/test_signals.py`
Unit test each signal function with mocked HTTP/WHOIS responses using `respx` (for `httpx`) and `unittest.mock`. No real network calls. Test edge cases: WHOIS timeout, TLS failure, empty corpus, redirect loop.

### `tests/test_api.py`
Integration test `POST /analyze` with a fixed URL from the seed corpus. Assert response schema matches Pydantic model. Assert `risk_score` is between 0 and 100.

### `tests/test_score_fusion.py`
Pure math tests: all signals = 0 → score = 0, all signals = 1 → score = 100, custom weights normalize correctly.

**Test runner:** `pytest` + `pytest-asyncio`. Mock all external calls — never hit real network in CI.

---

## 13. Known risks & mitigations

| Risk | Mitigation |
|---|---|
| JS-heavy sites (SPA) return < 200 chars | Add optional `playwright` fallback in `scrape()`: if `trafilatura` returns < 200 chars, launch headless Chromium, wait 2 s, extract body text |
| WHOIS rate limiting | Module-level `dict` cache per domain, keyed by registered domain. TTL: session lifetime |
| `tlsh` not available on some platforms | Wrap import in try/except; fallback to Levenshtein distance on URL strings |
| Qdrant not seeded before demo | Add `GET /health` check that returns `corpus_size`. Block demo if `corpus_size < 10` |
| Mistral API latency > 3 s | Hard `asyncio.wait_for` timeout; return Python fallback explanation |
| `domain_entropy` false positives on short domains | If `len(domain) < 6`, skip entropy scoring (return 0.0) — too few chars to compute meaningful entropy |

---

## 14. Demo script (pitch day)

```bash
# 1. Start infrastructure
docker-compose up -d

# 2. Seed the fraud corpus (run once)
python ingestion/fetch_feeds.py --limit 100
# Check: GET http://localhost:8000/health → corpus_size should be > 0

# 3. Install Chrome extension
# Chrome → Extensions → Developer mode → Load unpacked → select /extension folder

# 4. Navigate to a phishing test page
# Extension auto-injects the RED banner within ~2 s

# 5. Manual demo via popup
# Click the FraudLens icon → paste any URL → Analyser
```

---

## 15. Out of scope (v1)

- Authentication / API keys on the FraudLens endpoint
- Persistent score history / database
- Multi-language explanations (French only)
- Real-time feed polling (cron job is manual for now)
- Visual screenshot comparison (planned v2)
