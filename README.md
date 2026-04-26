# FRAID

**Real-time fraud detection on e-commerce websites.**

FRAID analyzes a URL and returns a 0–100 risk score, an AI-generated explanation in English, and a Chrome extension that intercepts suspicious payments before they are completed.

---

## Quick demo

```
POST /analyze
{ "url": "https://amazone-flash-deals-292987988976.europe-west2.run.app" }
```

```json
{
  "risk_score": 75,
  "risk_level": "HIGH",
  "explanation": "This site impersonates the Amazon brand on ephemeral cloud infrastructure. The domain was registered very recently and has high entropy typical of automated phishing campaigns.",
  "signals": {
    "domain_entropy": 1.0,
    "domain_age_days": 0.9,
    "tls_cert_age_days": 0.6,
    ...
  }
}
```

---

## Architecture

```
┌─────────────────────────────────────────────────────┐
│  Chrome Extension (MV3)                             │
│  • Intercepts clicks on payment buttons             │
│  • Blocks and shows a modal if score ≥ 70           │
│  • Popup with AI explanation + detailed signals     │
└──────────────────────┬──────────────────────────────┘
                       │ POST /analyze
┌──────────────────────▼──────────────────────────────┐
│  FastAPI — api/main.py                              │
│  asyncio.gather → 7 signals in parallel             │
├─────────────────────────────────────────────────────┤
│  Signals (0.0 – 1.0 each)                           │
│  • domain_entropy     — entropy + brand impersonation│
│  • domain_age_days    — domain WHOIS age             │
│  • whois_registrar    — registrar reputation         │
│  • tls_cert_age       — certificate age              │
│  • semantic_similarity— similarity vs fraud corpus   │
│  • url_fuzzy_hash     — tlsh hash vs known phishing  │
│  • redirect_chain     — redirect depth               │
├─────────────────────────────────────────────────────┤
│  Score fusion → weighted sum → 0–100                 │
│  Explanation → Ollama (mistral) → Mistral API        │
├─────────────────────────────────────────────────────┤
│  Qdrant (vecteurs)   •   Docker                     │
└─────────────────────────────────────────────────────┘
```

---

## Run the app

### Prerequisites

- [Docker Desktop](https://www.docker.com/products/docker-desktop)
- [Ollama](https://ollama.com) with the `mistral` model
- Chrome (for the extension)

### 1. Clone and configure

```bash
git clone <repo>
cd hackathon-project

cp .env.example .env
# Edit .env if needed (see the Configuration section)
```

### 2. Start Ollama (AI explanation)

```bash
ollama pull mistral
ollama serve          # stays in the background
```

> If Ollama is already running (`address already in use`), that’s normal — it’s already up.

### 3. Start the API + Qdrant

```bash
docker-compose up
```

Check that everything works:

```bash
curl http://localhost:8000/health
# → {"status":"ok","qdrant":"ok","corpus_size":0}
```

### 4. Install the Chrome extension

1. Ouvrir `chrome://extensions`
2. Enable **Developer mode** (toggle at the top-right)
3. Click **Load unpacked**
4. Select the `extension/` folder
5. The FRAID icon appears in the Chrome toolbar

---

## Test the app

### Quick test via the API

```bash
# Obvious phishing site → should return HIGH
curl -s -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"url":"https://amazone-flash-deals-292987988976.europe-west2.run.app"}' \
  | python -m json.tool

# Legitimate site → should return LOW (whitelist, score 0)
curl -s -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"url":"https://amazon.com"}' \
  | python -m json.tool
```

### Test via the demo page

```
http://localhost:8000/test
```

The page contains 6 payment scenarios (card form, checkout button, order, etc.). Clicking a payment button triggers FRAID interception.

### Test the extension on the web

Visit a suspicious site and click a button like **Pay / Buy / Order**. The extension:

1. Intercepte le clic
2. Calls `POST /analyze` on the current URL
3. If `risk_level: HIGH` → shows a **blocking modal** with the score, AI explanation, and signals
4. The user can cancel the payment or proceed anyway

Test URL (known phishing):
```
https://amazone-flash-deals-292987988976.europe-west2.run.app
```

---

## Configuration

Root `.env` file:

```env
# Qdrant (internal Docker service)
QDRANT_URL=http://qdrant:6333
QDRANT_COLLECTION=fraud_sites

# Ollama — access from Docker to the host machine
OLLAMA_BASE_URL=http://host.docker.internal:11434
OLLAMA_MODEL=mistral

# Mistral API (optional — takes priority over Ollama if set)
# MISTRAL_API_KEY=sk-...
```

---

## Enrich the fraud corpus (optional)

Without a corpus, the `semantic_similarity` and `url_fuzzy_hash` signals return 0 — the other signals compensate. To feed Qdrant with real phishing URLs:

```bash
# From the Docker container
docker-compose exec api python ingestion/fetch_feeds.py --limit 500

# Verify
curl http://localhost:8000/health
# → {"corpus_size": 500, ...}
```

---

## Tech stack

| Composant | Technologie |
|---|---|
| API | Python 3.11, FastAPI, uvicorn |
| Signals | httpx, trafilatura, python-whois, tldextract, py-tlsh |
| Embeddings | sentence-transformers (`all-MiniLM-L6-v2`, CPU) |
| Vector store | Qdrant (Docker) |
| LLM | Ollama (`mistral`) + Mistral API as fallback |
| Extension | Chrome MV3, vanilla JS, aucun bundler |
| Infra | Docker Compose |
| Tests | pytest, pytest-asyncio, respx (116 tests, 0 network calls) |

---

## Tests

```bash
pip install -r requirements.txt
pytest tests/ -q
# → 116 passed
```

---

## Signals — default weights

| Signal | Poids | Description |
|---|---|---|
| `domain_entropy` | 30 % | Shannon entropy + brand impersonation detection |
| `domain_age_days` | 25 % | Recently registered domain = suspicious |
| `tls_cert_age_days` | 15 % | Very recent TLS certificate |
| `whois_registrar_risk` | 10 % | Registrar known for hosting phishing |
| `semantic_similarity` | 10 % | Content similarity vs fraud corpus |
| `url_fuzzy_hash_score` | 5 % | URL similar to a known phishing URL |
| `redirect_chain_depth` | 5 % | Abnormally high number of redirects |

Weights can be overridden via environment variables (`W_ENTROPY`, `W_DOMAIN_AGE`, etc.) and are automatically normalized.
