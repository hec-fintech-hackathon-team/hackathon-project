# FraudLens

**Détection de fraude en temps réel sur les sites marchands.**

FraudLens analyse une URL et retourne un score de risque 0–100, une explication en français générée par IA, et une extension Chrome qui intercepte les paiements suspects avant qu'ils ne soient effectués.

---

## Demo rapide

```
POST /analyze
{ "url": "https://amazone-flash-deals-292987988976.europe-west2.run.app" }
```

```json
{
  "risk_score": 75,
  "risk_level": "HIGH",
  "explanation": "Ce site usurpe la marque Amazon sur une infrastructure cloud éphémère. Le domaine a été enregistré très récemment et présente une entropie élevée caractéristique des campagnes de phishing automatisées.",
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
│  • Intercepte les clics sur boutons de paiement     │
│  • Bloque et affiche une modale si score ≥ 70       │
│  • Popup avec explication IA + signaux détaillés    │
└──────────────────────┬──────────────────────────────┘
                       │ POST /analyze
┌──────────────────────▼──────────────────────────────┐
│  FastAPI — api/main.py                              │
│  asyncio.gather → 7 signaux en parallèle            │
├─────────────────────────────────────────────────────┤
│  Signaux (0.0 – 1.0 chacun)                        │
│  • domain_entropy     — entropie + usurpation marque│
│  • domain_age_days    — âge WHOIS du domaine        │
│  • whois_registrar    — réputation du registrar     │
│  • tls_cert_age       — ancienneté du certificat    │
│  • semantic_similarity— similarité vs corpus fraude │
│  • url_fuzzy_hash     — hash tlsh vs phishing connu │
│  • redirect_chain     — profondeur des redirections │
├─────────────────────────────────────────────────────┤
│  Score fusion → weighted sum → 0–100                │
│  Explication → Ollama (mistral) → Mistral API       │
├─────────────────────────────────────────────────────┤
│  Qdrant (vecteurs)   •   Docker                     │
└─────────────────────────────────────────────────────┘
```

---

## Lancer l'application

### Prérequis

- [Docker Desktop](https://www.docker.com/products/docker-desktop)
- [Ollama](https://ollama.com) avec le modèle `mistral`
- Chrome (pour l'extension)

### 1. Cloner et configurer

```bash
git clone <repo>
cd hackathon-project

cp .env.example .env
# Éditer .env si nécessaire (voir section Configuration)
```

### 2. Démarrer Ollama (explication IA)

```bash
ollama pull mistral
ollama serve          # reste en arrière-plan
```

> Si Ollama est déjà en cours (`address already in use`), c'est normal — il tourne déjà.

### 3. Démarrer l'API + Qdrant

```bash
docker-compose up
```

Vérifier que tout fonctionne :

```bash
curl http://localhost:8000/health
# → {"status":"ok","qdrant":"ok","corpus_size":0}
```

### 4. Installer l'extension Chrome

1. Ouvrir `chrome://extensions`
2. Activer le **mode développeur** (toggle en haut à droite)
3. Cliquer **Charger l'extension non empaquetée**
4. Sélectionner le dossier `extension/`
5. L'icône FraudLens apparaît dans la barre Chrome

---

## Tester l'application

### Test rapide via l'API

```bash
# Site de phishing évident → doit retourner HIGH
curl -s -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"url":"https://amazone-flash-deals-292987988976.europe-west2.run.app"}' \
  | python -m json.tool

# Site légitime → doit retourner LOW (whitelist, score 0)
curl -s -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"url":"https://amazon.com"}' \
  | python -m json.tool
```

### Test via la page de démonstration

```
http://localhost:8000/test
```

La page contient 6 scénarios de paiement (formulaire carte, bouton checkout, commande, etc.). Cliquer sur un bouton de paiement déclenche l'interception FraudLens.

### Test de l'extension sur le web

Visiter un site suspect et cliquer sur un bouton de type **Payer / Acheter / Commander**. L'extension :

1. Intercepte le clic
2. Appelle `POST /analyze` sur l'URL courante
3. Si `risk_level: HIGH` → affiche une **modale bloquante** avec score, explication IA et signaux
4. L'utilisateur peut annuler le paiement ou continuer malgré tout

URL de test (phishing connu) :
```
https://amazone-flash-deals-292987988976.europe-west2.run.app
```

---

## Configuration

Fichier `.env` à la racine :

```env
# Qdrant (service Docker interne)
QDRANT_URL=http://qdrant:6333
QDRANT_COLLECTION=fraud_sites

# Ollama — accès depuis Docker vers la machine hôte
OLLAMA_BASE_URL=http://host.docker.internal:11434
OLLAMA_MODEL=mistral

# Mistral API (optionnel — prioritaire sur Ollama si défini)
# MISTRAL_API_KEY=sk-...
```

---

## Enrichir le corpus de fraude (optionnel)

Sans corpus, les signaux `semantic_similarity` et `url_fuzzy_hash` retournent 0 — les autres signaux compensent. Pour alimenter Qdrant avec des URLs de phishing réelles :

```bash
# Depuis le conteneur Docker
docker-compose exec api python ingestion/fetch_feeds.py --limit 500

# Vérifier
curl http://localhost:8000/health
# → {"corpus_size": 500, ...}
```

---

## Stack technique

| Composant | Technologie |
|---|---|
| API | Python 3.11, FastAPI, uvicorn |
| Signaux | httpx, trafilatura, python-whois, tldextract, py-tlsh |
| Embeddings | sentence-transformers (`all-MiniLM-L6-v2`, CPU) |
| Vector store | Qdrant (Docker) |
| LLM | Ollama (`mistral`) + Mistral API en fallback |
| Extension | Chrome MV3, vanilla JS, aucun bundler |
| Infra | Docker Compose |
| Tests | pytest, pytest-asyncio, respx (116 tests, 0 appel réseau) |

---

## Tests

```bash
pip install -r requirements.txt
pytest tests/ -q
# → 116 passed
```

---

## Signaux — poids par défaut

| Signal | Poids | Description |
|---|---|---|
| `domain_entropy` | 30 % | Entropie Shannon + détection usurpation de marque |
| `domain_age_days` | 25 % | Domaine enregistré récemment = suspect |
| `tls_cert_age_days` | 15 % | Certificat TLS très récent |
| `whois_registrar_risk` | 10 % | Registrar connu pour héberger du phishing |
| `semantic_similarity` | 10 % | Similarité du contenu vs corpus de fraude |
| `url_fuzzy_hash_score` | 5 % | URL similaire à une URL de phishing connue |
| `redirect_chain_depth` | 5 % | Nombre de redirections anormalement élevé |

Les poids sont surchargeables via variables d'environnement (`W_ENTROPY`, `W_DOMAIN_AGE`, etc.) et normalisés automatiquement.
