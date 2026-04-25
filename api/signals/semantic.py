import logging

import httpx
import trafilatura
from sentence_transformers import SentenceTransformer

from api import vector_store

_model = SentenceTransformer("all-MiniLM-L6-v2")


async def score(url: str, **ctx) -> float:
    try:
        async with httpx.AsyncClient(timeout=5, follow_redirects=True) as client:
            response = await client.get(url)
        text = trafilatura.extract(response.text) or ""
        if len(text) < 50:
            return 0.0
        vector = _model.encode(text).tolist()
        results = vector_store.search(vector, top_k=1)
        if not results:
            return 0.0
        return float(results[0]["score"])
    except Exception as exc:
        logging.warning("semantic.score failed for %s: %s", url, exc)
        return 0.0
