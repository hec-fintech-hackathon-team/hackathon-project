import os
import uuid
import logging
from datetime import datetime, timezone

from dotenv import load_dotenv
from qdrant_client import QdrantClient
from qdrant_client.models import (
    Distance,
    VectorParams,
    PointStruct,
)

load_dotenv()

_QDRANT_URL = os.getenv("QDRANT_URL", "http://localhost:6333")
_COLLECTION = os.getenv("QDRANT_COLLECTION", "fraud_sites")
_VECTOR_DIM = 384

_client: QdrantClient | None = None


def get_client() -> QdrantClient:
    global _client
    if _client is None:
        _client = QdrantClient(url=_QDRANT_URL)
    return _client


def ensure_collection() -> None:
    client = get_client()
    existing = {c.name for c in client.get_collections().collections}
    if _COLLECTION not in existing:
        client.create_collection(
            collection_name=_COLLECTION,
            vectors_config=VectorParams(size=_VECTOR_DIM, distance=Distance.COSINE),
        )
        logging.info("Created Qdrant collection '%s'", _COLLECTION)
    else:
        logging.debug("Qdrant collection '%s' already exists", _COLLECTION)


def upsert(url: str, vector: list[float], source: str = "manual") -> None:
    client = get_client()
    point = PointStruct(
        id=str(uuid.uuid4()),
        vector=vector,
        payload={
            "url": url,
            "source": source,
            "ingested_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    client.upsert(collection_name=_COLLECTION, points=[point])


def search(vector: list[float], top_k: int = 1) -> list[dict]:
    client = get_client()
    response = client.query_points(
        collection_name=_COLLECTION,
        query=vector,
        limit=top_k,
        with_payload=True,
    )
    return [{"score": hit.score, "payload": hit.payload} for hit in response.points]


def count() -> int:
    client = get_client()
    return client.count(collection_name=_COLLECTION).count
