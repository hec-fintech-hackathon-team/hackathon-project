"""FastAPI main application for FraudLens API."""

import logging
import time
from contextlib import asynccontextmanager
from urllib.parse import urlparse

logging.basicConfig(level=logging.INFO, format="%(levelname)s  %(name)s  %(message)s")

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from .schema import AnalyzeRequest, AnalyzeResponse
from . import analyzer
from . import llm


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan - initialize resources on startup."""
    # Try to initialize vector store if available (Track B)
    try:
        from . import vector_store
        vector_store.ensure_collection()
    except ImportError:
        pass
    except Exception:
        pass

    yield

    # Cleanup (if needed)


app = FastAPI(
    title="FraudLens API",
    description="Real-time fraud detection API for merchant websites",
    version="0.1.0",
    lifespan=lifespan,
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

try:
    app.mount("/static", StaticFiles(directory="extension"), name="static")
except RuntimeError:
    pass  # extension/ not present in this environment


@app.get("/test")
async def test_page():
    return RedirectResponse(url="/static/test_page.html")


@app.post("/analyze", response_model=AnalyzeResponse)
async def analyze_url(request: AnalyzeRequest) -> AnalyzeResponse:
    """
    Analyze a URL for fraud risk.

    Returns a risk score (0-100), risk level, signal breakdown,
    and a French explanation.
    """
    url_str = str(request.url)

    # Validate URL scheme
    parsed = urlparse(url_str)
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(
            status_code=400,
            detail="URL must use http or https scheme"
        )

    start_time = time.perf_counter()

    # Run analysis
    result = await analyzer.analyze(url_str)

    # Generate explanation
    explanation = await llm.explain(
        url_str,
        result["risk_score"],
        result["signals"]
    )

    # Calculate processing time
    processing_ms = int((time.perf_counter() - start_time) * 1000)

    return AnalyzeResponse(
        url=result["url"],
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        signals=result["signals"],
        explanation=explanation,
        processing_ms=processing_ms,
    )


@app.get("/health")
async def health_check() -> dict:
    """
    Health check endpoint.

    Returns status of API and Qdrant connection with corpus size.
    """
    qdrant_status = "unavailable"
    corpus_size = 0

    try:
        from . import vector_store
        corpus_size = vector_store.count()
        qdrant_status = "ok"
    except ImportError:
        qdrant_status = "not_configured"
    except Exception:
        qdrant_status = "error"

    return {
        "status": "ok",
        "qdrant": qdrant_status,
        "corpus_size": corpus_size,
    }
