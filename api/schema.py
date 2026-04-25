"""Pydantic models for FraudLens API."""

from pydantic import BaseModel, HttpUrl


class AnalyzeRequest(BaseModel):
    """Request model for POST /analyze."""
    url: HttpUrl


class AnalyzeResponse(BaseModel):
    """Response model for POST /analyze."""
    url: str
    risk_score: int  # 0-100
    risk_level: str  # LOW, MEDIUM, HIGH
    signals: dict[str, float]  # 7 signal keys
    explanation: str
    processing_ms: int
