"""
Esquemas Pydantic para la API.

Definen y validan la forma de las peticiones y respuestas del endpoint
/analyze. Pydantic valida automáticamente los tipos y genera la documentación
OpenAPI/Swagger que FastAPI expone en /docs.
"""
from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel, Field


class LogEntry(BaseModel):
    """Un registro de acceso individual."""
    ip: str = Field(..., examples=["192.168.10.5"])
    endpoint: str = Field("/", examples=["/login"])
    method: str = Field("GET", examples=["POST"])
    status_code: int = Field(200, examples=[401])
    bytes_sent: int = Field(0, examples=[320])
    user_agent: str = Field("", examples=["sqlmap/1.8"])
    response_time_ms: int = Field(0, examples=[45])
    timestamp: Optional[str] = Field(None, examples=["2026-01-01T08:00:00"])


class AnalyzeRequest(BaseModel):
    """Lote de registros a analizar."""
    logs: List[LogEntry] = Field(..., min_length=1)


class RecordVerdict(BaseModel):
    ip: str
    endpoint: str
    status_code: int
    is_anomaly: bool
    anomaly_score: float
    action: str
    reason: str


class IPVerdict(BaseModel):
    ip: str
    verdict: str
    anomalies: int
    requests: int
    max_score: float


class AnalyzeSummary(BaseModel):
    total_records: int
    anomalies: int
    ips_flagged: int


class AnalyzeResponse(BaseModel):
    threat_detected: bool
    recommended_action: str
    summary: AnalyzeSummary
    ip_verdicts: List[IPVerdict]
    records: List[RecordVerdict]
    pipeline: dict
