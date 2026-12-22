"""Authenticated telemetry ingestion API (rule-based starter, not live sensor).

Run separately from Streamlit:
  SECURITY_API_TOKEN=<long-random-secret> DATABASE_URL=<postgres-url> uvicorn api:app

Only accept telemetry from networks and devices you are authorized to monitor.
"""
import hmac
import os
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field, ConfigDict

from src.incident_store import build_engine, initialize_database, create_incidents

app = FastAPI(
    title="Security AI Telemetry API",
    version="0.1.0",
    description="Authenticated ingestion for authorized, metadata-only network flow telemetry.",
)

class FlowEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: str = Field(min_length=1, max_length=120)
    timestamp: str = Field(min_length=10, max_length=40)
    source: str = Field(min_length=1, max_length=120)
    protocol: Literal["tcp", "udp", "icmp", "other"]
    service: str = Field(default="unknown", max_length=80)
    duration_sec: float = Field(ge=0, le=604800)
    src_bytes: float = Field(ge=0, le=1e12)
    dst_bytes: float = Field(ge=0, le=1e12)
    requests_per_min: float = Field(ge=0, le=1e7)
    error_rate: float = Field(ge=0, le=1)

class FlowBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[FlowEvent] = Field(min_length=1, max_length=100)

def require_api_token(authorization: str | None = Header(default=None)):
    configured = os.getenv("SECURITY_API_TOKEN", "")
    if len(configured) < 32:
        raise HTTPException(status_code=503, detail="Telemetry API is not configured with a sufficiently long token.")
    supplied = authorization or ""
    expected = "Bearer " + configured
    if not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Invalid bearer token.")
    return True

def get_engine():
    url = os.getenv("DATABASE_URL")
    if not url:
        raise HTTPException(status_code=503, detail="DATABASE_URL is not configured; persistent ingestion is disabled.")
    engine = build_engine(url)
    initialize_database(engine)
    return engine

@app.get("/health")
def health():
    return {"service": "security-ai-telemetry-api", "status": "available", "mode": "rule-based-ingestion"}

@app.post("/v1/flows", dependencies=[Depends(require_api_token)])
def ingest_flows(batch: FlowBatch):
    engine = get_engine()
    flagged = []
    accepted = []
    for event in batch.events:
        item = event.model_dump()
        score = 0.0
        reasons = []
        if event.requests_per_min >= 300:
            score += 0.5
            reasons.append("request_rate_threshold")
        if event.error_rate >= 0.6:
            score += 0.5
            reasons.append("error_rate_threshold")
        item["ml_risk_score"] = min(score, 1.0)
        item["triage_verdict"] = "SUSPICIOUS" if reasons else "NORMAL"
        accepted.append({"event_id": event.event_id, "verdict": item["triage_verdict"], "reasons": reasons})
        if reasons:
            item["protocol"] = event.protocol
            item["service"] = event.service
            flagged.append(item)
    saved = create_incidents(engine, flagged, "authenticated-telemetry-api", actor="telemetry-api")
    return {"received": len(batch.events), "flagged": len(flagged), "incidents_created": saved, "results": accepted}
