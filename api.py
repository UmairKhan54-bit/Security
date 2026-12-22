"""Authenticated metadata-only network flow ingestion API.

Configure DATABASE_URL and SECURITY_SENSOR_TOKENS outside source control.
SECURITY_SENSOR_TOKENS format: sensor-east:<32+ char token>,sensor-west:<token>
"""
import hmac
import os
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field, ConfigDict
from sqlalchemy import text

from src.incident_store import (
    build_engine, initialize_database, create_incidents,
    store_telemetry_event, telemetry_event_count,
)

app = FastAPI(title="Security AI Telemetry API", version="0.2.0",
              description="Per-sensor authenticated network-flow metadata ingestion.")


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


def sensor_tokens():
    pairs = {}
    for entry in os.getenv("SECURITY_SENSOR_TOKENS", "").split(","):
        if ":" in entry:
            sensor_id, token = entry.split(":", 1)
            if sensor_id and len(token) >= 32:
                pairs[sensor_id] = token
    return pairs


def require_sensor(authorization: str | None = Header(default=None),
                   x_sensor_id: str | None = Header(default=None)):
    tokens = sensor_tokens()
    if not tokens:
        raise HTTPException(status_code=503, detail="No sensor credentials configured.")
    if not x_sensor_id or x_sensor_id not in tokens:
        raise HTTPException(status_code=401, detail="Unknown sensor identity.")
    if not hmac.compare_digest(authorization or "", "Bearer " + tokens[x_sensor_id]):
        raise HTTPException(status_code=401, detail="Invalid sensor credentials.")
    return x_sensor_id


def get_engine():
    url = os.getenv("DATABASE_URL", "")
    if not url:
        raise HTTPException(status_code=503, detail="DATABASE_URL is not configured.")
    engine = build_engine(url)
    initialize_database(engine)
    return engine


@app.get("/health")
def health():
    result = {"service": "security-ai-telemetry-api", "status": "available",
              "database": "not_checked", "stored_events": None,
              "mode": "rule-based-ingestion"}
    try:
        engine = get_engine()
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        result["database"] = "connected"
        result["stored_events"] = telemetry_event_count(engine)
    except Exception:
        result["status"] = "degraded"
        result["database"] = "unavailable"
    return result


@app.post("/v1/flows")
def ingest_flows(batch: FlowBatch, sensor_id: str = Depends(require_sensor)):
    engine = get_engine()
    accepted, flagged, duplicates = [], [], 0
    for event in batch.events:
        item = event.model_dump()
        score, reasons = 0.0, []
        if event.requests_per_min >= 300:
            score += 0.5
            reasons.append("request_rate_threshold")
        if event.error_rate >= 0.6:
            score += 0.5
            reasons.append("error_rate_threshold")
        verdict = "SUSPICIOUS" if reasons else "NORMAL"
        inserted = store_telemetry_event(engine, item, sensor_id, min(score, 1.0), verdict, reasons)
        if not inserted:
            duplicates += 1
            accepted.append({"event_id": event.event_id, "status": "duplicate"})
            continue
        accepted.append({"event_id": event.event_id, "status": "stored",
                         "verdict": verdict, "reasons": reasons})
        if reasons:
            item["ml_risk_score"] = min(score, 1.0)
            item["triage_verdict"] = verdict
            item["protocol"] = event.protocol
            item["service"] = event.service
            flagged.append(item)
    saved = create_incidents(engine, flagged, "authenticated-telemetry-api",
                             actor="sensor:" + sensor_id)
    return {"received": len(batch.events), "flagged": len(flagged),
            "duplicates": duplicates, "incidents_created": saved, "results": accepted}
