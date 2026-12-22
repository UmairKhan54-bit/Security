# Authorized telemetry API

This is an early authenticated ingestion service for metadata-only network-flow events. It is not a packet sensor, SIEM, or validated machine-learning detector. Its current detection logic is transparent threshold-based triage.

## Run locally

```bash
python -m pip install -r requirements.txt
```

Set environment variables outside source control:

- `SECURITY_API_TOKEN`: random secret of at least 32 characters.
- `DATABASE_URL`: SQLAlchemy URL for a managed PostgreSQL database.

Then run:

```bash
uvicorn api:app --host 127.0.0.1 --port 8000
```

Use a reverse proxy with HTTPS and network restrictions before exposing it beyond localhost. Do not commit tokens or database credentials.

## Health check

`GET /health` reports API process availability only. It does not test database readiness or detection quality.

## Submit a batch

`POST /v1/flows` with `Authorization: Bearer <token>` and JSON:

```json
{
  "events": [
    {
      "event_id": "flow-0001",
      "timestamp": "2026-12-22T12:00:00Z",
      "source": "authorized-sensor-east",
      "protocol": "tcp",
      "service": "https",
      "duration_sec": 2.5,
      "src_bytes": 1200,
      "dst_bytes": 5400,
      "requests_per_min": 420,
      "error_rate": 0.72
    }
  ]
}
```

The current starter rules flag a flow if request rate is at least 300/minute or error rate is at least 0.60. These are example thresholds, not evidence of malicious behavior. Tune and validate them with authorized, representative traffic and an analyst review process.

## Limitations before production

- No TLS termination, API key rotation, per-sensor identities, or rate limiting is built into this starter.
- No event deduplication/idempotency storage yet; clients should avoid blind retries.
- The API stores flagged events as incidents, not every raw event.
- The current incident schema does not retain the event ID, timestamp, source sensor or rule evidence as dedicated fields.
- No queue, streaming broker, background workers, alert delivery, or service-level monitoring.
- The API token is a shared bearer secret; use a secrets manager and rotate it.
- The Streamlit UI and API are separate processes and require separately configured deployments.

Only ingest metadata from networks and devices you are authorized to monitor. Do not send packet payloads, passwords, tokens, or personal data.
