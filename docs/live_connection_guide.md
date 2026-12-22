# Live Network Connection Guide

## Current status

The Streamlit app is a **demo and academic benchmark workbench**. It does not automatically monitor the user's computer, Wi-Fi, router, or any company network. The `api.py` file is a separate FastAPI ingestion prototype. It is not a sensor and is not currently connected to the Streamlit dashboard's live data views.

## Architecture

```text
Authorized network device / approved log source
        |
        v
Network flow exporter or collector
(Zeek, Suricata, NetFlow/IPFIX adapter, firewall export)
        |
        | HTTPS + unique sensor token
        v
FastAPI ingestion service (api.py)
        |
        v
Managed PostgreSQL (DATABASE_URL)
        |
        v
Streamlit dashboard live-events view
[integration still to be implemented]
```

## What exists today

- `api.py` exposes `GET /health` and `POST /v1/flows`.
- Sensor authentication uses `X-Sensor-ID` and a bearer token configured through `SECURITY_SENSOR_TOKENS`.
- Events are metadata-only and limited to 100 per batch.
- The current API applies simple request-rate and error-rate thresholds.
- It stores events and creates incident records through the SQLAlchemy incident store.
- The Streamlit app uses synthetic demo data and uploaded CSVs; it does not yet query live API telemetry.

## Deployment and integration steps

1. Obtain written permission from the network owner. Do not collect traffic without authorization.
2. Select a permitted source of network-flow metadata, such as firewall flow export, NetFlow/IPFIX, Zeek, or Suricata logs. This repository does not install or configure these collectors.
3. Deploy `api.py` as a separate FastAPI service on a secured host. Install `requirements.txt` and run an ASGI server, for example `uvicorn api:app --host 0.0.0.0 --port 8000`. Put it behind HTTPS; do not expose plain HTTP publicly.
4. Provision managed PostgreSQL. Set `DATABASE_URL` in the API hosting environment to the provider's SSL-enabled connection string.
5. Generate a long random token for each sensor. Configure `SECURITY_SENSOR_TOKENS` privately, e.g. `sensor-east:<random-token>,sensor-west:<another-random-token>`. Each token must be at least 32 characters. Never commit tokens.
6. Write/configure a collector adapter mapping source metadata into the `FlowEvent` schema: `event_id`, `timestamp`, `source`, `protocol`, `service`, `duration_sec`, `src_bytes`, `dst_bytes`, `requests_per_min`, and `error_rate`.
7. Send batches of up to 100 events to `POST /v1/flows` with headers `X-Sensor-ID: sensor-east` and `Authorization: Bearer <token>`.
8. Verify `GET /health` reports database connectivity and confirm authorized test events are stored.
9. Implement the missing Streamlit integration: add a read-only query to retrieve telemetry events and display them in a clearly labeled Live Events page. Add pagination, time filters, access controls, and retention limits.
10. Only after those steps, train/validate a model using representative labeled local traffic and integrate model inference into the API. Current threshold rules must not be described as ML predictions.

## API example

```http
GET /health

POST /v1/flows
Content-Type: application/json
X-Sensor-ID: sensor-east
Authorization: Bearer <your-private-token>
```

Example request body:

```json
{
  "events": [
    {
      "event_id": "demo-0001",
      "timestamp": "2026-12-22T10:00:00Z",
      "source": "approved-collector",
      "protocol": "tcp",
      "service": "http",
      "duration_sec": 2.4,
      "src_bytes": 1200,
      "dst_bytes": 3400,
      "requests_per_min": 45,
      "error_rate": 0.02
    }
  ]
}
```

## Security and privacy

- Monitor only networks for which you have explicit authorization.
- Send metadata only; do not send credentials, packet payloads, personal data, or secrets.
- Use HTTPS, per-sensor credentials, token rotation, firewall restrictions, and managed database backups.
- Do not automatically block or quarantine devices based on prototype rules or unvalidated model outputs.
- Treat detections as investigation leads requiring human verification.

## What "live connected" means

A deployment is genuinely live only when a permitted collector is actively sending fresh events to the deployed API, the API is storing them in the database, and the Streamlit dashboard is querying and displaying those same stored events. Merely deploying the Streamlit page or seeing a healthy API response is not proof of live monitoring.
