# Security AI — Network Threat Detection Workbench

A Streamlit university project for the Programming for Artificial Intelligence Fall 2026 assignment. It demonstrates network-traffic analysis, supervised Machine Learning experiments, and a documented path toward authorized live telemetry ingestion.

## Start here

The dashboard is organized as a simple sequence:

1. **Start Here** — understand the project and the correct order to use it.
2. **Dashboard** — view generated sample traffic and demo indicators.
3. **Analyze Traffic** — upload an authorized, sanitized CSV and inspect triage output.
4. **Train & Test AI** — compare demonstration models and run the UNSW-NB15 benchmark using its separate training and testing CSV files.
5. **Incident Review** — review records saved for analyst follow-up.
6. **Live Connection Guide** — learn what is required to connect a real, authorized network telemetry source.
7. **System Status** — inspect runtime and configured capabilities.

## Demo vs real benchmark

- **Demo mode:** the Dashboard and demo model lab generate synthetic network-flow records. Scores are illustrative only; they are not UNSW-NB15 results or proof of real-world detection.
- **CSV triage:** uploaded CSVs currently use a model trained on synthetic data. Outputs are research triage hints and must be checked by a human.
- **UNSW-NB15 benchmark:** upload official training and testing CSV partitions in Train & Test AI. The project audits the files, creates EDA plots, and compares Logistic Regression, Random Forest, and Extra Trees using the held-out test partition. Preprocessing is fitted on training data only.

Dataset information: https://research.unsw.edu.au/projects/unsw-nb15-dataset

## Download benchmark data

The benchmark CSVs are not committed to this public repository. Run:

```bash
python scripts/download_unsw_nb15.py
```

The downloader verifies file hashes and expected CSV structure. It downloads from a community GitHub LFS mirror, not directly from UNSW. Disclose this provenance in academic work. Official train/test CSVs can also be uploaded in the dashboard.

## Live network connection

**Live monitoring is not active by default.** The dashboard does not capture traffic from your laptop, Wi-Fi, router, or company network. The repository contains an early FastAPI ingestion service in `api.py`, but it is not yet connected to a live collector or to a live-events view in Streamlit.

```text
Authorized network telemetry source
        ↓
Approved flow/log collector
        ↓ HTTPS + per-sensor token
FastAPI ingestion API (api.py)
        ↓
Managed PostgreSQL
        ↓
Streamlit live-events dashboard (integration still required)
```

The current API stores metadata and applies simple request-rate/error-rate rules. It does not run the UNSW-trained ML model on incoming live traffic. Follow [docs/live_connection_guide.md](docs/live_connection_guide.md) for architecture, deployment requirements, event schema, and remaining integration work.

## Deploy the dashboard

1. Open https://share.streamlit.io/.
2. Choose **New app**.
3. Repository: `UmairKhan54-bit/Security`
4. Branch: `main`
5. Main file: `app.py`
6. Deploy.

The dashboard currently runs in public demo mode without the `USERS` login secret. This is suitable only for non-sensitive demonstration data. Do not upload private or production network logs. Restore authentication before operational use.

## Local setup

Python 3.11 or 3.12 recommended.

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pytest -q
streamlit run app.py
```

## Project structure

- `app.py` — Streamlit dashboard and workspaces
- `api.py` — separate authenticated metadata-ingestion API prototype
- `src/data_io.py` — demo data generation and CSV validation
- `src/model.py` — demonstration model training and scoring
- `src/unsw_pipeline.py` — UNSW-NB15 audit, EDA, and held-out experiments
- `src/incident_store.py` — incident and telemetry database operations
- `tests/` — automated tests
- `docs/` — assignment, setup, security, and live-connection guides

## Current limitations

This is an academic research/demo workbench, not a production IDS/IPS or SOC. It does not capture packets, install a collector, continuously monitor a network, send production alerts, or block traffic. The live API is a prototype and its threshold rules are not ML predictions. The Streamlit dashboard still needs a live telemetry query/view, a collector adapter, and validated model inference before it can be described as a live AI detector.

Only monitor networks with explicit permission. Do not upload credentials, personal data, packet payloads, or sensitive production logs. Never automatically block traffic based only on experimental model output.

## Academic integrity

Run the benchmark on actual dataset files and report only measured results. Explain preprocessing, model choices, limitations, dataset provenance, and genuine team contributions during the viva.
