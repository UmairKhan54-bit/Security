# Cyber Triage ML

A Streamlit academic prototype for cybersecurity network-flow triage. It combines synthetic demo data, validated CSV uploads, leakage-aware scikit-learn experiments, exploratory charts, heuristic spike checks, and optional Telegram admin notifications.

> **Scope:** This is a triage/research aid, not a firewall, IDS/IPS, malware scanner, incident-response service, or guarantee that a website is safe.

## Features
- Starts without a bundled dataset using deterministic synthetic demo flows.
- Accepts CSV files using the schema in docs/dataset_audit.md.
- Compares logistic-regression baseline, engineered-feature logistic regression, and histogram gradient boosting.
- Fits preprocessing only on training data using scikit-learn Pipelines.
- Shows precision, recall, F1, accuracy, confusion matrices, and EDA.
- Applies transparent rate/error heuristics alongside model scores.
- Optional Telegram alerts with threshold and cooldown; dry-run is enabled by default.
- Includes pytest edge-case tests and project documentation.

## Quickstart
Python 3.12 is recommended.

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pytest -q
streamlit run app.py
```

## Telegram alerts
Add these in Streamlit Community Cloud → App settings → Secrets, or use environment variables locally:

```toml
TELEGRAM_BOT_TOKEN = "your_bot_token"
TELEGRAM_CHAT_ID = "your_chat_id"
```

Never commit real tokens. Keep dry-run enabled while testing. Disable it only when you intentionally want the button to send a message.

## Deploy
1. Push this repository to GitHub.
2. Create a Streamlit Community Cloud app from the repository.
3. Select branch feat/cyber-triage-ml (or main after review), entry point app.py, and Python 3.12.
4. Add Telegram secrets only if notifications are required.

## Documents
- docs/proposal.md
- docs/dataset_audit.md
- docs/contribution_matrix.md

## Responsible use
Synthetic metrics are not real-world detection performance. Do not upload credentials, personal data, packet payloads, or confidential logs. Monitor only systems for which you have permission. Review false positives and false negatives manually; do not automate blocking or punitive actions from these scores.
