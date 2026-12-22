# Cybersecurity Network Traffic Classification - UNSW-NB15

Streamlit academic project for Programming for Artificial Intelligence, Fall 2026. Upload the official UNSW-NB15 training and testing CSVs to audit data, explore features and compare three supervised scikit-learn models.

IMPORTANT: This is a classroom research prototype, not a production IDS/IPS. Do not automatically block traffic or make high-stakes decisions. Benchmark performance is not proof of real-world protection.

## Deploy directly to Streamlit Community Cloud
1. Visit https://share.streamlit.io/ and choose New app.
2. Repository: UmairKhan54-bit/Security
3. Branch: main
4. Main file path: app.py
5. Deploy. No secrets are required.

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

## Dataset
Download official labelled UNSW-NB15 train and test CSVs from https://research.unsw.edu.au/projects/unsw-nb15-dataset. Review publisher terms and cite the dataset paper. The publisher describes a hybrid of real normal activity and synthetically generated attack behaviours. Do not redistribute raw data unless permitted.

Upload both partitions in the app. The official train/test split is preserved. Binary target is label (0 normal, 1 attack). Predictors exclude label, attack_cat, identifiers, IP addresses and timestamps. Imputation, scaling and encoding are fitted on training data only.

CLI audit:
```bash
python scripts/audit_unsw_nb15.py --train path/to/training.csv --test path/to/testing.csv
```
Writes reports/dataset_audit.json. The recorded hash is over parsed CSV re-serialization, not the original upload bytes.

## Main files
- app.py: Streamlit benchmark workflow
- src/unsw_pipeline.py: audit, cleaning, EDA and experiments
- scripts/audit_unsw_nb15.py: reproducible CLI audit
- tests/: edge-case tests
- docs/proposal.md and docs/dataset_comparison.md: project framing and dataset research
- docs/technical_report_template.md: report structure
- docs/presentation_slides.md: 10-slide presentation and viva prompts
- docs/project_log.md and docs/contribution_matrix.md: team evidence templates

## Academic integrity
Run the project on official files and use only actual generated audit/metrics. Interpret at least four charts. Team of 3-4: each member must contribute identifiable commits from their own GitHub account and prepare for individual viva. Complete report to 8-12 pages and presentation to 8-10 slides. Do not fabricate outputs or contributions.
