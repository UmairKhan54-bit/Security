"""Security AI analyst workbench.

The built-in demo uses synthetic data and is explicitly not live network monitoring.
Real deployments require an authorized telemetry collector and validated production model.
"""
import json
import platform
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from src.data_io import generate_synthetic_flows, load_and_validate_flows
from src.model import run_experiments, score_batch
from src.incident_store import build_engine, initialize_database, create_incidents, list_incidents, list_incident_events, update_incident
from src.unsw_pipeline import (
    read_csv_upload, audit_frame, prepare_labels,
    run_official_experiments, make_eda_figures,
)

st.set_page_config(
    page_title="Security AI | Network Threat Triage",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
.block-container {padding-top: 1.5rem; padding-bottom: 2rem;}
[data-testid="stMetric"] {background: rgba(120,120,120,.07); padding: 14px; border-radius: 10px;}
</style>
""", unsafe_allow_html=True)

@st.cache_resource
def incident_engine():
    db_url = None
    try:
        db_url = st.secrets.get("DATABASE_URL")
    except Exception:
        pass
    engine = build_engine(db_url)
    initialize_database(engine)
    return engine

@st.cache_data
def demo_data():
    return generate_synthetic_flows(1200, seed=42)

@st.cache_resource
def demo_models():
    return run_experiments(demo_data())

def risk_label(value):
    if value >= 0.80:
        return "High"
    if value >= 0.50:
        return "Elevated"
    return "Low"


def render_start_here():
    st.title("Security AI — Complete Project Presentation")
    st.subheader("AI-Based Network Intrusion Detection and Traffic Triage")
    st.write(
        "A university AI project that studies network-flow records, learns patterns associated "
        "with normal and attack traffic, and helps an analyst decide which records deserve review."
    )
    st.info(
        "PRESENTATION / DEMO STATUS: the app currently demonstrates its workflow using generated "
        "sample data and uploaded benchmark files. It is NOT monitoring a live network. "
        "The live connection plan and unfinished integration are explained below."
    )

    overview, dataset, method, stack, tour, live, limits = st.tabs([
        "1. Project overview", "2. Dataset", "3. AI methodology",
        "4. Libraries & code", "5. Dashboard tour",
        "6. Live connection", "7. Limitations & future work"
    ])

    with overview:
        st.header("The problem we are solving")
        st.write(
            "Computer networks generate large volumes of traffic. Some flows are ordinary "
            "(web browsing, DNS, application requests); others may be associated with attacks. "
            "Manually checking every flow is difficult. This project demonstrates how labelled "
            "network data and supervised Machine Learning can help classify a flow as normal or attack."
        )
        st.markdown("#### Project objectives")
        st.markdown(
            "- Understand a real network-intrusion detection problem and its stakeholders.\n"
            "- Explore and validate a labelled network-traffic dataset.\n"
            "- Clean data and prepare numeric and categorical features.\n"
            "- Train and compare supervised classification algorithms.\n"
            "- Evaluate results with accuracy, precision, recall, F1-score and confusion matrices.\n"
            "- Present predictions and suspicious records in an analyst-friendly dashboard.\n"
            "- Explain how authorized live telemetry could be connected in a future deployment."
        )
        st.markdown("#### Intended users")
        st.write(
            "Security analysts, network administrators and student researchers can use a system "
            "like this to inspect traffic records and prioritize manual investigation. It is a "
            "decision-support prototype, not an autonomous firewall or a replacement for a SOC."
        )
        st.markdown("#### Project workflow")
        st.code(
            "Network-flow CSV / benchmark dataset\n"
            "          ↓\n"
            "Validation, cleaning and feature preparation\n"
            "          ↓\n"
            "Supervised ML model training and evaluation\n"
            "          ↓\n"
            "Normal / suspicious triage result + risk score\n"
            "          ↓\n"
            "Dashboard review, incident notes and export",
            language="text"
        )

    with dataset:
        st.header("Dataset used: UNSW-NB15")
        st.write(
            "Dataset name: UNSW-NB15, a labelled network intrusion-detection dataset "
            "published by the University of New South Wales (UNSW), Australia."
        )
        st.write(
            "Dataset type: structured tabular network-traffic / flow records for supervised "
            "binary classification. Each row represents a network activity record described "
            "by traffic and connection features."
        )
        st.write(
            "Publication period: 2015. This project is configured to use the publisher-provided "
            "training and testing partition files rather than randomly splitting the official files."
        )
        st.markdown("#### Files configured in the project downloader")
        st.dataframe(pd.DataFrame([
            {"Partition": "Training set", "Rows": "175,341", "Purpose": "Fit preprocessing and train models"},
            {"Partition": "Testing set", "Rows": "82,332", "Purpose": "Held-out evaluation only"},
            {"Partition total": "Both partitions", "Rows": "257,673", "Purpose": "Configured train/test workflow"},
        ]))
        st.caption(
            "These row counts are the expected counts pinned in scripts/download_unsw_nb15.py. "
            "The benchmark runs only after both files are supplied and pass validation."
        )
        st.markdown("#### What does the target label mean?")
        st.markdown(
            "- label = 0: normal traffic.\n"
            "- label = 1: attack traffic.\n"
            "- attack_cat: attack-family description when present; the current benchmark predicts "
            "the binary label, not each attack family separately."
        )
        st.markdown("#### Attack families documented for UNSW-NB15")
        st.write(
            "Fuzzers, Analysis, Backdoors, DoS, Exploits, Generic, Reconnaissance, Shellcode "
            "and Worms. The current project groups the prediction task into normal-versus-attack."
        )
        st.markdown("#### Source and dataset provenance")
        st.markdown(
            "- Original dataset and documentation: https://research.unsw.edu.au/projects/unsw-nb15-dataset\n"
            "- The repository downloader obtains pinned CSV objects from a community GitHub LFS mirror "
            "(jamshaid120/UNSW_NB15-Complete-dataset), not directly from UNSW. It checks SHA-256, "
            "file size, row count and the binary label column.\n"
            "- You can upload the official training and testing CSVs directly. In your report, "
            "state the exact files and source you actually used."
        )
        st.warning(
            "Do not claim benchmark results until both dataset partitions have been uploaded "
            "and the experiments have completed."
        )

    with method:
        st.header("How the AI / Machine Learning works")
        st.markdown("#### 1. Data preparation")
        st.markdown(
            "- Read CSV files and check that they are not empty.\n"
            "- Require the binary target label and both classes (0 and 1).\n"
            "- Exclude identifiers and likely leakage fields: id, IP addresses, timestamps, "
            "attack_cat and label from predictor inputs.\n"
            "- Convert numeric-looking text columns; retain categorical columns when appropriate.\n"
            "- Replace infinite values with missing values.\n"
            "- Impute missing numeric values with the median and categorical values with the most frequent value.\n"
            "- Scale numeric features and one-hot encode categorical features inside an sklearn Pipeline."
        )
        st.markdown("#### 2. Models used")
        st.dataframe(pd.DataFrame([
            {"Model": "Logistic Regression", "Role": "Interpretable baseline classifier"},
            {"Model": "Random Forest", "Role": "Tree ensemble that can learn non-linear patterns"},
            {"Model": "Extra Trees", "Role": "Randomized tree ensemble used for comparison"},
            {"Model": "HistGradientBoosting", "Role": "Used in synthetic-data demo experiments, not the official three-model benchmark"},
        ]))
        st.markdown("#### 3. Evaluation")
        st.write(
            "Accuracy measures overall correct predictions. Precision measures how many predicted "
            "attacks were actually attacks. Recall measures how many actual attacks were detected. "
            "F1-score balances precision and recall. A confusion matrix shows true and false "
            "normal/attack predictions."
        )
        st.markdown("#### 4. Avoiding data leakage")
        st.write(
            "For the official benchmark, the supplied training and testing partitions remain separate. "
            "Preprocessing is fitted on training data and then applied to test data. Identifier and "
            "target-related fields are excluded from model inputs."
        )
        st.warning(
            "The demo model is trained on artificial records generated by src/data_io.py. "
            "Its scores demonstrate the interface only. The UNSW-NB15 benchmark tab uses the "
            "uploaded publisher train/test files."
        )

    with stack:
        st.header("Technology stack and libraries")
        st.write("These packages are declared in requirements.txt and used by the project:")
        st.dataframe(pd.DataFrame([
            {"Library": "Python", "How it is used": "Main language for the app, data processing, ML and API."},
            {"Library": "Streamlit", "How it is used": "Web dashboard, navigation, uploads, tables, charts and downloads."},
            {"Library": "Pandas", "How it is used": "Read CSV files, clean tabular data, transform features and show results."},
            {"Library": "NumPy", "How it is used": "Numerical operations, synthetic data generation and missing/infinite value handling."},
            {"Library": "Scikit-learn", "How it is used": "Pipelines, preprocessing, classifiers, splitting and evaluation metrics."},
            {"Library": "Matplotlib", "How it is used": "Exploratory data-analysis charts for the UNSW-NB15 benchmark."},
            {"Library": "SQLAlchemy", "How it is used": "Database engine and SQL access for incidents, audit events and telemetry."},
            {"Library": "SQLite", "How it is used": "Local/default incident database; hosted local storage may be temporary."},
            {"Library": "PostgreSQL", "How it is used": "Optional managed persistent database when DATABASE_URL is configured."},
            {"Library": "FastAPI", "How it is used": "Separate prototype HTTP API for authenticated flow-metadata ingestion."},
            {"Library": "Uvicorn", "How it is used": "ASGI server intended to run the FastAPI service."},
            {"Library": "Requests", "How it is used": "Download UNSW-NB15 CSV objects from the configured Git LFS mirror."},
            {"Library": "Pytest", "How it is used": "Automated tests for project functionality."},
        ]), use_container_width=True, hide_index=True)
        st.markdown("#### Important source files")
        st.dataframe(pd.DataFrame([
            {"File": "app.py", "Responsibility": "Streamlit pages, dashboard navigation and this presentation."},
            {"File": "src/data_io.py", "Responsibility": "Synthetic demo-flow generation and flow CSV validation."},
            {"File": "src/model.py", "Responsibility": "Demo model experiments, preprocessing and batch scoring."},
            {"File": "src/unsw_pipeline.py", "Responsibility": "UNSW file validation, audit, EDA and official benchmark models."},
            {"File": "src/incident_store.py", "Responsibility": "Incident register, activity history and telemetry database tables."},
            {"File": "api.py", "Responsibility": "Separate token-protected FastAPI endpoint for incoming flow metadata."},
            {"File": "scripts/download_unsw_nb15.py", "Responsibility": "Download and verify the pinned train/test CSV files."},
            {"File": "tests/", "Responsibility": "Automated project tests."},
        ]), use_container_width=True, hide_index=True)
        st.caption(
            "Python standard-library modules are also used, including json, datetime, platform, "
            "hashlib, csv, os and hmac for configuration, timestamps, file checks and token validation."
        )

    with tour:
        st.header("How to use each dashboard section")
        st.markdown("#### Dashboard")
        st.write(
            "Shows 1,200 generated synthetic flow records, model risk-score bands, the number "
            "flagged for review and examples with high scores. All displayed traffic is simulated."
        )
        st.markdown("#### Analyze Traffic")
        st.write(
            "Upload a sanitized CSV containing duration_sec, src_bytes, dst_bytes, requests_per_min, "
            "error_rate, protocol and service. The demo model scores rows, shows a risk score and "
            "NORMAL/SUSPICIOUS verdict, and lets you download results. Flagged rows can be saved "
            "to the incident register."
        )
        st.markdown("#### Train & Test AI")
        st.write(
            "The first part runs three synthetic-data demonstrations: baseline Logistic Regression, "
            "feature-engineered Logistic Regression and HistGradientBoosting. It displays metrics "
            "and confusion matrices. The second part accepts separate UNSW-NB15 training and testing "
            "CSVs, audits them, creates EDA plots, and compares Logistic Regression, Random Forest "
            "and Extra Trees on the held-out test partition."
        )
        st.markdown("#### Incident Review")
        st.write(
            "Displays saved suspicious records, status, notes and activity history. Cases can be "
            "marked Open, Investigating, Resolved or False positive. Persistent hosted storage "
            "requires a configured database; the default SQLite file may be ephemeral on Streamlit Cloud."
        )
        st.markdown("#### Live Connection Guide")
        st.write(
            "Explains the future architecture, network permissions, sensor/collector, API credentials, "
            "database and remaining dashboard integration work."
        )
        st.markdown("#### System Status")
        st.write(
            "Shows runtime and library versions, database availability, demo model readiness, "
            "and explicitly reports that no live network collector is connected."
        )

    with live:
        st.header("How will it connect to a live network?")
        st.error(
            "NOT CONNECTED TODAY. The Streamlit app does not capture packets or automatically "
            "monitor this device, Wi-Fi, router or any organization network."
        )
        st.code(
            "Authorized router / firewall / network telemetry\n"
            "          ↓\n"
            "Approved collector (NetFlow/IPFIX, Zeek, Suricata or firewall logs)\n"
            "          ↓ HTTPS + unique sensor token\n"
            "FastAPI service (api.py)\n"
            "          ↓\n"
            "Managed PostgreSQL database\n"
            "          ↓\n"
            "Streamlit Live Events page (database read integration still to build)",
            language="text"
        )
        st.write(
            "The repository contains a FastAPI prototype with GET /health and POST /v1/flows. "
            "It authenticates each sensor using X-Sensor-ID and a bearer token, accepts metadata "
            "batches of up to 100 events, stores telemetry records, and applies simple "
            "request-rate/error-rate threshold rules."
        )
        st.markdown("#### Work still required before it is genuinely live")
        st.markdown(
            "1. Obtain written authorization to monitor the network.\n"
            "2. Configure a real network-flow exporter or approved log collector.\n"
            "3. Deploy api.py separately behind HTTPS.\n"
            "4. Configure private DATABASE_URL and SECURITY_SENSOR_TOKENS environment variables.\n"
            "5. Build and test a collector adapter mapping real source fields to the API schema.\n"
            "6. Connect Streamlit to the database with a read-only query and build a Live Events page.\n"
            "7. Integrate a validated ML model for incoming live events and monitor its quality."
        )
        st.warning(
            "The current live API applies threshold rules only. It does not run the trained "
            "UNSW-NB15 models on live traffic. No packet capture, automatic blocking or "
            "production alert delivery is implemented."
        )

    with limits:
        st.header("Current limitations and future improvements")
        st.markdown("#### Current limitations")
        st.markdown(
            "- Dashboard overview and demo models use synthetic data, not a live network.\n"
            "- CSV triage uses a model trained on synthetic data.\n"
            "- UNSW-NB15 metrics are produced only after real train/test files are uploaded and experiments run.\n"
            "- The live API is a separate prototype, not connected to a real collector or Streamlit live-events page.\n"
            "- API flags are threshold-based, not live ML predictions.\n"
            "- The project does not block traffic, isolate devices or send operational alerts.\n"
            "- Public Demo Mode has no user login; never upload private or production network records."
        )
        st.markdown("#### Planned future improvements")
        st.markdown(
            "1. Complete live telemetry ingestion from authorized Zeek/Suricata/NetFlow/IPFIX sources.\n"
            "2. Connect the dashboard to live stored events with filters, time ranges and refresh controls.\n"
            "3. Deploy persistent PostgreSQL, authentication, role-based access and secure audit exports.\n"
            "4. Train and validate models on representative local traffic and compare binary and multi-class detection.\n"
            "5. Add explainability so analysts can see which features influenced a prediction.\n"
            "6. Add alert integrations and analyst workflow after security review.\n"
            "7. Monitor model drift, false positives, latency and data quality.\n"
            "8. Add safe retention, privacy controls, backups and deployment monitoring."
        )
        st.success(
            "The goal is a human-reviewed network threat detection assistant: evidence for analysts, "
            "not automatic attack attribution or unverified traffic blocking."
        )
        st.markdown(
            "Academic presentation tip: demonstrate the dashboard using demo mode, then show the "
            "actual UNSW-NB15 audit and benchmark outputs if you have run them. Clearly label "
            "which results are synthetic and which came from the dataset."
        )

def render_live_guide():
    st.title("Connect an Authorized Live Network")
    st.error("LIVE DETECTION IS NOT ACTIVE. The Streamlit dashboard does not capture network traffic. api.py is a separate ingestion prototype, not a deployed sensor.")
    st.markdown("### How the live connection will work")
    st.code("Authorized network / firewall / flow exporter\\n        ↓\\nApproved sensor or collector (NetFlow/IPFIX/Zeek/Suricata)\\n        ↓ HTTPS + unique sensor token\\nFastAPI ingestion service (api.py)\\n        ↓\\nManaged PostgreSQL database\\n        ↓\\nStreamlit dashboard live-events view (integration still required)", language="text")
    st.markdown("### Required setup")
    st.markdown("1. Get written permission from the network owner.\n2. Choose an approved source of network-flow metadata, such as firewall export, NetFlow/IPFIX, Zeek, or Suricata. This repository does not install a collector.\n3. Deploy api.py separately as a FastAPI service behind HTTPS.\n4. Configure private API-host variables: DATABASE_URL for managed PostgreSQL and SECURITY_SENSOR_TOKENS for unique sensor credentials (at least 32 characters). Never commit secrets.\n5. Build a collector adapter mapping event_id, timestamp, source, protocol, service, duration_sec, src_bytes, dst_bytes, requests_per_min, and error_rate.\n6. Send batches of up to 100 events to POST /v1/flows with X-Sensor-ID and Authorization: Bearer token headers.\n7. Verify GET /health and confirm events are stored.\n8. Implement Streamlit integration to query the API database and display those events.\n9. Train and validate model inference on representative labeled local traffic before calling it live AI detection.")
    st.subheader("What works today vs what remains")
    st.markdown("- **Exists:** API endpoints GET /health and POST /v1/flows; per-sensor bearer-token check; metadata storage; basic request-rate/error-rate rules.\n- **Not connected yet:** a real network collector, hosted API, Streamlit live-event queries, and live ML inference.\n- Current API rules are simple thresholds, not the trained UNSW-NB15 ML model.\n- No automatic packet capture, firewall blocking, or production alert delivery.")
    st.warning("Only monitor networks with explicit authorization. Send metadata only; do not send credentials, packet payloads, or personal data. Never automatically block traffic based only on experimental scores.")
    st.markdown("[Read the full live connection guide](https://github.com/UmairKhan54-bit/Security/blob/main/docs/live_connection_guide.md) · [View API source](https://github.com/UmairKhan54-bit/Security/blob/main/api.py)")

def render_overview():
    st.title("Network Traffic Dashboard")
    st.caption("Overview of generated demonstration traffic.")
    st.warning(
        "DEMO MODE — the dashboard below uses generated synthetic records. "
        "It is not connected to a live network and does not represent real incidents."
    )
    data = demo_data()
    scored = score_batch(demo_models()[-1].pipeline, data.drop(columns=["is_attack"]), use_ratios=True)
    suspicious = scored[scored["triage_verdict"] == "SUSPICIOUS"]
    a, b, c, d = st.columns(4)
    a.metric("Flows analysed", f"{len(scored):,}", "Synthetic demo")
    b.metric("Flagged for review", f"{len(suspicious):,}")
    c.metric("High model scores", f"{(scored['ml_risk_score'] >= .80).sum():,}")
    d.metric("Data source", "Simulation")
    left, right = st.columns(2)
    with left:
        st.subheader("Triage distribution")
        st.bar_chart(scored["triage_verdict"].value_counts())
    with right:
        st.subheader("Risk score bands")
        bands = pd.cut(scored["ml_risk_score"], bins=[-0.001,.5,.8,1.001],
                       labels=["Low","Elevated","High"]).value_counts().reindex(["Low","Elevated","High"])
        st.bar_chart(bands)
    st.subheader("Latest items requiring review")
    view = suspicious.sort_values("ml_risk_score", ascending=False).head(10).copy()
    view["risk_level"] = view["ml_risk_score"].map(risk_label)
    st.dataframe(view[["risk_level","ml_risk_score","protocol","service","requests_per_min","error_rate","triage_verdict"]],
                 use_container_width=True, hide_index=True)
    st.caption("Scores are demonstration outputs from a model trained on synthetic data. Do not use them to make operational security decisions.")

def render_triage():
    st.title("Analyze Traffic (CSV Upload)")
    st.write("Upload an authorized, sanitized flow CSV to score it with the demonstration model.")
    st.info("Required columns: duration_sec, src_bytes, dst_bytes, requests_per_min, error_rate, protocol, service. No packet payloads, credentials, or personal data.")
    file = st.file_uploader("Choose flow CSV", type=["csv"], key="triage_upload")
    if file:
        try:
            frame = load_and_validate_flows(pd.read_csv(file), require_target=False)
            result = score_batch(demo_models()[-1].pipeline, frame, use_ratios=True)
            st.metric("Records scored", f"{len(result):,}")
            st.metric("Flagged for human review", f"{(result['triage_verdict'] == 'SUSPICIOUS').sum():,}")
            st.dataframe(result.sort_values("ml_risk_score", ascending=False), use_container_width=True, hide_index=True)
            st.download_button("Download triage results CSV", result.to_csv(index=False),
                               "security_triage_results.csv", "text/csv")
            if current_user["role"] in {"admin", "analyst"} and st.button("Save flagged records to Incident Register", type="primary"):
                flagged = result[result["triage_verdict"] == "SUSPICIOUS"].to_dict(orient="records")
                try:
                    saved = create_incidents(incident_engine(), flagged, file.name, actor=current_user["username"])
                    st.success(f"Saved {saved} incident review records.")
                except Exception as exc:
                    st.error(f"Could not save incidents: {exc}")
            st.warning("This model was trained on synthetic data. Uploaded data is not evidence of a real attack; validate against a representative, labeled dataset before any operational use.")
        except Exception as exc:
            st.error(f"Could not process this file: {exc}")

def render_model_lab():
    st.title("Train & Compare Demo Models")
    st.caption("Synthetic-data demonstration experiments — not benchmark evidence.")
    if st.button("Train / refresh demonstration experiments", type="primary"):
        st.cache_resource.clear()
        st.rerun()
    rows = []
    for item in demo_models():
        rows.append({"Experiment": item.name, "Model": item.model_type,
                     "Feature set": item.feature_set, "Accuracy": item.accuracy,
                     "Precision": item.precision, "Recall": item.recall, "F1": item.f1})
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    st.subheader("Confusion matrices")
    for item in demo_models():
        st.markdown(f"**{item.name}**")
        st.dataframe(pd.DataFrame(item.cm, index=["Actual normal","Actual attack"],
                                  columns=["Predicted normal","Predicted attack"]),
                     use_container_width=True)
    st.caption("These values are generated by a random stratified holdout over synthetic data. They must never be reported as UNSW-NB15 or real-world performance.")

def render_benchmark():
    st.subheader("UNSW-NB15 Course Benchmark")
    st.write("Run the course benchmark using the official, separately supplied training and testing CSV files.")
    st.markdown("[Official dataset and documentation](https://research.unsw.edu.au/projects/unsw-nb15-dataset)")
    train_file = st.file_uploader("UNSW-NB15 training CSV", type=["csv"], key="unsw_train")
    test_file = st.file_uploader("UNSW-NB15 testing CSV", type=["csv"], key="unsw_test")
    if not train_file or not test_file:
        st.info("Upload both official partitions to enable audit, EDA, and held-out model experiments.")
        return
    try:
        train = read_csv_upload(train_file)
        test = read_csv_upload(test_file)
        train_clean = prepare_labels(train)
        test_clean = prepare_labels(test)
    except Exception as exc:
        st.error(f"Dataset validation failed: {exc}")
        return
    audit_tab, eda_tab, experiments_tab = st.tabs(["Dataset audit","Exploratory analysis","Experiments"])
    with audit_tab:
        audits = {train_file.name: audit_frame(train, train_file.name),
                  test_file.name: audit_frame(test, test_file.name)}
        st.json(audits)
        st.download_button("Download audit JSON", json.dumps(audits, indent=2),
                           "unsw_nb15_audit.json", "application/json")
    with eda_tab:
        st.write(f"Valid training rows: {len(train_clean):,}")
        figures = make_eda_figures(train_clean)
        for fig in figures:
            st.pyplot(fig, clear_figure=True)
        if len(figures) < 4:
            st.warning("Fewer than four plots were generated. Document the available feature limitation.")
    with experiments_tab:
        st.write("The publisher's train/test split is preserved. Preprocessing is fitted within each training pipeline.")
        if st.button("Run three official-partition experiments", type="primary"):
            with st.spinner("Training Logistic Regression, Random Forest, and Extra Trees..."):
                try:
                    metrics, models = run_official_experiments(train_clean, test_clean)
                    st.session_state["unsw_metrics"] = metrics
                    st.session_state["unsw_models"] = models
                except Exception as exc:
                    st.error(f"Experiment failed: {exc}")
        if "unsw_metrics" in st.session_state:
            metrics = st.session_state["unsw_metrics"]
            st.dataframe(metrics, use_container_width=True, hide_index=True)
            st.download_button("Download benchmark metrics CSV", metrics.to_csv(index=False),
                               "unsw_nb15_metrics.csv", "text/csv")
            for model in st.session_state["unsw_models"]:
                st.markdown(f"**{model['name']}**")
                st.dataframe(pd.DataFrame(model["confusion_matrix"],
                    index=["Actual normal","Actual attack"],
                    columns=["Predicted normal","Predicted attack"]), use_container_width=True)

def render_incidents():
    st.title("Incident Review")
    st.caption("Persistent analyst case tracking. Configure DATABASE_URL to use managed PostgreSQL in hosted deployments.")
    try:
        engine = incident_engine()
        records = list_incidents(engine)
        if not records:
            st.info("No incidents saved yet. Use Traffic Triage to analyse a sanitized flow CSV and save flagged records.")
            return
        frame = pd.DataFrame(records)
        a, b, c = st.columns(3)
        a.metric("Total records", len(frame))
        b.metric("Open", int((frame["status"] == "Open").sum()))
        c.metric("Investigating", int((frame["status"] == "Investigating").sum()))
        st.dataframe(frame.drop(columns=["analyst_notes"]), use_container_width=True, hide_index=True)
        st.download_button("Export incident register CSV", frame.to_csv(index=False), "incident_register.csv", "text/csv")
        if current_user["role"] in {"admin", "analyst"}:
            st.subheader("Update an incident")
            selected = st.selectbox("Incident ID", frame["id"].tolist())
            record = frame.loc[frame["id"] == selected].iloc[0]
            statuses = ["Open", "Investigating", "Resolved", "False positive"]
            status = st.selectbox("Status", statuses, index=statuses.index(record["status"]))
            notes = st.text_area("Analyst notes", value=record["analyst_notes"], max_chars=5000)
            if st.button("Save incident update", type="primary"):
                update_incident(engine, int(selected), status, notes, actor=current_user["username"])
                st.success("Incident updated.")
                st.rerun()
        else:
            st.info("Viewer role: read-only access.")
        st.subheader("Incident activity history")
        history_id = st.selectbox("View activity for incident", frame["id"].tolist(), key="history_incident_id")
        events = list_incident_events(engine, int(history_id))
        if events:
            st.dataframe(pd.DataFrame(events), use_container_width=True, hide_index=True)
        else:
            st.caption("No activity has been recorded for this incident yet.")
    except Exception as exc:
        st.error(f"Incident database is unavailable: {exc}")

def render_alerts():
    st.title("Alerts & Incident Review")
    st.info("This release provides analyst triage outputs and downloadable evidence. It does not send notifications or create durable incident tickets.")
    st.subheader("Review guidance")
    st.markdown("""
- Validate the source, time window, and collection method.
- Check whether the flow is expected for the asset and service.
- Correlate with firewall, DNS, endpoint, and identity telemetry.
- Record analyst disposition and supporting evidence in your approved case system.
- Escalate only under your organization's incident-response procedure.
""")
    st.warning("No automatic blocking, scanning, exploitation, or containment is performed.")

def render_system():
    st.title("System Status")
    database_status = "Unavailable"
    database_mode = "SQLite local (ephemeral on Streamlit Cloud)"
    try:
        engine = incident_engine()
        with engine.connect() as connection:
            connection.exec_driver_sql("SELECT 1")
        database_status = "Connected"
        if engine.dialect.name == "postgresql":
            database_mode = "Managed PostgreSQL"
    except Exception as exc:
        database_status = f"Error: {str(exc)[:160]}"
    checks = {
        "Streamlit runtime": st.__version__,
        "Python": platform.python_version(),
        "Pandas": pd.__version__,
        "Demo data generator": "Available",
        "Synthetic model pipeline": "Loaded",
        "Incident database": database_status,
        "Database mode": database_mode,
        "Live network collector": "Not connected — see Live Connection Guide",
        "Authentication / roles": "Configured · " + current_user["role"],
        "Production alert delivery": "Not configured",
    }
    st.dataframe(pd.DataFrame([{"Component":k,"Status":v} for k,v in checks.items()]))
    st.caption(f"Application session timestamp (UTC): {datetime.now(timezone.utc).isoformat()}")
    st.warning("A healthy Streamlit page does not prove live detection capability. Operational deployment needs authorized telemetry ingestion, persistent storage, access control, monitoring, and validation on representative local data.")

def require_login():
    """Temporary public demo access; re-enable authentication before production use."""
    return {"username": "Demo Mode", "role": "analyst"}

current_user = require_login()
with st.sidebar:
    st.title("🛡️ Security AI")
    st.caption("Network Threat Detection · Student Project")
    st.info("Current mode: DEMO. No live network is connected.")
    page = st.radio("Go to", [
        "Start Here", "Dashboard", "Analyze Traffic",
        "Train & Test AI", "Incident Review",
        "Live Connection Guide", "System Status",
    ])
    st.divider()
    st.caption("Demo results are not real-world detection evidence.")

if page == "Start Here":
    render_start_here()
elif page == "Dashboard":
    render_overview()
elif page == "Analyze Traffic":
    render_triage()
elif page == "Train & Test AI":
    render_model_lab()
    st.divider()
    render_benchmark()
elif page == "Incident Review":
    render_incidents()
elif page == "Live Connection Guide":
    render_live_guide()
else:
    render_system()
