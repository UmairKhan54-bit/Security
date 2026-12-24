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
    st.title("Security AI — Network Intrusion Detection")
    st.subheader("Project Overview and Technical Documentation")
    st.write(
        "An academic machine-learning project that examines labelled network-traffic records, "
        "compares classification models, and presents analysis through an interactive dashboard."
    )
    st.info(
        "Project status: the dashboard demonstration uses synthetic data. UNSW-NB15 benchmark "
        "results are available only after the dataset files have been supplied and the experiments "
        "have been run. Live network monitoring is not connected."
    )

    st.header("Project overview")
    st.markdown(
        "**Problem.** Network traffic contains both normal activity and activity associated with "
        "potential attacks. Reviewing large volumes of records manually is difficult.\n\n"
        "**Objective.** Apply supervised machine learning to classify labelled network records as "
        "normal or attack, compare model performance, and make the analysis accessible in a dashboard.\n\n"
        "**Approach.** Validate and prepare the data, train classification models, evaluate them on "
        "separate test records, and present the results for human review.\n\n"
        "**Intended users.** The prototype is relevant to students, network administrators, and "
        "security analysts. It is an academic system, not a production security product."
    )
    st.subheader("System workflow")
    st.code(
        "Network traffic dataset\n"
        "       ↓\n"
        "Data validation and preprocessing\n"
        "       ↓\n"
        "Machine-learning model training\n"
        "       ↓\n"
        "Evaluation on separate test data\n"
        "       ↓\n"
        "Dashboard results and analyst review",
        language="text"
    )

    tabs = st.tabs([
        "Problem & objectives", "Dataset", "Research & our work",
        "Methodology & models", "Libraries & implementation",
        "Dashboard modules", "Live monitoring architecture", "Limitations & future scope"
    ])

    with tabs[0]:
        st.header("Problem statement and objectives")
        st.write(
            "Network communication produces records describing connections between devices and "
            "services. Some records represent normal activity, while others may indicate an attack. "
            "This project investigates how supervised learning can classify these records and support "
            "the review process."
        )
        st.subheader("Project objectives")
        st.markdown(
            "- Work with a labelled network-intrusion dataset.\n"
            "- Inspect data quality and prepare features for machine learning.\n"
            "- Train and compare classification algorithms.\n"
            "- Evaluate predictions with standard classification metrics.\n"
            "- Present data, model outputs, and incident-review functions in a web dashboard."
        )

    with tabs[1]:
        st.header("Dataset: UNSW-NB15")
        st.write(
            "**UNSW-NB15** is a network intrusion-detection dataset developed by the University "
            "of New South Wales and published in 2015. It contains structured, tabular records "
            "describing network activity."
        )
        st.markdown(
            "- **Data type:** structured network-flow / traffic records.\n"
            "- **Learning task:** supervised binary classification.\n"
            "- **Target label:** 0 = normal traffic; 1 = attack traffic.\n"
            "- **Training partition:** used to fit the models.\n"
            "- **Testing partition:** separate records used to evaluate model performance.\n"
            "- **Attack categories:** Fuzzers, Analysis, Backdoors, DoS, Exploits, Generic, "
            "Reconnaissance, Shellcode, and Worms."
        )
        st.dataframe(pd.DataFrame([
            {"Partition": "Training", "Expected rows": "175,341", "Purpose": "Model training"},
            {"Partition": "Testing", "Expected rows": "82,332", "Purpose": "Model evaluation"},
            {"Partition": "Combined", "Expected rows": "257,673", "Purpose": "Both partitions"},
        ]), use_container_width=True, hide_index=True)
        st.caption(
            "These are the expected partition sizes used by the downloader. They do not confirm "
            "that the files have been downloaded or that benchmark experiments have been completed."
        )
        st.markdown(
            "**Dataset information:** https://research.unsw.edu.au/projects/unsw-nb15-dataset\n\n"
            "**Download provenance:** the repository downloader is configured to use a community "
            "GitHub LFS mirror. The source of the dataset files used in the final experiment should "
            "be stated accurately in the project report."
        )


    with tabs[2]:
        st.header("Research foundation and our implementation")
        st.subheader("Primary research paper")
        st.markdown(
            "**Moustafa, N. and Slay, J. (2015).** *UNSW-NB15: A Comprehensive Data Set "
            "for Network Intrusion Detection Systems (UNSW-NB15 Network Data Set).* "
            "Military Communications and Information Systems Conference (MilCIS), 2015. "
            "[Read the paper](https://doi.org/10.1109/MilCIS.2015.7348942)."
        )
        st.markdown(
            "This research introduces the UNSW-NB15 dataset for network intrusion-detection "
            "research. It provides labelled network-traffic records that can be used to develop "
            "and evaluate machine-learning approaches. Our project uses this dataset as its "
            "research and evaluation foundation; our dashboard and application code are our "
            "own implementation, not a reproduction of the paper's complete system."
        )
        st.subheader("What the research contributes")
        st.markdown(
            "- A labelled dataset of network activity for intrusion-detection research.\n"
            "- Normal and attack traffic examples suitable for supervised classification.\n"
            "- Multiple attack categories for studying different types of malicious activity.\n"
            "- A benchmark dataset that researchers can use to compare detection approaches."
        )
        st.subheader("What we have implemented in this project")
        st.dataframe(pd.DataFrame([
            {"Our work": "Dataset workflow", "Implementation": "Added a workflow to load, validate, audit, and explore UNSW-NB15 training and testing CSV files."},
            {"Our work": "Data preparation", "Implementation": "Implemented label preparation and model preprocessing for the benchmark pipeline."},
            {"Our work": "Machine-learning experiments", "Implementation": "Added Logistic Regression, Random Forest, and Extra Trees experiments for the UNSW train/test workflow."},
            {"Our work": "Model evaluation", "Implementation": "Added accuracy, precision, recall, F1-score, and confusion-matrix reporting."},
            {"Our work": "Exploratory data analysis", "Implementation": "Added dataset audit information and visual analysis for the uploaded training data."},
            {"Our work": "Interactive dashboard", "Implementation": "Built Streamlit pages for project overview, traffic analysis, model experiments, incident review, and system status."},
            {"Our work": "Traffic demonstration", "Implementation": "Added synthetic sample traffic and a demonstration scoring workflow to show the interface when benchmark files are not supplied."},
            {"Our work": "Incident management", "Implementation": "Added incident records, analyst notes, status updates, and activity history."},
            {"Our work": "API prototype", "Implementation": "Added a separate FastAPI prototype for receiving flow metadata; it is not yet connected to a real network collector or the dashboard live view."},
        ]), use_container_width=True, hide_index=True)
        st.subheader("Research paper vs. our project")
        st.markdown(
            "- **From the research:** the UNSW-NB15 dataset and its role in intrusion-detection evaluation.\n"
            "- **Our implementation:** the data-processing workflow, model experiments, evaluation interface, "
            "Streamlit dashboard, incident-review module, and API prototype.\n"
            "- **Not claimed:** we do not claim to have created the UNSW-NB15 dataset or reproduced every "
            "experiment from the original paper."
        )
        st.warning(
            "The benchmark workflow is implemented, but its results must only be presented as completed "
            "experimental findings after the actual UNSW-NB15 files have been uploaded and the experiments "
            "have successfully run. The synthetic-data demo scores are not research benchmark results."
        )
        st.subheader("Dataset and research links")
        st.markdown(
            "- [Original research paper (IEEE DOI)](https://doi.org/10.1109/MilCIS.2015.7348942)\n"
            "- [Official UNSW-NB15 dataset page](https://research.unsw.edu.au/projects/unsw-nb15-dataset)"
        )

    with tabs[3]:
        st.header("Methodology and machine-learning models")
        st.markdown(
            "1. **Data validation:** inspect the input files, columns, labels, and missing values.\n"
            "2. **Preprocessing:** prepare numeric and categorical features for the selected models.\n"
            "3. **Training:** fit each classifier using the training partition.\n"
            "4. **Testing:** evaluate the fitted model on separate test records.\n"
            "5. **Comparison:** review the metrics and confusion matrices for each experiment."
        )
        st.subheader("Classification algorithms")
        st.dataframe(pd.DataFrame([
            {"Model": "Logistic Regression", "Description": "A linear classification baseline."},
            {"Model": "Random Forest", "Description": "A classifier that combines multiple decision trees."},
            {"Model": "Extra Trees", "Description": "A tree-ensemble classifier with additional randomization."},
            {"Model": "HistGradientBoosting", "Description": "A boosting classifier included in the synthetic-data demonstration."},
        ]), use_container_width=True, hide_index=True)
        st.subheader("Evaluation metrics")
        st.markdown(
            "- **Accuracy:** proportion of all predictions that are correct.\n"
            "- **Precision:** proportion of predicted attacks that are actually attacks.\n"
            "- **Recall:** proportion of actual attacks correctly identified.\n"
            "- **F1-score:** combined measure of precision and recall.\n"
            "- **Confusion matrix:** summary of correct and incorrect classifications."
        )
        st.warning(
            "The interactive demo models are trained on generated synthetic records. Their scores "
            "are not UNSW-NB15 benchmark results. Report benchmark metrics only after running the "
            "experiments on the supplied UNSW-NB15 training and testing files."
        )

    with tabs[3]:
        st.header("Libraries and implementation")
        st.dataframe(pd.DataFrame([
            {"Library / tool": "Python", "Role in the project": "Main programming language."},
            {"Library / tool": "Streamlit", "Role in the project": "Web dashboard and interactive interface."},
            {"Library / tool": "Pandas", "Role in the project": "CSV loading, tabular data processing, and analysis."},
            {"Library / tool": "NumPy", "Role in the project": "Numerical operations."},
            {"Library / tool": "Scikit-learn", "Role in the project": "Preprocessing, classification models, and evaluation."},
            {"Library / tool": "Matplotlib", "Role in the project": "Exploratory data-analysis charts."},
            {"Library / tool": "SQLAlchemy", "Role in the project": "Database connectivity and operations."},
            {"Library / tool": "SQLite", "Role in the project": "Default local incident storage."},
            {"Library / tool": "PostgreSQL", "Role in the project": "Optional hosted database."},
            {"Library / tool": "FastAPI", "Role in the project": "Separate prototype API for flow-metadata ingestion."},
            {"Library / tool": "Uvicorn", "Role in the project": "ASGI server for the FastAPI service."},
            {"Library / tool": "Requests", "Role in the project": "HTTP requests used by the dataset download helper."},
            {"Library / tool": "Pytest", "Role in the project": "Automated software tests."},
        ]), use_container_width=True, hide_index=True)
        st.subheader("Main source files")
        st.dataframe(pd.DataFrame([
            {"File": "app.py", "Responsibility": "Streamlit dashboard and application pages."},
            {"File": "src/data_io.py", "Responsibility": "Synthetic flow generation and CSV validation."},
            {"File": "src/model.py", "Responsibility": "Demonstration model training and traffic scoring."},
            {"File": "src/unsw_pipeline.py", "Responsibility": "UNSW file validation, EDA, and benchmark experiments."},
            {"File": "src/incident_store.py", "Responsibility": "Incident records and activity history."},
            {"File": "api.py", "Responsibility": "Separate API prototype for incoming flow metadata."},
            {"File": "scripts/download_unsw_nb15.py", "Responsibility": "Dataset download and file verification."},
            {"File": "tests/", "Responsibility": "Automated test cases."},
        ]), use_container_width=True, hide_index=True)

    with tabs[4]:
        st.header("Dashboard modules")
        st.dataframe(pd.DataFrame([
            {"Module": "Start Here", "Function": "Project overview, dataset, methodology, implementation, and limitations."},
            {"Module": "Dashboard", "Function": "Summary charts and indicators based on generated demonstration traffic."},
            {"Module": "Analyze Traffic", "Function": "CSV upload and demonstration risk scoring using a synthetic-data model."},
            {"Module": "Train & Test AI", "Function": "Synthetic demonstration experiments and a separate UNSW-NB15 benchmark workflow."},
            {"Module": "Incident Review", "Function": "Review saved records, update case status, and maintain analyst notes."},
            {"Module": "Live Connection Guide", "Function": "Technical requirements and architecture for a future authorized network connection."},
            {"Module": "System Status", "Function": "Application runtime, database, and capability status."},
        ]), use_container_width=True, hide_index=True)
        st.warning(
            "The Dashboard uses generated records. Analyze Traffic uses a model trained on synthetic "
            "data. Neither currently represents detection on a live organizational network."
        )

    with tabs[5]:
        st.header("Live network monitoring architecture")
        st.error(
            "Live monitoring is not connected in this release. The application does not capture "
            "traffic from a laptop, Wi-Fi network, router, or organization."
        )
        st.code(
            "Authorized network and flow exporter\n"
            "       ↓\n"
            "Approved sensor / collector (NetFlow, IPFIX, Zeek, or Suricata)\n"
            "       ↓ HTTPS and sensor authentication\n"
            "FastAPI ingestion service (api.py)\n"
            "       ↓\n"
            "Database\n"
            "       ↓\n"
            "Streamlit live-events interface (integration required)",
            language="text"
        )
        st.write(
            "The repository includes an early FastAPI prototype for receiving flow metadata. "
            "The prototype performs sensor authentication, stores submitted records, and applies "
            "basic threshold rules. A real network collector has not been connected, and the "
            "Streamlit dashboard does not yet display live API events."
        )
        st.markdown(
            "**Work required for live operation:** obtain authorization from the network owner; "
            "configure an approved telemetry collector; deploy the API securely over HTTPS; configure "
            "private credentials and persistent storage; connect the dashboard to incoming events; "
            "and validate model predictions using representative, labelled network data."
        )

    with tabs[6]:
        st.header("Current limitations and future scope")
        st.subheader("Current limitations")
        st.markdown(
            "- The overview dashboard uses generated demonstration traffic.\n"
            "- CSV triage uses a model trained on synthetic data.\n"
            "- UNSW-NB15 benchmark metrics require the actual dataset files and a completed experiment.\n"
            "- The API is a prototype and is not connected to a live network collector.\n"
            "- Live API events are not yet integrated into the Streamlit dashboard.\n"
            "- Automated traffic blocking and production alert delivery are not implemented.\n"
            "- Demo Mode does not provide login protection; private network data should not be uploaded."
        )
        st.subheader("Potential improvements")
        st.markdown(
            "1. Integrate authorized network telemetry sources.\n"
            "2. Add a live-events view to the dashboard.\n"
            "3. Validate and tune models using representative network data.\n"
            "4. Add model explanations for flagged records.\n"
            "5. Configure secure user access and persistent database storage.\n"
            "6. Improve alert handling, monitoring, backups, and data-retention controls."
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
