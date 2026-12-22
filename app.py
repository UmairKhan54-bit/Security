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
from src.auth import authenticate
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

def render_overview():
    st.title("🛡️ Security Operations Dashboard")
    st.caption("Network traffic analytics · ML-assisted triage · Human-in-the-loop review")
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
    st.title("Traffic Triage")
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
    st.title("Model Lab")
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
    st.title("UNSW-NB15 Benchmark")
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
    st.title("Incident Register")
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
    st.title("System Health")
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
        "Live network collector": "Not configured",
        "Authentication / roles": "Configured · " + current_user["role"],
        "Production alert delivery": "Not configured",
    }
    st.table(pd.DataFrame([{"Component":k,"Status":v} for k,v in checks.items()]))
    st.caption(f"Application session timestamp (UTC): {datetime.now(timezone.utc).isoformat()}")
    st.warning("A healthy Streamlit page does not prove live detection capability. Operational deployment needs authorized telemetry ingestion, persistent storage, access control, monitoring, and validation on representative local data.")

def require_login():
    import time
    if "security_user" not in st.session_state:
        st.session_state["security_user"] = None
    if "security_login_failures" not in st.session_state:
        st.session_state["security_login_failures"] = 0
    if "security_login_locked_until" not in st.session_state:
        st.session_state["security_login_locked_until"] = 0.0

    try:
        configured_users = st.secrets.get("USERS", [])
    except Exception:
        configured_users = []
    # Validate locally so a cached Streamlit deployment can still start.
    import re
    users, config_errors, seen_usernames = [], [], set()
    if not isinstance(configured_users, (list, tuple)) or not configured_users:
        config_errors.append("Add at least one [[USERS]] account in Streamlit Secrets.")
    else:
        hash_pattern = re.compile(r"^pbkdf2_sha256\\$[A-Za-z0-9_-]{16,}\\$[A-Za-z0-9_-]{40,}$")
        for index, configured_user in enumerate(configured_users, start=1):
            if not isinstance(configured_user, dict):
                config_errors.append(f"USERS entry {index} must be a TOML table.")
                continue
            username_value = str(configured_user.get("username", "")).strip()
            role_value = str(configured_user.get("role", "")).strip().lower()
            hash_value = configured_user.get("password_hash", "")
            normalized_name = username_value.casefold()
            if not username_value:
                config_errors.append(f"USERS entry {index} is missing username.")
                continue
            if normalized_name in seen_usernames:
                config_errors.append(f"Duplicate username configured: {username_value}.")
                continue
            seen_usernames.add(normalized_name)
            if role_value not in {"admin", "analyst", "viewer"}:
                config_errors.append(f"USERS entry {index} has an invalid role; use admin, analyst, or viewer.")
                continue
            if not isinstance(hash_value, str) or not hash_pattern.fullmatch(hash_value):
                config_errors.append(f"USERS entry {index} has an invalid password_hash; generate it with the project script.")
                continue
            users.append({"username": username_value, "role": role_value, "password_hash": hash_value})
    if not users or config_errors:
        st.title("🛡️ Security AI — Authentication Setup")
        st.error("The dashboard is locked because the USERS configuration is missing or invalid.")
        for error in config_errors:
            st.warning(error)
        st.info("Follow docs/authentication_setup.md. Generate password hashes locally and add them privately under Streamlit App Settings → Secrets.")
        st.stop()

    now = time.time()
    last_activity = st.session_state.get("security_last_activity", now)
    if st.session_state.get("security_user") and now - last_activity > 30 * 60:
        st.session_state["security_user"] = None
        st.session_state.pop("security_last_activity", None)
        st.warning("Your session expired after 30 minutes of inactivity. Please sign in again.")
    if st.session_state.get("security_user"):
        st.session_state["security_last_activity"] = now
        return st.session_state["security_user"]

    st.title("🛡️ Security AI")
    st.subheader("Sign in")
    locked_until = float(st.session_state.get("security_login_locked_until", 0.0))
    remaining = int(locked_until - now)
    if remaining > 0:
        st.error(f"Too many unsuccessful attempts. Try again in about {remaining} seconds.")
        st.stop()
    with st.form("security_login"):
        username = st.text_input("Username", autocomplete="username")
        password = st.text_input("Password", type="password", autocomplete="current-password")
        submitted = st.form_submit_button("Sign in", type="primary")
    if submitted:
        user = authenticate(username, password, users)
        if user:
            st.session_state["security_user"] = user
            st.session_state["security_login_failures"] = 0
            st.session_state["security_login_locked_until"] = 0.0
            st.session_state["security_last_activity"] = time.time()
            st.rerun()
        else:
            failures = int(st.session_state.get("security_login_failures", 0)) + 1
            st.session_state["security_login_failures"] = failures
            if failures >= 5:
                st.session_state["security_login_locked_until"] = time.time() + 60
                st.session_state["security_login_failures"] = 0
                st.error("Too many unsuccessful attempts. Sign-in is temporarily paused for 60 seconds.")
            else:
                st.error(f"Invalid username or password. {5 - failures} attempt(s) before a 60-second pause.")
    st.caption("Access is restricted to configured users. Contact your administrator if you need an account.")
    st.stop()

current_user = require_login()
with st.sidebar:
    st.title("🛡️ Security AI")
    st.caption("Analyst Workbench")
    st.caption("Signed in: " + current_user["username"] + " · " + current_user["role"].title())
    if st.button("Sign out"):
        for key in ("security_user", "security_last_activity", "security_login_failures", "security_login_locked_until"):
            st.session_state.pop(key, None)
        st.rerun()
    available_pages = ["Overview", "Model Lab", "UNSW-NB15 Benchmark", "Incident Register", "Alerts & Review", "System Health"]
    if current_user["role"] in {"admin", "analyst"}:
        available_pages.insert(1, "Traffic Triage")
    page = st.radio("Workspace", available_pages)
    st.divider()
    st.caption("Build status: research / demonstration")
    st.caption("No live sensor connected")

if page == "Overview":
    render_overview()
elif page == "Traffic Triage":
    render_triage()
elif page == "Model Lab":
    render_model_lab()
elif page == "UNSW-NB15 Benchmark":
    render_benchmark()
elif page == "Incident Register":
    render_incidents()
elif page == "Alerts & Review":
    render_alerts()
else:
    render_system()
