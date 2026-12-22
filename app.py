import os
import pandas as pd
import streamlit as st
from src.alerts import AlertManager
from src.data_io import generate_synthetic_flows, load_and_validate_flows
from src.model import run_experiments, score_batch
from src.plots import make_cm_figure, make_eda_figure

st.set_page_config(page_title="Cyber Triage ML", page_icon="🛡️", layout="wide")
st.title("Cybersecurity Traffic Triage")
st.caption("Academic ML triage prototype — not a firewall, malware scanner, or live-site safety guarantee.")
if "alert_mgr" not in st.session_state:
    st.session_state.alert_mgr = AlertManager()

with st.sidebar:
    st.header("Data & Alert Settings")
    uploaded = st.file_uploader("Upload labeled flow CSV (optional)", type=["csv"])
    rows = st.slider("Synthetic sample rows", 400, 3000, 1200, step=200)
    site_name = st.text_input("Monitored site label", value="example-portal.local")
    cooldown = st.number_input("Alert cooldown (seconds)", 10, 3600, 300)
    minimum = st.number_input("Minimum suspicious flows to alert", 1, 200, 5)
    dry_run = st.checkbox("Dry-run alerts (no external message)", value=True)
st.session_state.alert_mgr.cooldown_seconds = int(cooldown)
st.session_state.alert_mgr.min_suspicious_rows = int(minimum)

try:
    raw = pd.read_csv(uploaded) if uploaded is not None else generate_synthetic_flows(int(rows))
    df = load_and_validate_flows(raw, require_target=True)
    if len(df) < 40:
        raise ValueError("At least 40 valid labeled rows are required.")
except Exception as exc:
    st.error(f"Dataset validation failed: {exc}")
    st.stop()

with st.spinner("Training three demonstration experiments..."):
    results = run_experiments(df)
best = results[-1]
metrics_tab, eda_tab, triage_tab = st.tabs(["Experiments & Metrics", "EDA", "Live Triage & Alerts"])
with metrics_tab:
    metrics = pd.DataFrame([{"Experiment": r.name, "Features": r.feature_set,
        "Accuracy": round(r.accuracy, 3), "Precision": round(r.precision, 3),
        "Recall": round(r.recall, 3), "F1": round(r.f1, 3)} for r in results])
    st.dataframe(metrics, use_container_width=True)
    cols = st.columns(3)
    for col, result in zip(cols, results):
        with col:
            st.pyplot(make_cm_figure(result.cm, result.name))
with eda_tab:
    st.pyplot(make_eda_figure(df))
with triage_tab:
    scored = score_batch(best.pipeline, df.head(200), use_ratios=True)
    suspicious = int((scored["triage_verdict"] == "SUSPICIOUS").sum())
    left, right = st.columns(2)
    left.metric("Suspicious flows in batch", suspicious)
    right.metric("Active model", best.name)
    st.warning("Suspicious is a review signal, not proof of an attack. Verify findings manually.")
    token, chat_id = os.getenv("TELEGRAM_BOT_TOKEN", ""), os.getenv("TELEGRAM_CHAT_ID", "")
    try:
        token = st.secrets.get("TELEGRAM_BOT_TOKEN", token)
        chat_id = st.secrets.get("TELEGRAM_CHAT_ID", chat_id)
    except Exception:
        pass
    if st.button("Evaluate & Send Admin Alert"):
        try:
            ok, status = st.session_state.alert_mgr.send_telegram(
                str(token), str(chat_id), site_name.strip() or "unnamed-site",
                suspicious, len(scored), dry_run=dry_run)
            (st.success if ok else st.warning)(status)
        except Exception as exc:
            st.error(f"Alert request failed: {exc}")
    st.dataframe(scored.head(25), use_container_width=True)
