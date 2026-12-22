import json
import pandas as pd
import streamlit as st
from src.unsw_pipeline import read_csv_upload, audit_frame, prepare_labels, run_official_experiments, make_eda_figures

st.set_page_config(page_title="Security AI - UNSW-NB15", page_icon="🛡️", layout="wide")
st.title("Cybersecurity Network Traffic Classification")
st.caption("Programming for Artificial Intelligence | Fall 2026 | UNSW-NB15")
st.warning("Academic prototype only. Predictions support human review; they are not proof of attacks and must not trigger automatic blocking.")
with st.sidebar:
    st.header("Official benchmark files")
    train_file=st.file_uploader("1. UNSW-NB15 training CSV",type=["csv"],key="train")
    test_file=st.file_uploader("2. UNSW-NB15 testing CSV",type=["csv"],key="test")
    st.markdown("[Official UNSW-NB15 dataset page](https://research.unsw.edu.au/projects/unsw-nb15-dataset)")
    st.caption("Do not upload private logs, credentials, personal data or packet payloads.")
if not train_file or not test_file:
    st.info("Upload both official labelled CSV partitions. Synthetic demo data is not substituted for benchmark results.")
    st.markdown("### Workflow")
    st.write("Dataset audit → EDA → three supervised experiments → held-out metrics → human-review recommendation.")
    st.write("Presentation content: docs/presentation_slides.md")
    st.stop()
try:
    train=read_csv_upload(train_file); test=read_csv_upload(test_file)
    train_clean=prepare_labels(train); test_clean=prepare_labels(test)
except Exception as exc:
    st.error(f"Dataset validation failed: {exc}"); st.stop()
audit_tab,eda_tab,model_tab,method_tab=st.tabs(["Dataset Audit","EDA","Experiments & Metrics","Methodology"])
with audit_tab:
    st.subheader("Audit of uploaded files")
    audits={}
    left,right=st.columns(2)
    for col,frame,name in [(left,train,train_file.name),(right,test,test_file.name)]:
        report=audit_frame(frame,name); audits[name]=report
        with col:
            st.markdown(f"**{name}**")
            st.metric("Rows",f"{report['rows']:,}"); st.metric("Columns",report["columns"]); st.metric("Duplicate rows",f"{report['duplicate_rows']:,}")
            st.write("Target counts",report["target_counts"]); st.write("Missing values",report["missing_values"])
    st.download_button("Download audit JSON",json.dumps(audits,indent=2),"dataset_audit.json","application/json")
    st.caption("Hash is based on parsed CSV re-serialization. Record the official download date and source terms separately.")
with eda_tab:
    st.subheader("Exploratory analysis - training partition")
    st.write(f"Valid labelled training records: {len(train_clean):,}")
    figs=make_eda_figures(train_clean)
    for fig in figs: st.pyplot(fig,clear_figure=True)
    if len(figs)<4: st.warning("Fewer than four distinct plots could be generated from these columns. Inspect schema and document the limitation.")
with model_tab:
    st.subheader("Three supervised experiments")
    st.write("Official test partition is kept separate. All preprocessing is fitted on training data only.")
    if st.button("Run all experiments",type="primary"):
        with st.spinner("Training Logistic Regression, Random Forest and Extra Trees..."):
            try:
                metrics,models=run_official_experiments(train_clean,test_clean)
                st.session_state["unsw_metrics"]=metrics; st.session_state["unsw_models"]=models
            except Exception as exc: st.error(f"Training failed: {exc}")
    if "unsw_metrics" in st.session_state:
        metrics=st.session_state["unsw_metrics"]
        st.dataframe(metrics,use_container_width=True)
        st.download_button("Download actual metrics CSV",metrics.to_csv(index=False),"unsw_nb15_metrics.csv","text/csv")
        st.subheader("Confusion matrices")
        for item in st.session_state["unsw_models"]:
            st.markdown(f"**{item['name']}**")
            st.dataframe(pd.DataFrame(item["confusion_matrix"],index=["Actual normal","Actual attack"],columns=["Predicted normal","Predicted attack"]))
    else: st.info("Run the experiments after reviewing the dataset audit.")
with method_tab:
    st.markdown("""
**Target:** label (0 = normal, 1 = attack).

**Excluded predictors:** label, attack_cat, row IDs, IP addresses and timestamps. attack_cat reveals attack subtype and is therefore excluded from binary classification.

**Experiments:** Logistic Regression baseline, Random Forest, Extra Trees.

**Leakage control:** use the publisher's official train/test files without recombining them. Imputation, scaling and one-hot encoding are fitted within pipelines on training data only.

**Interpretation:** recall is important because false negatives are missed attacks; precision and false-positive counts matter because excessive false alarms burden analysts. Accuracy alone is insufficient.

**Limitations:** UNSW-NB15 is an older benchmark with synthetic attack behaviours. Scores do not establish performance on modern operational networks.
""")
