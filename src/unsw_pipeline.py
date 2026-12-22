"""UNSW-NB15 audit and leakage-aware model experiments."""
import hashlib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

TARGET = "label"
EXCLUDED = {"label", "attack_cat", "id", "srcip", "dstip", "stime", "ltime"}

def read_csv_upload(upload):
    if upload is None:
        raise ValueError("Upload a CSV file.")
    try:
        return pd.read_csv(upload, low_memory=False)
    except Exception as exc:
        raise ValueError(f"Could not read CSV: {exc}") from exc

def prepare_labels(frame):
    if frame is None or frame.empty:
        raise ValueError("Dataset is empty.")
    if TARGET not in frame.columns:
        raise ValueError("Expected binary target column 'label' in UNSW-NB15 CSV.")
    out = frame.copy()
    y = pd.to_numeric(out[TARGET], errors="coerce")
    valid = y.notna() & y.isin([0, 1])
    out = out.loc[valid].copy()
    out[TARGET] = y.loc[valid].astype(int)
    if out.empty or out[TARGET].nunique() != 2:
        raise ValueError("Both label classes (0 normal, 1 attack) must be present.")
    return out.reset_index(drop=True)

def audit_frame(frame, source_name="uploaded.csv"):
    if frame is None or frame.empty:
        raise ValueError("Cannot audit an empty dataset.")
    numeric = frame.select_dtypes(include=[np.number])
    counts = {}
    if TARGET in frame:
        counts = {str(k): int(v) for k, v in pd.to_numeric(frame[TARGET], errors="coerce").value_counts(dropna=False).items()}
    return {
        "source_file": source_name, "rows": int(len(frame)), "columns": int(len(frame.columns)),
        "column_names": [str(c) for c in frame.columns],
        "dtypes": {str(c): str(t) for c, t in frame.dtypes.items()},
        "missing_values": {str(c): int(v) for c, v in frame.isna().sum().items()},
        "duplicate_rows": int(frame.duplicated().sum()), "target_counts": counts,
        "infinite_numeric_values": {str(c): int(np.isinf(pd.to_numeric(numeric[c], errors="coerce").dropna()).sum()) for c in numeric.columns},
        "constant_columns": [str(c) for c in frame.columns if frame[c].nunique(dropna=False) <= 1],
        "parsed_csv_sha256": hashlib.sha256(frame.to_csv(index=False).encode()).hexdigest(),
        "hash_note": "Hash is over canonical CSV re-serialization of parsed rows, not original upload bytes."
    }

def feature_frame(frame):
    data = prepare_labels(frame)
    cols = [c for c in data.columns if c not in EXCLUDED]
    if not cols:
        raise ValueError("No predictor columns remain after excluding identifiers and leakage fields.")
    x = data[cols].copy()
    for col in x.select_dtypes(include=["object", "string"]).columns:
        converted = pd.to_numeric(x[col], errors="coerce")
        x[col] = converted if converted.notna().mean() >= 0.98 else x[col].astype("string").fillna("unknown").astype(str)
    x = x.replace([np.inf, -np.inf], np.nan)
    return x, data[TARGET].astype(int)

def build_pipeline(x, estimator):
    numeric = x.select_dtypes(include=[np.number]).columns.tolist()
    categorical = [c for c in x.columns if c not in numeric]
    transformers = []
    if numeric:
        transformers.append(("numeric", Pipeline([("imputer", SimpleImputer(strategy="median", keep_empty_features=True)), ("scale", StandardScaler())]), numeric))
    if categorical:
        transformers.append(("categorical", Pipeline([("imputer", SimpleImputer(strategy="most_frequent")), ("onehot", OneHotEncoder(handle_unknown="ignore", min_frequency=10, max_categories=40))]), categorical))
    return Pipeline([("preprocess", ColumnTransformer(transformers)), ("model", estimator)])

def run_official_experiments(train_frame, test_frame):
    x_train, y_train = feature_frame(train_frame)
    x_test, y_test = feature_frame(test_frame)
    missing, extra = sorted(set(x_train.columns)-set(x_test.columns)), sorted(set(x_test.columns)-set(x_train.columns))
    if missing or extra:
        raise ValueError(f"Train/test schema mismatch. Missing test columns: {missing}; extra test columns: {extra}")
    x_test = x_test[x_train.columns]
    if y_train.nunique()!=2 or y_test.nunique()!=2:
        raise ValueError("Both classes must occur in both official partitions.")
    configs = [
        ("Experiment 1 - Logistic Regression baseline", LogisticRegression(max_iter=1000, class_weight="balanced", solver="liblinear")),
        ("Experiment 2 - Random Forest", RandomForestClassifier(n_estimators=120, max_depth=18, min_samples_leaf=2, class_weight="balanced_subsample", n_jobs=-1, random_state=42)),
        ("Experiment 3 - Extra Trees", ExtraTreesClassifier(n_estimators=140, max_depth=20, min_samples_leaf=2, class_weight="balanced", n_jobs=-1, random_state=42))
    ]
    rows, fitted = [], []
    for name, estimator in configs:
        model = build_pipeline(x_train, estimator)
        model.fit(x_train, y_train)
        pred = model.predict(x_test)
        cm = confusion_matrix(y_test, pred, labels=[0,1])
        rows.append({"experiment":name, "accuracy":accuracy_score(y_test,pred), "precision":precision_score(y_test,pred,zero_division=0), "recall":recall_score(y_test,pred,zero_division=0), "f1":f1_score(y_test,pred,zero_division=0), "tn":int(cm[0,0]), "fp":int(cm[0,1]), "fn":int(cm[1,0]), "tp":int(cm[1,1])})
        fitted.append({"name":name,"confusion_matrix":cm})
    return pd.DataFrame(rows), fitted

def make_eda_figures(frame):
    import matplotlib.pyplot as plt
    data = prepare_labels(frame)
    figs=[]
    counts=data[TARGET].value_counts().sort_index()
    fig,ax=plt.subplots(figsize=(6,4)); ax.bar(["Normal (0)","Attack (1)"],[counts.get(0,0),counts.get(1,0)]); ax.set_title("Class distribution"); ax.set_ylabel("Records"); figs.append(fig)
    if "attack_cat" in data:
        fig,ax=plt.subplots(figsize=(8,4)); data["attack_cat"].fillna("Unknown").value_counts().plot(kind="bar",ax=ax); ax.set_title("Attack category distribution"); ax.tick_params(axis="x",rotation=35); figs.append(fig)
    numeric=data.select_dtypes(include=[np.number]).drop(columns=[TARGET],errors="ignore")
    col="sbytes" if "sbytes" in numeric else (numeric.columns[0] if len(numeric.columns) else None)
    if col:
        fig,ax=plt.subplots(figsize=(7,4))
        for label,part in data.groupby(TARGET):
            vals=pd.to_numeric(part[col],errors="coerce").replace([np.inf,-np.inf],np.nan).dropna().clip(lower=0)
            ax.hist(np.log1p(vals),bins=40,alpha=.55,label=f"label {label}")
        ax.set_title(f"log1p({col}) by class"); ax.legend(); figs.append(fig)
    if len(numeric.columns)>=2:
        corr=data[numeric.columns[:12]].corr(numeric_only=True)
        fig,ax=plt.subplots(figsize=(8,6)); im=ax.imshow(corr,cmap="coolwarm",vmin=-1,vmax=1,aspect="auto")
        ax.set_xticks(range(len(corr.columns))); ax.set_xticklabels(corr.columns,rotation=70,ha="right",fontsize=7)
        ax.set_yticks(range(len(corr.index))); ax.set_yticklabels(corr.index,fontsize=7); ax.set_title("Numeric feature correlation"); fig.colorbar(im,ax=ax); fig.tight_layout(); figs.append(fig)
    return figs
