from dataclasses import dataclass
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from src.data_io import FEATURE_COLS, TARGET_COL

NUM_COLS = ["duration_sec", "src_bytes", "dst_bytes", "requests_per_min", "error_rate"]
CAT_COLS = ["protocol", "service"]


@dataclass
class ExperimentResult:
    name: str
    model_type: str
    feature_set: str
    accuracy: float
    precision: float
    recall: float
    f1: float
    cm: np.ndarray
    pipeline: Pipeline


def _build_preprocessor(use_ratios: bool = False) -> ColumnTransformer:
    numeric = NUM_COLS + (["byte_ratio", "high_error_flag"] if use_ratios else [])
    num_pipe = Pipeline([("imputer", SimpleImputer(strategy="median")), ("scaler", StandardScaler())])
    cat_pipe = Pipeline([("imputer", SimpleImputer(strategy="most_frequent")),
                         ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False))])
    return ColumnTransformer([("num", num_pipe, numeric), ("cat", cat_pipe, CAT_COLS)])


def _add_engineered_features(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    out["byte_ratio"] = (out["src_bytes"] + 1.0) / (out["dst_bytes"] + 1.0)
    out["high_error_flag"] = (out["error_rate"].fillna(0.0) >= 0.35).astype(float)
    return out


def run_experiments(df: pd.DataFrame, random_state: int = 42) -> list[ExperimentResult]:
    if len(df) < 40:
        raise ValueError("At least 40 labeled rows are required.")
    y = df[TARGET_COL].astype(int)
    if y.nunique() != 2 or y.value_counts().min() < 2:
        raise ValueError("Each target class needs at least two rows.")
    x = df[FEATURE_COLS].copy()
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.25, stratify=y, random_state=random_state
    )
    configs = [("Exp 1: Baseline", "logreg", False),
               ("Exp 2: Feature Eng.", "logreg", True),
               ("Exp 3: Improved GBDT", "hgb", True)]
    results = []
    for name, model_type, ratios in configs:
        train = _add_engineered_features(x_train) if ratios else x_train.copy()
        test = _add_engineered_features(x_test) if ratios else x_test.copy()
        clf = (LogisticRegression(max_iter=1000, class_weight="balanced") if model_type == "logreg"
               else HistGradientBoostingClassifier(max_depth=7, learning_rate=0.08, max_iter=120,
                                                   random_state=random_state))
        pipe = Pipeline([("prep", _build_preprocessor(ratios)), ("clf", clf)])
        pipe.fit(train, y_train)
        pred = pipe.predict(test)
        results.append(ExperimentResult(
            name, model_type, "raw+ratios" if ratios else "raw",
            float(accuracy_score(y_test, pred)),
            float(precision_score(y_test, pred, zero_division=0)),
            float(recall_score(y_test, pred, zero_division=0)),
            float(f1_score(y_test, pred, zero_division=0)),
            confusion_matrix(y_test, pred, labels=[0, 1]), pipe
        ))
    return results


def score_batch(pipe: Pipeline, df: pd.DataFrame, use_ratios: bool = True) -> pd.DataFrame:
    if df is None or df.empty:
        raise ValueError("Cannot score an empty batch.")
    x = df[FEATURE_COLS].copy()
    if use_ratios:
        x = _add_engineered_features(x)
    probs = pipe.predict_proba(x)[:, 1]
    spike = ((pd.to_numeric(df["requests_per_min"], errors="coerce").fillna(0) >= 300) |
             (pd.to_numeric(df["error_rate"], errors="coerce").fillna(0) >= 0.6)).astype(int)
    out = df.copy()
    out["ml_risk_score"] = np.round(probs, 3)
    out["rule_spike_flag"] = spike
    out["triage_verdict"] = np.where((out["ml_risk_score"] >= 0.65) | (spike == 1),
                                     "SUSPICIOUS", "NORMAL")
    return out
