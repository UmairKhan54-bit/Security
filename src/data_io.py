from pathlib import Path
import numpy as np
import pandas as pd

FEATURE_COLS = ["duration_sec", "src_bytes", "dst_bytes", "requests_per_min", "error_rate", "protocol", "service"]
TARGET_COL = "is_attack"
NUMERIC_COLS = ["duration_sec", "src_bytes", "dst_bytes", "requests_per_min", "error_rate"]


def generate_synthetic_flows(n_rows: int = 1200, seed: int = 42) -> pd.DataFrame:
    """Generate deterministic non-PII demo data, not representative real traffic."""
    if n_rows < 20:
        raise ValueError("n_rows must be at least 20.")
    rng = np.random.default_rng(seed)
    n_attack = max(1, int(n_rows * 0.22))
    n_normal = n_rows - n_attack
    protocols = np.array(["tcp", "udp", "icmp"])
    services = np.array(["http", "https", "dns", "ssh", "api"])
    normal = pd.DataFrame({
        "duration_sec": rng.exponential(12.0, n_normal).clip(0.1, 300),
        "src_bytes": rng.lognormal(7.5, 1.1, n_normal).clip(40, 5e6),
        "dst_bytes": rng.lognormal(8.4, 1.2, n_normal).clip(40, 1e7),
        "requests_per_min": rng.gamma(2.0, 8.0, n_normal).clip(1, 250),
        "error_rate": rng.beta(1.1, 18.0, n_normal).clip(0, 1),
        "protocol": rng.choice(protocols, n_normal, p=[0.72, 0.23, 0.05]),
        "service": rng.choice(services, n_normal, p=[0.22, 0.45, 0.18, 0.05, 0.10]),
        TARGET_COL: np.zeros(n_normal, dtype=int),
    })
    attack = pd.DataFrame({
        "duration_sec": rng.exponential(2.5, n_attack).clip(0.01, 120),
        "src_bytes": rng.lognormal(9.4, 1.6, n_attack).clip(60, 2e7),
        "dst_bytes": rng.lognormal(5.8, 1.8, n_attack).clip(0, 5e6),
        "requests_per_min": rng.gamma(4.5, 35.0, n_attack).clip(10, 2000),
        "error_rate": rng.beta(4.0, 3.0, n_attack).clip(0, 1),
        "protocol": rng.choice(protocols, n_attack, p=[0.82, 0.14, 0.04]),
        "service": rng.choice(services, n_attack, p=[0.30, 0.18, 0.12, 0.15, 0.25]),
        TARGET_COL: np.ones(n_attack, dtype=int),
    })
    return pd.concat([normal, attack], ignore_index=True).sample(frac=1, random_state=seed).reset_index(drop=True)


def load_and_validate_flows(df: pd.DataFrame, require_target: bool = True) -> pd.DataFrame:
    if df is None or df.empty:
        raise ValueError("Dataset is empty.")
    required = FEATURE_COLS + ([TARGET_COL] if require_target else [])
    missing = [c for c in required if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {missing}")
    clean = df.copy()
    for col in NUMERIC_COLS:
        clean[col] = pd.to_numeric(clean[col], errors="coerce").replace([np.inf, -np.inf], np.nan)
    for col in ["protocol", "service"]:
        clean[col] = clean[col].fillna("unknown").astype(str)
    if require_target:
        labels = pd.to_numeric(clean[TARGET_COL], errors="coerce")
        valid = labels.notna() & labels.isin([0, 1])
        clean = clean.loc[valid].copy()
        clean[TARGET_COL] = labels.loc[valid].astype(int)
        if clean.empty or clean[TARGET_COL].nunique() != 2:
            raise ValueError("Target column must contain both classes 0 and 1.")
    return clean.reset_index(drop=True)


def load_csv_file(path: str | Path, require_target: bool = True) -> pd.DataFrame:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"File not found: {p}")
    return load_and_validate_flows(pd.read_csv(p), require_target=require_target)
