"""Audit the official UNSW-NB15 labelled CSV files without modifying source data.

Usage:
  python scripts/audit_unsw_nb15.py --train data/raw/UNSW_NB15_training-set.csv --test data/raw/UNSW_NB15_testing-set.csv

The raw data is intentionally not committed. Output contains metadata/statistics only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inspect_file(path: Path, target: str) -> dict:
    if not path.is_file():
        raise FileNotFoundError(f"Dataset file does not exist: {path}")
    frame = pd.read_csv(path, low_memory=False)
    if frame.empty:
        raise ValueError(f"Dataset file is empty: {path}")
    target_present = target in frame.columns
    result = {
        "file": path.name,
        "sha256": sha256(path),
        "rows": int(len(frame)),
        "columns": int(len(frame.columns)),
        "column_names": [str(c) for c in frame.columns],
        "dtypes": {str(k): str(v) for k, v in frame.dtypes.items()},
        "missing_by_column": {str(k): int(v) for k, v in frame.isna().sum().items()},
        "duplicate_rows": int(frame.duplicated().sum()),
        "target_column": target,
        "target_present": target_present,
    }
    if target_present:
        counts = frame[target].astype("string").fillna("<MISSING>").value_counts(dropna=False)
        result["target_counts"] = {str(k): int(v) for k, v in counts.items()}
    numeric = frame.select_dtypes(include=[np.number])
    result["numeric_infinite_by_column"] = {
        str(col): int(np.isinf(numeric[col].to_numpy(dtype=float, na_value=np.nan)).sum())
        for col in numeric.columns
    }
    result["constant_columns"] = [
        str(col) for col in frame.columns if frame[col].nunique(dropna=False) <= 1
    ]
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, required=True)
    parser.add_argument("--test", type=Path, required=True)
    parser.add_argument("--target", default="label")
    parser.add_argument("--output", type=Path, default=Path("reports/dataset_audit.json"))
    args = parser.parse_args()

    report = {
        "dataset": "UNSW-NB15",
        "source": "https://research.unsw.edu.au/projects/unsw-nb15-dataset",
        "audit_generated_utc": pd.Timestamp.now(tz="UTC").isoformat(),
        "target": args.target,
        "files": [
            inspect_file(args.train, args.target),
            inspect_file(args.test, args.target),
        ],
        "notes": [
            "Statistics are computed from the exact local files supplied to this script.",
            "This script does not clean, relabel, merge, or overwrite source files.",
            "Review attack_cat, identifiers, timestamps, and every predictor for target leakage before modelling.",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"\nAudit written to: {args.output}")


if __name__ == "__main__":
    main()
