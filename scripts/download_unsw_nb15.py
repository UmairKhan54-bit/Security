"""Download the pinned UNSW-NB15 train/test CSVs from the public Git LFS mirror.

The mirror is not the publisher's hosting domain. The LFS object SHA-256 values
are pinned below so downloaded bytes can be checked before they are used.
"""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

import requests

REPOSITORY = "jamshaid120/UNSW_NB15-Complete-dataset"
LFS_BATCH_URL = f"https://github.com/{REPOSITORY}.git/info/lfs/objects/batch"
DESTINATION = Path("data/raw/UNSW-NB15")
OBJECTS = {
    "UNSW_NB15_training-set.csv": {
        "oid": "bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa",
        "size": 32293018,
        "expected_rows": 175341,
    },
    "UNSW_NB15_testing-set.csv": {
        "oid": "734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559",
        "size": 15380800,
        "expected_rows": 82332,
    },
}


def request_download_action(session: requests.Session, oid: str, size: int) -> dict:
    response = session.post(
        LFS_BATCH_URL,
        headers={
            "Accept": "application/vnd.git-lfs+json",
            "Content-Type": "application/vnd.git-lfs+json",
        },
        json={"operation": "download", "transfers": ["basic"], "objects": [{"oid": oid, "size": size}]},
        timeout=60,
    )
    response.raise_for_status()
    payload = response.json()
    objects = payload.get("objects", [])
    if not objects or objects[0].get("error"):
        raise RuntimeError(f"Git LFS did not provide the requested object: {objects}")
    action = objects[0].get("actions", {}).get("download")
    if not action or not action.get("href"):
        raise RuntimeError("Git LFS response did not contain a download URL.")
    return action


def download_object(session: requests.Session, filename: str, metadata: dict) -> Path:
    DESTINATION.mkdir(parents=True, exist_ok=True)
    target = DESTINATION / filename
    action = request_download_action(session, metadata["oid"], metadata["size"])
    headers = action.get("header", {})
    digest = hashlib.sha256()
    written = 0
    temporary = target.with_suffix(target.suffix + ".part")
    with session.get(action["href"], headers=headers, stream=True, timeout=(30, 180)) as response:
        response.raise_for_status()
        with temporary.open("wb") as output:
            for chunk in response.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    output.write(chunk)
                    digest.update(chunk)
                    written += len(chunk)
    if written != metadata["size"] or digest.hexdigest() != metadata["oid"]:
        temporary.unlink(missing_ok=True)
        raise RuntimeError(
            f"Integrity check failed for {filename}: bytes={written}, sha256={digest.hexdigest()}"
        )
    temporary.replace(target)
    return target


def inspect_csv(path: Path, expected_rows: int) -> None:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or "label" not in reader.fieldnames:
            raise ValueError(f"{path.name} is missing the expected 'label' column.")
        rows = 0
        labels = set()
        for row in reader:
            rows += 1
            labels.add((row.get("label") or "").strip())
    if rows != expected_rows:
        raise ValueError(f"{path.name}: expected {expected_rows:,} rows, found {rows:,}.")
    if not {"0", "1"}.issubset(labels):
        raise ValueError(f"{path.name} must contain both binary labels 0 and 1.")
    print(f"Verified {path.name}: {rows:,} rows, {len(reader.fieldnames)} columns, labels={sorted(labels)}")


def main() -> None:
    with requests.Session() as session:
        session.headers["User-Agent"] = "Security-AI-UNSW-NB15-downloader/1.0"
        for filename, metadata in OBJECTS.items():
            path = DESTINATION / filename
            if path.exists():
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                if digest != metadata["oid"]:
                    raise RuntimeError(f"Existing file has an unexpected SHA-256: {path}")
                print(f"Already downloaded and checksum-verified: {path}")
            else:
                print(f"Downloading {filename}...")
                path = download_object(session, filename, metadata)
            inspect_csv(path, metadata["expected_rows"])

    print("\nDataset files are ready in data/raw/UNSW-NB15/")
    print("Source mirror:", f"https://github.com/{REPOSITORY}")
    print("Original dataset source: https://research.unsw.edu.au/projects/unsw-nb15-dataset")
    print("Use the original dataset citations listed in docs/dataset_audit.md.")


if __name__ == "__main__":
    main()
