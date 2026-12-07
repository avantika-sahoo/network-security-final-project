"""Verify the final dataset and its ML feature records."""

import argparse
import csv
import hashlib
import math
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "reference"))
from extract_features import FEATURE_COLS


def read_csv(path):
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def verify_dataset(dataset=None):
    records = ROOT / "data" if dataset is None else Path(dataset)
    pcaps = list((records / "pcaps").glob("*.pcap"))

    metadata = read_csv(records / "metadata.csv")
    validation = read_csv(records / "capture_validation.csv")
    features = read_csv(records / "features.csv")

    metadata_ids = {r["run_id"] for r in metadata}
    validation_ids = {r["run_id"] for r in validation}
    feature_ids = {r["run_id"] for r in features}
    pcap_ids = {p.stem for p in pcaps}

    assert len(metadata) == len(metadata_ids) == 949
    assert len(validation) == len(validation_ids) == 949
    assert len(pcaps) == len(pcap_ids) == 949
    assert len(features) == len(feature_ids) == 946

    assert metadata_ids == validation_ids == pcap_ids
    assert feature_ids <= metadata_ids

    assert all(
        r["validation_status"] == "PASS"
        for r in validation
    )

    assert metadata_ids - feature_ids == {
        "r0085", "r0126", "r0169"
    }

    assert all(p.stat().st_size > 24 for p in pcaps)

    hashes = [
        hashlib.sha256(p.read_bytes()).hexdigest()
        for p in pcaps
    ]

    assert len(hashes) == len(set(hashes))

    expected_columns = [
        "run_id", "label", "group_id", "subtype"
    ] + FEATURE_COLS

    assert list(features[0]) == expected_columns
    assert len(FEATURE_COLS) == 29

    meta_by_id = {
        r["run_id"]: r for r in metadata
    }

    for row in validation:
        assert row["label"] == meta_by_id[row["run_id"]]["label"]

    for row in features:
        original = meta_by_id[row["run_id"]]

        for column in ["label", "group_id", "subtype"]:
            assert row[column] == original[column]

        assert all(
            math.isfinite(float(row[col]))
            for col in FEATURE_COLS
        )

    capture_counts = Counter(
        r["label"] for r in metadata
    )

    feature_counts = Counter(
        r["label"] for r in features
    )

    hard_counts = Counter(
        (r["label"], r["hard_case"])
        for r in metadata
        if r["run_id"] in feature_ids
    )

    assert capture_counts == {
        "benign": 350,
        "scan": 349,
        "knock": 250
    }

    assert feature_counts == {
        "benign": 347,
        "scan": 349,
        "knock": 250
    }

    assert hard_counts == {
        ("benign", "0"): 247,
        ("benign", "1"): 100,
        ("scan", "0"): 250,
        ("scan", "1"): 99,
        ("knock", "0"): 150,
        ("knock", "1"): 100
    }

    print("Validated captures:", len(metadata))
    print("Feature records:", len(features))
    print("Predictive features:", len(FEATURE_COLS))
    print("Capture distribution:", dict(capture_counts))
    print("Feature distribution:", dict(feature_counts))
    print("Hard-case distribution:", dict(hard_counts))
    print("Duplicate PCAPs: 0")
    print("Missing or infinite feature values: 0")
    print("Dataset integrity: PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", type=Path)
    args = parser.parse_args()

    verify_dataset(args.dataset)
