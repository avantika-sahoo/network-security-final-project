"""Verify knocking captures using their original validation methodology."""

import csv
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
HISTORICAL_VALIDATION = DATA / "historical_validation.csv"


class TestRecognitionIntegrity(unittest.TestCase):

    def test_completed_knocking_records(self):
        """Every accepted knocking run must have appropriate evidence."""

        with (DATA / "metadata.csv").open() as f:
            metadata = list(csv.DictReader(f))

        with (DATA / "capture_validation.csv").open() as f:
            validation = {
                r["run_id"]: r for r in csv.DictReader(f)
                if r["validation_status"] == "PASS"
            }

        with HISTORICAL_VALIDATION.open() as f:
            legacy_validation = {
                r["run_id"]: r for r in csv.DictReader(f)
                if r["validation_status"] == "validated"
            }

        for row in metadata:
            if row["label"] != "knock":
                continue

            rid = row["run_id"]

            with self.subTest(run_id=rid):
                self.assertIn(rid, validation)
                self.assertTrue(
                    (DATA / "pcaps" / f"{rid}.pcap").exists()
                )

                if row["collection_origin"] == "legacy_independent":
                    # Imported captures retain their original evidence.
                    self.assertIn(rid, legacy_validation)

                    original = legacy_validation[rid]
                    current = validation[rid]

                    for field in (
                        "label", "packet_count",
                        "src_ip", "dst_ip", "dst_port"
                    ):
                        self.assertEqual(
                            original[field], current[field]
                        )

                else:
                    # Newly collected captures require recognition logs.
                    path = DATA / "recognition" / f"{rid}.json"
                    self.assertTrue(path.exists())

                    evidence = json.loads(path.read_text())

                    self.assertEqual(
                        evidence["validation_status"], "PASS"
                    )
                    self.assertTrue(evidence["recognized"])
                    self.assertEqual(
                        evidence["observed_stages"],
                        list(range(1, int(row["knock_len"]) + 1))
                    )


if __name__ == "__main__":
    unittest.main()
