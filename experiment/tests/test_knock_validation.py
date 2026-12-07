"""Test listener recognition validation."""

import unittest

from scripts.collection.knock_validation import validate_recognition


class TestKnockValidation(unittest.TestCase):

    def setUp(self):
        self.source = "192.168.56.20"

        self.success = """
192.168.56.20: openSSH: Stage 1
192.168.56.20: openSSH: Stage 2
192.168.56.20: openSSH: Stage 3
192.168.56.20: openSSH: OPEN SESAME
"""

    def test_successful_recognition(self):
        result = validate_recognition(
            self.success, self.source, 3
        )
        self.assertEqual(result["validation_status"], "PASS")

    def test_incomplete_sequence(self):
        logs = self.success.replace(
            "192.168.56.20: openSSH: Stage 2", ""
        )
        result = validate_recognition(logs, self.source, 3)
        self.assertEqual(result["validation_status"], "FAIL")

    def test_missing_recognition(self):
        logs = self.success.replace("OPEN SESAME", "")
        result = validate_recognition(logs, self.source, 3)
        self.assertEqual(result["validation_status"], "FAIL")

    def test_wrong_source(self):
        result = validate_recognition(
            self.success, "192.168.56.30", 3
        )
        self.assertEqual(result["validation_status"], "FAIL")

    def test_wrong_sequence_length(self):
        result = validate_recognition(
            self.success, self.source, 4
        )
        self.assertEqual(result["validation_status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
