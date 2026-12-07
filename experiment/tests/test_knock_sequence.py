"""Test ordered packet-sequence validation."""

import unittest

from scripts.collection.knock_sequence import validate_sequence


class TestKnockSequence(unittest.TestCase):

    def setUp(self):
        self.expected = [
            ("tcp", 10001),
            ("udp", 10002),
            ("tcp", 10003)
        ]

    def test_correct_sequence(self):
        self.assertTrue(
            validate_sequence(self.expected, self.expected)
        )

    def test_wrong_order(self):
        self.assertFalse(
            validate_sequence(
                self.expected[::-1], self.expected
            )
        )

    def test_missing_packet(self):
        self.assertFalse(
            validate_sequence(
                self.expected[:-1], self.expected
            )
        )

    def test_wrong_protocol(self):
        observed = self.expected.copy()
        observed[1] = ("tcp", 10002)

        self.assertFalse(
            validate_sequence(observed, self.expected)
        )

    def test_extra_packet(self):
        observed = self.expected + [("udp", 10004)]

        self.assertFalse(
            validate_sequence(observed, self.expected)
        )

    def test_empty_sequence(self):
        self.assertFalse(validate_sequence([], []))


if __name__ == "__main__":
    unittest.main()
