"""Test knocking PCAP validation using offline packet fixtures."""

import json
import tempfile
import unittest
from pathlib import Path

from scapy.all import IP, TCP, UDP, wrpcap
from scripts.collection.validate import validate_capture


class TestKnockPcap(unittest.TestCase):

    def setUp(self):
        self.source = "192.168.56.20"
        self.target = "192.168.56.10"

    def validate(self, sequence, packets):
        """Create a temporary fixture and validate it."""

        row = {
            "run_id": "test_knock",
            "label": "knock",
            "subtype": "sequential_test",
            "src_ip": self.source,
            "knock_len": str(len(sequence)),
            "params": json.dumps({"sequence": sequence})
        }

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.pcap"
            wrpcap(str(path), packets)
            return validate_capture(path, row)

    def packet(self, protocol, port):
        """Construct an offline packet fixture."""

        ip = IP(src=self.source, dst=self.target)

        if protocol == "tcp":
            return ip / TCP(dport=port, flags="S")

        return ip / UDP(dport=port)

    def test_tcp_sequence(self):
        sequence = [
            ("tcp", 10001),
            ("tcp", 10002),
            ("tcp", 10003)
        ]

        packets = [self.packet(*item) for item in sequence]

        self.assertEqual(
            self.validate(sequence, packets)["validation_status"],
            "PASS"
        )

    def test_udp_sequence(self):
        sequence = [
            ("udp", 10001),
            ("udp", 10002),
            ("udp", 10003)
        ]

        packets = [self.packet(*item) for item in sequence]

        self.assertEqual(
            self.validate(sequence, packets)["validation_status"],
            "PASS"
        )

    def test_mixed_sequence(self):
        sequence = [
            ("tcp", 10001),
            ("udp", 10002),
            ("tcp", 10003)
        ]

        packets = [self.packet(*item) for item in sequence]

        self.assertEqual(
            self.validate(sequence, packets)["validation_status"],
            "PASS"
        )

    def test_incorrect_order(self):
        sequence = [
            ("tcp", 10001),
            ("udp", 10002),
            ("tcp", 10003)
        ]

        packets = [
            self.packet(*item) for item in reversed(sequence)
        ]

        self.assertEqual(
            self.validate(sequence, packets)["validation_status"],
            "FAIL"
        )


if __name__ == "__main__":
    unittest.main()
