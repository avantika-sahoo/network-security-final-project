"""Test scan validation using temporary packet fixtures."""

import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scapy.all import IP, TCP, UDP, wrpcap

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from collection.validate import validate_capture, CONFIG


class TestScanValidation(unittest.TestCase):

    def setUp(self):
        self.source = CONFIG["network"]["source_ip"]
        self.target = CONFIG["network"]["target_ip"]

    def validate(self, packets, subtype):
        """Validate a temporary capture against expected ports."""

        row = {
            "run_id": "test",
            "label": "scan",
            "subtype": subtype,
            "src_ip": self.source,
            "params": json.dumps({
                "ports": [80, 443]
            })
        }

        with TemporaryDirectory() as directory:
            path = Path(directory) / "test.pcap"
            wrpcap(str(path), packets)
            return validate_capture(path, row)

    def test_tcp_without_response(self):
        """Missing responses should not invalidate a scan."""

        packets = [
            IP(src=self.source, dst=self.target)
            / TCP(dport=port)
            for port in [80, 443]
        ]

        result = self.validate(packets, "tcp_syn")
        self.assertEqual(result["validation_status"], "PASS")

    def test_missing_port(self):
        """Incomplete port coverage must fail validation."""

        packets = [
            IP(src=self.source, dst=self.target)
            / TCP(dport=80)
        ]

        result = self.validate(packets, "tcp_syn")
        self.assertEqual(result["validation_status"], "FAIL")

    def test_udp(self):
        """Validate UDP traffic with complete port coverage."""

        packets = [
            IP(src=self.source, dst=self.target)
            / UDP(dport=port)
            for port in [80, 443]
        ]

        result = self.validate(packets, "udp")
        self.assertEqual(result["validation_status"], "PASS")

    def test_tcp_flag_patterns(self):
        """Accept the expected flag pattern for each TCP subtype."""

        patterns = {
            "tcp_syn": "S",
            "tcp_connect": "S",
            "tcp_ack": "A",
            "tcp_fin": "F",
            "tcp_null": 0,
            "tcp_xmas": "FPU",
        }

        for subtype, flags in patterns.items():
            with self.subTest(subtype=subtype):
                packets = [
                    IP(src=self.source, dst=self.target)
                    / TCP(dport=port, flags=flags)
                    for port in [80, 443]
                ]

                result = self.validate(packets, subtype)

                self.assertEqual(
                    result["validation_status"], "PASS"
                )

    def test_incorrect_tcp_flags(self):
        """Reject TCP packets with an incorrect flag pattern."""

        packets = [
            IP(src=self.source, dst=self.target)
            / TCP(dport=port, flags="A")
            for port in [80, 443]
        ]

        result = self.validate(packets, "tcp_syn")

        self.assertEqual(
            result["validation_status"], "FAIL"
        )

    def test_wrong_protocol(self):
        """Reject traffic using an unexpected protocol."""

        packets = [
            IP(src=self.source, dst=self.target)
            / UDP(dport=port)
            for port in [80, 443]
        ]

        result = self.validate(packets, "tcp_syn")
        self.assertEqual(result["validation_status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
