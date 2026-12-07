"""Validate captured traffic using class-specific criteria."""

import json
from pathlib import Path
from scapy.all import PcapReader, IP, TCP, UDP, ICMP

ROOT = Path(__file__).resolve().parents[2]

with (ROOT / "config/dataset.json").open() as file:
    CONFIG = json.load(file)

# Expected destination ports for each benign workload.
EXPECTED_PORTS = {
    "http_browsing": {80},
    "https_browsing": {443},
    "rest_api": {8080},
    "file_download": {80},
    "repeated_requests": {80},
    "ssh_cli": {22},
    "sftp_transfer": {22},
    "failed_auth": {22},
    "tcp_bulk": {5201},
    "udp_bulk": {5201},
    "dns_lookup": {53},
    "heartbeat": {8080},
    "sensor_polling": {8080},
    "concurrent_requests": {80, 443, 8080},
}


def validate_capture(path, row):
    """Inspect packets and return a validation record."""

    source = row["src_ip"]
    target = CONFIG["network"]["target_ip"]

    packet_count = 0
    outgoing = 0
    incoming = 0
    icmp_count = 0
    udp_ports = set()
    tcp_ports = set()

    # Record observed TCP flag combinations for each destination port.
    tcp_flags_by_port = {}

    # Preserve packet order for sequential traffic validation.
    observed_sequence = []

    # Stream packets rather than loading the entire PCAP.
    with PcapReader(str(path)) as reader:
        for packet in reader:

            if IP not in packet:
                continue

            ip = packet[IP]

            if ip.src == source and ip.dst == target:
                outgoing += 1

                if TCP in packet:
                    port = int(packet[TCP].dport)
                    tcp_ports.add(port)

                    # Record initial TCP SYN packets.
                    if int(packet[TCP].flags) == 2:
                        observed_sequence.append(("tcp", port))

                    tcp_flags_by_port.setdefault(port, set()).add(
                        int(packet[TCP].flags)
                    )

                if UDP in packet:
                    port = int(packet[UDP].dport)
                    udp_ports.add(port)

                    # Preserve UDP destination-port order.
                    observed_sequence.append(("udp", port))

                if ICMP in packet:
                    icmp_count += 1

            elif ip.src == target and ip.dst == source:
                incoming += 1

            else:
                continue

            packet_count += 1

    observed_ports = tcp_ports | udp_ports
    subtype = row["subtype"]

    # Scan validation does not require a target response.
    if row["label"] == "scan":
        params = json.loads(row["params"])
        expected_ports = set(params["ports"])

        if subtype == "udp":
            protocol_ports = udp_ports
        else:
            protocol_ports = tcp_ports

        valid = (
            outgoing > 0
            and protocol_ports == expected_ports
            and bool(expected_ports)
        )

        # Check that the expected initial TCP flags were observed.
        expected_flags = {
            "tcp_syn": 2,
            "tcp_connect": 2,
            "tcp_ack": 16,
            "tcp_fin": 1,
            "tcp_null": 0,
            "tcp_xmas": 41,
        }

        if subtype in expected_flags:
            flag = expected_flags[subtype]

            valid = valid and not udp_ports and all(
                flag in tcp_flags_by_port.get(port, set())
                for port in expected_ports
            )

        elif subtype == "udp":
            valid = valid and not tcp_ports

        else:
            valid = False

        return {
            "run_id": row["run_id"],
            "label": row["label"],
            "packet_count": packet_count,
            "src_ip": source,
            "dst_ip": target,
            "dst_port": ";".join(
                str(port) for port in sorted(observed_ports)
            ),
            "validation_status": "PASS" if valid else "FAIL",
        }

    # Validate sequential knocking independently of benign traffic.
    if row["label"] == "knock":
        from .knock_sequence import validate_sequence

        params = json.loads(row["params"])
        expected_sequence = params.get("sequence", [])

        valid = (
            outgoing > 0
            and len(expected_sequence) == int(row["knock_len"])
            and validate_sequence(
                observed_sequence,
                expected_sequence
            )
        )

        return {
            "run_id": row["run_id"],
            "label": row["label"],
            "packet_count": packet_count,
            "src_ip": source,
            "dst_ip": target,
            "dst_port": ";".join(
                str(port) for port in sorted(observed_ports)
            ),
            "validation_status": "PASS" if valid else "FAIL",
        }

    # Benign workloads require traffic in both directions.
    valid = outgoing > 0 and incoming > 0

    # Confirm the expected application protocol.
    if subtype == "icmp_check":
        valid = valid and icmp_count > 0

    elif subtype in {"dns_lookup", "udp_bulk"}:
        valid = valid and EXPECTED_PORTS[subtype].issubset(
            udp_ports
        )

    else:
        valid = valid and EXPECTED_PORTS[subtype].issubset(
            tcp_ports
        )

    return {
        "run_id": row["run_id"],
        "label": row["label"],
        "packet_count": packet_count,
        "src_ip": source,
        "dst_ip": target,
        "dst_port": ";".join(
            str(port) for port in sorted(observed_ports)
        ),
        "validation_status": "PASS" if valid else "FAIL",
    }
