"""Execute authorized laboratory scan workloads."""

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

with (ROOT / "config/dataset.json").open() as file:
    CONFIG = json.load(file)


def run_scan(row):
    """Execute a conventional laboratory scan."""

    if row["label"] != "scan":
        raise ValueError("Expected a scan experiment.")

    if row["src_ip"] != CONFIG["network"]["source_ip"]:
        raise ValueError("Unexpected source IP.")

    params = json.loads(row["params"])

    # Restrict execution to the existing laboratory target.
    target = CONFIG["network"]["target_ip"]

    if target != "192.168.56.10":
        raise ValueError("Unexpected laboratory target.")

    # Supported conventional laboratory scan techniques.
    techniques = {
        "tcp_connect": "-sT",
        "tcp_syn": "-sS",
        "udp": "-sU",
        "tcp_ack": "-sA",
        "tcp_fin": "-sF",
        "tcp_null": "-sN",
        "tcp_xmas": "-sX",
    }

    subtype = row["subtype"]

    if subtype not in techniques:
        raise NotImplementedError("Unsupported scan subtype.")

    # Restrict experiments to known laboratory service ports.
    allowed_ports = (
        {53, 5201} if subtype == "udp"
        else {22, 80, 443, 8080, 5201}
    )

    ports = params["ports"]

    if not ports or not set(ports).issubset(allowed_ports):
        raise ValueError("Unexpected laboratory ports.")

    if params.get("category") != "conventional":
        raise NotImplementedError("Unsupported workload category.")

    # Execute the selected conventional laboratory workload.
    subprocess.run(
        [
            "sudo", "-n", "nmap",
            techniques[subtype],
            "-n",
            "-p",
            ",".join(map(str, ports)),
            target,
        ],
        check=True,
        timeout=60,
        capture_output=True,
        text=True,
    )
