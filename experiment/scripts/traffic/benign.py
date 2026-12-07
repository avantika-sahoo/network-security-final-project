"""Generate legitimate application traffic in the isolated lab."""

import json
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

with (ROOT / "config/dataset.json").open() as file:
    CONFIG = json.load(file)

TARGET = CONFIG["network"]["target_ip"]
KEY = str(Path.home() / ".ssh/id_ed25519_portlab")
USER = f"sahooa@{TARGET}"

# Shared SSH options for noninteractive application sessions.
SSH_OPTIONS = [
    "-i", KEY,
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=5",
]


def execute(command, input_text=None):
    """Execute an application command and check its result."""
    return subprocess.run(
        command,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=30,
        check=True,
    )


def http_request(url):
    """Retrieve an HTTP or HTTPS resource."""
    execute([
        "curl", "-kfSs",
        "--max-time", "10",
        url, "-o", "/dev/null",
    ])


def repeat(action, params):
    """Repeat an application action with a configured delay."""
    for index in range(params["repetitions"]):
        action()
        if index < params["repetitions"] - 1:
            time.sleep(params["think"])


def run_benign(row):
    """Execute the benign workload described by a metadata row."""

    subtype = row["subtype"]
    params = json.loads(row["params"])

    # HTTP and HTTPS resource requests.
    if subtype in {
        "http_browsing",
        "https_browsing",
        "repeated_requests",
    }:
        protocol = (
            "https" if subtype == "https_browsing"
            else "http"
        )

        url = (
            f"{protocol}://{TARGET}/portlab/"
            f"file_{params['file_kb']}kb.bin"
        )

        repeat(lambda: http_request(url), params)

    # Download a file using wget.
    elif subtype == "file_download":
        url = (
            f"http://{TARGET}/portlab/"
            f"file_{params['file_kb']}kb.bin"
        )

        execute([
            "wget", "-q",
            "--timeout=10",
            "-O", "/dev/null", url,
        ])

    # Application API, monitoring and sensor requests.
    elif subtype in {
        "rest_api",
        "heartbeat",
        "sensor_polling",
    }:
        url = f"http://{TARGET}:8080{params['endpoint']}"
        repeat(lambda: http_request(url), params)

    # Normal remote command execution.
    elif subtype == "ssh_cli":
        repeat(
            lambda: execute([
                "ssh", *SSH_OPTIONS,
                "-p", "22", USER,
                "hostname; uptime; pwd",
            ]),
            params,
        )

    # Retrieve a file through SFTP.
    elif subtype == "sftp_transfer":
        remote = (
            "/var/www/html/portlab/"
            f"file_{params['file_kb']}kb.bin"
        )

        execute(
            [
                "sftp", *SSH_OPTIONS,
                "-P", "22", USER,
            ],
            input_text=f"get {remote} /dev/null\nquit\n",
        )

    # A single controlled unsuccessful login.
    elif subtype == "failed_auth":
        result = subprocess.run(
            [
                "ssh",
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", "PubkeyAuthentication=no",
                "-o", "PasswordAuthentication=no",
                "-o", "KbdInteractiveAuthentication=no",
                "-p", "22", USER, "true",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )

        if (
            result.returncode == 0
            or "Permission denied" not in result.stderr
        ):
            raise RuntimeError(
                "Expected authentication rejection not observed."
            )

    # Bounded TCP throughput measurement.
    elif subtype == "tcp_bulk":
        execute([
            "iperf3", "-c", TARGET,
            "-n", f"{params['transfer_kb']}K",
            "-b", "5M",
        ])

    # Bounded UDP throughput measurement.
    elif subtype == "udp_bulk":
        execute([
            "iperf3", "-c", TARGET,
            "-u", "-b", params["bitrate"],
            "-t", str(params["duration"]),
        ])

    # Local DNS requests.
    elif subtype == "dns_lookup":
        for domain in params["domains"]:
            result = execute([
                "dig", f"@{TARGET}", domain,
                "+short", "+time=2", "+tries=1",
            ])

            if TARGET not in result.stdout:
                raise RuntimeError("Unexpected DNS response.")

            time.sleep(params["think"])

    # ICMP connectivity checks.
    elif subtype == "icmp_check":
        execute([
            "ping", "-c", str(params["count"]),
            "-W", "2", TARGET,
        ])

    # Concurrent requests to multiple application endpoints.
    elif subtype == "concurrent_requests":
        urls = [
            f"http://{TARGET}/portlab/file_16kb.bin",
            f"https://{TARGET}/portlab/file_64kb.bin",
            f"http://{TARGET}:8080/api/items",
            f"http://{TARGET}:8080/sensor",
        ]

        with ThreadPoolExecutor(
            max_workers=params["workers"]
        ) as pool:
            list(pool.map(http_request, urls))

    else:
        raise ValueError(f"Unknown benign subtype: {subtype}")
