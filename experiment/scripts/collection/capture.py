"""Manage independent packet captures in the laboratory network."""

import json
import signal
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

with (ROOT / "config/dataset.json").open() as file:
    CONFIG = json.load(file)


class PacketCapture:
    """Start and stop tcpdump for an individual experiment."""

    def __init__(self, output):
        self.output = Path(output)
        self.process = None
        self.log = ""

    def start(self):
        """Start capturing before the workload begins."""

        network = CONFIG["network"]

        self.output.parent.mkdir(
            parents=True, exist_ok=True
        )

        if self.output.exists():
            raise FileExistsError(self.output)

        # Use the same filter for every experiment.
        capture_filter = (
            f"host {network['target_ip']} and "
            f"not tcp port {network['management_port']}"
        )

        self.process = subprocess.Popen(
            [
                "sudo", "-n", "tcpdump",
                "-i", network["interface"],
                "-nn", "-s", "0", "-U", "--immediate-mode", "-B", "32768",
                "-Z", subprocess.check_output(
                    ["whoami"], text=True
                ).strip(),
                "-w", str(self.output),
                capture_filter,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            process_group=0,
        )

        # Wait for tcpdump to initialize and create the PCAP header.
        deadline = time.monotonic() + 10

        while time.monotonic() < deadline:

            # Detect premature termination.
            if self.process.poll() is not None:
                _, self.log = self.process.communicate()
                raise RuntimeError(
                    f"tcpdump terminated during startup: {self.log}"
                )

            # A standard PCAP global header occupies 24 bytes.
            if (
                self.output.exists()
                and self.output.stat().st_size >= 24
            ):
                return

            time.sleep(0.1)

        # Stop the capture and report diagnostics on timeout.
        self.stop()
        raise RuntimeError(
            f"Capture initialization timed out: {self.log}"
        )

    def stop(self):
        """Stop tcpdump and flush captured packets to disk."""

        if self.process is None:
            return

        if self.process.poll() is None:
            subprocess.run(
                [
                    "sudo", "-n", "kill",
                    "-INT", "--", f"-{self.process.pid}",
                ],
                check=True,
            )

        _, self.log = self.process.communicate(timeout=10)
