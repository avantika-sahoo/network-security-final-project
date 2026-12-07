"""Retrieve recognition logs from the laboratory Target VM."""

import shlex
import subprocess
from pathlib import Path


def read_journal(*args):
    """Read the remote knockd journal using safely quoted arguments."""

    remote_command = shlex.join([
        "journalctl",
        "-u",
        "knockd",
        "--no-pager",
        *args
    ])

    result = subprocess.run(
        [
            "ssh",
            "-i", str(Path.home() / ".ssh/id_ed25519_portlab"),
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=8",
            "-p", "2222",
            "sahooa@192.168.56.10",
            remote_command
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=20
    )

    return result.stdout


def get_cursor():
    """Retrieve the current journal position."""

    output = read_journal("-n", "1", "--show-cursor")

    for line in output.splitlines():
        if line.startswith("-- cursor: "):
            return line.removeprefix("-- cursor: ").strip()

    raise RuntimeError("Journal cursor was not returned.")


def read_new_logs(cursor):
    """Retrieve only journal entries following the saved cursor."""

    return read_journal("--after-cursor", cursor)
