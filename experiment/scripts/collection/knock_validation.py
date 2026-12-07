"""Validate port-knocking recognition using listener logs."""

import re


def validate_recognition(log_text, source_ip, expected_length):
    """Check recognition evidence from one experiment's logs."""

    stages = []
    recognized = False

    # Restrict validation to the experiment's source address.
    prefix = f"{source_ip}: openSSH:"

    for line in log_text.splitlines():

        if prefix not in line:
            continue

        match = re.search(r"Stage (\d+)", line)

        if match:
            stages.append(int(match.group(1)))

        if "OPEN SESAME" in line:
            recognized = True

    expected_stages = list(range(1, expected_length + 1))

    return {
        "observed_stages": stages,
        "expected_stages": expected_stages,
        "recognized": recognized,
        "validation_status": (
            "PASS"
            if recognized and stages == expected_stages
            else "FAIL"
        )
    }
