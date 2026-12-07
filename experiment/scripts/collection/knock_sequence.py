"""Compare observed and expected laboratory packet sequences."""


def validate_sequence(observed, expected):
    """Validate an ordered sequence of protocol-port pairs."""

    # Normalize protocol names and destination port types.
    observed = [
        (str(proto).lower(), int(port))
        for proto, port in observed
    ]

    expected = [
        (str(proto).lower(), int(port))
        for proto, port in expected
    ]

    # A valid sequence must be nonempty and match exactly.
    return bool(expected) and observed == expected
