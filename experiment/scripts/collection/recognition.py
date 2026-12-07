"""Validate listener recognition for an individual experiment."""

from .knock_logs import get_cursor, read_new_logs
from .knock_validation import validate_recognition


def begin_recognition_check():
    """Record the journal position before an experiment."""
    return get_cursor()


def finish_recognition_check(cursor, row):
    """Validate recognition events generated during the experiment."""

    logs = read_new_logs(cursor)

    result = validate_recognition(
        logs,
        row["src_ip"],
        int(row["knock_len"])
    )

    return result
