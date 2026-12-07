"""Feature extraction for the port-knocking vs port-scanning project.

Works on a per-run packet table with columns:
    t        packet time in seconds (source -> target direction)
    kind     SYN, ACK, PSHACK, FINACK, RST, UDP, ICMP, FIN, NULL, XMAS
    port     destination port (0 for ICMP)
    proto    tcp, udp, icmp
    outcome  only for connection-initiating packets (SYN/UDP/ICMP/FIN/NULL/XMAS):
             synack | echo      -> the target answered positively (success)
             rst | icmp_unreach | none -> refused or no reply (failed)

Use features_from_packets(df, k=N) to compute features from only the first N
packets of a run (early-detection experiment).
"""
import numpy as np
import pandas as pd

INIT = {"SYN", "UDP", "ICMP", "FIN", "NULL", "XMAS"}   # connection-initiating packets
OTHER_FLAGS = {"FIN", "NULL", "XMAS"}                   # unusual TCP flag patterns
SUCCESS = {"synack", "echo"}

FEATURE_COLS = [
    # A. count / volume
    "n_packets", "n_unique_ports", "n_syn", "n_attempts", "n_failed",
    "failed_ratio", "n_success", "duration",
    # B. temporal
    "iat_mean", "iat_median", "iat_std", "iat_min", "iat_max", "iat_cv",
    "pkts_per_sec", "max_pkts_1s", "max_pkts_5s", "first_gap",
    # C. port sequence (over connection-initiating TCP/UDP packets, in time order)
    "frac_increasing_ports", "mean_port_gap", "frac_wellknown_ports",
    "port_entropy", "n_repeated_ports", "frac_consecutive_ports",
    # D. protocol
    "frac_tcp", "frac_udp", "frac_icmp", "frac_syn_only", "frac_other_flags",
]
COUNT_ONLY = ["n_packets", "n_unique_ports", "n_syn", "n_attempts", "n_failed",
              "failed_ratio", "n_success", "duration",
              "frac_tcp", "frac_udp", "frac_icmp", "frac_syn_only", "frac_other_flags"]
TEMPORAL = ["iat_mean", "iat_median", "iat_std", "iat_min", "iat_max", "iat_cv",
            "pkts_per_sec", "max_pkts_1s", "max_pkts_5s", "first_gap"]
PORT_SEQ = ["frac_increasing_ports", "mean_port_gap", "frac_wellknown_ports",
            "port_entropy", "n_repeated_ports", "frac_consecutive_ports"]


def _entropy(arr):
    if len(arr) == 0:
        return 0.0
    _, c = np.unique(arr, return_counts=True)
    p = c / c.sum()
    return max(0.0, float(-(p * np.log2(p)).sum()))


def _max_in_window(t, w):
    return int((np.searchsorted(t, t + w, side="left") - np.arange(len(t))).max())


def features_from_packets(df, k=None):
    """Return a dict of features, or None if fewer than 2 packets."""
    df = df.copy()
    df["outcome"] = df["outcome"].fillna("")
    df = df.sort_values("t", kind="stable").reset_index(drop=True)
    if k is not None:
        df = df.iloc[:k]
    n = len(df)
    if n < 2:
        return None
    t = df["t"].to_numpy(float)
    kind = df["kind"].to_numpy()
    proto = df["proto"].to_numpy()
    port = df["port"].to_numpy(int)
    outcome = df["outcome"].to_numpy()

    iat = np.diff(t)
    dur = float(t[-1] - t[0])
    is_init = np.isin(kind, list(INIT))
    seq = port[is_init & np.isin(proto, ["tcp", "udp"])]

    n_att = int(is_init.sum())
    n_succ = int(np.isin(outcome[is_init], list(SUCCESS)).sum())
    n_fail = n_att - n_succ

    if len(seq) > 1:
        d = np.diff(seq)
        f_inc = float(np.mean(d > 0))
        gap = float(np.mean(np.abs(d)))
        f_cons = float(np.mean(np.abs(d) == 1))
    else:
        f_inc = gap = f_cons = 0.0

    return {
        "n_packets": n,
        "n_unique_ports": int(len(set(port[np.isin(proto, ["tcp", "udp"])]))),
        "n_syn": int((kind == "SYN").sum()),
        "n_attempts": n_att,
        "n_failed": n_fail,
        "failed_ratio": n_fail / n_att if n_att else 0.0,
        "n_success": n_succ,
        "duration": dur,
        "iat_mean": float(iat.mean()),
        "iat_median": float(np.median(iat)),
        "iat_std": float(iat.std()),
        "iat_min": float(iat.min()),
        "iat_max": float(iat.max()),
        "iat_cv": float(iat.std() / (iat.mean() + 1e-9)),
        "pkts_per_sec": n / (dur + 1e-3),
        "max_pkts_1s": _max_in_window(t, 1.0),
        "max_pkts_5s": _max_in_window(t, 5.0),
        "first_gap": float(t[1] - t[0]),
        "frac_increasing_ports": f_inc,
        "mean_port_gap": gap,
        "frac_wellknown_ports": float(np.mean(seq < 1024)) if len(seq) else 0.0,
        "port_entropy": _entropy(seq),
        "n_repeated_ports": int(len(seq) - len(set(seq))),
        "frac_consecutive_ports": f_cons,
        "frac_tcp": float(np.mean(proto == "tcp")),
        "frac_udp": float(np.mean(proto == "udp")),
        "frac_icmp": float(np.mean(proto == "icmp")),
        "frac_syn_only": float(np.mean(kind == "SYN")),
        "frac_other_flags": float(np.mean(np.isin(kind, list(OTHER_FLAGS)))),
    }
