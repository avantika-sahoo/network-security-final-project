#!/usr/bin/env python3
"""Extract the original 29 packet-derived features from the final PCAP dataset."""

import argparse
import csv
import sys
from collections import defaultdict
from pathlib import Path

import pandas as pd
from scapy.all import PcapReader, IP, TCP, UDP, ICMP, IPerror, UDPerror, TCPerror

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference"))

from extract_features import features_from_packets, FEATURE_COLS

TARGET_IP = "192.168.56.10"
RESPONSE_WINDOW = 3.0


def packet_kind(pkt):
    if TCP in pkt:
        flags = int(pkt[TCP].flags)
        if flags == 0:
            return "NULL", "tcp", int(pkt[TCP].dport)
        if flags == 0x29:
            return "XMAS", "tcp", int(pkt[TCP].dport)
        if flags == 0x01:
            return "FIN", "tcp", int(pkt[TCP].dport)
        if flags & 0x02 and not flags & 0x10:
            return "SYN", "tcp", int(pkt[TCP].dport)
        if flags & 0x04:
            return "RST", "tcp", int(pkt[TCP].dport)
        if flags & 0x01:
            return "FINACK", "tcp", int(pkt[TCP].dport)
        if flags & 0x08:
            return "PSHACK", "tcp", int(pkt[TCP].dport)
        return "ACK", "tcp", int(pkt[TCP].dport)

    if UDP in pkt:
        return "UDP", "udp", int(pkt[UDP].dport)

    if ICMP in pkt and int(pkt[ICMP].type) == 8:
        return "ICMP", "icmp", 0

    return None


def extract_run(path, source):
    packets = []
    responses = defaultdict(list)

    with PcapReader(str(path)) as reader:
        for pkt in reader:
            if IP not in pkt:
                continue

            t = float(pkt.time)
            src = pkt[IP].src
            dst = pkt[IP].dst

            if src == source and dst == TARGET_IP:
                parsed = packet_kind(pkt)
                if parsed is None:
                    continue

                kind, proto, port = parsed
                sport = int(pkt[TCP].sport) if TCP in pkt else (
                    int(pkt[UDP].sport) if UDP in pkt else 0
                )

                packets.append({
                    "t": t,
                    "kind": kind,
                    "port": port,
                    "proto": proto,
                    "outcome": "",
                    "_sport": sport,
                })

            elif src == TARGET_IP and dst == source:
                if TCP in pkt:
                    flags = int(pkt[TCP].flags)
                    if flags & 0x04:
                        outcome = "rst"
                    elif flags & 0x12 == 0x12:
                        outcome = "synack"
                    else:
                        continue

                    key = ("tcp", int(pkt[TCP].dport), int(pkt[TCP].sport))
                    responses[key].append((t, outcome))

                elif ICMP in pkt:
                    icmp = pkt[ICMP]

                    if int(icmp.type) == 0:
                        responses[("icmp", 0, 0)].append((t, "echo"))

                    elif int(icmp.type) == 3 and IPerror in pkt:
                        embedded = pkt[IPerror]
                        if embedded.src != source or embedded.dst != TARGET_IP:
                            continue

                        if UDPerror in pkt:
                            key = (
                                "udp",
                                int(pkt[UDPerror].sport),
                                int(pkt[UDPerror].dport),
                            )
                        elif TCPerror in pkt:
                            key = (
                                "tcp",
                                int(pkt[TCPerror].sport),
                                int(pkt[TCPerror].dport),
                            )
                        else:
                            continue

                        responses[key].append((t, "icmp_unreach"))

    for reply_list in responses.values():
        reply_list.sort(key=lambda x: x[0])

    initiators = {"SYN", "UDP", "ICMP", "FIN", "NULL", "XMAS"}

    for row in packets:
        if row["kind"] not in initiators:
            continue

        key = (row["proto"], row["_sport"], row["port"])
        candidates = responses.get(key, [])

        for index, (reply_time, outcome) in enumerate(candidates):
            delta = reply_time - row["t"]
            if 0 <= delta <= RESPONSE_WINDOW:
                row["outcome"] = outcome
                candidates.pop(index)
                break

        if not row["outcome"]:
            row["outcome"] = "none"

    for row in packets:
        del row["_sport"]

    return pd.DataFrame(
        packets,
        columns=["t", "kind", "port", "proto", "outcome"],
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--dataset",
        default="data",
    )
    parser.add_argument(
        "--output",
        default="data/features.csv",
    )
    args = parser.parse_args()

    base = ROOT / args.dataset
    output = ROOT / args.output

    with (base / "metadata.csv").open(newline="") as f:
        runs = list(csv.DictReader(f))

    results = []
    skipped = []

    for run in runs:
        run_id = run["run_id"]
        path = base / "pcaps" / f"{run_id}.pcap"

        if not path.exists():
            skipped.append((run_id, "missing PCAP"))
            continue

        df = extract_run(path, run["src_ip"])
        features = features_from_packets(df)

        if features is None:
            skipped.append((run_id, "fewer than two usable packets"))
            continue

        results.append({
            "run_id": run_id,
            "label": run["label"],
            "group_id": run["group_id"],
            "subtype": run["subtype"],
            **features,
        })

    output.parent.mkdir(parents=True, exist_ok=True)

    columns = ["run_id", "label", "group_id", "subtype"] + FEATURE_COLS
    pd.DataFrame(results, columns=columns).to_csv(output, index=False)

    print("=== REAL PCAP FEATURE EXTRACTION ===")
    print("Manifest runs:", len(runs))
    print("Extracted runs:", len(results))
    print("Skipped runs:", len(skipped))
    print("Feature count:", len(FEATURE_COLS))
    print("Output:", output)

    if results:
        print("\nLabel counts:")
        print(pd.Series([r["label"] for r in results]).value_counts())

    if skipped:
        print("\nSkipped:")
        for run_id, reason in skipped[:20]:
            print(f"{run_id}: {reason}")


if __name__ == "__main__":
    main()
