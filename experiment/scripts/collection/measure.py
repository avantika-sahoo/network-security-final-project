"""Measure observable traffic characteristics from captured packets."""

from statistics import mean, pstdev
from scapy.all import PcapReader, IP, TCP, UDP


def measure_capture(path, source, target):
    """Calculate traffic measurements without using class labels."""

    timestamps = []
    destination_ports = set()
    protocols = set()
    outgoing_count = 0
    incoming_count = 0

    with PcapReader(str(path)) as reader:
        for packet in reader:

            if IP not in packet:
                continue

            ip = packet[IP]

            if ip.src == source and ip.dst == target:

                outgoing_count += 1
                timestamps.append(float(packet.time))

                if TCP in packet:
                    destination_ports.add(int(packet[TCP].dport))
                    protocols.add("TCP")

                elif UDP in packet:
                    destination_ports.add(int(packet[UDP].dport))
                    protocols.add("UDP")

                else:
                    protocols.add(str(ip.proto))

            elif ip.src == target and ip.dst == source:
                incoming_count += 1

    timestamps.sort()

    # Calculate intervals between consecutive outgoing packets.
    intervals = [
        second - first
        for first, second in zip(timestamps, timestamps[1:])
    ]

    return {
        "packet_count": outgoing_count + incoming_count,
        "outgoing_packets": outgoing_count,
        "incoming_packets": incoming_count,
        "unique_destination_ports": len(destination_ports),
        "duration": (
            timestamps[-1] - timestamps[0]
            if len(timestamps) > 1 else 0.0
        ),
        "mean_interarrival": mean(intervals) if intervals else 0.0,
        "std_interarrival": pstdev(intervals) if intervals else 0.0,
        "protocols": ";".join(sorted(protocols)),
    }
