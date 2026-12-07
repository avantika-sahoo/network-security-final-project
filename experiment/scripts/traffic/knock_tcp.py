"""Fixed TCP workload for the isolated recognition-only laboratory."""

import time
from scapy.all import IP, TCP, send


def main():
    # Use the verified laboratory listener configuration.
    target = "192.168.56.10"
    ports = [26363, 35408, 20573, 14270, 38501, 42412, 10503]

    # Execute the previously verified laboratory sequence.
    for port in ports:
        send(IP(dst=target)/TCP(dport=port, flags="S"), verbose=False)
        time.sleep(0.5)

    print("Laboratory test sequence completed.")


if __name__ == "__main__":
    main()
