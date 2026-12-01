"""Generate synthetic IDS fixtures, or send one harmless marker to localhost."""

import argparse
from pathlib import Path
import socket

from scapy.all import Ether, ICMP, IP, Raw, TCP, UDP, wrpcap


def packets(benign=False):
    ethernet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    ip = IP(src="192.0.2.10", dst="192.0.2.20")
    if benign:
        result = [ethernet / ip / UDP(sport=53000, dport=9999) / Raw(b"ordinary lab message")]
    else:
        result = [ethernet / ip / UDP(sport=53000, dport=9999) / Raw(b"CODEALPHA_IDS_TEST")]
        result += [ethernet / ip / ICMP(seq=i) / Raw(b"LAB ping") for i in range(6)]
        result += [ethernet / ip / TCP(sport=54000+i, dport=8000+i, flags="S", seq=100+i) for i in range(6)]
    for i, packet in enumerate(result):
        packet.time = 1796083200 + i * 0.25
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--send-local-marker", action="store_true")
    parser.add_argument("--benign", action="store_true", help="Generate the negative-control PCAP")
    args = parser.parse_args()
    if args.send_local_marker:
        if args.benign:
            parser.error("--benign is only supported with --output")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
            connection.sendto(b"CODEALPHA_IDS_TEST", ("127.0.0.1", 9999))
        print("Sent one harmless UDP test marker to localhost:9999.")
        return
    if args.output.exists():
        parser.error("output exists; choose another path")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    capture = packets(args.benign)
    wrpcap(str(args.output), capture)
    print(f"Wrote {len(capture)} synthetic packets; no traffic transmitted.")


if __name__ == "__main__":
    main()
