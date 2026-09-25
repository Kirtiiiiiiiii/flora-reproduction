#!/usr/bin/env python3
import argparse
import random
import time
from datetime import datetime

from scapy.all import IP, TCP, ICMP, Raw, send

_BENIGN_PAYLOADS = [
    b"GET / HTTP/1.1\r\nHost: server\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>ok</html>",
    b"hello world",
]


def send_benign_flow(dst_ip):
    kind = random.choice(["ping", "short_tcp", "web_like"])
    if kind == "ping":
        n = random.randint(1, 5)
        for _ in range(n):
            send(IP(dst=dst_ip) / ICMP(), verbose=False)
            time.sleep(random.uniform(0.2, 1.0))
    elif kind == "short_tcp":
        sport = random.randint(1024, 65535)
        dport = random.choice([22, 80, 443])
        for _ in range(random.randint(2, 8)):
            send(IP(dst=dst_ip) / TCP(sport=sport, dport=dport, flags="A") / Raw(load=random.choice(_BENIGN_PAYLOADS)), verbose=False)
            time.sleep(random.uniform(0.1, 0.5))
    else:
        sport = random.randint(1024, 65535)
        dport = 80
        for _ in range(random.randint(3, 10)):
            send(IP(dst=dst_ip) / TCP(sport=sport, dport=dport, flags="PA") / Raw(load=random.choice(_BENIGN_PAYLOADS)), verbose=False)
            time.sleep(random.uniform(0.05, 0.3))
    return kind


def run_benign(peers, duration, min_gap, max_gap):
    end_time = time.time() + duration
    count = 0
    print(f"[benign_traffic] Starting benign traffic to peers={peers} for {duration}s")
    while time.time() < end_time:
        dst = random.choice(peers)
        kind = send_benign_flow(dst)
        count += 1
        print(f"[benign_traffic] {datetime.utcnow().isoformat()} flow#{count} ({kind}) -> {dst}")
        time.sleep(random.uniform(min_gap, max_gap))
    print(f"[benign_traffic] Done. Sent {count} benign flows.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Benign traffic generator")
    ap.add_argument("--peers", required=True, help="Comma-separated list of peer IPs to talk to")
    ap.add_argument("--duration", type=int, default=300, help="Total duration in seconds")
    ap.add_argument("--min-gap", type=float, default=1.0, help="Minimum seconds between flows")
    ap.add_argument("--max-gap", type=float, default=6.0, help="Maximum seconds between flows")
    args = ap.parse_args()

    peer_list = [p.strip() for p in args.peers.split(",") if p.strip()]
    run_benign(peer_list, args.duration, args.min_gap, args.max_gap)
