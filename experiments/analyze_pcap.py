#!/usr/bin/env python3
"""
analyze_pcap.py — correlates a tcpdump capture against flow behavior to
verify the mechanistic explanation for packet_count=0 in attack flows
(Sec. VII-B of the paper): that OpenFlow's initial packet-out is not
counted, and LOFT's single-shot packets rarely receive a same-flow
follow-up.
"""
import argparse
from collections import defaultdict
from scapy.all import rdpcap, IP, TCP


def analyze(pcap_path):
    packets = rdpcap(pcap_path)
    flows = defaultdict(list)

    for pkt in packets:
        if IP in pkt:
            proto = pkt[IP].proto
            sport = pkt[TCP].sport if TCP in pkt else 0
            dport = pkt[TCP].dport if TCP in pkt else 0
            if TCP in pkt:
                endpoints = tuple(sorted([(pkt[IP].src, sport), (pkt[IP].dst, dport)]))
                key = (endpoints[0][0], endpoints[1][0], proto, endpoints[0][1], endpoints[1][1])
            else:
                key = (pkt[IP].src, pkt[IP].dst, proto, sport, dport)
            flows[key].append(pkt.time)

    single_packet_flows = [k for k, v in flows.items() if len(v) == 1]
    multi_packet_flows = [k for k, v in flows.items() if len(v) > 1]

    print(f"Total distinct 5-tuple flows in capture: {len(flows)}")
    print(f"Single-packet flows (no follow-up): {len(single_packet_flows)} "
          f"({100*len(single_packet_flows)/max(len(flows),1):.1f}%)")
    print(f"Multi-packet flows: {len(multi_packet_flows)} "
          f"({100*len(multi_packet_flows)/max(len(flows),1):.1f}%)")

    print("\nExample single-packet flows (first 5):")
    for k in single_packet_flows[:5]:
        print(f"  {k[0]} -> {k[1]} (proto={k[2]}, sport={k[3]}, dport={k[4]})")

    print("\nExample multi-packet flows (first 5):")
    for k in multi_packet_flows[:5]:
        print(f"  {k[0]} -> {k[1]} (proto={k[2]}, sport={k[3]}, dport={k[4]}) "
              f"-> {len(flows[k])} packets")

    return {
        "total_flows": len(flows),
        "single_packet_flows": len(single_packet_flows),
        "multi_packet_flows": len(multi_packet_flows),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    args = ap.parse_args()
    analyze(args.pcap)


if __name__ == "__main__":
    main()
