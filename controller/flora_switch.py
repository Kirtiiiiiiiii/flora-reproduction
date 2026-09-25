from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet
from ryu.lib.packet import ethernet
from ryu.lib.packet import ether_types
from ryu.lib.packet import ipv4
from ryu.lib.packet import tcp
from ryu.lib.packet import udp
from ryu.lib import hub

import csv
import os
import time

IDLE_TIMEOUT = 20
HARD_TIMEOUT = 0

MONITOR_INTERVAL = 5
SUSPICIOUS_DURATION = 100

DATASET_CSV = os.path.expanduser("~/flora_dataset_payload_verify.csv")

PAYLOAD_LOG_CSV = os.path.expanduser("~/flora_payload_entropy_log.csv")

import math as _math
from collections import Counter as _Counter

def _shannon_entropy_bytes(data):
    if not data:
        return 0.0
    counts = _Counter(data)
    total = len(data)
    return -sum((c / total) * _math.log2(c / total) for c in counts.values())

PHASE_FILE = "/tmp/flora_phase.txt"
DEFAULT_PHASE = "unlabeled"

EXPECTED_SUBNET_PREFIX = "10.0.0."

CSV_HEADER = [
    "timestamp", "dpid", "priority",
    "in_port", "eth_src", "eth_dst",
    "eth_type", "ipv4_src", "ipv4_dst", "ip_proto",
    "src_port", "dst_port",
    "duration_sec", "duration_nsec",
    "packet_count", "byte_count",
    "idle_timeout", "hard_timeout",
    "possible_spoofed_ip",
    "label",
]


def read_current_phase():
    try:
        with open(PHASE_FILE) as f:
            phase = f.read().strip().lower()
            if phase in ("benign", "attack"):
                return phase
    except FileNotFoundError:
        pass
    return DEFAULT_PHASE


class FloRaSwitch(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(FloRaSwitch, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.port_ip_baseline = {}
        self._ensure_csv_header()
        self.monitor_thread = hub.spawn(self._monitor)

    def _ensure_csv_header(self):
        new_file = not os.path.exists(DATASET_CSV)
        if new_file:
            with open(DATASET_CSV, "w", newline="") as f:
                csv.writer(f).writerow(CSV_HEADER)
            self.logger.info("[flow-analyzer] Created new dataset file at %s", DATASET_CSV)
        else:
            self.logger.info("[flow-analyzer] Appending to existing dataset file at %s", DATASET_CSV)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                           ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions,
                       idle_timeout=0, hard_timeout=0)

        self.datapaths[datapath.id] = datapath
        self.logger.info("Switch connected: dpid=%s", datapath.id)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, CONFIG_DISPATCHER])
    def _state_change_handler(self, ev):
        datapath = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[datapath.id] = datapath
        elif ev.state == 'dead':
            self.datapaths.pop(datapath.id, None)
            self.logger.info("Switch disconnected: dpid=%s", datapath.id)

    def add_flow(self, datapath, priority, match, actions, buffer_id=None,
                 idle_timeout=IDLE_TIMEOUT, hard_timeout=HARD_TIMEOUT):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        if buffer_id:
            mod = parser.OFPFlowMod(
                datapath=datapath, buffer_id=buffer_id, priority=priority,
                match=match, instructions=inst,
                idle_timeout=idle_timeout, hard_timeout=hard_timeout)
        else:
            mod = parser.OFPFlowMod(
                datapath=datapath, priority=priority,
                match=match, instructions=inst,
                idle_timeout=idle_timeout, hard_timeout=hard_timeout)
        datapath.send_msg(mod)

    def _check_spoofed(self, dpid, in_port, src_ip):
        if src_ip is None:
            return 0
        key = (dpid, in_port)
        if not src_ip.startswith(EXPECTED_SUBNET_PREFIX):
            return 1
        seen = self.port_ip_baseline.get(key)
        if seen is None:
            self.port_ip_baseline[key] = src_ip
            return 0
        return 0 if seen == src_ip else 1

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        dst = eth.dst
        src = eth.src
        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        if out_port != ofproto.OFPP_FLOOD:
            ip_pkt = pkt.get_protocol(ipv4.ipv4)
            if ip_pkt is not None:
                src_ip = ip_pkt.src
                dst_ip = ip_pkt.dst
                proto = ip_pkt.proto

                spoofed = self._check_spoofed(dpid, in_port, src_ip)
                if spoofed:
                    self.logger.warning(
                        "[flow-analyzer] Possible spoofed source IP: dpid=%s in_port=%s src_ip=%s",
                        dpid, in_port, src_ip
                    )

                match_kwargs = dict(
                    in_port=in_port, eth_type=ether_types.ETH_TYPE_IP,
                    ipv4_src=src_ip, ipv4_dst=dst_ip, ip_proto=proto,
                )

                t = pkt.get_protocol(tcp.tcp)
                u = pkt.get_protocol(udp.udp)
                sport = dport = None
                if t is not None:
                    match_kwargs["tcp_src"] = t.src_port
                    match_kwargs["tcp_dst"] = t.dst_port
                    sport, dport = t.src_port, t.dst_port
                elif u is not None:
                    match_kwargs["udp_src"] = u.src_port
                    match_kwargs["udp_dst"] = u.dst_port
                    sport, dport = u.src_port, u.dst_port

                try:
                    payload_bytes = b""
                    for proto_obj in pkt.protocols:
                        if isinstance(proto_obj, (bytes, bytearray)):
                            payload_bytes = bytes(proto_obj)
                    payload_entropy = _shannon_entropy_bytes(payload_bytes)
                    flow_key = f"{src_ip}_{dst_ip}_{sport}_{dport}_{dpid}"
                    new_payload_log = not os.path.exists(PAYLOAD_LOG_CSV)
                    with open(PAYLOAD_LOG_CSV, "a", newline="") as pf:
                        pwriter = csv.writer(pf)
                        if new_payload_log:
                            pwriter.writerow(["flow_key", "payload_entropy", "payload_len"])
                        pwriter.writerow([flow_key, payload_entropy, len(payload_bytes)])
                except Exception as _e:
                    self.logger.warning("[payload-entropy] logging failed: %s", _e)

                match = parser.OFPMatch(**match_kwargs)
            else:
                match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_src=src)

            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(datapath, 1, match, actions, msg.buffer_id)
                return
            else:
                self.add_flow(datapath, 1, match, actions)

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(
            datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port,
            actions=actions, data=data)
        datapath.send_msg(out)

    def _monitor(self):
        while True:
            for dp in list(self.datapaths.values()):
                self._request_flow_stats(dp)
            hub.sleep(MONITOR_INTERVAL)

    def _request_flow_stats(self, datapath):
        parser = datapath.ofproto_parser
        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        dpid = ev.msg.datapath.id
        body = ev.msg.body
        label = read_current_phase()

        learned = [f for f in body if f.priority > 0]

        self.logger.info(
            "[flow-analyzer] dpid=%s total_flows=%d learned_flows=%d label=%s",
            dpid, len(body), len(learned), label
        )

        rows = []
        ts = time.time()
        for f in learned:
            m = f.match
            duration = f.duration_sec
            if duration > SUSPICIOUS_DURATION:
                self.logger.warning(
                    "[flow-analyzer] SUSPICIOUS flow on dpid=%s: "
                    "duration=%ds (> %ds threshold) match=%s idle_timeout=%s",
                    dpid, duration, SUSPICIOUS_DURATION, m, f.idle_timeout
                )

            eth_type = m.get("eth_type")
            ipv4_src = m.get("ipv4_src")
            ipv4_dst = m.get("ipv4_dst")
            ip_proto = m.get("ip_proto")
            src_port = m.get("tcp_src", m.get("udp_src"))
            dst_port = m.get("tcp_dst", m.get("udp_dst"))

            spoofed = 0
            if ipv4_src is not None:
                in_port = m.get("in_port")
                spoofed = self._check_spoofed(dpid, in_port, ipv4_src)

            rows.append([
                ts, dpid, f.priority,
                m.get("in_port"), m.get("eth_src"), m.get("eth_dst"),
                eth_type, ipv4_src, ipv4_dst, ip_proto,
                src_port, dst_port,
                f.duration_sec, f.duration_nsec,
                f.packet_count, f.byte_count,
                f.idle_timeout, f.hard_timeout,
                spoofed,
                label,
            ])

        if rows:
            with open(DATASET_CSV, "a", newline="") as fcsv:
                csv.writer(fcsv).writerows(rows)
               
