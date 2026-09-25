#!/usr/bin/env python3
"""
generate_dataset.py — fully automated dataset generation for the FloRa
reproduction. Builds the network, runs a large batch of benign and attack
traffic rounds with varied, randomized parameters, and tears down cleanly —
no manual command typing required.

Run as root (Mininet requires it):
    sudo python3 generate_dataset.py --rounds 20

Assumes flora_topo.py, loft_attack.py, benign_traffic.py, and the (already
running, separately started) Ryu controller are all set up exactly as in
your existing workflow. Start the controller first, exactly as usual:

    ryu-manager flora_switch.py ryu.app.ofctl_rest &

Then run this script instead of manually typing `sudo mn --custom ...`
and individual host commands.
"""
import argparse
import random
import time
import sys
import os

from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel

sys.path.insert(0, os.path.expanduser("~"))
from flora_topo import FloRaTopo  # noqa: E402

PHASE_FILE = "/tmp/flora_phase.txt"

ATTACKERS = ["h1", "h3", "h6"]
VICTIM_CANDIDATES = ["h2", "h5", "h7", "h8"]
BENIGN_HOSTS = ["h2", "h4", "h7", "h8"]
ALL_IPS = {f"h{i}": f"10.0.0.{i}" for i in range(1, 9)}


def set_phase(phase):
    with open(PHASE_FILE, "w") as f:
        f.write(phase)
    print(f"[generate_dataset] Phase set to: {phase}")


def run_attack_round(net, round_num):
    attacker = random.choice(ATTACKERS)
    victim_choices = [h for h in VICTIM_CANDIDATES if h != attacker]
    victim = random.choice(victim_choices)
    victim_ip = ALL_IPS[victim]
    af = round(random.uniform(4, 19), 1)          # paper's full AF range
    anp = random.randint(10, 80)                    # paper's full ANP range, biased toward stealth
    duration = random.randint(5, 300)

    set_phase("attack")
    h = net.get(attacker)
    print(f"[Round {round_num}] ATTACK: {attacker} -> {victim_ip}  AF={af}s ANP={anp} duration={duration}s")
    h.cmd(
        f"timeout {duration + 10} python3 /home/vboxuser/loft_attack.py "
        f"--victim {victim_ip} --af {af} --anp {anp} --duration {duration} "
        f"> /tmp/attack_round_{round_num}.log 2>&1"
    )
    print(f"[Round {round_num}] Attack finished.")


def run_benign_round(net, round_num):
    host = random.choice(BENIGN_HOSTS)
    peer_pool = [ip for name, ip in ALL_IPS.items() if name != host]
    peers = ",".join(random.sample(peer_pool, k=random.randint(3, 5)))
    duration = random.randint(5, 300)
    min_gap = round(random.uniform(0.3, 2.0), 1)
    max_gap = round(min_gap + random.uniform(1, 5), 1)

    set_phase("benign")
    h = net.get(host)
    print(f"[Round {round_num}] BENIGN: {host} -> [{peers}]  duration={duration}s gap={min_gap}-{max_gap}s")
    h.cmd(
        f"timeout {duration + 10} python3 /home/vboxuser/benign_traffic.py "
        f"--peers {peers} --duration {duration} --min-gap {min_gap} --max-gap {max_gap} "
        f"> /tmp/benign_round_{round_num}.log 2>&1"
    )
    print(f"[Round {round_num}] Benign traffic finished.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=20, help="Total number of traffic rounds to run")
    ap.add_argument("--attack-ratio", type=float, default=0.45,
                     help="Fraction of rounds that are attack rounds (rest are benign)")
    ap.add_argument("--controller-ip", default="127.0.0.1")
    ap.add_argument("--controller-port", type=int, default=6633)
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args()

    if args.seed is not None:
        random.seed(args.seed)

    setLogLevel("info")

    net = Mininet(
        topo=FloRaTopo(),
        controller=None,
        switch=OVSKernelSwitch,
    )
    net.addController(
        "c0", controller=RemoteController,
        ip=args.controller_ip, port=args.controller_port,
    )

    print("[generate_dataset] Starting network...")
    net.start()
    time.sleep(5)  # allow switches to complete controller handshake before pingAll

    print("[generate_dataset] Verifying connectivity (pingAll)...")
    loss = net.pingAll()
    if loss > 0:
        print(f"[generate_dataset] WARNING: {loss}% packet loss on startup pingAll. "
              "Continuing anyway, but check your controller if this seems high.")

    round_plan = []
    for i in range(args.rounds):
        round_plan.append("attack" if random.random() < args.attack_ratio else "benign")
    random.shuffle(round_plan)

    print(f"[generate_dataset] Running {args.rounds} rounds: "
          f"{round_plan.count('attack')} attack, {round_plan.count('benign')} benign.")

    start_time = time.time()
    for i, kind in enumerate(round_plan, start=1):
        print(f"\n=== Round {i}/{args.rounds} ({kind}) ===")
        if kind == "attack":
            run_attack_round(net, i)
        else:
            run_benign_round(net, i)

    elapsed = time.time() - start_time
    print(f"\n[generate_dataset] All {args.rounds} rounds complete in {elapsed/60:.1f} minutes.")

    dataset_path = os.path.expanduser("~/flora_dataset.csv")
    if os.path.exists(dataset_path):
        with open(dataset_path) as f:
            n_lines = sum(1 for _ in f)
        print(f"[generate_dataset] ~/flora_dataset.csv now has {n_lines - 1} data rows.")

    print("[generate_dataset] Stopping network...")
    net.stop()
    print("[generate_dataset] Done.")


if __name__ == "__main__":
    main()
