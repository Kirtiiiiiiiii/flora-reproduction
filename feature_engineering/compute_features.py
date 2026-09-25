#!/usr/bin/env python3
import argparse
import math
import os
from collections import Counter

import pandas as pd


def shannon_entropy(values):
    if len(values) == 0:
        return 0.0
    counts = Counter(values)
    total = len(values)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def aggregate_flows(df):
    flow_id_cols = [c for c in ["ipv4_src", "ipv4_dst", "src_port", "dst_port", "dpid"] if c in df.columns]
    if not flow_id_cols:
        raise SystemExit("ERROR: no IP-layer columns found — regenerate data with the IP-aware controller.")

    df = df.copy()
    df["flow_key"] = df[flow_id_cols].astype(str).agg("_".join, axis=1)

    agg_rows = []
    for flow_key, g in df.groupby("flow_key"):
        g = g.sort_values("timestamp")
        gap = g["timestamp"].diff()
        idle_col = g["idle_timeout"].replace(0, 20) if "idle_timeout" in g else 20
        session_break = gap > idle_col
        session_id = session_break.cumsum()

        for sid, sess in g.groupby(session_id):
            g2 = sess
            last = g2.iloc[-1]

            n_snapshots = len(g2)
            max_duration = g2["duration_sec"].max()
            max_packets = g2["packet_count"].max()
            max_bytes = g2["byte_count"].max()
            ever_spoofed = int(g2["possible_spoofed_ip"].fillna(0).max()) if "possible_spoofed_ip" in g2 else 0

            sizes = g2["byte_count"].dropna()
            size_cv = (sizes.std() / sizes.mean()) if len(sizes) > 1 and sizes.mean() > 0 else 0.0

            agg_rows.append({
                "flow_key": f"{flow_key}_{sid}",
                "dpid": last.get("dpid"),
                "ipv4_src": last.get("ipv4_src"),
                "ipv4_dst": last.get("ipv4_dst"),
                "ip_proto": last.get("ip_proto"),
                "src_port": last.get("src_port"),
                "dst_port": last.get("dst_port"),
                "duration_sec": max_duration,
                "packet_count": max_packets,
                "byte_count": max_bytes,
                "n_snapshots": n_snapshots,
                "size_cv": size_cv,
                "possible_spoofed_ip": ever_spoofed,
                "label": last.get("label"),
            })

    return pd.DataFrame(agg_rows)

def compute_paf(df):
    denom = df["duration_sec"].clip(lower=1)
    df["PAF"] = df["packet_count"] / denom
    return df


def compute_crs_approx(df, window_seconds=None):
    crs_values = []
    by_dpid_pairs = {}
    for dpid, g in df.groupby("dpid"):
        pairs = list(zip(g["ipv4_src"].fillna("unknown"), g["ipv4_dst"].fillna("unknown")))
        by_dpid_pairs[dpid] = shannon_entropy(pairs)

    for _, row in df.iterrows():
        pair_entropy = by_dpid_pairs.get(row["dpid"], 0.0)
        crs_values.append(pair_entropy + row["size_cv"])

    df["CRS_approx"] = crs_values
    return df


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="~/flora_dataset.csv")
    ap.add_argument("--output", default="~/flora_features.csv")
    args = ap.parse_args()

    input_path = os.path.expanduser(args.input)
    output_path = os.path.expanduser(args.output)

    raw = pd.read_csv(input_path)
    required = {"ipv4_src", "ipv4_dst", "possible_spoofed_ip"}
    if not required.issubset(raw.columns):
        print(f"ERROR: input CSV is missing required columns {required - set(raw.columns)}.")
        return

    print(f"Loaded {len(raw)} raw snapshot rows.")
    df = aggregate_flows(raw)
    print(f"Aggregated into {len(df)} unique flows.")
    print(f"Snapshots-per-flow: min={df['n_snapshots'].min()} "
          f"median={df['n_snapshots'].median()} max={df['n_snapshots'].max()}")

    df = compute_paf(df)
    df = compute_crs_approx(df)
    df["PSI"] = df["possible_spoofed_ip"]

    feature_cols = [
        "flow_key", "dpid", "ipv4_src", "ipv4_dst", "ip_proto",
        "src_port", "dst_port", "duration_sec", "packet_count", "byte_count",
        "n_snapshots", "PAF", "CRS_approx", "PSI", "label",
    ]
    out_df = df[feature_cols]
    out_df.to_csv(output_path, index=False)

    print(f"\nWrote {len(out_df)} flow-level feature rows to {output_path}")
    print("\nClass balance (now counting FLOWS, not snapshots):")
    print(out_df["label"].value_counts())
    print("\nFeature summary:")
    print(out_df[["PAF", "CRS_approx", "PSI", "n_snapshots"]].describe())


if __name__ == "__main__":
    main()
