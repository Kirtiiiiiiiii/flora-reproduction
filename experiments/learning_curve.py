#!/usr/bin/env python3
"""
learning_curve.py — trains CatBoost at increasing dataset fractions to see
whether accuracy is still climbing (suggesting more data would help close
the gap with FloRa's ~39,950-flow dataset) or has plateaued.
"""
import argparse
import json
import os

import numpy as np
import pandas as pd
from catboost import CatBoostClassifier
from sklearn.model_selection import StratifiedKFold, train_test_split

FEATURE_COLUMNS = ["PAF", "CRS_approx", "PSI", "duration_sec", "packet_count", "byte_count"]
LABEL_COLUMN = "label"


def run_at_fraction(df, fraction, n_splits=5, random_state=42, balanced=True):
    if fraction < 1.0:
        df_sub, _ = train_test_split(
            df, train_size=fraction, stratify=df[LABEL_COLUMN], random_state=random_state
        )
    else:
        df_sub = df

    X = df_sub[FEATURE_COLUMNS].reset_index(drop=True)
    y = df_sub[LABEL_COLUMN].reset_index(drop=True)

    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
    accs = []
    for train_idx, test_idx in skf.split(X, y):
        X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
        y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]
        model = CatBoostClassifier(
            verbose=False, random_seed=random_state,
            auto_class_weights="Balanced" if balanced else None,
        )
        model.fit(X_train, y_train)
        preds = model.predict(X_test)
        if hasattr(preds, "ravel"):
            preds = preds.ravel()
        acc = (preds == y_test.values).mean()
        accs.append(float(acc))

    return {
        "fraction": fraction,
        "n_flows": len(df_sub),
        "fold_accuracies": accs,
        "mean_accuracy": float(np.mean(accs)),
        "std_accuracy": float(np.std(accs)),
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="~/flora_features.csv")
    ap.add_argument("--out-dir", default="results/learning_curve")
    ap.add_argument("--fractions", nargs="+", type=float, default=[0.2, 0.4, 0.6, 0.8, 1.0])
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    df = pd.read_csv(os.path.expanduser(args.input)).dropna(subset=FEATURE_COLUMNS + [LABEL_COLUMN])

    results = []
    for frac in args.fractions:
        print(f"Running fraction={frac} ...")
        r = run_at_fraction(df, frac, random_state=args.seed)
        print(f"  n_flows={r['n_flows']}  mean_accuracy={r['mean_accuracy']:.4f} "
              f"(+/- {r['std_accuracy']:.4f})")
        results.append(r)

    out_path = os.path.join(args.out_dir, "learning_curve_results.json")
    with open(out_path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\nSaved results to {out_path}")

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        ns = [r["n_flows"] for r in results]
        means = [r["mean_accuracy"] for r in results]
        stds = [r["std_accuracy"] for r in results]

        fig, ax = plt.subplots(figsize=(6, 4))
        ax.errorbar(ns, means, yerr=stds, marker="o", capsize=4)
        ax.set_xlabel("Training flows used")
        ax.set_ylabel("Mean CV accuracy")
        ax.set_title("Learning Curve")
        plt.tight_layout()
        plot_path = os.path.join(args.out_dir, "learning_curve.png")
        plt.savefig(plot_path, dpi=300)
        print(f"Saved plot to {plot_path}")
    except ImportError:
        print("matplotlib not available, skipping plot.")


if __name__ == "__main__":
    main()
