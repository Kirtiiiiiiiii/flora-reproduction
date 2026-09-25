#!/usr/bin/env python3
"""
evaluate_on_new_data.py — loads the existing trained model and evaluates it
on a fresh, independently collected dataset (no retraining), to test
generalization beyond the original collection session.
"""
import argparse
import json
import os

import pandas as pd
from catboost import CatBoostClassifier
from sklearn.metrics import accuracy_score, confusion_matrix

FEATURE_COLUMNS = ["PAF", "CRS_approx", "PSI", "duration_sec", "packet_count", "byte_count"]
LABEL_COLUMN = "label"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="~/flora_catboost_model.cbm")
    ap.add_argument("--data", required=True)
    ap.add_argument("--out-dir", default="results/generalization")
    ap.add_argument("--run-name", default="generalization_test")
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)

    model = CatBoostClassifier()
    model.load_model(os.path.expanduser(args.model))

    df = pd.read_csv(os.path.expanduser(args.data)).dropna(subset=FEATURE_COLUMNS + [LABEL_COLUMN])
    X = df[FEATURE_COLUMNS]
    y_true = df[LABEL_COLUMN]

    y_pred = model.predict(X)
    if hasattr(y_pred, "ravel"):
        y_pred = y_pred.ravel()

    proba_all = model.predict_proba(X)
    attack_idx = list(model.classes_).index("attack")
    y_proba = proba_all[:, attack_idx]

    acc = accuracy_score(y_true, y_pred)
    cm = confusion_matrix(y_true, y_pred, labels=["benign", "attack"])
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    print(f"Evaluated on {len(df)} independently collected flows")
    print(f"Accuracy: {acc*100:.2f}%")
    print(f"FPR: {fpr*100:.2f}%")
    print(f"FNR: {fnr*100:.2f}%")
    print(f"Confusion matrix [benign, attack]:\n{cm}")

    summary = {
        "run_name": args.run_name,
        "n_flows": len(df),
        "pooled_accuracy": float(acc),
        "pooled_fpr": float(fpr),
        "pooled_fnr": float(fnr),
        "fold_accuracies": [float(acc)],
        "all_y_true": y_true.tolist(),
        "all_y_pred": list(y_pred),
        "all_y_proba": y_proba.tolist(),
        "features_used": FEATURE_COLUMNS,
    }
    out_path = os.path.join(args.out_dir, f"{args.run_name}_summary.json")
    with open(out_path, "w") as f:
        json.dump(summary, f, indent=2)
    print(f"\nSaved summary to {out_path}")


if __name__ == "__main__":
    main()
