
#!/usr/bin/env python3
"""
train_catboost.py — Phase 3 of the FloRa reproduction.

Trains a CatBoost classifier on the labeled feature dataset produced by
compute_features.py, evaluates it, and reports accuracy, False Positive
Rate (FPR), and False Negative Rate (FNR) — the same metrics the paper
reports (99.49% accuracy, 0.01% FPR, 1.22% FNR) so you can directly
compare your results against theirs.

Usage:
    python3 train_catboost.py --input ~/flora_features.csv --test-size 0.2
"""
import argparse
import json
import os

import pandas as pd
from sklearn.model_selection import StratifiedKFold
from sklearn.metrics import (
    accuracy_score, confusion_matrix, classification_report
)
import numpy as np

try:
    from catboost import CatBoostClassifier
except ImportError:
    raise SystemExit(
        "CatBoost is not installed. Install it first:\n"
        "    pip3 install catboost"
    )


FEATURE_COLUMNS = ["PAF", "CRS_approx", "PSI", "duration_sec", "packet_count", "byte_count"]
LABEL_COLUMN = "label"


def load_data(path, feature_columns):
    df = pd.read_csv(os.path.expanduser(path))
    missing = set(feature_columns + [LABEL_COLUMN]) - set(df.columns)
    if missing:
        raise SystemExit(
            f"ERROR: input CSV is missing required columns: {missing}\n"
            "Make sure you're pointing at the output of compute_features.py, "
            "not the raw flora_dataset.csv."
        )
    df = df.dropna(subset=feature_columns + [LABEL_COLUMN])
    return df


def report_fpr_fnr(y_true, y_pred, positive_label="attack"):
    """FPR = false positives / actual negatives (benign wrongly called attack)
       FNR = false negatives / actual positives (attack wrongly called benign)"""
    cm = confusion_matrix(y_true, y_pred, labels=["benign", "attack"])
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    return cm, fpr, fnr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="~/flora_features.csv")
    ap.add_argument("--folds", type=int, default=5,
                     help="Number of cross-validation folds (paper effectively tests multiple splits)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--iterations", type=int, default=500)
    ap.add_argument("--balanced", action="store_true",
                     help="Use CatBoost's auto class weighting to counter the 830 attack / 321 benign imbalance")
    ap.add_argument("--out-dir", default="results/stats",
                     help="Directory to save per-fold predictions and summary JSON")
    ap.add_argument("--run-name", default="run",
                     help="Identifier for this run, e.g. final_model or paper_features_only")
    ap.add_argument("--features", nargs="+", default=None,
                     help="Override which feature columns to use, e.g. PAF CRS_approx PSI")
    args = ap.parse_args()

    active_features = args.features if args.features else FEATURE_COLUMNS
    df = load_data(args.input, active_features)

    print(f"Loaded {len(df)} rows. Class balance:")
    print(df[LABEL_COLUMN].value_counts())
    print()

    # NOTE: as of compute_features.py v2, the input is already aggregated to
    # ONE row per unique flow (no repeated polling snapshots), so a plain
    # StratifiedKFold is correct here — no group-based splitting needed,
    # and no risk of the fold-size imbalance seen with per-snapshot data.
    X = df[active_features].reset_index(drop=True)
    y = df[LABEL_COLUMN].reset_index(drop=True)

    print(f"Total flows: {len(X)}")

    skf = StratifiedKFold(n_splits=args.folds, shuffle=True, random_state=args.seed)

    os.makedirs(args.out_dir, exist_ok=True)

    fold_accs, fold_fprs, fold_fnrs = [], [], []
    all_y_true, all_y_pred, all_y_proba = [], [], []
    last_model = None

    for fold_i, (train_idx, test_idx) in enumerate(skf.split(X, y), start=1):
        X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
        y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]

        model = CatBoostClassifier(
            iterations=args.iterations,
            depth=6,
            learning_rate=0.1,
            loss_function="Logloss",
            eval_metric="Accuracy",
            random_seed=args.seed,
            verbose=False,
            auto_class_weights="Balanced" if args.balanced else None,
        )
        model.fit(X_train, y_train, eval_set=(X_test, y_test))

        y_pred = model.predict(X_test)
        if hasattr(y_pred, "ravel"):
            y_pred = y_pred.ravel()

        proba_all = model.predict_proba(X_test)
        attack_idx = list(model.classes_).index("attack")
        y_proba = proba_all[:, attack_idx]

        acc = accuracy_score(y_test, y_pred)
        cm, fpr, fnr = report_fpr_fnr(y_test, y_pred)
        fold_accs.append(acc)
        fold_fprs.append(fpr)
        fold_fnrs.append(fnr)
        all_y_true.extend(y_test.tolist())
        all_y_pred.extend(list(y_pred))
        all_y_proba.extend(y_proba.tolist())
        last_model = model

        fold_record = {
            "fold": fold_i,
            "accuracy": acc,
            "fpr": fpr,
            "fnr": fnr,
            "y_true": y_test.tolist(),
            "y_pred": list(y_pred),
            "y_proba": y_proba.tolist(),
        }
        fold_path = os.path.join(args.out_dir, f"{args.run_name}_fold_{fold_i}.json")
        with open(fold_path, "w") as f:
            json.dump(fold_record, f, indent=2)

        print(f"  Fold {fold_i}: train={len(X_train)} test={len(X_test)} "
              f"(test class balance: {dict(y_test.value_counts())}) "
              f"acc={acc*100:.2f}% fpr={fpr*100:.2f}% fnr={fnr*100:.2f}%")

    print("\n" + "=" * 50)
    print(f"RESULTS ({args.folds}-fold cross-validation, averaged)")
    print("=" * 50)
    print(f"Accuracy : {np.mean(fold_accs) * 100:.2f}% (+/- {np.std(fold_accs) * 100:.2f}%)   (paper reports 99.49%)")
    print(f"FPR      : {np.mean(fold_fprs) * 100:.2f}% (+/- {np.std(fold_fprs) * 100:.2f}%)   (paper reports 0.01%)")
    print(f"FNR      : {np.mean(fold_fnrs) * 100:.2f}% (+/- {np.std(fold_fnrs) * 100:.2f}%)   (paper reports 1.22%)")

    overall_cm, overall_fpr, overall_fnr = report_fpr_fnr(all_y_true, all_y_pred)
    print("\nPooled confusion matrix across all folds (rows=actual, cols=predicted) [benign, attack]:")
    print(overall_cm)
    print("\nPooled classification report across all folds:")
    print(classification_report(all_y_true, all_y_pred))

    print("\nFeature importances (from last fold's model):")
    importances = last_model.get_feature_importance(prettified=True)
    print(importances.to_string(index=False))

    summary = {
        "run_name": args.run_name,
        "folds": args.folds,
        "balanced": args.balanced,
        "fold_accuracies": fold_accs,
        "mean_accuracy": float(np.mean(fold_accs)),
        "std_accuracy": float(np.std(fold_accs)),
        "mean_fpr": float(np.mean(fold_fprs)),
        "mean_fnr": float(np.mean(fold_fnrs)),
        "all_y_true": all_y_true,
        "all_y_pred": all_y_pred,
        "all_y_proba": all_y_proba,
        "features_used": active_features,
    }
    summary_path = os.path.join(args.out_dir, f"{args.run_name}_summary.json")
    with open(summary_path, "w") as f:
        json.dump(summary, f, indent=2)
    print(f"\nSummary + per-fold predictions saved to {args.out_dir}/{args.run_name}_*.json")

    model_path = os.path.expanduser("~/flora_catboost_model.cbm")
    last_model.save_model(model_path)
    print(f"\nFinal model (last fold) saved to {model_path}")


if __name__ == "__main__":
    main()
