#!/usr/bin/env python3
"""
analyze_results.py — significance testing, confusion matrices, and ROC/PR
curves, built from the per-fold JSON summaries saved by train_catboost.py.
"""
import argparse
import json
import os

import numpy as np
from scipy.stats import ttest_rel
from sklearn.metrics import confusion_matrix, roc_curve, precision_recall_curve, auc
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def load_summary(path):
    with open(path) as f:
        return json.load(f)


def run_significance_test(summary_a, summary_b, name_a, name_b):
    accs_a = summary_a["fold_accuracies"]
    accs_b = summary_b["fold_accuracies"]
    t_stat, p_val = ttest_rel(accs_b, accs_a)
    print(f"\n=== Paired t-test: {name_b} vs {name_a} ===")
    print(f"{name_a} fold accuracies: {[f'{a:.4f}' for a in accs_a]}")
    print(f"{name_b} fold accuracies: {[f'{a:.4f}' for a in accs_b]}")
    print(f"t-statistic = {t_stat:.4f}, p-value = {p_val:.4f}")
    if p_val < 0.05:
        print("Result: statistically significant at p<0.05")
    else:
        print("Result: NOT statistically significant at p<0.05")
    return {"t_stat": float(t_stat), "p_value": float(p_val)}

def plot_confusion_matrix(summary, name, out_dir):
    y_true = summary["all_y_true"]
    y_pred = summary["all_y_pred"]
    labels = sorted(set(y_true))
    cm = confusion_matrix(y_true, y_pred, labels=labels)

    fig, ax = plt.subplots(figsize=(5, 4))
    im = ax.imshow(cm, cmap="Blues")
    ax.set_xticks(range(len(labels)))
    ax.set_yticks(range(len(labels)))
    ax.set_xticklabels(labels)
    ax.set_yticklabels(labels)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title(f"Confusion Matrix: {name}")
    for i in range(len(labels)):
        for j in range(len(labels)):
            ax.text(j, i, str(cm[i, j]), ha="center", va="center",
                     color="white" if cm[i, j] > cm.max() / 2 else "black")
    plt.colorbar(im, ax=ax)
    plt.tight_layout()
    out_path = os.path.join(out_dir, f"confusion_matrix_{name}.png")
    plt.savefig(out_path, dpi=300)
    plt.close(fig)
    print(f"Saved confusion matrix to {out_path}")


def plot_roc_pr(summary, name, out_dir, positive_label="attack"):
    y_true_raw = summary["all_y_true"]
    y_proba = summary["all_y_proba"]
    y_true = [1 if v == positive_label else 0 for v in y_true_raw]

    fpr, tpr, _ = roc_curve(y_true, y_proba)
    roc_auc = auc(fpr, tpr)
    prec, rec, _ = precision_recall_curve(y_true, y_proba)

    fig, axes = plt.subplots(1, 2, figsize=(10, 4))
    axes[0].plot(fpr, tpr, label=f"AUC = {roc_auc:.3f}")
    axes[0].plot([0, 1], [0, 1], "--", color="gray")
    axes[0].set_xlabel("False Positive Rate")
    axes[0].set_ylabel("True Positive Rate")
    axes[0].set_title(f"ROC: {name}")
    axes[0].legend()

    axes[1].plot(rec, prec)
    axes[1].set_xlabel("Recall")
    axes[1].set_ylabel("Precision")
    axes[1].set_title(f"PR Curve: {name}")

    plt.tight_layout()
    out_path = os.path.join(out_dir, f"roc_pr_{name}.png")
    plt.savefig(out_path, dpi=300)
    plt.close(fig)
    print(f"Saved ROC/PR curves to {out_path} (AUC={roc_auc:.4f})")
    return {"auc": float(roc_auc)}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", default="results/stats")
    ap.add_argument("--baseline-run", default="baseline_model")
    ap.add_argument("--final-run", default="final_model")
    ap.add_argument("--extra-runs", nargs="*", default=[],
                     help="Additional run names to also plot (e.g. paper_features_only threshold_baseline)")
    args = ap.parse_args()

    baseline_path = os.path.join(args.results_dir, f"{args.baseline_run}_summary.json")
    final_path = os.path.join(args.results_dir, f"{args.final_run}_summary.json")

    baseline_summary = load_summary(baseline_path)
    final_summary = load_summary(final_path)

    sig_result = run_significance_test(baseline_summary, final_summary,
                                        args.baseline_run, args.final_run)

    plot_confusion_matrix(baseline_summary, args.baseline_run, args.results_dir)
    plot_confusion_matrix(final_summary, args.final_run, args.results_dir)

    plot_roc_pr(baseline_summary, args.baseline_run, args.results_dir)
    plot_roc_pr(final_summary, args.final_run, args.results_dir)

    for run_name in args.extra_runs:
        run_path = os.path.join(args.results_dir, f"{run_name}_summary.json")
        if not os.path.exists(run_path):
            print(f"WARNING: {run_path} not found, skipping.")
            continue
        run_summary = load_summary(run_path)
        plot_confusion_matrix(run_summary, run_name, args.results_dir)
        plot_roc_pr(run_summary, run_name, args.results_dir)

    combined = {
        "significance_test": sig_result,
        "baseline_run": args.baseline_run,
        "final_run": args.final_run,
    }
    out_json = os.path.join(args.results_dir, "analysis_summary.json")
    with open(out_json, "w") as f:
        json.dump(combined, f, indent=2)
    print(f"\nAll analysis complete. Combined summary saved to {out_json}")


if __name__ == "__main__":
    main()
