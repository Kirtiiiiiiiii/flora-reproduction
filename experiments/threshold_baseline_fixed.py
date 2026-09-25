import argparse
import json
import os

import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, confusion_matrix

ap = argparse.ArgumentParser()
ap.add_argument("--out-dir", default="results/stats")
ap.add_argument("--run-name", default="threshold_baseline")
cli_args = ap.parse_args()
os.makedirs(cli_args.out_dir, exist_ok=True)

from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, confusion_matrix

df = pd.read_csv('/home/vboxuser/flora_features.csv')
y_true = (df['label'] == 'attack').astype(int)

# Split BEFORE picking any threshold — this is the fix
X_train, X_test, y_train, y_test = train_test_split(
    df, y_true, test_size=0.3, stratify=y_true, random_state=42
)

results = []
all_predictions = {}
for feature in ['PAF', 'duration_sec', 'byte_count', 'packet_count', 'CRS_approx']:
    best_acc, best_thresh, best_direction = 0, None, None

    # Find the best threshold using ONLY the training split
    for t in X_train[feature].quantile([i / 20 for i in range(1, 20)]):
        pred_below = (X_train[feature] < t).astype(int)
        acc_below = accuracy_score(y_train, pred_below)
        acc_above = accuracy_score(y_train, 1 - pred_below)
        if acc_below > best_acc:
            best_acc, best_thresh, best_direction = acc_below, t, "below"
        if acc_above > best_acc:
            best_acc, best_thresh, best_direction = acc_above, t, "above"

    # Evaluate that fixed threshold ONCE on the held-out test split
    if best_direction == "below":
        test_pred = (X_test[feature] < best_thresh).astype(int)
    else:
        test_pred = (X_test[feature] >= best_thresh).astype(int)

    test_acc = accuracy_score(y_test, test_pred)
    tn, fp, fn, tp = confusion_matrix(y_test, test_pred).ravel()
    fpr = fp / (fp + tn)
    fnr = fn / (fn + tp)

    print(f"{feature}: train-selected threshold={best_thresh:.3f} ({best_direction}) "
          f"| TEST acc={test_acc:.2%} fpr={fpr:.2%} fnr={fnr:.2%}")
    results.append((feature, best_thresh, test_acc, fpr, fnr))
    all_predictions[feature] = {
        "y_true": y_test.tolist(),
        "y_pred": test_pred.tolist(),
        "accuracy": test_acc,
        "fpr": fpr,
        "fnr": fnr,
    }
    print(f"{feature}: train-selected threshold={best_thresh:.3f} ({best_direction}) "
          f"| TEST acc={test_acc:.2%} fpr={fpr:.2%} fnr={fnr:.2%}")
    results.append((feature, best_thresh, test_acc, fpr, fnr))

best = max(results, key=lambda r: r[2])
print(f"\nBest single-threshold feature on held-out test data: {best[0]} "
      f"-> acc={best[2]:.2%}, fpr={best[3]:.2%}, fnr={best[4]:.2%}")

best_feature_name = best[0]
best_preds = all_predictions[best_feature_name]

summary = {
    "run_name": cli_args.run_name,
    "best_feature": best_feature_name,
    "best_threshold": float(best[1]),
    "pooled_accuracy": best_preds["accuracy"],
    "pooled_fpr": best_preds["fpr"],
    "pooled_fnr": best_preds["fnr"],
    "fold_accuracies": [best_preds["accuracy"]],
    "all_y_true": ["attack" if v == 1 else "benign" for v in best_preds["y_true"]],
    "all_y_pred": ["attack" if v == 1 else "benign" for v in best_preds["y_pred"]],
    "all_y_proba": [float(v) for v in best_preds["y_pred"]],
    "features_used": [best_feature_name],
}
summary_path = os.path.join(cli_args.out_dir, f"{cli_args.run_name}_summary.json")
with open(summary_path, "w") as f:
    json.dump(summary, f, indent=2)
print(f"\nSummary saved to {summary_path}")
