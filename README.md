# FloRa Reproduction — Code, Data, and Results

Independent reproduction of FloRa (Mudgal et al., IEEE TNSM 2024), a
machine-learning detector for Low-Rate Overflow (LOFT) attacks on SDN
flow tables, evaluated on a local Mininet/Ryu testbed.

## Structure

- `controller/` — Ryu controller (flora_switch.py), Mininet topology,
  and startup scripts.
- `traffic_gen/` — LOFT attack generator, benign traffic generator, and
  the automation script that drives full data-collection sessions.
- `feature_engineering/` — aggregates raw per-snapshot controller logs
  into one row per flow and computes PAF, CRS_approx, and PSI.
- `experiments/` — model training, ablation study, learning curve,
  threshold baseline, significance testing, confusion matrix / ROC
  plotting, and pcap analysis scripts.
- `data/` — final labeled dataset (3,254 flows), the baseline-era
  dataset used for significance testing, the independently collected
  generalization-test dataset, and the payload-entropy verification log.
- `results/` — all saved model outputs: per-fold predictions and
  probabilities, confusion matrices, ROC/PR curves, ablation results,
  learning curve results, generalization test results, and one packet
  capture (wireshark/capture_gen_test.pcap) used for mechanistic
  verification.

## Environment

Mininet 2.3.0, Ryu 4.34, CatBoost 1.2.10, Ubuntu 22.04.5 LTS.

## Reproducing the main results

```bash
# Train the final 6-feature model (5-fold CV, saves per-fold predictions)
python3 experiments/train_catboost.py --input data/flora_features.csv \
    --balanced --out-dir results/stats --run-name final_model

# Paper-features-only model (PAF, CRS_approx, PSI)
python3 experiments/train_catboost.py --input data/flora_features.csv \
    --features PAF CRS_approx PSI --balanced \
    --out-dir results/stats --run-name paper_features_only

# Held-out single-threshold baseline
python3 experiments/threshold_baseline_fixed.py \
    --out-dir results/stats --run-name threshold_baseline

# Significance test, confusion matrices, ROC/PR curves
python3 experiments/analyze_results.py --results-dir results/stats \
    --baseline-run baseline_model --final-run final_model \
    --extra-runs paper_features_only threshold_baseline

# Learning curve
python3 experiments/learning_curve.py --input data/flora_features.csv \
    --out-dir results/learning_curve

# Evaluate the existing model on the independent generalization dataset
python3 experiments/evaluate_on_new_data.py \
    --data data/flora_features_generalization_test.csv \
    --out-dir results/generalization --run-name generalization_test
```

## Data collection (requires a live Mininet/Ryu environment)

```bash
cd controller/
sudo ./start_flora.sh   # or: nohup ryu-manager flora_switch.py ryu.app.ofctl_rest &
cd ../traffic_gen/
sudo python3 generate_dataset.py --rounds 20 --attack-ratio 0.6 --seed <SEED>
```

## Key results

| Model | Accuracy | Notes |
|---|---|---|
| Baseline (pre-duration-diversity) | 86.52% | Dataset substitution noted in paper (footnote) |
| Final (6 features, duration-diversified) | 91.43% | |
| Paper-features-only (PAF, CRS_approx, PSI) | 89.37% | Headline reproduction figure |
| Held-out threshold baseline (packet_count) | 88.43% | |
| Independent generalization test | 91.42% | No retraining; evaluated on a separate collection session |

Significance test (baseline vs. final): paired t-test, t=4.63, p=0.0098.

## License / usage

Provided for research and reproducibility purposes accompanying the
associated paper.
