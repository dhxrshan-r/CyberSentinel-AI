# CyberSentinel AI — ML Evaluation Summary

Detailed measurements live in [reports/phase7/ml_evaluation.md](../reports/phase7/ml_evaluation.md), [calibration_report.json](../reports/phase7/calibration_report.json), and [unknown_threat_evaluation.json](../reports/phase7/unknown_threat_evaluation.json).

## 1. Active Production Model (`cicids2018-xgboost-v2.0-202612171641`)
- Registry-verified evaluation summary: Accuracy `0.99902`, Weighted F1 `0.99872`, Macro F1 `0.7992`, Held-out Binary FPR `0.0`, FNR `0.0` (single-sample XGBoost inference latency ~`0.0034 ms/sample` excluding feature pipeline).

## 2. Phase 7 Engineered Scale-Invariant Candidate Comparison (`dst_port` Shortcut Removed)
| Candidate | Stratified Acc | Macro F1 | Weighted F1 | Benign FPR | Calibrated ECE | Latency (ms/sample) |
|---|---:|---:|---:|---:|---:|---:|
| `logistic_regression` | `0.99409` | `0.89384` | `0.98725` | `0.00330` | `0.0939` | `0.0573` |
| `random_forest` | `0.99882` | `0.79733` | `0.99756` | `0.00097` | `0.00247` | `0.0734` |
| `extra_trees` | `0.99882` | `0.79721` | `0.99749` | `0.00116` | `0.0019` | `0.0823` |
| `hist_gradient_boosting` | `0.87325` | `0.58255` | `0.81780` | `0.00427` | `0.22921` | `0.0646` |
| `xgboost` (engineered) | `0.99956` | `0.79820` | `0.99823` | `0.00039` | `0.0019` (Sigmoid) / `0.0009` (Isotonic) | `0.0608` |

## 3. Leave-One-Capture-Day-Out (LODO) & Leave-One-Family-Out (LOFO)
- **LODO `Botnet` (`Friday-02-03-2018`)**: Engineered combined detector unseen recall `0.8531` @5% val FPR (`Benign FPR 0.1869`, `AUC 0.7894`).
- **LODO `FTP/SSH-BruteForce` (`Wednesday-14-02-2018`)**: Unseen recall `0.9887` (`Benign FPR 0.0828`, `AUC 0.9608`).
- **LODO `DoS` (`Friday-16-02-2018`)**: **Unseen recall `0.0130` (`1.30%`), `Benign FPR 0.0074`, `AUC 0.02599`** — explicitly proving unseen capture-day DoS remains an unsolved generalization gap under benign-only anomaly scoring.
- **LOFO AUC Range**: `0.79162–0.86172`.
