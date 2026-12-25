# CyberSentinel AI — ML Model Card (`cicids2018-xgboost-v2.0-202612171641`)

## Model Details
- **Active Model Version**: `cicids2018-xgboost-v2.0-202612171641`
- **Algorithm**: `XGBoost` supervised multi-class network traffic classifier + `Isolation Forest` anomaly detector (`models/`).
- **Training Provenance**: Processed CSE-CIC-IDS2018 sample (`40,277` cleaned rows across `5` classes: `Benign`, `DoS`, `Botnet`, `SSH-BruteForce`, `FTP-BruteForce`, `81` standardized features; feature-vector deduplication applied prior to 70/15/15 split; transformers fitted strictly on training split).
- **Candidate Experiments (Phase 7.2, Not Auto-Promoted)**: Engineered 16-feature set without `dst_port` (`xgboost` stratified accuracy `0.99956`, Macro F1 `0.79820`, Isotonic ECE `0.0009`; `logistic_regression` Macro F1 `0.89384`). Candidate metrics are kept distinct from active model metrics (`accuracy: 0.99902`, `f1_weighted: 0.99872`, `f1_macro: 0.7992`, `FPR: 0.0`, `FNR: 0.0` on active registry record).

## Critical Unseen-Attack Limitations (Honest Evaluation)
- **Leave-One-Capture-Day-Out (`Friday-16-02-2018` `DoS`)**: Unseen anomaly detection recall is **`0.0130` (1.30%)** at a `5%` validation FPR (`AUC = 0.02599`).
- **LODO `Botnet`**: Recall `0.8531` (measured benign FPR `0.1869`, AUC `0.7894`).
- **LODO `FTP/SSH-BruteForce`**: Recall `0.9887` (measured benign FPR `0.0828`, AUC `0.9608`).
- **Do NOT claim zero-day or universal unseen-attack detection.** Events outside learned signatures must be routed to `anomalous_unknown`, `uncertain_prediction`, or `unsupported_schema` for human analyst investigation.

## Intended & Out-of-Scope Uses
- **Intended**: Authorized network-flow triage, educational SOC demonstration, and human-supervised threat investigation.
- **Out-of-Scope**: Unattended blocking/quarantine, mission-critical production IPS without perimeter telemetry, or inferring attack families on incompatible feature schemas.
