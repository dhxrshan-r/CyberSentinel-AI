# CyberSentinel AI — Registered Defensive Tools (`tools/registry.py`)

All `15` tools enforce Pydantic/schema validation, permission scopes, execution timeouts, retries, and `executed=False` simulation-only invariants:

| # | Tool Name | Module | Purpose & Safety Guard |
|---|---|---|---|
| 1 | `analyze_security_logs` | `tools/detection_tools.py` | Normalizes and extracts authentication/system log patterns |
| 2 | `validate_network_features` | `ml/predict.py` | Validates 81-feature CICIDS2018 schema compatibility |
| 3 | `classify_network_traffic` | `tools/detection_tools.py` | Runs XGBoost supervised classifier + metadata |
| 4 | `detect_network_anomaly` | `tools/detection_tools.py` | Executes benign-reference Isolation Forest & OOD scoring |
| 5 | `evaluate_detection_rules` | `tools/detection_tools.py` | Evaluates approved defensive & Sigma-inspired rules |
| 6 | `search_security_knowledge` | `tools/knowledge_tools.py` | Hybrid Vector + BM25 + RRF search across 6 collections |
| 7 | `retrieve_mitre_technique` | `tools/knowledge_tools.py` | Exact MITRE ATT&CK STIX technique lookup |
| 8 | `lookup_cve` | `tools/knowledge_tools.py` | Exact NVD CVE 2.0 lookup |
| 9 | `check_cisa_kev` | `tools/knowledge_tools.py` | Exact CISA Known Exploited Vulnerabilities catalog check |
| 10 | `retrieve_historical_incidents` | `agents/memory.py` | Queries validated historical investigation memory |
| 11 | `calculate_incident_risk` | `tools/investigation_tools.py` | Explainable CVSS/KEV/context risk score computation |
| 12 | `validate_evidence` | `tools/registry.py` | Checks citation coverage, contradictions, and sufficiency |
| 13 | `generate_defensive_recommendations` | `tools/investigation_tools.py` | Produces simulation-only defensive mitigation steps |
| 14 | `request_human_approval` | `agents/approvals.py` | Persists `Pending` approval gate (`executed=False`) |
| 15 | `generate_incident_report` | `tools/investigation_tools.py` | Renders sanitized ReportLab `%PDF` incident report |
