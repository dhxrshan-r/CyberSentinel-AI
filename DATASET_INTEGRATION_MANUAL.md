# CyberSentinel AI — Dataset Integration Manual

## 1. Installation Instructions (Windows)
1. Use Python 3.10+ (verified on Python 3.10.11 on Windows without a dedicated GPU).
2. Open PowerShell or Command Prompt inside `CyberSentinel_AI/`.
3. Install dependencies:
   ```bat
   python -m pip install -r requirements.txt
   ```
4. Optionally copy `.env.example` to `.env` and configure:
   ```env
   LLM_PROVIDER=gemini
   LLM_MODEL=gemini-2.5-flash
   GEMINI_API_KEY=
   NVD_API_KEY=
   EMBEDDING_MODEL=sentence-transformers/all-MiniLM-L6-v2
   CHROMA_PERSIST_DIRECTORY=./vector_db/chromadb
   DATASET_PROFILE=sample
   ```
   When `GEMINI_API_KEY` is omitted, CyberSentinel AI runs in `deterministic_fallback` mode and explicitly labels execution traces accordingly.

## 2. Windows Execution Commands
Run each command from `CyberSentinel_AI/`:
```bat
python scripts/download_datasets.py --profile sample
python scripts/download_datasets.py --profile full
python scripts/preprocess_datasets.py --profile sample
python -m ml.train_model --profile sample
python scripts/build_knowledge_base.py
python scripts/sync_knowledge.py
python scripts/verify_integration.py
python -m unittest discover -s tests -v
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```
Note: `download_datasets.py --profile full` checks disk space (`>= 15 GB`) and prompts for `--yes` before downloading multi-gigabyte archives (e.g., 6,567.6 MB for full CSE-CIC-IDS2018 processed CSVs).

## 3. Dataset Download Links, Storage Requirements & Acquisition Status

| Dataset / Source | Official Source URL | Profile (`sample`) Status | Size & Records | Notes / Blockers |
|---|---|---|---|---|
| **CSE-CIC-IDS2018** | https://www.unb.ca/cic/datasets/ids-2018.html (AWS S3 `cse-cic-ids2018`) | `downloaded` | 17.16 MB (57,275 raw rows across 3 attack-day slices) | Public S3 `Processed Traffic Data for ML Algorithms/`; full mode requires ~6.57 GB + `--yes`. |
| **LogHub** | https://github.com/logpai/loghub | `downloaded` | 2.83 MB (10,000 structured rows across Linux, OpenSSH, Apache, Windows, HDFS) | Uses official `*_2k.log`, `*_2k.log_structured.csv`, `*_2k.log_templates.csv`. |
| **CICIDS2017** | https://www.unb.ca/cic/datasets/ids-2017.html | `blocked` | 0 MB | Official download portal (`http://cicresearch.ca/CICDataset/CIC-IDS-2017/`) gates downloads behind a manual registration form (`regForm`). Automated bypass is disabled. Place manually downloaded CSVs into `data/raw/cicids2017/` to auto-detect. |
| **UNSW-NB15** | https://research.unsw.edu.au/projects/unsw-nb15-dataset | `blocked` | 0 MB | Official UNSW page returned HTTP 503 Service Unavailable; UNB CIC-UNSW mirror requires manual registration form. Place manually downloaded CSVs into `data/raw/unsw_nb15/` to auto-detect. |
| **MITRE ATT&CK Enterprise** | https://attack.mitre.org/ / https://github.com/mitre-attack/attack-stix-data | `downloaded` | 52.72 MB (26,699 STIX objects, v20.1) | Indexed into `mitre_attack` (750 techniques + mitigations). |
| **NVD CVE 2.0** | https://nvd.nist.gov/developers/vulnerabilities | `downloaded` | 2.99 MB (303 CVEs incl. `CVE-2021-44228`) | Rate-limited API 2.0 with incremental `lastModStartDate` sync; supports optional `NVD_API_KEY`. |
| **CISA KEV** | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | `downloaded` | 1.89 MB (1,850 exploited CVEs, catalog `2026.12.16`) | Official JSON feed discovered from CISA page. |
| **OWASP Top 10** | https://owasp.org/www-project-top-ten/ | `downloaded` | 0.13 MB (17 Markdown docs, 2021) | Chunked into `security_policies`. |
| **NIST CSF 2.0** | https://www.nist.gov/cyberframework | `downloaded` | 0.06 MB (566 text sections) | Chunked into `security_policies`. |
| **Sigma Rules** | https://github.com/SigmaHQ/sigma | `downloaded` | 0.22 MB (200 YAML rules in `sample`) | Prioritizes Linux, network, web, and Windows security rules. |

## 4. Directory Structure
- `config/`: `datasets.yaml`, `agent_config.yaml`
- `data/raw/`: Raw downloaded datasets (`cicids2017/`, `cicids2018/`, `unsw_nb15/`, `loghub/`)
- `data/processed/`: Cleaned Parquet/CSV outputs (`network_traffic/`, `system_logs/`, `training/`, `preprocessing_summary.json`)
- `data/knowledge/`: Downloaded threat intelligence (`mitre_attack/`, `nvd_cve/`, `cisa_kev/`, `owasp/`, `nist/`, `sigma/`)
- `data/metadata/`: `dataset_manifest.json`, `vector_db_status.json`
- `models/`: Trained classifier, Isolation Forest, LabelEncoder, preprocessor, feature schema, and `training_metrics.json`
- `vector_db/chromadb/`: Persistent ChromaDB collections
- `rag/`: `document_loader.py`, `preprocessing.py`, `embeddings.py`, `vector_store.py`, `retriever.py`
- `ml/`: `preprocessing.py`, `train_model.py`, `evaluate_model.py`, `predict.py`
- `tools/`: `dataset_tools.py`, `knowledge_tools.py`, `detection_tools.py`, `investigation_tools.py`
- `agents/`: `llm_provider.py`, `orchestrator.py`, `log_analysis_agent.py`, `threat_detection_agent.py`, `investigation_agent.py`, `risk_assessment_agent.py`, `knowledge_retrieval_agent.py`, `response_agent.py`, `reporting_agent.py`
- `scripts/`: `download_datasets.py`, `preprocess_datasets.py`, `build_knowledge_base.py`, `sync_knowledge.py`, `verify_integration.py`

## 5. Preprocessing & Model Training
- **Network Traffic (`cicids2018`)**: 57,275 raw rows -> 40,277 cleaned rows (16,998 duplicates/invalid rows removed), 81 standardized features across 5 classes (`Benign`: 26,189, `DoS`: 7,026, `Botnet`: 3,235, `SSH-BruteForce`: 2,471, `FTP-BruteForce`: 1,356). Stratified 70/15/15 split (`train`/`val`/`test`), with `SimpleImputer(median)` + `StandardScaler` + `OneHotEncoder` fitted strictly on training data.
- **System Logs (`loghub`)**: 10,000 raw rows -> 7,535 deduplicated rows across Apache, HDFS, Linux, OpenSSH, and Windows (14 features). Kept separate from network-flow schemas.
- **Model Performance (`cicids2018` held-out test set, 6,042 samples)**:
  - **XGBoost (selected best)**: Accuracy `0.9755`, Weighted Precision `0.9733`, Weighted Recall `0.9755`, Weighted F1 `0.9731`, Macro F1 `0.8982`, FPR `0.0000`, Latency `0.0044 ms/sample`.
  - **Random Forest**: Accuracy `0.9565`, Weighted F1 `0.9617`, FPR `0.0003`, Latency `0.0130 ms/sample`.
  - **Logistic Regression (baseline)**: Accuracy `0.9005`, Weighted F1 `0.9112`, FPR `0.0509`, Latency `0.0004 ms/sample`.
  - **Isolation Forest (anomaly detection)**: Accuracy `0.6230`, Precision `0.4685`, Recall `0.5802`, F1 `0.5184`, FPR `0.3540`, Latency `0.0167 ms/sample`.

## 6. ChromaDB Initialization & Collections
`python scripts/build_knowledge_base.py` embeds records using CPU-local `sentence-transformers/all-MiniLM-L6-v2` (700-token chunks, 100-token overlap for OWASP/NIST; record-level documents for JSON/YAML; `top_k=5`, cosine space, content-hash duplicate prevention):
- `mitre_attack`: 750 documents
- `vulnerability_intelligence`: 303 documents
- `cisa_kev`: 1,850 documents
- `security_policies`: 105 documents
- `detection_rules`: 200 documents
- `historical_incidents`: 2 documents
- **Total**: 3,210 indexed documents.

## 7. Agent Knowledge Source Mapping
| Agent | Module | Assigned Knowledge Sources & Tools |
|---|---|---|
| Orchestrator | `agents/orchestrator.py` | LangGraph `StateGraph`, investigation state, evidence sufficiency loop |
| Log Analysis | `agents/log_analysis_agent.py` | LogHub normalized parquet, uploaded logs, `historical_incidents` (`analyze_system_logs`, `search_historical_incidents`) |
| Threat Detection | `agents/threat_detection_agent.py` | CSE-CIC-IDS2018 trained XGBoost + Isolation Forest, `detection_rules` Sigma (`detect_anomaly`, `classify_network_traffic`, `search_security_knowledge`) |
| Investigation | `agents/investigation_agent.py` | `mitre_attack`, `vulnerability_intelligence`, `cisa_kev`, `historical_incidents` (`retrieve_mitre_technique`, `lookup_cve`, `check_cisa_kev`) |
| Risk Assessment | `agents/risk_assessment_agent.py` | NVD CVSS, CISA KEV, NIST/local policies (`calculate_incident_risk`) |
| Knowledge Retrieval | `agents/knowledge_retrieval_agent.py` | All 6 ChromaDB collections (`search_security_knowledge`) |
| Response | `agents/response_agent.py` | MITRE mitigations, OWASP, NIST CSF (`recommend_defensive_response`, human-approval enforced) |
| Reporting | `agents/reporting_agent.py` | Investigation state, citations, audit history (`generate_incident_report`, ReportLab PDF) |

## 8. Dashboard Usage
1. Start server: `python -m uvicorn app:app --host 127.0.0.1 --port 8000` (use `--port 8001` if 8000 is busy).
2. **Incident Triage**: Click `Load demo logs` or import an authorized CSV matching `data/demo.csv`, inspect LangGraph trace + ML detections + cited knowledge, approve/reject simulation-only actions, and download PDF reports.
3. **Knowledge Management**: Inspect live download status, file sizes, record counts, preprocessing status, trained model accuracy, ChromaDB counts, and blockers. Trigger background jobs (`Download`, `Preprocess`, `Train`, `Build KB`, `Sync Threat Intel`), run live RAG queries, and inspect agent/download logs.

## 9. Test Results (Verified Post-Final-Edit)
- `python scripts/verify_integration.py`: **ALL INTEGRATION CHECKS PASSED** (verified manifest, 47,812 processed records, XGBoost inference, 3,210 ChromaDB docs across 6 collections, benchmark RAG queries with citations, CVE-2021-44228 NVD & CISA KEV lookups, MITRE T1110 lookup, and 8-agent LangGraph investigation).
- `python -m unittest discover -s tests -v`: **Ran 9 tests in 27.878s — OK** (`test_app.py`: 2 tests; `test_integration.py`: 7 tests covering prompt-injection sanitization, ZipSlip traversal blocking, RAG chunking/hashing, ML inference tools, RAG citations, risk/response/PDF report tools, and FastAPI/dashboard endpoints).
- Live FastAPI `uvicorn` server probe (on port 8010 because port 8000 was already occupied on the host): `GET /`, `GET /api/knowledge/status`, `POST /api/knowledge/query`, `POST /api/demo`, `GET /api/incidents`, and `GET /api/incidents/{id}/report` (`%PDF` 3,682 bytes) all returned HTTP 200.

## 10. Troubleshooting & Known Limitations
- **Port 8000 busy**: Run `python -m uvicorn app:app --host 127.0.0.1 --port 8001`.
- **CICIDS2017 / UNSW-NB15 blocked**: Both official portals gate or currently reject automated fetches (UNB manual form / UNSW HTTP 503). Manually place official CSVs in `data/raw/cicids2017/` or `data/raw/unsw_nb15/` and re-run preprocessing & training.
- **No `GEMINI_API_KEY` configured / Quota reached**: System runs cleanly in `deterministic_fallback` mode (and automatically fails over via `ProviderCircuitBreaker` when external Gemini API quota limits trigger); set `GEMINI_API_KEY` in `.env` or use local Ollama (`OLLAMA_BASE_URL`) for LLM-assisted synthesis.
- **Offline model loading**: Ensure `sentence-transformers/all-MiniLM-L6-v2` has been cached once online (`HF_HUB_OFFLINE` fallback is built into `rag/embeddings.py`).
- **Scope**: Local defensive simulation only; high-impact containment actions are never executed automatically (`executed=false`).

## 11. Phase 7 Governance, Calibration & Verification Notes
- **Model Registry (`models/registry/registry_manifest.json`)**: Preserves active production model `cicids2018-xgboost-v2.0-202612171641` alongside calibrated candidate evaluations (`ml/calibration.py`, `ml/features.py`, `ml/unknown_threat.py`) exposed at `GET /api/models/registry`, `GET /api/models/calibration`, `POST /api/models/{model_version}/promote`, and `POST /api/models/rollback` (`Administrator`-gated).
- **Phase 7 Verification Commands**:
  ```bat
  .\.venv\Scripts\python.exe scripts/security_audit.py
  .\.venv\Scripts\python.exe scripts/verify_database_integrity.py
  .\.venv\Scripts\python.exe scripts/verify_recovery.py
  .\.venv\Scripts\python.exe scripts/verify_phase7.py
  .\.venv\Scripts\python.exe -m unittest discover -s tests -v
  ```
