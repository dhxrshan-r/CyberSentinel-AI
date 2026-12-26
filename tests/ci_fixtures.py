"""Deterministic fixtures for CI tests that must not depend on generated artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional


def fixture_incident_payload() -> Dict[str, Any]:
    return {
        "kind": "Test fixture",
        "severity": "Low",
        "score": 0,
        "confidence": 1.0,
        "execution_mode": "deterministic_fallback",
        "incident_summary": "Deterministic CI fixture",
        "proposed_actions": [],
        "source_citations": [
            {
                "document_id": "ci-fixture",
                "source_url": "https://example.test/ci-fixture",
            }
        ],
        "knowledge": [],
        "events": [],
        "trace": [],
    }


def fixture_investigate(rows: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    suspicious_events = {"login_failed", "malware_alert", "network", "sensitive_access"}
    if any(row.get("event") in suspicious_events for row in rows):
        return fixture_incident_payload()
    return None


def fixture_knowledge_agent_state(state: Dict[str, Any]) -> Dict[str, Any]:
    evidence = [
        {
            "document_id": "ci-fixture-cve",
            "source_url": "https://example.test/cve",
            "document_title": "CI fixture evidence",
            "retrieval_score": 0.9,
            "content": "Deterministic CI fixture evidence.",
        }
    ]
    return {
        "knowledge_evidence": evidence,
        "evidence_sufficient": True,
        "insufficient_knowledge": False,
        "retrieval_attempt": 1,
        "follow_up_query": "",
        "trace": list(state.get("trace", [])) + ["CI fixture evidence retrieved"],
    }


def fixture_vector_db_stats() -> Dict[str, Any]:
    return {
        "status": "healthy",
        "persist_directory": "ci-fixture",
        "total_documents": 3199,
        "collections": {"vulnerability_intelligence": {"count": 3199}},
    }


def fixture_flow_schema() -> Dict[str, Any]:
    return {
        "dataset": "cicids2018",
        "feature_cols": ["dst_port", "protocol", "flow_duration"],
        "numeric_cols": ["dst_port", "flow_duration"],
    }


def fixture_assess_events_layered(
    *,
    flow_records: Optional[List[Dict[str, Any]]] = None,
    system_events: Optional[List[Dict[str, Any]]] = None,
    dataset_key: Optional[str] = None,
) -> Dict[str, Any]:
    if system_events:
        return {
            "overall_outcome": "known_suspicious",
            "escalate_to_agent": True,
            "rule_findings": [{"rule": "ci-fixture"}],
            "predictions": [],
        }
    if flow_records and "random_non_flow_col" in flow_records[0]:
        return {
            "overall_outcome": "unsupported_schema",
            "escalate_to_agent": True,
            "rule_findings": [],
            "predictions": [],
        }
    return {
        "overall_outcome": "anomalous_unknown",
        "escalate_to_agent": True,
        "rule_findings": [],
        "predictions": [{"predicted_family": None}],
    }


def fixture_predict_response(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    unsupported = bool(records and not {"dst_port", "protocol", "flow_duration"} & set(records[0]))
    return {
        "model_dataset": "cicids2018",
        "model_name": "ci-fixture",
        "model_version": "ci-fixture",
        "unsupported_schema": unsupported,
        "schema_validation": {"compatible": not unsupported},
        "record_count": len(records),
        "malicious_count": 0,
        "anomaly_count": 0,
        "inference_latency_ms": 0.0,
        "predictions": [] if unsupported else [{"predicted_label": "Benign", "is_malicious": False}],
    }


def fixture_tool_output(records: List[Dict[str, Any]]) -> Any:
    class _ToolOutput:
        def model_dump(self) -> Dict[str, Any]:
            return fixture_predict_response(records)

    return _ToolOutput()


def fixture_validation_summary() -> Dict[str, Any]:
    return {
        "summary": {
            "valid_datasets": ["cicids2018"],
            "trainable_datasets": ["cicids2018"],
        }
    }


def fixture_knowledge_hit() -> Dict[str, Any]:
    return {
        "document_id": "nvd_cve::CVE-2021-44228",
        "document_title": "CVE-2021-44228",
        "source_name": "NVD",
        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        "cve_id": "CVE-2021-44228",
        "content": "Deterministic CI fixture for CVE-2021-44228.",
        "retrieval_score": 0.95,
        "is_factual_confidence": False,
        "retrieval_latency_ms": 0.0,
    }


def create_model_fixture(root: Path) -> Path:
    models_dir = root / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    (models_dir / "cicids2018").mkdir(parents=True, exist_ok=True)
    (models_dir / "model_metadata.json").write_text(
        json.dumps({"model_version": "ci-fixture", "dataset": "cicids2018", "best_model": "xgboost"}),
        encoding="utf-8",
    )
    (models_dir / "evaluation_metrics.json").write_text(
        json.dumps({"best_test_metrics": {"accuracy": 1.0}, "models": {}}),
        encoding="utf-8",
    )
    (models_dir / "training_metrics.json").write_text(json.dumps({"active_dataset": "cicids2018"}), encoding="utf-8")
    (models_dir / "feature_schema.json").write_text(json.dumps({"dataset": "cicids2018"}), encoding="utf-8")
    (models_dir / "label_mapping.json").write_text(json.dumps({"0": "Benign"}), encoding="utf-8")
    for name in ("threat_classifier.joblib", "anomaly_detector.joblib", "preprocessing_pipeline.joblib"):
        (models_dir / name).write_bytes(b"ci-fixture")
    (models_dir / "cicids2018" / "threat_classifier.joblib").write_bytes(b"ci-fixture")

    reports_dir = root / "reports" / "eda"
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "eda_summary.json").write_text(
        json.dumps({"plots_count": 5, "plots": [f"reports/eda/fixture-{i}.png" for i in range(5)]}),
        encoding="utf-8",
    )
    return models_dir


def save_fixture_investigation(app_module: Any, **kwargs: Any) -> Dict[str, Any]:
    investigation_id = str(kwargs["investigation_id"])
    state = {
        "incident_id": investigation_id,
        "incident_type": "vulnerability_lookup",
        "current_status": "completed",
        "execution_path": ["knowledge_retrieval_agent", "evidence_validation", "reporting_agent"],
        "selected_agents": ["knowledge_retrieval_agent", "evidence_validation", "reporting_agent"],
        "investigation_plan": [],
        "agent_execution_trace": [{"agent": "knowledge_retrieval_agent", "status": "completed"}],
        "evidence_citations": [
            {
                "document_id": "ci-fixture-cve",
                "source_url": "https://example.test/cve",
            }
        ],
        "knowledge_evidence": [
            {
                "document_id": "ci-fixture-cve",
                "source_url": "https://example.test/cve",
            }
        ],
        "evidence_validation": {"is_valid": True},
        "confirmed_findings": ["CI fixture evidence"],
        "suspected_findings": [],
        "unknown_findings": [],
        "incident_kind": "vulnerability_lookup",
        "severity": "Low",
        "risk_score": 0,
        "recommended_actions": [],
    }
    app_module.save_investigation_record(
        investigation_id=investigation_id,
        objective=str(kwargs.get("objective", "")),
        status="completed",
        execution_mode="deterministic_fallback",
        state_dict=state,
        db_path=kwargs.get("db_path"),
    )
    return state


class _FakeCollection:
    def count(self) -> int:
        return 1

    def get(
        self,
        where: Optional[Dict[str, Any]] = None,
        limit: Optional[int] = None,
        include: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        if where and where.get("cve_id") != "CVE-2021-44228":
            return {"ids": [], "documents": [], "metadatas": []}
        return {
            "ids": ["nvd_cve::CVE-2021-44228"],
            "documents": ["Deterministic CI fixture for CVE-2021-44228."],
            "metadatas": [
                {
                    "document_id": "nvd_cve::CVE-2021-44228",
                    "document_title": "CVE-2021-44228",
                    "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                    "cve_id": "CVE-2021-44228",
                }
            ],
        }

    def query(self, **kwargs: Any) -> Dict[str, Any]:
        return {
            "ids": [["nvd_cve::CVE-2021-44228"]],
            "documents": [["Deterministic CI fixture for CVE-2021-44228."]],
            "metadatas": [
                [
                    {
                        "document_id": "nvd_cve::CVE-2021-44228",
                        "document_title": "CVE-2021-44228",
                        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                        "cve_id": "CVE-2021-44228",
                    }
                ]
            ],
            "distances": [[0.1]],
        }


class _FakeChromaClient:
    def get_collection(self, name: str) -> _FakeCollection:
        return _FakeCollection()


class _FakeEmbeddings:
    def embed_query(self, query: str) -> List[float]:
        return [0.1, 0.2]


def fake_chroma_client() -> _FakeChromaClient:
    return _FakeChromaClient()


def fake_embeddings() -> _FakeEmbeddings:
    return _FakeEmbeddings()
