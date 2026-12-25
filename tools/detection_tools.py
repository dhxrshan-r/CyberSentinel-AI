"""Typed, validated log analysis, traffic classification, and anomaly detection tools."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd
from pydantic import BaseModel, Field

from ml.predict import detect_anomaly_from_events, predict_network_traffic
from rag.retriever import query_knowledge
from tools.knowledge_tools import run_validated_tool, sanitize_untrusted_text

ROOT = Path(__file__).resolve().parent.parent
LOGHUB_PARQUET = ROOT / "data" / "processed" / "system_logs" / "loghub_normalized.parquet"


class AnalyzeLogsInput(BaseModel):
    events: List[Dict[str, Any]] = Field(default_factory=list)
    raw_log_lines: List[str] = Field(default_factory=list)


class AnalyzeLogsOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    event_count: int = 0
    failed_logins: int = 0
    successful_logins: int = 0
    sensitive_access_count: int = 0
    malware_alerts: int = 0
    total_bytes: int = 0
    patterns: List[str] = Field(default_factory=list)
    loghub_references: List[Dict[str, Any]] = Field(default_factory=list)


class ClassifyTrafficInput(BaseModel):
    flow_records: List[Dict[str, Any]] = Field(..., min_length=1, max_length=500)
    dataset_key: Optional[str] = None


class ClassifyTrafficOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    model_dataset: Optional[str] = None
    model_name: str = ""
    model_version: str = ""
    unsupported_schema: bool = False
    schema_validation: Dict[str, Any] = Field(default_factory=dict)
    record_count: int = 0
    malicious_count: int = 0
    anomaly_count: int = 0
    inference_latency_ms: float = 0.0
    predictions: List[Dict[str, Any]] = Field(default_factory=list)
    sigma_matches: List[Dict[str, Any]] = Field(default_factory=list)


class DetectAnomalyInput(BaseModel):
    events: List[Dict[str, Any]] = Field(..., min_length=1)


class DetectAnomalyOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    model_dataset: Optional[str] = None
    model_name: str = ""
    model_version: str = ""
    unsupported_schema: bool = False
    anomaly_detected: bool = False
    anomaly_score: Optional[float] = None
    confidence: Optional[float] = None
    predicted_traffic_class: str = ""
    note: str = ""


def analyze_system_logs(
    events: Optional[List[Dict[str, Any]]] = None,
    raw_log_lines: Optional[List[str]] = None,
) -> AnalyzeLogsOutput:
    def _impl(inp: AnalyzeLogsInput) -> Dict[str, Any]:
        ev_list = inp.events or []
        failed = sum(1 for r in ev_list if r.get("event") == "login_failed")
        success = sum(1 for r in ev_list if r.get("event") == "login_success")
        sensitive = sum(1 for r in ev_list if r.get("event") == "sensitive_access")
        malware = sum(1 for r in ev_list if r.get("event") == "malware_alert")
        total_bytes = sum(int(r.get("bytes", 0) or 0) for r in ev_list)

        patterns: List[str] = []
        for line in inp.raw_log_lines:
            safe_line = sanitize_untrusted_text(line, max_len=400).lower()
            if "failed password" in safe_line or "authentication failure" in safe_line or "invalid user" in safe_line:
                failed += 1
            if "accepted password" in safe_line or "session opened" in safe_line:
                success += 1
            if "malware" in safe_line or "trojan" in safe_line or "ransom" in safe_line:
                malware += 1

        if malware > 0:
            patterns.append(f"malware_alert_detected ({malware})")
        if failed >= 3 and success > 0:
            patterns.append(f"brute_force_followed_by_success ({failed} failed, {success} success)")
        elif failed >= 5:
            patterns.append(f"repeated_failed_logins ({failed})")
        if sensitive > 0:
            patterns.append(f"sensitive_resource_access ({sensitive})")
        if total_bytes > 1_000_000:
            patterns.append(f"high_network_volume ({total_bytes} bytes)")

        loghub_refs: List[Dict[str, Any]] = []
        if LOGHUB_PARQUET.exists():
            try:
                lh = pd.read_parquet(LOGHUB_PARQUET)
                cat_target = "auth_failure" if failed > 0 else ("system_warning_or_error" if malware > 0 else "normal_operational")
                sub = lh[lh["log_category"] == cat_target].head(3)
                for _, row in sub.iterrows():
                    loghub_refs.append(
                        {
                            "source_system": str(row.get("source_system", "")),
                            "event_id": str(row.get("event_id", "")),
                            "event_template": sanitize_untrusted_text(str(row.get("event_template", "")), 200),
                            "log_category": str(row.get("log_category", "")),
                        }
                    )
            except Exception:
                pass

        return {
            "ok": True,
            "event_count": len(ev_list) + len(inp.raw_log_lines),
            "failed_logins": failed,
            "successful_logins": success,
            "sensitive_access_count": sensitive,
            "malware_alerts": malware,
            "total_bytes": total_bytes,
            "patterns": patterns,
            "loghub_references": loghub_refs,
        }

    return run_validated_tool(
        "analyze_system_logs",
        AnalyzeLogsInput,
        AnalyzeLogsOutput,
        {"events": events or [], "raw_log_lines": raw_log_lines or []},
        _impl,
    )


def classify_network_traffic(flow_records: List[Dict[str, Any]], dataset_key: Optional[str] = None) -> ClassifyTrafficOutput:
    def _impl(inp: ClassifyTrafficInput) -> Dict[str, Any]:
        res = predict_network_traffic(inp.flow_records, dataset_key=inp.dataset_key)
        if res.get("unsupported_schema"):
            return {
                "ok": False,
                "error": res.get("error", "Unsupported input schema"),
                "model_dataset": res.get("model_dataset"),
                "model_name": res.get("model_name", ""),
                "model_version": res.get("model_version", ""),
                "unsupported_schema": True,
                "schema_validation": res.get("schema_validation", {}),
                "record_count": res.get("record_count", len(inp.flow_records)),
                "malicious_count": 0,
                "anomaly_count": 0,
                "inference_latency_ms": 0.0,
                "predictions": [],
                "sigma_matches": [],
            }

        labels = sorted({p["predicted_label"] for p in res["predictions"] if p["is_malicious"]})
        sigma_matches: List[Dict[str, Any]] = []
        if labels:
            hits = query_knowledge(
                query="network detection " + " ".join(labels),
                collections=["detection_rules"],
                top_k=3,
                similarity_threshold=0.20,
            )
            sigma_matches = [
                {
                    "document_id": h.get("document_id", ""),
                    "source_url": h.get("source_url", ""),
                    "similarity": h.get("similarity", 0.0),
                    "excerpt": sanitize_untrusted_text(h.get("content", ""), 300),
                }
                for h in hits
            ]
        return {
            "ok": True,
            "model_dataset": res["model_dataset"],
            "model_name": res["model_name"],
            "model_version": res.get("model_version", ""),
            "unsupported_schema": False,
            "schema_validation": res.get("schema_validation", {}),
            "record_count": res["record_count"],
            "malicious_count": res["malicious_count"],
            "anomaly_count": res["anomaly_count"],
            "inference_latency_ms": res["inference_latency_ms"],
            "predictions": res["predictions"],
            "sigma_matches": sigma_matches,
        }

    return run_validated_tool(
        "classify_network_traffic",
        ClassifyTrafficInput,
        ClassifyTrafficOutput,
        {"flow_records": flow_records, "dataset_key": dataset_key},
        _impl,
    )


def detect_anomaly(events: List[Dict[str, Any]]) -> DetectAnomalyOutput:
    def _impl(inp: DetectAnomalyInput) -> Dict[str, Any]:
        res = detect_anomaly_from_events(inp.events)
        return {
            "ok": True,
            "model_dataset": res.get("model_dataset"),
            "model_name": str(res.get("model_name", "")),
            "model_version": str(res.get("model_version", "")),
            "unsupported_schema": bool(res.get("unsupported_schema", False)),
            "anomaly_detected": bool(res.get("anomaly_detected", False)),
            "anomaly_score": res.get("anomaly_score"),
            "confidence": res.get("confidence"),
            "predicted_traffic_class": str(res.get("predicted_traffic_class", "")),
            "note": str(res.get("note", res.get("summary", ""))),
        }

    return run_validated_tool(
        "detect_anomaly",
        DetectAnomalyInput,
        DetectAnomalyOutput,
        {"events": events},
        _impl,
    )
