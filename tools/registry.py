"""Centralized, typed, permission-checked Tool Registry for CyberSentinel AI agents."""

from __future__ import annotations

import hashlib
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Type

from pydantic import BaseModel, Field

from ml.predict import get_active_dataset_key, load_model_bundle, validate_input_schema
from tools.detection_tools import (
    AnalyzeLogsInput,
    AnalyzeLogsOutput,
    ClassifyTrafficInput,
    ClassifyTrafficOutput,
    DetectAnomalyInput,
    DetectAnomalyOutput,
    analyze_system_logs,
    classify_network_traffic,
    detect_anomaly,
)
from tools.investigation_tools import (
    CalculateRiskInput,
    CalculateRiskOutput,
    GenerateReportInput,
    GenerateReportOutput,
    RecommendResponseInput,
    RecommendResponseOutput,
    calculate_incident_risk,
    generate_incident_report,
    recommend_defensive_response,
)
from tools.knowledge_tools import (
    CisaKevInput,
    CisaKevOutput,
    CveLookupInput,
    CveLookupOutput,
    HistoricalIncidentsInput,
    HistoricalIncidentsOutput,
    MitreLookupInput,
    MitreLookupOutput,
    SearchKnowledgeInput,
    SearchKnowledgeOutput,
    check_cisa_kev,
    log_tool_execution,
    lookup_cve,
    retrieve_mitre_technique,
    run_validated_tool,
    search_historical_incidents,
    search_security_knowledge,
)
from tools.validation_tools import ValidateEvidenceInput, ValidateEvidenceOutput, validate_evidence

ROOT = Path(__file__).resolve().parent.parent


# ---------- Additional Typed Tools Required by Registry ----------

class ValidateNetworkFeaturesInput(BaseModel):
    flow_records: List[Dict[str, Any]] = Field(..., min_length=1, max_length=500)
    dataset_key: Optional[str] = None


class ValidateNetworkFeaturesOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    compatible: bool = False
    dataset_key: Optional[str] = None
    matched_count: int = 0
    expected_count: int = 0
    matched_features: List[str] = Field(default_factory=list)
    unknown_features: List[str] = Field(default_factory=list)


def validate_network_features(flow_records: List[Dict[str, Any]], dataset_key: Optional[str] = None) -> ValidateNetworkFeaturesOutput:
    def _impl(inp: ValidateNetworkFeaturesInput) -> Dict[str, Any]:
        key = inp.dataset_key or get_active_dataset_key()
        if not key:
            return {"ok": False, "error": "No trained model schema available.", "compatible": False}
        bundle = load_model_bundle(key)
        chk = validate_input_schema(inp.flow_records, bundle["schema"])
        return {"ok": True, "dataset_key": key, **chk}

    return run_validated_tool(
        "validate_network_features",
        ValidateNetworkFeaturesInput,
        ValidateNetworkFeaturesOutput,
        {"flow_records": flow_records, "dataset_key": dataset_key},
        _impl,
    )


class EvaluateRulesInput(BaseModel):
    events: List[Dict[str, Any]] = Field(default_factory=list)
    failed_logins: int = 0
    successful_logins: int = 0
    sensitive_access_count: int = 0
    malware_alerts: int = 0
    total_bytes: int = 0


class EvaluateRulesOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    triggered_kind: Optional[str] = None
    rule_based_findings: List[Dict[str, Any]] = Field(default_factory=list)


def evaluate_detection_rules(
    events: Optional[List[Dict[str, Any]]] = None,
    failed_logins: int = 0,
    successful_logins: int = 0,
    sensitive_access_count: int = 0,
    malware_alerts: int = 0,
    total_bytes: int = 0,
) -> EvaluateRulesOutput:
    def _impl(inp: EvaluateRulesInput) -> Dict[str, Any]:
        findings: List[Dict[str, Any]] = []
        kind = None
        if inp.malware_alerts > 0:
            kind = "Malware alert"
            findings.append({"rule": "malware_alert_trigger", "matched": True, "evidence": f"{inp.malware_alerts} malware_alert event(s)"})
        elif inp.failed_logins >= 3 and inp.successful_logins > 0:
            kind = "Suspicious authentication"
            findings.append({
                "rule": "failed_logins_then_success",
                "matched": True,
                "evidence": f"{inp.failed_logins} login_failed followed by {inp.successful_logins} login_success (sensitive={inp.sensitive_access_count})",
            })
        elif inp.failed_logins >= 5:
            kind = "Repeated login failures"
            findings.append({"rule": "repeated_login_failures", "matched": True, "evidence": f"{inp.failed_logins} login_failed events"})
        elif inp.total_bytes > 1_000_000:
            kind = "Unusual network volume"
            findings.append({"rule": "high_network_volume_bytes", "matched": True, "evidence": f"{inp.total_bytes} bytes transferred"})
        return {"ok": True, "triggered_kind": kind, "rule_based_findings": findings}

    return run_validated_tool(
        "evaluate_detection_rules",
        EvaluateRulesInput,
        EvaluateRulesOutput,
        {
            "events": events or [],
            "failed_logins": failed_logins,
            "successful_logins": successful_logins,
            "sensitive_access_count": sensitive_access_count,
            "malware_alerts": malware_alerts,
            "total_bytes": total_bytes,
        },
        _impl,
    )


class RequestApprovalInput(BaseModel):
    investigation_id: str
    incident_id: str = ""
    actions: List[Dict[str, Any]] = Field(default_factory=list)
    db_path: Optional[str] = None


class RequestApprovalOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    requires_human_approval: bool = False
    approval_ids: List[str] = Field(default_factory=list)
    status: str = "NotRequired"


def request_human_approval(
    investigation_id: str,
    incident_id: str = "",
    actions: Optional[List[Dict[str, Any]]] = None,
    db_path: Optional[str] = None,
) -> RequestApprovalOutput:
    def _impl(inp: RequestApprovalInput) -> Dict[str, Any]:
        from agents.approvals import create_approval_requests

        high_impact = [a for a in inp.actions if a.get("requires_human_approval")]
        if not high_impact:
            return {"ok": True, "requires_human_approval": False, "approval_ids": [], "status": "NotRequired"}
        ids = create_approval_requests(
            investigation_id=inp.investigation_id,
            incident_id=inp.incident_id or inp.investigation_id,
            actions=high_impact,
            db_path=Path(inp.db_path) if inp.db_path else None,
        )
        return {"ok": True, "requires_human_approval": True, "approval_ids": ids, "status": "Pending"}

    return run_validated_tool(
        "request_human_approval",
        RequestApprovalInput,
        RequestApprovalOutput,
        {"investigation_id": investigation_id, "incident_id": incident_id, "actions": actions or [], "db_path": db_path},
        _impl,
    )


# ---------- Registry Core ----------

class ToolDefinition(BaseModel):
    name: str
    description: str
    input_schema: Type[BaseModel]
    output_schema: Type[BaseModel]
    required_permissions: List[str]
    timeout_seconds: int = 30
    max_retries: int = 2
    idempotent: bool = True
    fn: Callable[..., BaseModel]


class ToolRegistry:
    """Authorized defensive tool registry enforcing schemas, permissions, retries, timeouts, and auditing."""

    def __init__(self) -> None:
        self._tools: Dict[str, ToolDefinition] = {}
        self._idempotency_cache: Dict[str, Dict[str, Any]] = {}

    def register(self, tool_def: ToolDefinition) -> None:
        self._tools[tool_def.name] = tool_def

    def list_tools(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": t.name,
                "description": t.description,
                "required_permissions": t.required_permissions,
                "timeout_seconds": t.timeout_seconds,
                "max_retries": t.max_retries,
                "idempotent": t.idempotent,
                "input_fields": list(t.input_schema.model_fields.keys()),
                "output_fields": list(t.output_schema.model_fields.keys()),
            }
            for t in self._tools.values()
        ]

    def has_tool(self, name: str) -> bool:
        return name in self._tools

    def invoke(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        granted_permissions: Optional[set[str]] = None,
        investigation_id: str = "",
        agent_name: str = "",
        use_idempotency_cache: bool = True,
    ) -> Dict[str, Any]:
        """Execute an authorized registered tool with retry, timeout, permission check, and audit output."""
        if tool_name not in self._tools:
            raise PermissionError(f"Tool '{tool_name}' is not in the authorized defensive tool registry.")

        tdef = self._tools[tool_name]
        if granted_permissions is not None and not set(tdef.required_permissions).issubset(granted_permissions):
            raise PermissionError(
                f"Agent '{agent_name}' lacks permissions {tdef.required_permissions} for tool '{tool_name}'."
            )

        max_retries = int(os.getenv("MAX_TOOL_RETRIES", str(tdef.max_retries)))
        args_key = hashlib.sha256(json.dumps([tool_name, arguments], sort_keys=True, default=str).encode()).hexdigest()
        if tdef.idempotent and use_idempotency_cache and investigation_id:
            cache_k = f"{investigation_id}::{args_key}"
            if cache_k in self._idempotency_cache:
                cached = dict(self._idempotency_cache[cache_k])
                cached["audit"]["cached_idempotent"] = True
                return cached

        t0 = time.perf_counter()
        started_at = datetime.now(timezone.utc).isoformat()
        last_err: Optional[str] = None
        retries_used = 0
        output_dict: Dict[str, Any] = {}

        validated_in = tdef.input_schema(**arguments)
        for attempt in range(max_retries + 1):
            try:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    fut = pool.submit(tdef.fn, **validated_in.model_dump())
                    res_obj = fut.result(timeout=tdef.timeout_seconds)
                output_dict = res_obj.model_dump() if isinstance(res_obj, BaseModel) else dict(res_obj)
                if output_dict.get("ok", True) or attempt >= max_retries:
                    break
                last_err = output_dict.get("error")
                retries_used += 1
            except FuturesTimeout:
                last_err = f"Timeout after {tdef.timeout_seconds}s"
                retries_used += 1
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
                retries_used += 1
            if attempt < max_retries:
                time.sleep(0.15 * (attempt + 1))

        if not output_dict:
            output_dict = tdef.output_schema(ok=False, error=last_err or "Tool execution failed").model_dump()

        ended_at = datetime.now(timezone.utc).isoformat()
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        audit_entry = {
            "investigation_id": investigation_id,
            "agent_name": agent_name,
            "selected_tool": tool_name,
            "tool_execution_status": "ok" if output_dict.get("ok", True) else "error",
            "start_timestamp": started_at,
            "end_timestamp": ended_at,
            "duration_ms": duration_ms,
            "retry_count": retries_used,
            "error_details": output_dict.get("error") or last_err,
            "cached_idempotent": False,
        }
        log_tool_execution({"timestamp": ended_at, **audit_entry})

        result_pkg = {"result": output_dict, "audit": audit_entry}
        if tdef.idempotent and use_idempotency_cache and investigation_id and output_dict.get("ok", True):
            self._idempotency_cache[f"{investigation_id}::{args_key}"] = result_pkg
        return result_pkg


def build_default_registry() -> ToolRegistry:
    reg = ToolRegistry()
    defs = [
        ToolDefinition(
            name="analyze_security_logs",
            description="Parse and analyze structured/raw security logs against LogHub baselines.",
            input_schema=AnalyzeLogsInput,
            output_schema=AnalyzeLogsOutput,
            required_permissions=["read_telemetry"],
            fn=analyze_system_logs,
        ),
        ToolDefinition(
            name="validate_network_features",
            description="Validate network flow record features against trained ML model schemas.",
            input_schema=ValidateNetworkFeaturesInput,
            output_schema=ValidateNetworkFeaturesOutput,
            required_permissions=["read_telemetry", "ml_inference"],
            fn=validate_network_features,
        ),
        ToolDefinition(
            name="classify_network_traffic",
            description="Classify network traffic flows using trained XGBoost/RF models and Sigma rules.",
            input_schema=ClassifyTrafficInput,
            output_schema=ClassifyTrafficOutput,
            required_permissions=["ml_inference", "rag_read"],
            fn=classify_network_traffic,
        ),
        ToolDefinition(
            name="detect_network_anomaly",
            description="Detect behavioral anomalies from telemetry using Isolation Forest.",
            input_schema=DetectAnomalyInput,
            output_schema=DetectAnomalyOutput,
            required_permissions=["ml_inference"],
            fn=detect_anomaly,
        ),
        ToolDefinition(
            name="evaluate_detection_rules",
            description="Evaluate deterministic cybersecurity detection rules separately from ML.",
            input_schema=EvaluateRulesInput,
            output_schema=EvaluateRulesOutput,
            required_permissions=["read_telemetry"],
            fn=evaluate_detection_rules,
        ),
        ToolDefinition(
            name="search_security_knowledge",
            description="Execute hybrid Vector+BM25+RRF retrieval across ChromaDB collections.",
            input_schema=SearchKnowledgeInput,
            output_schema=SearchKnowledgeOutput,
            required_permissions=["rag_read"],
            fn=search_security_knowledge,
        ),
        ToolDefinition(
            name="retrieve_mitre_technique",
            description="Look up MITRE ATT&CK Enterprise techniques, tactics, and mitigations.",
            input_schema=MitreLookupInput,
            output_schema=MitreLookupOutput,
            required_permissions=["rag_read"],
            fn=retrieve_mitre_technique,
        ),
        ToolDefinition(
            name="lookup_cve",
            description="Retrieve NVD CVE details and CVSS severity scores.",
            input_schema=CveLookupInput,
            output_schema=CveLookupOutput,
            required_permissions=["rag_read"],
            fn=lookup_cve,
        ),
        ToolDefinition(
            name="check_cisa_kev",
            description="Check whether a CVE appears in the CISA Known Exploited Vulnerabilities catalog.",
            input_schema=CisaKevInput,
            output_schema=CisaKevOutput,
            required_permissions=["rag_read"],
            fn=check_cisa_kev,
        ),
        ToolDefinition(
            name="retrieve_historical_incidents",
            description="Search validated historical security incidents in ChromaDB.",
            input_schema=HistoricalIncidentsInput,
            output_schema=HistoricalIncidentsOutput,
            required_permissions=["rag_read"],
            fn=search_historical_incidents,
        ),
        ToolDefinition(
            name="calculate_incident_risk",
            description="Compute explainable multi-factor incident risk score and severity.",
            input_schema=CalculateRiskInput,
            output_schema=CalculateRiskOutput,
            required_permissions=["risk_compute"],
            fn=calculate_incident_risk,
        ),
        ToolDefinition(
            name="validate_evidence",
            description="Audit evidence relevance, citation validity, contradictions, and policy compliance.",
            input_schema=ValidateEvidenceInput,
            output_schema=ValidateEvidenceOutput,
            required_permissions=["risk_compute"],
            fn=validate_evidence,
        ),
        ToolDefinition(
            name="generate_defensive_recommendations",
            description="Generate evidence-backed defensive actions with human-approval flags.",
            input_schema=RecommendResponseInput,
            output_schema=RecommendResponseOutput,
            required_permissions=["rag_read"],
            fn=recommend_defensive_response,
        ),
        ToolDefinition(
            name="request_human_approval",
            description="Persist high-impact containment actions into the human approval queue (simulation only).",
            input_schema=RequestApprovalInput,
            output_schema=RequestApprovalOutput,
            required_permissions=["approval_queue"],
            idempotent=False,
            fn=request_human_approval,
        ),
        ToolDefinition(
            name="generate_incident_report",
            description="Build structured ReportLab PDF incident report with citations and traces.",
            input_schema=GenerateReportInput,
            output_schema=GenerateReportOutput,
            required_permissions=["report_write"],
            idempotent=False,
            fn=generate_incident_report,
        ),
    ]
    for d in defs:
        reg.register(d)
    return reg


TOOL_REGISTRY = build_default_registry()
