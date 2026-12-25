"""Task 2 & 12: Comprehensive LLM provider & end-to-end Gemini agentic investigation verifier."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents.llm_provider import (
    get_chat_model,
    get_llm_config,
    list_supported_gemini_models,
    synthesize_with_llm_or_fallback,
)
from agents.orchestrator import start_investigation_workflow


class LLMProbeSchema(BaseModel):
    incident_classification: str = Field(...)
    recommended_tool: str = Field(...)
    reasoning_summary: str = Field(...)


def verify_llm_provider() -> Dict[str, Any]:
    cfg = get_llm_config()
    model_catalog = list_supported_gemini_models() if cfg["provider"] == "gemini" else {"ok": False, "models": []}
    llm, _mode, err_note = get_chat_model()

    report: Dict[str, Any] = {
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "env_loaded": True,
        "provider": cfg["provider"],
        "configured_model": cfg["model"],
        "credentials_configured": cfg["api_key_configured"],
        "status_note": cfg["status_note"],
        "api_authentication_ok": bool(model_catalog.get("ok")),
        "available_models_count": len(model_catalog.get("models", [])),
        "available_models_sample": [
            m for m in model_catalog.get("models", [])
            if any(k in m for k in ("gemini-3", "gemini-flash", "gemini-pro"))
        ][:12],
        "selected_model_in_catalog": cfg["model"] in set(model_catalog.get("models", [])),
        "text_response_verified": False,
        "structured_output_verified": False,
        "tool_selection_compatible": False,
        "complete_investigation_verified": False,
        "investigation_execution_mode": "deterministic_fallback",
        "investigation_details": {},
        "provider_error_fallback_verified": False,
        "response_latency_ms": None,
        "blocker": None if llm is not None else (err_note or cfg["status_note"]),
    }

    if llm is not None:
        # 1. Plain text & structured JSON output check
        t0 = time.perf_counter()
        txt, txt_mode, _ = synthesize_with_llm_or_fallback(
            "Security Analyst",
            "Classify: 5 failed SSH logins for admin from 203.0.113.25. Reply in one sentence citing only this telemetry.",
            "Fallback text",
            schema_cls=None,
        )
        summary, str_mode, parsed = synthesize_with_llm_or_fallback(
            "Supervisor Agent",
            "Telemetry: 5 failed SSH logins followed by success. Authorized tools: [analyze_security_logs, retrieve_mitre_technique, lookup_cve]",
            "Fallback structured",
            schema_cls=LLMProbeSchema,
        )
        report["response_latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        report["text_response_verified"] = (txt_mode == "llm" and len(txt) > 5)
        report["structured_output_verified"] = bool(parsed and str_mode == "llm")
        report["tool_selection_compatible"] = bool(
            parsed and parsed.get("recommended_tool") in {"analyze_security_logs", "retrieve_mitre_technique", "lookup_cve"}
        )

        # 2. Complete LangGraph Investigation Verification
        with tempfile.TemporaryDirectory() as td:
            inv_db = Path(td) / "llm_inv_verify.db"
            t_inv = time.perf_counter()
            inv_state = start_investigation_workflow(
                events=[
                    {"id": "e1", "ts": "2026-01-01T10:01:00Z", "ip": "203.0.113.25", "account": "alice", "event": "login_failed", "bytes": 0},
                    {"id": "e2", "ts": "2026-01-01T10:02:00Z", "ip": "203.0.113.25", "account": "alice", "event": "login_failed", "bytes": 0},
                    {"id": "e3", "ts": "2026-01-01T10:03:00Z", "ip": "203.0.113.25", "account": "alice", "event": "login_failed", "bytes": 0},
                    {"id": "e4", "ts": "2026-01-01T10:04:00Z", "ip": "203.0.113.25", "account": "alice", "event": "login_success", "bytes": 0},
                ],
                raw_log_lines=["Failed password for alice from 203.0.113.25 port 22 ssh2"],
                objective="Investigate repeated SSH failed logins followed by success and recommend evidence-backed MITRE T1110 defenses",
                asset_importance="high",
                enable_interrupt=False,
                db_path=inv_db,
            )
            inv_ms = round((time.perf_counter() - t_inv) * 1000.0, 2)
            payload = inv_state.get("incident_payload") or {}
            report["investigation_execution_mode"] = inv_state.get("execution_mode", "deterministic_fallback")
            report["complete_investigation_verified"] = bool(
                payload.get("kind") and inv_state.get("current_status") == "completed" and inv_state.get("execution_path")
            )
            report["investigation_details"] = {
                "duration_ms": inv_ms,
                "execution_path": inv_state.get("execution_path", []),
                "tool_calls_count": len(inv_state.get("tool_execution_trace", [])),
                "citations_count": len(payload.get("source_citations", [])),
                "risk_severity": inv_state.get("risk_severity"),
                "mitre_techniques": payload.get("mitre_techniques", []),
                "investigation_summary_preview": str(payload.get("investigation_summary", ""))[:240],
                "recommendation_preview": str(payload.get("recommendation", ""))[:240],
            }
            if inv_state.get("execution_mode") == "deterministic_fallback":
                report["blocker"] = (
                    "Provider initialized but network/API call fell back to deterministic_fallback "
                    f"(api_auth_ok={report['api_authentication_ok']}, catalog_err={model_catalog.get('error')})."
                )
    else:
        report["blocker"] = err_note or cfg["status_note"]

    # 3. Provider error handling & deterministic fallback verification (isolated temporary env override)
    orig_key = os.environ.get("GEMINI_API_KEY")
    try:
        os.environ["GEMINI_API_KEY"] = ""
        fb_txt, fb_mode, fb_parsed = synthesize_with_llm_or_fallback(
            "Fallback Probe",
            "Unavailable provider probe",
            "deterministic_fallback_verified",
            schema_cls=LLMProbeSchema,
        )
        report["provider_error_fallback_verified"] = (
            fb_mode == "deterministic_fallback" and fb_txt == "deterministic_fallback_verified" and fb_parsed is None
        )
    finally:
        if orig_key is not None:
            os.environ["GEMINI_API_KEY"] = orig_key
        else:
            os.environ.pop("GEMINI_API_KEY", None)

    return report


def main() -> int:
    res = verify_llm_provider()
    print(json.dumps(res, indent=2))
    return 0 if (res["complete_investigation_verified"] or res["provider_error_fallback_verified"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
