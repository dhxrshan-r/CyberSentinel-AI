"""Risk Assessment Agent: explainable risk scoring using ML outputs, CVSS/KEV context, asset tier, and policies."""

from __future__ import annotations

import re
from typing import Any, Dict

from tools.investigation_tools import calculate_incident_risk


def run_risk_assessment_agent(state: Dict[str, Any]) -> Dict[str, Any]:
    kind = state.get("incident_kind") or "Telemetry event"
    log_analysis = state.get("log_analysis", {})
    ml_det = state.get("ml_detection", {})
    kev_hits = state.get("cisa_kev_hits", [])
    cve_ev = state.get("cve_evidence", [])
    hist_matches = state.get("historical_matches", [])
    asset_importance = str(state.get("asset_importance", "standard")).lower()
    if asset_importance not in {"low", "standard", "high", "critical"}:
        asset_importance = "standard"

    top_cvss = None
    for c in cve_ev:
        sev_str = str(c.get("severity", ""))
        m = re.search(r"(\d+\.\d+)", sev_str)
        if m:
            val = float(m.group(1))
            top_cvss = max(top_cvss or 0.0, val)

    risk_out = calculate_incident_risk(
        kind=kind,
        failed_logins=int(log_analysis.get("failed_logins", 0)),
        successful_logins=int(log_analysis.get("successful_logins", 0)),
        sensitive_access_count=int(log_analysis.get("sensitive_access_count", 0)),
        malware_alerts=int(log_analysis.get("malware_alerts", 0)),
        total_bytes=int(log_analysis.get("total_bytes", 0)),
        anomaly_detected=bool(ml_det.get("anomaly_detected", False)),
        ml_confidence=state.get("confidence"),
        cisa_kev_hit=len(kev_hits) > 0,
        cvss_score=top_cvss,
        asset_importance=asset_importance,
        historical_match_count=len(hist_matches),
    )

    trace = list(state.get("trace", []))
    trace.append(
        f"Risk Assessment Agent: severity={risk_out.severity}, score={risk_out.score}, "
        f"asset_importance={risk_out.asset_importance}, missing_evidence={len(risk_out.missing_evidence)}."
    )

    return {
        "risk_score": risk_out.score,
        "severity": risk_out.severity,
        "risk_justification": risk_out.justification,
        "missing_evidence": risk_out.missing_evidence,
        "trace": trace,
    }
