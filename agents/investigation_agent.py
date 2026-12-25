"""Investigation Agent: correlates ML + log findings, MITRE ATT&CK, CVEs, KEV, and separates evidence tiers."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from agents.llm_provider import _merge_execution_mode, synthesize_with_llm_or_fallback
from tools.knowledge_tools import check_cisa_kev, lookup_cve, retrieve_mitre_technique


class InvestigationOutputSchema(BaseModel):
    summary: str = Field(..., description="Concise grounded investigation summary.")
    confirmed_findings: List[str] = Field(default_factory=list)
    suspected_findings: List[str] = Field(default_factory=list)
    unknown_information: List[str] = Field(default_factory=list)


def run_investigation_agent(state: Dict[str, Any]) -> Dict[str, Any]:
    kind = state.get("incident_kind") or "Security event"
    events = state.get("events", [])
    log_analysis = state.get("log_analysis", {})
    ml_det = state.get("ml_detection", {})
    rule_findings = state.get("rule_based_findings", [])
    hist_matches = state.get("historical_matches", [])

    low_k = kind.lower()
    if "authentication" in low_k or "login" in low_k or "brute" in low_k:
        mitre_query = "T1110 Brute Force valid accounts authentication"
    elif "malware" in low_k:
        mitre_query = "T1204 User Execution malware endpoint"
    elif "network" in low_k or "dos" in low_k or "volume" in low_k or "intrusion" in low_k:
        mitre_query = "T1048 Exfiltration T1498 Network Denial of Service"
    else:
        mitre_query = f"{kind} enterprise attack"

    blob = " ".join(str(e) for e in events) + " " + " ".join(state.get("raw_log_lines", []))
    cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", blob.upper())))[:3]
    cve_results: List[Dict[str, Any]] = []
    kev_hits: List[Dict[str, Any]] = []

    # Parallelize independent read-only MITRE, CVE, and CISA KEV lookups
    with ThreadPoolExecutor(max_workers=4) as pool:
        mitre_fut = pool.submit(retrieve_mitre_technique, mitre_query, 3)
        cve_futs = [pool.submit(lookup_cve, cid, 2) for cid in cves]
        kev_futs = [pool.submit(check_cisa_kev, cid, 2) for cid in cves]

        mitre_out = mitre_fut.result()
        for cf in cve_futs:
            cve_results.extend([x.model_dump() for x in cf.result().results])
        for kf in kev_futs:
            kr = kf.result()
            if kr.is_known_exploited:
                kev_hits.extend([x.model_dump() for x in kr.results])

    mitre_ids = sorted({r.mitre_technique_id for r in mitre_out.results if r.mitre_technique_id})

    # Explicitly separate confirmed findings, suspected findings, and unknown information
    confirmed_findings: List[str] = []
    suspected_findings: List[str] = []
    unknown_information: List[str] = []

    if log_analysis.get("failed_logins", 0) >= 3:
        confirmed_findings.append(f"Confirmed {log_analysis['failed_logins']} failed login events in telemetry window.")
    if log_analysis.get("malware_alerts", 0) > 0:
        confirmed_findings.append(f"Confirmed {log_analysis['malware_alerts']} malware alert event(s) in telemetry.")
    if log_analysis.get("total_bytes", 0) > 1_000_000:
        confirmed_findings.append(f"Confirmed {log_analysis['total_bytes']} bytes transferred in telemetry window.")
    for rf in rule_findings:
        confirmed_findings.append(f"Rule trigger '{rf.get('rule')}': {rf.get('evidence')}.")

    if log_analysis.get("successful_logins", 0) > 0 and log_analysis.get("failed_logins", 0) >= 3:
        suspected_findings.append("Suspected credential brute-force compromise; requires account owner verification.")
    if ml_det.get("anomaly_detected"):
        suspected_findings.append(
            f"ML Isolation Forest flagged anomalous flow projection ({ml_det.get('predicted_traffic_class')}, "
            f"anomaly_score={ml_det.get('anomaly_score')}); telemetry projection requires packet-level verification."
        )
    if mitre_ids:
        suspected_findings.append(f"Candidate MITRE ATT&CK alignment: {', '.join(mitre_ids)}.")

    if not cves:
        unknown_information.append("No software/CVE inventory or CVE identifiers present in event payload.")
    if not state.get("flow_records"):
        unknown_information.append("Full 81-feature CICFlowMeter packet records were not provided; only summary event telemetry available.")
    unknown_information.append("Endpoint process tree and user authorization context unknown without host EDR/IAM lookup.")

    fallback_summary = (
        f"Correlated {len(events)} events, {len(hist_matches)} historical matches, and ML outputs for {kind}. "
        f"Confirmed: {len(confirmed_findings)}; Suspected: {len(suspected_findings)}; Unknowns: {len(unknown_information)}. "
        f"MITRE ATT&CK candidates: {', '.join(mitre_ids) or 'None'}."
    )
    narrative, exec_mode, structured = synthesize_with_llm_or_fallback(
        "Investigation Agent",
        (
            f"Incident: {kind}\nConfirmed: {confirmed_findings}\n"
            f"Suspected: {suspected_findings}\nUnknown: {unknown_information}\n"
            f"MITRE: {mitre_ids}\nCVEs: {cves}"
        ),
        fallback_summary,
        schema_cls=InvestigationOutputSchema,
    )
    if structured:
        if structured.get("confirmed_findings"):
            confirmed_findings = structured["confirmed_findings"]
        if structured.get("suspected_findings"):
            suspected_findings = structured["suspected_findings"]
        if structured.get("unknown_information"):
            unknown_information = structured["unknown_information"]

    merged_mode = _merge_execution_mode(state.get("execution_mode"), exec_mode)
    trace = list(state.get("trace", []))
    trace.append(
        f"Investigation Agent ({merged_mode}): confirmed={len(confirmed_findings)}, "
        f"suspected={len(suspected_findings)}, unknowns={len(unknown_information)}, "
        f"MITRE={mitre_ids or ['none']}, CVEs={cves or ['none']}, KEV_hits={len(kev_hits)}."
    )

    return {
        "mitre_techniques": mitre_ids,
        "mitre_evidence": [r.model_dump() for r in mitre_out.results],
        "cve_evidence": cve_results,
        "cisa_kev_hits": kev_hits,
        "confirmed_findings": confirmed_findings,
        "suspected_findings": suspected_findings,
        "hypotheses": suspected_findings,
        "unknown_information": unknown_information,
        "investigation_summary": narrative,
        "execution_mode": merged_mode,
        "trace": trace,
    }
