"""Typed, validated risk assessment, defensive response, and PDF reporting tools."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any, Dict, List, Optional
from xml.sax.saxutils import escape

from pydantic import BaseModel, Field
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, Spacer, SimpleDocTemplate

from rag.retriever import query_knowledge
from tools.knowledge_tools import run_validated_tool, sanitize_untrusted_text

ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = ROOT / "reports"


class CalculateRiskInput(BaseModel):
    kind: str
    failed_logins: int = 0
    successful_logins: int = 0
    sensitive_access_count: int = 0
    malware_alerts: int = 0
    total_bytes: int = 0
    anomaly_detected: bool = False
    ml_confidence: Optional[float] = None
    cisa_kev_hit: bool = False
    cvss_score: Optional[float] = None
    asset_importance: str = Field(default="standard", pattern="^(low|standard|high|critical)$")
    historical_match_count: int = 0


class CalculateRiskOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    score: int = 0
    severity: str = "Low"
    asset_importance: str = "standard"
    justification: List[str] = Field(default_factory=list)
    missing_evidence: List[str] = Field(default_factory=list)


class RecommendResponseInput(BaseModel):
    kind: str
    severity: str
    score: int
    mitre_techniques: List[str] = Field(default_factory=list)


class ResponseAction(BaseModel):
    action: str
    recommended_action: str = ""
    reason: str = ""
    supporting_evidence: str = ""
    source_citation: str = ""
    priority: str = "Medium"
    potential_operational_impact: str = "Low"
    impact: str  # low | high
    requires_human_approval: bool
    executed: bool = False
    rationale: str = ""


class RecommendResponseOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    summary: str = ""
    actions: List[ResponseAction] = Field(default_factory=list)
    citations: List[Dict[str, Any]] = Field(default_factory=list)


class GenerateReportInput(BaseModel):
    incident: Dict[str, Any]
    status: str = "Pending"
    audit_records: List[Dict[str, Any]] = Field(default_factory=list)
    save_to_disk: bool = True


class GenerateReportOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    incident_id: str = ""
    pdf_path: Optional[str] = None
    pdf_size_bytes: int = 0


def calculate_incident_risk(
    kind: str,
    failed_logins: int = 0,
    successful_logins: int = 0,
    sensitive_access_count: int = 0,
    malware_alerts: int = 0,
    total_bytes: int = 0,
    anomaly_detected: bool = False,
    ml_confidence: Optional[float] = None,
    cisa_kev_hit: bool = False,
    cvss_score: Optional[float] = None,
    asset_importance: str = "standard",
    historical_match_count: int = 0,
) -> CalculateRiskOutput:
    def _impl(inp: CalculateRiskInput) -> Dict[str, Any]:
        score = 0
        just: List[str] = []
        missing: List[str] = []
        active_incident_evidence = False

        if inp.malware_alerts > 0:
            score = 90
            active_incident_evidence = True
            just.append(f"Malware alert triggered ({inp.malware_alerts} event(s)) -> base score 90.")
        elif inp.failed_logins >= 3 and inp.successful_logins > 0:
            score = 85 if inp.sensitive_access_count > 0 else 70
            active_incident_evidence = True
            just.append(
                f"Repeated failed logins ({inp.failed_logins}) followed by success "
                f"({'with sensitive access' if inp.sensitive_access_count > 0 else 'no sensitive access'}) -> base score {score}."
            )
        elif inp.failed_logins >= 5:
            score = 55
            active_incident_evidence = True
            just.append(f"Repeated login failures ({inp.failed_logins}) -> base score 55.")
        elif inp.total_bytes > 1_000_000:
            score = 60
            active_incident_evidence = True
            just.append(f"Unusual outbound/network volume ({inp.total_bytes} bytes) -> base score 60.")
        else:
            score = 25
            just.append("Baseline telemetry event without confirmed rule trigger -> base score 25.")

        if inp.anomaly_detected:
            score = min(100, score + 5)
            conf_str = f"{inp.ml_confidence:.2f}" if inp.ml_confidence is not None else "N/A"
            just.append(f"Isolation Forest flagged anomaly (raw model score/prob={conf_str}) (+5).")

        if inp.asset_importance == "critical":
            score = min(100, score + 10)
            just.append("Critical asset criticality modifier (+10).")
        elif inp.asset_importance == "high":
            score = min(100, score + 5)
            just.append("High asset criticality modifier (+5).")

        # Explicit safeguard: CVSS/KEV amplifies confirmed incident risk but is NOT proof of active compromise alone
        if active_incident_evidence and inp.cisa_kev_hit:
            score = min(100, score + 10)
            just.append("Correlated CVE is listed in CISA KEV catalog (+10).")
        elif inp.cisa_kev_hit:
            just.append("CISA KEV CVE referenced, but no active exploitation telemetry observed (score unchanged).")

        if active_incident_evidence and inp.cvss_score is not None and inp.cvss_score >= 7.0:
            score = min(100, score + 5)
            just.append(f"Correlated CVSS score {inp.cvss_score} >= 7.0 alongside incident evidence (+5).")
        elif inp.cvss_score is not None:
            just.append(f"CVSS score {inp.cvss_score} noted as contextual vulnerability severity, not proof of active incident.")

        if inp.historical_match_count > 0:
            just.append(f"Correlated with {inp.historical_match_count} historical incident pattern(s).")

        if inp.cvss_score is None:
            missing.append("Host/software CVE inventory not supplied in event payload.")
        if inp.total_bytes == 0 and inp.malware_alerts == 0:
            missing.append("Full packet/flow payload unavailable in summary event log.")
        if inp.asset_importance == "standard":
            missing.append("Asset criticality tier defaulted to 'standard'; CMDB owner/tier metadata not provided.")

        sev = "Critical" if score >= 80 else "High" if score >= 60 else "Medium" if score >= 30 else "Low"
        return {
            "ok": True,
            "score": int(score),
            "severity": sev,
            "asset_importance": inp.asset_importance,
            "justification": just,
            "missing_evidence": missing,
        }

    return run_validated_tool(
        "calculate_incident_risk",
        CalculateRiskInput,
        CalculateRiskOutput,
        {
            "kind": kind,
            "failed_logins": failed_logins,
            "successful_logins": successful_logins,
            "sensitive_access_count": sensitive_access_count,
            "malware_alerts": malware_alerts,
            "total_bytes": total_bytes,
            "anomaly_detected": anomaly_detected,
            "ml_confidence": ml_confidence,
            "cisa_kev_hit": cisa_kev_hit,
            "cvss_score": cvss_score,
            "asset_importance": asset_importance,
            "historical_match_count": historical_match_count,
        },
        _impl,
    )


def recommend_defensive_response(
    kind: str,
    severity: str,
    score: int,
    mitre_techniques: Optional[List[str]] = None,
) -> RecommendResponseOutput:
    def _impl(inp: RecommendResponseInput) -> Dict[str, Any]:
        q = f"{inp.kind} {' '.join(inp.mitre_techniques)} defensive mitigation response"
        hits = query_knowledge(
            query=q,
            collections=["mitre_attack", "security_policies", "historical_incidents"],
            top_k=4,
            similarity_threshold=0.20,
            mode="hybrid",
        )
        citations = [
            {
                "document_id": h.get("document_id", ""),
                "source_name": h.get("source_name", ""),
                "source_url": h.get("source_url", ""),
                "mitre_technique_id": h.get("mitre_technique_id", ""),
                "similarity": h.get("retrieval_score", h.get("similarity", 0.0)),
                "excerpt": sanitize_untrusted_text(h.get("content", ""), 320),
            }
            for h in hits
        ]
        top_cit = citations[0]["source_url"] if citations else "https://www.nist.gov/cyberframework"
        top_ev = citations[0]["excerpt"][:180] if citations else "Local defensive policy baseline."

        actions: List[ResponseAction] = [
            ResponseAction(
                action="review_evidence_and_timeline",
                recommended_action="Verify correlated authentication, endpoint, or flow logs before containment.",
                reason="Confirm event provenance and rule out authorized administrative activity.",
                supporting_evidence=top_ev,
                source_citation=top_cit,
                priority="High" if inp.severity in {"Critical", "High"} else "Medium",
                potential_operational_impact="Minimal (read-only analyst triage).",
                impact="low",
                requires_human_approval=False,
                executed=False,
                rationale="Verify correlated logs before containment (NIST CSF Respond).",
            )
        ]

        low_kind = inp.kind.lower()
        if "malware" in low_kind:
            actions.append(
                ResponseAction(
                    action="isolate_endpoint",
                    recommended_action="Quarantine affected host from production network pending forensic triage.",
                    reason="Prevent potential lateral movement or payload execution after malware alert.",
                    supporting_evidence=top_ev,
                    source_citation=top_cit,
                    priority="Critical",
                    potential_operational_impact="High (interrupts host network connectivity).",
                    impact="high",
                    requires_human_approval=True,
                    executed=False,
                    rationale="Contain suspected endpoint compromise pending explicit analyst approval.",
                )
            )
        elif "authentication" in low_kind or "login" in low_kind or "brute" in low_kind:
            actions.append(
                ResponseAction(
                    action="revoke_session",
                    recommended_action="Revoke active user sessions, enforce MFA, and apply rate-limiting/lockout.",
                    reason="Mitigate credential brute-force or unauthorized session reuse (MITRE T1110 / OWASP A07).",
                    supporting_evidence=top_ev,
                    source_citation=top_cit,
                    priority="High",
                    potential_operational_impact="Medium-High (terminates active user sessions until re-authentication).",
                    impact="high",
                    requires_human_approval=True,
                    executed=False,
                    rationale="Revoke active sessions and rotate credentials upon human approval.",
                )
            )
        elif "network" in low_kind or "dos" in low_kind or "volume" in low_kind or "intrusion" in low_kind:
            actions.append(
                ResponseAction(
                    action="block_ip",
                    recommended_action="Apply perimeter rate-limiting or temporary IP block after validating transfer context.",
                    reason="Reduce anomalous traffic impact or exfiltration risk while avoiding business disruption.",
                    supporting_evidence=top_ev,
                    source_citation=top_cit,
                    priority="High",
                    potential_operational_impact="High (may drop legitimate traffic if IP is shared NAT/CDN).",
                    impact="high",
                    requires_human_approval=True,
                    executed=False,
                    rationale="Apply rate-limiting or perimeter block only after analyst approval.",
                )
            )

        summary = (
            f"Recommended defensive plan for {inp.kind} ({inp.severity}, score={inp.score}): "
            "Verify evidence and account/host ownership; high-impact containment actions require explicit human approval. "
            "No live network or system modifications are executed automatically."
        )
        return {"ok": True, "summary": summary, "actions": actions, "citations": citations}

    return run_validated_tool(
        "recommend_defensive_response",
        RecommendResponseInput,
        RecommendResponseOutput,
        {"kind": kind, "severity": severity, "score": score, "mitre_techniques": mitre_techniques or []},
        _impl,
    )


def build_incident_pdf_bytes(
    incident: Dict[str, Any],
    status: str = "Pending",
    audit_records: Optional[List[Dict[str, Any]]] = None,
) -> bytes:
    """Render a comprehensive PDF incident report with ML/rule findings, citations, approval, and uncertainties."""
    buf = io.BytesIO()
    styles = getSampleStyleSheet()
    story = [
        Paragraph("CyberSentinel AI | Incident Investigation Report", styles["Title"]),
        Spacer(1, 8),
        Paragraph(escape(f"Incident ID: {incident.get('id', 'unknown')} | Approval Status: {status}"), styles["Heading3"]),
        Spacer(1, 6),
    ]
    ordered_fields = [
        "incident_summary",
        "kind",
        "severity",
        "score",
        "confidence",
        "execution_mode",
        "ip",
        "account",
        "ml_findings",
        "rule_based_findings",
        "anomaly",
        "mitre_attack_mapping",
        "relevant_cve_information",
        "risk_assessment",
        "defensive_recommendations",
        "recommendation",
        "proposed_actions",
        "known_uncertainties",
        "missing_evidence",
        "source_citations",
        "knowledge",
        "trace",
        "events",
    ]
    for k in ordered_fields:
        if k in incident and incident[k] is not None:
            story.extend(
                [
                    Paragraph(escape(k.replace("_", " ").title()), styles["Heading2"]),
                    Paragraph(escape(str(incident[k])), styles["BodyText"]),
                    Spacer(1, 4),
                ]
            )
    story.extend(
        [
            Paragraph("Approval & Audit History", styles["Heading2"]),
            Paragraph(escape(str(audit_records or [])), styles["BodyText"]),
        ]
    )
    SimpleDocTemplate(buf).build(story)
    return buf.getvalue()


def generate_incident_report(
    incident: Dict[str, Any],
    status: str = "Pending",
    audit_records: Optional[List[Dict[str, Any]]] = None,
    save_to_disk: bool = True,
) -> GenerateReportOutput:
    def _impl(inp: GenerateReportInput) -> Dict[str, Any]:
        pdf_bytes = build_incident_pdf_bytes(inp.incident, inp.status, inp.audit_records)
        ident = str(inp.incident.get("id", "incident"))
        out_path: Optional[str] = None
        if inp.save_to_disk:
            REPORTS_DIR.mkdir(parents=True, exist_ok=True)
            target = REPORTS_DIR / f"incident_{ident}.pdf"
            target.write_bytes(pdf_bytes)
            out_path = str(target.relative_to(ROOT))
        return {
            "ok": True,
            "incident_id": ident,
            "pdf_path": out_path,
            "pdf_size_bytes": len(pdf_bytes),
        }

    return run_validated_tool(
        "generate_incident_report",
        GenerateReportInput,
        GenerateReportOutput,
        {
            "incident": incident,
            "status": status,
            "audit_records": audit_records or [],
            "save_to_disk": save_to_disk,
        },
        _impl,
    )
