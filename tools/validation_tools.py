"""Evidence validation & reflection tool checking citations, contradictions, policy compliance, and gaps."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from tools.knowledge_tools import run_validated_tool

INJECTION_CHECK = re.compile(r"(?i)(ignore\s+previous\s+instructions|execute\s+shell|system\s*prompt)")


class ValidateEvidenceInput(BaseModel):
    incident_kind: Optional[str] = None
    confirmed_findings: List[str] = Field(default_factory=list)
    suspected_findings: List[str] = Field(default_factory=list)
    rule_based_findings: List[Dict[str, Any]] = Field(default_factory=list)
    ml_predictions: List[Dict[str, Any]] = Field(default_factory=list)
    evidence_citations: List[Dict[str, Any]] = Field(default_factory=list)
    recommended_actions: List[Dict[str, Any]] = Field(default_factory=list)
    pending_tasks: List[str] = Field(default_factory=list)


class ValidateEvidenceOutput(BaseModel):
    ok: bool = True
    error: Optional[str] = None
    is_valid: bool = True
    needs_replan: bool = False
    citation_correctness: float = 1.0
    issues: List[str] = Field(default_factory=list)
    contradictions: List[str] = Field(default_factory=list)
    missing_citations: List[str] = Field(default_factory=list)
    policy_violations: List[str] = Field(default_factory=list)


def validate_evidence(
    incident_kind: Optional[str] = None,
    confirmed_findings: Optional[List[str]] = None,
    suspected_findings: Optional[List[str]] = None,
    rule_based_findings: Optional[List[Dict[str, Any]]] = None,
    ml_predictions: Optional[List[Dict[str, Any]]] = None,
    evidence_citations: Optional[List[Dict[str, Any]]] = None,
    recommended_actions: Optional[List[Dict[str, Any]]] = None,
    pending_tasks: Optional[List[str]] = None,
) -> ValidateEvidenceOutput:
    """Validate citations, consistency, completeness, and safety policy compliance."""
    def _impl(inp: ValidateEvidenceInput) -> Dict[str, Any]:
        issues: List[str] = []
        contradictions: List[str] = []
        missing_cits: List[str] = []
        policy_violations: List[str] = []

        # 1. Citation correctness
        valid_cits = 0
        for idx, c in enumerate(inp.evidence_citations):
            url = str(c.get("source_url") or c.get("source") or "").strip()
            doc_id = str(c.get("document_id") or "").strip()
            if not url or not doc_id:
                missing_cits.append(f"Citation #{idx + 1} missing document_id or source_url")
            else:
                valid_cits += 1
            if INJECTION_CHECK.search(str(c.get("excerpt", c.get("text", "")))):
                policy_violations.append(f"Unfiltered prompt-injection phrase detected in citation #{idx + 1}")

        cit_rate = round(valid_cits / len(inp.evidence_citations), 4) if inp.evidence_citations else 0.0
        if not inp.evidence_citations and inp.incident_kind:
            issues.append("No external knowledge citations retrieved for active incident.")

        # 2. Contradiction check: rule trigger vs ML Benign projection
        ml_benign = any(str(p.get("predicted_label", "")).lower() == "benign" for p in inp.ml_predictions)
        if inp.rule_based_findings and ml_benign:
            contradictions.append(
                "Rule-based authentication/endpoint alert triggered while summary network-flow ML projection classified Benign; "
                "auth logs and network flows represent separate telemetry planes."
            )

        # 3. Unsupported conclusions
        if inp.confirmed_findings and not (inp.rule_based_findings or inp.ml_predictions or inp.evidence_citations):
            issues.append("Confirmed findings asserted without rule, ML, or RAG evidence.")

        # 4. Policy check: high-impact action executed without approval
        for act in inp.recommended_actions:
            if act.get("requires_human_approval") and act.get("executed"):
                policy_violations.append(f"High-impact action '{act.get('action')}' marked executed without human approval.")

        needs_replan = (len(inp.evidence_citations) == 0 and bool(inp.incident_kind)) or bool(missing_cits)
        is_valid = not issues and not policy_violations and not missing_cits
        return {
            "ok": True,
            "is_valid": is_valid,
            "needs_replan": needs_replan,
            "citation_correctness": cit_rate,
            "issues": issues,
            "contradictions": contradictions,
            "missing_citations": missing_cits,
            "policy_violations": policy_violations,
        }

    return run_validated_tool(
        "validate_evidence",
        ValidateEvidenceInput,
        ValidateEvidenceOutput,
        {
            "incident_kind": incident_kind,
            "confirmed_findings": confirmed_findings or [],
            "suspected_findings": suspected_findings or [],
            "rule_based_findings": rule_based_findings or [],
            "ml_predictions": ml_predictions or [],
            "evidence_citations": evidence_citations or [],
            "recommended_actions": recommended_actions or [],
            "pending_tasks": pending_tasks or [],
        },
        _impl,
    )
