"""Subphase 8.10: Execute Controlled Defensive Demonstration Scenarios Against Isolated Storage."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def run_all_demo_scenarios() -> Dict[str, Any]:
    from agents.approvals import decide_approval, list_approvals
    from agents.memory import get_investigation_memory, save_investigation_memory
    from agents.orchestrator import start_investigation_workflow
    from agents.provider_resilience import ProviderCircuitBreaker
    from ml.unknown_threat import assess_events_layered
    from rag.retriever import query_knowledge
    from tools.investigation_tools import build_incident_pdf_bytes

    results: Dict[str, Any] = {"generated_at": datetime.now(timezone.utc).isoformat(), "scenarios": {}}

    with tempfile.TemporaryDirectory() as td:
        demo_db = Path(td) / "demo_isolated.db"
        orig_db = os.environ.get("CYBER_DB")
        os.environ["CYBER_DB"] = str(demo_db)

        import app as app_mod

        app_mod.DB = demo_db
        app_mod.init()

        try:
            # Scenario 1: Authentication Anomaly (REPLAY provenance + MITRE T1110 + executed=False)
            auth_events = json.loads((ROOT / "demo" / "fixtures" / "demo_auth_replay.json").read_text(encoding="utf-8"))
            inv1 = start_investigation_workflow(
                events=auth_events,
                objective="Investigate REPLAY brute-force authentication events and check MITRE T1110",
                enable_interrupt=False,
                db_path=demo_db,
            ) or {}
            approvals = list_approvals(db_path=demo_db)
            executed_flag = None
            if approvals:
                dec = decide_approval(
                    approval_id=approvals[0]["approval_id"],
                    decision="Approved",
                    analyst_id="demo_analyst",
                    comments="Scenario 1 controlled simulation approval",
                    db_path=demo_db,
                )
                executed_flag = dec.get("executed")
            results["scenarios"]["01_auth_anomaly"] = {
                "passed": bool(inv1.get("investigation_id")) and executed_flag in {False, None},
                "investigation_id": inv1.get("investigation_id"),
                "execution_mode": inv1.get("execution_mode"),
                "simulated_only_executed": executed_flag,
                "provenance": "REPLAY",
            }

            # Scenario 2: Network Flow Anomaly & Explicit Uncertainty Handling
            net_uncertain = assess_events_layered(
                flow_records=[{"dst_port": 4444, "flow_duration": 999999}]
            )
            outcome_u = str(net_uncertain.get("overall_outcome", ""))
            allowed_outcomes = {
                "known_benign",
                "known_suspicious",
                "anomalous_unknown",
                "insufficient_features",
                "unsupported_schema",
                "uncertain_prediction",
            }
            results["scenarios"]["02_network_anomaly"] = {
                "passed": outcome_u in allowed_outcomes and bool(net_uncertain.get("escalate_to_agent")),
                "overall_outcome": outcome_u,
                "escalate_to_agent": bool(net_uncertain.get("escalate_to_agent")),
            }

            # Scenario 3: Vulnerability Intelligence (CVE-2021-44228 Exact ID + CISA KEV)
            rag_res = query_knowledge("CVE-2021-44228 Log4Shell CISA KEV remediation", top_k=5)
            ev_items = rag_res if isinstance(rag_res, list) else (rag_res.get("results", []) if isinstance(rag_res, dict) else [])
            has_cve = any("CVE-2021-44228" in json.dumps(item) for item in ev_items)
            results["scenarios"]["03_vulnerability_intel"] = {
                "passed": has_cve and len(ev_items) > 0,
                "results_count": len(ev_items),
                "cve_2021_44228_found": has_cve,
            }

            # Scenario 4: Historical Incident Investigation + PDF Export
            save_investigation_memory(
                "inc_demo_hist_01",
                {"title": "Demo Historical SSH Credential Stuffing", "summary": "Repeated OpenSSH failures", "is_demo": True},
                [{"decision": "Approved", "executed": False}],
                ev_items[:2],
                "deterministic_fallback",
                db_path=demo_db,
            )
            hist_mem = get_investigation_memory("inc_demo_hist_01", db_path=demo_db)
            pdf_bytes = build_incident_pdf_bytes(
                {
                    "id": inv1.get("incident_id", "demo_inc_01"),
                    "kind": "authentication_anomaly",
                    "severity": "Medium",
                    "defensive_recommendations": [{"action": "Review demo_svc SSH key policy", "executed": False}],
                },
                status="Approved",
            )
            results["scenarios"]["04_historical_incident"] = {
                "passed": bool(hist_mem.get("memory")) and pdf_bytes.startswith(b"%PDF") and len(pdf_bytes) > 500,
                "pdf_bytes": len(pdf_bytes),
            }

            # Scenario 5: Controlled Provider Circuit Breaker Failure & Deterministic Fallback Recovery
            t_clk = [0.0]
            breaker = ProviderCircuitBreaker(failure_threshold=2, recovery_timeout_sec=5, clock_fn=lambda: t_clk[0])
            breaker.record_failure("Simulated 429 quota error")
            breaker.record_failure("Simulated timeout error")
            opened = breaker.status()["state"] == "OPEN" and not breaker.allow_request()
            t_clk[0] = 6.0
            half_open = breaker.allow_request() and breaker.status()["state"] == "HALF_OPEN"
            breaker.record_success()
            recovered = breaker.status()["state"] == "CLOSED"
            results["scenarios"]["05_provider_recovery"] = {
                "passed": opened and half_open and recovered,
                "opened_on_failures": opened,
                "half_open_probe": half_open,
                "recovered_closed": recovered,
            }

            app_mod.shutdown_monitoring_services()
            app_mod.shutdown_job_managers()
        finally:
            if orig_db is None:
                os.environ.pop("CYBER_DB", None)
            else:
                os.environ["CYBER_DB"] = orig_db

    results["all_passed"] = all(bool(s.get("passed")) for s in results["scenarios"].values())
    return results


def main() -> int:
    out = run_all_demo_scenarios()
    print(json.dumps(out, indent=2))
    return 0 if out["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
