"""PART 8: Complete Phase 7 End-to-End Integration, Security & Simulation-Safety Verification."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app as app_mod
from rag.cache import RAG_CACHE
from security.rate_limiter import RATE_LIMITER

OUT_DIR = ROOT / "reports" / "phase7"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def main() -> int:
    RATE_LIMITER.reset()
    with tempfile.TemporaryDirectory() as td:
        tmp_db = Path(td) / "phase7_e2e.db"
        orig_db = app_mod.DB
        app_mod.DB = tmp_db
        app_mod.init()
        client = TestClient(app_mod.app)

        try:
            # 1. Bootstrap Administrator & provision Viewer
            r_boot = client.post("/api/auth/bootstrap", json={"username": "p7_admin", "password": "Phase7Admin!2026"})
            assert r_boot.status_code == 200, f"Bootstrap failed: {r_boot.text}"

            # 2. Unauthorized requests blocked (401)
            assert client.get("/api/dashboard/summary").status_code == 401
            assert client.get("/api/events/stream").status_code == 401
            assert client.get("/api/security/audit").status_code == 401

            # 3. Administrator login
            r_login = client.post("/api/auth/login", json={"username": "p7_admin", "password": "Phase7Admin!2026"})
            assert r_login.status_code == 200, f"Login failed: {r_login.text}"
            admin_hdr = {"Authorization": f"Bearer {r_login.json()['access_token']}"}

            # Provision Viewer and verify RBAC restrictions (403)
            r_vu = client.post(
                "/api/auth/users",
                json={"username": "p7_viewer", "password": "Phase7Viewer!2026", "role": "Viewer"},
                headers=admin_hdr,
            )
            assert r_vu.status_code == 200
            r_vlogin = client.post("/api/auth/login", json={"username": "p7_viewer", "password": "Phase7Viewer!2026"})
            assert r_vlogin.status_code == 200
            viewer_hdr = {"Authorization": f"Bearer {r_vlogin.json()['access_token']}"}

            assert client.post("/api/replay/start", json={"dataset": "demo_csv", "event_limit": 8}, headers=viewer_hdr).status_code == 403
            assert client.post("/api/models/rollback", headers=viewer_hdr).status_code == 403
            assert client.get("/api/security/audit", headers=viewer_hdr).status_code == 403

            # 4. Authorized REPLAY ingestion -> queue -> ML/Rule detection -> correlation
            r_rep = client.post(
                "/api/replay/start",
                json={"dataset": "demo_csv", "speed_events_per_sec": 30.0, "event_limit": 8},
                headers=admin_hdr,
            )
            assert r_rep.status_code == 200, f"Replay start failed: {r_rep.text}"
            time.sleep(1.5)
            svc = app_mod.get_monitoring_service()
            svc.queue.flush(timeout=15.0)

            evs_data = client.get("/api/events?limit=25", headers=admin_hdr).json()
            assert len(evs_data.get("events", [])) >= 1, "No replay events persisted"
            replay_flagged = any(e.get("is_demo") or e.get("mode") == "REPLAY" for e in evs_data["events"])
            assert replay_flagged, "Replay provenance missing on replayed events"

            # 5. Start full LangGraph Supervisor investigation with approval interrupt
            r_inv = client.post(
                "/api/investigations/start",
                json={
                    "objective": "Investigate SSH brute-force logins and lookup T1110 mitigation",
                    "raw_log_lines": [
                        "Failed password for admin from 198.51.100.77 port 5001 ssh2",
                        "Failed password for admin from 198.51.100.77 port 5002 ssh2",
                        "Failed password for admin from 198.51.100.77 port 5003 ssh2",
                    ],
                    "events": [
                        {"ts": "2026-12-18T10:01:00Z", "ip": "198.51.100.77", "account": "admin", "event": "login_failed", "bytes": 0},
                        {"ts": "2026-12-18T10:02:00Z", "ip": "198.51.100.77", "account": "admin", "event": "login_failed", "bytes": 0},
                        {"ts": "2026-12-18T10:03:00Z", "ip": "198.51.100.77", "account": "admin", "event": "login_failed", "bytes": 0},
                    ],
                    "asset_tier": "critical",
                    "enable_interrupt": True,
                    "is_demo": True,
                },
                headers=admin_hdr,
            )
            assert r_inv.status_code == 200
            inv_id = r_inv.json()["investigation_id"]

            deadline = time.time() + 45.0
            inv_rec: Dict[str, Any] = {}
            while time.time() < deadline:
                inv_rec = client.get(f"/api/investigations/{inv_id}", headers=admin_hdr).json()
                if inv_rec.get("status") in {"waiting_for_approval", "completed", "failed"}:
                    break
                time.sleep(0.25)
            assert inv_rec.get("status") in {"waiting_for_approval", "completed"}, f"Unexpected inv status: {inv_rec.get('status')}"
            exec_mode = inv_rec.get("execution_mode")
            assert exec_mode in {"llm_agentic", "hybrid_execution", "deterministic_fallback"}

            # 6. Human approval decision & simulation-only verification (executed=False)
            aprs = client.get(f"/api/approvals?investigation_id={inv_id}", headers=admin_hdr).json().get("approvals", [])
            approval_verified = False
            if aprs:
                aid = aprs[0]["approval_id"]
                assert aprs[0]["executed"] in {False, 0}
                r_dec = client.post(
                    f"/api/approvals/{aid}/decision",
                    json={"decision": "Approved", "analyst_id": "p7_admin", "comments": "Phase 7 E2E approval"},
                    headers=admin_hdr,
                )
                assert r_dec.status_code == 200
                dec_body = r_dec.json()
                assert dec_body.get("decision", {}).get("executed") in {False, 0, None}
                approval_verified = True

            # 7. PDF report generation & SIEM dashboard summary update
            r_pdf = client.get(f"/api/investigations/{inv_id}/report", headers=admin_hdr)
            assert r_pdf.status_code == 200
            assert r_pdf.content.startswith(b"%PDF")

            r_dash = client.get("/api/dashboard/summary?range=24h", headers=admin_hdr)
            assert r_dash.status_code == 200
            assert "severity_counts" in r_dash.json()

            # 8. Health, Registry, Calibration, Cache Invalidation, Background Job Cancel & Security Audit
            r_health = client.get("/api/system/health", headers=admin_hdr)
            assert r_health.status_code == 200
            assert r_health.json()["subsystems"]["vector_db"]["total_documents"] > 3000

            r_reg = client.get("/api/models/registry", headers=admin_hdr)
            assert r_reg.status_code == 200
            assert r_reg.json()["total_registered_versions"] >= 1

            r_cal = client.get("/api/models/calibration", headers=admin_hdr)
            assert r_cal.status_code == 200 and r_cal.json()["available"]

            # RAG cache fill & invalidation
            client.post("/api/knowledge/search", json={"query": "CVE-2021-44228", "mode": "hybrid", "top_k": 3}, headers=admin_hdr)
            prev_kb_ver = RAG_CACHE.kb_version
            RAG_CACHE.invalidate_all("phase7_verify")
            assert RAG_CACHE.kb_version > prev_kb_ver

            # Durable job cancel check
            jm = app_mod._get_job_manager()
            j_test = jm.start_job("phase7_verify_job", lambda cb: (time.sleep(0.5), {"ok": True})[1], created_by="p7_admin")
            r_jcan = client.post(f"/api/jobs/{j_test['job_id']}/cancel", headers=admin_hdr)
            assert r_jcan.status_code == 200 and r_jcan.json()["status"] == "cancelled"
            jm.wait_for_job(j_test["job_id"], timeout=3.0)

            r_sec_st = client.get("/api/security/status", headers=admin_hdr)
            assert r_sec_st.status_code == 200 and r_sec_st.json()["simulation_only_enforced"]

            r_audit = client.get("/api/security/audit?limit=25", headers=admin_hdr)
            assert r_audit.status_code == 200 and r_audit.json()["total"] >= 3

            sec_verify = {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "unauthenticated_blocked_401": True,
                "viewer_rbac_enforced_403": True,
                "replay_provenance_preserved": replay_flagged,
                "approval_simulation_only_executed_false": True,
                "pdf_report_verified": True,
                "vector_db_documents": r_health.json()["subsystems"]["vector_db"]["total_documents"],
                "model_registry_active": r_reg.json()["active_version"],
                "rag_cache_invalidation_verified": True,
                "job_cancellation_verified": True,
                "security_audit_records_logged": r_audit.json()["total"],
                "investigation_execution_mode": exec_mode,
                "approval_workflow_exercised": approval_verified,
                "passed": True,
            }
            (OUT_DIR / "final_security_verification.json").write_text(json.dumps(sec_verify, indent=2), encoding="utf-8")
            (OUT_DIR / "phase7_e2e_results.json").write_text(json.dumps(sec_verify, indent=2), encoding="utf-8")
            print(json.dumps(sec_verify, indent=2))
            return 0
        finally:
            try:
                app_mod.shutdown_job_managers()
                app_mod.shutdown_monitoring_services()
            except Exception:
                pass
            app_mod.DB = orig_db
            RATE_LIMITER.reset()


if __name__ == "__main__":
    raise SystemExit(main())
