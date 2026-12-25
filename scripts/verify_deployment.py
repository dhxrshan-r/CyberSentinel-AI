"""Subphase 8.7: Isolated End-to-End Deployment, Security, Restart Persistence & Performance Verification."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import psutil
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

OUT_DIR = ROOT / "reports" / "phase8"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def main() -> int:
    t_start = time.perf_counter()
    proc = psutil.Process()
    rss_start_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

    with tempfile.TemporaryDirectory() as td:
        tmp_db = Path(td) / "deploy_verify.db"
        orig_env = os.environ.copy()
        os.environ["CYBER_DB"] = str(tmp_db)
        os.environ["APP_ENV"] = "demonstration"
        os.environ["ENABLE_REAL_RESPONSES"] = "false"
        os.environ["ENABLE_SIMULATED_RESPONSES"] = "true"
        os.environ["CYBERSENTINEL_AUTH_STRICT"] = "true"
        os.environ["CYBERSENTINEL_CSRF_STRICT"] = "true"

        import app as app_mod

        app_mod.DB = tmp_db
        app_mod.init()

        t_ready0 = time.perf_counter()
        with TestClient(app_mod.app) as client:
            # 1. Probes
            hz = client.get("/healthz")
            rz = client.get("/readyz")
            ready_ms = round((time.perf_counter() - t_ready0) * 1000.0, 2)
            assert hz.status_code == 200 and hz.json()["simulation_only"] is True
            assert rz.status_code == 200 and rz.json()["ready"] is True

            # 2. TrustedHost check
            r_bad_host = client.get("/healthz", headers={"Host": "evil.untrusted.example"})
            trusted_host_enforced = r_bad_host.status_code == 400

            # 3. Bootstrap single-use & RBAC
            r_boot = client.post("/api/auth/bootstrap", json={"username": "deploy_admin", "password": "DeployAdmin!123"})
            assert r_boot.status_code == 200
            r_boot_dup = client.post("/api/auth/bootstrap", json={"username": "second_admin", "password": "DeployAdmin!123"})
            assert r_boot_dup.status_code == 409

            r_anon = client.get("/api/system/deployment")
            assert r_anon.status_code == 401

            r_login = client.post("/api/auth/login", json={"username": "deploy_admin", "password": "DeployAdmin!123"})
            assert r_login.status_code == 200
            sess = r_login.json()
            tok = sess["access_token"]
            csrf = sess["csrf_token"]
            headers = {"Authorization": f"Bearer {tok}", "X-CSRF-Token": csrf}

            # Cookie mutation without CSRF fails when CSRF strict is enabled
            r_no_csrf = client.post("/api/demo", cookies={"cs_session": tok, "cs_csrf": csrf})
            assert r_no_csrf.status_code == 403

            # Viewer restriction
            r_viewer = client.post(
                "/api/auth/users",
                json={"username": "deploy_viewer", "password": "ViewerPass!123", "role": "Viewer"},
                headers=headers,
            )
            assert r_viewer.status_code == 200
            v_tok = client.post("/api/auth/login", json={"username": "deploy_viewer", "password": "ViewerPass!123"}).json()["access_token"]
            assert client.post("/api/replay/start", json={"dataset": "loghub", "event_limit": 3}, headers={"Authorization": f"Bearer {v_tok}"}).status_code == 403

            # 4. Deployment summary & Model registry & Knowledge search
            r_dep = client.get("/api/system/deployment", headers=headers)
            assert r_dep.status_code == 200 and r_dep.json()["security_posture"]["simulation_only_enforced"] is True
            r_reg = client.get("/api/models/registry", headers=headers)
            assert r_reg.status_code == 200 and r_reg.json()["active_version"] == "cicids2018-xgboost-v2.0-202612171641"

            t_rag0 = time.perf_counter()
            r_kb = client.post("/api/knowledge/search", json={"query": "T1110 brute force ssh", "top_k": 3}, headers=headers)
            rag_ms = round((time.perf_counter() - t_rag0) * 1000.0, 2)
            assert r_kb.status_code == 200 and len(r_kb.json().get("results", [])) > 0

            # 5. Controlled REPLAY -> Queue -> Investigation -> Approval -> Resumption -> executed=False -> PDF
            r_rep = client.post("/api/replay/start", json={"dataset": "loghub", "speed_events_per_sec": 50, "event_limit": 5}, headers=headers)
            assert r_rep.status_code == 200, f"replay start failed: {r_rep.status_code} {r_rep.text}"
            rep_body = r_rep.json()
            assert rep_body.get("mode_label") == "REPLAY"
            time.sleep(0.5)
            client.post("/api/replay/stop", headers=headers)

            t_inv0 = time.perf_counter()
            r_inv = client.post(
                "/api/investigations/start",
                json={
                    "objective": "Investigate REPLAY brute-force authentication events and check MITRE T1110",
                    "events": [
                        {
                            "timestamp": "2026-12-22T05:00:00+00:00",
                            "ip": "198.51.100.77",
                            "account": "deploy_svc",
                            "event": "login_failed",
                            "bytes": 1400,
                            "is_demo": True,
                            "mode_label": "REPLAY",
                        }
                    ],
                },
                headers=headers,
            )
            assert r_inv.status_code == 200
            inv_id = r_inv.json()["investigation_id"]

            inv_state = {}
            inv_status = ""
            for _ in range(90):
                r_st = client.get(f"/api/investigations/{inv_id}", headers=headers)
                assert r_st.status_code == 200
                inv_state = r_st.json()
                inv_status = str(inv_state.get("status") or inv_state.get("state", {}).get("current_status") or "")
                if inv_status in {"waiting_for_approval", "awaiting_approval", "completed", "failed"}:
                    break
                time.sleep(0.4)
            inv_ms = round((time.perf_counter() - t_inv0) * 1000.0, 2)
            assert inv_status in {"waiting_for_approval", "awaiting_approval", "completed"}, f"Unexpected status: {inv_status} {inv_state.get('error')}"

            # Approve pending recommendation if awaiting approval
            r_ap = client.get("/api/approvals", headers=headers)
            assert r_ap.status_code == 200
            pending = [a for a in r_ap.json().get("approvals", []) if a.get("status") == "Pending"]
            approved_executed_flag = None
            if pending:
                ap_id = pending[0]["approval_id"]
                r_dec = client.post(
                    f"/api/approvals/{ap_id}/decision",
                    json={"decision": "Approved", "analyst_id": "deploy_admin", "comments": "Verified Phase 8 deployment gate"},
                    headers=headers,
                )
                assert r_dec.status_code == 200
                dec_body = r_dec.json()
                approved_executed_flag = dec_body.get("executed")
                assert approved_executed_flag is False

            # PDF Report export
            r_pdf = client.get(f"/api/investigations/{inv_id}/report", headers=headers)
            assert r_pdf.status_code == 200 and r_pdf.content.startswith(b"%PDF")

            # Logout invalidates session
            assert client.post("/api/auth/logout", headers=headers).status_code == 200
            assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 401

        # 6. Simulated Restart Persistence Check (new TestClient against same SQLite DB)
        with TestClient(app_mod.app) as client2:
            r_st2 = client2.get("/api/auth/status")
            assert r_st2.status_code == 200 and r_st2.json()["users_initialized"] is True
            tok2 = client2.post("/api/auth/login", json={"username": "deploy_admin", "password": "DeployAdmin!123"}).json()["access_token"]
            r_inv_persisted = client2.get(f"/api/investigations/{inv_id}", headers={"Authorization": f"Bearer {tok2}"})
            assert r_inv_persisted.status_code == 200 and r_inv_persisted.json()["investigation_id"] == inv_id

        app_mod.shutdown_monitoring_services()
        app_mod.shutdown_job_managers()
        os.environ.clear()
        os.environ.update(orig_env)

    rss_peak_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
    total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    dep_ver = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "environment": "isolated_native_asgi_deployment_test",
        "probes_ok": True,
        "trusted_host_enforced": trusted_host_enforced,
        "bootstrap_single_use_enforced": True,
        "rbac_and_csrf_enforced": True,
        "logout_session_invalidation_verified": True,
        "replay_workflow_verified": True,
        "investigation_id": inv_id,
        "investigation_execution_mode": inv_state.get("execution_mode"),
        "simulation_only_executed_flag": approved_executed_flag,
        "pdf_report_verified": True,
        "restart_persistence_verified": True,
        "passed": True,
    }
    dep_perf = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "native_asgi_isolated_db",
        "container_startup_duration_s": None,
        "app_readiness_ms": ready_ms,
        "rag_search_latency_ms": rag_ms,
        "investigation_duration_ms": inv_ms,
        "total_verification_duration_ms": total_ms,
        "rss_start_mb": rss_start_mb,
        "rss_peak_mb": rss_peak_mb,
        "cpu_pct": psutil.cpu_percent(interval=0.1),
        "note": "Measured on native Windows host because Docker Engine daemon is inactive.",
    }
    (OUT_DIR / "deployment_verification.json").write_text(json.dumps(dep_ver, indent=2), encoding="utf-8")
    (OUT_DIR / "deployment_performance.json").write_text(json.dumps(dep_perf, indent=2), encoding="utf-8")
    print(json.dumps({"deployment_verification_passed": True, "execution_mode": inv_state.get("execution_mode"), "inv_ms": inv_ms}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
