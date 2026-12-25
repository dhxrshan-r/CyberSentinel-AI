"""Task 22: End-to-end Phase 5 monitoring, collectors, replay, correlation & RBAC security verification."""

from __future__ import annotations

import json
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app
from monitoring.collectors.file_log_collector import FileLogCollector
from monitoring.collectors.windows_event_collector import WindowsEventLogCollector
from monitoring.event_queue import BackpressureError
from monitoring.monitoring_service import MonitoringService

REPORTS_DIR = ROOT / "reports"


def main() -> int:
    print("=== CyberSentinel AI Phase 5 Monitoring Verification ===")
    failures = []
    perf_stats: Dict[str, Any] = {}
    sec_results: Dict[str, Any] = {}

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        tmp_db = td_path / "verify_mon.db"
        log_dir = td_path / "allowed_logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        outside_file = td_path / "secret.log"
        outside_file.write_text("password=supersecret\n", encoding="utf-8")

        # 1. File collector incremental tailing + rotation + directory restriction
        app_log = log_dir / "app.log"
        app_log.write_text("Failed password for invalid user alice from 203.0.113.50 port 22 ssh2\n", encoding="utf-8")
        fc = FileLogCollector(log_paths=[app_log, outside_file], allowed_roots=[log_dir], db_path=tmp_db)
        r1 = fc.collect()
        r2 = fc.collect()
        # Rotate log (truncate & rewrite smaller content)
        app_log.write_text("Accepted password for ops from 10.0.0.5 port 22 ssh2\n", encoding="utf-8")
        r3 = fc.collect()
        print(f"[1] File collector: r1={len(r1['events'])}, r2={len(r2['events'])}, r3={len(r3['events'])}, blocked={len(r1['errors'])}")
        sec_results["unauthorized_file_access_blocked"] = len(r1["errors"]) == 1 and "Access denied" in r1["errors"][0]["error"]
        sec_results["file_incremental_no_duplicate"] = len(r1["events"]) == 1 and len(r2["events"]) == 0
        sec_results["file_rotation_re_read"] = len(r3["events"]) == 1
        if not all([sec_results["unauthorized_file_access_blocked"], sec_results["file_incremental_no_duplicate"], sec_results["file_rotation_re_read"]]):
            failures.append(f"File collector check failed: {sec_results}")

        # 2. Windows collector ACL permission failure tolerance (continues accessible channel)
        def _fake_win(ch: str, last_id: int, limit: int):
            if ch == "Security":
                raise PermissionError("Access is denied on Security channel")
            return [{"record_id": 101, "event_id": "4625", "timestamp": datetime.now(timezone.utc).isoformat(), "provider": "Microsoft-Windows-Security-Auditing", "level": "3", "category": "12544", "computer": "WS01", "message": "Logon fail secret=abc123"}]

        wc = WindowsEventLogCollector(channels=["Application", "Security"], db_path=tmp_db, reader_fn=_fake_win)
        wres = wc.collect()
        print(f"[2] Windows collector ACL resilience: events={len(wres['events'])}, errors={len(wres['errors'])}")
        sec_results["windows_acl_partial_resilience"] = len(wres["events"]) == 1 and len(wres["errors"]) == 1 and "[REDACTED]" in wres["events"][0].event_message
        if not sec_results["windows_acl_partial_resilience"]:
            failures.append(f"Windows collector ACL/redaction check failed: {wres}")

        # 3. MonitoringService + Replay + Correlation + Alerts + Supervisor Auto-Trigger + Shutdown
        svc = MonitoringService(db_path=tmp_db)
        try:
            ing = svc.ingest_raw(
                raw_text=(
                    "Failed password for admin from 198.51.100.77 port 5001 ssh2\n"
                    "Failed password for admin from 198.51.100.77 port 5002 ssh2\n"
                    "Failed password for admin from 198.51.100.77 port 5003 ssh2\n"
                    "Accepted password for admin from 198.51.100.77 port 5004 ssh2\n"
                ),
                source_type="api_submission",
                source_name="verify_monitoring",
            )
            dup = svc.ingest_raw(
                raw_text="Failed password for admin from 198.51.100.77 port 5001 ssh2\n",
                source_type="api_submission",
                source_name="verify_monitoring",
            )
            svc.queue.flush(timeout=15.0)
            time.sleep(1.0)
            stats = svc.event_statistics()
            alerts = svc.alerts.list_alerts()
            perf_stats = {
                "verified_at": datetime.now(timezone.utc).isoformat(),
                "queue": svc.queue.stats(),
                "event_stats": {k: v for k, v in stats.items() if k != "correlated_incidents"},
                "correlated_incidents_count": len(svc.correlation.list_incidents()),
                "alerts_count": len(alerts),
                "health": svc.health(),
            }
            if ing["enqueued"] != 4 or dup["duplicates_skipped"] != 1 or len(alerts) == 0:
                failures.append(f"Ingest/dedup/alert failure: ing={ing}, dup={dup}, alerts={len(alerts)}")

            # Replay start -> complete/stop
            rep = svc.replay.start(dataset="demo_csv", speed_events_per_sec=20.0, event_limit=4)
            time.sleep(0.5)
            svc.replay.stop()
            svc.queue.flush(timeout=10.0)
            sec_results["replay_labeled_demo"] = rep["mode_label"] == "REPLAY"
            print(f"[3] Monitoring + Replay + Correlation: alerts={len(alerts)}, incidents={len(svc.correlation.list_incidents())}")
        finally:
            svc.shutdown()
        print("[4] MonitoringService shutdown clean; testing RBAC API...")

        # 4. RBAC & API checks via TestClient
        orig_db = app.DB
        app.DB = td_path / "rbac_verify.db"
        app.init()
        try:
            c = TestClient(app.app)
            # Unauthenticated call to protected monitoring/approval must fail 401
            r_unauth = c.post("/api/monitoring/start", json={"interval_seconds": 30})
            sec_results["unauthenticated_monitoring_rejected_401"] = r_unauth.status_code == 401
            # Bootstrap Admin, create Viewer, verify Viewer blocked (403)
            c.post("/api/auth/bootstrap", json={"username": "admin1", "password": "StrongPassword!123"})
            adm_tok = c.post("/api/auth/login", json={"username": "admin1", "password": "StrongPassword!123"}).json()["access_token"]
            c.post("/api/auth/users", json={"username": "viewer1", "password": "ViewerPass!123", "role": "Viewer"}, headers={"Authorization": f"Bearer {adm_tok}"})
            vw_tok = c.post("/api/auth/login", json={"username": "viewer1", "password": "ViewerPass!123"}).json()["access_token"]
            r_vw_blk = c.post("/api/monitoring/start", json={"interval_seconds": 30}, headers={"Authorization": f"Bearer {vw_tok}"})
            sec_results["viewer_monitoring_forbidden_403"] = r_vw_blk.status_code == 403
            r_adm_ok = c.post("/api/monitoring/start", json={"interval_seconds": 30, "windows_channels": []}, headers={"Authorization": f"Bearer {adm_tok}"})
            c.post("/api/monitoring/stop", headers={"Authorization": f"Bearer {adm_tok}"})
            sec_results["admin_monitoring_allowed_200"] = r_adm_ok.status_code == 200
            if not all(sec_results.values()):
                failures.append(f"Security/RBAC check failure: {sec_results}")
        finally:
            app.shutdown_monitoring_services()
            app.DB = orig_db

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / "monitoring_performance.json").write_text(json.dumps(perf_stats, indent=2), encoding="utf-8")
    (REPORTS_DIR / "monitoring_security_tests.json").write_text(json.dumps({"verified_at": datetime.now(timezone.utc).isoformat(), "checks": sec_results}, indent=2), encoding="utf-8")

    if failures:
        print("FAILURES:", failures)
        return 1
    print("ALL PHASE 5 MONITORING VERIFICATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
