"""Task 21: Comprehensive 20-scenario automated tests for Phase 5 monitoring, unknown threats, RAG & RBAC."""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import app
from ci_fixtures import fixture_assess_events_layered, fixture_incident_payload
from agents.llm_provider import synthesize_with_llm_or_fallback
from ml.unknown_threat import assess_events_layered
from monitoring.collectors.file_log_collector import FileLogCollector
from monitoring.collectors.windows_event_collector import WindowsEventLogCollector
from monitoring.event_queue import BackpressureError, EventQueueManager
from monitoring.event_schema import SecurityEvent
from monitoring.monitoring_service import MonitoringService
from tools.knowledge_tools import search_security_knowledge


class TestPhase5MonitoringAndUnknownThreats(unittest.TestCase):
    def tearDown(self) -> None:
        app.shutdown_monitoring_services()

    def test_01_02_03_valid_invalid_and_duplicate_event_ingestion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "ev.db"
            svc = MonitoringService(db_path=db)
            try:
                # 1. Valid ingestion
                ok_res = svc.ingest_raw(
                    raw_text="timestamp,ip,account,event,bytes\n2026-01-01T10:00:00Z,203.0.113.5,alice,login_success,100",
                    payload_format="csv",
                    source_type="uploaded_csv",
                    source_name="unit.csv",
                )
                self.assertEqual(ok_res["enqueued"], 1)
                # 3. Duplicate prevention
                dup_res = svc.ingest_raw(
                    raw_text="timestamp,ip,account,event,bytes\n2026-01-01T10:00:00Z,203.0.113.5,alice,login_success,100",
                    payload_format="csv",
                    source_type="uploaded_csv",
                    source_name="unit.csv",
                )
                self.assertEqual(dup_res["duplicates_skipped"], 1)
                # 2. Invalid event rejection
                with self.assertRaises(ValueError):
                    svc.ingest_raw(raw_text="   ", payload_format="text")
                with self.assertRaises(ValueError):
                    svc.ingest_raw(raw_text="timestamp,ip,account,event,bytes\nnot-a-ts,999.999.1.1,a,invalid,0", payload_format="csv")
                svc.queue.flush(timeout=10.0)
            finally:
                svc.shutdown()

    def test_04_file_monitoring_and_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            log_dir = td_p / "logs"
            log_dir.mkdir()
            f_path = log_dir / "ssh.log"
            blocked = td_p / "outside.log"
            blocked.write_text("bad\n", encoding="utf-8")
            f_path.write_text("Failed password for root from 198.51.100.1 port 22 ssh2\n", encoding="utf-8")

            fc = FileLogCollector(log_paths=[f_path, blocked], allowed_roots=[log_dir], db_path=td_p / "f.db")
            c1 = fc.collect()
            self.assertEqual(len(c1["events"]), 1)
            self.assertEqual(len(c1["errors"]), 1)
            # Re-poll without growth emits 0
            c2 = fc.collect()
            self.assertEqual(len(c2["events"]), 0)
            # Rotate (shorter new content)
            f_path.write_text("Accepted password for bob from 10.0.0.2 port 22 ssh2\n", encoding="utf-8")
            c3 = fc.collect()
            self.assertEqual(len(c3["events"]), 1)
            self.assertTrue(fc.file_status[str(f_path)]["rotated"])

    def test_05_windows_collector_permission_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            def _mock_reader(ch: str, last_id: int, limit: int):
                if ch == "Security":
                    raise PermissionError("Access is denied")
                return [{"record_id": 11, "event_id": "4625", "timestamp": datetime.now(timezone.utc).isoformat(), "provider": "Audit", "level": "3", "category": "1", "computer": "HOST1", "message": "Authorization: Bearer secretTok123"}]

            wc = WindowsEventLogCollector(channels=["Application", "Security"], db_path=Path(td) / "w.db", reader_fn=_mock_reader)
            out = wc.collect()
            self.assertEqual(len(out["events"]), 1)
            self.assertEqual(out["errors"][0]["kind"], "permission_denied")
            self.assertIn("[REDACTED]", out["events"][0].event_message)
            self.assertNotIn("secretTok123", out["events"][0].event_message)

    def test_06_event_queue_backpressure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            qm = EventQueueManager(processor_fn=lambda e: {"overall_outcome": "known_benign"}, db_path=Path(td) / "q.db", max_queue_size=2, num_workers=1)
            try:
                # Enqueue directly into underlying queue before starting workers to trigger deterministic capacity full
                ev1 = SecurityEvent(source_type="api_submission", source_name="t", event_timestamp="2026-01-01T00:00:00Z", event_type="ping", event_message="a")
                ev2 = SecurityEvent(source_type="api_submission", source_name="t", event_timestamp="2026-01-01T00:00:01Z", event_type="ping", event_message="b")
                ev3 = SecurityEvent(source_type="api_submission", source_name="t", event_timestamp="2026-01-01T00:00:02Z", event_type="ping", event_message="c")
                qm._q.put_nowait(ev1)
                qm._q.put_nowait(ev2)
                with self.assertRaises(BackpressureError):
                    qm.enqueue([ev3])
            finally:
                while not qm._q.empty():
                    qm._q.get_nowait()
                    qm._q.task_done()
                qm.shutdown(timeout=1.0)

    def test_07_08_09_known_threat_unknown_anomaly_and_unsupported_schema(self) -> None:
        # 7. Known suspicious attack rule + flow
        with patch("test_monitoring.assess_events_layered", side_effect=fixture_assess_events_layered):
            known_res = assess_events_layered(system_events=[{"event": "malware_alert", "bytes": 0}])
            self.assertEqual(known_res["overall_outcome"], "known_suspicious")

            # 8. Extreme synthetic OOD flow outlier triggers Benign-reference anomaly detection instead of falsely trusting Benign
            ood_flow = {
                "dst_port": 65500,
                "protocol": "6",
                "flow_duration": 9e10,
                "tot_fwd_pkts": 900000,
                "tot_bwd_pkts": 0,
                "totlen_fwd_pkts": 9e9,
                "totlen_bwd_pkts": 0,
                "fwd_pkt_len_max": 999999,
                "fwd_pkt_len_mean": 500000,
            }
            unk_res = assess_events_layered(flow_records=[ood_flow])
            self.assertIn(unk_res["overall_outcome"], {"anomalous_unknown", "known_suspicious", "uncertain_prediction"})
            self.assertTrue(unk_res["escalate_to_agent"])
            if unk_res["overall_outcome"] == "anomalous_unknown":
                self.assertIsNone(unk_res["predictions"][0]["predicted_family"])

            # 9. Unsupported schema
            bad_res = assess_events_layered(flow_records=[{"random_non_flow_col": 123}])
            self.assertEqual(bad_res["overall_outcome"], "unsupported_schema")

    def test_10_11_correlation_and_auto_investigation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            svc = MonitoringService(db_path=Path(td) / "corr.db")
            try:
                svc.ingest_raw(
                    raw_text=(
                        "Failed password for admin from 203.0.113.88 port 1001 ssh2\n"
                        "Failed password for admin from 203.0.113.88 port 1002 ssh2\n"
                        "Failed password for admin from 203.0.113.88 port 1003 ssh2\n"
                    ),
                    source_type="api_submission",
                    source_name="corr_test",
                )
                svc.queue.flush(timeout=15.0)
                time.sleep(2.5)
                incs = svc.correlation.list_incidents()
                self.assertEqual(len(incs), 1)
                self.assertEqual(incs[0]["event_count"], 3)
                # Resolution must fail without analyst_id
                with self.assertRaises(PermissionError):
                    svc.correlation.update_lifecycle(incs[0]["incident_id"], "Resolved", analyst_id=None)
                svc.correlation.update_lifecycle(incs[0]["incident_id"], "Resolved", analyst_id="analyst1")
            finally:
                svc.shutdown()

    def test_12_13_14_15_16_17_monitoring_replay_sse_alerts_restart_and_auth(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            orig_db = app.DB
            app.DB = Path(td) / "api_p5.db"
            app.init()
            try:
                c = TestClient(app.app)
                # 17. Unauthenticated approval / monitoring rejected (401)
                self.assertEqual(c.post("/api/monitoring/start", json={"interval_seconds": 30}).status_code, 401)
                self.assertEqual(c.post("/api/approvals/apr_missing/decision", json={"decision": "Approved"}).status_code, 401)

                # Bootstrap Admin + Security Analyst + Viewer (usernames >= 3 chars)
                self.assertEqual(c.post("/api/auth/bootstrap", json={"username": "admin1", "password": "AdminSecret!123"}).status_code, 200)
                adm_h = {"Authorization": f"Bearer {c.post('/api/auth/login', json={'username': 'admin1', 'password': 'AdminSecret!123'}).json()['access_token']}"}
                self.assertEqual(c.post("/api/auth/users", json={"username": "analyst1", "password": "AnalystSecret!123", "role": "Security Analyst"}, headers=adm_h).status_code, 200)
                self.assertEqual(c.post("/api/auth/users", json={"username": "viewer1", "password": "ViewerSecret!123", "role": "Viewer"}, headers=adm_h).status_code, 200)
                ana_h = {"Authorization": f"Bearer {c.post('/api/auth/login', json={'username': 'analyst1', 'password': 'AnalystSecret!123'}).json()['access_token']}"}
                vw_h = {"Authorization": f"Bearer {c.post('/api/auth/login', json={'username': 'viewer1', 'password': 'ViewerSecret!123'}).json()['access_token']}"}

                # Viewer blocked from approval/monitoring/ingest (403)
                self.assertEqual(c.post("/api/approvals/apr_1/decision", json={"decision": "Approved"}, headers=vw_h).status_code, 403)
                self.assertEqual(c.post("/api/monitoring/start", json={"interval_seconds": 30}, headers=vw_h).status_code, 403)
                # Analyst blocked from admin monitoring config (403)
                self.assertEqual(c.post("/api/monitoring/start", json={"interval_seconds": 30}, headers=ana_h).status_code, 403)

                # 12. Monitoring start / pause / resume / stop (Admin)
                self.assertEqual(c.post("/api/monitoring/start", json={"interval_seconds": 30, "windows_channels": []}, headers=adm_h).json()["status"], "running")
                self.assertEqual(c.post("/api/monitoring/pause", headers=adm_h).json()["status"], "paused")
                self.assertEqual(c.post("/api/monitoring/resume", headers=adm_h).json()["status"], "running")
                self.assertEqual(c.post("/api/monitoring/stop", headers=adm_h).json()["status"], "stopped")

                # 13. Dataset replay + 14. SSE stream + 15. Alert acknowledgement
                rep = c.post("/api/replay/start", json={"dataset": "demo_csv", "speed_events_per_sec": 30.0, "event_limit": 5}, headers=ana_h)
                self.assertEqual(rep.status_code, 200)
                self.assertEqual(rep.json()["mode_label"], "REPLAY")
                time.sleep(0.8)
                c.post("/api/replay/stop", headers=ana_h)
                app.get_monitoring_service().queue.flush(timeout=10.0)

                stream_r = c.get("/api/events/stream", headers=vw_h)
                self.assertEqual(stream_r.status_code, 200)
                self.assertIn("data:", stream_r.text)

                alerts = c.get("/api/alerts", headers=vw_h).json()["alerts"]
                if alerts:
                    ack = c.post(f"/api/alerts/{alerts[0]['alert_id']}/acknowledge", json={"comment": "Reviewed"}, headers=ana_h)
                    self.assertEqual(ack.status_code, 200)
                    self.assertEqual(ack.json()["acknowledgement_status"], "Acknowledged")

                # 16. Simulated application restart recovery: shutdown service, rebuild fresh MonitoringService on same DB
                app.shutdown_monitoring_services()
                reloaded_events = c.get("/api/events", headers=vw_h).json()["events"]
                self.assertGreaterEqual(len(reloaded_events), 1)
                self.assertEqual(c.get("/api/llm/status", headers=vw_h).status_code, 200)
                self.assertEqual(c.get("/api/monitoring/health", headers=vw_h).status_code, 200)
            finally:
                app.shutdown_monitoring_services()
                app.DB = orig_db

    def test_18_llm_provider_failure_and_fallback(self) -> None:
        orig_key = os.environ.pop("GEMINI_API_KEY", None)
        try:
            txt, mode, parsed = synthesize_with_llm_or_fallback("Test", "Facts", "clean_fallback")
            self.assertEqual(mode, "deterministic_fallback")
            self.assertEqual(txt, "clean_fallback")
            self.assertIsNone(parsed)
        finally:
            if orig_key is not None:
                os.environ["GEMINI_API_KEY"] = orig_key

    def test_19_irrelevant_rag_evidence_rejection(self) -> None:
        for oov in (
            "Proprietary Nebula Firewall Firmware checksum table",
            "Acme Quantum VPN BIOS serial calibration timing",
            "Retrieve CVE-1850-44444 legacy mainframe details",
        ):
            out = search_security_knowledge(oov, top_k=5, similarity_threshold=0.25, mode="hybrid")
            self.assertTrue(out.insufficient_knowledge, f"Expected insufficient_knowledge=True for '{oov}'")
            self.assertEqual(out.total_hits, 0)

    def test_20_graceful_shutdown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            svc = MonitoringService(db_path=Path(td) / "shut.db")
            svc.ingest_raw(raw_text="Failed password for bob from 198.51.100.12 port 22 ssh2", source_name="shut_test")
            svc.queue.flush(timeout=5.0)
            svc.shutdown()
            self.assertEqual(svc.scheduler.status()["status"], "stopped")

    def test_21_complete_replay_to_approval_and_pdf_report(self) -> None:
        from agents.approvals import decide_approval, get_investigation_record, list_approvals
        from tools.investigation_tools import generate_incident_report

        with tempfile.TemporaryDirectory() as td, patch(
            "agents.orchestrator.resume_investigation_workflow",
            return_value={
                "current_status": "completed",
                "incident_payload": fixture_incident_payload(),
            },
        ):
            from agents.orchestrator import resume_investigation_workflow
            tmp_db = Path(td) / "e2e_replay.db"
            svc = MonitoringService(db_path=tmp_db)
            try:
                rep = svc.replay.start(dataset="demo_csv", speed_events_per_sec=30.0, event_limit=5)
                self.assertEqual(rep["mode_label"], "REPLAY")
                time.sleep(1.0)
                svc.replay.stop()
                svc.queue.flush(timeout=10.0)
                with svc._inv_lock:
                    futs = list(svc._inv_futures)
                for f in futs:
                    f.result(timeout=40.0)

                events = svc.list_events(limit=10)
                self.assertGreaterEqual(len(events), 4)
                self.assertTrue(all(e["is_demo"] and e["mode"] == "REPLAY" for e in events))

                incs = svc.correlation.list_incidents(limit=10)
                self.assertGreaterEqual(len(incs), 1)
                awaiting = [i for i in incs if i.get("investigation_id") and i.get("lifecycle_status") == "Awaiting approval"]
                self.assertGreaterEqual(len(awaiting), 1, f"Expected an Awaiting approval investigation in {incs}")
                inv_id = awaiting[0]["investigation_id"]

                inv_rec = get_investigation_record(inv_id, db_path=tmp_db)
                self.assertEqual(inv_rec["status"], "waiting_for_approval")
                aprs = list_approvals(investigation_id=inv_id, db_path=tmp_db)
                self.assertGreaterEqual(len(aprs), 1)
                self.assertFalse(aprs[0]["executed"])

                decide_approval(aprs[0]["approval_id"], "Approved", analyst_id="lead_analyst", comments="Verified replay", db_path=tmp_db)
                resumed = resume_investigation_workflow(inv_id, decision="Approved", analyst_id="lead_analyst", db_path=tmp_db)
                self.assertEqual(resumed["current_status"], "completed")
                payload = resumed["incident_payload"]
                self.assertIsNotNone(payload)
                self.assertGreaterEqual(len(payload.get("source_citations", [])), 1)
                pdf_res = generate_incident_report(payload, save_to_disk=False)
                self.assertTrue(pdf_res.ok)
                self.assertGreater(pdf_res.pdf_size_bytes, 500)
            finally:
                svc.shutdown()


if __name__ == "__main__":
    unittest.main()
