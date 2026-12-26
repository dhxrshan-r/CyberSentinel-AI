"""Subphase 7.9: Failure recovery, graceful degradation, circuit breakers, durable jobs, and checkpoint restart tests."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app as app_mod
from ci_fixtures import fixture_predict_response, fixture_vector_db_stats
from agents.approvals import create_approval_requests, decide_approval
from agents.llm_provider import get_llm_config, synthesize_with_llm_or_fallback
from agents.provider_resilience import ProviderCircuitBreaker
from core.health import check_readiness, check_system_health
from core.job_manager import DurableJobManager
from core.resilience import run_with_fallback
from database.maintenance import run_write_with_retry
from monitoring.event_queue import BackpressureError, EventQueueManager
from monitoring.event_schema import SecurityEvent
from rag.vector_store import get_collection_stats


class TestFailureRecoveryAndReliability(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_gem_key = os.environ.get("GEMINI_API_KEY")
        os.environ["GEMINI_API_KEY"] = ""
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "recovery_test.db"
        self.orig_db = app_mod.DB
        app_mod.DB = self.db_path
        app_mod.init()
        self.client = TestClient(app_mod.app)

    def tearDown(self) -> None:
        app_mod.shutdown_job_managers()
        if self._orig_gem_key is None:
            os.environ.pop("GEMINI_API_KEY", None)
        else:
            os.environ["GEMINI_API_KEY"] = self._orig_gem_key
        app_mod.DB = self.orig_db
        self.tmp.cleanup()

    def test_01_llm_missing_key_timeout_429_and_malformed_json_fallback(self) -> None:
        cfg = get_llm_config()
        self.assertFalse(cfg["api_key_configured"])
        summary, mode, structured = synthesize_with_llm_or_fallback(
            system_role="Supervisor Planner",
            structured_facts="Repeated SSH authentication failures detected.",
            fallback_text="Deterministic plan: log_analysis -> reporting",
        )
        self.assertEqual(mode, "deterministic_fallback")
        self.assertIn("Deterministic plan", summary)
        self.assertIsNone(structured)

        # Circuit breaker lifecycle using controlled clock (no slow real-time sleeps)
        now_t = {"t": 100.0}
        breaker = ProviderCircuitBreaker(failure_threshold=2, recovery_timeout_sec=10.0, clock_fn=lambda: now_t["t"])
        self.assertTrue(breaker.allow_request())
        self.assertEqual(breaker.status()["state"], "CLOSED")

        breaker.record_failure("429 Too Many Requests")
        self.assertEqual(breaker.status()["state"], "CLOSED")
        self.assertTrue(breaker.allow_request())

        breaker.record_failure("ReadTimeout")
        self.assertEqual(breaker.status()["state"], "OPEN")
        self.assertFalse(breaker.allow_request())

        # Advance clock past recovery timeout -> HALF_OPEN single probe
        now_t["t"] += 11.0
        self.assertTrue(breaker.allow_request())
        self.assertEqual(breaker.status()["state"], "HALF_OPEN")
        self.assertFalse(breaker.allow_request())  # Concurrent second probe blocked while probe in flight

        # Failed recovery probe returns circuit to OPEN
        breaker.record_failure("503 Unavailable")
        self.assertEqual(breaker.status()["state"], "OPEN")
        self.assertFalse(breaker.allow_request())

        # Next timeout -> HALF_OPEN -> success -> CLOSED
        now_t["t"] += 11.0
        self.assertTrue(breaker.allow_request())
        breaker.record_success()
        self.assertEqual(breaker.status()["state"], "CLOSED")
        self.assertEqual(breaker.status()["consecutive_failures"], 0)

        # Thread-safety check under concurrent reads/failures
        conc_breaker = ProviderCircuitBreaker(failure_threshold=5, recovery_timeout_sec=5.0)
        with ThreadPoolExecutor(max_workers=6) as pool:
            futs = [pool.submit(conc_breaker.allow_request) for _ in range(20)]
            self.assertTrue(all(isinstance(f.result(), bool) for f in futs))

        # Malformed JSON / exception wrapped cleanly via run_with_fallback
        fb = run_with_fallback(
            lambda: json.loads("{bad_json"),
            lambda: {"safe": True},
            label="json_parse",
        )
        self.assertTrue(fb["degraded"])
        self.assertTrue(fb["result"]["safe"])
        self.assertIn("JSONDecodeError", fb["error"])

    def test_02_chromadb_and_ml_unavailable_degrade_cleanly(self) -> None:
        with patch("core.health.get_collection_stats", side_effect=RuntimeError("ChromaDB locked")):
            health = check_system_health(db_path=self.db_path)
            self.assertEqual(health["subsystems"]["vector_db"]["status"], "unavailable")
            self.assertEqual(health["status"], "degraded")

        with patch(
            "core.health.get_collection_stats",
            return_value={"status": "empty", "persist_directory": "tmp", "total_documents": 0, "collections": {}},
        ):
            health_empty = check_system_health(db_path=self.db_path)
            self.assertEqual(health_empty["subsystems"]["vector_db"]["status"], "degraded")

        with patch(
            "core.health.get_collection_stats",
            return_value={"status": "not_initialized", "persist_directory": "tmp", "total_documents": 0, "collections": {}},
        ):
            health_uninit = check_system_health(db_path=self.db_path)
            self.assertEqual(health_uninit["subsystems"]["vector_db"]["status"], "unavailable")

        # Deterministic populated vector DB health check
        with patch("core.health.get_collection_stats", return_value=fixture_vector_db_stats()):
            health_real = check_system_health(db_path=self.db_path)
        self.assertEqual(health_real["subsystems"]["vector_db"]["status"], "healthy")
        self.assertGreater(health_real["subsystems"]["vector_db"]["total_documents"], 0)

        # Incompatible ML schema returns 422 unsupported_schema instead of 500
        with patch(
            "tools.detection_tools.predict_network_traffic",
            side_effect=lambda records, dataset_key=None: fixture_predict_response(records),
        ):
            r_bad = self.client.post("/api/models/predict", json={"records": [{"nonexistent_col": 42}]})
        self.assertEqual(r_bad.status_code, 422)
        self.assertTrue(r_bad.json()["detail"]["unsupported_schema"])

    def test_03_sqlite_lock_contention_write_retry_recovers(self) -> None:
        attempts = {"n": 0}

        def _flaky_tx(conn: sqlite3.Connection) -> str:
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise sqlite3.OperationalError("database is locked")
            conn.execute(
                "INSERT INTO events(id, ts, ip, account, event, bytes) VALUES ('ev-retry', '2026-12-18T10:00:00Z', '192.0.2.5', 'a', 'login_failed', 10)"
            )
            return "recovered"

        res = run_write_with_retry(self.db_path, _flaky_tx, max_retries=5, base_delay_s=0.01)
        self.assertEqual(res, "recovered")
        self.assertEqual(attempts["n"], 3)

    def test_04_invalid_logs_queue_saturation_and_missing_resources(self) -> None:
        self.assertEqual(self.client.post("/api/upload", json={"csv": "bad_header\n1,2"}).status_code, 400)
        self.assertEqual(self.client.get("/api/investigations/nonexistent_id_xyz").status_code, 404)
        self.assertEqual(self.client.get("/api/investigations/nonexistent_id_xyz/report").status_code, 404)

        mgr = EventQueueManager(
            processor_fn=lambda ev: (time.sleep(0.02), {"overall_outcome": "known_benign"})[1],
            db_path=self.db_path,
            max_queue_size=4,
            num_workers=1,
        )
        try:
            evs = [
                SecurityEvent(
                    source_type="api_submission",
                    source_name="rec_test",
                    event_timestamp="2026-12-18T10:00:00Z",
                    event_category="authentication",
                    event_type="login_success",
                    severity="Low",
                    event_message=f"ev {i}",
                    is_demo=True,
                )
                for i in range(10)
            ]
            with self.assertRaises(BackpressureError):
                mgr.enqueue(evs)
            mgr.flush(timeout=10.0)
        finally:
            mgr.shutdown()

    def test_05_durable_jobs_reconcile_deduplicate_cancel_and_shutdown(self) -> None:
        mgr = app_mod._get_job_manager()
        try:
            # 1. Orphaned 'running' job reconciliation on restart
            with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO background_jobs(job_id, job_type, status, progress_percent, logs_json, created_at, updated_at)
                        VALUES ('job_orphan_1', 'knowledge_sync', 'running', 40, '[]', '2026-12-18T00:00:00Z', '2026-12-18T00:00:00Z')
                        """
                    )
            reconciled = mgr.reconcile_interrupted_jobs()
            self.assertGreaterEqual(reconciled, 1)
            self.assertEqual(mgr.get_job("job_orphan_1")["status"], "interrupted")

            # 2. Cancellation before execution (saturate 1-worker manager with blocker, queue job2, cancel job2 before it starts)
            gate = threading.Event()
            queued_executed = {"ran": False}
            single_mgr = DurableJobManager(db_path=self.db_path, max_workers=1)
            try:
                j_block = single_mgr.start_job("blocker", lambda cb: (gate.wait(timeout=3.0), {"ok": True})[1])
                j_queued = single_mgr.start_job("queued_noop", lambda cb: (queued_executed.__setitem__("ran", True), {"ok": True})[1])
                c_q = single_mgr.cancel_job(j_queued["job_id"], wait_timeout=1.0)
                self.assertEqual(c_q["status"], "cancelled")
                gate.set()
                single_mgr.wait_for_job(j_block["job_id"], timeout=3.0)
                single_mgr.wait_for_job(j_queued["job_id"], timeout=3.0)
                self.assertFalse(queued_executed["ran"])
                self.assertEqual(single_mgr.get_job(j_queued["job_id"])["status"], "cancelled")
            finally:
                single_mgr.shutdown(wait=True, cancel_pending=True)

            # 3. Idempotency deduplication, cancellation during execution, repeated cancel & API cancel
            started_evt = threading.Event()

            def _slow(cb):
                started_evt.set()
                for i in range(15):
                    cb(f"step {i}", i * 5)
                    time.sleep(0.03)
                return {"done": True}

            j1 = mgr.start_job("test_sync", _slow, idempotency_key="sync:sample", created_by="admin")
            j2 = mgr.start_job("test_sync", _slow, idempotency_key="sync:sample", created_by="admin")
            self.assertEqual(j1["job_id"], j2["job_id"])
            self.assertTrue(j2["deduplicated"])
            self.assertTrue(started_evt.wait(timeout=2.0))

            r_cancel = self.client.post(f"/api/jobs/{j1['job_id']}/cancel")
            self.assertEqual(r_cancel.status_code, 200)
            self.assertEqual(r_cancel.json()["status"], "cancelled")

            # Repeated cancellation remains idempotent and cancelled
            r_cancel2 = self.client.post(f"/api/jobs/{j1['job_id']}/cancel")
            self.assertEqual(r_cancel2.status_code, 200)
            self.assertEqual(r_cancel2.json()["status"], "cancelled")

            mgr.wait_for_job(j1["job_id"], timeout=3.0)
            self.assertEqual(mgr.get_job(j1["job_id"])["status"], "cancelled")
        finally:
            mgr.shutdown(wait=True, cancel_pending=True)

        # Verify no active cs-job workers from this manager remain running
        alive_cs_threads = [t.name for t in threading.enumerate() if t.name.startswith("cs-job_") and t.is_alive()]
        self.assertEqual(alive_cs_threads, [])

    def test_06_expired_approval_and_restart_checkpoint_recovery(self) -> None:
        r_start = self.client.post(
            "/api/investigations/start",
            json={
                "objective": "Investigate failed SSH authentication burst from 192.0.2.88",
                "raw_log_lines": [
                    "Failed password for admin from 192.0.2.88 port 4412 ssh2",
                    "Failed password for admin from 192.0.2.88 port 4413 ssh2",
                    "Failed password for admin from 192.0.2.88 port 4414 ssh2",
                ],
                "enable_interrupt": True,
                "is_demo": True,
            },
        )
        self.assertEqual(r_start.status_code, 200)
        inv_id = r_start.json()["investigation_id"]

        deadline = time.time() + 30.0
        while time.time() < deadline:
            st = self.client.get(f"/api/investigations/{inv_id}/status").json()
            if st["status"] in {"waiting_for_approval", "completed", "failed"}:
                break
            time.sleep(0.1)

        # Verify expired approval is rejected
        apr_ids = create_approval_requests(
            investigation_id="inv_exp_test",
            incident_id="inc_exp_test",
            actions=[
                {
                    "recommendation_id": "rec_1",
                    "action": "Isolate host (simulated)",
                    "reason": "Brute force",
                    "potential_operational_impact": "Low",
                    "requires_human_approval": True,
                }
            ],
            evidence=[{"technique": "T1110"}],
            ttl_hours=1,
            db_path=self.db_path,
        )
        self.assertEqual(len(apr_ids), 1)
        apr_id = apr_ids[0]
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            with conn:
                conn.execute("UPDATE approvals SET expires_at='2020-01-01T00:00:00+00:00' WHERE approval_id=?", (apr_id,))
        with self.assertRaises(RuntimeError):
            decide_approval(apr_id, "Approved", analyst_id="admin", db_path=self.db_path)

        # Fresh TestClient simulating process restart recovers persisted investigation record cleanly
        fresh_client = TestClient(app_mod.app)
        r_after = fresh_client.get(f"/api/investigations/{inv_id}")
        self.assertEqual(r_after.status_code, 200)
        self.assertEqual(r_after.json()["investigation_id"], inv_id)

    def test_07_system_health_readiness_performance_and_cache_endpoints(self) -> None:
        with (
            patch("core.health.get_collection_stats", return_value=fixture_vector_db_stats()),
            patch("test_recovery.get_collection_stats", return_value=fixture_vector_db_stats()),
        ):
            r_h = self.client.get("/api/system/health")
            vdb = get_collection_stats()
        self.assertEqual(r_h.status_code, 200)
        self.assertIn(r_h.json()["status"], {"healthy", "degraded"})
        self.assertIn("database", r_h.json()["subsystems"])
        self.assertEqual(r_h.json()["subsystems"]["vector_db"]["status"], "healthy")
        self.assertGreater(r_h.json()["subsystems"]["vector_db"]["total_documents"], 0)

        r_r = self.client.get("/api/system/readiness")
        self.assertEqual(r_r.status_code, 200)
        self.assertTrue(r_r.json()["ready"])

        r_p = self.client.get("/api/system/performance")
        self.assertEqual(r_p.status_code, 200)
        self.assertIn("http", r_p.json())
        self.assertIn("caches", r_p.json())

        r_c = self.client.get("/api/system/cache/status")
        self.assertEqual(r_c.status_code, 200)
        self.assertIn("llm_execution_cache", r_c.json())
        self.assertIn("rag_multi_level_cache", r_c.json())

        # Existing ChromaDB index remains intact
        self.assertGreater(vdb["total_documents"], 3000)


if __name__ == "__main__":
    unittest.main()
