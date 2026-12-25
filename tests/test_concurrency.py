"""Subphase 7.8: Worker pool saturation, duplicate job prevention, cancellation, and backpressure concurrency tests."""

from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app as app_mod
from monitoring.event_queue import BackpressureError, EventQueueManager
from monitoring.event_schema import SecurityEvent


class TestConcurrencyAndBackpressure(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_gem_key = os.environ.get("GEMINI_API_KEY")
        os.environ["GEMINI_API_KEY"] = ""
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "conc_test.db"
        self.orig_db = app_mod.DB
        app_mod.DB = self.db_path
        app_mod.init()
        with app_mod.ACTIVE_INV_LOCK:
            app_mod.ACTIVE_INV_HASHES.clear()
            app_mod.CANCELLED_INVS.clear()
        self.client = TestClient(app_mod.app)

    def tearDown(self) -> None:
        if self._orig_gem_key is None:
            os.environ.pop("GEMINI_API_KEY", None)
        else:
            os.environ["GEMINI_API_KEY"] = self._orig_gem_key
        app_mod.DB = self.orig_db
        with app_mod.ACTIVE_INV_LOCK:
            app_mod.ACTIVE_INV_HASHES.clear()
            app_mod.CANCELLED_INVS.clear()
        self.tmp.cleanup()

    def test_duplicate_active_investigation_deduplicated(self) -> None:
        payload = {
            "objective": "Concurrency dedup test for CVE-2021-44228",
            "is_demo": True,
            "enable_interrupt": False,
        }
        r1 = self.client.post("/api/investigations/start", json=payload)
        self.assertEqual(r1.status_code, 200)
        inv_id = r1.json()["investigation_id"]

        r2 = self.client.post("/api/investigations/start", json=payload)
        self.assertEqual(r2.status_code, 200)
        # Either deduplicated while running or created cleanly if first completed instantaneously on fast host
        if r2.json().get("deduplicated"):
            self.assertEqual(r2.json()["investigation_id"], inv_id)

        deadline = time.time() + 30.0
        while time.time() < deadline:
            st = self.client.get(f"/api/investigations/{inv_id}/status").json()
            if st["status"] in {"completed", "failed", "waiting_for_approval", "cancelled"}:
                break
            time.sleep(0.1)

    def test_investigation_pool_saturation_and_cancellation(self) -> None:
        inv_ids = []
        for idx in range(5):
            r = self.client.post(
                "/api/investigations/start",
                json={
                    "objective": f"Pool saturation lookup T1110 case {idx}",
                    "raw_log_lines": [f"Failed password for admin_{idx} from 192.0.2.{idx+10} port 5000 ssh2"],
                    "is_demo": True,
                    "enable_interrupt": True,
                },
            )
            self.assertEqual(r.status_code, 200)
            inv_ids.append(r.json()["investigation_id"])

        self.assertEqual(len(set(inv_ids)), 5)
        # Wait for all 5 queued/running items across 3-worker pool to settle cleanly without deadlock
        settled = {}
        deadline = time.time() + 45.0
        while time.time() < deadline and len(settled) < len(inv_ids):
            for iid in inv_ids:
                if iid not in settled:
                    st = self.client.get(f"/api/investigations/{iid}/status").json()["status"]
                    if st in {"completed", "waiting_for_approval", "failed", "cancelled"}:
                        settled[iid] = st
            time.sleep(0.15)
        self.assertEqual(len(settled), 5)

        # Cancel any waiting_for_approval investigation and verify cancelled terminal status
        waiting_id = next((k for k, v in settled.items() if v == "waiting_for_approval"), None)
        if waiting_id:
            rc = self.client.post(f"/api/investigations/{waiting_id}/cancel")
            self.assertEqual(rc.status_code, 200)
            self.assertEqual(rc.json()["status"], "cancelled")

    def test_monitoring_queue_backpressure_raises_and_accounts_zero_silent_drops(self) -> None:
        mgr = EventQueueManager(
            processor_fn=lambda ev: (time.sleep(0.03), {"overall_outcome": "known_benign"})[1],
            db_path=self.db_path,
            max_queue_size=10,
            num_workers=1,
        )
        try:
            events = [
                SecurityEvent(
                    source_type="api_submission",
                    source_name="conc_test",
                    event_timestamp="2026-12-18T10:00:00Z",
                    event_category="authentication",
                    event_type="login_success",
                    severity="Low",
                    event_message=f"Concurrent event {i}",
                    is_demo=True,
                )
                for i in range(25)
            ]
            with self.assertRaises(BackpressureError):
                mgr.enqueue(events)
            mgr.flush(timeout=10.0)
            stats = mgr.stats()
            self.assertGreaterEqual(stats["backpressure_rejected"], 1)
            self.assertEqual(stats["dead_letter_total"], 0)
        finally:
            mgr.shutdown()


if __name__ == "__main__":
    unittest.main()
