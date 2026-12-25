"""Subphase 7.6 automated database WAL, migration, concurrency, backup, and retention tests."""

from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app as app_mod
from database.backup import create_online_backup, restore_and_verify_backup
from database.maintenance import cleanup_retention, get_database_status, open_sqlite, run_write_with_retry
from database.migrations.manager import apply_migrations, get_applied_migrations
from monitoring.monitoring_service import MonitoringService


class TestDatabaseOptimization(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "db_opt_test.db"
        self.orig_db = app_mod.DB
        app_mod.DB = self.db_path
        app_mod.init()
        svc = MonitoringService(db_path=self.db_path)
        svc.shutdown()
        apply_migrations(self.db_path)

    def tearDown(self) -> None:
        app_mod.DB = self.orig_db
        self.tmp.cleanup()

    def test_wal_mode_and_composite_indexes_active(self) -> None:
        status = get_database_status(self.db_path)
        self.assertTrue(status["exists"])
        self.assertEqual(status["pragmas"]["journal_mode"].lower(), "wal")
        self.assertGreaterEqual(status["pragmas"]["busy_timeout_ms"], 5000)
        self.assertEqual(status["pragmas"]["foreign_keys"], 1)
        self.assertEqual(str(status["quick_check"]).lower(), "ok")
        self.assertIn("idx_alert_sev_ts", status["indexes"])
        self.assertIn("idx_inv_status_upd", status["indexes"])
        self.assertGreaterEqual(len(get_applied_migrations(self.db_path)), 1)

    def test_explain_query_plan_uses_composite_index(self) -> None:
        with closing(open_sqlite(self.db_path)) as conn:
            plan = conn.execute(
                "EXPLAIN QUERY PLAN SELECT alert_id FROM monitoring_alerts WHERE severity='Critical' ORDER BY detection_timestamp DESC LIMIT 10"
            ).fetchall()
            plan_txt = " ".join(str(r[-1]) for r in plan).upper()
            self.assertIn("INDEX", plan_txt)

    def test_concurrent_writes_with_retry_succeed_without_lock_failures(self) -> None:
        def _insert_worker(idx: int) -> None:
            def _tx(conn: sqlite3.Connection) -> None:
                conn.execute(
                    "INSERT INTO events(id, ts, ip, account, event, bytes) VALUES (?, ?, ?, ?, ?, ?)",
                    (f"ev-thread-{idx}", "2026-12-18T00:00:00Z", "192.0.2.1", "u1", "login_failed", 100),
                )

            run_write_with_retry(self.db_path, _tx)

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(_insert_worker, range(40)))

        status = get_database_status(self.db_path)
        self.assertEqual(status["row_counts"]["events"], 40)

    def test_online_backup_restore_and_dry_run_retention(self) -> None:
        def _seed(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO events(id, ts, ip, account, event, bytes) VALUES ('ev-keep', '2026-12-18T00:00:00Z', '192.0.2.2', 'admin', 'login_failed', 50)"
            )

        run_write_with_retry(self.db_path, _seed)
        bak_dir = Path(self.tmp.name) / "backups"
        bak = create_online_backup(self.db_path, backup_dir=bak_dir, label="unit")
        self.assertEqual(str(bak["integrity_check"]).lower(), "ok")
        self.assertGreater(bak["size_bytes"], 0)

        restored_db = Path(self.tmp.name) / "restored.db"
        res = restore_and_verify_backup(Path(bak["backup_path"]), restored_db)
        self.assertEqual(str(res["integrity_check"]).lower(), "ok")
        restored_status = get_database_status(restored_db)
        self.assertEqual(restored_status["row_counts"]["events"], 1)

        dry = cleanup_retention(self.db_path, dry_run=True)
        self.assertTrue(dry["dry_run"])


if __name__ == "__main__":
    unittest.main()
