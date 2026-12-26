"""Subphase 8.10: Production Configuration, Container Artifacts, Backup/Restore & Demo Isolation Tests."""

from __future__ import annotations

import json
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app as app_mod
from deploy.scripts import init_artifacts as init_artifacts_mod
from core.config import get_cookie_secure, get_deployment_summary, inject_env_secrets_from_files, validate_runtime_config
from database.backup import create_online_backup, restore_and_verify_backup
from monitoring.collectors.windows_event_collector import WindowsEventLogCollector


class TestPhase8Deployment(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test_deploy.db"
        self.orig_db = app_mod.DB
        app_mod.DB = self.db_path
        app_mod.init()
        self.client = TestClient(app_mod.app)

    def tearDown(self) -> None:
        app_mod.shutdown_monitoring_services()
        app_mod.shutdown_job_managers()
        app_mod.DB = self.orig_db
        self.tmp.cleanup()

    def test_production_config_blocks_real_responses_and_wildcard_cors(self) -> None:
        with patch.dict(os.environ, {"APP_ENV": "production", "ENABLE_REAL_RESPONSES": "true"}):
            with self.assertRaises(RuntimeError):
                validate_runtime_config()

        with patch.dict(os.environ, {"APP_ENV": "production", "CORS_ALLOWED_ORIGINS": "*", "ENABLE_REAL_RESPONSES": "false"}):
            with self.assertRaises(RuntimeError):
                validate_runtime_config()

    def test_secret_file_injection_and_cookie_secure_flag(self) -> None:
        sec_file = Path(self.tmp.name) / "gemini_secret.txt"
        sec_file.write_text("dummy_secret_value_from_file\n", encoding="utf-8")
        with patch.dict(os.environ, {"GEMINI_API_KEY": "", "GEMINI_API_KEY_FILE": str(sec_file)}):
            inject_env_secrets_from_files()
            self.assertEqual(os.environ.get("GEMINI_API_KEY"), "dummy_secret_value_from_file")

        with patch.dict(os.environ, {"COOKIE_SECURE": "true"}):
            self.assertTrue(get_cookie_secure("http"))
        with patch.dict(os.environ, {"COOKIE_SECURE": "false", "PUBLIC_BASE_URL": "http://127.0.0.1:8012"}):
            self.assertFalse(get_cookie_secure("http"))

    def test_container_healthz_readyz_and_trusted_host(self) -> None:
        hz = self.client.get("/healthz")
        self.assertEqual(hz.status_code, 200)
        self.assertTrue(hz.json()["simulation_only"])

        rz = self.client.get("/readyz")
        self.assertEqual(rz.status_code, 200)
        self.assertTrue(rz.json()["ready"])

        bad = self.client.get("/healthz", headers={"Host": "evil.attacker.example"})
        self.assertEqual(bad.status_code, 400)

    def test_platform_aware_windows_collector_non_windows_behavior(self) -> None:
        collector = WindowsEventLogCollector(channels=["Application"], db_path=self.db_path)
        with patch("monitoring.collectors.windows_event_collector.os.name", "posix"):
            out = collector.collect()
        self.assertEqual(out["events"], [])
        self.assertEqual(out["channel_status"]["Application"]["status"], "unsupported_on_platform")

    def test_deployment_summary_and_artifact_init_checksums(self) -> None:
        summary = get_deployment_summary()
        self.assertTrue(summary["security_posture"]["simulation_only_enforced"])
        self.assertFalse(summary["security_posture"]["executed_flag_invariant"])

        fixture_root = Path(self.tmp.name) / "artifact_fixture"
        models_dir = fixture_root / "models"
        registry_dir = models_dir / "registry"
        registry_dir.mkdir(parents=True, exist_ok=True)
        artifact = registry_dir / "artifact.bin"
        artifact.write_bytes(b"ci-fixture")
        manifest = {
            "active_version": "ci-fixture",
            "models": {
                "ci-fixture": {
                    "artifact_dir": str(registry_dir),
                    "artifact_checksums": {"artifact.bin": hashlib.sha256(artifact.read_bytes()).hexdigest()},
                }
            },
        }
        reg_path = registry_dir / "registry_manifest.json"
        reg_path.write_text(json.dumps(manifest), encoding="utf-8")
        storage_paths = {
            "database_path": self.db_path,
            "chroma_persist_directory": fixture_root / "vector_db" / "chromadb",
            "models_directory": models_dir,
            "model_registry_path": reg_path,
            "reports_directory": fixture_root / "reports",
            "backups_directory": fixture_root / "backups",
        }
        with (
            patch.object(init_artifacts_mod, "get_storage_paths", return_value=storage_paths),
            patch.object(init_artifacts_mod, "validate_runtime_config", return_value={"app_env": "test"}),
        ):
            init_res = init_artifacts_mod.verify_and_initialize_artifacts(init_demo_fixture=False)
        self.assertTrue(init_res["ok"])
        self.assertTrue(init_res["ml_artifacts"]["checksums_ok"])

    def test_isolated_backup_restore_and_demo_manifest(self) -> None:
        import sqlite3
        with sqlite3.connect(self.db_path) as src_conn:
            src_tables = int(src_conn.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchone()[0])
        bak = create_online_backup(self.db_path, backup_dir=Path(self.tmp.name) / "baks", label="unittest")
        self.assertEqual(bak["integrity_check"], "ok")
        restored = Path(self.tmp.name) / "restored.db"
        res = restore_and_verify_backup(Path(bak["backup_path"]), restored)
        self.assertEqual(res["integrity_check"], "ok")
        self.assertEqual(res["table_count"], src_tables)
        self.assertGreaterEqual(res["table_count"], 10)

        manifest = json.loads((ROOT / "demo" / "demo_manifest.json").read_text(encoding="utf-8"))
        self.assertTrue(manifest["simulation_only_enforced"])
        self.assertEqual(len(manifest["scenarios"]), 5)


if __name__ == "__main__":
    unittest.main()
