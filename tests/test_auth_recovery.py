"""Tests for secure local Administrator recovery CLI & PBKDF2-SHA256 rotation."""

from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from security.audit_logger import list_security_audit_logs
from security.auth import authenticate_user, bootstrap_admin, create_user, get_lockout_status, recover_admin_account
from security.session_manager import resolve_token


class TestAdminPasswordRecovery(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "recovery_auth.db"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_recover_existing_admin_revokes_sessions_clears_lockout_and_logs_audit(self) -> None:
        bootstrap_admin("admin", "OldStrongPass!123", db_path=self.db_path)
        sess = authenticate_user("admin", "OldStrongPass!123", db_path=self.db_path)
        old_tok = sess["access_token"]
        self.assertIsNotNone(resolve_token(old_tok, db_path=self.db_path))

        # Trigger lockout via 5 failed attempts
        for _ in range(5):
            with self.assertRaises(PermissionError):
                authenticate_user("admin", "WrongPass!123", db_path=self.db_path, client_ip="172.19.0.3")
        self.assertTrue(get_lockout_status("admin", client_ip="172.19.0.3", db_path=self.db_path)["locked"])

        # Recover password
        res = recover_admin_account("admin", "NewStrongPass!456", db_path=self.db_path)
        self.assertEqual(res["action"], "password_reset")
        self.assertEqual(res["role"], "Administrator")
        self.assertGreaterEqual(res["sessions_revoked"], 1)
        self.assertGreaterEqual(res["lockouts_cleared"], 1)

        # Old session revoked, lockout cleared, old password rejected, new password succeeds
        self.assertIsNone(resolve_token(old_tok, db_path=self.db_path))
        self.assertFalse(get_lockout_status("admin", client_ip="172.19.0.3", db_path=self.db_path)["locked"])
        with self.assertRaises(PermissionError):
            authenticate_user("admin", "OldStrongPass!123", db_path=self.db_path)
        new_sess = authenticate_user("admin", "NewStrongPass!456", db_path=self.db_path)
        self.assertEqual(new_sess["role"], "Administrator")

        logs = list_security_audit_logs(event_type="admin_password_recovery", db_path=self.db_path)
        self.assertGreaterEqual(logs["total"], 1)

    def test_recover_refuses_non_admin_escalation_and_can_provision_missing_admin(self) -> None:
        create_user("viewer_user", "ViewerPass!123", "Viewer", db_path=self.db_path)
        with self.assertRaises(PermissionError):
            recover_admin_account("viewer_user", "AttemptEscalation!123", db_path=self.db_path)

        res = recover_admin_account("admin", "ProvisionedPass!789", db_path=self.db_path, create_if_missing=True)
        self.assertEqual(res["action"], "admin_provisioned")
        sess = authenticate_user("admin", "ProvisionedPass!789", db_path=self.db_path)
        self.assertEqual(sess["role"], "Administrator")


if __name__ == "__main__":
    unittest.main()
