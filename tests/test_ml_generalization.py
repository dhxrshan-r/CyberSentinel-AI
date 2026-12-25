"""Subphase 7.10: Tests for feature engineering, calibration, unknown detection, drift, and model registry RBAC."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pandas as pd
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app as app_mod
import ml.model_registry as reg_mod
from ml.calibration import evaluate_binary_calibration, expected_calibration_error
from ml.drift_detection import compute_feature_reference_stats, detect_feature_drift
from ml.feature_engineering import ENGINEERED_FEATURE_NAMES, SHORTCUT_RISK_FEATURES, engineer_flow_features
from ml.unknown_threat import assess_events_layered
from security.auth import authenticate_user, bootstrap_admin, create_user


class TestMLGeneralizationAndRegistry(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "ml_reg_test.db"
        self.orig_db = app_mod.DB
        app_mod.DB = self.db_path
        app_mod.init()
        self.client = TestClient(app_mod.app)

    def tearDown(self) -> None:
        app_mod.DB = self.orig_db
        self.tmp.cleanup()

    def test_feature_engineering_and_shortcut_removal(self) -> None:
        df = pd.DataFrame(
            [
                {
                    "dst_port": 22,
                    "flow_duration": 0.0,
                    "tot_fwd_pkts": 0,
                    "tot_bwd_pkts": 0,
                    "totlen_fwd_pkts": 0.0,
                    "totlen_bwd_pkts": 0.0,
                    "pkt_len_min": 0.0,
                    "pkt_len_max": 0.0,
                },
                {
                    "dst_port": 443,
                    "flow_duration": 250000.0,
                    "tot_fwd_pkts": 12,
                    "tot_bwd_pkts": 8,
                    "totlen_fwd_pkts": 2400.0,
                    "totlen_bwd_pkts": 1600.0,
                    "pkt_len_min": 40.0,
                    "pkt_len_max": 512.0,
                },
            ]
        )
        out = engineer_flow_features(df, drop_shortcut_features=True)
        for col in ENGINEERED_FEATURE_NAMES:
            self.assertIn(col, out.columns)
            self.assertFalse(np.isnan(out[col].to_numpy()).any())
            self.assertFalse(np.isinf(out[col].to_numpy()).any())
        for sc in SHORTCUT_RISK_FEATURES:
            self.assertNotIn(sc, out.columns)

    def test_calibration_ece_brier_and_drift_detection(self) -> None:
        y = np.array([0, 0, 0, 0, 1, 1, 1, 1], dtype=int)
        p_good = np.array([0.05, 0.1, 0.08, 0.12, 0.92, 0.88, 0.95, 0.9], dtype=float)
        cal = evaluate_binary_calibration(y, p_good)
        self.assertLess(cal["brier_score"], 0.02)
        self.assertLess(cal["ece"], 0.15)
        self.assertGreaterEqual(len(cal["reliability_bins"]), 2)

        ece_only = expected_calibration_error(y, p_good, n_bins=5)
        self.assertIn("ece", ece_only)

        rng = np.random.default_rng(7)
        x_ref = rng.normal(loc=0.0, scale=1.0, size=(200, 3))
        x_shift = rng.normal(loc=4.5, scale=1.0, size=(200, 3))
        ref = compute_feature_reference_stats(x_ref, ["f1", "f2", "f3"], n_bins=8)
        drift = detect_feature_drift(x_shift, ["f1", "f2", "f3"], ref)
        self.assertEqual(drift["status"], "drift_alert")
        self.assertGreater(drift["max_psi"], 0.2)
        self.assertGreaterEqual(len(drift["top_drifted_features"]), 1)

    def test_unknown_threat_layered_outcomes(self) -> None:
        res_bad = assess_events_layered(flow_records=[{"random_bad_col": 123}])
        self.assertEqual(res_bad["overall_outcome"], "unsupported_schema")

        res_insuff = assess_events_layered(flow_records=[{"dst_port": 22, "protocol": "6", "flow_duration": None}])
        self.assertEqual(res_insuff["overall_outcome"], "insufficient_features")

        res_sys = assess_events_layered(
            system_events=[
                {"ip": "192.0.2.44", "account": "admin", "event": "login_failed", "bytes": 0, "ts": "2026-12-18T10:00:00Z"},
                {"ip": "192.0.2.44", "account": "admin", "event": "login_failed", "bytes": 0, "ts": "2026-12-18T10:01:00Z"},
                {"ip": "192.0.2.44", "account": "admin", "event": "login_failed", "bytes": 0, "ts": "2026-12-18T10:02:00Z"},
                {"ip": "192.0.2.44", "account": "admin", "event": "malware_alert", "bytes": 0, "ts": "2026-12-18T10:03:00Z"},
            ]
        )
        self.assertEqual(res_sys["overall_outcome"], "known_suspicious")
        self.assertGreaterEqual(len(res_sys["rule_findings"]), 1)

    def test_registry_checksum_verification_and_promotion_gate(self) -> None:
        base = {"unknown_recall_at_5pct_fpr": 0.50, "ece": 0.02}
        bad_cand = {"benign_fpr": 0.12, "f1_macro": 0.60, "unknown_recall_at_5pct_fpr": 0.20, "ece": 0.08}
        gate_fail = reg_mod.evaluate_promotion_criteria(bad_cand, base)
        self.assertFalse(gate_fail["passed"])
        self.assertGreaterEqual(len(gate_fail["reasons"]), 2)

        good_cand = {"benign_fpr": 0.01, "f1_macro": 0.85, "unknown_recall_at_5pct_fpr": 0.60, "ece": 0.01}
        gate_pass = reg_mod.evaluate_promotion_criteria(good_cand, base)
        self.assertTrue(gate_pass["passed"])

    def test_admin_only_model_promote_and_rollback_isolated_registry(self) -> None:
        # Copy minimal registry + models into temp dir to test promote/rollback safely without altering real artifacts
        tmp_models = Path(self.tmp.name) / "models"
        tmp_reg = tmp_models / "registry"
        tmp_models.mkdir(parents=True, exist_ok=True)
        for fname in [
            "threat_classifier.joblib",
            "anomaly_detector.joblib",
            "preprocessing_pipeline.joblib",
            "feature_schema.json",
            "label_mapping.json",
            "model_metadata.json",
            "evaluation_metrics.json",
        ]:
            src = ROOT / "models" / fname
            if src.exists():
                shutil.copy2(src, tmp_models / fname)

        cand_src = Path(self.tmp.name) / "cand_src"
        cand_src.mkdir(parents=True, exist_ok=True)
        for item in tmp_models.iterdir():
            if item.is_file():
                shutil.copy2(item, cand_src / item.name)
        cand_meta = json.loads((cand_src / "model_metadata.json").read_text(encoding="utf-8"))
        cand_meta["model_version"] = "cand-xgb-test-v7"
        (cand_src / "model_metadata.json").write_text(json.dumps(cand_meta), encoding="utf-8")

        with (
            patch.object(reg_mod, "ROOT", Path(self.tmp.name)),
            patch.object(reg_mod, "MODELS_DIR", tmp_models),
            patch.object(reg_mod, "REGISTRY_DIR", tmp_reg),
            patch.object(reg_mod, "REGISTRY_MANIFEST", tmp_reg / "registry_manifest.json"),
        ):
            reg_mod.ensure_baseline_registered()
            reg_mod.register_candidate_model(
                "cand-xgb-test-v7",
                cand_src,
                {"dataset": "cicids2018", "algorithm": "xgboost"},
                {"accuracy": 0.999, "f1_macro": 0.85, "benign_fpr": 0.005, "unknown_recall_at_5pct_fpr": 0.65, "ece": 0.01},
                {"calibrated": True, "method": "isotonic"},
            )

            bootstrap_admin("reg_admin", "AdminPass!123", db_path=self.db_path)
            create_user("reg_analyst", "AnalystPass!123", "Security Analyst", db_path=self.db_path)
            admin_tok = authenticate_user("reg_admin", "AdminPass!123", db_path=self.db_path)["access_token"]
            analyst_tok = authenticate_user("reg_analyst", "AnalystPass!123", db_path=self.db_path)["access_token"]

            # GET registry & calibration accessible to Analyst
            r_reg = self.client.get("/api/models/registry", headers={"Authorization": f"Bearer {analyst_tok}"})
            self.assertEqual(r_reg.status_code, 200)
            self.assertEqual(r_reg.json()["total_registered_versions"], 2)

            r_cal = self.client.get("/api/models/calibration", headers={"Authorization": f"Bearer {analyst_tok}"})
            self.assertEqual(r_cal.status_code, 200)
            self.assertTrue(r_cal.json()["available"])

            # Analyst forbidden from promoting or rolling back
            self.assertEqual(
                self.client.post("/api/models/cand-xgb-test-v7/promote", headers={"Authorization": f"Bearer {analyst_tok}"}).status_code,
                403,
            )
            self.assertEqual(
                self.client.post("/api/models/rollback", headers={"Authorization": f"Bearer {analyst_tok}"}).status_code,
                403,
            )

            # Tampered candidate checksum rejected cleanly
            bad_file = tmp_reg / "cand-xgb-test-v7" / "feature_schema.json"
            orig_bytes = bad_file.read_bytes()
            bad_file.write_text('{"tampered": true}', encoding="utf-8")
            r_tamp = self.client.post("/api/models/cand-xgb-test-v7/promote", headers={"Authorization": f"Bearer {admin_tok}"})
            self.assertEqual(r_tamp.status_code, 400)
            bad_file.write_bytes(orig_bytes)

            # Valid Administrator promotion and rollback succeed
            r_prom = self.client.post("/api/models/cand-xgb-test-v7/promote", headers={"Authorization": f"Bearer {admin_tok}"})
            self.assertEqual(r_prom.status_code, 200)
            self.assertEqual(r_prom.json()["active_version"], "cand-xgb-test-v7")

            r_rb = self.client.post("/api/models/rollback", headers={"Authorization": f"Bearer {admin_tok}"})
            self.assertEqual(r_rb.status_code, 200)
            self.assertNotEqual(r_rb.json()["active_version"], "cand-xgb-test-v7")


if __name__ == "__main__":
    unittest.main()
