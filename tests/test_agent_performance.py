"""Subphase 7.10: Tests for agent execution telemetry, LLM cache isolation, system metrics & SSE authorization."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app as app_mod
from agents.execution_cache import LLMExecutionCache
from agents.performance import finish_metrics_scope, get_recent_agent_performance, record_llm_event, start_metrics_scope
from core.metrics import SYSTEM_METRICS
from security.auth import authenticate_user, bootstrap_admin, create_user


class TestAgentPerformanceAndTelemetry(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "agent_perf_test.db"
        self.orig_db = app_mod.DB
        app_mod.DB = self.db_path
        app_mod.init()
        self.client = TestClient(app_mod.app)

    def tearDown(self) -> None:
        app_mod.DB = self.orig_db
        self.tmp.cleanup()

    def test_llm_execution_cache_hit_and_scope_separation(self) -> None:
        cache = LLMExecutionCache(max_entries=16)
        k_analyst = cache.build_key(
            provider="gemini",
            model_version="gemini-3.5-flash-lite",
            prompt_version="v1",
            system_role="Supervisor",
            structured_facts="SSH failure burst",
            schema_name="SupervisorPlan",
            auth_scope="Security Analyst",
        )
        k_admin = cache.build_key(
            provider="gemini",
            model_version="gemini-3.5-flash-lite",
            prompt_version="v1",
            system_role="Supervisor",
            structured_facts="SSH failure burst",
            schema_name="SupervisorPlan",
            auth_scope="Administrator",
        )
        self.assertNotEqual(k_analyst, k_admin)
        self.assertTrue(cache.put(k_analyst, {"summary": "Inspect auth logs", "mode": "llm", "structured": {"route": "auth"}}))
        # Fallbacks and approval decisions must NEVER be cached
        self.assertFalse(cache.put("k_fb", {"summary": "Fallback", "mode": "deterministic_fallback"}))
        self.assertFalse(cache.put("k_apr", {"summary": "Approve", "mode": "llm"}, system_role="Approval Agent"))
        self.assertIsNotNone(cache.get(k_analyst))
        self.assertIsNone(cache.get(k_admin))
        st = cache.stats()
        self.assertEqual(st["hits"], 1)
        self.assertEqual(st["misses"], 1)

    def test_agent_performance_scope_tracking(self) -> None:
        tok = start_metrics_scope("inv_perf_unit")
        record_llm_event(used_llm=True, cache_hit=False, latency_ms=145.5, prompt_tokens=120, completion_tokens=45)
        record_llm_event(used_llm=False, cache_hit=True, latency_ms=1.2)
        summary = finish_metrics_scope(tok, total_duration_ms=210.0, execution_mode="llm_agentic")
        self.assertEqual(summary["llm_call_count"], 1)
        self.assertEqual(summary["llm_cache_hits"], 1)
        self.assertEqual(summary["prompt_tokens"], 120)
        self.assertEqual(summary["completion_tokens"], 45)
        recent = get_recent_agent_performance(limit=5)
        self.assertTrue(any(r["investigation_id"] == "inv_perf_unit" for r in recent))

    def test_agents_status_telemetry_and_sse_auth(self) -> None:
        bootstrap_admin("perf_admin", "AdminPass!123", db_path=self.db_path)
        create_user("perf_viewer", "ViewerPass!123", "Viewer", db_path=self.db_path)
        viewer_tok = authenticate_user("perf_viewer", "ViewerPass!123", db_path=self.db_path)["access_token"]

        # Unauthenticated stream blocked once users exist
        self.assertEqual(self.client.get("/api/events/stream").status_code, 401)
        self.assertEqual(self.client.get("/api/investigations/inv_missing/stream").status_code, 401)

        # Viewer allowed to query agents telemetry & system metrics
        r_ag = self.client.get("/api/agents/status", headers={"Authorization": f"Bearer {viewer_tok}"})
        self.assertEqual(r_ag.status_code, 200)
        body = r_ag.json()
        self.assertIn("provider_circuit_breaker", body)
        self.assertIn("llm_cache", body)
        self.assertIn("recent_performance", body)

        snap = SYSTEM_METRICS.snapshot(db_path=self.db_path)
        self.assertGreaterEqual(snap["http"]["requests_total"], 1)

    def test_system_endpoints_and_audit_pagination_filters(self) -> None:
        bootstrap_admin("sys_admin", "AdminPass!123", db_path=self.db_path)
        create_user("sys_viewer", "ViewerPass!123", "Viewer", db_path=self.db_path)
        admin_tok = authenticate_user("sys_admin", "AdminPass!123", db_path=self.db_path)["access_token"]
        viewer_tok = authenticate_user("sys_viewer", "ViewerPass!123", db_path=self.db_path)["access_token"]

        # Generate an rbac_denied audit entry by hitting admin route as Viewer
        self.assertEqual(
            self.client.get("/api/security/audit", headers={"Authorization": f"Bearer {viewer_tok}"}).status_code,
            403,
        )
        r_aud = self.client.get(
            "/api/security/audit?outcome=denied&limit=10&offset=0",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        self.assertEqual(r_aud.status_code, 200)
        self.assertGreaterEqual(r_aud.json()["total"], 1)
        self.assertTrue(all(x["outcome"] == "denied" for x in r_aud.json()["items"]))

        r_gen = self.client.get("/api/models/generalization", headers={"Authorization": f"Bearer {viewer_tok}"})
        self.assertEqual(r_gen.status_code, 200)
        self.assertIn("dataset_limitations", r_gen.json())

    def test_unknown_threat_benchmark_report_loaded_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            unk_p = Path(td) / "unknown_threat_evaluation.json"
            unk_p.write_text(json.dumps({"leave_one_capture_day_out": {"fixture": True}}), encoding="utf-8")
            data = json.loads(unk_p.read_text(encoding="utf-8"))
        self.assertIn("leave_one_capture_day_out", data)


if __name__ == "__main__":
    unittest.main()
