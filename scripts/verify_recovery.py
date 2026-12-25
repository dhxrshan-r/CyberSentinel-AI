"""Subphase 7.9: Execute failure-recovery test suite & save reliability audit reports."""

from __future__ import annotations

import json
import sys
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.health import check_readiness, check_system_health
from core.metrics import SYSTEM_METRICS

OUT_DIR = ROOT / "reports" / "phase7"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromName("tests.test_recovery")
    t0 = time.perf_counter()
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    test_out = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tests_run": res.testsRun,
        "failures": len(res.failures),
        "errors": len(res.errors),
        "skipped": len(res.skipped),
        "passed": res.wasSuccessful(),
        "duration_ms": dur_ms,
    }
    (OUT_DIR / "recovery_test_results.json").write_text(json.dumps(test_out, indent=2), encoding="utf-8")

    health = check_system_health(db_path=ROOT / "sentinel.db")
    readiness = check_readiness(db_path=ROOT / "sentinel.db")
    rel_audit = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "live_system_health": health,
        "live_readiness": readiness,
        "metrics_snapshot": SYSTEM_METRICS.snapshot(db_path=ROOT / "sentinel.db"),
        "recovery_tests": test_out,
    }
    (OUT_DIR / "reliability_audit.json").write_text(json.dumps(rel_audit, indent=2), encoding="utf-8")
    print(json.dumps({"recovery_tests": test_out, "health_status": health["status"], "ready": readiness["ready"]}, indent=2))
    return 0 if res.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
