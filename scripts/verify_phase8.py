"""Subphase 8.10: Final Phase 8 Unified Verification Runner."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "reports" / "phase8"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def _run_py(script: str) -> Dict[str, Any]:
    res = subprocess.run([sys.executable, script], cwd=str(ROOT), capture_output=True, text=True, timeout=180)
    return {
        "script": script,
        "returncode": res.returncode,
        "passed": res.returncode == 0,
        "tail": "\n".join(res.stdout.strip().splitlines()[-10:]),
    }


def main() -> int:
    required_artifacts: List[str] = [
        "Dockerfile",
        "frontend/Dockerfile",
        "compose.yaml",
        "compose.production.yaml",
        "deploy/nginx/nginx.conf",
        "deploy/nginx/nginx.production.conf",
        "deploy/scripts/init_artifacts.py",
        ".github/workflows/ci.yml",
        ".github/workflows/security.yml",
        ".github/workflows/docker.yml",
        ".github/workflows/release.yml",
        ".github/dependabot.yml",
        "SECURITY.md",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "docs/architecture.md",
        "docs/diagrams/architecture_diagrams.md",
        "docs/openapi.json",
        "docs/api_reference.md",
        "docs/model_card.md",
        "docs/dataset_card.md",
        "docs/CyberSentinel_AI_Technical_Report.md",
        "docs/CyberSentinel_AI_Technical_Report.pdf",
        "docs/interview_preparation.md",
        "demo/demo_manifest.json",
        "demo/presentation_deck.md",
    ]
    missing = [a for a in required_artifacts if not (ROOT / a).exists()]

    checks = [
        _run_py("scripts/verify_container_security.py"),
        _run_py("scripts/verify_backup_restore.py"),
        _run_py("scripts/verify_deployment.py"),
        _run_py("scripts/verify_demo.py"),
    ]
    all_ok = len(missing) == 0 and all(c["passed"] for c in checks)
    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "missing_artifacts": missing,
        "checks": checks,
        "passed": all_ok,
    }
    (OUT_DIR / "phase8_verification_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({"verify_phase8_passed": all_ok, "missing_count": len(missing)}, indent=2))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
