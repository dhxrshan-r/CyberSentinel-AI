"""Subphase 8.10: Verify All Five Demonstration Scenarios & Fixtures."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts.run_demo import run_all_demo_scenarios


def main() -> int:
    manifest = json.loads((ROOT / "demo" / "demo_manifest.json").read_text(encoding="utf-8"))
    for rel in manifest["scenarios"] + manifest["fixtures"]:
        assert (ROOT / rel).exists(), f"Missing demo asset: {rel}"

    out = run_all_demo_scenarios()
    rep_path = ROOT / "reports" / "phase8" / "demo_verification_results.json"
    rep_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps({"demo_verified": out["all_passed"], "scenarios": list(out["scenarios"].keys())}, indent=2))
    return 0 if out["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
