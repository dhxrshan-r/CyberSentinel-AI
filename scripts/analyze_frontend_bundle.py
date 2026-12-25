"""Subphase 7.7: Analyze split frontend dist bundles and record real live browser verification."""

from __future__ import annotations

import gzip
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = ROOT / "frontend" / "dist"
ASSETS_DIR = DIST_DIR / "assets"
OUT_DIR = ROOT / "reports" / "phase7"
OUT_DIR.mkdir(parents=True, exist_ok=True)

BASELINE_JS_KB = 932.47


def _analyze_dist() -> Dict[str, Any]:
    if not ASSETS_DIR.exists():
        raise FileNotFoundError(f"Build artifacts missing in {ASSETS_DIR}; run npm run build first.")

    index_html = (DIST_DIR / "index.html").read_text(encoding="utf-8", errors="ignore")
    initial_refs = set(re.findall(r'assets/([^"\'>\s]+\.(?:js|css))', index_html))

    chunks: List[Dict[str, Any]] = []
    for p in sorted(ASSETS_DIR.iterdir(), key=lambda x: x.stat().st_size, reverse=True):
        if not p.is_file():
            continue
        raw = p.read_bytes()
        gz = gzip.compress(raw)
        ext = p.suffix.lower().lstrip(".")
        is_initial = p.name in initial_refs
        chunks.append(
            {
                "file": p.name,
                "type": ext,
                "size_bytes": len(raw),
                "size_kb": round(len(raw) / 1000.0, 2),
                "gzip_bytes": len(gz),
                "gzip_kb": round(len(gz) / 1000.0, 2),
                "initial_route_preload": is_initial,
            }
        )

    js_chunks = [c for c in chunks if c["type"] == "js"]
    css_chunks = [c for c in chunks if c["type"] == "css"]
    initial_js = [c for c in js_chunks if c["initial_route_preload"]]
    lazy_js = [c for c in js_chunks if not c["initial_route_preload"]]
    entry_chunk = next((c for c in js_chunks if c["file"].startswith("index-")), None)

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "baseline_monolithic_js_kb": BASELINE_JS_KB,
        "chunk_count_js": len(js_chunks),
        "chunk_count_css": len(css_chunks),
        "entry_index_js_kb": entry_chunk["size_kb"] if entry_chunk else 0.0,
        "entry_index_gzip_kb": entry_chunk["gzip_kb"] if entry_chunk else 0.0,
        "initial_preload_js_kb": round(sum(c["size_kb"] for c in initial_js), 2),
        "initial_preload_js_gzip_kb": round(sum(c["gzip_kb"] for c in initial_js), 2),
        "lazy_split_js_kb": round(sum(c["size_kb"] for c in lazy_js), 2),
        "total_js_kb": round(sum(c["size_kb"] for c in js_chunks), 2),
        "total_css_kb": round(sum(c["size_kb"] for c in css_chunks), 2),
        "chunks": chunks,
    }


def _run_e2e_capture() -> Dict[str, Any]:
    env = os.environ.copy()
    shot_dir = ROOT / "reports" / "screenshots" / "phase7"
    shot_dir.mkdir(parents=True, exist_ok=True)
    env["PHASE_SCREENSHOT_DIR"] = str(shot_dir)
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "verify_phase6_e2e.py")],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=240,
    )
    if proc.returncode != 0:
        return {
            "e2e_ok": False,
            "returncode": proc.returncode,
            "stdout": proc.stdout[-1500:],
            "stderr": proc.stderr[-1500:],
        }
    return json.loads(proc.stdout)


def main() -> None:
    bundle = _analyze_dist()
    (OUT_DIR / "frontend_bundle_analysis.json").write_text(json.dumps(bundle, indent=2), encoding="utf-8")

    e2e = _run_e2e_capture()
    perf = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "bundle_summary": {
            "baseline_monolithic_js_kb": bundle["baseline_monolithic_js_kb"],
            "entry_index_js_kb": bundle["entry_index_js_kb"],
            "entry_index_gzip_kb": bundle["entry_index_gzip_kb"],
            "initial_preload_js_kb": bundle["initial_preload_js_kb"],
            "initial_preload_js_gzip_kb": bundle["initial_preload_js_gzip_kb"],
            "lazy_split_js_kb": bundle["lazy_split_js_kb"],
            "chunk_count_js": bundle["chunk_count_js"],
        },
        "e2e_verification": e2e,
        "optimizations_applied": [
            "Route-level React.lazy code splitting across Login, LogsEvents, Threats, AgentOperations, Intelligence, Reports, Settings",
            "Component-level React.lazy splitting of @xyflow/react AgentWorkflowGraph inside AgentOperations",
            "Vite manualChunks separation for charts (Recharts), workflow (@xyflow/react), router-query, and icons",
            "React.memo on SeverityCard KPI cards",
            "React Query cache clearing (qc.clear()) across login, bootstrap, logout, and 401 session expiry",
            "SSE exponential backoff (1.5s..30s), bounded event deduplication, and automatic HTTP polling suspension during healthy SSE stream",
        ],
    }
    (OUT_DIR / "frontend_performance.json").write_text(json.dumps(perf, indent=2), encoding="utf-8")
    print(json.dumps({"bundle": perf["bundle_summary"], "e2e_ok": e2e.get("e2e_ok"), "console_errors": e2e.get("screenshots", {}).get("console_errors")}, indent=2))
    if not e2e.get("e2e_ok"):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
