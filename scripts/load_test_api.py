"""Subphase 7.8: Multi-concurrency FastAPI load benchmark (1, 5, 10, 25 clients across 7 core endpoints)."""

from __future__ import annotations

import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import psutil

ROOT = Path(__file__).resolve().parent.parent
PY = ROOT / ".venv" / "Scripts" / "python.exe"
OUT_DIR = ROOT / "reports" / "phase7"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_http(url: str, timeout: float = 120.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status < 500:
                    return
        except Exception:
            pass
        time.sleep(0.3)
    raise RuntimeError(f"Server did not start in time: {url}")


def _http_json(url: str, method: str = "GET", body: dict | None = None, token: str | None = None) -> tuple[int, float, int]:
    t0 = time.perf_counter()
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return resp.status, (time.perf_counter() - t0) * 1000.0, len(raw)
    except urllib.error.HTTPError as he:
        return he.code, (time.perf_counter() - t0) * 1000.0, 0
    except Exception:
        return 599, (time.perf_counter() - t0) * 1000.0, 0


def _pct(vals: List[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 2)


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="cs_load_"))
    db_file = tmp_dir / "load_test.db"
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"

    env = os.environ.copy()
    env["CYBER_DB"] = str(db_file)
    env["MONITORING_ENABLED"] = "false"
    # Raise rate-limit caps strictly inside this isolated load-test server process so concurrency 1..25 tests throughput cleanly.
    env["RL_KB_SEARCH_LIMIT"] = "10000"
    env["RL_MODEL_PREDICT_LIMIT"] = "10000"

    log_f = open(tmp_dir / "uvicorn_load.log", "w", encoding="utf-8")
    proc = subprocess.Popen(
        [str(PY), "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
        cwd=str(ROOT),
        env=env,
        stdout=log_f,
        stderr=subprocess.STDOUT,
    )
    try:
        _wait_http(f"{base_url}/api/auth/status", timeout=120.0)

        # Bootstrap + login + seed realistic telemetry + warm caches
        req_boot = urllib.request.Request(
            f"{base_url}/api/auth/bootstrap",
            data=json.dumps({"username": "load_admin", "password": "LoadTest!2026"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        urllib.request.urlopen(req_boot, timeout=20).read()
        req_login = urllib.request.Request(
            f"{base_url}/api/auth/login",
            data=json.dumps({"username": "load_admin", "password": "LoadTest!2026"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        login_data = json.loads(urllib.request.urlopen(req_login, timeout=20).read().decode("utf-8"))
        token = login_data["access_token"]

        _http_json(f"{base_url}/api/demo", method="POST", token=token)
        _http_json(f"{base_url}/api/models/predict", method="POST", body={"records": [{"dst_port": 22, "protocol": "6", "flow_duration": 120000, "tot_fwd_pkts": 15, "tot_bwd_pkts": 12}]}, token=token)
        _http_json(f"{base_url}/api/knowledge/search", method="POST", body={"query": "CVE-2021-44228", "mode": "hybrid", "top_k": 3}, token=token)

        ps_proc = psutil.Process(proc.pid)
        ps_proc.cpu_percent(interval=None)

        endpoints = [
            ("GET /api/dashboard/summary", "GET", "/api/dashboard/summary?range=24h", None),
            ("GET /api/alerts", "GET", "/api/alerts", None),
            ("GET /api/events", "GET", "/api/events?limit=50", None),
            ("POST /api/models/predict", "POST", "/api/models/predict", {"records": [{"dst_port": 22, "protocol": "6", "flow_duration": 120000, "tot_fwd_pkts": 15, "tot_bwd_pkts": 12}]}),
            ("POST /api/knowledge/search", "POST", "/api/knowledge/search", {"query": "CVE-2021-44228", "mode": "hybrid", "top_k": 3}),
            ("GET /api/models/status", "GET", "/api/models/status", None),
            ("GET /api/investigations", "GET", "/api/investigations?limit=20", None),
        ]

        levels: List[Dict[str, Any]] = []
        for concurrency in (1, 5, 10, 25):
            reqs_per_worker = 7 if concurrency >= 10 else 14
            tasks = []
            for w in range(concurrency):
                for j in range(reqs_per_worker):
                    tasks.append(endpoints[(w + j) % len(endpoints)])

            per_ep: Dict[str, List[float]] = {ep[0]: [] for ep in endpoints}
            all_ms: List[float] = []
            ok_count = 0
            err_count = 0
            t_start = time.perf_counter()

            def _run_one(ep_tuple):
                name, method, path, body = ep_tuple
                code, ms, _b = _http_json(f"{base_url}{path}", method=method, body=body, token=token)
                return name, code, ms

            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                for name, code, ms in pool.map(_run_one, tasks):
                    all_ms.append(ms)
                    per_ep[name].append(ms)
                    if 200 <= code < 300:
                        ok_count += 1
                    else:
                        err_count += 1

            wall_s = time.perf_counter() - t_start
            mem_mb = round(ps_proc.memory_info().rss / (1024 * 1024), 2)
            cpu_pct = round(ps_proc.cpu_percent(interval=None), 2)

            ep_stats = {
                k: {
                    "count": len(v),
                    "p50_ms": _pct(v, 50),
                    "p95_ms": _pct(v, 95),
                    "mean_ms": round(statistics.mean(v), 2) if v else 0.0,
                }
                for k, v in per_ep.items()
            }
            levels.append(
                {
                    "concurrency": concurrency,
                    "total_requests": len(tasks),
                    "ok_2xx": ok_count,
                    "errors": err_count,
                    "error_rate": round(err_count / max(len(tasks), 1), 4),
                    "wall_seconds": round(wall_s, 3),
                    "throughput_rps": round(ok_count / max(wall_s, 1e-6), 2),
                    "p50_ms": _pct(all_ms, 50),
                    "p95_ms": _pct(all_ms, 95),
                    "p99_ms": _pct(all_ms, 99),
                    "server_rss_mb": mem_mb,
                    "server_cpu_pct": cpu_pct,
                    "per_endpoint": ep_stats,
                }
            )

        out = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "server": "uvicorn single-worker localhost (isolated temp SQLite WAL DB)",
            "levels": levels,
        }
        (OUT_DIR / "load_test_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
        print(json.dumps([{"concurrency": l["concurrency"], "rps": l["throughput_rps"], "p50_ms": l["p50_ms"], "p95_ms": l["p95_ms"], "p99_ms": l["p99_ms"], "errors": l["errors"], "rss_mb": l["server_rss_mb"]} for l in levels], indent=2))
        return 0
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        log_f.close()
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
