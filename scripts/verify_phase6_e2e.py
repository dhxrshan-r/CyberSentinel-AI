"""Live Phase 6 end-to-end verification and Edge screenshot capture."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EDGE_PATH = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
PY = ROOT / ".venv" / "Scripts" / "python.exe"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_http(url: str, timeout: float = 25.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status < 500:
                    return
        except Exception:
            pass
        time.sleep(0.35)
    raise RuntimeError(f"Service did not start in time: {url}")


def _req(url: str, method: str = "GET", body: dict | None = None, token: str | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=90) as r:
        return json.loads(r.read().decode("utf-8"))


def main() -> int:
    if not EDGE_PATH.exists():
        print(f"Edge not found at {EDGE_PATH}", file=sys.stderr)
        return 1

    tmp_dir = Path(tempfile.mkdtemp(prefix="cs_phase6_e2e_"))
    edge_profile = tmp_dir / "edge_profile"
    db_file = tmp_dir / "siem_e2e.db"
    backend_port = _free_port()
    vite_port = _free_port()
    cdp_port = _free_port()

    env_backend = os.environ.copy()
    env_backend["CYBER_DB"] = str(db_file)
    env_backend["MONITORING_ENABLED"] = "false"

    env_vite = os.environ.copy()
    env_vite["VITE_BACKEND_URL"] = f"http://127.0.0.1:{backend_port}"

    be_log = tmp_dir / "backend.log"
    fe_log = tmp_dir / "frontend.log"
    be_f = open(be_log, "w", encoding="utf-8")
    fe_f = open(fe_log, "w", encoding="utf-8")

    procs: list[subprocess.Popen] = []
    try:
        be_proc = subprocess.Popen(
            [str(PY), "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", str(backend_port)],
            cwd=str(ROOT),
            env=env_backend,
            stdout=be_f,
            stderr=subprocess.STDOUT,
        )
        procs.append(be_proc)
        _wait_http(f"http://127.0.0.1:{backend_port}/api/auth/status", timeout=140.0)

        # Seed realistic live backend data using ephemeral isolated test credentials
        e2e_user = os.getenv("E2E_ADMIN_USER", "e2e_test_admin")
        e2e_pass = os.getenv("E2E_ADMIN_PASS") or f"E2eTemp!{secrets.token_urlsafe(12)}"
        _req(
            f"http://127.0.0.1:{backend_port}/api/auth/bootstrap",
            method="POST",
            body={"username": e2e_user, "password": e2e_pass},
        )
        login_res = _req(
            f"http://127.0.0.1:{backend_port}/api/auth/login",
            method="POST",
            body={"username": e2e_user, "password": e2e_pass},
        )
        token = login_res["access_token"]

        _req(
            f"http://127.0.0.1:{backend_port}/api/events/ingest",
            method="POST",
            token=token,
            body={
                "raw_text": "\n".join(
                    [
                        "Failed password for admin from 198.51.100.77 port 5001 ssh2",
                        "Failed password for admin from 198.51.100.77 port 5002 ssh2",
                        "Failed password for admin from 198.51.100.77 port 5003 ssh2",
                        "Failed password for root from 203.0.113.44 port 6112 ssh2",
                        "Accepted password for analyst from 10.0.2.15 port 49812 ssh2",
                    ]
                ),
                "payload_format": "text",
                "source_type": "local_log_file",
                "source_name": "OpenSSH-Auth",
                "is_demo": False,
            },
        )
        _req(
            f"http://127.0.0.1:{backend_port}/api/replay/start",
            method="POST",
            token=token,
            body={"dataset": "demo_csv", "speed_events_per_sec": 25, "event_limit": 8},
        )
        time.sleep(2.0)

        # Warm KB + ML endpoints before background investigation & Edge screenshots
        _req(f"http://127.0.0.1:{backend_port}/api/knowledge/collections", token=token)
        _req(f"http://127.0.0.1:{backend_port}/api/models/metrics", token=token)

        inv_res = _req(
            f"http://127.0.0.1:{backend_port}/api/investigations/start",
            method="POST",
            token=token,
            body={
                "objective": "Investigate SSH brute-force logins and suspicious traffic",
                "raw_log_lines": [
                    "Failed password for admin from 198.51.100.77 port 5001 ssh2",
                    "Failed password for admin from 198.51.100.77 port 5002 ssh2",
                    "Failed password for admin from 198.51.100.77 port 5003 ssh2",
                ],
                "events": [
                    {"ts": "2026-12-18T10:01:00Z", "ip": "198.51.100.77", "account": "admin", "event": "login_failed", "bytes": 0},
                    {"ts": "2026-12-18T10:02:00Z", "ip": "198.51.100.77", "account": "admin", "event": "login_failed", "bytes": 0},
                    {"ts": "2026-12-18T10:03:00Z", "ip": "198.51.100.77", "account": "admin", "event": "login_failed", "bytes": 0},
                ],
                "asset_tier": "critical",
                "enable_interrupt": True,
                "is_demo": True,
            },
        )
        inv_id = inv_res["investigation_id"]
        deadline = time.time() + 55.0
        while time.time() < deadline:
            cur = _req(f"http://127.0.0.1:{backend_port}/api/investigations/{inv_id}", token=token)
            if cur.get("status") in {"waiting_for_approval", "completed", "failed"}:
                break
            time.sleep(1.0)

        summary = _req(f"http://127.0.0.1:{backend_port}/api/dashboard/summary?range=24h", token=token)
        catalog = _req(f"http://127.0.0.1:{backend_port}/api/reports/catalog", token=token)
        users = _req(f"http://127.0.0.1:{backend_port}/api/auth/users", token=token)

        # Verify Vite preview proxy -> FastAPI
        vite_js = ROOT / "frontend" / "node_modules" / "vite" / "bin" / "vite.js"
        fe_proc = subprocess.Popen(
            ["node", str(vite_js), "preview", "--host", "127.0.0.1", "--port", str(vite_port), "--strictPort"],
            cwd=str(ROOT / "frontend"),
            env=env_vite,
            stdout=fe_f,
            stderr=subprocess.STDOUT,
        )
        procs.append(fe_proc)
        _wait_http(f"http://127.0.0.1:{vite_port}/", timeout=35.0)

        edge_proc = subprocess.Popen(
            [
                str(EDGE_PATH),
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-features=RendererCodeIntegrity",
                "--remote-allow-origins=*",
                "--no-first-run",
                "--no-default-browser-check",
                f"--remote-debugging-port={cdp_port}",
                f"--user-data-dir={edge_profile}",
                "about:blank",
            ],
            cwd=str(ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(edge_proc)

        shot_dir = Path(os.getenv("PHASE_SCREENSHOT_DIR", str(ROOT / "reports" / "screenshots" / "phase6" / "final")))
        shot_dir.mkdir(parents=True, exist_ok=True)
        cdp_script = Path(os.getenv("EDGE_CDP_SCRIPT", str(ROOT / "scripts" / "capture_edge_cdp.mjs")))
        node_res = subprocess.run(
            [
                "node",
                str(cdp_script),
                f"http://127.0.0.1:{vite_port}",
                str(cdp_port),
                str(shot_dir),
                e2e_user,
                e2e_pass,
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=90,
        )
        if node_res.returncode != 0:
            print("CAPTURE STDOUT:", node_res.stdout)
            print("CAPTURE STDERR:", node_res.stderr, file=sys.stderr)
            return node_res.returncode

        output = {
            "e2e_ok": True,
            "investigation_started": inv_res.get("investigation_id"),
            "dashboard_summary": {
                "severity_counts": summary.get("severity_counts"),
                "total_alerts": summary.get("total_alerts"),
                "top_offenses_count": len(summary.get("top_offenses", [])),
                "recent_incidents_count": len(summary.get("recent_incidents", [])),
            },
            "reports_catalog_artifacts": len(catalog.get("artifact_reports", [])),
            "users_count": len(users.get("users", [])),
            "screenshots": json.loads(node_res.stdout),
        }
        print(json.dumps(output, indent=2))
        return 0
    finally:
        for p in reversed(procs):
            try:
                p.terminate()
                p.wait(timeout=4)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        be_f.close()
        fe_f.close()
        if be_log.exists():
            out = be_log.read_text(encoding="utf-8", errors="ignore")
            if out:
                print("--- BACKEND LOG TAIL ---\n" + out[-2000:], file=sys.stderr)
        if fe_log.exists():
            fout = fe_log.read_text(encoding="utf-8", errors="ignore")
            if fout:
                print("--- FRONTEND LOG TAIL ---\n" + fout[-1000:], file=sys.stderr)
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
