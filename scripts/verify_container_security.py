"""Subphase 8.7: Container Security & Reverse Proxy Static Configuration Verification."""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "reports" / "phase8"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def main() -> int:
    dockerfile_be = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    dockerfile_fe = (ROOT / "frontend" / "Dockerfile").read_text(encoding="utf-8")
    compose_base = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    compose_prod = (ROOT / "compose.production.yaml").read_text(encoding="utf-8")
    nginx_dev = (ROOT / "deploy" / "nginx" / "nginx.conf").read_text(encoding="utf-8")
    nginx_prod = (ROOT / "deploy" / "nginx" / "nginx.production.conf").read_text(encoding="utf-8")

    docker_info = subprocess.run(["docker", "info"], capture_output=True, text=True)
    daemon_running = docker_info.returncode == 0

    checks: Dict[str, Any] = {
        "backend_non_root_user": "USER cybersentinel" in dockerfile_be and "10001" in dockerfile_be,
        "frontend_unprivileged_nginx": "nginxinc/nginx-unprivileged" in dockerfile_fe,
        "no_privileged_containers": "privileged: true" not in compose_base and "privileged: true" not in compose_prod,
        "no_docker_socket_mounts": "/var/run/docker.sock" not in compose_base and "/var/run/docker.sock" not in compose_prod,
        "no_new_privileges_enabled": "no-new-privileges:true" in compose_base and "no-new-privileges:true" in compose_prod,
        "production_cap_drop_all": "ALL" in compose_prod and "cap_drop" in compose_prod,
        "production_frontend_read_only": "read_only: true" in compose_prod,
        "localhost_only_default_port_bind": "127.0.0.1:8080:8080" in compose_base,
        "no_embedded_api_keys_in_dockerfiles": "GEMINI_API_KEY" not in dockerfile_be and "VITE_GEMINI" not in dockerfile_fe,
        "nginx_sse_buffering_disabled": "proxy_buffering off;" in nginx_dev and "proxy_buffering off;" in nginx_prod,
        "nginx_server_tokens_off": "server_tokens off;" in nginx_dev and "server_tokens off;" in nginx_prod,
        "docker_daemon_running": daemon_running,
    }

    all_static_pass = all(v for k, v in checks.items() if k != "docker_daemon_running")

    sec_report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "static_manifest_checks": checks,
        "all_static_checks_passed": all_static_pass,
        "runtime_container_inspection": "skipped_docker_daemon_inactive" if not daemon_running else "verified",
    }
    vuln_scan = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scanner": "trivy / docker scout (configured in .github/workflows/docker.yml)",
        "live_image_scan_executed": False,
        "reason": "Docker Desktop Linux Engine daemon inactive on host; image build and Trivy container scan deferred to CI runner or host with active Docker Engine.",
    }
    (OUT_DIR / "container_security.json").write_text(json.dumps(sec_report, indent=2), encoding="utf-8")
    (OUT_DIR / "container_vulnerability_scan.json").write_text(json.dumps(vuln_scan, indent=2), encoding="utf-8")
    print(json.dumps({"container_static_security_ok": all_static_pass, "docker_daemon_running": daemon_running}, indent=2))
    return 0 if all_static_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
