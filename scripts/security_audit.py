"""Subphase 7.5: Automated Security Audit, Route RBAC Coverage, Dependency & Secret Scan."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from security.input_validation import redact_secrets
from security.permissions import AUTHORIZATION_MATRIX

OUT_DIR = ROOT / "reports" / "phase7"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def _write_authorization_matrix() -> Path:
    lines = [
        "# CyberSentinel AI — Authorization & Endpoint RBAC Matrix",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        "",
        "| Policy Group | Allowed Roles | Legacy Unbootstrapped Fallback | Endpoints | Notes |",
        "|---|---|---|---|---|",
    ]
    for group, cfg in AUTHORIZATION_MATRIX.items():
        roles = ", ".join(cfg["allowed_roles"])
        endpoints = "<br>".join(f"`{e}`" for e in cfg["endpoints"])
        lines.append(
            f"| `{group}` | {roles} | `{cfg['allow_legacy_unbootstrapped']}` | {endpoints} | {cfg['notes']} |"
        )
    out = OUT_DIR / "authorization_matrix.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out


def _audit_routes_and_headers() -> Dict[str, Any]:
    os.environ.setdefault("CYBERSENTINEL_AUTH_STRICT", "false")
    import app as app_mod

    route_records: List[Dict[str, Any]] = []
    unprotected_api_routes: List[str] = []
    public_allowlist = {
        "/api/auth/status",
        "/api/auth/bootstrap",
        "/api/auth/login",
        "/api/auth/logout",
    }

    for r in app_mod.app.routes:
        path = getattr(r, "path", "")
        if not path.startswith("/api") and not path.startswith("/reports"):
            continue
        methods = sorted(m for m in getattr(r, "methods", set()) if m not in {"HEAD", "OPTIONS"})
        dependant = getattr(r, "dependant", None)
        dep_calls = []
        if dependant:
            for d in getattr(dependant, "dependencies", []):
                call = getattr(d, "call", None)
                if call is not None:
                    dep_calls.append(getattr(call, "__qualname__", str(call)))
        has_rbac = any("_require_roles" in c or "_dep" in c for c in dep_calls)
        if not has_rbac and path not in public_allowlist:
            unprotected_api_routes.append(f"{','.join(methods)} {path}")
        route_records.append(
            {
                "path": path,
                "methods": methods,
                "rbac_enforced": has_rbac or (path in public_allowlist),
                "public_auth_route": path in public_allowlist,
            }
        )

    return {
        "total_api_and_report_routes": len(route_records),
        "unprotected_api_routes": unprotected_api_routes,
        "routes": route_records,
        "cors_allowed_origins": app_mod.get_allowed_cors_origins(),
    }


def _scan_secrets_in_files() -> Dict[str, Any]:
    """Scan Python/TS source and report artifacts (excluding .env) for accidental hardcoded Gemini keys."""
    key_re = re.compile(r"AIza[0-9A-Za-z_\-]{25,}")
    hits: List[Dict[str, Any]] = []
    scan_roots = [ROOT / "app.py", ROOT / "agents", ROOT / "security", ROOT / "tools", ROOT / "rag", ROOT / "ml", ROOT / "monitoring", ROOT / "scripts", ROOT / "reports"]
    for target in scan_roots:
        files = [target] if target.is_file() else [p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in {".py", ".ts", ".tsx", ".json", ".md", ".yaml", ".log"}]
        for p in files:
            try:
                txt = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            if key_re.search(txt):
                hits.append({"file": str(p.relative_to(ROOT)), "match_redacted": "[REDACTED_GEMINI_KEY]"})
    return {"hardcoded_secret_hits": hits, "clean": len(hits) == 0}


def _run_bandit() -> Dict[str, Any]:
    raw_out = OUT_DIR / "bandit_raw.json"
    cmd = [
        sys.executable,
        "-m",
        "bandit",
        "-r",
        "app.py",
        "agents",
        "security",
        "tools",
        "rag",
        "ml",
        "monitoring",
        "-f",
        "json",
        "-o",
        str(raw_out),
        "-q",
    ]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    data = json.loads(raw_out.read_text(encoding="utf-8")) if raw_out.exists() else {}
    results = data.get("results", [])
    by_sev: Dict[str, int] = {}
    high_findings = []
    for item in results:
        sev = str(item.get("issue_severity", "LOW"))
        by_sev[sev] = by_sev.get(sev, 0) + 1
        if sev in {"HIGH", "MEDIUM"}:
            high_findings.append(
                {
                    "severity": sev,
                    "confidence": item.get("issue_confidence"),
                    "test_id": item.get("test_id"),
                    "file": item.get("filename"),
                    "line": item.get("line_number"),
                    "issue": item.get("issue_text"),
                }
            )
    return {
        "exit_code": proc.returncode,
        "total_issues": len(results),
        "by_severity": by_sev,
        "medium_high_findings": high_findings[:40],
    }


def _summarize_dependency_audits() -> Dict[str, Any]:
    pip_path = OUT_DIR / "pip_audit_raw.json"
    npm_path = OUT_DIR / "npm_audit_raw.json"

    pip_summary: Dict[str, Any] = {"available": pip_path.exists(), "vulnerabilities": []}
    if pip_path.exists():
        try:
            pdata = json.loads(pip_path.read_text(encoding="utf-8"))
            deps = pdata.get("dependencies", []) if isinstance(pdata, dict) else pdata
            vulns = []
            for dep in deps:
                for v in dep.get("vulns", []):
                    vulns.append(
                        {
                            "package": dep.get("name"),
                            "version": dep.get("version"),
                            "id": v.get("id"),
                            "fix_versions": v.get("fix_versions", []),
                        }
                    )
            pip_summary = {
                "available": True,
                "scanned_packages": len(deps),
                "vulnerable_count": len(vulns),
                "vulnerabilities": vulns,
            }
        except Exception as exc:
            pip_summary = {"available": False, "error": redact_secrets(str(exc))}

    npm_summary: Dict[str, Any] = {"available": npm_path.exists()}
    if npm_path.exists():
        try:
            raw_bytes = npm_path.read_bytes()
            if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
                ndata = json.loads(raw_bytes.decode("utf-16"))
            else:
                ndata = json.loads(raw_bytes.decode("utf-8-sig"))
            meta = ndata.get("metadata", {}).get("vulnerabilities", {})
            npm_summary = {
                "available": True,
                "vulnerabilities": meta,
                "total": sum(int(v) for k, v in meta.items() if k != "total" and isinstance(v, (int, float))),
            }
        except Exception as exc:
            npm_summary = {"available": False, "error": redact_secrets(str(exc))}

    bandit_summary = _run_bandit()
    out = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "python_pip_audit": pip_summary,
        "frontend_npm_audit": npm_summary,
        "python_bandit_sast": bandit_summary,
    }
    (OUT_DIR / "dependency_audit.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def main() -> None:
    matrix_path = _write_authorization_matrix()
    route_audit = _audit_routes_and_headers()
    secret_scan = _scan_secrets_in_files()
    dep_audit = _summarize_dependency_audits()

    sec_audit = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "authorization_matrix_path": str(matrix_path.relative_to(ROOT)),
        "route_rbac_audit": {
            "total_api_and_report_routes": route_audit["total_api_and_report_routes"],
            "unprotected_api_routes": route_audit["unprotected_api_routes"],
            "cors_allowed_origins": route_audit["cors_allowed_origins"],
        },
        "secret_scan": secret_scan,
        "dependency_and_sast_summary": {
            "pip_vulnerable_count": dep_audit["python_pip_audit"].get("vulnerable_count"),
            "npm_vulnerabilities": dep_audit["frontend_npm_audit"].get("vulnerabilities"),
            "bandit_by_severity": dep_audit["python_bandit_sast"].get("by_severity"),
        },
    }
    (OUT_DIR / "security_audit.json").write_text(json.dumps(sec_audit, indent=2), encoding="utf-8")
    print(json.dumps(sec_audit, indent=2))


if __name__ == "__main__":
    main()
