"""Live verification of the containerized CyberSentinel AI stack at http://127.0.0.1:8080."""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "reports" / "phase8"
OUT_DIR.mkdir(parents=True, exist_ok=True)

BASE = os.getenv("DOCKER_BASE_URL", "http://127.0.0.1:8080").rstrip("/")


def _require_env_credentials() -> Tuple[str, str, str, str]:
    """Require explicit test account credentials via environment variables."""
    required = (
        "DOCKER_ADMIN_USER",
        "DOCKER_ADMIN_PASS",
        "DOCKER_VIEWER_USER",
        "DOCKER_VIEWER_PASS",
    )
    missing = [name for name in required if not (os.getenv(name) or "").strip()]
    if missing:
        raise SystemExit(
            f"ERROR: Missing required environment variable(s) for live Docker verification: "
            f"{', '.join(missing)}. Set them explicitly in your shell environment and re-run "
            f"(default hardcoded credentials have been removed)."
        )
    return (
        os.environ["DOCKER_ADMIN_USER"].strip(),
        os.environ["DOCKER_ADMIN_PASS"],
        os.environ["DOCKER_VIEWER_USER"].strip(),
        os.environ["DOCKER_VIEWER_PASS"],
    )


ADMIN_USER, ADMIN_PASS, VIEWER_USER, VIEWER_PASS = _require_env_credentials()


def _http(
    method: str,
    path: str,
    body: Optional[Dict[str, Any]] = None,
    *,
    token: Optional[str] = None,
    csrf: Optional[str] = None,
    opener: Optional[urllib.request.OpenerDirector] = None,
    timeout: float = 90.0,
) -> Tuple[int, Dict[str, str], bytes]:
    url = f"{BASE}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if csrf:
        headers["X-CSRF-Token"] = csrf
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    fn = opener.open if opener else urllib.request.urlopen
    try:
        with fn(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def _json_or_raw(b: bytes) -> Any:
    try:
        return json.loads(b.decode("utf-8"))
    except Exception:
        return b.decode("utf-8", errors="ignore")


def _check_sse(path: str, token: str, timeout: float = 12.0) -> Dict[str, Any]:
    req = urllib.request.Request(
        f"{BASE}{path}",
        headers={"Authorization": f"Bearer {token}", "Accept": "text/event-stream"},
        method="GET",
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            ct = resp.headers.get("Content-Type", "")
            cc = resp.headers.get("Cache-Control", "")
            first_bytes = b""
            for _ in range(3):
                line = resp.readline()
                if line:
                    first_bytes += line
                if b":" in line or b"data:" in line or b"event:" in line:
                    break
            return {
                "status": resp.status,
                "content_type": ct,
                "cache_control": cc,
                "first_chunk_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "received_sse_frame": ("text/event-stream" in ct.lower()) and (len(first_bytes) > 0),
                "sample_preview": first_bytes.decode("utf-8", errors="ignore").strip()[:160],
            }
    except Exception as exc:
        return {"status": 0, "received_sse_frame": False, "error": f"{type(exc).__name__}: {exc}"}


def main() -> int:
    results: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "base_url": BASE,
        "checks": {},
    }

    # 1. Public container probes & frontend HTML
    st_fe, hdr_fe, body_fe = _http("GET", "/")
    st_ng, _, body_ng = _http("GET", "/nginx-health")
    st_hz, _, body_hz = _http("GET", "/healthz")
    st_rz, _, body_rz = _http("GET", "/readyz")
    results["checks"]["probes_and_frontend"] = {
        "frontend_status": st_fe,
        "frontend_is_html": b"<!doctype html" in body_fe.lower(),
        "frontend_security_headers": {
            "x_content_type_options": hdr_fe.get("x-content-type-options"),
            "x_frame_options": hdr_fe.get("x-frame-options"),
            "referrer_policy": hdr_fe.get("referrer-policy"),
        },
        "nginx_health": {"status": st_ng, "body": body_ng.decode("utf-8", errors="ignore").strip()},
        "healthz": {"status": st_hz, "body": _json_or_raw(body_hz)},
        "readyz": {"status": st_rz, "body": _json_or_raw(body_rz)},
    }
    assert st_fe == 200 and st_ng == 200 and st_hz == 200 and st_rz == 200, results["checks"]["probes_and_frontend"]

    # 2. Auth bootstrap (idempotent if already initialized across restart test)
    st_auth, _, raw_auth = _http("GET", "/api/auth/status")
    auth_state = _json_or_raw(raw_auth)
    boot_first_status = None
    boot_dup_status = None
    if not auth_state.get("users_initialized"):
        boot_first_status, _, _ = _http("POST", "/api/auth/bootstrap", {"username": ADMIN_USER, "password": ADMIN_PASS})
        assert boot_first_status == 200, f"Bootstrap failed: {boot_first_status}"
        boot_dup_status, _, _ = _http("POST", "/api/auth/bootstrap", {"username": "dup_admin", "password": ADMIN_PASS})
        assert boot_dup_status == 409, f"Duplicate bootstrap allowed: {boot_dup_status}"
    else:
        boot_dup_status, _, _ = _http("POST", "/api/auth/bootstrap", {"username": "dup_admin", "password": ADMIN_PASS})
        assert boot_dup_status == 409

    # Unauthenticated blocked checks
    st_unauth_dash, _, _ = _http("GET", "/api/dashboard/summary")
    st_unauth_sse, _, _ = _http("GET", "/api/events/stream")
    st_unauth_dep, _, _ = _http("GET", "/api/system/deployment")
    assert st_unauth_dash == 401 and st_unauth_sse == 401 and st_unauth_dep == 401

    # Cookie + CSRF login flow
    cj = CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    st_login, _, raw_login = _http("POST", "/api/auth/login", {"username": ADMIN_USER, "password": ADMIN_PASS}, opener=opener)
    assert st_login == 200, f"Admin login failed: {st_login} {_json_or_raw(raw_login)}"
    login_data = _json_or_raw(raw_login)
    tok = login_data["access_token"]
    csrf = login_data["csrf_token"]

    # Ensure Viewer account exists and verify 403 RBAC
    _http("POST", "/api/auth/users", {"username": VIEWER_USER, "password": VIEWER_PASS, "role": "Viewer"}, token=tok)
    st_vlogin, _, raw_vlogin = _http("POST", "/api/auth/login", {"username": VIEWER_USER, "password": VIEWER_PASS})
    assert st_vlogin == 200
    v_tok = _json_or_raw(raw_vlogin)["access_token"]
    st_v_audit, _, _ = _http("GET", "/api/security/audit", token=v_tok)
    st_v_replay, _, _ = _http("POST", "/api/replay/start", {"dataset": "demo_csv", "event_limit": 3}, token=v_tok)
    assert st_v_audit == 403 and st_v_replay == 403

    # Logout test on temporary viewer token
    assert _http("POST", "/api/auth/logout", token=v_tok)[0] == 200
    assert _http("GET", "/api/auth/me", token=v_tok)[0] == 401

    # CSRF check: cookie-only mutation with bogus X-CSRF-Token returns 403
    st_bad_csrf, _, _ = _http("POST", "/api/demo", csrf="invalid_csrf_token", opener=opener)
    assert st_bad_csrf == 403

    results["checks"]["auth_and_rbac"] = {
        "bootstrap_first_status": boot_first_status,
        "bootstrap_duplicate_status": boot_dup_status,
        "unauth_dashboard_status": st_unauth_dash,
        "unauth_sse_status": st_unauth_sse,
        "unauth_deployment_status": st_unauth_dep,
        "viewer_audit_forbidden_status": st_v_audit,
        "viewer_replay_forbidden_status": st_v_replay,
        "bad_csrf_status": st_bad_csrf,
        "logout_revokes_token": True,
    }

    # 3. Deployment info & platform-aware Linux collector check
    st_dep, _, raw_dep = _http("GET", "/api/system/deployment", token=tok)
    dep = _json_or_raw(raw_dep)
    assert st_dep == 200
    assert dep["containerized"] is True
    assert dep["platform"] == "Linux"
    assert dep["collector_capabilities"]["windows_event_log"] is False
    assert dep["security_posture"]["simulation_only_enforced"] is True
    results["checks"]["deployment_metadata"] = dep

    # 4. System health, ML model registry & inference
    st_hlth, _, raw_hlth = _http("GET", "/api/system/health", token=tok)
    hlth = _json_or_raw(raw_hlth)
    assert st_hlth == 200
    st_reg, _, raw_reg = _http("GET", "/api/models/registry", token=tok)
    reg = _json_or_raw(raw_reg)
    assert st_reg == 200 and reg.get("active_version") == "cicids2018-xgboost-v2.0-202612171641"

    # Load one minimal feature schema record check via /api/models/status + /api/models/predict
    st_ms, _, raw_ms = _http("GET", "/api/models/status", token=tok)
    ms = _json_or_raw(raw_ms)
    st_pred, _, raw_pred = _http(
        "POST",
        "/api/models/predict",
        {"records": [{"dst_port": 443, "flow_duration": 1000, "tot_fwd_pkts": 5, "tot_bwd_pkts": 4}]},
        token=tok,
    )
    pred = _json_or_raw(raw_pred)
    results["checks"]["ml_and_registry"] = {
        "system_health_status": hlth.get("status"),
        "active_model_version": reg.get("active_version"),
        "model_status_http": st_ms,
        "model_predict_http": st_pred,
        "model_predict_keys": list(pred.keys()) if isinstance(pred, dict) else [],
        "active_dataset": ms.get("active_dataset") if isinstance(ms, dict) else None,
    }

    # 5. ChromaDB & Hybrid RAG latency inside container
    st_col, _, raw_col = _http("GET", "/api/knowledge/collections", token=tok)
    cols = _json_or_raw(raw_col)
    total_docs = cols.get("total_documents") if isinstance(cols, dict) else None
    t_rag_cold = time.perf_counter()
    st_rag1, _, raw_rag1 = _http("POST", "/api/knowledge/search", {"query": "CVE-2021-44228 Log4Shell mitigation", "top_k": 5}, token=tok)
    rag_cold_ms = round((time.perf_counter() - t_rag_cold) * 1000.0, 2)
    rag1 = _json_or_raw(raw_rag1)

    t_rag_warm = time.perf_counter()
    st_rag2, _, raw_rag2 = _http("POST", "/api/knowledge/search", {"query": "CVE-2021-44228 Log4Shell mitigation", "top_k": 5}, token=tok)
    rag_warm_ms = round((time.perf_counter() - t_rag_warm) * 1000.0, 2)
    rag2 = _json_or_raw(raw_rag2)

    assert st_col == 200 and st_rag1 == 200 and st_rag2 == 200
    assert any("CVE-2021-44228" in json.dumps(x) for x in rag1.get("results", []))
    results["checks"]["chromadb_and_rag"] = {
        "total_documents": total_docs,
        "collections": cols.get("collections") if isinstance(cols, dict) else None,
        "rag_cold_ms": rag_cold_ms,
        "rag_warm_ms": rag_warm_ms,
        "rag_cold_hits": len(rag1.get("results", [])),
        "rag_warm_cache_hit": rag2.get("cache_hit"),
    }

    # 6. Controlled replay ingestion -> monitoring -> correlation
    st_rep_ds, _, raw_rep_ds = _http("GET", "/api/replay/status", token=tok)
    rep_ds = _json_or_raw(raw_rep_ds)
    st_rep, _, raw_rep = _http("POST", "/api/replay/start", {"dataset": "demo_csv", "speed_events_per_sec": 50, "event_limit": 8}, token=tok)
    assert st_rep == 200, f"Replay start failed: {st_rep} {_json_or_raw(raw_rep)}"
    time.sleep(2.5)
    _http("POST", "/api/replay/stop", token=tok)
    _, _, raw_evs = _http("GET", "/api/events?limit=20", token=tok)
    _, _, raw_al = _http("GET", "/api/alerts?limit=20", token=tok)
    evs = _json_or_raw(raw_evs)
    als = _json_or_raw(raw_al)
    results["checks"]["monitoring_and_replay"] = {
        "available_datasets": [d.get("key") for d in rep_ds.get("available_datasets", [])],
        "replay_start_status": st_rep,
        "events_count": len(evs.get("events", [])) if isinstance(evs, dict) else 0,
        "alerts_count": len(als.get("alerts", [])) if isinstance(als, dict) else 0,
    }

    # 7. SSE streaming through Nginx
    sse_res = _check_sse("/api/events/stream", tok)
    results["checks"]["sse_through_nginx"] = sse_res

    # 8. 8-Agent LangGraph investigation -> approval -> executed=False -> PDF report
    t_inv = time.perf_counter()
    st_inv, _, raw_inv = _http(
        "POST",
        "/api/investigations/start",
        {
            "objective": "Investigate REPLAY brute-force authentication events and map to MITRE T1110",
            "events": [
                {"timestamp": "2026-12-22T05:00:00+00:00", "ip": "203.0.113.90", "account": "docker_svc", "event": "login_failed", "bytes": 900, "is_demo": True, "mode_label": "REPLAY"},
                {"timestamp": "2026-12-22T05:00:10+00:00", "ip": "203.0.113.90", "account": "docker_svc", "event": "login_failed", "bytes": 900, "is_demo": True, "mode_label": "REPLAY"},
                {"timestamp": "2026-12-22T05:00:20+00:00", "ip": "203.0.113.90", "account": "docker_svc", "event": "login_failed", "bytes": 900, "is_demo": True, "mode_label": "REPLAY"},
                {"timestamp": "2026-12-22T05:00:30+00:00", "ip": "203.0.113.90", "account": "docker_svc", "event": "login_success", "bytes": 3200, "is_demo": True, "mode_label": "REPLAY"},
            ],
        },
        token=tok,
    )
    assert st_inv == 200, f"Investigation start failed: {st_inv} {_json_or_raw(raw_inv)}"
    inv_id = _json_or_raw(raw_inv)["investigation_id"]

    inv_status = ""
    inv_data: Dict[str, Any] = {}
    for _ in range(150):
        st_poll, _, raw_poll = _http("GET", f"/api/investigations/{inv_id}", token=tok)
        assert st_poll == 200
        inv_data = _json_or_raw(raw_poll)
        inv_status = str(inv_data.get("status") or "")
        if inv_status in {"waiting_for_approval", "awaiting_approval", "completed", "failed"}:
            break
        time.sleep(0.5)
    inv_ms = round((time.perf_counter() - t_inv) * 1000.0, 2)
    assert inv_status in {"waiting_for_approval", "awaiting_approval", "completed"}, f"Inv status={inv_status}"

    # Check approval & approve (simulation-only executed=False)
    _, _, raw_aps = _http("GET", f"/api/approvals?investigation_id={inv_id}", token=tok)
    aps = _json_or_raw(raw_aps).get("approvals", [])
    executed_flag = None
    approved_id = None
    for ap in aps:
        if ap.get("status") == "Pending":
            approved_id = ap["approval_id"]
            st_dec, _, raw_dec = _http(
                "POST",
                f"/api/approvals/{approved_id}/decision",
                {"decision": "Approved", "analyst_id": ADMIN_USER, "comments": "Docker Phase 8 live verification"},
                token=tok,
            )
            assert st_dec == 200, f"Approval decision failed: {st_dec}"
            executed_flag = _json_or_raw(raw_dec).get("executed")
            assert executed_flag is False
            break

    # PDF generation
    st_pdf, hdr_pdf, body_pdf = _http("GET", f"/api/investigations/{inv_id}/report", token=tok)
    assert st_pdf == 200 and body_pdf.startswith(b"%PDF")

    # Background jobs endpoint & Dashboard summary
    st_jobs, _, raw_jobs = _http("GET", "/api/jobs?limit=20", token=tok)
    st_dash, _, raw_dash = _http("GET", "/api/dashboard/summary?range=24h", token=tok)
    assert st_jobs == 200 and st_dash == 200

    results["checks"]["agent_workflow_and_approval"] = {
        "investigation_id": inv_id,
        "status_before_approval": inv_status,
        "execution_mode": inv_data.get("execution_mode"),
        "investigation_ms": inv_ms,
        "approval_id": approved_id,
        "approval_executed_flag": executed_flag,
        "pdf_status": st_pdf,
        "pdf_bytes": len(body_pdf),
        "pdf_content_type": hdr_pdf.get("content-type"),
        "jobs_endpoint_status": st_jobs,
        "dashboard_summary_total_alerts": _json_or_raw(raw_dash).get("total_alerts"),
    }
    results["all_passed"] = True

    (OUT_DIR / "docker_live_functional_verification.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
