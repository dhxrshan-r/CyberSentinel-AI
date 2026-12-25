"""CyberSentinel AI FastAPI backend, LangGraph agent integration, and Knowledge Management API."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import sqlite3
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response as FastAPIResponse
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")

from agents.approvals import (
    decide_approval,
    get_investigation_record,
    init_approvals_table,
    list_approvals,
    list_investigations,
    save_investigation_record,
)
from database.maintenance import configure_sqlite_connection, get_database_status
from database.migrations.manager import apply_migrations
from security.audit_logger import init_audit_table, list_security_audit_logs, log_security_event
from security.auth import (
    authenticate_user,
    bootstrap_admin,
    count_users,
    create_user,
    init_auth_tables,
)
from security.headers import configure_security_middleware, get_allowed_cors_origins
from security.input_validation import (
    MAX_BATCH_RECORDS,
    MAX_CSV_UPLOAD_BYTES,
    redact_secrets,
    safe_resolve_within,
    validate_csv_upload,
    validate_identifier,
)
from security.permissions import AUTHORIZATION_MATRIX
from security.rate_limiter import DEFAULT_RATE_LIMITS, RATE_LIMITER
from security.session_manager import resolve_token, revoke_token, verify_csrf_token
from agents.llm_provider import get_llm_config
from monitoring.event_queue import BackpressureError
from monitoring.monitoring_service import MonitoringService
from agents.memory import (
    get_investigation_memory,
    init_memory_tables,
    record_analyst_feedback,
    save_investigation_memory,
)
from agents.orchestrator import (
    get_investigation_checkpoint_state,
    resume_investigation_workflow,
    run_multi_agent_investigation,
    start_investigation_workflow,
)
from ml.predict import clear_model_cache, get_active_dataset_key, list_available_models
from ml.preprocessing import run_preprocessing
from ml.train_model import train_all
from ml.validation import validate_all_datasets
from rag.embeddings import get_embedding_model_name
from rag.vector_store import COLLECTIONS, build_knowledge_base, get_collection_stats
from tools.dataset_tools import load_dataset_config, load_manifest, run_acquisition
from tools.detection_tools import classify_network_traffic
from tools.investigation_tools import build_incident_pdf_bytes
from core.config import get_cookie_secure, get_deployment_summary, inject_env_secrets_from_files, validate_runtime_config
from core.health import check_readiness, check_system_health
from core.job_manager import DurableJobManager
from core.metrics import SYSTEM_METRICS
from agents.execution_cache import LLM_CACHE
from agents.performance import get_recent_agent_performance
from agents.provider_resilience import PROVIDER_BREAKER
from ml.model_registry import (
    evaluate_promotion_criteria,
    get_registry_status,
    promote_model,
    rollback_model,
    verify_version_integrity,
)
from rag.cache import RAG_CACHE
from tools.knowledge_tools import search_security_knowledge
from tools.registry import TOOL_REGISTRY

DB = Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))
LOCK = threading.RLock()
JOBS_LOCK = threading.RLock()
JOBS: Dict[str, Dict[str, Any]] = {}
INVESTIGATION_POOL = ThreadPoolExecutor(max_workers=3, thread_name_prefix="cybersentinel-inv")
ACTIVE_INV_LOCK = threading.RLock()
ACTIVE_INV_HASHES: Dict[str, str] = {}
CANCELLED_INVS: set[str] = set()
EVENTS = {"login_failed", "login_success", "sensitive_access", "network", "malware_alert"}


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect() -> sqlite3.Connection:
    c = sqlite3.connect(DB, timeout=20)
    return configure_sqlite_connection(c, enable_wal=False)


def init() -> None:
    with closing(sqlite3.connect(DB, timeout=20)) as c:
        configure_sqlite_connection(c, enable_wal=True)
        with c:
            c.executescript(
                "CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, ts TEXT, ip TEXT, account TEXT, event TEXT, bytes INTEGER);"
                "CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, payload TEXT, status TEXT);"
                "CREATE TABLE IF NOT EXISTS audit(ts TEXT, incident TEXT, action TEXT);"
            )
    init_memory_tables(DB)
    init_approvals_table(DB)
    init_auth_tables(DB)
    init_audit_table(DB)
    apply_migrations(DB)
    _get_job_manager().reconcile_interrupted_jobs()


_JOB_MANAGERS: Dict[str, DurableJobManager] = {}
_JOB_MGR_LOCK = threading.RLock()


def _get_job_manager() -> DurableJobManager:
    key = str(DB.resolve())
    with _JOB_MGR_LOCK:
        if key not in _JOB_MANAGERS:
            _JOB_MANAGERS[key] = DurableJobManager(db_path=DB)
        return _JOB_MANAGERS[key]


def shutdown_job_managers() -> None:
    with _JOB_MGR_LOCK:
        for mgr in _JOB_MANAGERS.values():
            try:
                mgr.shutdown(wait=True, cancel_pending=True)
            except Exception:
                pass
        _JOB_MANAGERS.clear()


_MON_SERVICES: Dict[str, MonitoringService] = {}
_MON_LOCK = threading.RLock()


def get_monitoring_service() -> MonitoringService:
    key = str(DB.resolve())
    with _MON_LOCK:
        if key not in _MON_SERVICES:
            _MON_SERVICES[key] = MonitoringService(db_path=DB)
        return _MON_SERVICES[key]


def shutdown_monitoring_services() -> None:
    with _MON_LOCK:
        for svc in _MON_SERVICES.values():
            try:
                svc.shutdown()
            except Exception:
                pass
        _MON_SERVICES.clear()


def _client_ip(request: Optional[Request]) -> str:
    if request is None:
        return "127.0.0.1"
    if request.client and request.client.host:
        return str(request.client.host)[:64]
    return "127.0.0.1"


def _actor_name(user: Any) -> str:
    return str(user.get("username", "anonymous")) if isinstance(user, dict) else "local_python"


def _actor_role(user: Any) -> str:
    return str(user.get("role", "none")) if isinstance(user, dict) else "Security Analyst"


def _rate_limit_check(bucket: str, request: Optional[Request], actor: str = "anonymous") -> None:
    if request is None:
        return
    limit, window = DEFAULT_RATE_LIMITS.get(bucket, (60, 60))
    ip = _client_ip(request)
    allowed, _rem, retry_after = RATE_LIMITER.check(f"{bucket}:{ip}", limit, window)
    if not allowed:
        log_security_event(
            event_type="rate_limited",
            actor=actor,
            role="none",
            client_ip=ip,
            endpoint=request.url.path,
            method=request.method,
            status_code=429,
            outcome="blocked",
            details={"bucket": bucket, "retry_after": retry_after},
            db_path=DB,
        )
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded for {bucket}. Retry after {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )


def _extract_token(request: Request, authorization: Optional[str] = None) -> str:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization.split(" ", 1)[1].strip()
    return str(request.cookies.get("cs_session") or "").strip()


def _require_roles(*allowed_roles: str, allow_legacy_unbootstrapped: bool = False):
    def _dep(request: Request, authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
        bearer_used = bool(authorization and authorization.lower().startswith("bearer "))
        tok = _extract_token(request, authorization)
        user = resolve_token(tok, db_path=DB) if tok else None
        ip = _client_ip(request)
        if user:
            if not bearer_used and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
                hdr_csrf = request.headers.get("x-csrf-token")
                cookie_csrf = request.cookies.get("cs_csrf")
                csrf_strict = os.getenv("CYBERSENTINEL_CSRF_STRICT", "false").lower() == "true"
                if csrf_strict or hdr_csrf is not None:
                    if not verify_csrf_token(tok, hdr_csrf, cookie_csrf, db_path=DB):
                        log_security_event(
                            event_type="csrf_denied",
                            actor=user["username"],
                            role=user["role"],
                            client_ip=ip,
                            endpoint=request.url.path,
                            method=request.method,
                            status_code=403,
                            outcome="denied",
                            details={"reason": "csrf_verification_failed"},
                            db_path=DB,
                        )
                        raise HTTPException(403, "CSRF verification failed")
            if user["role"] not in allowed_roles:
                log_security_event(
                    event_type="rbac_denied",
                    actor=user["username"],
                    role=user["role"],
                    client_ip=ip,
                    endpoint=request.url.path,
                    method=request.method,
                    status_code=403,
                    outcome="denied",
                    details={"required_roles": sorted(allowed_roles)},
                    db_path=DB,
                )
                raise HTTPException(
                    403,
                    f"Forbidden: role '{user['role']}' lacks permission. Required: {', '.join(sorted(allowed_roles))}.",
                )
            return user
        if (
            allow_legacy_unbootstrapped
            and count_users(DB) == 0
            and os.getenv("CYBERSENTINEL_AUTH_STRICT", "false").lower() != "true"
        ):
            return {"username": "local_unbootstrapped", "role": "Security Analyst"}
        log_security_event(
            event_type="auth_required",
            actor="anonymous",
            role="none",
            client_ip=ip,
            endpoint=request.url.path,
            method=request.method,
            status_code=401,
            outcome="denied",
            details={"required_roles": sorted(allowed_roles)},
            db_path=DB,
        )
        raise HTTPException(401, "Authentication required. Bootstrap admin or sign in via /api/auth/login.")

    return _dep


def ingest(raw: str) -> int:
    reader = csv.DictReader(io.StringIO(raw))
    required = {"timestamp", "ip", "account", "event", "bytes"}
    if not required.issubset(reader.fieldnames or []):
        raise ValueError("Required columns: " + ", ".join(sorted(required)))
    rows = []
    import ipaddress

    for r in reader:
        if len(rows) >= 10000:
            raise ValueError("Maximum 10000 rows per upload")
        dt = datetime.fromisoformat(r["timestamp"].replace("Z", "+00:00"))
        if dt.tzinfo is None:
            raise ValueError("Timestamp must include timezone")
        ts = dt.astimezone(timezone.utc).isoformat()
        ip = str(ipaddress.ip_address(r["ip"]))
        account = r["account"].strip()
        event = r["event"]
        b = int(r["bytes"])
        if event not in EVENTS or not account or len(account) > 100 or not 0 <= b <= 10 ** 12:
            raise ValueError("Invalid event, account or bytes")
        key = hashlib.sha256(json.dumps([ts, ip, account, event, b]).encode()).hexdigest()
        rows.append((key, ts, ip, account, event, b))
    with LOCK, closing(connect()) as c:
        with c:
            before = c.total_changes
            c.executemany("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?)", rows)
            return c.total_changes - before


def investigate(rows: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    event_dicts = [dict(r) for r in rows]
    return run_multi_agent_investigation(event_dicts, db_path=DB)


def scan() -> int:
    new_memories: List[Dict[str, Any]] = []
    groups: Dict[Any, List[Dict[str, Any]]] = {}
    with LOCK, closing(connect()) as c:
        for r in c.execute("SELECT * FROM events ORDER BY ts"):
            rd = dict(r)
            bucket = int(datetime.fromisoformat(rd["ts"]).timestamp()) // 900
            groups.setdefault((rd["ip"], rd["account"], bucket), []).append(rd)

    discovered: List[tuple[str, Dict[str, Any]]] = []
    for key, rows in groups.items():
        p = investigate(rows)
        if not p:
            continue
        ident = hashlib.sha256(json.dumps([key, p["kind"], [r["id"] for r in rows]]).encode()).hexdigest()[:16]
        p["id"] = ident
        discovered.append((ident, p))

    count = 0
    if discovered:
        with LOCK, closing(connect()) as c:
            with c:
                for ident, p in discovered:
                    cur = c.execute("INSERT OR IGNORE INTO incidents VALUES(?,?,?)", (ident, json.dumps(p), "Pending"))
                    count += cur.rowcount
                    if cur.rowcount:
                        c.execute("INSERT INTO audit VALUES(?,?,?)", (now(), ident, "Created"))
                        new_memories.append({"ident": ident, "payload": p})

    for item in new_memories:
        p = item["payload"]
        save_investigation_memory(
            incident_id=item["ident"],
            state_summary={
                "kind": p.get("kind"),
                "severity": p.get("severity"),
                "score": p.get("score"),
                "mitre_techniques": p.get("mitre_techniques", []),
                "confirmed_findings": p.get("confirmed_findings", []),
                "suspected_findings": p.get("suspected_findings", []),
                "unknown_information": p.get("unknown_information", []),
            },
            decisions=p.get("proposed_actions", []),
            retrieved_evidence=p.get("source_citations", p.get("knowledge", [])),
            execution_mode=p.get("execution_mode", "deterministic_fallback"),
            db_path=DB,
        )
    return count


@asynccontextmanager
async def lifespan(app: FastAPI):
    inject_env_secrets_from_files()
    validate_runtime_config()
    init()
    stop = threading.Event()

    def worker() -> None:
        while not stop.wait(300):
            try:
                scan()
            except Exception as e:
                print("Scheduled scan failed:", e)

    def _warmup() -> None:
        try:
            from rag.embeddings import get_embeddings

            get_embeddings()
        except Exception:
            pass

    threading.Thread(target=_warmup, daemon=True).start()
    t = threading.Thread(target=worker, daemon=True)
    t.start()
    yield
    stop.set()
    t.join(timeout=2)
    shutdown_job_managers()
    shutdown_monitoring_services()


app = FastAPI(title="CyberSentinel AI", lifespan=lifespan)
configure_security_middleware(app)


@app.middleware("http")
async def metrics_timing_middleware(request: Request, call_next):
    t0 = time.perf_counter()
    response = await call_next(request)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    SYSTEM_METRICS.record_http_request(request.url.path, request.method, response.status_code, dt_ms)
    return response


class Upload(BaseModel):
    csv: str


class Decision(BaseModel):
    action: str


class JobProfileRequest(BaseModel):
    profile: str = Field(default="sample", pattern="^(sample|full)$")
    confirm_large: bool = False


class BuildKbRequest(BaseModel):
    rebuild: bool = False


class SyncRequest(BaseModel):
    profile: str = Field(default="sample", pattern="^(sample|full)$")
    reindex: bool = True


class KnowledgeQueryRequest(BaseModel):
    query: str = Field(..., min_length=2, max_length=1000)
    collections: Optional[List[str]] = None
    top_k: int = Field(default=5, ge=1, le=15)
    similarity_threshold: float = Field(default=0.20, ge=0.0, le=1.0)
    metadata_filter: Optional[Dict[str, Any]] = None
    mode: str = Field(default="hybrid", pattern="^(hybrid|vector|bm25|exact)$")


class FeedbackRequest(BaseModel):
    feedback_type: str = Field(..., pattern="^(validated|approved|rejected|comment)$")
    comment: str = Field(default="", max_length=1000)
    approved_actions: List[str] = Field(default_factory=list)
    rejected_actions: List[str] = Field(default_factory=list)


class TrafficAnalyzeRequest(BaseModel):
    flow_records: Optional[List[Dict[str, Any]]] = Field(default=None, min_length=1, max_length=200)
    records: Optional[List[Dict[str, Any]]] = Field(default=None, min_length=1, max_length=200)
    dataset_key: Optional[str] = None


class TrainModelRequest(BaseModel):
    profile: str = Field(default="sample", pattern="^(sample|full)$")
    dataset: Optional[str] = None
    max_train_rows: Optional[int] = Field(default=None, ge=100)


def _start_background_job(
    job_type: str,
    fn: Callable[[Callable[..., None]], Any],
    *,
    idempotency_key: str = "",
    created_by: str = "system",
) -> Dict[str, Any]:
    return _get_job_manager().start_job(
        job_type=job_type,
        fn=fn,
        idempotency_key=idempotency_key,
        created_by=created_by,
    )


@app.get("/", response_class=HTMLResponse)
def home() -> str:
    return (ROOT / "dashboard.html").read_text(encoding="utf-8")


@app.post("/api/upload")
def upload(
    body: Upload,
    request: Request = None,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, int]:
    _rate_limit_check("upload_ingest", request, actor=_actor_name(_user))
    try:
        validate_csv_upload(body.csv)
        return {"inserted": ingest(body.csv), "new_incidents": scan()}
    except (ValueError, TypeError, KeyError) as e:
        raise HTTPException(400, redact_secrets(str(e)))


@app.post("/api/demo")
def demo(
    request: Request = None,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, int]:
    _rate_limit_check("upload_ingest", request, actor=_actor_name(_user))
    raw = (ROOT / "data/demo.csv").read_text(encoding="utf-8")
    validate_csv_upload(raw)
    return {"inserted": ingest(raw), "new_incidents": scan()}


@app.post("/api/scan")
def run_scan(
    request: Request = None,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, int]:
    _rate_limit_check("upload_ingest", request, actor=_actor_name(_user))
    return {"new_incidents": scan()}


@app.get("/api/incidents")
def incidents(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    with closing(connect()) as c:
        return {
            "events": c.execute("SELECT count(*) FROM events").fetchone()[0],
            "incidents": [
                dict(json.loads(r["payload"]), status=r["status"])
                for r in c.execute("SELECT * FROM incidents ORDER BY rowid DESC")
            ],
        }


@app.post("/api/incidents/{ident}/decision")
def decision(
    ident: str,
    body: Decision,
    user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    try:
        clean_id = validate_identifier(ident, "incident_id")
    except ValueError as e:
        raise HTTPException(400, str(e))
    if body.action not in ["Approved", "Rejected"]:
        raise HTTPException(400, "Invalid decision")
    with LOCK, closing(connect()) as c:
        with c:
            r = c.execute("UPDATE incidents SET status=? WHERE id=? AND status='Pending'", (body.action, clean_id))
            if not r.rowcount:
                raise HTTPException(409, "Incident missing or already reviewed")
            c.execute("INSERT INTO audit VALUES(?,?,?)", (now(), clean_id, body.action + " (simulation only)"))
    log_security_event(
        event_type="incident_decision",
        actor=_actor_name(user),
        role=_actor_role(user),
        endpoint=f"/api/incidents/{clean_id}/decision",
        method="POST",
        status_code=200,
        outcome="success",
        details={"incident_id": clean_id, "decision": body.action, "executed": False},
        db_path=DB,
    )
    return {"status": body.action, "executed": False}


@app.get("/api/incidents/{ident}/report")
def report(
    ident: str,
    request: Request = None,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Response:
    _rate_limit_check("reports_export", request, actor=_actor_name(_user))
    try:
        clean_id = validate_identifier(ident, "incident_id")
    except ValueError as e:
        raise HTTPException(400, str(e))
    with closing(connect()) as c:
        r = c.execute("SELECT * FROM incidents WHERE id=?", (clean_id,)).fetchone()
        audit = c.execute("SELECT * FROM audit WHERE incident=?", (clean_id,)).fetchall()
    if not r:
        raise HTTPException(404, "Not found")
    p = json.loads(r["payload"])
    pdf_bytes = build_incident_pdf_bytes(p, status=r["status"], audit_records=[dict(a) for a in audit])
    return Response(
        pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="incident.pdf"'},
    )


# ---------- Knowledge Management & ML Operations Endpoints ----------

@app.get("/api/knowledge/status")
def knowledge_status(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    """Return real, live system state across datasets, preprocessing, ML models, ChromaDB, and jobs."""
    ds_cfg = load_dataset_config()
    manifest = load_manifest()

    prep_path = ROOT / "data" / "processed" / "preprocessing_summary.json"
    prep_summary = json.loads(prep_path.read_text(encoding="utf-8")) if prep_path.exists() else {}

    metrics_path = ROOT / "models" / "training_metrics.json"
    ml_metrics = json.loads(metrics_path.read_text(encoding="utf-8")) if metrics_path.exists() else {}

    vdb_stats = get_collection_stats()
    llm_info = get_llm_config()

    rows: List[Dict[str, Any]] = []
    for key, cfg_item in ds_cfg.get("datasets", {}).items():
        m_item = manifest.get("datasets", {}).get(key, {})
        p_item = prep_summary.get("datasets", {}).get(key, {})
        ml_item = ml_metrics.get("datasets", {}).get(key, {})
        rows.append(
            {
                "id": key,
                "kind": "dataset",
                "name": cfg_item["name"],
                "source_url": cfg_item["source_url"],
                "download_status": m_item.get("status", "not_downloaded"),
                "size_bytes": m_item.get("total_size_bytes", 0),
                "record_count": m_item.get("record_count", 0),
                "preprocessing_status": p_item.get("status", "not_preprocessed"),
                "processed_records": p_item.get("processed_records", 0),
                "model_training_status": ml_item.get("status", "not_applicable" if cfg_item["category"] != "network_traffic" else "not_trained"),
                "best_model": ml_item.get("best_model"),
                "best_accuracy": ml_item.get("best_test_metrics", {}).get("accuracy"),
                "indexed_collection": None,
                "indexed_documents": 0,
                "last_synced": m_item.get("last_synced"),
                "version": m_item.get("version"),
                "error": m_item.get("error"),
            }
        )

    for key, cfg_item in ds_cfg.get("knowledge_sources", {}).items():
        m_item = manifest.get("knowledge_sources", {}).get(key, {})
        col = cfg_item.get("collection")
        col_count = vdb_stats.get("collections", {}).get(col, 0)
        rows.append(
            {
                "id": key,
                "kind": "knowledge_source",
                "name": cfg_item["name"],
                "source_url": cfg_item["source_url"],
                "download_status": m_item.get("status", "not_downloaded"),
                "size_bytes": m_item.get("total_size_bytes", 0),
                "record_count": m_item.get("record_count", 0),
                "preprocessing_status": "chunked_and_normalized" if m_item.get("status") == "downloaded" else "not_ready",
                "processed_records": m_item.get("record_count", 0),
                "model_training_status": "not_applicable",
                "best_model": None,
                "best_accuracy": None,
                "indexed_collection": col,
                "indexed_documents": col_count,
                "last_synced": m_item.get("last_synced"),
                "version": m_item.get("version"),
                "error": m_item.get("error"),
            }
        )

    active_jobs = _get_job_manager().list_jobs(limit=10)

    return {
        "sources": rows,
        "vector_db": vdb_stats,
        "ml_summary": ml_metrics,
        "preprocessing_summary": prep_summary,
        "llm": llm_info,
        "jobs": active_jobs,
    }


@app.post("/api/jobs/download")
def start_download_job(
    body: JobProfileRequest,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    return _start_background_job(
        f"download_{body.profile}",
        lambda cb: run_acquisition(profile=body.profile, confirm_large=body.confirm_large, progress_cb=cb),
    )


@app.post("/api/jobs/preprocess")
def start_preprocess_job(
    body: JobProfileRequest,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    return _start_background_job(
        f"preprocess_{body.profile}",
        lambda cb: (cb(f"Preprocessing datasets ({body.profile})..."), run_preprocessing(profile=body.profile))[1],
    )


@app.post("/api/jobs/build-kb")
def start_build_kb_job(
    body: BuildKbRequest,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    return _start_background_job(
        "build_knowledge_base",
        lambda cb: (cb("Indexing documents into ChromaDB..."), build_knowledge_base(incremental=not body.rebuild))[1],
    )


@app.post("/api/jobs/train-ml")
def start_train_ml_job(
    body: JobProfileRequest,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    return _start_background_job(
        f"train_ml_{body.profile}",
        lambda cb: (cb(f"Training ML detection models ({body.profile})..."), train_all(profile=body.profile))[1],
    )


@app.post("/api/jobs/sync-knowledge")
def start_sync_knowledge_job(
    body: SyncRequest,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    def _run(cb: Callable[[str], None]) -> Dict[str, Any]:
        manifest = run_acquisition(profile=body.profile, knowledge_only=True, confirm_large=True, progress_cb=cb)
        kb_res = None
        if body.reindex:
            cb("Incrementally indexing synced threat intelligence into ChromaDB...")
            kb_res = build_knowledge_base(incremental=True)
        return {"knowledge_sources": manifest.get("knowledge_sources", {}), "kb_update": kb_res}

    return _start_background_job("sync_threat_intelligence", _run)


@app.get("/api/jobs")
def list_jobs_endpoint(
    status: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    jobs = _get_job_manager().list_jobs(limit=limit, status=status)
    return {"count": len(jobs), "jobs": jobs}


@app.get("/api/jobs/{job_id}")
def get_job_status(
    job_id: str,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    job = _get_job_manager().get_job(job_id)
    if not job:
        raise HTTPException(404, "Job not found")
    return job


@app.post("/api/jobs/{job_id}/cancel")
def cancel_job_endpoint(
    job_id: str,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    job = _get_job_manager().cancel_job(job_id)
    if not job:
        raise HTTPException(404, "Job not found")
    return job


@app.post("/api/knowledge/query")
def query_knowledge_endpoint(
    body: KnowledgeQueryRequest,
    request: Request,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    _rate_limit_check("knowledge_search", request, actor=_user.get("username", "anonymous"))
    out = search_security_knowledge(
        query=body.query,
        collections=body.collections,
        top_k=body.top_k,
        similarity_threshold=body.similarity_threshold,
        metadata_filter=body.metadata_filter,
        mode=body.mode,
    )
    return out.model_dump()


# ---------- Phase 3: Knowledge Intelligence, Agent Memory & Feedback Endpoints ----------

@app.get("/api/knowledge/collections")
def knowledge_collections(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    vdb = get_collection_stats()
    return {
        "embedding_model": get_embedding_model_name(),
        "persist_directory": vdb.get("persist_directory"),
        "status": vdb.get("status"),
        "total_documents": vdb.get("total_documents", 0),
        "collections": vdb.get("collections", {}),
    }


@app.get("/api/knowledge/sources")
def knowledge_sources(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    cfg = load_dataset_config().get("knowledge_sources", {})
    manifest = load_manifest().get("knowledge_sources", {})
    vdb = get_collection_stats().get("collections", {})
    items = []
    for key, kcfg in cfg.items():
        m = manifest.get(key, {})
        col = kcfg.get("collection")
        items.append(
            {
                "id": key,
                "name": kcfg.get("name"),
                "collection": col,
                "indexed_documents": vdb.get(col, 0),
                "source_url": kcfg.get("source_url"),
                "license": kcfg.get("license"),
                "status": m.get("status", "not_downloaded"),
                "version": m.get("version"),
                "record_count": m.get("record_count", 0),
                "total_size_bytes": m.get("total_size_bytes", 0),
                "last_synced": m.get("last_synced"),
                "error": m.get("error"),
            }
        )
    return {"embedding_model": get_embedding_model_name(), "sources": items}


@app.post("/api/knowledge/search")
def knowledge_search(
    body: KnowledgeQueryRequest,
    request: Request,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    _rate_limit_check("knowledge_search", request, actor=_user.get("username", "anonymous"))
    out = search_security_knowledge(
        query=body.query,
        collections=body.collections,
        top_k=body.top_k,
        similarity_threshold=body.similarity_threshold,
        metadata_filter=body.metadata_filter,
        mode=body.mode,
    )
    return out.model_dump()


@app.post("/api/knowledge/sync")
def knowledge_sync(
    body: SyncRequest,
    request: Request,
    user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    _rate_limit_check("knowledge_sync", request, actor=user.get("username", "anonymous"))

    def _run(cb: Callable[..., None]) -> Dict[str, Any]:
        cb("Starting incremental threat intelligence synchronization...", 15)
        manifest = run_acquisition(profile=body.profile, knowledge_only=True, confirm_large=True, progress_cb=lambda m: cb(m, 55))
        kb_res = None
        if body.reindex:
            cb("Incrementally indexing updated documents into ChromaDB...", 75)
            kb_res = build_knowledge_base(incremental=True)
        return {"knowledge_sources": manifest.get("knowledge_sources", {}), "kb_update": kb_res}

    return _start_background_job("knowledge_sync", _run)


@app.post("/api/knowledge/reindex")
def knowledge_reindex(
    body: BuildKbRequest,
    request: Request,
    user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    _rate_limit_check("knowledge_sync", request, actor=user.get("username", "anonymous"))

    def _run(cb: Callable[..., None]) -> Dict[str, Any]:
        cb(f"Reindexing ChromaDB collections (rebuild={body.rebuild})...", 25)
        res = build_knowledge_base(incremental=not body.rebuild)
        return res

    return _start_background_job("knowledge_reindex", _run)


@app.get("/api/knowledge/sync/progress")
def knowledge_sync_progress(
    job_id: Optional[str] = None,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    mgr = _get_job_manager()
    if job_id:
        job = mgr.get_job(job_id)
        if not job:
            raise HTTPException(404, "Sync/reindex job not found")
        return job
    sync_jobs = [
        j for j in mgr.list_jobs(limit=50)
        if any(k in j.get("job_type", "") for k in ("knowledge_sync", "knowledge_reindex", "sync_threat_intelligence", "build_knowledge_base"))
    ]
    if sync_jobs:
        return sync_jobs[0]
    return {"status": "idle", "progress_percent": 0, "logs": []}


@app.get("/api/agents/status")
def agents_status(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    llm_info = get_llm_config()
    exec_path = ROOT / "logs" / "agent_execution.jsonl"
    recent_runs = []
    if exec_path.exists():
        for ln in reversed(exec_path.read_text(encoding="utf-8", errors="ignore").splitlines()[-10:]):
            try:
                recent_runs.append(json.loads(ln))
            except Exception:
                continue
    agents_catalog = [
        {"name": "Supervisor Agent", "role": "Dynamic planner, conditional router, limit & replanning supervisor", "status": "available", "sources": ["All"]},
        {"name": "Log Analysis Agent", "role": "Log parsing, pattern extraction & LogHub reference matching", "status": "available", "sources": ["LogHub", "historical_incidents"]},
        {"name": "Threat Detection Agent", "role": "Schema validation, ML inference & Sigma rule matching", "status": "available", "sources": ["CSE-CIC-IDS2018 ML", "detection_rules"]},
        {"name": "Knowledge Retrieval Agent", "role": "Query classification, reformulation & hybrid RRF retrieval", "status": "available", "sources": COLLECTIONS},
        {"name": "Investigation Agent", "role": "Evidence correlation, MITRE/CVE/KEV mapping & tiering", "status": "available", "sources": ["mitre_attack", "vulnerability_intelligence", "cisa_kev", "historical_incidents"]},
        {"name": "Risk Assessment Agent", "role": "Explainable risk scoring with CVSS/KEV & asset tiering", "status": "available", "sources": ["NVD", "CISA KEV", "security_policies"]},
        {"name": "Response Agent", "role": "Evidence-grounded defensive actions with approval gates", "status": "available", "sources": ["mitre_attack", "security_policies"]},
        {"name": "Reporting Agent", "role": "Comprehensive 12-section report & ReportLab PDF export", "status": "available", "sources": ["All investigation artifacts"]},
    ]
    all_invs = list_investigations(limit=50, db_path=DB)
    pending_aprs = list_approvals(status="Pending", db_path=DB)
    return {
        "execution_mode": "llm_agentic" if llm_info.get("api_key_configured") else "deterministic_fallback",
        "llm": llm_info,
        "langsmith_enabled": os.getenv("LANGCHAIN_TRACING_V2", "false").lower() == "true" and bool(os.getenv("LANGCHAIN_API_KEY", "").strip()),
        "worker_pool_max_workers": 3,
        "tool_registry_count": len(TOOL_REGISTRY.list_tools()),
        "investigation_counts": {
            "active": sum(1 for i in all_invs if i["status"] in {"queued", "running"}),
            "waiting_for_approval": sum(1 for i in all_invs if i["status"] == "waiting_for_approval"),
            "completed": sum(1 for i in all_invs if i["status"] == "completed"),
            "failed": sum(1 for i in all_invs if i["status"] == "failed"),
            "cancelled": sum(1 for i in all_invs if i["status"] == "cancelled"),
        },
        "pending_approvals_count": len(pending_aprs),
        "provider_circuit_breaker": PROVIDER_BREAKER.status(),
        "llm_cache": LLM_CACHE.stats(),
        "recent_performance": get_recent_agent_performance(limit=15),
        "agents": agents_catalog,
        "recent_executions": recent_runs,
    }


@app.get("/api/agents/traces/{incident_id}")
def agent_trace_for_incident(
    incident_id: str,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    with closing(connect()) as c:
        r = c.execute("SELECT payload, status FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if not r:
        raise HTTPException(404, "Incident not found")
    p = json.loads(r["payload"])
    mem = get_investigation_memory(incident_id, db_path=DB)
    return {
        "incident_id": incident_id,
        "status": r["status"],
        "execution_mode": p.get("execution_mode", "deterministic_fallback"),
        "trace": p.get("trace", []),
        "memory": mem.get("memory"),
    }


@app.get("/api/incidents/{incident_id}/evidence")
def incident_evidence(
    incident_id: str,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    with closing(connect()) as c:
        r = c.execute("SELECT payload, status FROM incidents WHERE id=?", (incident_id,)).fetchone()
        audit = c.execute("SELECT ts, action FROM audit WHERE incident=?", (incident_id,)).fetchall()
    if not r:
        raise HTTPException(404, "Incident not found")
    p = json.loads(r["payload"])
    mem = get_investigation_memory(incident_id, db_path=DB)
    return {
        "incident_id": incident_id,
        "status": r["status"],
        "ml_findings": p.get("ml_findings", []),
        "rule_based_findings": p.get("rule_based_findings", []),
        "confirmed_findings": p.get("confirmed_findings", []),
        "suspected_findings": p.get("suspected_findings", []),
        "unknown_information": p.get("unknown_information", []),
        "mitre_techniques": p.get("mitre_techniques", []),
        "relevant_cve_information": p.get("relevant_cve_information", []),
        "source_citations": p.get("source_citations", p.get("knowledge", [])),
        "proposed_actions": p.get("proposed_actions", []),
        "audit": [dict(a) for a in audit],
        "memory": mem.get("memory"),
        "feedback": mem.get("feedback", []),
    }


@app.post("/api/incidents/{incident_id}/feedback")
def incident_feedback(
    incident_id: str,
    body: FeedbackRequest,
    user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    try:
        clean_id = validate_identifier(incident_id, "incident_id")
    except ValueError as e:
        raise HTTPException(400, str(e))
    try:
        return record_analyst_feedback(
            incident_id=clean_id,
            feedback_type=body.feedback_type,
            comment=body.comment,
            approved_actions=body.approved_actions,
            rejected_actions=body.rejected_actions,
            db_path=DB,
            index_validated_to_kb=(body.feedback_type.lower() in {"validated", "approved"}),
        )
    except KeyError as e:
        raise HTTPException(404, str(e))


@app.post("/api/analyze/traffic")
def analyze_traffic_endpoint(
    body: TrafficAnalyzeRequest,
    request: Request,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    _rate_limit_check("models_predict", request, actor=_user.get("username", "anonymous"))
    recs = body.flow_records or body.records
    if not recs:
        raise HTTPException(400, "Provide flow_records or records.")
    out = classify_network_traffic(flow_records=recs, dataset_key=body.dataset_key)
    return out.model_dump()


# ---------- Phase 2: Dataset Validation, Model Analytics & Inference Endpoints ----------

@app.get("/api/datasets/status")
def datasets_status(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    val_path = ROOT / "reports" / "dataset_validation_report.json"
    validation = json.loads(val_path.read_text(encoding="utf-8")) if val_path.exists() else validate_all_datasets(save_report=False)
    prep_path = ROOT / "data" / "processed" / "preprocessing_summary.json"
    prep = json.loads(prep_path.read_text(encoding="utf-8")) if prep_path.exists() else {}
    return {
        "validation": validation,
        "preprocessing": prep,
    }


@app.get("/api/models/status")
def models_status(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    models_dir = ROOT / "models"
    meta_path = models_dir / "model_metadata.json"
    metadata = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    expected_files = [
        "threat_classifier.joblib",
        "anomaly_detector.joblib",
        "preprocessing_pipeline.joblib",
        "feature_schema.json",
        "label_mapping.json",
        "model_metadata.json",
        "evaluation_metrics.json",
    ]
    artifact_checks = {f: (models_dir / f).exists() for f in expected_files}
    active_ds = get_active_dataset_key()
    return {
        "status": "ready" if active_ds and all(artifact_checks.values()) else ("partial" if active_ds else "not_trained"),
        "active_dataset": active_ds,
        "available_models": list_available_models(),
        "model_version": metadata.get("model_version"),
        "best_model": metadata.get("best_model"),
        "trained_at": metadata.get("trained_at"),
        "selection_rationale": metadata.get("selection_rationale"),
        "artifact_checks": artifact_checks,
        "metadata": metadata,
    }


@app.get("/api/models/metrics")
def models_metrics(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    models_dir = ROOT / "models"
    eval_path = models_dir / "evaluation_metrics.json"
    train_path = models_dir / "training_metrics.json"
    eval_data = json.loads(eval_path.read_text(encoding="utf-8")) if eval_path.exists() else {}
    train_data = json.loads(train_path.read_text(encoding="utf-8")) if train_path.exists() else {}
    return {
        "evaluation": eval_data,
        "training_summary": train_data,
    }


@app.post("/api/models/predict")
def models_predict(
    body: TrafficAnalyzeRequest,
    request: Request,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    _rate_limit_check("models_predict", request, actor=_user.get("username", "anonymous"))
    recs = body.records or body.flow_records
    if not recs:
        raise HTTPException(400, "Provide records or flow_records for inference.")
    out = classify_network_traffic(flow_records=recs, dataset_key=body.dataset_key)
    res = out.model_dump()
    if res.get("unsupported_schema"):
        raise HTTPException(422, detail=res)
    return res


@app.post("/api/models/train")
def models_train(
    body: TrainModelRequest,
    request: Request,
    user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    _rate_limit_check("models_train", request, actor=user.get("username", "anonymous"))

    def _run(cb: Callable[..., None]) -> Dict[str, Any]:
        res = train_all(
            profile=body.profile,
            dataset=body.dataset,
            max_train_rows=body.max_train_rows,
            progress_cb=cb,
        )
        clear_model_cache()
        return res

    return _start_background_job(f"train_model_{body.profile}", _run)


@app.get("/api/training/progress")
def training_progress(
    job_id: Optional[str] = None,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    mgr = _get_job_manager()
    if job_id:
        job = mgr.get_job(job_id)
        if not job:
            raise HTTPException(404, "Training job not found")
        return job
    train_jobs = [j for j in mgr.list_jobs(limit=50) if "train" in j.get("job_type", "")]
    if train_jobs:
        return train_jobs[0]
    return {"status": "idle", "progress_percent": 0, "logs": []}


@app.get("/api/eda/plots")
def eda_plots(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    eda_summary = ROOT / "reports" / "eda" / "eda_summary.json"
    if eda_summary.exists():
        return json.loads(eda_summary.read_text(encoding="utf-8"))
    eda_dir = ROOT / "reports" / "eda"
    plots = [f"reports/eda/{p.name}" for p in sorted(eda_dir.glob("*.png"))] if eda_dir.exists() else []
    return {"plots_count": len(plots), "plots": plots}


@app.get("/reports/eda/{filename}")
def serve_eda_plot(
    filename: str,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Response:
    eda_dir = (ROOT / "reports" / "eda").resolve()
    try:
        target = safe_resolve_within(eda_dir, filename, allowed_exts={".png"})
    except ValueError:
        raise HTTPException(404, "EDA plot not found")
    if not target.exists():
        raise HTTPException(404, "EDA plot not found")
    return Response(target.read_bytes(), media_type="image/png")


@app.get("/api/logs/agents")
def agent_execution_logs(
    limit: int = 50,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    exec_path = ROOT / "logs" / "agent_execution.jsonl"
    dl_path = ROOT / "logs" / "dataset_downloads.log"

    agent_entries: List[Dict[str, Any]] = []
    if exec_path.exists():
        lines = exec_path.read_text(encoding="utf-8", errors="ignore").splitlines()[-limit:]
        for ln in reversed(lines):
            try:
                agent_entries.append(json.loads(ln))
            except Exception:
                continue

    download_lines: List[str] = []
    if dl_path.exists():
        download_lines = dl_path.read_text(encoding="utf-8", errors="ignore").splitlines()[-limit:]

    return {"agent_logs": agent_entries, "download_logs": download_lines}


# ---------- Phase 4: Autonomous Investigations, SSE Streaming, Tool Registry & Approval Gateway ----------

class StartInvestigationRequest(BaseModel):
    objective: str = Field(..., min_length=2, max_length=1000)
    events: List[Dict[str, Any]] = Field(default_factory=list)
    raw_log_lines: List[str] = Field(default_factory=list)
    flow_records: List[Dict[str, Any]] = Field(default_factory=list)
    asset_importance: str = Field(default="standard", pattern="^(low|standard|high|critical)$")
    is_demo: bool = False
    enable_interrupt: bool = True


class ResumeInvestigationRequest(BaseModel):
    decision: str = Field(default="Approved", pattern="^(Approved|Rejected|Cancelled)$")
    analyst_id: str = Field(default="local_analyst", min_length=1, max_length=64)
    comments: str = Field(default="", max_length=1000)


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(Approved|Rejected|Cancelled)$")
    analyst_id: str = Field(default="local_analyst", min_length=1, max_length=64)
    comments: str = Field(default="", max_length=1000)


@app.post("/api/investigations/start")
def start_investigation_endpoint(
    body: StartInvestigationRequest,
    request: Request,
    x_analyst_id: Optional[str] = Header(default="local_analyst"),
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    """Start an asynchronous, checkpointed multi-agent investigation with deduplication and bounded concurrency."""
    _rate_limit_check("investigations_start", request, actor=_user.get("username", "anonymous"))
    req_hash = hashlib.sha256(
        json.dumps(
            [body.objective, body.events, body.raw_log_lines, body.flow_records, body.asset_importance],
            sort_keys=True,
            default=str,
        ).encode()
    ).hexdigest()

    with ACTIVE_INV_LOCK:
        existing_id = ACTIVE_INV_HASHES.get(req_hash)
        if existing_id:
            rec = get_investigation_record(existing_id, db_path=DB)
            if rec and rec["status"] in {"queued", "running", "waiting_for_approval"}:
                return {
                    "investigation_id": existing_id,
                    "status": rec["status"],
                    "deduplicated": True,
                    "is_demo": body.is_demo,
                }
        active_count = sum(
            1
            for iid in ACTIVE_INV_HASHES.values()
            if (get_investigation_record(iid, db_path=DB) or {}).get("status") in {"queued", "running"}
        )
        if active_count >= 6:
            raise HTTPException(429, "Maximum concurrent background investigations reached. Retry shortly.")

        inv_id = f"inv_{uuid.uuid4().hex[:12]}"
        ACTIVE_INV_HASHES[req_hash] = inv_id
        save_investigation_record(
            investigation_id=inv_id,
            objective=body.objective,
            status="queued",
            execution_mode="pending",
            state_dict={
                "investigation_id": inv_id,
                "incident_id": inv_id,
                "investigation_objective": body.objective,
                "current_status": "queued",
                "is_demo": body.is_demo,
                "requested_by": x_analyst_id,
            },
            db_path=DB,
        )

    def _bg_worker() -> None:
        try:
            with ACTIVE_INV_LOCK:
                if inv_id in CANCELLED_INVS:
                    return
            save_investigation_record(
                investigation_id=inv_id,
                objective=body.objective,
                status="running",
                execution_mode="running",
                state_dict={"investigation_id": inv_id, "current_status": "running", "is_demo": body.is_demo},
                db_path=DB,
            )
            start_investigation_workflow(
                investigation_id=inv_id,
                incident_id=inv_id,
                events=body.events,
                raw_log_lines=body.raw_log_lines,
                flow_records=body.flow_records,
                objective=body.objective,
                asset_importance=body.asset_importance,
                enable_interrupt=body.enable_interrupt,
                is_demo=body.is_demo,
                db_path=DB,
            )
        except Exception as exc:
            save_investigation_record(
                investigation_id=inv_id,
                objective=body.objective,
                status="failed",
                execution_mode="deterministic_fallback",
                state_dict={"investigation_id": inv_id, "current_status": "failed", "errors": [str(exc)]},
                error=f"{type(exc).__name__}: {exc}",
                db_path=DB,
            )

    INVESTIGATION_POOL.submit(_bg_worker)
    return {
        "investigation_id": inv_id,
        "status": "queued",
        "deduplicated": False,
        "is_demo": body.is_demo,
        "auth_note": "Single-user localhost MVP; no multi-tenant authentication enforced.",
    }


@app.get("/api/investigations")
def list_investigations_endpoint(
    limit: int = 50,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    return {
        "investigations": list_investigations(limit=limit, db_path=DB),
        "auth_note": "Role-based authentication enforced once administrator is bootstrapped.",
    }


@app.get("/api/investigations/{investigation_id}")
def get_investigation_endpoint(
    investigation_id: str,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    rec = get_investigation_record(investigation_id, db_path=DB)
    if not rec:
        raise HTTPException(404, "Investigation not found")
    return rec


@app.get("/api/investigations/{investigation_id}/status")
def get_investigation_status_endpoint(
    investigation_id: str,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    rec = get_investigation_record(investigation_id, db_path=DB)
    if not rec:
        raise HTTPException(404, "Investigation not found")
    st = rec.get("state", {})
    return {
        "investigation_id": investigation_id,
        "status": rec["status"],
        "incident_type": rec.get("incident_type"),
        "execution_mode": rec.get("execution_mode"),
        "approval_status": st.get("approval_status", "Pending"),
        "completed_tasks": st.get("completed_tasks", []),
        "pending_tasks": st.get("pending_tasks", []),
        "duration_ms": rec.get("duration_ms", 0.0),
        "error": rec.get("error"),
        "updated_at": rec.get("updated_at"),
    }


@app.get("/api/investigations/{investigation_id}/plan")
def get_investigation_plan_endpoint(
    investigation_id: str,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    rec = get_investigation_record(investigation_id, db_path=DB)
    if not rec:
        raise HTTPException(404, "Investigation not found")
    st = rec.get("state", {})
    return {
        "investigation_id": investigation_id,
        "incident_type": rec.get("incident_type"),
        "selected_agents": rec.get("selected_agents", []),
        "execution_path": rec.get("execution_path", []),
        "routing_reason": rec.get("routing_reason", ""),
        "investigation_plan": rec.get("investigation_plan", []),
        "plan_revisions": st.get("plan_revisions", 0),
    }


@app.get("/api/investigations/{investigation_id}/trace")
def get_investigation_trace_endpoint(
    investigation_id: str,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    rec = get_investigation_record(investigation_id, db_path=DB)
    if not rec:
        raise HTTPException(404, "Investigation not found")
    st = rec.get("state", {})
    return {
        "investigation_id": investigation_id,
        "execution_mode": rec.get("execution_mode"),
        "execution_path": rec.get("execution_path", []),
        "agent_execution_trace": st.get("agent_execution_trace", []),
        "tool_execution_trace": st.get("tool_execution_trace", []),
        "trace": st.get("trace", []),
    }


@app.get("/api/investigations/{investigation_id}/evidence")
def get_investigation_evidence_endpoint(
    investigation_id: str,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    rec = get_investigation_record(investigation_id, db_path=DB)
    if not rec:
        raise HTTPException(404, "Investigation not found")
    st = rec.get("state", {})
    return {
        "investigation_id": investigation_id,
        "incident_kind": st.get("incident_kind"),
        "confirmed_findings": st.get("confirmed_findings", []),
        "suspected_findings": st.get("suspected_findings", []),
        "unknown_findings": st.get("unknown_findings", st.get("unknown_information", [])),
        "ml_predictions": st.get("ml_predictions", []),
        "rule_based_findings": st.get("rule_based_findings", []),
        "evidence_citations": st.get("evidence_citations", st.get("knowledge_evidence", [])),
        "evidence_count": len(st.get("evidence_citations", st.get("knowledge_evidence", []))),
        "evidence_validation": st.get("evidence_validation", {}),
        "risk_score": st.get("risk_score", 0),
        "risk_severity": st.get("risk_severity", st.get("severity", "Low")),
        "recommended_actions": st.get("recommended_actions", st.get("proposed_actions", [])),
    }


@app.get("/api/investigations/{investigation_id}/stream")
def stream_investigation_endpoint(
    investigation_id: str,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> StreamingResponse:
    """Stream real investigation status and agent progress via Server-Sent Events (SSE)."""
    rec = get_investigation_record(investigation_id, db_path=DB)
    if not rec:
        raise HTTPException(404, "Investigation not found")

    def _event_generator():
        last_sent = ""
        for _ in range(80):
            cur = get_investigation_record(investigation_id, db_path=DB)
            if not cur:
                break
            st = cur.get("state", {})
            payload = {
                "investigation_id": investigation_id,
                "status": cur["status"],
                "incident_type": cur.get("incident_type"),
                "execution_mode": cur.get("execution_mode"),
                "execution_path": cur.get("execution_path", []),
                "completed_tasks": st.get("completed_tasks", []),
                "pending_tasks": st.get("pending_tasks", []),
                "trace_count": len(st.get("agent_execution_trace", [])),
                "updated_at": cur.get("updated_at"),
            }
            encoded = json.dumps(payload, default=str)
            if encoded != last_sent:
                last_sent = encoded
                yield f"data: {encoded}\n\n"
            if cur["status"] in {"waiting_for_approval", "completed", "failed", "cancelled"}:
                break
            time.sleep(0.5)

    return StreamingResponse(_event_generator(), media_type="text/event-stream")


@app.post("/api/investigations/{investigation_id}/resume")
def resume_investigation_endpoint(
    investigation_id: str,
    body: ResumeInvestigationRequest,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    try:
        res = resume_investigation_workflow(
            investigation_id=investigation_id,
            decision=body.decision,
            analyst_id=body.analyst_id,
            comments=body.comments,
            db_path=DB,
        )
        return {
            "investigation_id": investigation_id,
            "status": res.get("current_status"),
            "approval_status": res.get("approval_status"),
            "executed": False,
            "incident_payload": res.get("incident_payload"),
        }
    except KeyError as e:
        raise HTTPException(404, str(e))


@app.post("/api/investigations/{investigation_id}/cancel")
def cancel_investigation_endpoint(
    investigation_id: str,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    rec = get_investigation_record(investigation_id, db_path=DB)
    if not rec:
        raise HTTPException(404, "Investigation not found")
    if rec["status"] in {"completed", "failed", "cancelled"}:
        raise HTTPException(409, f"Investigation already in terminal status '{rec['status']}'")
    with ACTIVE_INV_LOCK:
        CANCELLED_INVS.add(investigation_id)
    for apr in list_approvals(status="Pending", investigation_id=investigation_id, db_path=DB):
        try:
            decide_approval(apr["approval_id"], "Cancelled", analyst_id="system", comments="Investigation cancelled", db_path=DB)
        except Exception:
            pass
    st = dict(rec.get("state", {}))
    st["current_status"] = "cancelled"
    save_investigation_record(
        investigation_id=investigation_id,
        objective=rec["objective"],
        status="cancelled",
        execution_mode=rec["execution_mode"],
        state_dict=st,
        duration_ms=rec.get("duration_ms", 0.0),
        db_path=DB,
    )
    return {"investigation_id": investigation_id, "status": "cancelled"}


@app.get("/api/tools/registry")
def tools_registry_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    tools = TOOL_REGISTRY.list_tools()
    return {"tool_count": len(tools), "tools": tools}


@app.get("/api/approvals")
def list_approvals_endpoint(
    status: Optional[str] = None,
    investigation_id: Optional[str] = None,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    items = list_approvals(status=status, investigation_id=investigation_id, db_path=DB)
    return {
        "count": len(items),
        "approvals": items,
        "auth_note": "Role-based approval gateway; decisions are simulation-only (executed=False).",
    }


@app.post("/api/approvals/{approval_id}/decision")
def decide_approval_endpoint(
    approval_id: str,
    body: ApprovalDecisionRequest,
    x_analyst_id: Optional[str] = Header(default=None),
    user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst")),
) -> Dict[str, Any]:
    analyst = x_analyst_id or user.get("username") or body.analyst_id
    try:
        dec = decide_approval(
            approval_id=approval_id,
            decision=body.decision,
            analyst_id=analyst,
            comments=body.comments,
            db_path=DB,
        )
    except KeyError as e:
        raise HTTPException(404, str(e))
    except RuntimeError as e:
        raise HTTPException(409, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))

    # Automatically resume waiting LangGraph thread if checkpointed on interrupt
    inv_id = dec["investigation_id"]
    rec = get_investigation_record(inv_id, db_path=DB)
    resumed_status = None
    if rec and rec["status"] == "waiting_for_approval":
        try:
            res_state = resume_investigation_workflow(
                investigation_id=inv_id,
                decision=body.decision,
                analyst_id=analyst,
                comments=body.comments,
                db_path=DB,
            )
            resumed_status = res_state.get("current_status")
        except Exception:
            pass

    return {**dec, "resumed_investigation_status": resumed_status}


# ---------- Phase 5: Authentication, Continuous Monitoring, Events, Alerts & Replay ----------

class BootstrapRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class CreateUserRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(..., pattern="^(Administrator|Security Analyst|Viewer)$")


class MonitoringStartRequest(BaseModel):
    interval_seconds: Optional[int] = Field(default=30, ge=5, le=3600)
    windows_channels: Optional[List[str]] = None
    log_files: Optional[List[str]] = None


class EventIngestRequest(BaseModel):
    raw_text: Optional[str] = None
    records: Optional[List[Dict[str, Any]]] = None
    payload_format: str = Field(default="auto", pattern="^(auto|csv|json|jsonl|text)$")
    source_type: str = Field(default="api_submission", pattern="^(uploaded_csv|uploaded_json|local_log_file|windows_event_log|api_submission|loghub_dataset|offline_flow_csv|dataset_replay)$")
    source_name: str = Field(default="api_ingest", min_length=1, max_length=128)
    is_demo: bool = False


class AlertAckRequest(BaseModel):
    comment: str = Field(default="", max_length=500)


class ReplayStartRequest(BaseModel):
    dataset: str = Field(default="demo_csv", pattern="^(demo_csv|loghub|cicids2018)$")
    speed_events_per_sec: float = Field(default=5.0, ge=0.2, le=50.0)
    event_limit: int = Field(default=25, ge=1, le=500)


@app.get("/api/auth/status")
def auth_status_endpoint(request: Request, authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    tok = _extract_token(request, authorization)
    user = resolve_token(tok, db_path=DB) if tok else None
    return {
        "users_initialized": count_users(DB) > 0,
        "authenticated": user is not None,
        "user": user,
        "roles_supported": ["Administrator", "Security Analyst", "Viewer"],
    }


@app.post("/api/auth/bootstrap")
def auth_bootstrap_endpoint(body: BootstrapRequest, request: Request) -> Dict[str, Any]:
    _rate_limit_check("auth_bootstrap", request, actor=body.username)
    try:
        u = bootstrap_admin(body.username, body.password, db_path=DB, client_ip=_client_ip(request))
        return {"ok": True, **u}
    except RuntimeError as e:
        raise HTTPException(409, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/auth/login")
def auth_login_endpoint(body: LoginRequest, request: Request, response: FastAPIResponse) -> Dict[str, Any]:
    _rate_limit_check("auth_login", request, actor=body.username)
    try:
        sess = authenticate_user(body.username, body.password, db_path=DB, client_ip=_client_ip(request))
        max_age = int(sess.get("ttl_minutes", 720)) * 60
        is_secure = get_cookie_secure(request.url.scheme)
        response.set_cookie("cs_session", sess["access_token"], httponly=True, samesite="lax", secure=is_secure, path="/", max_age=max_age)
        response.set_cookie("cs_csrf", sess["csrf_token"], httponly=False, samesite="lax", secure=is_secure, path="/", max_age=max_age)
        return sess
    except PermissionError as e:
        msg = str(e)
        if "locked" in msg.lower():
            raise HTTPException(429, msg, headers={"Retry-After": os.getenv("AUTH_LOCKOUT_SECONDS", "300")})
        raise HTTPException(401, msg)


@app.post("/api/auth/logout")
def auth_logout_endpoint(request: Request, response: FastAPIResponse, authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    tok = _extract_token(request, authorization)
    user = resolve_token(tok, db_path=DB) if tok else None
    if tok:
        revoke_token(tok, db_path=DB)
    log_security_event(
        event_type="auth_logout",
        actor=(user or {}).get("username", "anonymous"),
        role=(user or {}).get("role", "none"),
        client_ip=_client_ip(request),
        endpoint="/api/auth/logout",
        method="POST",
        status_code=200,
        outcome="success",
        db_path=DB,
    )
    response.delete_cookie("cs_session", path="/")
    response.delete_cookie("cs_csrf", path="/")
    return {"ok": True}


@app.get("/api/auth/me")
def auth_me_endpoint(user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer"))) -> Dict[str, Any]:
    return user


@app.post("/api/auth/users")
def auth_create_user_endpoint(
    body: CreateUserRequest,
    _admin: Dict[str, Any] = Depends(_require_roles("Administrator")),
) -> Dict[str, Any]:
    try:
        return create_user(body.username, body.password, body.role, db_path=DB)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/monitoring/status")
def monitoring_status_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    svc = get_monitoring_service()
    return {
        "scheduler": svc.scheduler.status(),
        "queue": svc.queue.stats(),
        "replay": svc.replay.status(),
        "llm": get_llm_config(),
    }


@app.post("/api/monitoring/start")
def monitoring_start_endpoint(
    body: MonitoringStartRequest = MonitoringStartRequest(),
    _admin: Dict[str, Any] = Depends(_require_roles("Administrator")),
) -> Dict[str, Any]:
    svc = get_monitoring_service()
    return svc.scheduler.start(
        interval_seconds=body.interval_seconds,
        windows_channels=body.windows_channels,
        log_files=body.log_files,
    )


@app.post("/api/monitoring/stop")
def monitoring_stop_endpoint(_admin: Dict[str, Any] = Depends(_require_roles("Administrator"))) -> Dict[str, Any]:
    return get_monitoring_service().scheduler.stop()


@app.post("/api/monitoring/pause")
def monitoring_pause_endpoint(_admin: Dict[str, Any] = Depends(_require_roles("Administrator"))) -> Dict[str, Any]:
    return get_monitoring_service().scheduler.pause()


@app.post("/api/monitoring/resume")
def monitoring_resume_endpoint(_admin: Dict[str, Any] = Depends(_require_roles("Administrator"))) -> Dict[str, Any]:
    return get_monitoring_service().scheduler.resume()


@app.get("/api/monitoring/sources")
def monitoring_sources_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    svc = get_monitoring_service()
    cfg = svc.scheduler.get_config()
    return {
        "windows_channels": cfg["windows_channels"],
        "allowed_log_directories": [str(p) for p in svc.file_collector.allowed_roots],
        "configured_log_files": cfg["log_files"],
        "replay_datasets": svc.replay.available_datasets(),
    }


@app.get("/api/monitoring/health")
def monitoring_health_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    return get_monitoring_service().health()


@app.post("/api/events/ingest")
def ingest_events_endpoint(
    body: EventIngestRequest,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst")),
) -> Dict[str, Any]:
    svc = get_monitoring_service()
    try:
        return svc.ingest_raw(
            raw_text=body.raw_text,
            records=body.records,
            payload_format=body.payload_format,
            source_type=body.source_type,
            source_name=body.source_name,
            is_demo=body.is_demo,
        )
    except BackpressureError as e:
        raise HTTPException(429, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/events")
def list_events_endpoint(
    severity: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    svc = get_monitoring_service()
    items = svc.list_events(severity=severity, limit=min(max(1, limit), 200), offset=max(0, offset))
    return {"count": len(items), "events": items}


@app.get("/api/events/stream")
def stream_events_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> StreamingResponse:
    svc = get_monitoring_service()

    def _gen():
        sub = svc.queue.subscribe_sse()
        try:
            init_payload = json.dumps({"type": "heartbeat", "queue": svc.queue.stats(), "status": svc.scheduler.status()["status"]})
            yield f"data: {init_payload}\n\n"
            for _ in range(30):
                try:
                    ev = sub.get(timeout=0.5)
                    yield f"data: {json.dumps(ev, default=str)}\n\n"
                except Exception:
                    break
        finally:
            svc.queue.unsubscribe_sse(sub)

    return StreamingResponse(_gen(), media_type="text/event-stream")


@app.get("/api/events/statistics")
def event_statistics_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    svc = get_monitoring_service()
    stats = svc.event_statistics()
    stats["correlated_incidents"] = svc.correlation.list_incidents(limit=25)
    return stats


@app.get("/api/alerts")
def list_alerts_endpoint(
    severity: Optional[str] = None,
    acknowledgement_status: Optional[str] = None,
    limit: int = 100,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    items = get_monitoring_service().alerts.list_alerts(severity=severity, ack_status=acknowledgement_status, limit=limit)
    return {"count": len(items), "alerts": items}


@app.post("/api/alerts/{alert_id}/acknowledge")
def acknowledge_alert_endpoint(
    alert_id: str,
    body: AlertAckRequest = AlertAckRequest(),
    user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst")),
) -> Dict[str, Any]:
    try:
        return get_monitoring_service().alerts.acknowledge(alert_id, analyst_id=user["username"], comment=body.comment)
    except KeyError as e:
        raise HTTPException(404, str(e))


@app.post("/api/replay/start")
def replay_start_endpoint(
    body: ReplayStartRequest = ReplayStartRequest(),
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst")),
) -> Dict[str, Any]:
    try:
        return get_monitoring_service().replay.start(
            dataset=body.dataset,
            speed_events_per_sec=body.speed_events_per_sec,
            event_limit=body.event_limit,
        )
    except RuntimeError as e:
        raise HTTPException(409, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/replay/pause")
def replay_pause_endpoint(_user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst"))) -> Dict[str, Any]:
    return get_monitoring_service().replay.pause()


@app.post("/api/replay/resume")
def replay_resume_endpoint(_user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst"))) -> Dict[str, Any]:
    return get_monitoring_service().replay.resume()


@app.post("/api/replay/stop")
def replay_stop_endpoint(_user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst"))) -> Dict[str, Any]:
    return get_monitoring_service().replay.stop()


@app.get("/api/replay/status")
def replay_status_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    svc = get_monitoring_service()
    return {**svc.replay.status(), "available_datasets": svc.replay.available_datasets()}


@app.get("/api/models/generalization")
def models_generalization_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    ml_gen_p = ROOT / "reports" / "ml_generalization_audit.json"
    unk_p = ROOT / "reports" / "unknown_threat_evaluation.json"
    p7_gen_p = ROOT / "reports" / "phase7" / "ml_generalization.json"
    p7_unk_p = ROOT / "reports" / "phase7" / "unknown_threat_evaluation.json"
    p7_cmp_p = ROOT / "reports" / "phase7" / "ml_model_comparison.json"
    p7_rag_p = ROOT / "reports" / "phase7" / "rag_performance.json"

    p7_gen_summary = None
    if p7_gen_p.exists():
        raw_g = json.loads(p7_gen_p.read_text(encoding="utf-8"))
        splits_raw = raw_g.get("splits", {})
        p7_gen_summary = {
            "dataset": raw_g.get("dataset"),
            "deduplicated_rows": raw_g.get("deduplicated_rows"),
            "feature_shortcut_audit": raw_g.get("feature_shortcut_audit"),
            "splits_summary": {
                sp_name: {
                    mode_name: {
                        "algorithm": m.get("algorithm"),
                        "feature_mode": m.get("feature_mode"),
                        "feature_count": m.get("feature_count"),
                        "binary_metrics": m.get("binary_metrics"),
                        "multiclass_shared_metrics": m.get("multiclass_shared_metrics"),
                        "calibration_uncalibrated": m.get("calibration_uncalibrated"),
                        "calibration_sigmoid": m.get("calibration_sigmoid"),
                        "calibration_isotonic": m.get("calibration_isotonic"),
                    }
                    for mode_name, m in sp_val.items()
                    if isinstance(m, dict)
                }
                for sp_name, sp_val in splits_raw.items()
                if isinstance(sp_val, dict)
            },
        }

    return {
        "ml_generalization_audit": json.loads(ml_gen_p.read_text(encoding="utf-8")) if ml_gen_p.exists() else None,
        "unknown_threat_evaluation": json.loads(unk_p.read_text(encoding="utf-8")) if unk_p.exists() else None,
        "phase7_ml_generalization": p7_gen_summary,
        "phase7_unknown_threat": json.loads(p7_unk_p.read_text(encoding="utf-8")) if p7_unk_p.exists() else None,
        "phase7_model_comparison": json.loads(p7_cmp_p.read_text(encoding="utf-8")) if p7_cmp_p.exists() else None,
        "phase7_rag_performance": json.loads(p7_rag_p.read_text(encoding="utf-8")) if p7_rag_p.exists() else None,
        "dataset_limitations": [
            "CICIDS2017 unavailable automatically (requires manual UNB registration form).",
            "UNSW-NB15 unavailable automatically (official UNSW source returned HTTP 503).",
            "Held-out stratified accuracy does not establish unseen attack-family generalization; refer to LODO/LOFO metrics.",
        ],
    }


class PromoteModelRequest(BaseModel):
    force: bool = False


@app.get("/api/models/registry")
def models_registry_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    reg = get_registry_status()
    active_ver = reg.get("active_version")
    rb_ver = reg.get("rollback_version")
    versions = reg.get("versions", [])
    baseline_entry = next((v for v in versions if v.get("model_version") == active_ver), versions[0] if versions else {})
    base_metrics = baseline_entry.get("evaluation_summary", {}) if isinstance(baseline_entry, dict) else {}

    enriched: List[Dict[str, Any]] = []
    for v in versions:
        ver_id = str(v.get("model_version") or "")
        integrity = verify_version_integrity(ver_id) if ver_id else {"ok": False, "mismatches": []}
        ev_sum = v.get("evaluation_summary", {})
        eligibility = evaluate_promotion_criteria(ev_sum, base_metrics)
        enriched.append(
            {
                **v,
                "integrity": integrity,
                "promotion_eligibility": eligibility,
            }
        )

    return {
        "active_version": active_ver,
        "rollback_version": rb_ver,
        "rollback_available": bool(rb_ver and rb_ver in {v.get("model_version") for v in versions} and rb_ver != active_ver),
        "total_registered_versions": reg.get("total_registered_versions", len(enriched)),
        "versions": enriched,
    }


@app.get("/api/models/calibration")
def models_calibration_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    cal_p = ROOT / "reports" / "phase7" / "calibration_report.json"
    if not cal_p.exists():
        return {"available": False, "evaluated_at": None, "stratified_holdout": {}}
    data = json.loads(cal_p.read_text(encoding="utf-8"))
    return {"available": True, **data}


@app.post("/api/models/{model_version}/promote")
def models_promote_endpoint(
    model_version: str,
    body: PromoteModelRequest = PromoteModelRequest(),
    user: Dict[str, Any] = Depends(_require_roles("Administrator")),
) -> Dict[str, Any]:
    try:
        clean_ver = validate_identifier(model_version, "model_version")
    except ValueError as e:
        raise HTTPException(400, str(e))
    chk = verify_version_integrity(clean_ver)
    if not chk.get("ok"):
        status = 404 if "Unknown model version" in str(chk.get("error", "")) else 400
        raise HTTPException(status, chk.get("error") or f"Artifact checksum verification failed: {chk.get('mismatches')}")
    try:
        res = promote_model(clean_ver, force=bool(body.force))
        clear_model_cache()
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))

    log_security_event(
        event_type="model_promoted",
        actor=_actor_name(user),
        role=_actor_role(user),
        endpoint=f"/api/models/{clean_ver}/promote",
        method="POST",
        status_code=200,
        outcome="success",
        details={"model_version": clean_ver, "rollback_version": res.get("rollback_version"), "force": bool(body.force)},
        db_path=DB,
    )
    return res


@app.post("/api/models/rollback")
def models_rollback_endpoint(
    user: Dict[str, Any] = Depends(_require_roles("Administrator")),
) -> Dict[str, Any]:
    try:
        res = rollback_model()
        clear_model_cache()
    except (RuntimeError, KeyError, ValueError) as e:
        raise HTTPException(409, str(e))

    log_security_event(
        event_type="model_rollback",
        actor=_actor_name(user),
        role=_actor_role(user),
        endpoint="/api/models/rollback",
        method="POST",
        status_code=200,
        outcome="success",
        details={"active_version": res.get("active_version")},
        db_path=DB,
    )
    return res


@app.get("/api/llm/status")
def llm_status_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    return get_llm_config()


# ---------- Phase 6: SIEM Dashboard Aggregation, Reports Catalog & User Listing ----------

class LifecycleUpdateRequest(BaseModel):
    lifecycle_status: str = Field(..., pattern="^(Detected|Investigating|Awaiting approval|Under review|Resolved|Dismissed)$")


@app.get("/api/auth/users")
def auth_list_users_endpoint(
    _admin: Dict[str, Any] = Depends(_require_roles("Administrator")),
) -> Dict[str, Any]:
    with closing(connect()) as c:
        rows = c.execute("SELECT username, role, is_active, created_at FROM users ORDER BY created_at DESC").fetchall()
    return {"users": [dict(r) for r in rows]}


@app.post("/api/correlated-incidents/{incident_id}/lifecycle")
def update_correlated_incident_lifecycle(
    incident_id: str,
    body: LifecycleUpdateRequest,
    user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst")),
) -> Dict[str, Any]:
    svc = get_monitoring_service()
    svc.correlation.update_lifecycle(incident_id, body.lifecycle_status, analyst_id=user["username"])
    return {"incident_id": incident_id, "lifecycle_status": body.lifecycle_status, "updated_by": user["username"]}


@app.get("/api/investigations/{investigation_id}/report")
def investigation_pdf_report(
    investigation_id: str,
    request: Request,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Response:
    _rate_limit_check("reports_export", request, actor=_user.get("username", "anonymous"))
    try:
        clean_id = validate_identifier(investigation_id, "investigation_id")
    except ValueError as e:
        raise HTTPException(400, str(e))
    rec = get_investigation_record(clean_id, db_path=DB)
    if not rec:
        raise HTTPException(404, "Investigation not found")
    st = rec.get("state", {})
    payload = st.get("incident_payload") or {
        "id": clean_id,
        "kind": st.get("incident_kind") or rec.get("incident_type") or "Security Investigation",
        "incident_summary": rec.get("objective", ""),
        "score": int(st.get("risk_score", 0)),
        "severity": st.get("risk_severity") or st.get("severity") or "Low",
        "execution_mode": rec.get("execution_mode", "deterministic_fallback"),
        "events": st.get("events", []),
        "confirmed_findings": st.get("confirmed_findings", []),
        "suspected_findings": st.get("suspected_findings", []),
        "unknown_information": st.get("unknown_findings", []),
        "source_citations": st.get("evidence_citations", []),
        "proposed_actions": st.get("recommended_actions", []),
        "trace": st.get("trace", []),
    }
    pdf_bytes = build_incident_pdf_bytes(payload, status=rec.get("status", "Pending"))
    return Response(
        pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{clean_id}.pdf"'},
    )


@app.get("/api/dashboard/summary")
def siem_dashboard_summary(
    time_range: str = Query(default="24h", alias="range"),
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    """Return real backend aggregations for Phase 6 Enterprise SIEM Dashboard panels."""
    from datetime import timedelta

    hours_map = {"1h": 1, "24h": 24, "7d": 24 * 7, "30d": 24 * 30}
    hours = hours_map.get(time_range, 24)
    now_dt = datetime.now(timezone.utc)
    cutoff_dt = now_dt - timedelta(hours=hours)

    def _parse_dt(raw_ts: Any) -> Optional[datetime]:
        if not raw_ts:
            return None
        try:
            dt = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except Exception:
            return None

    svc = get_monitoring_service()
    alerts = svc.alerts.list_alerts(limit=500)
    corr_incs = svc.correlation.list_incidents(limit=100)
    invs = list_investigations(limit=100, db_path=DB)

    with closing(connect()) as c:
        legacy_incs = [
            dict(json.loads(r["payload"]), status=r["status"])
            for r in c.execute("SELECT * FROM incidents ORDER BY rowid DESC LIMIT 100")
        ]

    # Build unified Active Alerts rows backed by real monitoring_alerts + legacy incidents
    all_alerts: List[Dict[str, Any]] = []
    for a in alerts:
        st_map = {
            "Detected": "Open",
            "Investigating": "Investigating",
            "Awaiting approval": "Awaiting Approval",
            "Under review": "Under Review",
            "Resolved": "Resolved",
            "Dismissed": "Dismissed",
        }
        raw_st = "Resolved" if a["acknowledgement_status"] == "Acknowledged" else st_map.get(a["investigation_status"], "Open")
        ev_sum = str(a.get("evidence_summary", ""))
        mode_tag = "REPLAY" if ("replay" in ev_sum.lower() or "replay" in str(a.get("detection_source", "")).lower()) else ("DEMO" if a["is_demo"] else "LIVE")
        all_alerts.append({
            "id": a["alert_id"],
            "timestamp": a["detection_timestamp"],
            "alert_type": a["detection_source"],
            "severity": a["severity"] if a["severity"] in {"Critical", "High", "Medium", "Low"} else "Medium",
            "source": f"Monitoring ({mode_tag})",
            "mode": mode_tag,
            "status": raw_st,
            "incident_id": a["incident_id"],
            "evidence_summary": a["evidence_summary"],
            "recommended_action": a["recommended_action"],
            "approval_required": a["approval_required"],
            "acknowledgement_status": a["acknowledgement_status"],
            "kind": "monitoring_alert",
            "is_demo": a["is_demo"],
        })

    for inc in legacy_incs:
        sev = str(inc.get("severity", "Medium"))
        if sev not in {"Critical", "High", "Medium", "Low"}:
            sev = "Medium"
        st_norm = "Resolved" if inc.get("status") == "Approved" else ("Dismissed" if inc.get("status") == "Rejected" else "Open")
        ts_val = (inc.get("events") or [{}])[0].get("ts") or inc.get("created_at") or ""
        all_alerts.append({
            "id": f"inc_{inc.get('id')}",
            "timestamp": ts_val,
            "alert_type": inc.get("kind", "Security Incident"),
            "severity": sev,
            "source": inc.get("ip") or "Demo Fixture",
            "mode": "DEMO",
            "status": st_norm,
            "incident_id": inc.get("id"),
            "evidence_summary": inc.get("incident_summary", ""),
            "recommended_action": inc.get("recommendation", ""),
            "approval_required": any(x.get("requires_human_approval") for x in inc.get("proposed_actions", [])),
            "acknowledgement_status": "Acknowledged" if st_norm in {"Resolved", "Dismissed"} else "Unacknowledged",
            "kind": "legacy_incident",
            "ml_findings": inc.get("ml_findings", []),
            "rule_based_findings": inc.get("rule_based_findings", []),
            "source_citations": inc.get("source_citations", []),
            "is_demo": True,
        })

    # Apply consistent time-range filtering across metrics, charts, and offenses
    active_alerts: List[Dict[str, Any]] = []
    for item in all_alerts:
        dt = _parse_dt(item.get("timestamp"))
        if dt is not None and dt >= cutoff_dt:
            active_alerts.append(item)

    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for item in active_alerts:
        if item["severity"] in sev_counts:
            sev_counts[item["severity"]] += 1

    # Bucketed Time Series for Alerts Over Time & Alert Severity Breakdown
    bucket_count = 12 if hours <= 24 else 14
    step_sec = max(60, int((hours * 3600) / bucket_count))
    buckets: List[Dict[str, Any]] = []
    start_ts = cutoff_dt.timestamp()
    for b in range(bucket_count):
        bt = datetime.fromtimestamp(start_ts + b * step_sec, tz=timezone.utc)
        lbl = bt.strftime("%H:%M") if hours <= 24 else bt.strftime("%m-%d %H:%M")
        buckets.append({
            "label": lbl,
            "bucket_iso": bt.isoformat(),
            "total": 0,
            "open": 0,
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
        })

    for item in active_alerts:
        dt = _parse_dt(item.get("timestamp"))
        if dt is None:
            continue
        idx = int((dt.timestamp() - start_ts) // step_sec)
        idx = max(0, min(bucket_count - 1, idx))
        buckets[idx]["total"] += 1
        if item["status"] not in {"Resolved", "Dismissed"}:
            buckets[idx]["open"] += 1
        if item["severity"] in buckets[idx]:
            buckets[idx][item["severity"]] += 1

    # Top Offenses aggregated strictly from real in-window records
    offense_counts: Dict[str, Dict[str, Any]] = {}
    for a in active_alerts:
        cat = str(a["alert_type"]).split("(")[0].strip() or "Security Event"
        entry = offense_counts.setdefault(cat, {"category": cat, "count": 0, "severity": a["severity"]})
        entry["count"] += 1
    top_offenses = sorted(offense_counts.values(), key=lambda x: x["count"], reverse=True)[:8]

    # Recent Incidents list combining correlated + investigations
    recent_incidents: List[Dict[str, Any]] = []
    for c in corr_incs[:12]:
        src_k = str(c.get("source_key", ""))
        mode_tag = "REPLAY" if src_k.startswith("replay:") else ("DEMO" if c.get("is_demo") else "LIVE")
        recent_incidents.append({
            "incident_id": c["incident_id"],
            "title": f"{c['event_category']} ({c['source_key']})",
            "severity": c["severity"],
            "status": c["lifecycle_status"],
            "timestamp": c["last_seen"],
            "investigation_id": c.get("investigation_id"),
            "mode": mode_tag,
            "is_demo": c["is_demo"],
        })
    for iv in invs[:10]:
        if any(r.get("investigation_id") == iv["investigation_id"] for r in recent_incidents):
            continue
        st = iv.get("state", {})
        recent_incidents.append({
            "incident_id": iv.get("incident_id") or iv["investigation_id"],
            "title": iv["objective"][:70],
            "severity": st.get("risk_severity") or st.get("severity") or "Medium",
            "status": iv["status"],
            "timestamp": iv["updated_at"],
            "investigation_id": iv["investigation_id"],
            "mode": "DEMO" if iv.get("is_demo") else "LIVE",
            "is_demo": iv.get("is_demo", False),
        })

    return {
        "range": time_range,
        "severity_counts": sev_counts,
        "total_alerts": len(active_alerts),
        "active_alerts": active_alerts,
        "alerts_over_time": buckets,
        "top_offenses": top_offenses,
        "recent_incidents": recent_incidents[:10],
        "monitoring_status": svc.scheduler.status()["status"],
        "queue_depth": svc.queue.stats()["queue_depth"],
        "pending_approvals_count": len(list_approvals(status="Pending", db_path=DB)),
        "llm_status": get_llm_config(),
    }


@app.get("/api/reports/catalog")
def reports_catalog_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    reports_dir = ROOT / "reports"
    files = []
    if reports_dir.exists():
        for p in sorted(reports_dir.glob("*")):
            if p.is_file() and p.suffix.lower() in {".json", ".md", ".pdf"}:
                files.append({
                    "name": p.name,
                    "format": p.suffix.lstrip(".").upper(),
                    "size_bytes": p.stat().st_size,
                    "modified_at": datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc).isoformat(),
                })
    invs = list_investigations(limit=50, db_path=DB)
    with closing(connect()) as c:
        legacy = [dict(json.loads(r["payload"]), status=r["status"]) for r in c.execute("SELECT * FROM incidents ORDER BY rowid DESC LIMIT 50")]
    return {"artifact_reports": files, "investigations": invs, "legacy_incidents": legacy}


@app.get("/api/reports/artifact/{filename}")
def get_report_artifact(
    filename: str,
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Response:
    reports_dir = (ROOT / "reports").resolve()
    try:
        target = safe_resolve_within(reports_dir, filename, allowed_exts={".json", ".md", ".pdf"})
    except ValueError:
        raise HTTPException(404, "Report artifact not found")
    if not target.exists():
        raise HTTPException(404, "Report artifact not found")
    media = "application/pdf" if target.suffix.lower() == ".pdf" else ("application/json" if target.suffix.lower() == ".json" else "text/markdown")
    return Response(target.read_bytes(), media_type=media)


@app.get("/api/security/status")
def security_status_endpoint(
    _admin: Dict[str, Any] = Depends(_require_roles("Administrator")),
) -> Dict[str, Any]:
    return {
        "users_initialized": count_users(DB) > 0,
        "auth_strict": os.getenv("CYBERSENTINEL_AUTH_STRICT", "false").lower() == "true",
        "csrf_strict": os.getenv("CYBERSENTINEL_CSRF_STRICT", "false").lower() == "true",
        "allowed_cors_origins": get_allowed_cors_origins(),
        "rate_limiter": RATE_LIMITER.stats(),
        "rate_limits": DEFAULT_RATE_LIMITS,
        "max_csv_upload_bytes": MAX_CSV_UPLOAD_BYTES,
        "max_batch_records": MAX_BATCH_RECORDS,
        "simulation_only_enforced": True,
        "authorization_matrix_groups": list(AUTHORIZATION_MATRIX.keys()),
    }


@app.get("/api/security/audit")
def security_audit_endpoint(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    event_type: Optional[str] = None,
    actor: Optional[str] = None,
    outcome: Optional[str] = None,
    _admin: Dict[str, Any] = Depends(_require_roles("Administrator")),
) -> Dict[str, Any]:
    return list_security_audit_logs(
        limit=limit,
        offset=offset,
        event_type=event_type,
        actor=actor,
        outcome=outcome,
        db_path=DB,
    )


@app.get("/api/system/database/status")
def system_database_status_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    return get_database_status(DB)


@app.get("/api/system/health")
def system_health_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    return check_system_health(db_path=DB, monitoring_service=get_monitoring_service())


@app.get("/api/system/readiness")
def system_readiness_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    return check_readiness(db_path=DB)


@app.get("/api/system/performance")
def system_performance_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    return SYSTEM_METRICS.snapshot(db_path=DB, monitoring_service=get_monitoring_service())


@app.get("/healthz")
def healthz_probe() -> Dict[str, Any]:
    """Minimal unauthenticated container liveness probe (zero secrets or paths exposed)."""
    return {"status": "ok", "service": "cybersentinel-ai", "simulation_only": True}


@app.get("/readyz")
def readyz_probe() -> FastAPIResponse:
    """Minimal unauthenticated container readiness probe (returns 200 when ready, 503 otherwise)."""
    res = check_readiness(db_path=DB)
    payload = {
        "ready": bool(res.get("ready")),
        "status": "ready" if res.get("ready") else "not_ready",
        "checks": res.get("checks", {}),
    }
    return JSONResponse(status_code=200 if payload["ready"] else 503, content=payload)


@app.get("/api/system/deployment")
def system_deployment_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    return get_deployment_summary()


@app.get("/api/system/cache/status")
def system_cache_status_endpoint(
    _user: Dict[str, Any] = Depends(_require_roles("Administrator", "Security Analyst", "Viewer", allow_legacy_unbootstrapped=True)),
) -> Dict[str, Any]:
    return {
        "llm_execution_cache": LLM_CACHE.stats(),
        "rag_multi_level_cache": RAG_CACHE.stats(),
    }
