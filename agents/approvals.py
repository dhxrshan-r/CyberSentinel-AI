"""Persistent Human-in-the-Loop Approval Gateway backed by SQLite."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
VALID_APPROVAL_STATUSES = {"Pending", "Approved", "Rejected", "Expired", "Cancelled"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _resolve_db(db_path: Optional[Path] = None) -> Path:
    if db_path is not None:
        return db_path
    return Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))


def init_approvals_table(db_path: Optional[Path] = None) -> None:
    target = _resolve_db(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    recommendation_id TEXT NOT NULL,
                    requested_action TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    potential_operational_impact TEXT NOT NULL,
                    status TEXT NOT NULL,
                    analyst_id TEXT,
                    decision_timestamp TEXT,
                    analyst_comments TEXT,
                    executed INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS investigations (
                    investigation_id TEXT PRIMARY KEY,
                    incident_id TEXT,
                    objective TEXT NOT NULL,
                    incident_type TEXT,
                    status TEXT NOT NULL,
                    execution_mode TEXT NOT NULL,
                    selected_agents_json TEXT NOT NULL,
                    execution_path_json TEXT NOT NULL,
                    routing_reason TEXT NOT NULL,
                    plan_json TEXT NOT NULL,
                    state_json TEXT NOT NULL,
                    duration_ms REAL DEFAULT 0.0,
                    error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit (
                    ts TEXT,
                    incident TEXT,
                    action TEXT
                );
                """
            )


def create_approval_requests(
    investigation_id: str,
    incident_id: str,
    actions: List[Dict[str, Any]],
    evidence: Optional[List[Dict[str, Any]]] = None,
    ttl_hours: int = 24,
    db_path: Optional[Path] = None,
) -> List[str]:
    """Persist pending approval items for high-impact recommended actions (never executed automatically)."""
    target = _resolve_db(db_path)
    init_approvals_table(target)
    now_dt = datetime.now(timezone.utc)
    created = now_dt.isoformat()
    expires = (now_dt + timedelta(hours=ttl_hours)).isoformat()
    created_ids: List[str] = []

    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            for idx, act in enumerate(actions):
                if not act.get("requires_human_approval"):
                    continue
                rec_id = str(act.get("recommendation_id") or f"rec_{idx + 1}")
                # Prevent duplicate pending approvals for same investigation + recommendation_id
                existing = conn.execute(
                    "SELECT approval_id FROM approvals WHERE investigation_id=? AND recommendation_id=? AND status='Pending'",
                    (investigation_id, rec_id),
                ).fetchone()
                if existing:
                    created_ids.append(existing[0])
                    continue

                aid = f"apr_{uuid.uuid4().hex[:12]}"
                conn.execute(
                    """
                    INSERT INTO approvals (
                        approval_id, investigation_id, incident_id, recommendation_id,
                        requested_action, evidence_json, reason, potential_operational_impact,
                        status, analyst_id, decision_timestamp, analyst_comments,
                        executed, created_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Pending', NULL, NULL, NULL, 0, ?, ?)
                    """,
                    (
                        aid,
                        investigation_id,
                        incident_id,
                        rec_id,
                        str(act.get("action") or act.get("recommended_action") or "defensive_action"),
                        json.dumps(evidence or act.get("supporting_evidence") or [], default=str),
                        str(act.get("reason") or act.get("rationale") or ""),
                        str(act.get("potential_operational_impact") or act.get("impact") or "High"),
                        created,
                        expires,
                    ),
                )
                created_ids.append(aid)
    return created_ids


def expire_stale_approvals(db_path: Optional[Path] = None) -> int:
    target = _resolve_db(db_path)
    init_approvals_table(target)
    now_iso = _utc_now()
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            cur = conn.execute(
                "UPDATE approvals SET status='Expired', decision_timestamp=? WHERE status='Pending' AND expires_at < ?",
                (now_iso, now_iso),
            )
            return cur.rowcount


def list_approvals(
    status: Optional[str] = None,
    investigation_id: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    target = _resolve_db(db_path)
    expire_stale_approvals(target)
    sql = "SELECT * FROM approvals"
    clauses = []
    params: list[Any] = []
    if status:
        clauses.append("status=?")
        params.append(status)
    if investigation_id:
        clauses.append("investigation_id=?")
        params.append(investigation_id)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY created_at DESC"

    with closing(sqlite3.connect(target, timeout=20)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(sql, params).fetchall()
    return [
        {
            "approval_id": r["approval_id"],
            "investigation_id": r["investigation_id"],
            "incident_id": r["incident_id"],
            "recommendation_id": r["recommendation_id"],
            "requested_action": r["requested_action"],
            "evidence": json.loads(r["evidence_json"]),
            "reason": r["reason"],
            "potential_operational_impact": r["potential_operational_impact"],
            "status": r["status"],
            "analyst_id": r["analyst_id"],
            "decision_timestamp": r["decision_timestamp"],
            "analyst_comments": r["analyst_comments"],
            "executed": bool(r["executed"]),
            "created_at": r["created_at"],
            "expires_at": r["expires_at"],
        }
        for r in rows
    ]


def decide_approval(
    approval_id: str,
    decision: str,
    analyst_id: str = "local_analyst",
    comments: str = "",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Record human decision on a Pending approval; never executes live network/system changes."""
    if decision not in {"Approved", "Rejected", "Cancelled", "Expired"}:
        raise ValueError(f"Unsupported approval decision: {decision}")

    target = _resolve_db(db_path)
    expire_stale_approvals(target)
    ts = _utc_now()
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        conn.row_factory = sqlite3.Row
        with conn:
            row = conn.execute("SELECT * FROM approvals WHERE approval_id=?", (approval_id,)).fetchone()
            if not row:
                raise KeyError(f"Approval '{approval_id}' not found")
            if row["status"] != "Pending":
                raise RuntimeError(f"Approval '{approval_id}' already in terminal status '{row['status']}'")
            conn.execute(
                """
                UPDATE approvals
                SET status=?, analyst_id=?, decision_timestamp=?, analyst_comments=?, executed=0
                WHERE approval_id=? AND status='Pending'
                """,
                (decision, analyst_id, ts, comments, approval_id),
            )
            conn.execute(
                "INSERT INTO audit VALUES(?,?,?)",
                (ts, row["incident_id"], f"Approval {approval_id}: {decision} by {analyst_id} (simulation only)"),
            )

    return {
        "approval_id": approval_id,
        "investigation_id": row["investigation_id"],
        "incident_id": row["incident_id"],
        "requested_action": row["requested_action"],
        "status": decision,
        "analyst_id": analyst_id,
        "decision_timestamp": ts,
        "analyst_comments": comments,
        "executed": False,
        "note": "Decision recorded in persistent gateway. Simulation only: no live system/network changes executed.",
    }


def save_investigation_record(
    investigation_id: str,
    objective: str,
    status: str,
    execution_mode: str,
    state_dict: Dict[str, Any],
    duration_ms: float = 0.0,
    error: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> None:
    target = _resolve_db(db_path)
    init_approvals_table(target)
    ts = _utc_now()
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            existing = conn.execute(
                "SELECT created_at FROM investigations WHERE investigation_id=?",
                (investigation_id,),
            ).fetchone()
            created = existing[0] if existing else ts
            conn.execute(
                """
                INSERT OR REPLACE INTO investigations (
                    investigation_id, incident_id, objective, incident_type, status,
                    execution_mode, selected_agents_json, execution_path_json, routing_reason,
                    plan_json, state_json, duration_ms, error, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    investigation_id,
                    state_dict.get("incident_id", investigation_id),
                    objective,
                    state_dict.get("incident_type"),
                    status,
                    execution_mode,
                    json.dumps(state_dict.get("selected_agents", []), default=str),
                    json.dumps(state_dict.get("execution_path", []), default=str),
                    str(state_dict.get("routing_reason", "")),
                    json.dumps(state_dict.get("investigation_plan", []), default=str),
                    json.dumps(state_dict, default=str),
                    duration_ms,
                    error,
                    created,
                    ts,
                ),
            )


def get_investigation_record(investigation_id: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    target = _resolve_db(db_path)
    init_approvals_table(target)
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        conn.row_factory = sqlite3.Row
        r = conn.execute("SELECT * FROM investigations WHERE investigation_id=?", (investigation_id,)).fetchone()
    if not r:
        return None
    return {
        "investigation_id": r["investigation_id"],
        "incident_id": r["incident_id"],
        "objective": r["objective"],
        "incident_type": r["incident_type"],
        "status": r["status"],
        "execution_mode": r["execution_mode"],
        "selected_agents": json.loads(r["selected_agents_json"]),
        "execution_path": json.loads(r["execution_path_json"]),
        "routing_reason": r["routing_reason"],
        "investigation_plan": json.loads(r["plan_json"]),
        "state": json.loads(r["state_json"]),
        "duration_ms": r["duration_ms"],
        "error": r["error"],
        "created_at": r["created_at"],
        "updated_at": r["updated_at"],
    }


def list_investigations(limit: int = 50, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    target = _resolve_db(db_path)
    init_approvals_table(target)
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT investigation_id, incident_id, objective, incident_type, status, execution_mode, "
            "selected_agents_json, execution_path_json, routing_reason, duration_ms, error, created_at, updated_at "
            "FROM investigations ORDER BY updated_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "investigation_id": r["investigation_id"],
            "incident_id": r["incident_id"],
            "objective": r["objective"],
            "incident_type": r["incident_type"],
            "status": r["status"],
            "execution_mode": r["execution_mode"],
            "selected_agents": json.loads(r["selected_agents_json"]),
            "execution_path": json.loads(r["execution_path_json"]),
            "routing_reason": r["routing_reason"],
            "duration_ms": r["duration_ms"],
            "error": r["error"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]
