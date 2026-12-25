"""Persistent SQLite investigation memory and validated analyst feedback store."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from langchain_core.documents import Document

ROOT = Path(__file__).resolve().parent.parent


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _resolve_db(db_path: Optional[Path] = None) -> Path:
    if db_path is not None:
        return db_path
    return Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))


def init_memory_tables(db_path: Optional[Path] = None) -> None:
    target = _resolve_db(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS investigation_memory (
                    incident_id TEXT PRIMARY KEY,
                    state_json TEXT NOT NULL,
                    decisions_json TEXT NOT NULL,
                    retrieved_evidence_json TEXT NOT NULL,
                    execution_mode TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS analyst_feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    feedback_type TEXT NOT NULL,
                    comment TEXT NOT NULL,
                    approved_actions_json TEXT NOT NULL,
                    rejected_actions_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )


def save_investigation_memory(
    incident_id: str,
    state_summary: Dict[str, Any],
    decisions: List[Dict[str, Any]],
    retrieved_evidence: List[Dict[str, Any]],
    execution_mode: str,
    db_path: Optional[Path] = None,
) -> None:
    target = _resolve_db(db_path)
    init_memory_tables(target)
    ts = _utc_now()
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            existing = conn.execute(
                "SELECT created_at FROM investigation_memory WHERE incident_id=?",
                (incident_id,),
            ).fetchone()
            created = existing[0] if existing else ts
            conn.execute(
                """
                INSERT OR REPLACE INTO investigation_memory
                (incident_id, state_json, decisions_json, retrieved_evidence_json, execution_mode, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    json.dumps(state_summary, default=str),
                    json.dumps(decisions, default=str),
                    json.dumps(retrieved_evidence, default=str),
                    execution_mode,
                    created,
                    ts,
                ),
            )


def get_investigation_memory(incident_id: str, db_path: Optional[Path] = None) -> Dict[str, Any]:
    target = _resolve_db(db_path)
    init_memory_tables(target)
    with closing(sqlite3.connect(target, timeout=20)) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM investigation_memory WHERE incident_id=?", (incident_id,)).fetchone()
        fb_rows = conn.execute(
            "SELECT * FROM analyst_feedback WHERE incident_id=? ORDER BY id DESC",
            (incident_id,),
        ).fetchall()

    mem = None
    if row:
        mem = {
            "incident_id": row["incident_id"],
            "state": json.loads(row["state_json"]),
            "decisions": json.loads(row["decisions_json"]),
            "retrieved_evidence": json.loads(row["retrieved_evidence_json"]),
            "execution_mode": row["execution_mode"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    feedback = [
        {
            "id": f["id"],
            "incident_id": f["incident_id"],
            "feedback_type": f["feedback_type"],
            "comment": f["comment"],
            "approved_actions": json.loads(f["approved_actions_json"]),
            "rejected_actions": json.loads(f["rejected_actions_json"]),
            "created_at": f["created_at"],
        }
        for f in fb_rows
    ]
    return {"memory": mem, "feedback": feedback}


def record_analyst_feedback(
    incident_id: str,
    feedback_type: str,
    comment: str = "",
    approved_actions: Optional[List[str]] = None,
    rejected_actions: Optional[List[str]] = None,
    db_path: Optional[Path] = None,
    index_validated_to_kb: bool = True,
) -> Dict[str, Any]:
    """Persist analyst feedback; ONLY validated/approved incident summaries are indexed into RAG KB."""
    target = _resolve_db(db_path)
    init_memory_tables(target)
    ts = _utc_now()
    app_list = approved_actions or []
    rej_list = rejected_actions or []

    with closing(sqlite3.connect(target, timeout=20)) as conn:
        with conn:
            conn.row_factory = sqlite3.Row
            inc_row = conn.execute("SELECT id, payload, status FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if not inc_row:
                raise KeyError(f"Incident '{incident_id}' not found")
            conn.execute(
                """
                INSERT INTO analyst_feedback
                (incident_id, feedback_type, comment, approved_actions_json, rejected_actions_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (incident_id, feedback_type, comment, json.dumps(app_list), json.dumps(rej_list), ts),
            )
            conn.execute("INSERT INTO audit VALUES(?,?,?)", (ts, incident_id, f"Feedback:{feedback_type} ({comment[:80]})"))

    indexed_count = 0
    # Strict safeguard: only analyst-validated feedback triggers historical_incidents KB indexing
    if index_validated_to_kb and feedback_type.lower() in {"validated", "approved"}:
        try:
            from rag.preprocessing import compute_content_hash, sanitize_metadata
            from rag.vector_store import index_documents_incremental

            payload = json.loads(inc_row["payload"])
            mitres = payload.get("mitre_techniques", [])
            text = (
                f"Analyst-Validated Historical Incident {incident_id}: {payload.get('kind', 'Incident')}\n"
                f"Severity: {payload.get('severity', 'Medium')} (Score: {payload.get('score', 0)})\n"
                f"Approved Actions: {', '.join(app_list) or 'Analyst review'}\n"
                f"Rejected Actions: {', '.join(rej_list) or 'None'}\n"
                f"Analyst Notes: {comment}\n"
                f"Recommendation: {payload.get('recommendation', '')}"
            )
            doc_id = f"incident::{incident_id}"
            meta = sanitize_metadata(
                {
                    "document_id": doc_id,
                    "document_title": f"Validated Incident {incident_id}: {payload.get('kind', 'Incident')}",
                    "source_name": "CyberSentinel Historical Incident DB",
                    "source_url": f"local://sentinel.db/incidents/{incident_id}",
                    "file_path": str(target),
                    "publication_date": ts,
                    "last_updated_date": ts,
                    "cve_id": "",
                    "mitre_technique_id": mitres[0] if mitres else "",
                    "severity": str(payload.get("severity", "Medium")),
                    "document_category": "historical_incident",
                    "dataset_version": "analyst-validated",
                    "content_hash": compute_content_hash(text, doc_id),
                }
            )
            res = index_documents_incremental("historical_incidents", [Document(page_content=text, metadata=meta)])
            indexed_count = res.get("indexed_new_or_updated", 0)
        except Exception:
            indexed_count = 0

    return {
        "incident_id": incident_id,
        "feedback_type": feedback_type,
        "recorded_at": ts,
        "indexed_to_knowledge_base": indexed_count > 0,
    }
