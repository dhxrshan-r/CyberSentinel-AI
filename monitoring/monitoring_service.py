"""Unified Phase 5 Monitoring Service connecting collectors, queue, unknown-threat engine, correlation, alerts & LangGraph."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional

from agents.orchestrator import start_investigation_workflow
from ml.unknown_threat import assess_events_layered
from monitoring.alerts import AlertManager
from monitoring.collectors.dataset_replay import DatasetReplayController
from monitoring.collectors.file_log_collector import FileLogCollector
from monitoring.collectors.windows_event_collector import WindowsEventLogCollector
from monitoring.correlation import CorrelationEngine
from monitoring.event_queue import EventQueueManager
from monitoring.event_schema import SecurityEvent
from monitoring.health_check import build_monitoring_health, prune_expired_events, rotate_oversized_logs
from monitoring.normalizer import normalize_payload
from monitoring.scheduler import MonitoringScheduler

ROOT = Path(__file__).resolve().parent.parent


class MonitoringService:
    """Orchestrates continuous authorized monitoring, queue processing, correlation, alerting, and Supervisor auto-triggers."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = db_path or Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))
        self.queue = EventQueueManager(processor_fn=self._process_event, db_path=self.db_path)
        self.correlation = CorrelationEngine(db_path=self.db_path)
        self.alerts = AlertManager(db_path=self.db_path)
        self.win_collector = WindowsEventLogCollector(db_path=self.db_path)
        self.file_collector = FileLogCollector(db_path=self.db_path)
        self.replay = DatasetReplayController(emit_callback=self.ingest_events)
        self.scheduler = MonitoringScheduler(poll_fn=self._poll_authorized_collectors, db_path=self.db_path)

        self._inv_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="mon-auto-inv")
        self._inv_futures: List[Any] = []
        self._inv_lock = threading.Lock()
        self._inv_cooldown: Dict[str, float] = {}
        self.cooldown_seconds = int(os.getenv("INVESTIGATION_COOLDOWN_SECONDS", "120"))
        self.last_collector_details: Dict[str, Any] = {"windows": {}, "files": {}}

    def _poll_authorized_collectors(self, win_channels: List[str], log_files: List[str]) -> Dict[str, Any]:
        errors: List[Any] = []
        total_ingested = 0

        if win_channels:
            self.win_collector.channels = [c for c in win_channels if c in {"Application", "System", "Security"}]
            w_res = self.win_collector.collect()
            self.last_collector_details["windows"] = w_res.get("channel_status", {})
            errors.extend(w_res.get("errors", []))
            if w_res.get("events"):
                out = self.queue.enqueue(w_res["events"])
                total_ingested += out["enqueued"]

        if log_files:
            self.file_collector.log_paths = [Path(p) for p in log_files]
            f_res = self.file_collector.collect()
            self.last_collector_details["files"] = f_res.get("file_status", {})
            errors.extend(f_res.get("errors", []))
            if f_res.get("events"):
                out = self.queue.enqueue(f_res["events"])
                total_ingested += out["enqueued"]

        rotate_oversized_logs()
        return {"ingested": total_ingested, "errors": errors, "collectors": self.last_collector_details}

    def ingest_events(self, events: List[SecurityEvent]) -> Dict[str, Any]:
        return self.queue.enqueue(events)

    def ingest_raw(
        self,
        *,
        raw_text: Optional[str] = None,
        records: Optional[List[Dict[str, Any]]] = None,
        payload_format: str = "auto",
        source_type: str = "api_submission",
        source_name: str = "api",
        is_demo: bool = False,
        mode_label: Optional[str] = None,
    ) -> Dict[str, Any]:
        lbl = mode_label or ("DEMO" if is_demo else "LIVE")
        norm = normalize_payload(
            raw_text=raw_text,
            records=records,
            payload_format=payload_format,
            source_type=source_type,
            source_name=source_name,
            is_demo=is_demo,
            mode_label=lbl,
        )
        q_res = self.queue.enqueue(norm["events"])
        return {
            **q_res,
            "normalized_count": len(norm["events"]),
            "parse_errors": norm["errors"],
            "mode": lbl,
        }

    def _process_event(self, ev: SecurityEvent) -> Dict[str, Any]:
        domain = ev.normalized_features.get("feature_domain")
        if domain == "network_flow" or ev.event_category == "network_flow":
            flow_rec = {k: v for k, v in ev.normalized_features.items() if k != "feature_domain"}
            det = assess_events_layered(flow_records=[flow_rec] if flow_rec else None, system_events=[ev.model_dump()])
        else:
            legacy_ev = {
                "id": ev.event_id,
                "ts": ev.event_timestamp,
                "ip": ev.source_ip or "127.0.0.1",
                "account": ev.username or "system",
                "event": ev.normalized_features.get("legacy_event", ev.event_type),
                "bytes": int(ev.normalized_features.get("bytes", 0) or 0),
                "event_message": ev.event_message,
            }
            det = assess_events_layered(flow_records=None, system_events=[legacy_ev])

        outcome = det.get("overall_outcome", "known_benign")
        corr = self.correlation.correlate(ev, det)

        # Re-evaluate correlated authentication/malware window once multiple related events accumulate (bounded cadence)
        if (
            domain != "network_flow"
            and ev.event_category in {"authentication", "malware", "system_log"}
            and corr["event_count"] >= 3
            and (corr["event_count"] <= 20 or corr["event_count"] % 10 == 0)
            and outcome == "known_benign"
        ):
            group_evs = self._load_correlated_legacy_events(corr["incident_id"])
            if group_evs:
                det = assess_events_layered(flow_records=None, system_events=group_evs)
                outcome = det.get("overall_outcome", "known_benign")

        # Trigger alert + automatic LangGraph Supervisor investigation ONLY on suspicious / unknown / >=5 correlated threshold
        should_trigger = (
            outcome in {"known_suspicious", "anomalous_unknown", "uncertain_prediction"}
            or bool(det.get("rule_findings"))
            or (corr["event_count"] >= 5 and ev.event_category in {"authentication", "malware"})
        )
        if should_trigger:
            det_src = ", ".join(r.get("rule", "rule") for r in det.get("rule_findings", [])) or det.get("model_dataset") or outcome
            self.alerts.create_alert(
                incident_id=corr["incident_id"],
                detection_source=f"{det_src} ({outcome})",
                severity=corr["severity"],
                evidence_summary=f"{ev.source_name}: {ev.event_message[:220]}",
                investigation_status=corr["lifecycle_status"],
                recommended_action=(
                    "Inspect anomalous unknown event with Analyst & RAG intelligence before classification."
                    if outcome == "anomalous_unknown"
                    else "Review evidence citations & approve simulated defensive containment."
                ),
                approval_required=True,
                is_demo=ev.is_demo,
            )
            self._maybe_launch_investigation(ev, det, corr)
        return det

    def _maybe_launch_investigation(self, ev: SecurityEvent, det: Dict[str, Any], corr: Dict[str, Any]) -> None:
        fp = corr["fingerprint"]
        now_m = time.monotonic()
        with self._inv_lock:
            last_t = self._inv_cooldown.get(fp, 0.0)
            if corr.get("investigation_id") or (now_m - last_t < self.cooldown_seconds):
                return
            self._inv_cooldown[fp] = now_m

        outcome = det.get("overall_outcome")
        if outcome == "anomalous_unknown":
            objective = (
                f"Investigate anomalous unknown security event ({ev.event_category}) flagged by Benign-reference OOD detection "
                f"from source {ev.source_name}; do not invent unverified attack family labels."
            )
        elif ev.event_category == "network_flow":
            objective = f"Investigate suspicious network flow detection ({outcome}) from {ev.source_name}"
        else:
            objective = f"Investigate correlated {ev.event_category} telemetry ({ev.event_type}) on {ev.host_identifier or ev.source_name}"

        flow_recs = [{k: v for k, v in ev.normalized_features.items() if k != "feature_domain"}] if ev.event_category == "network_flow" else None
        sys_evs = self._load_correlated_legacy_events(corr["incident_id"]) if not flow_recs else []
        if not flow_recs and not sys_evs:
            sys_evs = [
                {
                    "id": ev.event_id,
                    "ts": ev.event_timestamp,
                    "ip": ev.source_ip or "127.0.0.1",
                    "account": ev.username or "system",
                    "event": ev.normalized_features.get("legacy_event", ev.event_type),
                    "bytes": int(ev.normalized_features.get("bytes", 0) or 0),
                }
            ]

        def _bg() -> None:
            try:
                res = start_investigation_workflow(
                    incident_id=corr["incident_id"],
                    events=sys_evs,
                    raw_log_lines=[ev.event_message] if ev.event_message else None,
                    flow_records=flow_recs,
                    objective=objective,
                    asset_importance="high" if corr["severity"] in {"High", "Critical"} else "standard",
                    enable_interrupt=True,
                    is_demo=ev.is_demo,
                    db_path=self.db_path,
                )
                self.correlation.attach_investigation(
                    corr["incident_id"],
                    res["investigation_id"],
                    lifecycle_status="Awaiting approval" if res.get("current_status") == "waiting_for_approval" else "Under review",
                )
            except Exception:
                pass

        fut = self._inv_pool.submit(_bg)
        with self._inv_lock:
            self._inv_futures = [f for f in self._inv_futures if not f.done()]
            self._inv_futures.append(fut)

    def _load_correlated_legacy_events(self, incident_id: str) -> List[Dict[str, Any]]:
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            conn.row_factory = sqlite3.Row
            inc = conn.execute("SELECT event_ids_json FROM correlated_incidents WHERE incident_id=?", (incident_id,)).fetchone()
            if not inc:
                return []
            ev_ids = json.loads(inc["event_ids_json"])[:50]
            if not ev_ids:
                return []
            placeholders = ",".join("?" for _ in ev_ids)
            rows = conn.execute(f"SELECT * FROM monitoring_events WHERE event_id IN ({placeholders}) ORDER BY event_timestamp ASC", ev_ids).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            feats = json.loads(r["normalized_features_json"])
            out.append(
                {
                    "id": r["event_id"],
                    "ts": r["event_timestamp"],
                    "ip": r["source_ip"] or "127.0.0.1",
                    "account": r["username"] or "system",
                    "event": feats.get("legacy_event", r["event_type"]),
                    "bytes": int(feats.get("bytes", 0) or 0),
                }
            )
        return out

    def list_events(self, *, severity: Optional[str] = None, limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        self.queue.stats()
        sql = "SELECT * FROM monitoring_events"
        params: list[Any] = []
        if severity:
            sql += " WHERE severity=?"
            params.append(severity)
        sql += " ORDER BY ingestion_timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(sql, params).fetchall()
        out = []
        for r in rows:
            prov = json.loads(r["data_provenance_json"])
            out.append(
                {
                    "event_id": r["event_id"],
                    "source_type": r["source_type"],
                    "source_name": r["source_name"],
                    "event_timestamp": r["event_timestamp"],
                    "ingestion_timestamp": r["ingestion_timestamp"],
                    "event_category": r["event_category"],
                    "event_type": r["event_type"],
                    "severity": r["severity"],
                    "host_identifier": r["host_identifier"],
                    "source_ip": r["source_ip"],
                    "username": r["username"],
                    "event_message": r["event_message"],
                    "processing_status": r["processing_status"],
                    "detection_outcome": r["detection_outcome"],
                    "detection": json.loads(r["detection_json"]) if r["detection_json"] else None,
                    "latency_ms": r["latency_ms"],
                    "is_demo": bool(r["is_demo"]),
                    "mode": prov.get("mode", "DEMO" if r["is_demo"] else "LIVE"),
                }
            )
        return out

    def event_statistics(self) -> Dict[str, Any]:
        q_stats = self.queue.stats()
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            sev_dist = dict(conn.execute("SELECT severity, count(*) FROM monitoring_events GROUP BY severity").fetchall())
            src_dist = dict(conn.execute("SELECT source_type, count(*) FROM monitoring_events GROUP BY source_type").fetchall())
            out_dist = dict(
                conn.execute(
                    "SELECT COALESCE(detection_outcome, 'pending'), count(*) FROM monitoring_events GROUP BY detection_outcome"
                ).fetchall()
            )
            total_events = conn.execute("SELECT count(*) FROM monitoring_events").fetchone()[0]
        return {
            "total_events": total_events,
            "severity_distribution": sev_dist,
            "source_distribution": src_dist,
            "detection_outcome_distribution": out_dist,
            "queue": q_stats,
        }

    def health(self) -> Dict[str, Any]:
        return build_monitoring_health(
            self.db_path,
            self.scheduler.status(),
            self.queue.stats(),
            self.last_collector_details,
        )

    def shutdown(self) -> None:
        self.replay.stop()
        self.scheduler.stop()
        self.queue.shutdown(timeout=3.0)
        with self._inv_lock:
            futs = list(self._inv_futures)
        for f in futs:
            try:
                f.result(timeout=45.0)
            except Exception:
                pass
        self._inv_pool.shutdown(wait=True)
        prune_expired_events(self.db_path)
