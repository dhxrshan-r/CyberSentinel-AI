"""Task 14: Controlled dataset replay controller over existing local datasets (strictly tagged REPLAY/DEMO)."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import pandas as pd

from monitoring.event_schema import SecurityEvent
from monitoring.normalizer import normalize_log_line, normalize_payload

ROOT = Path(__file__).resolve().parent.parent.parent


class DatasetReplayController:
    """Replays existing LogHub, CICIDS2018, or demo CSV datasets at configurable speed without fake attacks."""

    def __init__(self, emit_callback: Callable[[List[SecurityEvent]], Dict[str, Any]]) -> None:
        self._emit_callback = emit_callback
        self._lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._pause_evt = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._state: Dict[str, Any] = {
            "status": "stopped",
            "mode_label": "REPLAY",
            "dataset": None,
            "speed_events_per_sec": 5.0,
            "event_limit": 50,
            "replayed_count": 0,
            "total_loaded": 0,
            "error": None,
        }

    def available_datasets(self) -> List[Dict[str, str]]:
        opts: List[Dict[str, str]] = []
        if (ROOT / "data" / "demo.csv").exists():
            opts.append({"key": "demo_csv", "label": "Demo Security Events (data/demo.csv)"})
        if (ROOT / "data" / "processed" / "system_logs" / "loghub_normalized.parquet").exists():
            opts.append({"key": "loghub", "label": "LogHub Normalized System Logs"})
        if (ROOT / "data" / "processed" / "network_traffic" / "cicids2018" / "cicids2018_cleaned.parquet").exists():
            opts.append({"key": "cicids2018", "label": "CSE-CIC-IDS2018 Cleaned Traffic Flows"})
        return opts

    def _load_replay_events(self, dataset_key: str, limit: int) -> List[SecurityEvent]:
        if dataset_key == "demo_csv":
            raw = (ROOT / "data" / "demo.csv").read_text(encoding="utf-8")
            out = normalize_payload(
                raw_text=raw,
                payload_format="csv",
                source_type="dataset_replay",
                source_name="replay:demo.csv",
                is_demo=True,
                mode_label="REPLAY",
                max_items=max(500, limit),
            )
            return out["events"][:limit]

        if dataset_key == "loghub":
            p = ROOT / "data" / "processed" / "system_logs" / "loghub_normalized.parquet"
            df = pd.read_parquet(p)
            # Include diverse samples (auth failures + normal logs) across datasets
            sample_df = df.head(limit)
            events: List[SecurityEvent] = []
            for idx, row in sample_df.iterrows():
                msg = str(row.get("content") or row.get("message") or row.get("raw_log") or f"{row.get('source_dataset')} log entry")
                ev = normalize_log_line(
                    msg,
                    source_type="dataset_replay",
                    source_name=f"replay:loghub:{row.get('source_dataset', 'system')}",
                    raw_ref=f"loghub_row[{idx}]",
                    is_demo=True,
                    mode_label="REPLAY",
                )
                events.append(ev)
            return events

        if dataset_key == "cicids2018":
            p = ROOT / "data" / "processed" / "network_traffic" / "cicids2018" / "cicids2018_cleaned.parquet"
            df = pd.read_parquet(p)
            # Balanced sample of benign and attack flows for replay demonstration
            benign = df[df["binary_label"] == 0].head(max(1, limit // 2))
            attack = df[df["binary_label"] == 1].head(max(1, limit - len(benign)))
            comb = pd.concat([benign, attack], ignore_index=True).head(limit)
            recs = comb.drop(columns=["ts_parsed"], errors="ignore").to_dict(orient="records")
            out = normalize_payload(
                records=recs,
                source_type="dataset_replay",
                source_name="replay:cicids2018",
                is_demo=True,
                mode_label="REPLAY",
                max_items=limit,
            )
            return out["events"][:limit]

        raise ValueError(f"Unsupported replay dataset '{dataset_key}'")

    def start(self, dataset: str = "demo_csv", speed_events_per_sec: float = 5.0, event_limit: int = 25) -> Dict[str, Any]:
        with self._lock:
            if self._state["status"] in {"running", "paused"}:
                raise RuntimeError("Dataset replay is already active; stop it before starting a new replay.")
            events = self._load_replay_events(dataset, min(max(1, event_limit), 500))
            self._stop_evt.clear()
            self._pause_evt.clear()
            self._state = {
                "status": "running",
                "mode_label": "REPLAY",
                "dataset": dataset,
                "speed_events_per_sec": max(0.2, min(50.0, float(speed_events_per_sec))),
                "event_limit": len(events),
                "replayed_count": 0,
                "total_loaded": len(events),
                "error": None,
            }

            def _runner() -> None:
                try:
                    for ev in events:
                        if self._stop_evt.is_set():
                            break
                        while self._pause_evt.is_set() and not self._stop_evt.is_set():
                            time.sleep(0.1)
                        if self._stop_evt.is_set():
                            break
                        self._emit_callback([ev])
                        with self._lock:
                            self._state["replayed_count"] += 1
                            spd = self._state["speed_events_per_sec"]
                        time.sleep(min(2.0, 1.0 / max(spd, 0.2)))
                    with self._lock:
                        if self._state["status"] != "stopped":
                            self._state["status"] = "completed"
                except Exception as exc:
                    with self._lock:
                        self._state["status"] = "failed"
                        self._state["error"] = f"{type(exc).__name__}: {exc}"

            self._thread = threading.Thread(target=_runner, daemon=True)
            self._thread.start()
            return dict(self._state)

    def pause(self) -> Dict[str, Any]:
        with self._lock:
            if self._state["status"] == "running":
                self._pause_evt.set()
                self._state["status"] = "paused"
            return dict(self._state)

    def resume(self) -> Dict[str, Any]:
        with self._lock:
            if self._state["status"] == "paused":
                self._pause_evt.clear()
                self._state["status"] = "running"
            return dict(self._state)

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            self._stop_evt.set()
            self._pause_evt.clear()
            t = self._thread
        if t and t.is_alive():
            t.join(timeout=2.0)
        with self._lock:
            self._state["status"] = "stopped"
            return dict(self._state)

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._state)
