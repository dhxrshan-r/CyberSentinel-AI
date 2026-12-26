"""Task 3: Read-only Windows Event Log collector (Win10/11) with incremental record bookmarks and ACL resilience."""

from __future__ import annotations

import os
import sqlite3
import subprocess
from defusedxml import ElementTree as ET
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from monitoring.event_schema import SecurityEvent, redact_sensitive_text, utc_now_iso

ROOT = Path(__file__).resolve().parent.parent.parent
ALLOWED_CHANNELS = {"Application", "System", "Security"}

_LEVEL_MAP = {
    "1": "Critical",
    "2": "High",
    "3": "Medium",
    "4": "Info",
    "5": "Info",
}


def _resolve_db(db_path: Optional[Path] = None) -> Path:
    return db_path or Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))


def _init_bookmarks(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path, timeout=20)) as conn:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS collector_offsets (
                    collector_key TEXT PRIMARY KEY,
                    offset_value TEXT NOT NULL,
                    fingerprint TEXT,
                    updated_at TEXT NOT NULL
                )
                """
            )


def _get_last_record_id(db_path: Path, channel: str) -> int:
    _init_bookmarks(db_path)
    with closing(sqlite3.connect(db_path, timeout=20)) as conn:
        row = conn.execute(
            "SELECT offset_value FROM collector_offsets WHERE collector_key=?",
            (f"win_evt::{channel}",),
        ).fetchone()
    if not row:
        return 0
    try:
        return int(row[0])
    except (TypeError, ValueError):
        return 0


def _save_last_record_id(db_path: Path, channel: str, record_id: int) -> None:
    _init_bookmarks(db_path)
    with closing(sqlite3.connect(db_path, timeout=20)) as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO collector_offsets(collector_key, offset_value, fingerprint, updated_at)
                VALUES(?, ?, ?, ?)
                ON CONFLICT(collector_key) DO UPDATE SET
                    offset_value=excluded.offset_value,
                    updated_at=excluded.updated_at
                """,
                (f"win_evt::{channel}", str(record_id), channel, utc_now_iso()),
            )


def _parse_wevtutil_xml(xml_text: str, channel: str) -> List[Dict[str, Any]]:
    wrapped = f"<Events>{xml_text}</Events>" if not xml_text.strip().startswith("<Events") else xml_text
    root = ET.fromstring(wrapped)
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    parsed: List[Dict[str, Any]] = []
    for ev in root.findall(".//e:Event", ns) or root.findall(".//Event"):
        sys_el = ev.find("e:System", ns) or ev.find("System")
        if sys_el is None:
            continue

        def _txt(tag: str, attr: Optional[str] = None, default: str = "") -> str:
            el = sys_el.find(f"e:{tag}", ns)
            if el is None:
                el = sys_el.find(tag)
            if el is None:
                return default
            if attr:
                return str(el.attrib.get(attr, default))
            return str(el.text or default)

        rec_id = int(_txt("EventRecordID", default="0") or 0)
        evt_id = _txt("EventID", default="0")
        provider = _txt("Provider", attr="Name", default="Windows")
        ts = _txt("TimeCreated", attr="SystemTime", default=utc_now_iso())
        level = _txt("Level", default="4")
        task_cat = _txt("Task", default="0")
        computer = _txt("Computer", default="localhost")
        msg_el = ev.find(".//e:RenderingInfo/e:Message", ns) or ev.find(".//RenderingInfo/Message")
        msg_txt = msg_el.text if msg_el is not None and msg_el.text else ""
        if not msg_txt:
            data_parts = [
                f"{d.attrib.get('Name', 'data')}={d.text}"
                for d in (ev.findall(".//e:EventData/e:Data", ns) or ev.findall(".//EventData/Data"))
                if d.text
            ]
            msg_txt = f"Windows {channel} EventID={evt_id} Provider={provider} " + "; ".join(data_parts[:8])

        parsed.append(
            {
                "record_id": rec_id,
                "event_id": evt_id,
                "timestamp": ts,
                "provider": provider,
                "level": _LEVEL_MAP.get(level, "Info"),
                "category": task_cat,
                "computer": computer,
                "message": msg_txt,
                "channel": channel,
            }
        )
    return parsed


def _default_wevtutil_reader(channel: str, last_record_id: int, max_events: int) -> List[Dict[str, Any]]:
    if os.name != "nt":
        raise PermissionError("Windows Event Log API is only available on Windows hosts.")

    try:
        import win32evtlog  # type: ignore

        handle = win32evtlog.EvtQuery(
            channel,
            win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection,
            f"*[System[(EventRecordID>{last_record_id})]]" if last_record_id > 0 else "*",
        )
        raw_events = win32evtlog.EvtNext(handle, max_events)
        xml_chunks = [win32evtlog.EvtRender(ev, win32evtlog.EvtRenderEventXml) for ev in raw_events]
        return _parse_wevtutil_xml("\n".join(xml_chunks), channel) if xml_chunks else []
    except ImportError:
        pass
    except Exception as exc:
        if "access is denied" in str(exc).lower() or "5" in str(exc):
            raise PermissionError(f"Access denied reading Windows Event channel '{channel}': {exc}") from exc

    query_expr = f"*[System[(EventRecordID>{last_record_id})]]" if last_record_id > 0 else "*"
    cmd = [
        "wevtutil",
        "qe",
        channel,
        f"/q:{query_expr}",
        "/f:RenderedXml",
        "/rd:true",
        f"/c:{max_events}",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
    if res.returncode != 0:
        err_msg = (res.stderr or res.stdout or f"exit code {res.returncode}").strip()
        if res.returncode == 5 or "access is denied" in err_msg.lower():
            raise PermissionError(f"Access denied reading Windows '{channel}' channel (run unauthorized without auto-elevation): {err_msg}")
        raise RuntimeError(f"wevtutil error on '{channel}': {err_msg}")
    if not res.stdout.strip():
        return []
    return _parse_wevtutil_xml(res.stdout, channel)


class WindowsEventLogCollector:
    """Read-only collector over Windows Event Log channels without automatic privilege escalation."""

    def __init__(
        self,
        channels: Optional[List[str]] = None,
        db_path: Optional[Path] = None,
        max_per_poll: int = 50,
        reader_fn: Optional[Callable[[str, int, int], List[Dict[str, Any]]]] = None,
    ) -> None:
        req = channels or ["Application", "System"]
        self.channels = [c for c in req if c in ALLOWED_CHANNELS]
        self.db_path = _resolve_db(db_path)
        self.max_per_poll = max_per_poll
        self._reader_fn = reader_fn or _default_wevtutil_reader
        self._has_custom_reader = reader_fn is not None
        self.channel_status: Dict[str, Dict[str, Any]] = {
            c: {"status": "idle", "last_error": None, "collected_total": 0} for c in self.channels
        }

    def collect(self) -> Dict[str, Any]:
        collected: List[SecurityEvent] = []
        errors: List[Dict[str, str]] = []

        for ch in self.channels:
            if os.name != "nt" and not self._has_custom_reader:
                msg = "Windows Event Log collector disabled: native Windows Event Log API is unavailable on non-Windows/Linux container hosts."
                self.channel_status[ch]["status"] = "unsupported_on_platform"
                self.channel_status[ch]["last_error"] = msg
                continue
            last_id = _get_last_record_id(self.db_path, ch)
            try:
                rows = self._reader_fn(ch, last_id, self.max_per_poll)
                max_seen = last_id
                for row in sorted(rows, key=lambda r: int(r.get("record_id", 0))):
                    rec_id = int(row.get("record_id", 0))
                    if rec_id <= last_id and last_id > 0:
                        continue
                    max_seen = max(max_seen, rec_id)
                    evt_code = str(row.get("event_id", "0"))
                    sev = str(row.get("level", "Info"))
                    if sev not in {"Info", "Low", "Medium", "High", "Critical"}:
                        sev = "Info"
                    ev_type = f"win_event_{evt_code}"
                    ev_cat = "windows_event"
                    if evt_code in {"4625", "4624", "4768", "4771"}:
                        ev_cat = "authentication"
                        ev_type = "login_failed" if evt_code in {"4625", "4771"} else "login_success"
                        if evt_code == "4625":
                            sev = "Medium"

                    ev = SecurityEvent(
                        source_type="windows_event_log",
                        source_name=f"WindowsEventLog:{ch}",
                        source_record_id=str(rec_id or evt_code),
                        event_timestamp=str(row.get("timestamp") or utc_now_iso()),
                        event_category=ev_cat,  # type: ignore[arg-type]
                        event_type=ev_type,
                        severity=sev,  # type: ignore[arg-type]
                        host_identifier=str(row.get("computer") or "localhost")[:128],
                        event_message=redact_sensitive_text(str(row.get("message") or "")),
                        normalized_features={
                            "feature_domain": "system_log",
                            "win_event_id": evt_code,
                            "provider": str(row.get("provider") or "Windows"),
                            "win_category": str(row.get("category") or "0"),
                            "channel": ch,
                            "bytes": 0,
                        },
                        raw_event_reference=f"windows://{ch}/{rec_id}",
                        data_provenance={"collector": "windows_event_collector", "channel": ch, "mode": "LIVE"},
                        is_demo=False,
                    )
                    collected.append(ev)
                if max_seen > last_id:
                    _save_last_record_id(self.db_path, ch, max_seen)
                self.channel_status[ch]["status"] = "healthy"
                self.channel_status[ch]["last_error"] = None
                self.channel_status[ch]["collected_total"] += len(rows)
            except PermissionError as exc:
                msg = str(exc)
                self.channel_status[ch]["status"] = "permission_denied"
                self.channel_status[ch]["last_error"] = msg
                errors.append({"channel": ch, "error": msg, "kind": "permission_denied"})
            except Exception as exc:
                msg = f"{type(exc).__name__}: {exc}"
                self.channel_status[ch]["status"] = "error"
                self.channel_status[ch]["last_error"] = msg
                errors.append({"channel": ch, "error": msg, "kind": "collector_error"})

        return {
            "events": collected,
            "errors": errors,
            "channel_status": self.channel_status,
        }
