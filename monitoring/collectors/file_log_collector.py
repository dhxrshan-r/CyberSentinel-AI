"""Task 4: Directory-restricted incremental local log collector with rotation detection and offset persistence."""

from __future__ import annotations

import hashlib
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional

from monitoring.event_schema import SecurityEvent, utc_now_iso
from monitoring.normalizer import normalize_log_line

ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_ALLOWED_ROOTS = [
    ROOT / "logs",
    ROOT / "data" / "raw" / "loghub",
    ROOT / "data" / "demo_logs",
]


def _resolve_db(db_path: Optional[Path] = None) -> Path:
    return db_path or Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))


def _init_offset_table(db_path: Path) -> None:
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


def _header_fingerprint(path: Path) -> str:
    with open(path, "rb") as f:
        head = f.read(256)
    return hashlib.sha256(head).hexdigest()[:16]


class FileLogCollector:
    """Incrementally tails authorized local log files (plain text, JSON, JSONL, CSV, Apache)."""

    def __init__(
        self,
        log_paths: Optional[List[Path]] = None,
        allowed_roots: Optional[List[Path]] = None,
        db_path: Optional[Path] = None,
        max_lines_per_poll: int = 500,
    ) -> None:
        self.allowed_roots = [p.resolve() for p in (allowed_roots or DEFAULT_ALLOWED_ROOTS)]
        self.log_paths = [Path(p) for p in (log_paths or [])]
        self.db_path = _resolve_db(db_path)
        self.max_lines_per_poll = max_lines_per_poll
        self.file_status: Dict[str, Dict[str, Any]] = {}

    def _is_authorized_path(self, candidate: Path) -> bool:
        try:
            res = candidate.resolve()
        except Exception:
            return False
        return any(res == root or root in res.parents for root in self.allowed_roots)

    def _load_offset(self, key: str) -> tuple[int, str]:
        _init_offset_table(self.db_path)
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            row = conn.execute(
                "SELECT offset_value, fingerprint FROM collector_offsets WHERE collector_key=?",
                (key,),
            ).fetchone()
        if not row:
            return 0, ""
        try:
            return int(row[0]), str(row[1] or "")
        except (TypeError, ValueError):
            return 0, ""

    def _save_offset(self, key: str, offset: int, fingerprint: str) -> None:
        _init_offset_table(self.db_path)
        with closing(sqlite3.connect(self.db_path, timeout=20)) as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO collector_offsets(collector_key, offset_value, fingerprint, updated_at)
                    VALUES(?, ?, ?, ?)
                    ON CONFLICT(collector_key) DO UPDATE SET
                        offset_value=excluded.offset_value,
                        fingerprint=excluded.fingerprint,
                        updated_at=excluded.updated_at
                    """,
                    (key, str(offset), fingerprint, utc_now_iso()),
                )

    def collect(self) -> Dict[str, Any]:
        collected: List[SecurityEvent] = []
        errors: List[Dict[str, str]] = []
        seen_hashes: set[str] = set()

        for path in self.log_paths:
            p_str = str(path)
            if not self._is_authorized_path(path):
                msg = f"Access denied: '{p_str}' is outside configured allowed log directories."
                self.file_status[p_str] = {"status": "unauthorized_path", "error": msg}
                errors.append({"file": p_str, "error": msg})
                continue

            resolved = path.resolve()
            if not resolved.exists() or not resolved.is_file():
                self.file_status[p_str] = {"status": "missing", "error": "Configured log file does not exist yet."}
                continue

            key = f"file::{resolved}"
            size = resolved.stat().st_size
            cur_fp = _header_fingerprint(resolved) if size > 0 else ""
            offset, saved_fp = self._load_offset(key)
            rotated = False

            # Rotation detection: truncated file or replaced header content
            if size < offset or (saved_fp and cur_fp and cur_fp != saved_fp):
                offset = 0
                rotated = True

            if size == offset:
                self.file_status[p_str] = {"status": "idle", "offset": offset, "rotated": False}
                continue

            invalid_lines = 0
            csv_headers: Optional[List[str]] = None
            is_csv = resolved.suffix.lower() == ".csv"

            with open(resolved, "rb") as fb:
                if is_csv and offset > 0:
                    header_raw = fb.readline().decode("utf-8", errors="replace").strip()
                    if header_raw:
                        csv_headers = [h.strip() for h in header_raw.split(",")]
                fb.seek(offset)
                lines_read = 0
                while lines_read < self.max_lines_per_poll:
                    raw_bytes = fb.readline()
                    if not raw_bytes:
                        break
                    lines_read += 1
                    line_txt = raw_bytes.decode("utf-8", errors="replace").strip()
                    if not line_txt:
                        continue
                    if is_csv and csv_headers is None:
                        csv_headers = [h.strip() for h in line_txt.split(",")]
                        continue
                    try:
                        if is_csv and csv_headers:
                            import csv, io

                            row_dict = next(csv.DictReader(io.StringIO(",".join(csv_headers) + "\n" + line_txt)))
                            from monitoring.normalizer import _normalize_dict_record

                            ev = _normalize_dict_record(
                                row_dict,
                                source_type="local_log_file",
                                source_name=resolved.name,
                                raw_ref=f"{resolved.name}@byte={fb.tell()}",
                                is_demo=False,
                                mode_label="LIVE",
                            )
                        else:
                            ev = normalize_log_line(
                                line_txt,
                                source_type="local_log_file",
                                source_name=resolved.name,
                                raw_ref=f"{resolved.name}@byte={fb.tell()}",
                                is_demo=False,
                                mode_label="LIVE",
                            )
                        if ev.content_hash not in seen_hashes:
                            seen_hashes.add(ev.content_hash)
                            collected.append(ev)
                    except Exception:
                        invalid_lines += 1
                new_offset = fb.tell()

            self._save_offset(key, new_offset, cur_fp)
            self.file_status[p_str] = {
                "status": "healthy",
                "offset": new_offset,
                "rotated": rotated,
                "invalid_lines_skipped": invalid_lines,
            }

        return {
            "events": collected,
            "errors": errors,
            "file_status": self.file_status,
        }
