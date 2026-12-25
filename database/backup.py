"""Atomic online SQLite backup and integrity-verified restore utilities."""

from __future__ import annotations

import hashlib
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from database.maintenance import _resolve_db

ROOT = Path(__file__).resolve().parent.parent


def create_online_backup(
    db_path: Optional[Path] = None,
    *,
    backup_dir: Optional[Path] = None,
    label: str = "phase7",
) -> Dict[str, Any]:
    """Create a consistent hot backup using sqlite3.Connection.backup() and verify integrity."""
    src = _resolve_db(db_path)
    if not src.exists():
        raise FileNotFoundError(f"Source database does not exist: {src}")
    dest_dir = backup_dir or (ROOT / "backups")
    dest_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = dest_dir / f"{src.stem}_{label}_{ts}.db"

    with closing(sqlite3.connect(src, timeout=20)) as src_conn, closing(sqlite3.connect(dest, timeout=20)) as dst_conn:
        src_conn.backup(dst_conn)
        integrity = dst_conn.execute("PRAGMA integrity_check").fetchone()[0]
    if str(integrity).lower() != "ok":
        raise RuntimeError(f"Backup integrity_check failed: {integrity}")

    sha = hashlib.sha256(dest.read_bytes()).hexdigest()
    return {
        "source_path": str(src),
        "backup_path": str(dest),
        "size_bytes": dest.stat().st_size,
        "sha256": sha,
        "integrity_check": integrity,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def restore_and_verify_backup(backup_path: Path, target_path: Path) -> Dict[str, Any]:
    """Verify backup integrity and atomically restore it to target_path via sqlite3.backup()."""
    if not backup_path.exists():
        raise FileNotFoundError(f"Backup not found: {backup_path}")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(backup_path, timeout=20)) as bak_conn:
        bak_check = bak_conn.execute("PRAGMA integrity_check").fetchone()[0]
        if str(bak_check).lower() != "ok":
            raise RuntimeError(f"Corrupt backup failed integrity_check: {bak_check}")
        with closing(sqlite3.connect(target_path, timeout=20)) as dst_conn:
            bak_conn.backup(dst_conn)
            dst_check = dst_conn.execute("PRAGMA integrity_check").fetchone()[0]
            tables = int(
                dst_conn.execute(
                    "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchone()[0]
            )
    return {
        "backup_path": str(backup_path),
        "restored_path": str(target_path),
        "integrity_check": dst_check,
        "table_count": tables,
        "size_bytes": target_path.stat().st_size,
    }
