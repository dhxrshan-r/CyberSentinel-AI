"""Subphase 7.6: Verify non-destructive WAL migration, backup/restore, and live SQLite integrity."""

from __future__ import annotations

import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from database.backup import create_online_backup, restore_and_verify_backup
from database.maintenance import cleanup_retention, get_database_status
from database.migrations.manager import apply_migrations
from monitoring.monitoring_service import MonitoringService
from security.audit_logger import init_audit_table
from security.auth import init_auth_tables

OUT_DIR = ROOT / "reports" / "phase7"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def main() -> None:
    db_path = ROOT / "sentinel.db"
    if not db_path.exists():
        raise FileNotFoundError(f"Expected sentinel.db at {db_path}")

    pre_status = get_database_status(db_path)
    pre_backup = create_online_backup(db_path, backup_dir=ROOT / "backups", label="pre_phase7_6")

    # Ensure monitoring + security tables exist before migration, then apply non-destructive WAL + composite indexes
    svc = MonitoringService(db_path=db_path)
    svc.shutdown()
    init_auth_tables(db_path)
    init_audit_table(db_path)
    mig_result = apply_migrations(db_path)

    post_status = get_database_status(db_path)
    retention_dry_run = cleanup_retention(db_path, dry_run=True)

    # Verify backup restore into an isolated temp directory (without touching sentinel.db)
    post_backup = create_online_backup(db_path, backup_dir=ROOT / "backups", label="post_phase7_6")
    with tempfile.TemporaryDirectory() as td:
        restored_path = Path(td) / "restored_check.db"
        restore_result = restore_and_verify_backup(Path(post_backup["backup_path"]), restored_path)

    # Verify all previously existing non-zero tables preserved >= same row counts
    row_preservation_ok = all(
        post_status["row_counts"].get(tbl, 0) >= cnt
        for tbl, cnt in pre_status.get("row_counts", {}).items()
    )

    audit: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "db_path": str(db_path),
        "pre_migration": {
            "journal_mode": pre_status["pragmas"]["journal_mode"],
            "index_count": pre_status["index_count"],
            "size_bytes": pre_status["size_bytes"],
        },
        "migration_result": mig_result,
        "post_migration": post_status,
        "row_preservation_ok": row_preservation_ok,
        "pre_migration_backup": pre_backup,
        "post_migration_backup": post_backup,
        "restore_verification": restore_result,
        "retention_dry_run": retention_dry_run,
    }
    (OUT_DIR / "database_audit.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
    print(json.dumps({"quick_check": post_status["quick_check"], "journal_mode": post_status["pragmas"]["journal_mode"], "index_count": post_status["index_count"], "row_preservation_ok": row_preservation_ok, "restore_integrity": restore_result["integrity_check"]}, indent=2))
    if not row_preservation_ok or str(post_status["quick_check"]).lower() != "ok":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
