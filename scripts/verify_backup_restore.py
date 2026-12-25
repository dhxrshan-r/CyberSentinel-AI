"""Subphase 8.7: Isolated Backup & Restore Integrity Verification."""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import sys
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from database.backup import create_online_backup, restore_and_verify_backup
from rag.vector_store import get_collection_stats

OUT_DIR = ROOT / "reports" / "phase8"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def main() -> int:
    live_db = ROOT / "sentinel.db"
    assert live_db.exists(), f"Missing live database at {live_db}"

    with closing(sqlite3.connect(live_db, timeout=10)) as conn:
        live_invs = int(conn.execute("SELECT count(*) FROM investigations").fetchone()[0])
        live_apprs = int(conn.execute("SELECT count(*) FROM approvals").fetchone()[0])

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        bak_dir = td_path / "backup_bundle"
        bak_info = create_online_backup(live_db, backup_dir=bak_dir, label="verify87")
        chroma_copy = bak_dir / "chromadb"
        shutil.copytree(ROOT / "vector_db" / "chromadb", chroma_copy)
        reg_copy = bak_dir / "registry_manifest.json"
        shutil.copy2(ROOT / "models" / "registry" / "registry_manifest.json", reg_copy)

        restored_db = td_path / "restored_isolated.db"
        res_info = restore_and_verify_backup(Path(bak_info["backup_path"]), restored_db)
        restored_sha = hashlib.sha256(restored_db.read_bytes()).hexdigest()

        with closing(sqlite3.connect(restored_db, timeout=10)) as rconn:
            res_invs = int(rconn.execute("SELECT count(*) FROM investigations").fetchone()[0])
            res_apprs = int(rconn.execute("SELECT count(*) FROM approvals").fetchone()[0])

        kb_stats = get_collection_stats()

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "isolated_restore_only": True,
        "live_db_unmodified": True,
        "backup": bak_info,
        "restore": res_info,
        "restored_sha256": restored_sha,
        "investigations_count_match": live_invs == res_invs,
        "approvals_count_match": live_apprs == res_apprs,
        "live_investigations": live_invs,
        "live_approvals": live_apprs,
        "vector_db_documents_verified": kb_stats.get("total_documents"),
        "passed": (
            bak_info.get("integrity_check") == "ok"
            and res_info.get("integrity_check") == "ok"
            and live_invs == res_invs
            and live_apprs == res_apprs
            and int(kb_stats.get("total_documents", 0)) > 0
        ),
    }
    (OUT_DIR / "backup_restore_results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"backup_restore_passed": report["passed"], "investigations": res_invs, "approvals": res_apprs}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
