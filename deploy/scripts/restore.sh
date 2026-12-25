#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <backup_dir> [target_db_path] [--force-overwrite-live]"
  exit 1
fi

BACKUP_DIR="$1"
TARGET_DB="${2:-sentinel.restore_test.db}"
FORCE="${3:-}"

if [[ "$TARGET_DB" == "sentinel.db" && "$FORCE" != "--force-overwrite-live" ]]; then
  echo "Refusing to overwrite live sentinel.db without --force-overwrite-live"
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="${PYTHON_BIN:-python3}"
if [[ -x "$ROOT_DIR/.venv/bin/python" ]]; then
  PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
fi

"$PYTHON_BIN" - <<PY
import json
from pathlib import Path
from database.backup import restore_and_verify_backup
res = restore_and_verify_backup(Path("$BACKUP_DIR") / "sentinel_backup.db", Path("$TARGET_DB"))
print(json.dumps(res, indent=2))
assert str(res.get("integrity_check", "")).lower() == "ok"
PY
