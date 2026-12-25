#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${BACKUPS_DIRECTORY:-$ROOT_DIR/backups}/backup_$TS"
mkdir -p "$OUT_DIR"

PYTHON_BIN="${PYTHON_BIN:-python3}"
if [[ -x "$ROOT_DIR/.venv/bin/python" ]]; then
  PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
fi

"$PYTHON_BIN" - <<PY
import json, shutil
from pathlib import Path
from database.backup import create_online_backup
res = create_online_backup(Path("sentinel.db"), backup_dir=Path("$OUT_DIR"), label="deploy")
shutil.copy2(Path(res["backup_path"]), Path("$OUT_DIR") / "sentinel_backup.db")
chroma = Path("vector_db/chromadb")
if chroma.exists():
    shutil.copytree(chroma, Path("$OUT_DIR") / "chromadb", dirs_exist_ok=True)
reg = Path("models/registry/registry_manifest.json")
if reg.exists():
    shutil.copy2(reg, Path("$OUT_DIR") / "registry_manifest.json")
print(json.dumps({"backup_dir": "$OUT_DIR", "sqlite": res}, indent=2))
PY
