param(
    [string]$OutputDir = "backups"
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $Root

$py = Join-Path $Root ".venv\Scripts\python.exe"
$ts = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$target = Join-Path $Root "$OutputDir\backup_$ts"
New-Item -ItemType Directory -Force -Path $target | Out-Null

$code = @"
import json, shutil
from pathlib import Path
from database.backup import create_online_backup
res = create_online_backup(Path('sentinel.db'), backup_dir=Path(r'$target'), label='deploy')
shutil.copy2(Path(res['backup_path']), Path(r'$target') / 'sentinel_backup.db')
chroma_src = Path('vector_db/chromadb')
if chroma_src.exists():
    shutil.copytree(chroma_src, Path(r'$target') / 'chromadb', dirs_exist_ok=True)
reg_src = Path('models/registry/registry_manifest.json')
if reg_src.exists():
    shutil.copy2(reg_src, Path(r'$target') / 'registry_manifest.json')
print(json.dumps({'backup_dir': r'$target', 'sqlite': res}, indent=2))
"@
& $py -c $code
if ($LASTEXITCODE -ne 0) { throw "Backup failed!" }
