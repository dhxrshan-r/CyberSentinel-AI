param(
    [Parameter(Mandatory=$true)]
    [string]$BackupDir,
    [string]$TargetDbPath = "sentinel.restore_test.db",
    [switch]$ForceOverwriteLiveDb
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $Root

if (($TargetDbPath -eq "sentinel.db") -and (-not $ForceOverwriteLiveDb)) {
    throw "Refusing to overwrite live sentinel.db without -ForceOverwriteLiveDb switch."
}

$py = Join-Path $Root ".venv\Scripts\python.exe"
$srcDb = Join-Path $BackupDir "sentinel_backup.db"
if (!(Test-Path $srcDb)) { throw "Backup database not found at $srcDb" }

$code = @"
import json
from pathlib import Path
from database.backup import restore_and_verify_backup
res = restore_and_verify_backup(Path(r'$srcDb'), Path(r'$TargetDbPath'))
print(json.dumps(res, indent=2))
assert str(res.get('integrity_check', '')).lower() == 'ok', 'Restore integrity check failed'
"@
& $py -c $code
if ($LASTEXITCODE -ne 0) { throw "Restore failed!" }
