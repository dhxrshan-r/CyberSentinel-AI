param(
    [string]$BackupDir = "",
    [switch]$RollbackModel,
    [switch]$ConfirmedTargetOverwrite
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $Root

$py = Join-Path $Root ".venv\Scripts\python.exe"
if ($RollbackModel) {
    Write-Host "[Rollback] Reverting active ML model registry to rollback_version..."
    & $py -c "import json; from ml.model_registry import rollback_model; print(json.dumps(rollback_model(actor='rollback_script'), indent=2))"
}
if ($BackupDir -ne "") {
    if (-not $ConfirmedTargetOverwrite) {
        $isolated = "sentinel.rollback_verify.db"
        Write-Host "[Rollback] Restoring backup into isolated verification DB: $isolated"
        & (Join-Path $PSScriptRoot "restore.ps1") -BackupDir $BackupDir -TargetDbPath $isolated
    } else {
        Write-Host "[Rollback] Restoring backup over sentinel.db (confirmed)"
        & (Join-Path $PSScriptRoot "restore.ps1") -BackupDir $BackupDir -TargetDbPath "sentinel.db" -ForceOverwriteLiveDb
    }
}
Write-Host "[Rollback] Completed safely."
