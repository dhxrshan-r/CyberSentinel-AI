param(
    [ValidateSet("native", "docker")]
    [string]$Mode = "docker"
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $Root

if ($Mode -eq "docker") {
    Write-Host "[Stop] Stopping Compose services cleanly (preserving persistent volumes)..."
    docker compose down
} else {
    Write-Host "[Stop] Send Ctrl+C to terminate native uvicorn cleanly so SQLite WAL checkpoints and job managers shut down."
}
