param(
    [ValidateSet("native", "docker")]
    [string]$Mode = "native",
    [int]$Port = 8012
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $Root

& (Join-Path $PSScriptRoot "preflight.ps1")

if ($Mode -eq "docker") {
    docker compose config -q
    docker compose up -d
    docker compose ps
} else {
    $py = Join-Path $Root ".venv\Scripts\python.exe"
    Write-Host "[Start] Launching FastAPI natively on 127.0.0.1:$Port ..."
    & $py -m uvicorn app:app --host 127.0.0.1 --port $Port
}
