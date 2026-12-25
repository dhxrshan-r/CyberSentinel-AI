$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $Root

Write-Host "[Preflight] Checking disk space, Python venv, models, and config..."
$drive = (Get-Item $Root).PSDrive
$freeGb = [math]::Round($drive.Free / 1GB, 2)
if ($freeGb -lt 2.0) { throw "Insufficient free disk space: ${freeGb} GB (require >= 2.0 GB)" }
Write-Host "[Preflight] Disk free: ${freeGb} GB"

$py = Join-Path $Root ".venv\Scripts\python.exe"
if (!(Test-Path $py)) { throw "Missing .venv Python interpreter at $py" }
if (!(Test-Path (Join-Path $Root ".env"))) { Write-Warning ".env missing; copy .env.example to .env before production run." }

& $py "deploy\scripts\init_artifacts.py"
if ($LASTEXITCODE -ne 0) { throw "Artifact verification failed!" }

$dockerUp = $false
try { docker info *> $null; if ($LASTEXITCODE -eq 0) { $dockerUp = $true } } catch {}
Write-Host "[Preflight] Docker engine active: $dockerUp"
Write-Host "[Preflight] PASSED"
