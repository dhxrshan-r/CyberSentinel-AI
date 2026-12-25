# CyberSentinel AI — Release & Rollback Procedure

## Release Steps (10-Stage Safe Rollout)
1. Confirm `reports/phase8/security_gate.json` (`local_and_controlled_demo_gate: PASS`).
2. Confirm >= 2 GB free disk space (`deploy/scripts/preflight.ps1`).
3. Create consistent SQLite + ChromaDB + registry backup (`deploy/scripts/backup.ps1` / `backup.sh`).
4. Validate ML SHA-256 checksums (`deploy/scripts/init_artifacts.py`).
5. Build tagged container images sequentially (or verify `.venv` + `frontend/dist`).
6. Launch release candidate (`start.ps1` or `deploy.sh`).
7. Poll `/healthz` and `/readyz` until HTTP `200`.
8. Execute `scripts/verify_deployment.py` smoke checks.
9. Verify active version & model version in `/api/system/deployment` and `/api/models/registry`.
10. Approve rollout or execute rollback immediately on failure.

## Rollback Execution
- **Isolated Backup Verification (Default Safe Mode)**:
  ```powershell
  .\deploy\scripts\rollback.ps1 -BackupDir backups\backup_<timestamp>
  ```
  Restores `sentinel_backup.db` to `sentinel.rollback_verify.db` and runs `PRAGMA quick_check`.
- **Confirmed Model & Database Rollback**:
  ```powershell
  .\deploy\scripts\rollback.ps1 -RollbackModel -BackupDir backups\backup_<timestamp> -ConfirmedTargetOverwrite
  ```
  Reverts `models/registry/registry_manifest.json` via `ml.model_registry.rollback_model()` and restores `sentinel.db` cleanly.
- **Container Image Rollback**: Re-tag or set previous working image tag in `compose.yaml` and run `docker compose up -d`.
