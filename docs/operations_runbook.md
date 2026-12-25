# CyberSentinel AI — Operations Runbook

## Daily Health Verification
1. Check `GET /healthz` and `GET /readyz` (`HTTP 200`, `ready: true`).
2. Review `Settings -> System Health`: verify `SQLite: healthy (WAL)`, `ChromaDB: healthy (3199 docs)`, `Active ML Model: healthy`, and queue depth `0`/steady.
3. Inspect `Settings -> Audit Logs` for anomalous `401`/`403`/`429` spikes.

## Scheduled Maintenance & Backups
- Run `.\deploy\scripts\backup.ps1` (or `deploy/scripts/backup.sh`) prior to model promotion, knowledge reindexing, or code deployment.
- Periodically verify isolated restore integrity with `.\.venv\Scripts\python.exe scripts/verify_backup_restore.py`.

## Safe Shutdown Protocol
- Never kill SQLite writers mid-transaction with `SIGKILL` or `docker compose down -v`.
- Trigger graceful `SIGTERM` / `Ctrl+C` / `docker compose down` so `DurableJobManager.shutdown()` and `MonitoringService.shutdown()` drain workers and flush SQLite WAL checkpoints.
