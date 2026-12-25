#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

COMPOSE_FILES="-f compose.yaml"
if [[ "${1:-}" == "--production" ]]; then
  COMPOSE_FILES="-f compose.yaml -f compose.production.yaml"
fi

echo "[Deploy] Validating Compose configuration..."
docker compose $COMPOSE_FILES config -q

echo "[Deploy] Creating pre-deployment consistent backup..."
bash "$ROOT_DIR/deploy/scripts/backup.sh"

echo "[Deploy] Building images sequentially for memory efficiency..."
docker compose $COMPOSE_FILES build backend
docker compose $COMPOSE_FILES build frontend

echo "[Deploy] Starting services..."
docker compose $COMPOSE_FILES up -d

echo "[Deploy] Waiting for liveness & readiness..."
for i in {1..18}; do
  if curl -fsS http://127.0.0.1:8080/healthz >/dev/null 2>&1; then
    echo "[Deploy] Gateway /healthz OK"
    docker compose $COMPOSE_FILES ps
    exit 0
  fi
  sleep 5
done

echo "[Deploy] ERROR: Healthcheck timed out."
docker compose $COMPOSE_FILES logs --tail=60
exit 1
