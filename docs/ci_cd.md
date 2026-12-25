# CyberSentinel AI — CI/CD Architecture (`GitHub Actions`)

## Workflows Overview
1. **`ci.yml`** (`backend-ci` + `frontend-ci`): Runs Python `3.12` dependency consistency (`pip check`) and isolated temporary-DB unit/security/recovery/database/concurrency tests (`LLM_PROVIDER=none`, `ENABLE_DETERMINISTIC_FALLBACK=true` — no Gemini API key needed on PRs), alongside Node `22` `npm ci`, `typecheck`, `lint`, `vitest`, and `vite build`.
2. **`security.yml`**: Runs Bandit static analysis (`-lll -iii`), `pip-audit`, Gitleaks secret detection, production-only `npm audit --omit=dev`, and CycloneDX SBOM export.
3. **`docker.yml`**: Validates `compose.yaml`, builds multi-stage backend (`python:3.12-slim`) & frontend (`nginx-unprivileged`) images, runs Trivy image scanning, and executes smoke HTTP checks against `127.0.0.1:8080/healthz` and `/nginx-health`.
4. **`release.yml`**: Manual `workflow_dispatch` gated by GitHub Environment **`production-release`** approval before preparing release SBOMs and GHCR image publication.
5. **`dependabot.yml`**: Weekly updates across `pip`, `npm`, `docker`, and `github-actions`.

## Validation Note
- All 5 YAML manifests were validated locally with `yaml.safe_load` and static workflow safety checks (least-privilege `permissions`, zero `pull_request_target`, zero exposed secrets).
- Remote execution on GitHub Actions runners has **not** yet occurred because the workspace has not been initialized or pushed to a remote GitHub repository without explicit user authorization.
