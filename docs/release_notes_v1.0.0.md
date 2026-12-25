# Release Notes — CyberSentinel AI `v1.0.0-rc.1`

**Release Candidate Identifier**: `v1.0.0-rc.1` (promotable to `v1.0.0` once live Docker Engine build/smoke and user publication authorization complete).

## What Is Ready Now
- **Native Local Execution & Controlled Demonstration**: **READY** (verified backend, frontend, deployment E2E, backup/restore, and live Chromium/Edge CDP browser UI checks).
- **DevSecOps Packaging**: Multi-stage Dockerfiles, SSE-safe Nginx configs, GitHub Actions CI/Security/Docker/Release workflows, CycloneDX SBOMs, and deployment runbooks.

## Release Checklist Status
- [x] Security secret scan clean (`0` hits) and Bandit `0` HIGH findings
- [x] SQLite online backup & isolated restore verified (`integrity_check=ok`)
- [x] ML registry SHA-256 checksums verified (`cicids2018-xgboost-v2.0-202612171641`)
- [x] OpenAPI (`95` routes) & Technical Report PDF generated
- [ ] Live Docker Engine `docker compose build` + `up -d` + Trivy image scan (blocked locally because host Docker Desktop daemon pipe is inactive)
- [ ] Repository initialization, license selection, and explicit user publication approval
