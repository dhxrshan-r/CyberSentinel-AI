# CyberSentinel AI — Security & Engineering Limitations

1. **Public Internet Deployment Gate (`BLOCKED`)**: Designed as a single-host SQLite + RBAC defensive prototype; public internet deployment requires external SSO/OIDC, TLS reverse proxy termination, PostgreSQL migration for multi-writer scale, and full Python `3.12+` / React Router v7 dependency remediation.
2. **Dependency Advisories**: Python `.venv` (`3.10.11`) retains `12` transitive packages with upstream advisories (`109` unique / `120` raw entries in `pip-audit`) constrained by Python 3.10 EOL (`filelock`, `pillow`, `soupsieve`, `transformers` patched in the Python 3.12 `Dockerfile`), LangChain 0.3 pins, or unavailable upstream fixes (`chromadb 1.5.9`, `orjson 3.13.0`). Frontend `npm audit --omit=dev` has `0` criticals and `2` `react-router`/`react-router-dom` advisories (mitigated by client-side non-SSR SPA usage).
3. **Unknown/Zero-Day ML Limits**: Unseen capture-day `DoS` detection achieves `1.30%` recall at `5%` FPR; cannot claim zero-day immunity.
4. **External Datasets & API Quota**: CICIDS2017 & UNSW-NB15 remain unavailable automatically; Gemini calls degrade safely to `deterministic_fallback` under quota limits.
5. **No Automated Active Containment**: All defensive responses strictly enforce `executed=False`.
