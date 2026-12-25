# Contributing to CyberSentinel AI

Thank you for helping improve CyberSentinel AI. All contributions must follow defensive security engineering and reproducibility standards.

## Development Workflow
1. Create a clean Python virtual environment (`python -m venv .venv`) and install `requirements.txt` + `requirements-dev.txt`.
2. Never commit `.env`, `sentinel.db`, raw datasets (`data/raw/`), private logs, or real API keys.
3. Preserve simulation-only containment (`executed=False`, `ENABLE_REAL_RESPONSES=false`).
4. Run verification suites before submitting pull requests:
   - Backend: `.\.venv\Scripts\python.exe -m unittest discover -s tests -v`
   - Frontend: `cd frontend && npm ci && npm run typecheck && npm run lint && npm run test && npm run build`
   - Security: run `bandit`, `pip-audit`, and secret scanning without disabling security tests or assertions.
