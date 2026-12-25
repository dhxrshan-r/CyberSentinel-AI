"""Unified environment profile management, secret-file loading, and startup configuration validation."""

from __future__ import annotations

import os
import platform
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
VALID_ENVS = {"development", "test", "demonstration", "production"}


def inject_env_secrets_from_files() -> None:
    """Populate environment variables from *_FILE secret mounts (e.g., Docker/VM secrets) if unset."""
    for env_name in ("GEMINI_API_KEY", "NVD_API_KEY", "LANGCHAIN_API_KEY"):
        if os.getenv(env_name, "").strip():
            continue
        file_var = os.getenv(f"{env_name}_FILE", "").strip()
        if not file_var:
            continue
        path = Path(file_var)
        if path.is_file():
            try:
                val = path.read_text(encoding="utf-8").strip()
                if val:
                    os.environ[env_name] = val
            except OSError:
                pass


def get_app_env() -> str:
    raw = os.getenv("APP_ENV", "development").strip().lower()
    return raw if raw in VALID_ENVS else "development"


def is_truthy(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def get_trusted_hosts() -> List[str]:
    raw = os.getenv("TRUSTED_HOSTS", "").strip()
    if raw:
        hosts = [h.strip() for h in raw.split(",") if h.strip()]
        if hosts:
            return hosts
    # Default safe local + test + internal Compose service hostnames
    return ["127.0.0.1", "localhost", "testserver", "backend", "[::1]", "127.0.0.1:8012", "127.0.0.1:8000", "localhost:8080"]


def get_cookie_secure(request_scheme: str = "http") -> bool:
    explicit = os.getenv("COOKIE_SECURE", "").strip().lower()
    if explicit in {"1", "true", "yes", "on"}:
        return True
    if explicit in {"0", "false", "no", "off"}:
        return False
    public_url = os.getenv("PUBLIC_BASE_URL", "").strip().lower()
    if public_url.startswith("https://") or str(request_scheme).lower() == "https":
        return True
    return False


def get_storage_paths() -> Dict[str, Path]:
    return {
        "database_path": Path(os.getenv("DATABASE_PATH") or os.getenv("CYBER_DB") or str(ROOT / "sentinel.db")),
        "chroma_persist_directory": Path(os.getenv("CHROMA_PERSIST_DIRECTORY") or str(ROOT / "vector_db" / "chromadb")),
        "models_directory": Path(os.getenv("MODELS_DIRECTORY") or str(ROOT / "models")),
        "model_registry_path": Path(os.getenv("MODEL_REGISTRY_PATH") or str(ROOT / "models" / "registry" / "registry_manifest.json")),
        "reports_directory": Path(os.getenv("REPORTS_DIRECTORY") or str(ROOT / "reports")),
        "backups_directory": Path(os.getenv("BACKUPS_DIRECTORY") or str(ROOT / "backups")),
    }


def is_running_in_container() -> bool:
    return Path("/.dockerenv").exists() or is_truthy("CYBERSENTINEL_CONTAINER", "false")


def validate_runtime_config() -> Dict[str, Any]:
    """Validate configuration safety invariants at startup without exposing secret values."""
    inject_env_secrets_from_files()
    env_name = get_app_env()
    warnings: List[str] = []
    errors: List[str] = []

    if is_truthy("ENABLE_REAL_RESPONSES", "false"):
        errors.append("ENABLE_REAL_RESPONSES=true is forbidden: CyberSentinel AI is strictly simulation-only (executed=False).")

    raw_cors = os.getenv("CORS_ALLOWED_ORIGINS", "").strip()
    if raw_cors == "*":
        if env_name == "production":
            errors.append("Wildcard CORS_ALLOWED_ORIGINS='*' is forbidden in production.")
        else:
            warnings.append("Wildcard CORS ignored in favor of explicit local allowlist.")

    if env_name == "production":
        if is_truthy("APP_DEBUG", "false"):
            warnings.append("APP_DEBUG=true is discouraged in production; set APP_DEBUG=false.")
        if not is_truthy("CYBERSENTINEL_AUTH_STRICT", "false"):
            warnings.append("CYBERSENTINEL_AUTH_STRICT should be true in production deployments.")

    paths = get_storage_paths()
    writable_checks: Dict[str, bool] = {}
    for k, p in paths.items():
        parent = p if k.endswith("_directory") else p.parent
        try:
            parent.mkdir(parents=True, exist_ok=True)
            writable_checks[k] = os.access(parent, os.W_OK)
        except OSError:
            writable_checks[k] = False

    if errors:
        raise RuntimeError("; ".join(errors))

    return {
        "valid": True,
        "app_env": env_name,
        "app_host": os.getenv("APP_HOST", "127.0.0.1"),
        "app_port": int(os.getenv("APP_PORT", "8012")),
        "app_debug": is_truthy("APP_DEBUG", "false"),
        "log_level": os.getenv("LOG_LEVEL", "INFO").upper(),
        "simulation_only_enforced": True,
        "enable_real_responses": False,
        "enable_simulated_responses": is_truthy("ENABLE_SIMULATED_RESPONSES", "true"),
        "enable_deterministic_fallback": is_truthy("ENABLE_DETERMINISTIC_FALLBACK", "true"),
        "security_rate_limit_enabled": is_truthy("SECURITY_RATE_LIMIT_ENABLED", "true"),
        "auth_strict": is_truthy("CYBERSENTINEL_AUTH_STRICT", "false"),
        "csrf_strict": is_truthy("CYBERSENTINEL_CSRF_STRICT", "false"),
        "cookie_secure": get_cookie_secure(),
        "trusted_hosts": get_trusted_hosts(),
        "writable_checks": writable_checks,
        "warnings": warnings,
    }


def get_deployment_summary() -> Dict[str, Any]:
    cfg = validate_runtime_config()
    sys_name = platform.system()
    containerized = is_running_in_container()
    paths = get_storage_paths()
    return {
        "release_version": "1.0.0-rc.1",
        "app_env": cfg["app_env"],
        "platform": sys_name,
        "containerized": containerized,
        "collector_capabilities": {
            "windows_event_log": sys_name == "Windows" and not containerized,
            "file_log_collector": True,
            "controlled_dataset_replay": True,
            "api_json_csv_ingestion": True,
        },
        "security_posture": {
            "simulation_only_enforced": True,
            "executed_flag_invariant": False,
            "auth_strict": cfg["auth_strict"],
            "csrf_strict": cfg["csrf_strict"],
            "cookie_secure": cfg["cookie_secure"],
            "rate_limit_enabled": cfg["security_rate_limit_enabled"],
            "trusted_hosts": cfg["trusted_hosts"],
        },
        "storage_locations": {k: p.name if not k.endswith("_directory") else str(p.name) for k, p in paths.items()},
        "warnings": cfg["warnings"],
    }
