"""Input validation, path confinement, secret redaction, HTML sanitization, and SSRF protection."""

from __future__ import annotations

import html
import ipaddress
import os
import re
import socket
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import urlparse

MAX_CSV_UPLOAD_BYTES = int(os.getenv("MAX_CSV_UPLOAD_BYTES", str(2 * 1024 * 1024)))
MAX_JSON_PAYLOAD_BYTES = int(os.getenv("MAX_JSON_PAYLOAD_BYTES", str(1 * 1024 * 1024)))
MAX_CSV_ROWS = int(os.getenv("MAX_CSV_ROWS", "10000"))
MAX_BATCH_RECORDS = int(os.getenv("MAX_BATCH_RECORDS", "500"))

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

_SECRET_PATTERNS = [
    (re.compile(r"AIza[0-9A-Za-z_\-]{20,}"), "[REDACTED_GEMINI_KEY]"),
    (re.compile(r"(?i)(gemini_api_key\s*[=:]\s*)([^\s,;\"']+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)([A-Za-z0-9._\-~+/=]+)"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)(bearer\s+)([A-Za-z0-9._\-~+/=]{16,})"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)(cs_session=)([A-Za-z0-9._\-~+/=]+)"), r"\1[REDACTED_COOKIE]"),
    (re.compile(r"(?i)(password[\"']?\s*[:=]\s*[\"']?)([^\"'\s,}]+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(x-api-key[\"']?\s*[:=]\s*[\"']?)([^\"'\s,}]+)"), r"\1[REDACTED]"),
]

_DEFAULT_ALLOWED_DOMAINS = {
    "raw.githubusercontent.com",
    "github.com",
    "objects.githubusercontent.com",
    "services.nvd.nist.gov",
    "nvd.nist.gov",
    "www.cisa.gov",
    "cisa.gov",
    "attack.mitre.org",
    "owasp.org",
    "www.nist.gov",
    "nvlpubs.nist.gov",
    "205.174.165.80",
    "www.unb.ca",
    "unb.ca",
    "isc.cs.unb.ca",
    "api.github.com",
    "release-assets.githubusercontent.com",
    "data.nist.gov",
    "zenodo.org",
    "research.unsw.edu.au",
    "registry.opendata.aws",
    "cse-cic-ids2018.s3.amazonaws.com",
}


def redact_secrets(text: Optional[str]) -> str:
    """Mask API keys, bearer tokens, passwords, and session tokens in logs and error strings."""
    if not text:
        return ""
    out = str(text)
    for pattern, replacement in _SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def sanitize_html_text(text: Optional[str]) -> str:
    """Escape HTML special characters before rendering untrusted strings in HTML templates."""
    return html.escape(str(text or ""), quote=True)


def validate_identifier(value: str, field_name: str = "identifier") -> str:
    """Ensure path/resource IDs contain only safe characters and bounded length."""
    cleaned = str(value or "").strip()
    if not cleaned or not _IDENTIFIER_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(f"Invalid {field_name}")
    return cleaned


def validate_csv_upload(raw_csv: str) -> str:
    """Reject empty, null-byte, oversized, or excessive-line CSV payloads."""
    if raw_csv is None:
        raise ValueError("CSV payload missing")
    raw_bytes = raw_csv.encode("utf-8", errors="replace")
    if not raw_bytes.strip():
        raise ValueError("CSV payload is empty")
    if b"\x00" in raw_bytes:
        raise ValueError("CSV payload contains disallowed null bytes")
    if len(raw_bytes) > MAX_CSV_UPLOAD_BYTES:
        raise ValueError(f"CSV payload exceeds maximum allowed size of {MAX_CSV_UPLOAD_BYTES} bytes")
    line_count = raw_csv.count("\n") + 1
    if line_count > MAX_CSV_ROWS + 1:
        raise ValueError(f"CSV row count exceeds maximum allowed limit of {MAX_CSV_ROWS} rows")
    return raw_csv


def safe_resolve_within(
    base_dir: Path,
    user_filename: str,
    allowed_exts: Optional[Iterable[str]] = None,
) -> Path:
    """Confine filename resolution strictly inside base_dir, rejecting traversal and symlinks outside root."""
    raw = str(user_filename or "").strip()
    if not raw or "/" in raw or "\\" in raw or ".." in raw or "\x00" in raw:
        raise ValueError("Invalid filename: path separators and traversal tokens are disallowed")
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / raw).resolve()
    if candidate.parent != base_resolved:
        raise ValueError("Path escapes allowed directory")
    if allowed_exts is not None:
        allowed = {ext.lower() for ext in allowed_exts}
        if candidate.suffix.lower() not in allowed:
            raise ValueError(f"Unsupported file extension '{candidate.suffix}'")
    return candidate


def _is_disallowed_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_outbound_url(
    url: str,
    allowed_domains: Optional[Iterable[str]] = None,
    allow_http: bool = False,
) -> str:
    """Validate external download URLs against scheme, private-IP SSRF, and optional domain allowlist."""
    parsed = urlparse(str(url or "").strip())
    allowed_schemes = {"https", "http"} if allow_http else {"https"}
    if parsed.scheme.lower() not in allowed_schemes:
        raise ValueError(f"Disallowed URL scheme '{parsed.scheme}'")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("URL missing hostname")
    if host in {"localhost", "127.0.0.1", "::1", "169.254.169.254", "metadata.google.internal"}:
        raise ValueError(f"Disallowed internal host '{host}'")

    # Reject direct private IP literals (except explicit dataset URL IP when allowlisted).
    domains = {d.lower() for d in (allowed_domains or _DEFAULT_ALLOWED_DOMAINS)}
    if host not in domains and not any(host.endswith("." + d) for d in domains):
        raise ValueError(f"Host '{host}' is not in the authorized dataset/intelligence domain allowlist")

    try:
        ipaddress.ip_address(host)
        if _is_disallowed_ip(host):
            raise ValueError(f"Disallowed private/reserved IP target '{host}'")
    except ValueError as exc:
        if "Disallowed" in str(exc):
            raise
        # Hostname: resolve DNS only when checking non-literal host; if DNS offline, domain allowlist already passed.
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                addr = info[4][0]
                if _is_disallowed_ip(addr):
                    raise ValueError(f"Resolved IP '{addr}' for host '{host}' is private/reserved")
        except socket.gaierror:
            pass
    return url
