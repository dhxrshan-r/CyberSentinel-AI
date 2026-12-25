"""Task 5: Unified SecurityEvent Pydantic schema with redaction, provenance, and flow/log distinction."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Literal, Optional

from pydantic import BaseModel, Field, field_validator

from tools.knowledge_tools import sanitize_untrusted_text

_SECRET_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._\-+/=]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|api_key|apikey|token)\s*[:=]\s*['\"]?[^\s,;'\"]+['\"]?"), r"\1=[REDACTED]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:sk|ghp|xoxb)-[A-Za-z0-9_\-]{12,}\b"), "[REDACTED_TOKEN]"),
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def redact_sensitive_text(text: str) -> str:
    """Scrub prompt injections and redact credentials/tokens before storage or LLM use."""
    cleaned = sanitize_untrusted_text(str(text or ""))
    for pat, repl in _SECRET_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned[:2000]


def compute_event_hash(
    source_type: str,
    source_name: str,
    event_timestamp: str,
    host_identifier: Optional[str],
    event_type: str,
    source_record_id: Optional[str],
    event_message: str,
    normalized_features: Dict[str, Any],
) -> str:
    canonical = json.dumps(
        [
            source_type,
            source_name,
            event_timestamp,
            host_identifier or "",
            event_type,
            source_record_id or "",
            event_message[:300],
            normalized_features,
        ],
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()


class SecurityEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: f"evt_{uuid.uuid4().hex[:14]}")
    source_type: Literal[
        "uploaded_csv",
        "uploaded_json",
        "local_log_file",
        "windows_event_log",
        "api_submission",
        "loghub_dataset",
        "offline_flow_csv",
        "dataset_replay",
    ]
    source_name: str = Field(..., min_length=1, max_length=256)
    source_record_id: Optional[str] = Field(default=None, max_length=256)
    event_timestamp: str = Field(..., min_length=4, max_length=64)
    ingestion_timestamp: str = Field(default_factory=utc_now_iso)
    event_category: Literal[
        "authentication",
        "network_flow",
        "system_log",
        "malware",
        "application",
        "windows_event",
        "unknown",
    ] = "unknown"
    event_type: str = Field(..., min_length=1, max_length=128)
    severity: Literal["Info", "Low", "Medium", "High", "Critical"] = "Low"
    host_identifier: Optional[str] = Field(default=None, max_length=256)
    source_ip: Optional[str] = Field(default=None, max_length=64)
    destination_ip: Optional[str] = Field(default=None, max_length=64)
    username: Optional[str] = Field(default=None, max_length=128)
    event_message: str = Field(default="", max_length=2000)
    normalized_features: Dict[str, Any] = Field(default_factory=dict)
    raw_event_reference: Optional[str] = Field(default=None, max_length=512)
    processing_status: Literal[
        "queued",
        "processing",
        "succeeded",
        "failed",
        "retryable",
        "dead_letter",
    ] = "queued"
    content_hash: str = ""
    data_provenance: Dict[str, Any] = Field(default_factory=dict)
    is_demo: bool = False

    @field_validator("event_message", mode="before")
    @classmethod
    def _sanitize_msg(cls, v: Any) -> str:
        return redact_sensitive_text(str(v or ""))

    @field_validator("event_timestamp")
    @classmethod
    def _validate_ts(cls, v: str) -> str:
        s = str(v).strip()
        # Validate ISO timestamp parseability where possible without inventing timezone if malformed
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()

    def model_post_init(self, __context: Any) -> None:
        if not self.content_hash:
            ts_for_hash = "" if self.data_provenance.get("has_explicit_timestamp") is False else self.event_timestamp
            self.content_hash = compute_event_hash(
                source_type=self.source_type,
                source_name=self.source_name,
                event_timestamp=ts_for_hash,
                host_identifier=self.host_identifier,
                event_type=self.event_type,
                source_record_id=self.source_record_id,
                event_message=self.event_message,
                normalized_features=self.normalized_features,
            )
