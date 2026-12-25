"""Multi-format security event normalizer (CSV, JSON, JSONL, plain-text/Apache/SSH logs, flow CSV)."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from monitoring.event_schema import SecurityEvent, redact_sensitive_text, utc_now_iso

_SSH_FAIL_RE = re.compile(r"Failed\s+(?:password|publickey)\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
_SSH_OK_RE = re.compile(r"Accepted\s+(?:password|publickey)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_APACHE_RE = re.compile(r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?P<req>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)')


def _safe_ip(val: Any) -> Optional[str]:
    if not val:
        return None
    s = str(val).strip()
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def _parse_any_ts(raw: Any, *, strict: bool = False) -> str:
    if not raw:
        return utc_now_iso()
    s = str(raw).strip()
    for candidate in (s, s.replace("Z", "+00:00")):
        try:
            dt = datetime.fromisoformat(candidate)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat()
        except ValueError:
            pass
    for fmt in ("%d/%m/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%b %d %H:%M:%S"):
        try:
            dt = datetime.strptime(s, fmt)
            if dt.year == 1900:
                dt = dt.replace(year=datetime.now(timezone.utc).year)
            return dt.replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            continue
    if strict:
        raise ValueError(f"Unparseable timestamp: {s}")
    return utc_now_iso()


def _normalize_dict_record(
    rec: Dict[str, Any],
    *,
    source_type: str,
    source_name: str,
    raw_ref: Optional[str] = None,
    is_demo: bool = False,
    mode_label: str = "LIVE",
) -> SecurityEvent:
    lower_map = {str(k).strip().lower().replace(" ", "_"): v for k, v in rec.items()}

    # Network-flow schema detection (CICIDS2018 / flow CSV)
    flow_keys = {"dst_port", "flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "protocol"}
    is_flow = len(flow_keys.intersection(lower_map.keys())) >= 3 or source_type == "offline_flow_csv"
    if is_flow:
        numeric_flow = {}
        for k, v in lower_map.items():
            if k in {"label", "original_label", "normalized_label", "timestamp", "timestamp_iso", "source_file", "source_dataset"}:
                continue
            try:
                numeric_flow[k] = float(v) if "." in str(v) else int(v)
            except (TypeError, ValueError):
                if k == "protocol":
                    numeric_flow[k] = str(v)
        numeric_flow["feature_domain"] = "network_flow"
        ts = _parse_any_ts(lower_map.get("timestamp_iso") or lower_map.get("timestamp"))
        orig_lbl = str(lower_map.get("original_label") or lower_map.get("label") or "").strip()
        return SecurityEvent(
            source_type=source_type,  # type: ignore[arg-type]
            source_name=source_name,
            source_record_id=str(lower_map.get("source_record_id") or "") or None,
            event_timestamp=ts,
            event_category="network_flow",
            event_type="network_flow_observed",
            severity="Info",
            host_identifier=str(lower_map.get("host_identifier") or lower_map.get("host") or "") or None,
            source_ip=_safe_ip(lower_map.get("src_ip") or lower_map.get("source_ip")),
            destination_ip=_safe_ip(lower_map.get("dst_ip") or lower_map.get("destination_ip")),
            username=None,
            event_message=redact_sensitive_text(f"Network flow dst_port={lower_map.get('dst_port')} proto={lower_map.get('protocol')} dur={lower_map.get('flow_duration')}"),
            normalized_features=numeric_flow,
            raw_event_reference=raw_ref,
            data_provenance={"mode": mode_label, "original_label": orig_lbl, "source_file": lower_map.get("source_file", source_name)},
            is_demo=is_demo,
        )

    # Structured system/auth log dict (app.csv / JSON / LogHub normalized)
    raw_event = str(lower_map.get("event") or lower_map.get("event_type") or "").strip()
    msg = str(lower_map.get("event_message") or lower_map.get("message") or lower_map.get("content") or raw_event).strip()
    if not raw_event and not msg:
        raise ValueError("Missing event_type or event_message in structured record.")

    ts_raw = lower_map.get("event_timestamp") or lower_map.get("timestamp") or lower_map.get("ts")
    ts = _parse_any_ts(ts_raw, strict=bool(ts_raw))
    raw_src_ip = lower_map.get("source_ip") or lower_map.get("ip")
    src_ip = _safe_ip(raw_src_ip)
    if raw_src_ip and src_ip is None:
        raise ValueError(f"Invalid source IP address: {raw_src_ip}")
    dst_ip = _safe_ip(lower_map.get("destination_ip") or lower_map.get("dst_ip"))
    user = str(lower_map.get("username") or lower_map.get("account") or lower_map.get("user") or "").strip() or None
    if user and len(user) > 120:
        raise ValueError("Username exceeds maximum allowed length")

    bytes_val = lower_map.get("bytes", 0)
    try:
        bytes_int = max(0, int(bytes_val or 0))
    except (TypeError, ValueError):
        bytes_int = 0

    ev_type = raw_event or "system_log_event"
    ev_cat = "system_log"
    sev = str(lower_map.get("severity") or "Low").title()
    if sev not in {"Info", "Low", "Medium", "High", "Critical"}:
        sev = "Low"
    if ev_type in {"login_failed", "login_success"} or "fail" in msg.lower():
        ev_cat = "authentication"
        if ev_type == "login_failed":
            sev = "Medium"
    elif ev_type == "malware_alert" or "malware" in msg.lower():
        ev_cat = "malware"
        sev = "Critical"
    elif ev_type == "sensitive_access":
        ev_cat = "authentication"
        sev = "High"
    elif ev_type == "network" or bytes_int >= 1_000_000:
        ev_cat = "network_flow" if bytes_int else "system_log"

    return SecurityEvent(
        source_type=source_type,  # type: ignore[arg-type]
        source_name=source_name,
        source_record_id=str(lower_map.get("source_record_id") or lower_map.get("id") or "") or None,
        event_timestamp=ts,
        event_category=ev_cat,  # type: ignore[arg-type]
        event_type=ev_type[:128],
        severity=sev,  # type: ignore[arg-type]
        host_identifier=str(lower_map.get("host_identifier") or lower_map.get("host") or "") or None,
        source_ip=src_ip,
        destination_ip=dst_ip,
        username=user,
        event_message=redact_sensitive_text(msg or f"{ev_type} user={user or 'unknown'} bytes={bytes_int}"),
        normalized_features={
            "feature_domain": "system_log",
            "bytes": bytes_int,
            "legacy_event": ev_type,
        },
        raw_event_reference=raw_ref,
        data_provenance={"mode": mode_label, "dataset": lower_map.get("source_dataset", source_name)},
        is_demo=is_demo,
    )


def normalize_log_line(
    line: str,
    *,
    source_type: str = "local_log_file",
    source_name: str = "local_log",
    raw_ref: Optional[str] = None,
    is_demo: bool = False,
    mode_label: str = "LIVE",
) -> SecurityEvent:
    """Normalize a single plain-text, Apache, OpenSSH, or JSON line into a validated SecurityEvent."""
    raw = (line or "").strip()
    if not raw:
        raise ValueError("Empty log line")

    if raw.startswith("{") and raw.endswith("}"):
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            raise ValueError("JSON log line must be an object")
        return _normalize_dict_record(obj, source_type=source_type, source_name=source_name, raw_ref=raw_ref, is_demo=is_demo, mode_label=mode_label)

    # Check Apache Common/Combined Log format
    m_ap = _APACHE_RE.match(raw)
    if m_ap:
        status = int(m_ap.group("status"))
        b_raw = m_ap.group("bytes")
        b_val = int(b_raw) if b_raw.isdigit() else 0
        sev = "High" if status >= 500 else ("Medium" if status in {401, 403, 404} else "Info")
        ev_type = "http_auth_failure" if status in {401, 403} else ("http_server_error" if status >= 500 else "http_access")
        return SecurityEvent(
            source_type=source_type,  # type: ignore[arg-type]
            source_name=source_name,
            event_timestamp=utc_now_iso(),
            event_category="application",
            event_type=ev_type,
            severity=sev,  # type: ignore[arg-type]
            source_ip=_safe_ip(m_ap.group("ip")),
            event_message=redact_sensitive_text(raw),
            normalized_features={"feature_domain": "system_log", "http_status": status, "bytes": b_val},
            raw_event_reference=raw_ref,
            data_provenance={"mode": mode_label, "log_format": "apache", "has_explicit_timestamp": False},
            is_demo=is_demo,
        )

    # Check OpenSSH failure/success patterns
    m_fail = _SSH_FAIL_RE.search(raw)
    if m_fail:
        return SecurityEvent(
            source_type=source_type,  # type: ignore[arg-type]
            source_name=source_name,
            event_timestamp=utc_now_iso(),
            event_category="authentication",
            event_type="login_failed",
            severity="Medium",
            source_ip=_safe_ip(m_fail.group("ip")),
            username=m_fail.group("user")[:120],
            event_message=redact_sensitive_text(raw),
            normalized_features={"feature_domain": "system_log", "bytes": 0, "legacy_event": "login_failed"},
            raw_event_reference=raw_ref,
            data_provenance={"mode": mode_label, "log_format": "openssh", "has_explicit_timestamp": False},
            is_demo=is_demo,
        )

    m_ok = _SSH_OK_RE.search(raw)
    if m_ok:
        return SecurityEvent(
            source_type=source_type,  # type: ignore[arg-type]
            source_name=source_name,
            event_timestamp=utc_now_iso(),
            event_category="authentication",
            event_type="login_success",
            severity="Info",
            source_ip=_safe_ip(m_ok.group("ip")),
            username=m_ok.group("user")[:120],
            event_message=redact_sensitive_text(raw),
            normalized_features={"feature_domain": "system_log", "bytes": 0, "legacy_event": "login_success"},
            raw_event_reference=raw_ref,
            data_provenance={"mode": mode_label, "log_format": "openssh", "has_explicit_timestamp": False},
            is_demo=is_demo,
        )

    ip_m = _IP_RE.search(raw)
    low = raw.lower()
    if any(k in low for k in ["malware", "ransomware", "trojan", "backdoor"]):
        ev_cat, ev_type, sev = "malware", "malware_alert", "Critical"
    elif any(k in low for k in ["failed password", "authentication failure", "invalid user", "denied"]):
        ev_cat, ev_type, sev = "authentication", "login_failed", "Medium"
    elif any(k in low for k in ["sudo", "/etc/shadow", "privileged", "sensitive"]):
        ev_cat, ev_type, sev = "authentication", "sensitive_access", "High"
    else:
        ev_cat, ev_type, sev = "system_log", "system_log_line", "Info"

    return SecurityEvent(
        source_type=source_type,  # type: ignore[arg-type]
        source_name=source_name,
        event_timestamp=utc_now_iso(),
        event_category=ev_cat,  # type: ignore[arg-type]
        event_type=ev_type,
        severity=sev,  # type: ignore[arg-type]
        source_ip=_safe_ip(ip_m.group(1)) if ip_m else None,
        event_message=redact_sensitive_text(raw),
        normalized_features={"feature_domain": "system_log", "bytes": 0, "legacy_event": ev_type},
        raw_event_reference=raw_ref,
        data_provenance={"mode": mode_label, "log_format": "plain_text", "has_explicit_timestamp": False},
        is_demo=is_demo,
    )


def normalize_payload(
    *,
    raw_text: Optional[str] = None,
    records: Optional[List[Dict[str, Any]]] = None,
    payload_format: str = "auto",
    source_type: str = "api_submission",
    source_name: str = "api",
    is_demo: bool = False,
    mode_label: str = "LIVE",
    max_items: int = 5000,
) -> Dict[str, Any]:
    """Normalize CSV, JSON, JSONL, plain-text logs, or structured record lists into SecurityEvent objects."""
    events: List[SecurityEvent] = []
    errors: List[str] = []

    if records is not None:
        if len(records) > max_items:
            raise ValueError(f"Batch size exceeds maximum allowed limit ({max_items})")
        for idx, rec in enumerate(records):
            try:
                events.append(_normalize_dict_record(rec, source_type=source_type, source_name=source_name, raw_ref=f"record[{idx}]", is_demo=is_demo, mode_label=mode_label))
            except Exception as exc:
                errors.append(f"record[{idx}]: {exc}")
        return {"events": events, "errors": errors}

    text = (raw_text or "").strip()
    if not text:
        raise ValueError("Empty input payload")

    fmt = payload_format.lower()
    if fmt == "auto":
        if text.startswith("[") or text.startswith("{"):
            fmt = "json"
        elif "," in text.splitlines()[0] and any(h in text.splitlines()[0].lower() for h in ("timestamp", "dst_port", "event", "ip")):
            fmt = "csv"
        else:
            fmt = "text"

    if fmt == "json":
        try:
            parsed = json.loads(text)
            items = parsed if isinstance(parsed, list) else [parsed]
            if len(items) > max_items:
                raise ValueError(f"Batch size exceeds maximum allowed limit ({max_items})")
            for idx, obj in enumerate(items):
                if not isinstance(obj, dict):
                    errors.append(f"json[{idx}]: expected object")
                    continue
                try:
                    events.append(_normalize_dict_record(obj, source_type=source_type, source_name=source_name, raw_ref=f"json[{idx}]", is_demo=is_demo, mode_label=mode_label))
                except Exception as exc:
                    errors.append(f"json[{idx}]: {exc}")
            return {"events": events, "errors": errors}
        except json.JSONDecodeError:
            fmt = "jsonl"

    if fmt == "csv":
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            raise ValueError("CSV input has no headers")
        for idx, row in enumerate(reader):
            if idx >= max_items:
                raise ValueError(f"CSV rows exceed maximum allowed limit ({max_items})")
            try:
                events.append(_normalize_dict_record(row, source_type=source_type, source_name=source_name, raw_ref=f"csv_line[{idx + 2}]", is_demo=is_demo, mode_label=mode_label))
            except Exception as exc:
                errors.append(f"csv_line[{idx + 2}]: {exc}")
        if not events and errors:
            raise ValueError(errors[0])
        if not events:
            raise ValueError("CSV input requires a header row and at least one valid data row")
        return {"events": events, "errors": errors}

    # jsonl or plain text lines
    lines = text.splitlines()
    if len(lines) > max_items:
        raise ValueError(f"Line count exceeds maximum allowed limit ({max_items})")
    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            events.append(normalize_log_line(line, source_type=source_type, source_name=source_name, raw_ref=f"line[{idx}]", is_demo=is_demo, mode_label=mode_label))
        except Exception as exc:
            errors.append(f"line[{idx}]: {exc}")
    return {"events": events, "errors": errors}
