"""Threat Detection Agent: validates schemas, runs trained ML inference, and separates rule vs ML findings."""

from __future__ import annotations

from typing import Any, Dict, List

from ml.predict import get_active_dataset_key, list_available_models
from tools.detection_tools import classify_network_traffic, detect_anomaly
from tools.knowledge_tools import search_security_knowledge


def run_threat_detection_agent(state: Dict[str, Any]) -> Dict[str, Any]:
    events = state.get("events", [])
    flow_records = state.get("flow_records", [])
    log_analysis = state.get("log_analysis", {})

    failed = int(log_analysis.get("failed_logins", 0))
    success = int(log_analysis.get("successful_logins", 0))
    sensitive = int(log_analysis.get("sensitive_access_count", 0))
    malware = int(log_analysis.get("malware_alerts", 0))
    volume = int(log_analysis.get("total_bytes", 0))

    # 1. Rule-based findings (strictly separated from ML predictions)
    rule_based_findings: List[Dict[str, Any]] = []
    kind = None
    if malware > 0:
        kind = "Malware alert"
        rule_based_findings.append({"rule": "malware_alert_trigger", "matched": True, "evidence": f"{malware} malware_alert event(s)"})
    elif failed >= 3 and success > 0:
        kind = "Suspicious authentication"
        rule_based_findings.append({
            "rule": "failed_logins_then_success",
            "matched": True,
            "evidence": f"{failed} login_failed followed by {success} login_success (sensitive_access={sensitive})",
        })
    elif failed >= 5:
        kind = "Repeated login failures"
        rule_based_findings.append({"rule": "repeated_login_failures", "matched": True, "evidence": f"{failed} login_failed events"})
    elif volume > 1_000_000:
        kind = "Unusual network volume"
        rule_based_findings.append({"rule": "high_network_volume_bytes", "matched": True, "evidence": f"{volume} bytes transferred"})

    # 2. Compatible ML model selection & validated inference
    compatible_model = get_active_dataset_key()
    available_models = list_available_models()
    anomaly_res = detect_anomaly(events).model_dump() if events else {"anomaly_detected": False, "confidence": None, "unsupported_schema": True}

    traffic_res = None
    schema_warnings: List[str] = []
    if flow_records:
        # Try compatible model across available trained models
        for cand_key in ([compatible_model] if compatible_model else []) + [m for m in available_models if m != compatible_model]:
            attempt = classify_network_traffic(flow_records, dataset_key=cand_key).model_dump()
            traffic_res = attempt
            if not attempt.get("unsupported_schema"):
                break
        if traffic_res and traffic_res.get("unsupported_schema"):
            schema_warnings.append(traffic_res.get("error") or "Unsupported flow_records schema for trained ML models.")

    ml_predictions: List[Dict[str, Any]] = []
    if traffic_res and not traffic_res.get("unsupported_schema") and traffic_res.get("predictions"):
        ml_predictions = traffic_res["predictions"]
        if kind is None and traffic_res.get("malicious_count", 0) > 0:
            top_pred = next((p for p in ml_predictions if p["is_malicious"]), None)
            if top_pred:
                kind = f"Network intrusion ({top_pred['predicted_label']})"
    elif anomaly_res and not anomaly_res.get("unsupported_schema") and anomaly_res.get("model_dataset"):
        ml_predictions.append(
            {
                "source": "event_telemetry_projection",
                "model_dataset": anomaly_res.get("model_dataset"),
                "model_name": anomaly_res.get("model_name"),
                "model_version": anomaly_res.get("model_version", ""),
                "predicted_label": anomaly_res.get("predicted_traffic_class", ""),
                "confidence": anomaly_res.get("confidence"),
                "anomaly_detected": anomaly_res.get("anomaly_detected", False),
                "anomaly_score": anomaly_res.get("anomaly_score"),
            }
        )

    # 3. Match relevant Sigma detection rules
    sigma_query = kind or "suspicious authentication malware network"
    sigma_hits = search_security_knowledge(
        query=sigma_query,
        collections=["detection_rules"],
        top_k=3,
        similarity_threshold=0.20,
    ).model_dump()

    # Calibrated/actual confidence: use real ML probability when available, or deterministic rule clarity
    ml_conf_vals = [float(p["confidence"]) for p in ml_predictions if p.get("confidence") is not None]
    confidence = max(ml_conf_vals) if ml_conf_vals else (0.85 if rule_based_findings else 0.0)

    trace = list(state.get("trace", []))
    trace.append(
        f"Threat Detection Agent: kind={kind or 'Benign/NoAlert'}, "
        f"rule_matches={len(rule_based_findings)}, "
        f"ml_model={anomaly_res.get('model_name')} ({anomaly_res.get('model_dataset')}), "
        f"anomaly={anomaly_res.get('anomaly_detected')}, anomaly_score={anomaly_res.get('anomaly_score')}, "
        f"confidence={round(confidence, 4)}, sigma_hits={sigma_hits.get('total_hits', 0)}"
        + (f", schema_warnings={schema_warnings}" if schema_warnings else "")
    )

    return {
        "incident_kind": kind,
        "rule_based_findings": rule_based_findings,
        "ml_predictions": ml_predictions,
        "ml_detection": anomaly_res,
        "traffic_classification": traffic_res,
        "schema_warnings": schema_warnings,
        "sigma_rules": sigma_hits.get("results", []),
        "confidence": round(confidence, 4),
        "trace": trace,
    }
