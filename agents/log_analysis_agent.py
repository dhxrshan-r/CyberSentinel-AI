"""Log Analysis Agent: parses events, identifies patterns, and cross-references LogHub baselines."""

from __future__ import annotations

from typing import Any, Dict

from tools.detection_tools import analyze_system_logs
from tools.knowledge_tools import search_historical_incidents


def run_log_analysis_agent(state: Dict[str, Any]) -> Dict[str, Any]:
    events = state.get("events", [])
    raw_logs = state.get("raw_log_lines", [])

    log_out = analyze_system_logs(events=events, raw_log_lines=raw_logs)
    hist_query = " ".join(log_out.patterns) if log_out.patterns else "authentication login network event"
    hist_out = search_historical_incidents(query=hist_query, top_k=3)

    trace = list(state.get("trace", []))
    trace.append(
        f"Log Analysis Agent: analyzed {log_out.event_count} events "
        f"(failed_logins={log_out.failed_logins}, malware={log_out.malware_alerts}, bytes={log_out.total_bytes}); "
        f"matched {len(log_out.loghub_references)} LogHub baseline templates and {len(hist_out.results)} historical records."
    )

    return {
        "log_analysis": log_out.model_dump(),
        "historical_matches": [r.model_dump() for r in hist_out.results],
        "trace": trace,
    }
