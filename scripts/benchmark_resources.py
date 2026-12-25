"""Subphase 7.8: Resource usage profiling & dark SIEM performance visualization plots."""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import psutil

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools.detection_tools import classify_network_traffic
from tools.knowledge_tools import search_security_knowledge

OUT_DIR = ROOT / "reports" / "phase7"
PLOTS_DIR = OUT_DIR / "plots"
PLOTS_DIR.mkdir(parents=True, exist_ok=True)


def _sample_proc(label: str, proc: psutil.Process, fn) -> Dict[str, Any]:
    proc.cpu_percent(interval=None)
    rss_before = round(proc.memory_info().rss / (1024 * 1024), 2)
    t0 = time.perf_counter()
    fn()
    dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    rss_after = round(proc.memory_info().rss / (1024 * 1024), 2)
    cpu_pct = round(proc.cpu_percent(interval=None), 2)
    return {
        "stage": label,
        "duration_ms": dt_ms,
        "rss_before_mb": rss_before,
        "rss_after_mb": rss_after,
        "rss_delta_mb": round(rss_after - rss_before, 2),
        "cpu_pct": cpu_pct,
        "threads": proc.num_threads(),
    }


def _generate_plots() -> List[str]:
    plt.rcParams.update({
        "figure.facecolor": "#20232B",
        "axes.facecolor": "#22252E",
        "axes.edgecolor": "#383C45",
        "axes.labelcolor": "#F4F4F5",
        "text.color": "#F4F4F5",
        "xtick.color": "#BFC2CA",
        "ytick.color": "#BFC2CA",
        "grid.color": "#393D45",
    })
    generated: List[str] = []

    load_path = OUT_DIR / "load_test_results.json"
    if load_path.exists():
        ldata = json.loads(load_path.read_text(encoding="utf-8"))
        lvls = ldata.get("levels", [])
        if lvls:
            fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.0), dpi=150)
            xs = [str(l["concurrency"]) for l in lvls]
            ax1.plot(xs, [l["p50_ms"] for l in lvls], marker="o", color="#7BA655", label="P50 (ms)")
            ax1.plot(xs, [l["p95_ms"] for l in lvls], marker="o", color="#ED8C32", label="P95 (ms)")
            ax1.plot(xs, [l["p99_ms"] for l in lvls], marker="o", color="#C95B51", label="P99 (ms)")
            ax1.set_title("API Latency vs Concurrency")
            ax1.set_xlabel("Concurrent Clients")
            ax1.set_ylabel("Latency (ms)")
            ax1.grid(True, alpha=0.5)
            ax1.legend(facecolor="#1B1E26", edgecolor="#383C45")

            ax2.bar(xs, [l["throughput_rps"] for l in lvls], color="#55779B", edgecolor="#383C45")
            ax2.set_title("API Throughput (Requests/sec)")
            ax2.set_xlabel("Concurrent Clients")
            ax2.set_ylabel("Req / sec")
            ax2.grid(True, axis="y", alpha=0.5)

            fig.tight_layout()
            p1 = PLOTS_DIR / "api_load_latency.png"
            fig.savefig(p1)
            plt.close(fig)
            generated.append(str(p1.relative_to(ROOT)))

    mon_path = OUT_DIR / "monitoring_throughput.json"
    if mon_path.exists():
        mdata = json.loads(mon_path.read_text(encoding="utf-8"))
        stages = mdata.get("batch_throughput_stages", [])
        if stages:
            fig, ax = plt.subplots(figsize=(6.8, 3.8), dpi=150)
            xs = [str(s["target_events"]) for s in stages]
            ys = [s["throughput_events_per_sec"] for s in stages]
            ax.bar(xs, ys, color=["#52863B", "#D48B08", "#E47716"][: len(xs)], edgecolor="#383C45")
            ax.set_title("Monitoring Pipeline Event Processing Throughput")
            ax.set_xlabel("Batch Event Count")
            ax.set_ylabel("Events / sec")
            ax.grid(True, axis="y", alpha=0.5)
            fig.tight_layout()
            p2 = PLOTS_DIR / "monitoring_throughput.png"
            fig.savefig(p2)
            plt.close(fig)
            generated.append(str(p2.relative_to(ROOT)))

    return generated


def main() -> None:
    proc = psutil.Process(os.getpid())
    samples: List[Dict[str, Any]] = []

    sample_flows = [
        {"dst_port": 22, "protocol": "6", "flow_duration": 150000, "tot_fwd_pkts": 22, "tot_bwd_pkts": 18}
        for _ in range(100)
    ]
    samples.append(_sample_proc("ml_batch_100_flows", proc, lambda: classify_network_traffic(flow_records=sample_flows)))
    samples.append(_sample_proc("rag_warm_10_queries", proc, lambda: [search_security_knowledge(query="CVE-2021-44228", top_k=3) for _ in range(10)]))

    plots = _generate_plots()
    sys_mem = psutil.virtual_memory()
    out = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "system_total_ram_gb": round(sys_mem.total / (1024 ** 3), 2),
        "system_available_ram_gb": round(sys_mem.available / (1024 ** 3), 2),
        "cpu_count_logical": psutil.cpu_count(logical=True),
        "resource_samples": samples,
        "plots_generated": plots,
    }
    (OUT_DIR / "resource_usage.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
