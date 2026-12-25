"""CLI entrypoint for incremental synchronization of threat intelligence knowledge sources."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.dataset_tools import run_acquisition


def main() -> int:
    parser = argparse.ArgumentParser(description="Incrementally sync threat intelligence knowledge sources.")
    parser.add_argument("--profile", choices=["sample", "full"], default="sample")
    parser.add_argument("--sources", nargs="*", help="Optional subset of knowledge sources (e.g. nvd_cve cisa_kev mitre_attack).")
    parser.add_argument("--reindex", action="store_true", help="Also incrementally index updated sources into ChromaDB.")
    args = parser.parse_args()

    manifest = run_acquisition(
        profile=args.profile,
        datasets=args.sources,
        knowledge_only=True,
        confirm_large=True,
        progress_cb=lambda msg: print(f"[SYNC] {msg}"),
    )
    print("\n=== Threat Intelligence Sync Summary ===")
    for key, item in manifest.get("knowledge_sources", {}).items():
        print(f" - {key}: status={item.get('status')}, records={item.get('record_count', 0)}, last_synced={item.get('last_synced')}")

    if args.reindex:
        from rag.vector_store import build_knowledge_base
        stats = build_knowledge_base(incremental=True)
        print("Reindex summary:", stats)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
