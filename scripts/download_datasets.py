"""CLI entrypoint for downloading cybersecurity datasets and threat intelligence."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.dataset_tools import run_acquisition


def main() -> int:
    parser = argparse.ArgumentParser(description="Download CyberSentinel AI datasets and threat intelligence.")
    parser.add_argument("--profile", choices=["sample", "full"], default="sample", help="Dataset acquisition profile.")
    parser.add_argument("--datasets", nargs="*", help="Optional subset of dataset/knowledge keys to download.")
    parser.add_argument("--knowledge-only", action="store_true", help="Acquire only threat intelligence knowledge sources.")
    parser.add_argument("--yes", action="store_true", help="Confirm large downloads without interactive prompt.")
    args = parser.parse_args()

    manifest = run_acquisition(
        profile=args.profile,
        datasets=args.datasets,
        knowledge_only=args.knowledge_only,
        confirm_large=args.yes,
        progress_cb=lambda msg: print(f"[ACQUIRE] {msg}"),
    )

    print("\n=== Dataset Acquisition Summary ===")
    for section in ("datasets", "knowledge_sources"):
        print(f"\n[{section}]")
        for key, item in manifest.get(section, {}).items():
            size_mb = item.get("total_size_bytes", 0) / (1024 * 1024)
            print(
                f" - {item.get('name', key)} ({key}): status={item.get('status')}, "
                f"records={item.get('record_count', 0)}, size={size_mb:.2f} MB, "
                f"version={item.get('version')}"
            )
            if item.get("error"):
                print(f"   blocker/error: {item['error']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
