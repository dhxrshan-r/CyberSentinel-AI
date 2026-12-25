"""CLI entrypoint for automated dataset preprocessing."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ml.preprocessing import run_preprocessing


def main() -> int:
    parser = argparse.ArgumentParser(description="Preprocess CyberSentinel AI network and log datasets.")
    parser.add_argument("--profile", choices=["sample", "full"], default="sample")
    args = parser.parse_args()

    summary = run_preprocessing(profile=args.profile)
    print("\n=== Preprocessing Summary ===")
    print(f"Profile: {summary['profile']} | Duration: {summary['total_duration_seconds']}s")
    print(
        f"Total records: original={summary['total_original_records']}, "
        f"processed={summary['total_processed_records']}, removed={summary['total_removed_records']}"
    )
    for key, item in summary["datasets"].items():
        size_mb = item.get("dataset_size_bytes", 0) / (1024 * 1024)
        print(
            f" - {key}: status={item['status']}, orig={item['original_records']}, "
            f"proc={item['processed_records']}, features={item['feature_count']}, size={size_mb:.2f} MB"
        )
        if item.get("class_distribution"):
            print(f"   classes: {item['class_distribution']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
