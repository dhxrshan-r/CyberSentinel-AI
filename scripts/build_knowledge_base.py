"""CLI entrypoint for building and incrementally updating the ChromaDB Agentic RAG knowledge base."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rag.vector_store import build_knowledge_base


def main() -> int:
    parser = argparse.ArgumentParser(description="Build CyberSentinel AI ChromaDB knowledge base.")
    parser.add_argument("--collections", nargs="*", help="Optional subset of collections to build.")
    parser.add_argument("--rebuild", action="store_true", help="Drop and rebuild collections instead of incremental upsert.")
    args = parser.parse_args()

    summary = build_knowledge_base(collections=args.collections, incremental=not args.rebuild)
    print("\n=== ChromaDB Knowledge Base Summary ===")
    print(f"Persist Dir: {summary['persist_directory']} | Duration: {summary['duration_seconds']}s")
    print(f"Total Indexed Documents: {summary['total_indexed_documents']}")
    for name, stats in summary["collections"].items():
        print(
            f" - {name}: total={stats['collection_total']}, "
            f"new_or_updated={stats['indexed_new_or_updated']}, "
            f"skipped_duplicates={stats['skipped_duplicates']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
