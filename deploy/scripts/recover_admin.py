"""Interactive local/container Administrator password recovery CLI (never accepts plaintext passwords via argv)."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from security.auth import recover_admin_account


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Interactively recover or provision a CyberSentinel AI Administrator password."
    )
    parser.add_argument(
        "--username",
        default="admin",
        help="Administrator username to recover or create (default: admin).",
    )
    parser.add_argument(
        "--no-create",
        action="store_true",
        help="Only reset an existing Administrator account; fail if username does not exist.",
    )
    args = parser.parse_args()

    if not sys.stdin.isatty():
        print("Error: interactive terminal (TTY) required for password entry (use docker exec -it).", file=sys.stderr)
        return 1

    pw1 = getpass.getpass(f"Enter new password for Administrator '{args.username}' (min 8 chars): ")
    pw2 = getpass.getpass("Confirm new password: ")
    if pw1 != pw2:
        print("Error: passwords do not match.", file=sys.stderr)
        return 1

    try:
        res = recover_admin_account(args.username, pw1, create_if_missing=not args.no_create)
    except Exception as exc:
        print(f"Recovery failed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps({"ok": True, **res}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
