"""WallDict admin CLI.

Usage:
  python -m gateway.cli create-key --name "my-app" --plan pro
  python -m gateway.cli list-keys
  python -m gateway.cli revoke-key key_xxxxxxxxxxxx
  python -m gateway.cli set-plan key_xxxxxxxxxxxx enterprise
  python -m gateway.cli export-feedback --out logs/review_queue_export.csv
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

from gateway.config import PLANS, ROOT, Settings, plan_limits
from gateway.db import Database


def _fmt_ts(value: str | None) -> str:
    return (value or "-")[:19].replace("T", " ")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m gateway.cli", description="WallDict admin CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create-key", help="Create an API key (shown once)")
    create.add_argument("--name", required=True)
    create.add_argument("--plan", default="free", choices=list(PLANS))

    sub.add_parser("list-keys", help="List API keys")

    revoke = sub.add_parser("revoke-key", help="Revoke an API key")
    revoke.add_argument("key_id")

    set_plan = sub.add_parser("set-plan", help="Change the plan of an API key")
    set_plan.add_argument("key_id")
    set_plan.add_argument("plan", choices=list(PLANS))

    export = sub.add_parser("export-feedback", help="Export collected feedback as CSV")
    export.add_argument("--out", default=str(ROOT / "logs" / "review_queue_export.csv"))

    args = parser.parse_args(argv)
    settings = Settings.from_env()
    db = Database(settings.db_path)

    if args.command == "create-key":
        record = db.create_api_key(args.name, args.plan)
        print("API key created. Copy it now; it will not be shown again.")
        print(f"  key:    {record['key']}")
        print(f"  id:     {record['id']}")
        print(f"  name:   {record['name']}")
        print(f"  plan:   {record['plan']}")
        print(f"  limits: {plan_limits(record['plan'])}")
    elif args.command == "list-keys":
        keys = db.list_api_keys()
        if not keys:
            print("No API keys yet. Create one with: python -m gateway.cli create-key --name demo --plan free")
            return 0
        for key in keys:
            state = "revoked" if key["revoked_at"] else "active"
            print(
                f"{key['id']}  {key['name']:<24} plan={key['plan']:<10} state={state:<7} "
                f"prefix={key['prefix']}  created={_fmt_ts(key['created_at'])}  last_used={_fmt_ts(key['last_used_at'])}"
            )
    elif args.command == "revoke-key":
        if db.revoke_api_key(args.key_id):
            print(f"Revoked {args.key_id}")
        else:
            print(f"Key not found or already revoked: {args.key_id}")
            return 1
    elif args.command == "set-plan":
        if db.set_api_key_plan(args.key_id, args.plan):
            print(f"{args.key_id} -> plan {args.plan}")
        else:
            print(f"Key not found: {args.key_id}")
            return 1
    elif args.command == "export-feedback":
        rows = db.export_feedback()
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["timestamp_utc", "text", "label", "reason"])
            writer.writeheader()
            writer.writerows(rows)
        print(f"Exported {len(rows)} feedback rows -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
