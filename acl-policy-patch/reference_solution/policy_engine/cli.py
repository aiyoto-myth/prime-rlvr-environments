"""CLI entrypoint for policy_engine."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from policy_engine.audit import append_audit_entry, verify_audit_log
from policy_engine.engine import evaluate_request


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aclcheck", description="RBAC & audit-log CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_eval = sub.add_parser("eval", help="Evaluate an RBAC request")
    p_eval.add_argument("--policy", required=True, help="Path to policy JSON file")
    p_eval.add_argument("--roles", required=True, help="Comma-separated subject roles")
    p_eval.add_argument("--action", required=True, help="Requested action")
    p_eval.add_argument("--resource", required=True, help="Requested resource path")
    p_eval.add_argument("--context", default="{}", help="JSON context object")

    p_append = sub.add_parser("audit-append", help="Append an audit event")
    p_append.add_argument("--log", required=True, help="Path to JSONL audit log")
    p_append.add_argument("--event", required=True, help="JSON event object")

    p_verify = sub.add_parser("verify-log", help="Verify an audit log chain")
    p_verify.add_argument("--log", required=True, help="Path to JSONL audit log")

    args = parser.parse_args(argv)

    if args.cmd == "eval":
        policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
        roles = [r.strip() for r in args.roles.split(",") if r.strip()]
        context = json.loads(args.context)
        result = evaluate_request(policy, roles, args.action, args.resource, context)
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0 if result["allowed"] else 2

    if args.cmd == "audit-append":
        event = json.loads(args.event)
        record = append_audit_entry(args.log, event)
        print(json.dumps(record, sort_keys=True, separators=(",", ":")))
        return 0

    if args.cmd == "verify-log":
        result = verify_audit_log(args.log)
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0 if result["valid"] else 2

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
