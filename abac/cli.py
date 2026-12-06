"""CLI / console dashboard.

  python -m abac demo                       # scripted personas, expected-vs-actual, audit summary
  python -m abac query --user alice --table customers [--explain]
  python -m abac audit --tail 10 [--user bob] [--decision DENY] [--verify]
  python -m abac report | personas | policies
"""
from __future__ import annotations

import argparse
import logging
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from .app import Stack, build_stack

DEFAULT_AUDIT_LOG = "audit_log.jsonl"
CORP = {"client_ip": "10.20.30.40", "mfa_verified": True, "device_trusted": True,
        "timestamp": "2026-12-07T10:00:00+00:00"}   # a Monday, 10:00 UTC
HOME = {**CORP, "client_ip": "203.0.113.9"}
NIGHT = {**CORP, "timestamp": "2026-12-07T22:00:00+00:00"}

# (label, user, action, table, request kwargs, context, expected decision)
SCENARIOS: list[tuple[str, str, str, str, dict, dict, str]] = [
    ("Alice reads orders (own tenant)",         "alice", "read", "orders", {}, CORP, "PERMIT"),
    ("Alice reads customers -> PII masked",     "alice", "read", "customers", {}, CORP, "PERMIT"),
    ("Alice reads financials",                  "alice", "read", "financials", {}, CORP, "DENY"),
    ("Alice reads another tenant's orders",     "alice", "read", "orders", {"tenant_id": "globex"}, CORP, "DENY"),
    ("Alice exports orders (managed device)",   "alice", "export", "orders", {}, CORP, "PERMIT"),
    ("Alice exports orders (unmanaged device)", "alice", "export", "orders", {}, {**CORP, "device_trusted": False}, "DENY"),
    ("Bob reads customers on corp network",     "bob", "read", "customers", {}, CORP, "PERMIT"),
    ("Bob reads customers from home -> masked", "bob", "read", "customers", {}, HOME, "PERMIT"),
    ("Bob reads customers without MFA",         "bob", "read", "customers", {}, {**CORP, "mfa_verified": False}, "DENY"),
    ("Carol reads raw orders",                  "carol", "read", "orders", {}, CORP, "DENY"),
    ("Carol aggregates orders by region",       "carol", "aggregate", "orders",
     {"group_by": "region", "metric": "amount"}, CORP, "PERMIT"),
    ("Carol aggregates orders by customer",     "carol", "aggregate", "orders",
     {"group_by": "customer_id", "metric": "amount"}, CORP, "PERMIT"),
    ("Carol exports orders",                    "carol", "export", "orders", {}, CORP, "DENY"),
    ("Dave reads financials (10:00 Mon)",       "dave", "read", "financials", {}, CORP, "PERMIT"),
    ("Dave reads financials (22:00 Mon)",       "dave", "read", "financials", {}, NIGHT, "DENY"),
    ("Eve (suspended) reads orders",            "eve", "read", "orders", {}, CORP, "DENY"),
    ("Frank audits globex orders (cross-tenant)", "frank", "read", "orders", {"tenant_id": "globex"}, CORP, "PERMIT"),
    ("Unknown user reads orders",               "mallory", "read", "orders", {}, CORP, "DENY"),
]


# ---------- rendering ----------
def table(headers: list[str], rows: list[list[Any]]) -> str:
    cells = [[str(c) for c in row] for row in rows]
    widths = [max(len(h), *(len(r[i]) for r in cells)) if cells else len(h) for i, h in enumerate(headers)]
    line = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    fmt = lambda row: "| " + " | ".join(c.ljust(w) for c, w in zip(row, widths)) + " |"
    return "\n".join([line, fmt(headers), line, *(fmt(r) for r in cells), line])


def run_request(stack: Stack, user: str, action: str, tbl: str, kwargs: dict, ctx: dict):
    """Dispatch one request through the data access layer."""
    kwargs = dict(kwargs)
    if action == "aggregate":
        return stack.dal.aggregate(user, tbl, context=ctx, **kwargs)
    if action == "export":
        return stack.dal.export(user, tbl, context=ctx, **kwargs)
    return stack.dal.read(user, tbl, context=ctx, **kwargs)


def describe_outcome(result) -> str:
    if not result.allowed:
        return "-"
    parts = [f"{len(result.rows)} rows"]
    if result.masked_columns:
        parts.append(f"masked: {','.join(result.masked_columns)}")
    if result.suppressed_groups:
        parts.append(f"{result.suppressed_groups} small groups hidden")
    return "; ".join(parts)


def print_explain(result) -> None:
    d = result.decision
    print(f"\nDecision: {d.effect}   (audit_id={result.audit_id})")
    for reason in d.reasons:
        print(f"  - {reason}")
    print("  policy evaluation:", {k: ("TRUE" if v else "indeterminate" if v is None else "false")
                                   for k, v in d.evaluated.items()})
    if d.permitted:
        print("  obligations:", d.obligations.to_dict())


# ---------- commands ----------
def cmd_demo(stack: Stack, _: argparse.Namespace) -> int:
    print(f"\n=== ABAC demo | policy version {stack.policies.version} | {len(stack.policies.policies)} policies ===\n")
    rows, mismatches = [], 0
    for label, user, action, tbl, kwargs, ctx, expected in SCENARIOS:
        result = run_request(stack, user, action, tbl, kwargs, ctx)
        ok = result.decision.effect == expected
        mismatches += not ok
        why = result.decision.reasons[0].split(":")[0] if not result.allowed else \
            ",".join(result.decision.matched_policies)
        rows.append([label, result.decision.effect, why, describe_outcome(result), "OK" if ok else "MISMATCH"])
    print(table(["Scenario", "Decision", "Deciding policy", "Result", "Expected?"], rows))

    print("\n--- Same query, different attributes: customers table ---")
    for user, ctx, tag in (("alice", CORP, "alice (not privacy-trained)"), ("bob", CORP, "bob (trained, corp network)")):
        res = stack.dal.read(user, "customers", columns=["name", "email", "region"], limit=2, context=ctx)
        print(f"{tag}:")
        print(table(["name", "email", "region"], [[r["name"], r["email"], r["region"]] for r in res.rows]))

    print("\n--- Why was it denied? (explain) ---")
    print_explain(run_request(stack, "alice", "read", "financials", {}, CORP))
    print_explain(run_request(stack, "mallory", "read", "orders", {}, CORP))

    print("\n--- Audit summary ---")
    cmd_report(stack, argparse.Namespace())
    ok, count, msg = stack.audit.verify()
    print(f"\nAudit log integrity: {'OK' if ok else 'FAILED'} ({count} entries, {msg})  file={stack.audit.path}")
    print(f"\nScenarios matching expectation: {len(SCENARIOS) - mismatches}/{len(SCENARIOS)}")
    return 1 if mismatches or not ok else 0


def cmd_query(stack: Stack, args: argparse.Namespace) -> int:
    ctx = {"client_ip": args.ip, "mfa_verified": not args.no_mfa, "device_trusted": args.device_trusted}
    if args.time:
        ctx["timestamp"] = args.time
    kwargs: dict[str, Any] = {"tenant_id": args.tenant}
    if args.action == "aggregate":
        if not (args.group_by and args.metric):
            print("aggregate needs --group-by and --metric", file=sys.stderr)
            return 2
        kwargs.update(group_by=args.group_by, metric=args.metric, func=args.func)
    else:
        kwargs.update(columns=args.columns.split(",") if args.columns else None, limit=args.limit)
    try:
        result = run_request(stack, args.user, args.action, args.table, kwargs, ctx)
    except ValueError as exc:
        print(f"Request error (audited): {exc}", file=sys.stderr)
        return 2
    print(f"{result.decision.effect}: {describe_outcome(result)}")
    if result.rows:
        headers = list(result.rows[0])
        print(table(headers, [[r[h] for h in headers] for r in result.rows[:args.limit or 10]]))
    if args.explain or not result.allowed:
        print_explain(result)
    return 0 if result.allowed else 1


def cmd_audit(stack: Stack, args: argparse.Namespace) -> int:
    if args.verify:
        ok, count, msg = stack.audit.verify()
        print(f"{'OK' if ok else 'FAILED'}: {count} entries checked, {msg}")
        return 0 if ok else 1
    entries = [e for e in stack.audit.read()
               if (not args.user or e["subject_id"] == args.user)
               and (not args.decision or e["decision"] == args.decision.upper())]
    rows = [[e["ts"][11:19], e["audit_id"], e["subject_id"], e["action"], e["table"], e["decision"],
             e["outcome"].get("rows_returned", 0), (e["matched_policies"] or [e["reasons"][0].split(" ")[0] if e["reasons"][0].startswith("P") else "default-deny"])[0]]
            for e in entries[-args.tail:]]
    print(table(["time", "audit_id", "user", "action", "table", "decision", "rows", "policy"], rows))
    return 0


def cmd_report(stack: Stack, _: argparse.Namespace) -> int:
    entries = list(stack.audit.read())
    if not entries:
        print("audit log is empty")
        return 0
    by_decision = Counter(e["decision"] for e in entries)
    per_user: dict[str, Counter] = {}
    deny_policies: Counter = Counter()
    for e in entries:
        per_user.setdefault(e["subject_id"], Counter())[e["decision"]] += 1
        if e["decision"] == "DENY":
            deny_policies.update(r.split(" ")[0] if r.startswith("P") else "default-deny" for r in e["reasons"])
    print(f"Total decisions: {len(entries)}  |  PERMIT {by_decision['PERMIT']}  |  DENY {by_decision['DENY']}")
    print(table(["user", "permit", "deny"], [[u, c["PERMIT"], c["DENY"]] for u, c in sorted(per_user.items())]))
    print("Top deny reasons:", ", ".join(f"{p} x{n}" for p, n in deny_policies.most_common(5)) or "none")
    return 0


def cmd_personas(stack: Stack, _: argparse.Namespace) -> int:
    keys = ["user_type", "tenant_id", "department", "clearance_level", "privacy_trained", "cross_tenant_access", "account_status"]
    print(table(["user", *keys], [[u, *(a.get(k) for k in keys)] for u, a in stack.store.users.items()]))
    return 0


def cmd_policies(stack: Stack, _: argparse.Namespace) -> int:
    print(table(["id", "effect", "actions", "description"],
                [[p.id, p.effect, ",".join(p.actions), p.description] for p in stack.policies.policies]))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="abac", description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--audit-log", default=DEFAULT_AUDIT_LOG,
                    help="audit file (the demo resets it only when this is the default)")
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("demo")
    q = sub.add_parser("query")
    q.add_argument("--user", required=True)
    q.add_argument("--table", required=True)
    q.add_argument("--action", default="read", choices=["read", "export", "aggregate"])
    q.add_argument("--tenant")
    q.add_argument("--columns")
    q.add_argument("--limit", type=int, default=5)
    q.add_argument("--group-by")
    q.add_argument("--metric")
    q.add_argument("--func", default="sum")
    q.add_argument("--ip", default="10.20.30.40")
    q.add_argument("--no-mfa", action="store_true")
    q.add_argument("--device-trusted", action="store_true")
    q.add_argument("--time", help="ISO timestamp, default now")
    q.add_argument("--explain", action="store_true")
    a = sub.add_parser("audit")
    a.add_argument("--tail", type=int, default=15)
    a.add_argument("--user")
    a.add_argument("--decision")
    a.add_argument("--verify", action="store_true")
    for name in ("report", "personas", "policies"):
        sub.add_parser(name)
    return ap


COMMANDS = {"demo": cmd_demo, "query": cmd_query, "audit": cmd_audit, "report": cmd_report,
            "personas": cmd_personas, "policies": cmd_policies}


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.WARNING)
    if args.command == "demo" and args.audit_log == DEFAULT_AUDIT_LOG:
        Path(args.audit_log).unlink(missing_ok=True)   # the demo always starts from a clean log
    sys.exit(COMMANDS[args.command](build_stack(args.audit_log), args))
