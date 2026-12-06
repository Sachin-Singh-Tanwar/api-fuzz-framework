"""Command line entry point for the framework."""
from __future__ import annotations

import argparse
import json
import os
import sys

from app.pipeline import run_scan


def cmd_scan(args: argparse.Namespace) -> int:
    result = run_scan(
        base_url=args.base_url,
        spec_path=args.spec,
        mode=args.mode,
        budget=args.budget,
        db_url=args.db,
        seed_value=args.seed,
        rps=args.rps,
        verbose=not args.quiet,
    )
    print(json.dumps(result, indent=2))
    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    import uvicorn
    os.environ["DATABASE_URL"] = args.db
    from app.web.dashboard import web
    uvicorn.run(web, host=args.host, port=args.port, log_level="warning")
    return 0


def cmd_metrics(args: argparse.Namespace) -> int:
    from app.db.repositories import make_session
    from app.reporting.metrics import collect
    s = make_session(args.db)()
    data = collect(s, args.bugs)
    s.close()
    print(json.dumps(data, indent=2))
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    from app.reporting.evidence_export import export
    result = export(args.db, args.bugs, args.public_url)
    print(json.dumps(result, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="api-fuzz", description="Authorized local API fuzzing framework")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("scan", help="Run a scan against the authorized local lab")
    p.add_argument("--base-url", default="http://127.0.0.1:8001")
    p.add_argument("--spec", default="lab/spec.json")
    p.add_argument("--mode", choices=["random", "spec-aware", "feedback-driven"], default="spec-aware")
    p.add_argument("--budget", type=int, default=None)
    p.add_argument("--db", default="evidence/fuzz.db")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--rps", type=float, default=None)
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("dashboard", help="Start the HTML dashboard")
    p.add_argument("--db", default="evidence/fuzz.db")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8002)
    p.set_defaults(func=cmd_dashboard)

    p = sub.add_parser("metrics", help="Print evidence-derived metrics for a scan database")
    p.add_argument("--db", default="evidence/fuzz.db")
    p.add_argument("--bugs", default="lab/BUGS.md")
    p.set_defaults(func=cmd_metrics)

    p = sub.add_parser("export", help="Export masked findings, config and a hashed evidence manifest")
    p.add_argument("--db", default="evidence/feedback_driven.db")
    p.add_argument("--bugs", default="lab/BUGS.md")
    p.add_argument("--public-url", default=None)
    p.set_defaults(func=cmd_export)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
