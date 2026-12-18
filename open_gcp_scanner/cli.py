"""Command-line interface for Open GCP Scanner."""
import argparse
import json
import os
import sys
from typing import Any


def build_parser():
    parser = argparse.ArgumentParser(prog="open-gcp-scanner", description="Find potentially wasteful Google Cloud resources.")
    parser.add_argument("--version", action="version", version="open-gcp-scanner 0.1.0")
    commands = parser.add_subparsers(dest="command")
    scan = commands.add_parser("scan", help="Run read-only inventory checks")
    scan.add_argument("--project", default=os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("GCLOUD_PROJECT"), help="Google Cloud project ID.")
    scan.add_argument("--projects", default=os.getenv("GOOGLE_CLOUD_PROJECTS"), help="Comma-separated Google Cloud project IDs.")
    scan.add_argument("--output", choices=("table", "json"), default="table")
    server = commands.add_parser("serve", help="Run the findings API and scheduled scans")
    server.add_argument("--project", default=os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("GCLOUD_PROJECT"))
    server.add_argument("--projects", default=os.getenv("GOOGLE_CLOUD_PROJECTS"))
    server.add_argument("--host", default="127.0.0.1")
    server.add_argument("--port", type=int, default=8000)
    return parser


def render_table(findings: list[dict[str, Any]]) -> None:
    if not findings:
        print("No potentially wasteful resources found.")
        return
    total_savings = sum(item.get("estimated_monthly_savings") or 0 for item in findings)
    print(f"Open GCP Scanner — {len(findings)} finding(s) | estimated {total_savings:.2f}/month")
    for item in findings:
        savings = item.get("estimated_monthly_savings")
        currency = (item.get("evidence") or {}).get("projected_cost_currency") or ""
        suffix = f" — estimated {currency} {savings:.2f}/month" if savings is not None else ""
        print(f"- {item['resource_type']}: {item['resource_name']} — {item['reason']} [{item.get('location') or 'unknown location'}]{suffix}")
        print(f"  {item['resource_id']}")
    print(f"Potential savings estimate: {total_savings:.2f}/month")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "serve":
        if not args.project and not args.projects:
            parser.error("Set GOOGLE_CLOUD_PROJECT(S) or pass --project(s).")
        from .scanner import run_scans
        from .service import serve
        serve(lambda: run_scans(args.projects or args.project), host=args.host, port=args.port)
        return 0
    if args.command != "scan":
        parser.print_help()
        return 0 if args.command is None else 2
    if not args.project and not args.projects:
        parser.error("Set GOOGLE_CLOUD_PROJECT(S) or pass --project(s).")
    try:
        from .scanner import run_scans
        findings = run_scans(args.projects or args.project)
    except Exception as exc:
        print(f"Google Cloud scan failed: {exc}", file=sys.stderr)
        return 1
    errors = list(getattr(findings, "errors", []))
    for error in errors:
        print(f"Scan warning: {error}", file=sys.stderr)
    if args.output == "json":
        print(json.dumps(findings, indent=2, default=str))
    else:
        render_table(findings)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
