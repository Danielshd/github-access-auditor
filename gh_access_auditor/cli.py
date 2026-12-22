"""Command-line entry point: gh-access-audit --org my-org"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections import Counter
from datetime import date
from pathlib import Path

import httpx

from .collector import collect
from .demo import demo_snapshot
from .diff import CompareError, write_changes
from .github import GitHubClient, GitHubError
from .report import write_reports
from .rules import SEVERITIES, Thresholds, evaluate


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gh-access-audit",
        description="Read-only least-privilege audit of a GitHub organization.",
    )
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--org", help="GitHub organization to audit (token in GITHUB_TOKEN)")
    source.add_argument("--demo", action="store_true", help="audit a built-in fictional org")
    p.add_argument("--out", type=Path, help="output folder (default: audit-<org>-<date>)")
    p.add_argument(
        "--compare",
        type=Path,
        metavar="PREVIOUS_DIR",
        help="folder of an earlier run: also write changes.md with what changed since then",
    )
    p.add_argument(
        "--skip-direct",
        action="store_true",
        help="skip per-repo direct collaborator checks (faster on very large orgs)",
    )
    p.add_argument("--max-owners", type=int, default=Thresholds.max_owners)
    p.add_argument("--broad-team-percent", type=int, default=Thresholds.broad_team_percent)
    p.add_argument("--broad-team-min-members", type=int, default=Thresholds.broad_team_min_members)
    p.add_argument("--team-admin-limit", type=int, default=Thresholds.team_admin_repo_limit)
    p.add_argument(
        "--fail-on",
        choices=["high", "medium", "low", "never"],
        default="never",
        help="exit with code 1 if there is a finding at this severity or above (for CI)",
    )
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING, format="%(message)s")

    if args.compare and not (args.compare / "findings.csv").is_file():
        print(f"Error: {args.compare} is not a report folder from an earlier run", file=sys.stderr)
        return 2

    if args.demo:
        snap = demo_snapshot()
    else:
        token = os.environ.get("GITHUB_TOKEN")
        if not token:
            print("Set GITHUB_TOKEN to a read-only token (see README).", file=sys.stderr)
            return 2
        try:
            snap = collect(GitHubClient(token), args.org, include_direct=not args.skip_direct)
        except (GitHubError, httpx.HTTPError) as exc:  # exit 2 = could not audit (1 = findings)
            print(f"Error: {exc or type(exc).__name__}", file=sys.stderr)
            return 2

    limits = Thresholds(
        max_owners=args.max_owners,
        broad_team_percent=args.broad_team_percent,
        broad_team_min_members=args.broad_team_min_members,
        team_admin_repo_limit=args.team_admin_limit,
    )
    findings = evaluate(snap, limits)
    out_dir = args.out or Path(f"audit-{snap.org}-{date.today().isoformat()}")
    if args.compare and args.compare.resolve() == out_dir.resolve():
        print("Error: --compare and --out must be different folders", file=sys.stderr)
        return 2
    write_reports(snap, findings, out_dir)

    counts = Counter(f.severity for f in findings)
    print(f"Audited {snap.org}: " + ", ".join(f"{counts.get(s, 0)} {s}" for s in SEVERITIES))
    for reason in snap.skipped_checks:
        print(f"Not checked: {reason}")
    print(f"Report: {out_dir / 'report.md'}")
    if args.compare:
        try:
            changes_path, summary = write_changes(args.compare, out_dir)
        except CompareError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print(f"Since {args.compare}: {summary}")
        print(f"Changes: {changes_path}")

    if args.fail_on != "never":
        threshold = SEVERITIES.index(args.fail_on.upper())
        if any(SEVERITIES.index(f.severity) <= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
