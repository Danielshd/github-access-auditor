"""Write the audit as CSV files (for spreadsheets) and a Markdown summary (for people)."""

from __future__ import annotations

import csv
from collections import Counter
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from .collector import Snapshot
from .rules import SEVERITIES, Finding


def write_reports(snap: Snapshot, findings: list[Finding], out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    owners, outside = set(snap.owners), set(snap.outside_collaborators)

    files = {
        "findings.csv": (
            ["severity", "rule", "subject", "detail", "recommendation"],
            [asdict(f) for f in findings],
        ),
        "members.csv": (
            ["login", "role"],
            [{"login": m, "role": "owner" if m in owners else "member"} for m in snap.members],
        ),
        "team_access.csv": (
            ["team", "members", "repo", "permission"],
            [
                {"team": t.slug, "members": len(t.members), "repo": repo, "permission": perm}
                for t in snap.teams
                for repo, perm in sorted(t.repos.items())
            ],
        ),
        "direct_access.csv": (
            ["repo", "login", "permission", "outside_collaborator"],
            [
                {"repo": repo, "login": login, "permission": perm, "outside_collaborator": login in outside}
                for repo, people in sorted(snap.direct_access.items())
                for login, perm in sorted(people.items())
            ],
        ),
    }
    written = []
    for name, (columns, rows) in files.items():
        path = out_dir / name
        with path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=columns)
            writer.writeheader()
            writer.writerows({k: safe_cell(v) for k, v in row.items()} for row in rows)
        written.append(path)

    summary = out_dir / "report.md"
    summary.write_text(markdown(snap, findings), encoding="utf-8")
    written.append(summary)
    return written


def safe_cell(value):
    """Stop spreadsheet apps from running cell values as formulas (CSV injection)."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@"):
        return "'" + value
    return value


def markdown(snap: Snapshot, findings: list[Finding], now: datetime | None = None) -> str:
    counts = Counter(f.severity for f in findings)
    generated = (now or datetime.now(UTC)).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# GitHub access audit: `{snap.org}`",
        "",
        f"Generated {generated}",
        "",
        "## Overview",
        "",
        "| Members | Owners | Outside collaborators | Teams | Active repos | Archived repos |",
        "| ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| {len(snap.members)} | {len(snap.owners)} | {len(snap.outside_collaborators)} "
        f"| {len(snap.teams)} | {len(snap.active_repos)} | {len(snap.repos) - len(snap.active_repos)} |",
        "",
        "## Findings",
        "",
        " · ".join(f"**{s}**: {counts.get(s, 0)}" for s in SEVERITIES),
        "",
    ]
    if findings:
        lines += [
            "| Severity | Rule | Subject | Detail | Recommendation |",
            "| --- | --- | --- | --- | --- |",
        ]
        lines += [
            f"| {f.severity} | `{f.rule}` | {cell(f.subject)} | {cell(f.detail)} | {cell(f.recommendation)} |"
            for f in findings
        ]
    elif snap.skipped_checks:
        lines.append("No findings in the checks that ran (see *Not checked* below).")
    else:
        lines.append("No findings. Access looks least-privilege.")
    if snap.skipped_checks:
        lines += ["", "## Not checked", ""]
        lines += [f"- {cell(reason)}" for reason in snap.skipped_checks]
    lines += ["", "Raw data: `members.csv`, `team_access.csv`, `direct_access.csv`, `findings.csv`.", ""]
    return "\n".join(lines)


def cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")
