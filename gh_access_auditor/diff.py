"""Compare two audit runs: which findings and which access changed since the previous run.

Works on the CSV files a run writes, so any older report folder can be compared.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from pathlib import Path

from .report import cell

# file -> (columns that identify a row, column whose change we report, section title)
AREAS = {
    "findings.csv": (("rule", "subject"), "severity", "Findings"),
    "members.csv": (("login",), "role", "Members"),
    "team_access.csv": (("team", "repo"), "permission", "Team access"),
    "direct_access.csv": (("repo", "login"), "permission", "Direct access"),
}


class CompareError(Exception):
    """The previous report folder is missing or incomplete."""


@dataclass
class AreaChanges:
    title: str
    added: list[tuple[str, str]] = field(default_factory=list)  # (row key, value)
    removed: list[tuple[str, str]] = field(default_factory=list)
    changed: list[tuple[str, str, str]] = field(default_factory=list)  # (row key, old, new)

    def __bool__(self) -> bool:
        return bool(self.added or self.removed or self.changed)


def load(path: Path, key_columns: tuple[str, ...], value_column: str) -> dict[str, str]:
    if not path.is_file():
        raise CompareError(f"{path} not found (is it a folder written by gh-access-audit?)")
    with path.open(newline="", encoding="utf-8") as fh:
        return {" / ".join(row[c] for c in key_columns): row[value_column] for row in csv.DictReader(fh)}


def compare(previous_dir: Path, current_dir: Path) -> list[AreaChanges]:
    result = []
    for name, (keys, value, title) in AREAS.items():
        old, new = load(previous_dir / name, keys, value), load(current_dir / name, keys, value)
        changes = AreaChanges(title)
        changes.added = [(k, new[k]) for k in sorted(new.keys() - old.keys())]
        changes.removed = [(k, old[k]) for k in sorted(old.keys() - new.keys())]
        changes.changed = [(k, old[k], new[k]) for k in sorted(old.keys() & new.keys()) if old[k] != new[k]]
        result.append(changes)
    return result


def summary_line(changes: list[AreaChanges]) -> str:
    by_title = {c.title: c for c in changes}
    findings = by_title["Findings"]
    access_added = len(by_title["Team access"].added) + len(by_title["Direct access"].added)
    access_removed = len(by_title["Team access"].removed) + len(by_title["Direct access"].removed)
    access_changed = len(by_title["Team access"].changed) + len(by_title["Direct access"].changed)
    return (
        f"{len(findings.added)} new findings, {len(findings.removed)} resolved, "
        f"{access_added} access grants added, {access_removed} removed, "
        f"{access_changed} permission changes"
    )


def markdown(changes: list[AreaChanges], previous_dir: Path, current_dir: Path) -> str:
    added_label = {"Findings": "New", "Members": "Joined"}
    removed_label = {"Findings": "Resolved", "Members": "Left"}
    lines = [
        "# Changes since the previous audit",
        "",
        f"Compared `{previous_dir}` (before) with `{current_dir}` (now).",
        "",
        "| Area | Added | Removed | Changed |",
        "| --- | ---: | ---: | ---: |",
    ]
    lines += [f"| {c.title} | {len(c.added)} | {len(c.removed)} | {len(c.changed)} |" for c in changes]
    if not any(changes):
        lines += ["", "Nothing changed.", ""]
        return "\n".join(lines)

    for c in changes:
        if not c:
            continue
        lines += ["", f"## {c.title}", ""]
        lines += [f"- {added_label.get(c.title, 'Added')}: {cell(k)} ({v})" for k, v in c.added]
        lines += [f"- {removed_label.get(c.title, 'Removed')}: {cell(k)} (was {v})" for k, v in c.removed]
        lines += [f"- Changed: {cell(k)}: {old} → {new}" for k, old, new in c.changed]
    lines.append("")
    return "\n".join(lines)


def write_changes(previous_dir: Path, current_dir: Path) -> tuple[Path, str]:
    changes = compare(previous_dir, current_dir)
    path = current_dir / "changes.md"
    path.write_text(markdown(changes, previous_dir, current_dir), encoding="utf-8")
    return path, summary_line(changes)
