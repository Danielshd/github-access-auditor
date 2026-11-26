"""Least-privilege rules. Each rule turns part of the snapshot into findings."""

from __future__ import annotations

from dataclasses import dataclass

from .collector import Snapshot, rank

SEVERITIES = ["HIGH", "MEDIUM", "LOW"]
BROAD_TEAM_MIN_REPOS = 10  # below this, "most repos" is not a meaningful signal


@dataclass(frozen=True)
class Finding:
    severity: str
    rule: str
    subject: str
    detail: str
    recommendation: str


@dataclass(frozen=True)
class Thresholds:
    max_owners: int = 3
    broad_team_percent: int = 50
    broad_team_min_members: int = 5
    team_admin_repo_limit: int = 10


def evaluate(snap: Snapshot, limits: Thresholds | None = None) -> list[Finding]:
    limits = limits or Thresholds()
    findings = [
        *org_settings(snap),
        *too_many_owners(snap, limits),
        *broad_teams(snap, limits),
        *team_admin_sprawl(snap, limits),
        *outside_collaborators_with_write(snap),
        *direct_admin_grants(snap),
        *unused_teams(snap),
    ]
    return sorted(findings, key=lambda f: (SEVERITIES.index(f.severity), f.rule, f.subject))


def org_settings(snap: Snapshot) -> list[Finding]:
    findings = []
    if snap.settings.get("two_factor_requirement_enabled") is False:
        findings.append(
            Finding(
                "HIGH",
                "ORG_2FA_NOT_REQUIRED",
                snap.org,
                "Members can use the organization without two-factor authentication.",
                "Require 2FA for everyone in the organization settings (or enforce MFA through SSO).",
            )
        )
    base = snap.settings.get("default_repository_permission")
    if base in ("write", "admin", "read"):
        findings.append(
            Finding(
                "HIGH" if base != "read" else "MEDIUM",
                "BASE_PERMISSION_TOO_BROAD",
                snap.org,
                f"Every member gets '{base}' on every repository by default.",
                "Set the base permission to 'none' and grant access through teams.",
            )
        )
    return findings


def too_many_owners(snap: Snapshot, limits: Thresholds) -> list[Finding]:
    if len(snap.owners) <= limits.max_owners:
        return []
    return [
        Finding(
            "MEDIUM",
            "TOO_MANY_OWNERS",
            snap.org,
            f"{len(snap.owners)} organization owners (limit {limits.max_owners}): {', '.join(snap.owners)}.",
            "Keep owners to a small break-glass group; use admin roles on teams for daily work.",
        )
    ]


def broad_teams(snap: Snapshot, limits: Thresholds) -> list[Finding]:
    """A 'catch-all' team: many people with write access to most repositories."""
    active = set(snap.active_repos)
    if len(active) < BROAD_TEAM_MIN_REPOS:
        return []
    findings = []
    for team in snap.teams:
        writable = [r for r, perm in team.repos.items() if r in active and rank(perm) >= rank("write")]
        percent = 100 * len(writable) / len(active)  # compared unrounded: 49.5% is not "50% or more"
        if percent >= limits.broad_team_percent and len(team.members) >= limits.broad_team_min_members:
            findings.append(
                Finding(
                    "HIGH",
                    "BROAD_TEAM",
                    team.slug,
                    f"{len(team.members)} members have write or higher on {len(writable)} of "
                    f"{len(active)} active repositories ({percent:.0f}%).",
                    "Split into squad teams that only get the repositories they own.",
                )
            )
    return findings


def team_admin_sprawl(snap: Snapshot, limits: Thresholds) -> list[Finding]:
    findings = []
    for team in snap.teams:
        admin_repos = sorted(r for r, perm in team.repos.items() if perm == "admin")
        if len(admin_repos) > limits.team_admin_repo_limit:
            findings.append(
                Finding(
                    "MEDIUM",
                    "TEAM_ADMIN_SPRAWL",
                    team.slug,
                    f"Admin on {len(admin_repos)} repositories (limit {limits.team_admin_repo_limit}).",
                    "Admin lets a team change settings, secrets and branch protection. Use 'maintain'.",
                )
            )
    return findings


def outside_collaborators_with_write(snap: Snapshot) -> list[Finding]:
    outside = set(snap.outside_collaborators)
    grants: dict[str, list[str]] = {}
    for repo, people in snap.direct_access.items():
        for login, perm in people.items():
            if login in outside and rank(perm) >= rank("write"):
                grants.setdefault(login, []).append(f"{repo} ({perm})")
    return [
        Finding(
            "HIGH",
            "OUTSIDE_COLLABORATOR_WRITE",
            login,
            f"Outside collaborator with write access to: {', '.join(sorted(repos))}.",
            "Confirm the contract is still active; prefer read access or a time-limited grant.",
        )
        for login, repos in sorted(grants.items())
    ]


def direct_admin_grants(snap: Snapshot) -> list[Finding]:
    """Members given admin on a repo directly, bypassing teams (hard to review and revoke)."""
    owners, outside = set(snap.owners), set(snap.outside_collaborators)
    grants: dict[str, list[str]] = {}
    for repo, people in snap.direct_access.items():
        for login, perm in people.items():
            if perm == "admin" and login not in owners and login not in outside:
                grants.setdefault(login, []).append(repo)
    return [
        Finding(
            "MEDIUM",
            "DIRECT_ADMIN_GRANT",
            login,
            f"Direct admin (not through a team) on: {', '.join(sorted(repos))}.",
            "Remove the direct grant and give access through the owning team.",
        )
        for login, repos in sorted(grants.items())
    ]


def unused_teams(snap: Snapshot) -> list[Finding]:
    findings = []
    for team in snap.teams:
        if team.repos and not team.members:
            detail = f"Has access to {len(team.repos)} repositories but no members."
        elif team.members and not team.repos:
            detail = f"Has {len(team.members)} members but no repository access."
        else:
            continue
        findings.append(
            Finding("LOW", "UNUSED_TEAM", team.slug, detail, "Delete the team or document its purpose.")
        )
    return findings
