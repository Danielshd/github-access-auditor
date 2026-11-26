"""Collect who has access to what in a GitHub organization."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from .github import GitHubClient

log = logging.getLogger(__name__)

# Lowest to highest. GitHub's API sometimes uses the older names pull/push.
PERMISSIONS = ["read", "triage", "write", "maintain", "admin"]
ALIASES = {"pull": "read", "push": "write"}
FLAG_NAMES = {"admin": "admin", "maintain": "maintain", "write": "push", "triage": "triage", "read": "pull"}


def rank(permission: str) -> int:
    return PERMISSIONS.index(permission) if permission in PERMISSIONS else -1


def permission_of(item: dict) -> str:
    """Highest permission from a GitHub repo/collaborator object."""
    role = ALIASES.get(item.get("role_name", ""), item.get("role_name", ""))
    if role in PERMISSIONS:
        return role
    flags = item.get("permissions") or {}
    for name in reversed(PERMISSIONS):  # check admin first
        if flags.get(FLAG_NAMES[name]):
            return name
    return "read"


@dataclass
class Team:
    slug: str
    name: str
    members: list[str] = field(default_factory=list)
    repos: dict[str, str] = field(default_factory=dict)  # repo name -> permission


@dataclass
class Snapshot:
    org: str
    settings: dict
    owners: list[str]
    members: list[str]
    outside_collaborators: list[str]
    repos: list[dict]
    teams: list[Team]
    direct_access: dict[str, dict[str, str]]  # repo -> {login: permission}
    skipped_checks: list[str] = field(default_factory=list)  # shown in the report, never silent

    @property
    def active_repos(self) -> list[str]:
        return [r["name"] for r in self.repos if not r.get("archived")]


def collect(client: GitHubClient, org: str, include_direct: bool = True) -> Snapshot:
    log.info("Reading organization %s", org)
    info = client.get(f"/orgs/{org}")
    settings = {
        "default_repository_permission": info.get("default_repository_permission"),
        # Only visible to org owners; None means "unknown".
        "two_factor_requirement_enabled": info.get("two_factor_requirement_enabled"),
    }
    owners = logins(client.paginate(f"/orgs/{org}/members", {"role": "admin"}))
    members = logins(client.paginate(f"/orgs/{org}/members"))
    outside = logins(client.paginate(f"/orgs/{org}/outside_collaborators"))
    repos = [
        {"name": r["name"], "visibility": r.get("visibility"), "archived": r.get("archived", False)}
        for r in client.paginate(f"/orgs/{org}/repos", {"type": "all"})
    ]

    teams = []
    for t in client.paginate(f"/orgs/{org}/teams"):
        log.info("Reading team %s", t["slug"])
        team = Team(slug=t["slug"], name=t["name"])
        team.members = logins(client.paginate(f"/orgs/{org}/teams/{t['slug']}/members"))
        team.repos = {
            r["name"]: permission_of(r) for r in client.paginate(f"/orgs/{org}/teams/{t['slug']}/repos")
        }
        teams.append(team)

    skipped = []
    if settings["two_factor_requirement_enabled"] is None:
        skipped.append("ORG_2FA_NOT_REQUIRED: GitHub only shows the 2FA setting to org owners")
    direct: dict[str, dict[str, str]] = {}
    if not include_direct:
        skipped.append(
            "OUTSIDE_COLLABORATOR_WRITE and DIRECT_ADMIN_GRANT: --skip-direct was used, "
            "so direct repository collaborators were not read"
        )
    else:
        for repo in repos:
            people = client.paginate(f"/repos/{org}/{repo['name']}/collaborators", {"affiliation": "direct"})
            if people:
                direct[repo["name"]] = {p["login"]: permission_of(p) for p in people}

    return Snapshot(org, settings, owners, members, outside, repos, teams, direct, skipped)


def logins(users: list[dict]) -> list[str]:
    return sorted(u["login"] for u in users)
