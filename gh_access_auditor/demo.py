"""A fictional organization, so the tool can be tried without a GitHub token (--demo)."""

from __future__ import annotations

from .collector import Snapshot, Team


def demo_snapshot() -> Snapshot:
    services = [
        "web-app", "mobile-api", "billing-api", "search", "notifications", "auth-service",
        "data-pipeline", "admin-portal", "infra-terraform", "helm-charts", "design-system",
        "docs-site", "analytics", "payments-gateway", "ml-models", "status-page",
        "internal-tools", "load-tests",
    ]  # fmt: skip
    repos = [{"name": n, "visibility": "private", "archived": False} for n in services]
    repos += [
        {"name": "old-monolith", "visibility": "private", "archived": True},
        {"name": "hackathon-2023", "visibility": "public", "archived": True},
    ]
    engineers = [f"dev{i:02d}" for i in range(1, 41)]

    teams = [
        # The classic problem: one team everybody joins, with write on everything.
        Team("all-engineers", "All Engineers", engineers, dict.fromkeys(services, "write")),
        Team(
            "platform",
            "Platform",
            ["dev01", "dev02", "dev03", "dev04"],
            dict.fromkeys(services[:12], "admin"),
        ),
        Team(
            "payments",
            "Payments",
            ["dev10", "dev11", "dev12"],
            {"billing-api": "maintain", "payments-gateway": "maintain"},
        ),
        Team("legacy-ci-bots", "Legacy CI bots", [], {"old-monolith": "write", "web-app": "write"}),
        Team("design", "Design", ["designer1", "designer2"], {}),
    ]
    return Snapshot(
        org="acme-corp",
        settings={"default_repository_permission": "read", "two_factor_requirement_enabled": False},
        owners=["cto", "dev01", "dev02", "it-admin", "ex-employee"],
        members=sorted({"cto", "it-admin", "ex-employee", "designer1", "designer2", *engineers}),
        outside_collaborators=["contractor-jane", "auditor-bob"],
        repos=repos,
        teams=teams,
        direct_access={
            "billing-api": {"contractor-jane": "write", "dev20": "admin"},
            "payments-gateway": {"contractor-jane": "maintain"},
            "docs-site": {"auditor-bob": "read"},
        },
    )
