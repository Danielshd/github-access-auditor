from dataclasses import replace

from gh_access_auditor.collector import Snapshot, Team
from gh_access_auditor.demo import demo_snapshot
from gh_access_auditor.rules import Thresholds, evaluate


def small_org(**changes) -> Snapshot:
    repos = [{"name": f"repo{i}", "archived": False} for i in range(12)]
    base = Snapshot(
        org="acme",
        settings={"default_repository_permission": "none", "two_factor_requirement_enabled": True},
        owners=["boss"],
        members=["boss", "a", "b"],
        outside_collaborators=[],
        repos=repos,
        teams=[Team("squad", "Squad", ["a", "b"], {"repo0": "write"})],
        direct_access={},
    )
    return replace(base, **changes)


def rules(findings):
    return {(f.rule, f.subject) for f in findings}


def test_demo_org_triggers_every_rule():
    found = rules(evaluate(demo_snapshot()))
    assert found == {
        ("BROAD_TEAM", "all-engineers"),
        ("ORG_2FA_NOT_REQUIRED", "acme-corp"),
        ("OUTSIDE_COLLABORATOR_WRITE", "contractor-jane"),
        ("BASE_PERMISSION_TOO_BROAD", "acme-corp"),
        ("DIRECT_ADMIN_GRANT", "dev20"),
        ("TEAM_ADMIN_SPRAWL", "platform"),
        ("TOO_MANY_OWNERS", "acme-corp"),
        ("UNUSED_TEAM", "design"),
        ("UNUSED_TEAM", "legacy-ci-bots"),
    }


def test_findings_are_sorted_high_first():
    severities = [f.severity for f in evaluate(demo_snapshot())]
    assert severities == sorted(severities, key=["HIGH", "MEDIUM", "LOW"].index)


def test_a_least_privilege_org_has_no_findings():
    assert evaluate(small_org()) == []


def test_unknown_2fa_setting_is_not_reported():
    snap = small_org(
        settings={"default_repository_permission": "none", "two_factor_requirement_enabled": None}
    )
    assert evaluate(snap) == []


def test_write_base_permission_is_high():
    snap = small_org(settings={"default_repository_permission": "write"})
    [finding] = evaluate(snap)
    assert (finding.rule, finding.severity) == ("BASE_PERMISSION_TOO_BROAD", "HIGH")


def test_broad_team_ignores_archived_repos_and_tiny_orgs():
    everyone = [f"u{i}" for i in range(10)]
    team = Team("all", "All", everyone, {f"repo{i}": "write" for i in range(12)})
    assert ("BROAD_TEAM", "all") in rules(evaluate(small_org(teams=[team])))

    tiny = small_org(repos=[{"name": "repo0"}], teams=[team])
    assert ("BROAD_TEAM", "all") not in rules(evaluate(tiny))


def test_read_only_team_is_not_broad():
    everyone = [f"u{i}" for i in range(10)]
    team = Team("readers", "Readers", everyone, {f"repo{i}": "read" for i in range(12)})
    assert evaluate(small_org(teams=[team])) == []


def test_thresholds_are_configurable():
    snap = small_org(owners=["boss", "a", "b"])
    assert evaluate(snap, Thresholds(max_owners=3)) == []
    assert rules(evaluate(snap, Thresholds(max_owners=2))) == {("TOO_MANY_OWNERS", "acme")}


def test_owner_with_direct_admin_is_not_flagged():
    snap = small_org(direct_access={"repo1": {"boss": "admin"}})
    assert evaluate(snap) == []


def test_outside_collaborator_with_read_is_fine():
    snap = small_org(outside_collaborators=["vendor"], direct_access={"repo1": {"vendor": "read"}})
    assert evaluate(snap) == []


def test_broad_team_percent_is_not_rounded_up():
    repos = [{"name": f"r{i}", "archived": False} for i in range(200)]
    members = [f"u{i}" for i in range(10)]
    just_below = Team("t", "T", members, {f"r{i}": "write" for i in range(99)})  # 49.5%
    at_limit = Team("t", "T", members, {f"r{i}": "write" for i in range(100)})  # 50%
    assert evaluate(small_org(repos=repos, teams=[just_below])) == []
    assert rules(evaluate(small_org(repos=repos, teams=[at_limit]))) == {("BROAD_TEAM", "t")}


def test_team_admin_limit_is_exclusive():
    ten = Team("ops", "Ops", ["a"], {f"repo{i}": "admin" for i in range(10)})
    eleven = Team("ops", "Ops", ["a"], {f"repo{i}": "admin" for i in range(11)})
    assert ("TEAM_ADMIN_SPRAWL", "ops") not in rules(evaluate(small_org(teams=[ten])))
    assert ("TEAM_ADMIN_SPRAWL", "ops") in rules(evaluate(small_org(teams=[eleven])))
