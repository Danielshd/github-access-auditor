import httpx
import respx

from gh_access_auditor.collector import collect, permission_of
from gh_access_auditor.github import API_URL, GitHubClient


def test_permission_of_understands_role_names_and_flags():
    assert permission_of({"role_name": "push"}) == "write"
    assert permission_of({"role_name": "maintain"}) == "maintain"
    assert permission_of({"permissions": {"admin": True, "push": True, "pull": True}}) == "admin"
    assert permission_of({"role_name": "custom-security", "permissions": {"pull": True}}) == "read"


@respx.mock
def test_collect_builds_a_full_snapshot():
    def route(path, json, **params):
        respx.get(f"{API_URL}{path}", params=params or None).mock(return_value=httpx.Response(200, json=json))

    route("/orgs/acme/members", [{"login": "owner1"}], role="admin")
    route("/orgs/acme", {"default_repository_permission": "none", "two_factor_requirement_enabled": True})
    route("/orgs/acme/members", [{"login": "owner1"}, {"login": "dev1"}])
    route("/orgs/acme/outside_collaborators", [{"login": "vendor"}])
    route("/orgs/acme/repos", [{"name": "api", "visibility": "private"}, {"name": "old", "archived": True}])
    route("/orgs/acme/teams", [{"slug": "backend", "name": "Backend"}])
    route("/orgs/acme/teams/backend/members", [{"login": "dev1"}])
    route("/orgs/acme/teams/backend/repos", [{"name": "api", "role_name": "push"}])
    route("/repos/acme/api/collaborators", [{"login": "vendor", "role_name": "triage"}])
    route("/repos/acme/old/collaborators", [])

    snap = collect(GitHubClient("t"), "acme")

    assert snap.owners == ["owner1"]
    assert snap.members == ["dev1", "owner1"]
    assert snap.outside_collaborators == ["vendor"]
    assert snap.active_repos == ["api"]
    assert snap.teams[0].members == ["dev1"]
    assert snap.teams[0].repos == {"api": "write"}
    assert snap.direct_access == {"api": {"vendor": "triage"}}  # empty repos are left out
    assert snap.settings["default_repository_permission"] == "none"


@respx.mock
def test_collect_can_skip_per_repo_calls():
    for path, body in [
        ("/orgs/acme", {}),
        ("/orgs/acme/members", []),
        ("/orgs/acme/outside_collaborators", []),
        ("/orgs/acme/repos", [{"name": "api"}]),
        ("/orgs/acme/teams", []),
    ]:
        respx.get(f"{API_URL}{path}").mock(return_value=httpx.Response(200, json=body))
    collaborators = respx.get(f"{API_URL}/repos/acme/api/collaborators")

    snap = collect(GitHubClient("t"), "acme", include_direct=False)

    assert snap.direct_access == {}
    assert not collaborators.called
