import time

import httpx
import pytest
import respx

from gh_access_auditor.github import API_URL, GitHubClient, GitHubError


@pytest.fixture
def gh():
    return GitHubClient("test-token")


@respx.mock
def test_paginate_follows_link_headers(gh):
    respx.get(f"{API_URL}/orgs/acme/members", params={"page": "2"}).mock(
        return_value=httpx.Response(200, json=[{"login": "b"}])
    )
    first = respx.get(f"{API_URL}/orgs/acme/members").mock(
        return_value=httpx.Response(
            200,
            json=[{"login": "a"}],
            headers={"Link": f'<{API_URL}/orgs/acme/members?per_page=100&page=2>; rel="next"'},
        )
    )
    assert [u["login"] for u in gh.paginate("/orgs/acme/members")] == ["a", "b"]
    request = first.calls[0].request
    assert request.headers["Authorization"] == "Bearer test-token"
    assert request.url.params["per_page"] == "100"


@respx.mock
def test_paginate_refuses_other_hosts(gh):
    respx.get(f"{API_URL}/orgs/acme/teams").mock(
        return_value=httpx.Response(200, json=[], headers={"Link": '<https://evil.example/x>; rel="next"'})
    )
    with pytest.raises(GitHubError, match="different host"):
        gh.paginate("/orgs/acme/teams")


@respx.mock
def test_secondary_rate_limit_waits_and_retries(gh, monkeypatch):
    slept = []
    monkeypatch.setattr("gh_access_auditor.github.time.sleep", slept.append)
    respx.get(f"{API_URL}/orgs/acme").mock(
        side_effect=[httpx.Response(403, headers={"Retry-After": "2"}), httpx.Response(200, json={})]
    )
    assert gh.get("/orgs/acme") == {}
    assert slept == [2.0]


@respx.mock
def test_long_rate_limit_reset_stops_instead_of_hanging(gh):
    reset = str(int(time.time()) + 3600)
    respx.get(f"{API_URL}/orgs/acme").mock(
        return_value=httpx.Response(403, headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset})
    )
    with pytest.raises(GitHubError, match="rate limit"):
        gh.get("/orgs/acme")


@respx.mock
def test_permission_errors_are_reported_without_the_token(gh):
    respx.get(f"{API_URL}/orgs/acme").mock(return_value=httpx.Response(403, json={"message": "nope"}))
    with pytest.raises(GitHubError) as err:
        gh.get("/orgs/acme")
    assert "HTTP 403" in str(err.value)
    assert "test-token" not in str(err.value)


def test_client_has_no_write_methods(gh):
    assert not any(hasattr(gh, name) for name in ("post", "put", "patch", "delete"))


@respx.mock
def test_rate_limit_retries_then_gives_up_without_a_useless_last_sleep(gh, monkeypatch):
    slept = []
    monkeypatch.setattr("gh_access_auditor.github.time.sleep", slept.append)
    respx.get(f"{API_URL}/orgs/acme").mock(return_value=httpx.Response(429, headers={"Retry-After": "1"}))
    with pytest.raises(GitHubError, match="rate limit"):
        gh.get("/orgs/acme")
    assert slept == [1.0, 1.0]  # 3 attempts, 2 waits


@respx.mock
def test_redirects_are_errors_not_data(gh):
    respx.get(f"{API_URL}/orgs/old-name").mock(
        return_value=httpx.Response(301, json={"message": "Moved Permanently"})
    )
    with pytest.raises(GitHubError, match="renamed"):
        gh.get("/orgs/old-name")
