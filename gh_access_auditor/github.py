"""Minimal read-only GitHub REST API client."""

from __future__ import annotations

import time

import httpx

API_URL = "https://api.github.com"
MAX_WAIT = 60  # seconds we are willing to wait for a rate-limit reset
ATTEMPTS = 3


class GitHubError(RuntimeError):
    """GitHub returned an error. The message never contains the token."""


class GitHubClient:
    """Only implements GET, so the auditor cannot change anything in the org."""

    def __init__(self, token: str, base_url: str = API_URL, http: httpx.Client | None = None):
        self.base_url = base_url.rstrip("/")
        self._http = http or httpx.Client(
            base_url=self.base_url,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "github-access-auditor",
            },
            timeout=httpx.Timeout(30.0, connect=10.0),
        )

    def get(self, path: str, params: dict | None = None):
        return self._request(path, params).json()

    def paginate(self, path: str, params: dict | None = None) -> list:
        """Follow `Link: rel="next"` headers until every page is read."""
        items: list = []
        url: str | None = path
        params = {"per_page": 100, **(params or {})}
        while url:
            response = self._request(url, params)
            items.extend(response.json())
            url = response.links.get("next", {}).get("url")
            if url and not url.startswith(self.base_url + "/"):
                raise GitHubError("Refusing to follow a pagination link to a different host")
            params = None  # the next link already contains the query string
        return items

    def _request(self, url: str, params: dict | None) -> httpx.Response:
        for attempt in range(1, ATTEMPTS + 1):
            response = self._http.get(url, params=params)
            wait = rate_limit_wait(response)
            if wait is None:
                break
            if wait > MAX_WAIT or attempt == ATTEMPTS:
                raise GitHubError(f"GitHub rate limit reached; it resets in {int(wait)} seconds")
            time.sleep(wait)
        path = response.request.url.path
        if response.status_code in (301, 302, 307, 308):
            raise GitHubError(f"GET {path} was moved (was the organization or repository renamed?)")
        if not response.is_success:
            raise GitHubError(f"GET {path} failed with HTTP {response.status_code}")
        return response


def rate_limit_wait(response: httpx.Response) -> float | None:
    """Seconds to wait if this response is a rate-limit response, otherwise None."""
    if response.status_code not in (403, 429):
        return None
    if "Retry-After" in response.headers:  # secondary rate limit
        return float(response.headers["Retry-After"])
    if response.headers.get("X-RateLimit-Remaining") == "0":
        reset = float(response.headers.get("X-RateLimit-Reset", time.time() + 60))
        return max(reset - time.time(), 1.0)
    return None  # a normal "forbidden": missing scope or permission
