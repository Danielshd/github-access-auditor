# github-access-auditor

[![CI](https://github.com/Danielshd/github-access-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/Danielshd/github-access-auditor/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A **read-only, least-privilege audit of a GitHub organization**. It maps who can access which repositories (through teams, direct grants and outside collaborators), applies eight access rules and writes a Markdown report plus CSV files you can open in a spreadsheet.

```bash
gh-access-audit --org my-company
# Audited my-company: 3 HIGH, 4 MEDIUM, 2 LOW
# Report: audit-my-company-2026-11-26/report.md
```

## Why I built it

GitHub access grows quietly. Someone creates an "everyone" team to unblock a new hire, a contractor gets write access "for a week", a developer is given admin on one repo directly. Years later nobody knows who can push to the payment service.

When I mapped a large GitHub Enterprise (many organizations, well over a thousand repositories) for a least-privilege project, the root cause of most over-permissioning was the same handful of patterns. Above all, **one catch-all team with write access to almost every repository**. This tool finds those patterns automatically, so the clean-up plan starts from data instead of guesses.

## What it checks

| Rule | Severity | What it means |
| --- | --- | --- |
| `BROAD_TEAM` | HIGH | A team with at least 5 members has write or higher on 50%+ of active repos (a catch-all team). Only checked when the org has 10+ active repos. |
| `OUTSIDE_COLLABORATOR_WRITE` | HIGH | Someone outside the org can push code. |
| `ORG_2FA_NOT_REQUIRED` | HIGH | The org does not require two-factor authentication. |
| `BASE_PERMISSION_TOO_BROAD` | HIGH / MEDIUM | Every member automatically gets write (HIGH) or read (MEDIUM) on every repo. |
| `TOO_MANY_OWNERS` | MEDIUM | More than 3 org owners. Owners can do anything, including deleting the org. |
| `TEAM_ADMIN_SPRAWL` | MEDIUM | A team is admin on more than 10 repos (admin can change secrets and branch protection). |
| `DIRECT_ADMIN_GRANT` | MEDIUM | A member has admin on a repo directly instead of through a team (hard to review and revoke). |
| `UNUSED_TEAM` | LOW | A team has repo access but no members, or members but no repo access. |

All limits are flags (`--max-owners`, `--broad-team-percent`, `--broad-team-min-members`, `--team-admin-limit`).

## Try it without a token

```bash
pip install .
gh-access-audit --demo
```

`--demo` audits a built-in fictional company, `acme-corp`, and produces this report:

| Severity | Rule | Subject | Detail |
| --- | --- | --- | --- |
| HIGH | `BROAD_TEAM` | all-engineers | 40 members have write or higher on 18 of 18 active repositories (100%). |
| HIGH | `ORG_2FA_NOT_REQUIRED` | acme-corp | Members can use the organization without two-factor authentication. |
| HIGH | `OUTSIDE_COLLABORATOR_WRITE` | contractor-jane | Outside collaborator with write access to: billing-api (write), payments-gateway (maintain). |
| MEDIUM | `BASE_PERMISSION_TOO_BROAD` | acme-corp | Every member gets 'read' on every repository by default. |
| MEDIUM | `DIRECT_ADMIN_GRANT` | dev20 | Direct admin (not through a team) on: billing-api. |
| MEDIUM | `TEAM_ADMIN_SPRAWL` | platform | Admin on 12 repositories (limit 10). |
| MEDIUM | `TOO_MANY_OWNERS` | acme-corp | 5 organization owners (limit 3): cto, dev01, dev02, it-admin, ex-employee. |
| LOW | `UNUSED_TEAM` | design | Has 2 members but no repository access. |
| LOW | `UNUSED_TEAM` | legacy-ci-bots | Has access to 2 repositories but no members. |

Each finding in the real report also has a recommendation column.

## How it works

```mermaid
flowchart LR
    A["GitHub REST API<br/>(GET only)"] --> B["collector.py<br/>builds a Snapshot"]
    B --> C["rules.py<br/>8 least-privilege rules"]
    C --> D["report.py"]
    D --> E["report.md<br/>(for people)"]
    D --> F["CSV files<br/>(for spreadsheets)"]
```

1. **Collect** (`collector.py`): reads the org settings, owners, members, outside collaborators, repositories, every team with its members and repository permissions, and each repository's direct collaborators. The result is one `Snapshot` object.
2. **Evaluate** (`rules.py`): every rule is a small function that takes the snapshot and returns findings. Rules don't call the API, so they are easy to test and to extend.
3. **Report** (`report.py`): writes `report.md` and four CSVs (`findings`, `members`, `team_access`, `direct_access`).

Separating "collect" from "evaluate" is the key design choice: the slow, API-heavy part runs once, and the rules are pure logic you can unit-test with a fake snapshot (that is also how `--demo` works).

## Safety by design

- **Read-only by construction:** the API client only has a `get` method, so a bug cannot change the org. A test checks there are no write methods.
- **Token handling:** the token is read from the `GITHUB_TOKEN` environment variable, never from a flag (flags end up in shell history), and is never printed in errors.
- **Pagination is host-pinned:** `Link` headers are only followed on `api.github.com`, so the token is never sent elsewhere.
- **Rate limits:** waits for short secondary limits (`Retry-After`) and stops with a clear message instead of hanging when the hourly limit is exhausted.
- **Nothing silently skipped:** if a check cannot run (no owner token for the 2FA setting, or `--skip-direct`), the report says so under *Not checked*; it never prints "No findings" for a check that did not run.
- **CSV injection protection:** cell values starting with `=`, `+`, `-` or `@` are prefixed with `'`, so a malicious team or repo name cannot run as a spreadsheet formula.

## Tech stack and why

| Technology | Why I chose it |
| --- | --- |
| **Python 3.11+** | Standard for IT and security automation; dataclasses keep the data model readable. |
| **httpx** | Timeouts, connection reuse and built-in `Link`-header parsing (`response.links`) for GitHub pagination. |
| **argparse, csv** (standard library) | No extra dependencies for the CLI and the CSV output. |
| **respx + pytest** | Fake GitHub API responses in tests: no token, no network, deterministic. |
| **ruff** | Lint and format, including bandit-style security rules. |
| **GitHub Actions** | CI on Python 3.11, 3.12 and 3.13; an example workflow runs the audit weekly. |

## Usage

### Token

Create a token that can **read** the organization:

- **Fine-grained token** (recommended), with the organization as resource owner: *Organization → Members: read* and *Repository → Metadata: read*. Add *Repository → Administration: read* if direct-collaborator lookups return 403.
- **Classic token:** scopes `read:org` and `repo` (needed to see private repositories).

Use an **org owner's** token if you want the 2FA check. GitHub only shows that setting to owners; with any other token the rule cannot run, and the report lists it under **Not checked** instead of silently passing.

```bash
export GITHUB_TOKEN=github_pat_...
gh-access-audit --org my-company --out ./audit
```

### Options

```text
--org ORG                    organization to audit
--demo                       audit the built-in fictional org instead
--out DIR                    output folder (default: audit-<org>-<date>)
--skip-direct                skip per-repo collaborator calls (faster for very large orgs);
                             OUTSIDE_COLLABORATOR_WRITE and DIRECT_ADMIN_GRANT then cannot run
                             and are listed under "Not checked" in the report
--max-owners N               default 3
--broad-team-percent N       default 50
--broad-team-min-members N   default 5
--team-admin-limit N         default 10
--fail-on high|medium|low|never
                             exit code 1 if a finding at this severity or above exists
--compare PREVIOUS_DIR       folder of an earlier run: also writes changes.md
                             (new and resolved findings, access added, removed or changed)
-v                           show progress
```

Exit codes: `0` audit done (no finding at the `--fail-on` level), `1` findings at or above `--fail-on`, `2` the audit could not run (missing token, API or network error).

### See what changed since the last run

```bash
gh-access-audit --org my-company --out ./audit-2026-12-22 --compare ./audit-2026-12-15
```

`changes.md` lists new and resolved findings, members who joined or left, and team or direct access that was added, removed or changed (for example `payments / billing-api: maintain → admin`). It reads the CSV files, so any earlier report folder works. Compare runs made with the same options: a run with `--skip-direct` has no direct-access rows to compare.

### Run it every week in GitHub Actions

[`examples/weekly-audit.yml`](examples/weekly-audit.yml) runs the audit every Monday, uploads the report as a build artifact and fails the run if there are HIGH findings. Copy it to `.github/workflows/` in a private admin repo and add an `AUDIT_TOKEN` secret.

## Run the tests

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest -q
```

## Project structure

```
gh_access_auditor/
├── cli.py        # command-line options, exit codes
├── github.py     # read-only API client: pagination, rate limits
├── collector.py  # builds the Snapshot (who has access to what)
├── rules.py      # the 8 least-privilege rules
├── report.py     # report.md + CSV files
├── diff.py       # --compare: changes.md between two runs
└── demo.py       # fictional org for --demo and tests
examples/weekly-audit.yml
tests/
```

## Limitations and next steps

- One organization per run (an enterprise-wide mode would loop over all orgs).
- Uses the REST API: about 2 calls per team plus 1 per repository. GraphQL would need fewer calls on huge orgs.
- Custom repository roles are mapped to their closest built-in permission.
- Next: map teams to identity-provider (SSO) groups to find access that bypasses the IdP.

## License

[MIT](LICENSE)
