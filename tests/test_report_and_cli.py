import csv
from datetime import UTC, datetime

import httpx
import respx

from gh_access_auditor.cli import main
from gh_access_auditor.demo import demo_snapshot
from gh_access_auditor.github import API_URL
from gh_access_auditor.report import markdown, safe_cell, write_reports
from gh_access_auditor.rules import Finding, evaluate


def test_write_reports_creates_all_files(tmp_path):
    snap = demo_snapshot()
    paths = write_reports(snap, evaluate(snap), tmp_path)
    assert sorted(p.name for p in paths) == [
        "direct_access.csv",
        "findings.csv",
        "members.csv",
        "report.md",
        "team_access.csv",
    ]
    with (tmp_path / "members.csv").open() as fh:
        roles = {row["login"]: row["role"] for row in csv.DictReader(fh)}
    assert roles["cto"] == "owner"
    assert roles["dev05"] == "member"


def test_csv_cells_cannot_become_formulas():
    assert safe_cell("=HYPERLINK(evil)") == "'=HYPERLINK(evil)"
    assert safe_cell("@SUM(1)") == "'@SUM(1)"
    assert safe_cell("normal-team") == "normal-team"
    assert safe_cell(5) == 5


def test_markdown_escapes_table_characters():
    finding = Finding("LOW", "UNUSED_TEAM", "a|b", "line1\nline2", "fix")
    text = markdown(demo_snapshot(), [finding], now=datetime(2026, 1, 1, tzinfo=UTC))
    assert "a\\|b" in text
    assert "line1 line2" in text
    assert "Generated 2026-01-01 00:00 UTC" in text


def test_cli_demo_writes_report(tmp_path, capsys):
    assert main(["--demo", "--out", str(tmp_path)]) == 0
    assert (tmp_path / "report.md").exists()
    assert "3 HIGH, 4 MEDIUM, 2 LOW" in capsys.readouterr().out


def test_cli_fail_on_high_returns_1_for_ci(tmp_path):
    assert main(["--demo", "--out", str(tmp_path), "--fail-on", "high"]) == 1


def test_cli_needs_a_token(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert main(["--org", "acme", "--out", str(tmp_path)]) == 2
    assert "GITHUB_TOKEN" in capsys.readouterr().err


@respx.mock
def test_cli_reports_api_errors_cleanly(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    respx.get(f"{API_URL}/orgs/acme").mock(return_value=httpx.Response(404))
    assert main(["--org", "acme", "--out", str(tmp_path)]) == 2
    assert "HTTP 404" in capsys.readouterr().err


def test_skipped_checks_are_reported_never_silent(tmp_path, capsys):
    from dataclasses import replace

    snap = replace(
        demo_snapshot(), direct_access={}, skipped_checks=["DIRECT checks: --skip-direct was used"]
    )
    write_reports(snap, [], tmp_path)
    report = (tmp_path / "report.md").read_text()
    assert "## Not checked" in report
    assert "No findings in the checks that ran" in report
    assert "Access looks least-privilege" not in report


@respx.mock
def test_cli_skip_direct_prints_what_was_not_checked(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    for path, body in [
        ("/orgs/acme", {"two_factor_requirement_enabled": True, "default_repository_permission": "none"}),
        ("/orgs/acme/members", []),
        ("/orgs/acme/outside_collaborators", [{"login": "vendor"}]),
        ("/orgs/acme/repos", [{"name": "api"}]),
        ("/orgs/acme/teams", []),
    ]:
        respx.get(f"{API_URL}{path}").mock(return_value=httpx.Response(200, json=body))
    assert main(["--org", "acme", "--out", str(tmp_path), "--skip-direct"]) == 0
    assert "Not checked: OUTSIDE_COLLABORATOR_WRITE" in capsys.readouterr().out


@respx.mock
def test_cli_network_errors_exit_2_not_1(monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    respx.get(f"{API_URL}/orgs/acme").mock(side_effect=httpx.ConnectTimeout(""))
    assert main(["--org", "acme", "--out", str(tmp_path)]) == 2


def test_cli_fail_on_levels_and_thresholds(tmp_path):
    # demo has HIGH, MEDIUM and LOW findings
    assert main(["--demo", "--out", str(tmp_path), "--fail-on", "low"]) == 1
    assert main(["--demo", "--out", str(tmp_path), "--fail-on", "medium"]) == 1
    # raising the owner limit removes TOO_MANY_OWNERS from the report
    main(["--demo", "--out", str(tmp_path), "--max-owners", "10"])
    assert "TOO_MANY_OWNERS" not in (tmp_path / "report.md").read_text()
