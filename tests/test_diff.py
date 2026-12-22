from dataclasses import replace

from gh_access_auditor.cli import main
from gh_access_auditor.demo import demo_snapshot
from gh_access_auditor.diff import compare, summary_line
from gh_access_auditor.report import write_reports
from gh_access_auditor.rules import evaluate


def write_run(snap, path):
    write_reports(snap, evaluate(snap), path)
    return path


def by_title(changes):
    return {c.title: c for c in changes}


def test_same_snapshot_has_no_changes(tmp_path):
    snap = demo_snapshot()
    before = write_run(snap, tmp_path / "before")
    now = write_run(snap, tmp_path / "now")
    changes = compare(before, now)
    assert not any(changes)
    assert summary_line(changes).startswith("0 new findings, 0 resolved")


def test_detects_access_and_member_changes(tmp_path):
    old = demo_snapshot()
    new = demo_snapshot()
    payments = next(t for t in new.teams if t.slug == "payments")
    payments.repos["billing-api"] = "admin"  # permission raised
    payments.repos["analytics"] = "read"  # new grant
    new = replace(
        new,
        members=[m for m in new.members if m != "ex-employee"],
        owners=[o for o in new.owners if o != "ex-employee"],
        direct_access={k: v for k, v in new.direct_access.items() if k != "docs-site"},
    )
    changes = by_title(compare(write_run(old, tmp_path / "a"), write_run(new, tmp_path / "b")))

    assert changes["Team access"].added == [("payments / analytics", "read")]
    assert changes["Team access"].changed == [("payments / billing-api", "maintain", "admin")]
    assert changes["Members"].removed == [("ex-employee", "owner")]
    assert changes["Direct access"].removed == [("docs-site / auditor-bob", "read")]


def test_cli_compare_shows_resolved_finding(tmp_path, capsys):
    before, now = tmp_path / "before", tmp_path / "now"
    assert main(["--demo", "--out", str(before)]) == 0
    capsys.readouterr()
    # a higher owner limit makes TOO_MANY_OWNERS go away, as if owners had been cleaned up
    assert main(["--demo", "--out", str(now), "--max-owners", "10", "--compare", str(before)]) == 0
    out = capsys.readouterr().out
    assert "0 new findings, 1 resolved" in out
    report = (now / "changes.md").read_text()
    assert "- Resolved: TOO_MANY_OWNERS / acme-corp (was MEDIUM)" in report


def test_cli_compare_needs_an_existing_report_folder(tmp_path, capsys):
    assert main(["--demo", "--out", str(tmp_path / "now"), "--compare", str(tmp_path / "missing")]) == 2
    assert "not a report folder" in capsys.readouterr().err
    assert not (tmp_path / "now").exists()  # failed before doing any work


def test_cli_compare_refuses_to_overwrite_the_previous_run(tmp_path, capsys):
    assert main(["--demo", "--out", str(tmp_path)]) == 0
    assert main(["--demo", "--out", str(tmp_path), "--compare", str(tmp_path)]) == 2
    assert "must be different folders" in capsys.readouterr().err
