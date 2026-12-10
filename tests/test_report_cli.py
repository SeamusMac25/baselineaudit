import csv
import os
import re
from pathlib import Path

from baselineaudit import checks, cli, report
from baselineaudit.fs import TarFS

PKG = Path(__file__).resolve().parents[1] / "baselineaudit"


def _findings(tar):
    return checks.run_checks(TarFS([str(tar)]))


def test_failures_ranked_by_severity(fixture_tars):
    fails = report.ranked_failures(_findings(fixture_tars["weak"]))
    sev = [f.check.severity for f in fails]
    assert sev == sorted(sev, key=report.SEV_ORDER.index)
    assert sev[0] == "critical"


def test_score(fixture_tars):
    got, possible, pct = report.score(_findings(fixture_tars["hardened"]))
    assert got == possible and pct == 100.0
    got, possible, pct = report.score(_findings(fixture_tars["weak"]))
    assert got == 0 and pct == 0.0


def test_markdown_sections(fixture_tars):
    md = report.markdown(_findings(fixture_tars["weak"]), "weak fixture", "Fixture Linux (weakened)", when=0)
    for h in ("## Summary", "## Failed checks, highest risk first", "## Passed checks", "## Not applicable"):
        assert h in md
    assert "**27 fail**" in md and "Fix:" in md and "NIST SP 800-53" in md
    first = re.search(r"^\| 1 \| (\S+) \| critical", md, re.M)
    assert first is not None


def test_csv_evidence(tmp_path, fixture_tars):
    path = tmp_path / "e.csv"
    report.write_csv(_findings(fixture_tars["weak"]), path)
    rows = list(csv.DictReader(open(path)))
    assert len(rows) == 28 and list(rows[0]) == report.CSV_COLUMNS
    acc01 = next(r for r in rows if r["check_id"] == "ACC-01")
    assert acc01["status"] == "fail" and "toor" in acc01["evidence"]


def test_counts_text_has_no_paths_or_names(fixture_tars):
    text = report.counts_text(_findings(fixture_tars["weak"]))
    assert not re.search(r"/(etc|usr|srv|home|root|var)\b", text)
    assert "toor" not in text and "pass: 0" in text and "fail: 27" in text


def test_cli_audit_image_and_compare(tmp_path, fixture_tars, capsys):
    for name, tar in fixture_tars.items():
        assert cli.main(["audit", "--image", str(tar), "--out", str(tmp_path / name), "--name", name]) == 0
        assert (tmp_path / name / "report.md").exists() and (tmp_path / name / "evidence.csv").exists()
    cli.main(["compare", str(tmp_path / "hardened/evidence.csv"), str(tmp_path / "weak/evidence.csv")])
    out = capsys.readouterr().out
    assert "27 check(s) changed status;" in out


def test_cli_fail_on_exit_code(tmp_path, fixture_tars):
    assert cli.main(["audit", "--image", str(fixture_tars["weak"]), "--out", str(tmp_path), "--fail-on", "high"]) == 2
    assert cli.main(["audit", "--image", str(fixture_tars["hardened"]), "--out", str(tmp_path),
                     "--fail-on", "low"]) == 0


def test_cli_counts_only_writes_nothing(tmp_path, fixture_tars, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cli.main(["audit", "--image", str(fixture_tars["weak"]), "--counts-only"])
    assert "fail: 27" in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []


def test_cli_root_directory(tmp_path, capsys):
    import fixturelib
    root = fixturelib.build_dir("weak", tmp_path)
    cli.main(["audit", "--root", str(root), "--out", str(tmp_path / "o")])
    assert "fail:" in capsys.readouterr().out


def test_list_checks(capsys):
    cli.main(["list-checks"])
    assert len([ln for ln in capsys.readouterr().out.splitlines() if re.match(r"^\| [A-Z]+-\d\d", ln)]) == 28


# ------------------------------------------------------------- read-only guarantees
FORBIDDEN_IMPORTS = ["socket", "urllib", "http", "subprocess", "shutil", "smtplib", "ftplib", "requests"]
FORBIDDEN_CALLS = [r"os\.(chmod|chown|remove|unlink|rename|replace|rmdir|makedirs|mkdir|symlink|link|system)\b",
                   r"\.extractall\(", r"\.extract\(", r"\bexec\(", r"\beval\("]


def test_no_network_or_process_imports():
    for f in PKG.glob("*.py"):
        src = f.read_text()
        for mod in FORBIDDEN_IMPORTS:
            assert not re.search(rf"^\s*(import|from)\s+{mod}\b", src, re.M), f"{f.name}: {mod}"


def test_no_modifying_calls_in_audit_code():
    for f in PKG.glob("*.py"):
        if f.name in ("cli.py", "report.py"):        # these write the report to --out only
            continue
        src = f.read_text()
        for pat in FORBIDDEN_CALLS:
            assert not re.search(pat, src), f"{f.name}: {pat}"
        assert not re.search(r"open\([^)]*['\"][wa+]", src), f"{f.name} opens a file for writing"


def test_audit_leaves_target_unchanged(tmp_path):
    import fixturelib
    root = fixturelib.build_dir("weak", tmp_path / "t")

    def snapshot():
        out = {}
        for dp, dn, fn in os.walk(root):
            for n in dn + fn:
                p = os.path.join(dp, n)
                s = os.lstat(p)
                out[p] = (s.st_mode, s.st_size, s.st_mtime_ns)
        return out
    before = snapshot()
    cli.main(["audit", "--root", str(root), "--out", str(tmp_path / "out")])
    assert snapshot() == before
