"""Risk-ranked Markdown summary and CSV evidence file."""

from __future__ import annotations

import csv
import time
from collections import Counter
from pathlib import Path

from . import __version__
from .checks import FAIL, NA, PASS, SEVERITY_WEIGHT, Finding
from .references import REFS, cite

SEV_ORDER = ["critical", "high", "medium", "low"]


def _md(s: str) -> str:
    return (s or "").replace("|", "\\|").replace("\n", " ")


def score(findings: list[Finding]) -> tuple[int, int, float]:
    """Severity-weighted share of applicable checks that pass."""
    got = sum(SEVERITY_WEIGHT[f.check.severity] for f in findings if f.result.status == PASS)
    possible = sum(SEVERITY_WEIGHT[f.check.severity] for f in findings if f.result.status in (PASS, FAIL))
    return got, possible, (100.0 * got / possible) if possible else 0.0


def ranked_failures(findings: list[Finding]) -> list[Finding]:
    fails = [f for f in findings if f.result.status == FAIL]
    return sorted(fails, key=lambda f: (SEV_ORDER.index(f.check.severity), f.check.id))


def counts(findings: list[Finding]) -> dict:
    c = Counter(f.result.status for f in findings)
    by_sev = Counter(f.check.severity for f in findings if f.result.status == FAIL)
    by_cat = {}
    for f in findings:
        by_cat.setdefault(f.check.category, Counter())[f.result.status] += 1
    return {"status": c, "fail_by_severity": by_sev, "by_category": by_cat}


def counts_text(findings: list[Finding], label: str = "") -> str:
    """Aggregate numbers only: safe to share without revealing anything about the host."""
    c = counts(findings)
    got, possible, pct = score(findings)
    lines = [f"BaselineAudit {__version__} aggregate results" + (f" ({label})" if label else ""),
             f"checks: {len(findings)}  pass: {c['status'][PASS]}  fail: {c['status'][FAIL]}  "
             f"n/a: {c['status'][NA]}",
             "failed by severity: " + ", ".join(f"{s} {c['fail_by_severity'][s]}" for s in SEV_ORDER),
             f"weighted score: {pct:.1f}% ({got}/{possible} severity points)",
             "by category (pass/fail/n/a): " + "; ".join(
                 f"{cat} {v[PASS]}/{v[FAIL]}/{v[NA]}" for cat, v in c["by_category"].items())]
    return "\n".join(lines) + "\n"


def markdown(findings: list[Finding], target: str, os_name: str, when: float | None = None) -> str:
    when = when if when is not None else time.time()
    c = counts(findings)
    got, possible, pct = score(findings)
    lines = [f"# BaselineAudit report: {target}", "",
             "| | |", "|---|---|",
             f"| Target | {_md(target)} |",
             f"| Operating system | {_md(os_name) or 'unknown'} |",
             f"| Audited | {time.strftime('%Y-%m-%d %H:%M %z', time.localtime(when))} |",
             f"| Tool | BaselineAudit {__version__} (read-only: nothing on the target was changed) |", "",
             "## Summary", "",
             f"- Checks: **{len(findings)}**: **{c['status'][PASS]} pass**, **{c['status'][FAIL]} fail**, "
             f"{c['status'][NA]} not applicable",
             "- Failed by severity: " + ", ".join(f"{s} **{c['fail_by_severity'][s]}**" for s in SEV_ORDER),
             f"- Weighted score: **{pct:.1f}%** ({got} of {possible} severity points on applicable checks; "
             "critical = 10, high = 7, medium = 4, low = 2)", ""]

    fails = ranked_failures(findings)
    lines += ["## Failed checks, highest risk first", ""]
    if fails:
        lines += ["| # | ID | Severity | Check | Key evidence | Fix |", "|---:|---|---|---|---|---|"]
        for i, f in enumerate(fails, 1):
            ev = f.result.evidence[0] if f.result.evidence else f.result.note
            lines.append(f"| {i} | {f.check.id} | {f.check.severity} | {_md(f.check.title)} | `{_md(ev)}` | "
                         f"{_md(f.check.remediation)} |")
        lines.append("")
        for f in fails:
            lines += [f"### {f.check.id}: {f.check.title} ({f.check.severity})", "", "Evidence:", ""]
            lines += [f"- `{_md(e)}`" for e in f.result.evidence]
            if f.result.note:
                lines.append(f"- Note: {f.result.note}")
            lines += ["", f"Fix: {f.check.remediation}", "",
                      f"Guidance: {', '.join(cite(r) for r in f.check.refs)}. "
                      f"NIST SP 800-53 control(s): {f.check.nist}.", ""]
    else:
        lines += ["None.", ""]

    lines += ["## Passed checks", "", "| ID | Severity | Check | Evidence |", "|---|---|---|---|"]
    for f in findings:
        if f.result.status == PASS:
            ev = "; ".join(f.result.evidence[:2])
            lines.append(f"| {f.check.id} | {f.check.severity} | {_md(f.check.title)} | `{_md(ev)}` |")
    lines += ["", "## Not applicable", "", "| ID | Check | Why |", "|---|---|---|"]
    for f in findings:
        if f.result.status == NA:
            lines.append(f"| {f.check.id} | {_md(f.check.title)} | {_md(f.result.note)} |")
    lines += ["", "---", "*Checks are inspired by public hardening guidance (listed in the project README); "
              "the wording and thresholds are BaselineAudit's own.*", ""]
    return "\n".join(lines)


CSV_COLUMNS = ["check_id", "category", "severity", "status", "title", "evidence", "note", "remediation",
               "nist_800_53", "guidance"]


def write_csv(findings: list[Finding], path: Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(CSV_COLUMNS)
        for f in findings:
            w.writerow([f.check.id, f.check.category, f.check.severity, f.result.status, f.check.title,
                        " | ".join(f.result.evidence), f.result.note, f.check.remediation, f.check.nist,
                        "; ".join(REFS[r][0] for r in f.check.refs)])


def read_csv(path: Path) -> dict[str, dict]:
    with open(path, newline="", encoding="utf-8") as fh:
        return {row["check_id"]: row for row in csv.DictReader(fh)}


def compare(before: dict[str, dict], after: dict[str, dict], names=("before", "after")) -> str:
    """Side-by-side status of two audits (e.g. clean image vs weakened image)."""
    lines = [f"| ID | Severity | Check | {names[0]} | {names[1]} |", "|---|---|---|---|---|"]
    changed = evidence_only = 0
    for cid in sorted(set(before) | set(after), key=lambda x: (x.split("-")[0], x)):
        b, a = before.get(cid, {}), after.get(cid, {})
        sb, sa = b.get("status", "-"), a.get("status", "-")
        mark = "" if sb == sa else " ←"
        if sb == sa and b.get("evidence") != a.get("evidence"):
            mark = " (evidence changed)"
            evidence_only += 1
        changed += sb != sa
        row = a or b
        lines.append(f"| {cid} | {row['severity']} | {_md(row['title'])} | {sb} | {sa}{mark} |")
    return "\n".join(lines) + (f"\n\n{changed} check(s) changed status; {evidence_only} more kept their "
                                f"status but the evidence changed.\n")
