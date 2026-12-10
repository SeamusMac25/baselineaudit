"""Command-line interface.

    python -m baselineaudit audit                         # the live host, read-only
    python -m baselineaudit audit --root ./rootfs         # an unpacked tree or fixture
    python -m baselineaudit audit --image layer1.tar layer2.tar   # container image layers
    python -m baselineaudit audit --counts-only           # aggregate numbers only (shareable)
    python -m baselineaudit compare clean.csv weak.csv    # what changed between two audits
    python -m baselineaudit list-checks
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from . import __version__, checks, parsers, report
from .fs import open_fs
from .references import cite


def cmd_audit(a) -> int:
    t0 = time.perf_counter()
    fs = open_fs(a.root, a.image)
    label = a.name or fs.label
    findings = checks.run_checks(fs, skip=tuple(a.skip or ()))
    elapsed = time.perf_counter() - t0
    if a.counts_only:
        print(report.counts_text(findings, a.name or ""), end="")
        return 0
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    md = report.markdown(findings, label, parsers.os_release(fs).get("PRETTY_NAME", ""))
    (out / "report.md").write_text(md, encoding="utf-8")
    report.write_csv(findings, out / "evidence.csv")
    print(report.counts_text(findings, label), end="")
    print(f"audit time (load + checks): {elapsed:.2f}s\nwrote {out / 'report.md'} and {out / 'evidence.csv'}")
    if a.fail_on:
        worst = {f.check.severity for f in findings if f.result.status == checks.FAIL}
        rank = report.SEV_ORDER.index(a.fail_on)
        if any(report.SEV_ORDER.index(s) <= rank for s in worst):
            return 2
    return 0


def cmd_compare(a) -> int:
    names = (a.names[0], a.names[1]) if a.names else (Path(a.before).stem, Path(a.after).stem)
    print(report.compare(report.read_csv(Path(a.before)), report.read_csv(Path(a.after)), names), end="")
    return 0


def cmd_list(a) -> int:
    print("| ID | Category | Severity | Check | NIST SP 800-53 | Inspired by |")
    print("|---|---|---|---|---|---|")
    for c in checks.REGISTRY:
        print(f"| {c.id} | {c.category} | {c.severity} | {c.title} | {c.nist} | "
              f"{', '.join(cite(r) for r in c.refs)} |")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="baselineaudit", description="Read-only Linux hardening checker.")
    p.add_argument("--version", action="version", version=f"baselineaudit {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("audit", help="audit the live host, a directory tree, or image layers")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--root", default="/", help="root directory to audit (default: / = this host)")
    g.add_argument("--image", nargs="+", metavar="LAYER_TAR",
                   help="container image layer tarballs, lowest layer first")
    s.add_argument("--out", default="output/audit", help="folder for report.md and evidence.csv")
    s.add_argument("--name", help="label for the target in the report")
    s.add_argument("--skip", nargs="*", help="paths to leave out of the filesystem scans (WW checks)")
    s.add_argument("--counts-only", action="store_true",
                   help="print aggregate pass/fail counts only and write no files")
    s.add_argument("--fail-on", choices=report.SEV_ORDER,
                   help="exit with status 2 if any check of this severity or worse fails (for CI)")
    s.set_defaults(func=cmd_audit)

    s = sub.add_parser("compare", help="compare two evidence.csv files")
    s.add_argument("before")
    s.add_argument("after")
    s.add_argument("--names", nargs=2, metavar=("BEFORE", "AFTER"))
    s.set_defaults(func=cmd_compare)

    s = sub.add_parser("list-checks", help="print the check catalogue as a Markdown table")
    s.set_defaults(func=cmd_list)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
