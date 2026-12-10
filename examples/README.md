# Example output

Everything in this folder was produced by running the code, not written by hand.

| Path | Made by |
|---|---|
| `lab/<image>/report.md`, `evidence.csv`, `summary.txt` | `lab/run_lab.sh`: audits of three official images and a Debian server image before and after deliberate weakening |
| `lab/compare-server-vs-weakened.md` | `python -m baselineaudit compare` on the two Debian server audits |
| `lab/image-sources.txt` | the exact image digests and package versions that were audited |
| `lab/live-box-counts.txt` | `python -m baselineaudit audit --counts-only` on the build VM: aggregate counts only, nothing that identifies the machine |
| `fixtures/<name>/...` | audits of the test fixtures (`tests/fixtures/hardened` and `tests/fixtures/weak`) |
| `fixtures/compare-hardened-vs-weak.md` | `compare` of the two fixture audits |

The image layers themselves are not in the repo (they are large and belong to
their publishers). `lab/run_lab.sh` downloads the same ones again.
