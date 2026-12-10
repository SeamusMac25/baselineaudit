# BaselineAudit

[![tests](https://github.com/SeamusMac25/baselineaudit/actions/workflows/tests.yml/badge.svg)](https://github.com/SeamusMac25/baselineaudit/actions/workflows/tests.yml)

**A read-only Linux hardening checker: 28 checks with evidence, a fix for each, a severity, and a risk-ranked report an auditor can read.**

BaselineAudit looks at a Linux system's configuration: SSH server settings, permissions on sensitive files, accounts and password policy, sudo rules, installed and listening services, update settings, the firewall, world-writable and setuid files, and ASLR. For each check it reports **pass**, **fail** or **not applicable**, along with the exact evidence (file, line, mode or owner), a remediation step and a severity. The output is a Markdown report with the failures ranked by risk, plus a CSV evidence file for a spreadsheet or a GRC tool.

It can audit three kinds of target, all **read-only**:

- the machine it runs on (`/`);
- any directory tree with `--root`, such as an unpacked image or a mounted disk;
- container image layers with `--image` (`docker save` / OCI layer tarballs), read straight from the tar headers, so real file owners and modes are kept and nothing is extracted.

It never changes the target and never connects to any other host. Tests enforce both.

Built with AI agents directed by Seamus McNamara.

Python 3.10+ standard library only, with no third-party runtime dependencies. pytest is used for the tests.

---

## Why this matters

- **Hardening is a daily IT and security task.** "Is SSH root login off? Who can read `/etc/shadow`? Does anyone have passwordless sudo?" These are the questions behind CIS Benchmarks, audits and help-desk escalations.
- **Evidence, not just a score.** Every result says *which file and line* or *which mode and owner* it is based on, so an auditor or the next admin can verify it in seconds.
- **Mapped to controls.** Each check lists the related NIST SP 800-53 control (AC-6 least privilege, IA-5 authenticator management, SI-2 flaw remediation, ...), which is how GRC teams track them.
- **Safe to run.** It only reads. A test snapshots a target before and after an audit and requires them to be identical. Another test fails if the package imports networking or process modules.

## How it works

```text
 target                     fs.py                        checks.py (+ parsers.py)            report.py
┌──────────────────┐      ┌──────────────────────┐      ┌───────────────────────────┐      ┌─────────────────────────┐
│ live host  /     │      │ one read-only view:  │      │ 28 checks, each returns   │      │ report.md: failures     │
│ directory --root │─────▶│ read, stat, list,    │─────▶│ pass / fail / n/a +       │─────▶│ ranked by severity,     │
│ image  --image   │      │ walk; symlinks stay  │      │ evidence, using parsers   │      │ fixes, guidance links   │
│ (layer tarballs) │      │ inside the target    │      │ for sshd_config, sudoers, │      │ evidence.csv: one row   │
└──────────────────┘      └──────────────────────┘      │ PAM, dpkg/apk, sysctl ... │      │ per check               │
                                                         └───────────────────────────┘      └─────────────────────────┘
```

1. **A read-only view of the target** (`fs.py`). `DirFS` reads a directory. `TarFS` reads image layers in order, applying Docker/OCI "whiteout" files the way a container runtime does. Symlinks are resolved *inside* the target, so a link to `/etc/shadow` in an image can never make the tool read the auditor's own `/etc/shadow`.
2. **Parsers** (`parsers.py`) understand the files the checks need. `sshd_config` is parsed the way OpenSSH does it: first value wins, `Include` is followed, and `Match` blocks are skipped for global settings. sudoers handles `@includedir`, skips file names with a dot, and joins continuation lines. The parsers also read the PAM stacks, `pwquality.conf`, `faillock.conf`, the dpkg and apk package databases, sysctl files (or `/proc/sys` on a live host) and `/proc/net/tcp`.
3. **Checks** (`checks.py`). Each is a small function with an ID, severity, remediation text, guidance references and NIST control IDs. When something can't be judged, it reports **n/a with the reason**, for example "no SSH server installed" or "/etc/shadow not readable by this user (run as root)", rather than guessing.
4. **Report** (`report.py`). The Markdown report has a summary, failures ranked critical → high → medium → low, each failure's evidence and fix, then the passed and n/a checks. The CSV has one row per check. A weighted score (critical 10, high 7, medium 4, low 2 points) summarizes it in one number.

## Checks

| ID | Check | Severity | NIST SP 800-53 | Inspired by |
|---|---|---|---|---|
| SSH-01 | SSH does not allow direct root login | high | AC-6, IA-2 | CIS, sshd_config(5), NIST 800-123 |
| SSH-02 | SSH password logins are disabled (keys only) | medium | IA-2, IA-5 | CIS, sshd_config(5), NIST 800-63B-4 |
| SSH-03 | SSH refuses accounts with empty passwords | critical | IA-5 | CIS, sshd_config(5) |
| SSH-04 | SSH X11 forwarding is off | low | CM-7 | CIS, sshd_config(5) |
| SSH-05 | Idle SSH sessions are disconnected | low | AC-12 | CIS, sshd_config(5), NIST 800-53 |
| SSH-06 | sshd_config can only be changed by root | medium | CM-5, AC-3 | CIS, Securing Debian |
| SSH-07 | SSH host private keys are readable only by root | high | SC-12, AC-3 | CIS, sshd_config(5) |
| FILE-01 | /etc/shadow is not readable by ordinary users | high | AC-3, IA-5 | CIS, Securing Debian |
| FILE-02 | /etc/gshadow is not readable by ordinary users | medium | AC-3 | CIS |
| FILE-03 | /etc/passwd and /etc/group can only be changed by root | high | AC-3 | CIS, Securing Debian |
| FILE-04 | Cron schedules can only be changed by root | medium | CM-5 | CIS, NIST 800-123 |
| ACC-01 | Only root has user ID 0 | critical | AC-6, IA-2 | CIS, NIST 800-53 |
| ACC-02 | No account has an empty password | critical | IA-5 | CIS, NIST 800-63B-4 |
| ACC-03 | Passwords must be at least 15 characters | medium | IA-5 | NIST 800-63B-4, pwquality.conf(5), CIS |
| ACC-04 | Accounts lock after repeated failed logins | medium | AC-7 | CIS, pam_faillock(8), NIST 800-53 |
| ACC-05 | System accounts cannot log in interactively | medium | AC-2, AC-6 | CIS, Securing Debian |
| SUDO-01 | sudo always asks for a password (no NOPASSWD) | medium | AC-6, IA-11 | CIS, sudoers(5), NIST 800-53 |
| SUDO-02 | sudo is not open to every user and authentication is not switched off | high | AC-6 | sudoers(5), NIST 800-53 |
| SUDO-03 | sudoers files can only be changed by root | high | CM-5, AC-6 | sudoers(5), CIS |
| SVC-01 | No legacy cleartext or remote-shell servers are installed | high | CM-7 | CIS, NIST 800-123, Securing Debian |
| SVC-02 | No legacy network services are listening (live host only) | high | CM-7, SC-7 | CIS, NIST 800-123 |
| UPD-01 | The distribution's security update source is configured | medium | SI-2 | Securing Debian, Ubuntu docs, NIST 800-53 |
| UPD-02 | Security updates are installed automatically | medium | SI-2 | Debian wiki, Ubuntu docs, CIS |
| FW-01 | A host firewall drops unsolicited inbound traffic by default | medium | SC-7 | CIS, NIST 800-53, Ubuntu docs |
| WW-01 | No world-writable files | high | AC-3, CM-5 | CIS, Securing Debian |
| WW-02 | World-writable directories have the sticky bit | medium | AC-3 | CIS, Securing Debian |
| WW-03 | No unexpected setuid/setgid programs | medium | AC-6, CM-7 | CIS, NIST 800-53 |
| KRN-01 | Address space layout randomization (ASLR) is fully on | medium | SI-16 | kernel docs, CIS |

The check wording, thresholds and remediation text are this project's own. The guidance documents are cited, not copied (links under [References](#references-and-credits)). Two deliberate choices:

- **No password-expiry check.** NIST SP 800-63B-4 says verifiers shall *not* force periodic password changes, so the tool checks length (ACC-03, 15 characters when the password is the only factor) instead of `PASS_MAX_DAYS`.
- **`PermitRootLogin prohibit-password` fails SSH-01.** It is the OpenSSH default and blocks root *passwords*, but root can still log in with a key. The report says so in a note, so the reader can decide.

## Quick start

```bash
git clone https://github.com/SeamusMac25/baselineaudit.git
cd baselineaudit
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

pytest                                                  # run the test suite
python -m baselineaudit audit --out output/me           # this machine (run with sudo for the shadow/sudoers checks)
python -m baselineaudit audit --root /mnt/disk --out output/disk      # a mounted or unpacked filesystem
python -m baselineaudit audit --image layer1.tar.gz layer2.tar --out output/img   # image layers, lowest first
python -m baselineaudit compare output/before/evidence.csv output/after/evidence.csv
python -m baselineaudit audit --counts-only             # aggregate numbers only, nothing identifying
python -m baselineaudit audit --fail-on high            # exit code 2 if any high/critical check fails (for CI)
python -m baselineaudit list-checks
```

To get layer tarballs from Docker: `docker save IMAGE -o image.tar`, unpack it, and pass the layer files in the order listed in its `manifest.json`. `lab/fetch_inputs.py` shows how to download official images' layers without Docker.

Only audit systems you own or administer. The tool reads files on the target you point it at; it has no way to reach any other machine.

## Results

All numbers below come from real runs on Python 3.13.5, Linux x86_64. The full reports and CSVs are in [`examples/`](examples/).

### 1. Official container images, as published

`lab/run_lab.sh` downloads the images' layers straight from Docker Hub's public registry and audits them read-only. The digests are recorded in [`examples/lab/image-sources.txt`](examples/lab/image-sources.txt):

| Image (index digest) | Pass | Fail | N/A | Failed checks | Weighted score |
|---|---:|---:|---:|---|---:|
| `debian:trixie-slim` (`sha256:8aa5a7bf…`) | 13 | 4 | 11 | ACC-03, ACC-04, UPD-02, FW-01 (all medium) | 82.6% (76/92) |
| `ubuntu:24.04` (`sha256:168a88cc…`) | 13 | 4 | 11 | ACC-03, ACC-04, UPD-02, FW-01 (all medium) | 82.6% (76/92) |
| `alpine:3.21` (`sha256:bc214871…`) | 10 | 1 | 17 | FW-01 (medium) | 94.1% (64/68) |

The base images are in good shape on file permissions, accounts, setuid files and world-writable files. Their failures are policy gaps (no password-length rule, no lockout, no automatic updates, no firewall), which is normal for a container base image. Alpine's higher score is mostly because **17 of 28 checks don't apply** to it: no PAM, no sudo, no SSH, and APT-only update checks. A score is only meaningful next to its N/A count.

### 2. A Debian server image, before and after deliberate weakening

`lab/build_layers.py` adds two layers on top of `debian:trixie-slim`, the same way `docker build` would:

- **install**: the real files from the official `openssh-server_10.0p1-7+deb13u4` and `sudo_1.9.16p2-3+deb13u5` packages from deb.debian.org, plus the two install-script steps that matter here. Those steps are creating `/etc/ssh/sshd_config` from the packaged default, and sudo's `chmod 440 /etc/sudoers`. Host keys are placeholder files with mode 0600; no real keys are generated.
- **weaken**: seven common mistakes: a "temporary" `00-debug.conf` with `PermitRootLogin yes` and `PasswordAuthentication yes`, a `deploy` account with an empty password, `/etc/shadow` at 0644, `NOPASSWD: ALL` sudo for `deploy`, a 0666 config file and a 0777 upload directory, a setuid helper in `/usr/local/bin`, and `kernel.randomize_va_space = 0`.

| | Pass | Fail | N/A | Failed by severity | Weighted score |
|---|---:|---:|---:|---|---:|
| `debian-server` (slim + openssh-server + sudo) | 19 | 8 | 1 | critical 0, high 1, medium 5, low 2 | 78.8% (115/146) |
| `debian-server-weakened` | 12 | 15 | 1 | critical 1, high 3, medium 9, low 2 | 51.4% (75/146) |

**Every one of the seven deliberate weaknesses was found** ([`compare-server-vs-weakened.md`](examples/lab/compare-server-vs-weakened.md)): 7 checks went from pass to fail (ACC-02, FILE-01, SUDO-01, WW-01, WW-02, WW-03, KRN-01). The root-login and password-login changes didn't flip a status, because Debian's defaults already fail SSH-01 and SSH-02, but the evidence moved to the new file: `PermitRootLogin = yes (/etc/ssh/sshd_config.d/00-debug.conf:2)`. `compare` lists those as "evidence changed" (5 checks).

What the stock Debian server fails, before anyone touches it: root may still log in with a key (`PermitRootLogin` default `prohibit-password`), password logins are on (default `PasswordAuthentication yes`), `X11Forwarding yes` is set in Debian's shipped `sshd_config` (line 92), there's no idle timeout, no password-length rule, no lockout, no automatic updates, and no firewall.

The top of the weakened image's report ([full report](examples/lab/debian-server-weakened/report.md)):

| # | ID | Severity | Check | Key evidence |
|---:|---|---|---|---|
| 1 | ACC-02 | critical | No account has an empty password | `/etc/shadow:19: deploy has an empty password field` |
| 2 | FILE-01 | high | /etc/shadow is not readable by ordinary users | `/etc/shadow is mode 0644; allowed at most 0640 (extra bits 0004)` |
| 3 | SSH-01 | high | SSH does not allow direct root login | `PermitRootLogin = yes (/etc/ssh/sshd_config.d/00-debug.conf:2)` |
| 4 | WW-01 | high | No world-writable files | `/opt/app/config.ini (mode 0666)` |
| 5 | ACC-03 | medium | Passwords must be at least 15 characters | `no pam_pwquality/pam_cracklib in the password stack` |
| … | | | | *15 failures in total, each with its fix and guidance links* |

### 3. A real problem the tool caught in its own lab

The first version of the install layer copied the sudo package's files but skipped its install script. BaselineAudit's first run on that image failed **SUDO-03**: `/etc/sudoers is mode 0644; allowed at most 0440`. Reading the package's `postinst` confirmed that the file ships as 0644 and that the script runs `chmod 440 /etc/sudoers` afterwards. So the check caught a genuine difference between "files copied" and "package installed", the kind of thing that happens when an image is assembled by hand. The lab now replicates that step, and the published numbers are from the corrected layer.

### 4. The build machine itself (live, read-only, aggregate only)

`python -m baselineaudit audit --counts-only` on the VM this project was built on, run as a normal user. Only these counts are published, nothing that identifies the machine ([file](examples/lab/live-box-counts.txt)):

```text
checks: 28  pass: 10  fail: 8  n/a: 10
failed by severity: critical 0, high 1, medium 7, low 0
weighted score: 63.5% (61/96 severity points)
by category (pass/fail/n/a): ssh 0/0/7; files 4/0/0; accounts 1/3/1; sudo 1/0/2; services 2/0/0; updates 1/1/0; firewall 0/1/0; world-writable 0/3/0; kernel 1/0/0
```

As a non-root user, the empty-password check and two sudo checks are n/a (it can't read `/etc/shadow` or `/etc/sudoers`), and the report says so instead of guessing.

### 5. Test fixtures

`tests/fixtures/hardened` and `tests/fixtures/weak` are small hand-made trees, with a `MANIFEST.csv` for owners and modes that git can't store. They show every check can both pass and fail:

| Fixture | Pass | Fail | N/A | Weighted score |
|---|---:|---:|---:|---:|
| hardened | 27 | 0 | 1 (SVC-02, live only) | 100.0% (146/146) |
| weak | 0 | 27 | 1 (SVC-02, live only) | 0.0% (0/146) |

### Run time

| Target | Load + checks |
|---|---:|
| `debian:trixie-slim` layer (29.8 MB gzip) | 0.67 s |
| `ubuntu:24.04` layer | 0.73 s |
| `alpine:3.21` layer | 0.08 s |
| Debian server, 2 layers | 0.37 s |
| Debian server weakened, 3 layers | 0.37 s |

### Test suite

```text
$ pytest -q
........................................................................ [ 69%]
...............................                                          [100%]
103 passed in 0.14s
```

The tests cover:

- **Filesystem views:** symlinks can't escape the root, symlink loops, layer order, whiteouts and opaque directories, hard links, implicit directories.
- **Parsers:** `sshd_config` Include, Match and first-value-wins; sudoers continuations and skipped file names; dpkg and apk; sysctl file order; `/proc/net/tcp` hex addresses.
- **Fixtures:** every check passes on the hardened fixture and fails on the weak one (56 parametrized tests).
- **Edge cases:** n/a reasons, OpenSSH defaults, PAM variants, unreadable files, ownership when a tree was unpacked by a normal user, firewall variants.
- **Report and CLI:** ranking, CSV columns, compare, `--fail-on` exit codes, `--counts-only` writing nothing.
- **Read-only guarantees:** no network or process imports, no file-modifying calls in the audit code, target snapshot unchanged.

## Limitations

- **Configuration, not running state.** On images and trees the tool reads what *would* apply at boot. On a live host, SVC-02 and KRN-01 read the running kernel (`/proc`), but the firewall check reads config files, not the live nftables ruleset (that would need root and a netlink call).
- **Distro coverage.** Built and tested for Debian/Ubuntu, with Alpine handled where it makes sense. RPM databases aren't read, so SVC-01 and the update checks are n/a on RHEL-family systems. PAM checks look for both Debian (`common-*`) and RHEL (`system-auth`) file names.
- **Simplified parsing.** `Match` blocks are skipped rather than evaluated per user, and sudoers is matched with patterns, not a full grammar. Expected setuid programs are a fixed name list.
- **Ownership in unpacked trees.** Files unpacked by a normal user are owned by that user, so with `--root` (as non-root) ownership isn't judged and the report says so. `--image` keeps real owners from the tar headers.
- **28 checks is a baseline, not a benchmark.** A full CIS Benchmark has hundreds of items, including auditd, partitions, AppArmor/SELinux and logging. BaselineAudit covers the high-value basics and says where its ideas came from.

## Project layout

```text
baselineaudit/
  fs.py           read-only views: DirFS (directory / live host) and TarFS (image layers)
  parsers.py      sshd_config, sudoers, PAM/key-value files, passwd/shadow, dpkg/apk, sysctl, /proc/net/tcp
  checks.py       the 28 checks (registry with severity, remediation, references, NIST controls)
  references.py   guidance documents and links
  report.py       Markdown report, CSV evidence, aggregate counts, compare
  cli.py          audit | compare | list-checks
lab/              fetch official images + Debian packages, build install/weaken layers, run the audits
tests/            pytest suite (103 tests) and the hardened / weak fixture trees
examples/         real output from the lab and the fixtures
```

## Data and privacy

- Fixtures are invented: fake users (`alice`, `guest`, `toor`), placeholder password hashes (`$y$FIXTURE$not-a-real-hash`), and placeholder host-key files that contain no key.
- The lab audits public, official images and packages. Their layers are downloaded by `lab/fetch_inputs.py`, not committed.
- The build machine's results are published as aggregate counts only.
- No secrets, keys or personal data are in this repo.

## References and credits

The checks are *inspired by* these documents. The text and thresholds here are this project's own.

- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks) for Debian, Ubuntu and RHEL-family Linux (Center for Internet Security).
- [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), Security and Privacy Controls (control IDs per check).
- [NIST SP 800-123](https://csrc.nist.gov/pubs/sp/800/123/final), Guide to General Server Security.
- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), Digital Identity Guidelines: Authentication (password length, no forced expiry).
- Manual pages: [sshd_config(5)](https://man.openbsd.org/sshd_config), [sudoers(5)](https://www.sudo.ws/docs/man/sudoers.man/), [pam_faillock(8)](https://man7.org/linux/man-pages/man8/pam_faillock.8.html), [pwquality.conf(5)](https://man7.org/linux/man-pages/man5/pwquality.conf.5.html), [login.defs(5)](https://man7.org/linux/man-pages/man5/login.defs.5.html).
- [Securing Debian Manual](https://www.debian.org/doc/manuals/securing-debian-manual/), [Debian wiki: UnattendedUpgrades](https://wiki.debian.org/UnattendedUpgrades), [Ubuntu Server documentation](https://documentation.ubuntu.com/server/).
- [Linux kernel sysctl documentation](https://docs.kernel.org/admin-guide/sysctl/kernel.html) (`randomize_va_space`).
- Lab inputs: official [Debian](https://hub.docker.com/_/debian), [Ubuntu](https://hub.docker.com/_/ubuntu) and [Alpine](https://hub.docker.com/_/alpine) images from Docker Hub, and the `openssh-server` and `sudo` packages from [deb.debian.org](https://deb.debian.org/). They are downloaded for auditing and not redistributed.
- Python standard library (`tarfile`, `os`, `csv`, `fnmatch`) and [pytest](https://docs.pytest.org/).

## License

MIT, see [LICENSE](LICENSE).
