# BaselineAudit report: alpine-3.21

| | |
|---|---|
| Target | alpine-3.21 |
| Operating system | Alpine Linux v3.21 |
| Audited | 2026-12-10 15:33 -0500 |
| Tool | BaselineAudit 0.1.0 (read-only: nothing on the target was changed) |

## Summary

- Checks: **28**: **10 pass**, **1 fail**, 17 not applicable
- Failed by severity: critical **0**, high **0**, medium **1**, low **0**
- Weighted score: **94.1%** (64 of 68 severity points on applicable checks; critical = 10, high = 7, medium = 4, low = 2)

## Failed checks, highest risk first

| # | ID | Severity | Check | Key evidence | Fix |
|---:|---|---|---|---|---|
| 1 | FW-01 | medium | A host firewall drops unsolicited inbound traffic by default | `no ufw, nftables, iptables-persistent or firewalld configuration found` | Enable a default-deny inbound policy: `ufw default deny incoming && ufw enable`, or an nftables input chain with `policy drop` in /etc/nftables.conf (enable nftables.service). |

### FW-01: A host firewall drops unsolicited inbound traffic by default (medium)

Evidence:

- `no ufw, nftables, iptables-persistent or firewalld configuration found`
- Note: containers usually rely on the host's firewall

Fix: Enable a default-deny inbound policy: `ufw default deny incoming && ufw enable`, or an nftables input chain with `policy drop` in /etc/nftables.conf (enable nftables.service).

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), [Ubuntu Server documentation: security](https://documentation.ubuntu.com/server/). NIST SP 800-53 control(s): SC-7.

## Passed checks

| ID | Severity | Check | Evidence |
|---|---|---|---|
| FILE-01 | high | /etc/shadow is not readable by ordinary users | `/etc/shadow: mode 0640, uid 0, gid 42` |
| FILE-03 | high | /etc/passwd and /etc/group can only be changed by root | `/etc/passwd: mode 0644, uid 0, gid 0; /etc/group: mode 0644, uid 0, gid 0` |
| ACC-01 | critical | Only root has user ID 0 | `/etc/passwd:1: root has UID 0` |
| ACC-02 | critical | No account has an empty password | `17 accounts, none with an empty password` |
| ACC-05 | medium | System accounts cannot log in interactively | `15 system accounts checked (UID < 1000)` |
| SVC-01 | high | No legacy cleartext or remote-shell servers are installed | `15 installed apk packages checked against 18 legacy names` |
| WW-01 | high | No world-writable files | `515 paths scanned` |
| WW-02 | medium | World-writable directories have the sticky bit | `515 paths scanned` |
| WW-03 | medium | No unexpected setuid/setgid programs | `515 paths scanned; only well-known setuid/setgid programs found` |
| KRN-01 | medium | Address space layout randomization (ASLR) is fully on | `kernel.randomize_va_space not set in any sysctl config file; the kernel default is 2` |

## Not applicable

| ID | Check | Why |
|---|---|---|
| SSH-01 | SSH does not allow direct root login | no SSH server installed (no /usr/sbin/sshd or /etc/ssh/sshd_config) |
| SSH-02 | SSH password logins are disabled (keys only) | no SSH server installed (no /usr/sbin/sshd or /etc/ssh/sshd_config) |
| SSH-03 | SSH refuses accounts with empty passwords | no SSH server installed (no /usr/sbin/sshd or /etc/ssh/sshd_config) |
| SSH-04 | SSH X11 forwarding is off | no SSH server installed (no /usr/sbin/sshd or /etc/ssh/sshd_config) |
| SSH-05 | Idle SSH sessions are disconnected | no SSH server installed (no /usr/sbin/sshd or /etc/ssh/sshd_config) |
| SSH-06 | sshd_config can only be changed by root | no SSH server installed (no /usr/sbin/sshd or /etc/ssh/sshd_config) |
| SSH-07 | SSH host private keys are readable only by root | no SSH server installed (no /usr/sbin/sshd or /etc/ssh/sshd_config) |
| FILE-02 | /etc/gshadow is not readable by ordinary users | file(s) not present: /etc/gshadow |
| FILE-04 | Cron schedules can only be changed by root | file(s) not present: /etc/crontab, /etc/cron.d, /etc/cron.hourly, /etc/cron.daily, /etc/cron.weekly, /etc/cron.monthly |
| ACC-03 | Passwords must be at least 15 characters | no PAM password configuration found |
| ACC-04 | Accounts lock after repeated failed logins | no PAM auth configuration found |
| SUDO-01 | sudo always asks for a password (no NOPASSWD) | sudo is not installed (/etc/sudoers not found) |
| SUDO-02 | sudo is not open to every user and authentication is not switched off | sudo is not installed (/etc/sudoers not found) |
| SUDO-03 | sudoers files can only be changed by root | sudo is not installed (/etc/sudoers not found) |
| SVC-02 | No legacy network services are listening | only checked on a live host (images and directory trees have no running services) |
| UPD-01 | The distribution's security update source is configured | only APT-based systems are checked |
| UPD-02 | Security updates are installed automatically | only APT-based systems are checked |

---
*Checks are inspired by public hardening guidance (listed in the project README); the wording and thresholds are BaselineAudit's own.*
