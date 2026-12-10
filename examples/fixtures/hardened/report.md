# BaselineAudit report: hardened fixture

| | |
|---|---|
| Target | hardened fixture |
| Operating system | Fixture Linux (hardened) |
| Audited | 2026-12-10 15:33 -0500 |
| Tool | BaselineAudit 0.1.0 (read-only: nothing on the target was changed) |

## Summary

- Checks: **28**: **27 pass**, **0 fail**, 1 not applicable
- Failed by severity: critical **0**, high **0**, medium **0**, low **0**
- Weighted score: **100.0%** (146 of 146 severity points on applicable checks; critical = 10, high = 7, medium = 4, low = 2)

## Failed checks, highest risk first

None.

## Passed checks

| ID | Severity | Check | Evidence |
|---|---|---|---|
| SSH-01 | high | SSH does not allow direct root login | `PermitRootLogin = no (/etc/ssh/sshd_config.d/50-hardening.conf:1)` |
| SSH-02 | medium | SSH password logins are disabled (keys only) | `PasswordAuthentication = no (/etc/ssh/sshd_config.d/50-hardening.conf:2); KbdInteractiveAuthentication = no (/etc/ssh/sshd_config:3)` |
| SSH-03 | critical | SSH refuses accounts with empty passwords | `PermitEmptyPasswords = no (/etc/ssh/sshd_config.d/50-hardening.conf:3)` |
| SSH-04 | low | SSH X11 forwarding is off | `X11Forwarding = no (/etc/ssh/sshd_config.d/50-hardening.conf:4)` |
| SSH-05 | low | Idle SSH sessions are disconnected | `ClientAliveInterval = 300 (/etc/ssh/sshd_config.d/50-hardening.conf:5); ClientAliveCountMax = 2 (/etc/ssh/sshd_config.d/50-hardening.conf:6)` |
| SSH-06 | medium | sshd_config can only be changed by root | `/etc/ssh/sshd_config: mode 0644, uid 0, gid 0; /etc/ssh/sshd_config.d/50-hardening.conf: mode 0644, uid 0, gid 0` |
| SSH-07 | high | SSH host private keys are readable only by root | `/etc/ssh/ssh_host_ed25519_key: mode 0600, uid 0, gid 0` |
| FILE-01 | high | /etc/shadow is not readable by ordinary users | `/etc/shadow: mode 0640, uid 0, gid 42` |
| FILE-02 | medium | /etc/gshadow is not readable by ordinary users | `/etc/gshadow: mode 0640, uid 0, gid 42` |
| FILE-03 | high | /etc/passwd and /etc/group can only be changed by root | `/etc/passwd: mode 0644, uid 0, gid 0; /etc/group: mode 0644, uid 0, gid 0` |
| FILE-04 | medium | Cron schedules can only be changed by root | `/etc/crontab: mode 0644, uid 0, gid 0; /etc/cron.d: mode 0755, uid 0, gid 0` |
| ACC-01 | critical | Only root has user ID 0 | `/etc/passwd:1: root has UID 0` |
| ACC-02 | critical | No account has an empty password | `7 accounts, none with an empty password` |
| ACC-03 | medium | Passwords must be at least 15 characters | `/etc/pam.d/common-password:1: password requisite pam_pwquality.so retry=3; minimum length = 15 (/etc/security/pwquality.conf:2)` |
| ACC-04 | medium | Accounts lock after repeated failed logins | `/etc/pam.d/common-auth:1: auth requisite pam_faillock.so preauth; /etc/pam.d/common-auth:3: auth [default=die] pam_faillock.so authfail` |
| ACC-05 | medium | System accounts cannot log in interactively | `4 system accounts checked (UID < 1000)` |
| SUDO-01 | medium | sudo always asks for a password (no NOPASSWD) | `5 sudoers lines checked` |
| SUDO-02 | high | sudo is not open to every user and authentication is not switched off | `5 sudoers lines checked` |
| SUDO-03 | high | sudoers files can only be changed by root | `/etc/sudoers: mode 0440, uid 0, gid 0; /etc/sudoers.d/README: mode 0440, uid 0, gid 0` |
| SVC-01 | high | No legacy cleartext or remote-shell servers are installed | `6 installed dpkg packages checked against 18 legacy names` |
| UPD-01 | medium | The distribution's security update source is configured | `/etc/apt/sources.list.d/debian.sources:7: URIs: http://deb.debian.org/debian-security; /etc/apt/sources.list.d/debian.sources:8: Suites: trixie-security` |
| UPD-02 | medium | Security updates are installed automatically | `unattended-upgrades package installed; /etc/apt/apt.conf.d/20auto-upgrades:2: APT::Periodic::Unattended-Upgrade "1";` |
| FW-01 | medium | A host firewall drops unsolicited inbound traffic by default | `/etc/nftables.conf: input chain policy drop=yes, nftables.service enabled=yes` |
| WW-01 | high | No world-writable files | `53 paths scanned` |
| WW-02 | medium | World-writable directories have the sticky bit | `53 paths scanned` |
| WW-03 | medium | No unexpected setuid/setgid programs | `53 paths scanned; only well-known setuid/setgid programs found` |
| KRN-01 | medium | Address space layout randomization (ASLR) is fully on | `kernel.randomize_va_space = 2 (/etc/sysctl.d/99-hardening.conf:1)` |

## Not applicable

| ID | Check | Why |
|---|---|---|
| SVC-02 | No legacy network services are listening | only checked on a live host (images and directory trees have no running services) |

---
*Checks are inspired by public hardening guidance (listed in the project README); the wording and thresholds are BaselineAudit's own.*
