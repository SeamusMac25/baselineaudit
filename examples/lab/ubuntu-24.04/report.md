# BaselineAudit report: ubuntu-24.04

| | |
|---|---|
| Target | ubuntu-24.04 |
| Operating system | Ubuntu 24.04.5 LTS |
| Audited | 2026-12-10 15:33 -0500 |
| Tool | BaselineAudit 0.1.0 (read-only: nothing on the target was changed) |

## Summary

- Checks: **28**: **13 pass**, **4 fail**, 11 not applicable
- Failed by severity: critical **0**, high **0**, medium **4**, low **0**
- Weighted score: **82.6%** (76 of 92 severity points on applicable checks; critical = 10, high = 7, medium = 4, low = 2)

## Failed checks, highest risk first

| # | ID | Severity | Check | Key evidence | Fix |
|---:|---|---|---|---|---|
| 1 | ACC-03 | medium | Passwords must be at least 15 characters | `no pam_pwquality/pam_cracklib in the password stack` | Enable pam_pwquality and set `minlen = 15` in /etc/security/pwquality.conf (NIST SP 800-63B-4 asks for 15 when the password is the only factor). |
| 2 | ACC-04 | medium | Accounts lock after repeated failed logins | `/etc/pam.d/common-auth: no pam_faillock (or pam_tally2) line` | Add pam_faillock to the auth stack (Debian: `pam-auth-update`; RHEL: `authselect enable-feature with-faillock`) with `deny = 5` and an unlock time in /etc/security/faillock.conf. |
| 3 | FW-01 | medium | A host firewall drops unsolicited inbound traffic by default | `no ufw, nftables, iptables-persistent or firewalld configuration found` | Enable a default-deny inbound policy: `ufw default deny incoming && ufw enable`, or an nftables input chain with `policy drop` in /etc/nftables.conf (enable nftables.service). |
| 4 | UPD-02 | medium | Security updates are installed automatically | `unattended-upgrades package not installed` | `apt install unattended-upgrades` and enable it (`dpkg-reconfigure -plow unattended-upgrades`), which sets APT::Periodic::Unattended-Upgrade "1". |

### ACC-03: Passwords must be at least 15 characters (medium)

Evidence:

- `no pam_pwquality/pam_cracklib in the password stack`
- `/etc/pam.d/common-password:25: password	[success=1 default=ignore]	pam_unix.so obscure yescrypt`
- `minimum length = 6 (pam_unix default)`

Fix: Enable pam_pwquality and set `minlen = 15` in /etc/security/pwquality.conf (NIST SP 800-63B-4 asks for 15 when the password is the only factor).

Guidance: [NIST SP 800-63B-4, Digital Identity Guidelines: Authentication](https://pages.nist.gov/800-63-4/sp800-63b.html), [pwquality.conf(5) manual page](https://man7.org/linux/man-pages/man5/pwquality.conf.5.html), [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks). NIST SP 800-53 control(s): IA-5.

### ACC-04: Accounts lock after repeated failed logins (medium)

Evidence:

- `/etc/pam.d/common-auth: no pam_faillock (or pam_tally2) line`

Fix: Add pam_faillock to the auth stack (Debian: `pam-auth-update`; RHEL: `authselect enable-feature with-faillock`) with `deny = 5` and an unlock time in /etc/security/faillock.conf.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [pam_faillock(8) manual page](https://man7.org/linux/man-pages/man8/pam_faillock.8.html), [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). NIST SP 800-53 control(s): AC-7.

### FW-01: A host firewall drops unsolicited inbound traffic by default (medium)

Evidence:

- `no ufw, nftables, iptables-persistent or firewalld configuration found`
- Note: containers usually rely on the host's firewall

Fix: Enable a default-deny inbound policy: `ufw default deny incoming && ufw enable`, or an nftables input chain with `policy drop` in /etc/nftables.conf (enable nftables.service).

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), [Ubuntu Server documentation: security](https://documentation.ubuntu.com/server/). NIST SP 800-53 control(s): SC-7.

### UPD-02: Security updates are installed automatically (medium)

Evidence:

- `unattended-upgrades package not installed`

Fix: `apt install unattended-upgrades` and enable it (`dpkg-reconfigure -plow unattended-upgrades`), which sets APT::Periodic::Unattended-Upgrade "1".

Guidance: [Debian wiki: UnattendedUpgrades](https://wiki.debian.org/UnattendedUpgrades), [Ubuntu Server documentation: security](https://documentation.ubuntu.com/server/), [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks). NIST SP 800-53 control(s): SI-2.

## Passed checks

| ID | Severity | Check | Evidence |
|---|---|---|---|
| FILE-01 | high | /etc/shadow is not readable by ordinary users | `/etc/shadow: mode 0640, uid 0, gid 42` |
| FILE-02 | medium | /etc/gshadow is not readable by ordinary users | `/etc/gshadow: mode 0640, uid 0, gid 42` |
| FILE-03 | high | /etc/passwd and /etc/group can only be changed by root | `/etc/passwd: mode 0644, uid 0, gid 0; /etc/group: mode 0644, uid 0, gid 0` |
| FILE-04 | medium | Cron schedules can only be changed by root | `/etc/cron.d: mode 0755, uid 0, gid 0; /etc/cron.daily: mode 0755, uid 0, gid 0` |
| ACC-01 | critical | Only root has user ID 0 | `/etc/passwd:1: root has UID 0` |
| ACC-02 | critical | No account has an empty password | `19 accounts, none with an empty password` |
| ACC-05 | medium | System accounts cannot log in interactively | `16 system accounts checked (UID < 1000)` |
| SVC-01 | high | No legacy cleartext or remote-shell servers are installed | `92 installed dpkg packages checked against 18 legacy names` |
| UPD-01 | medium | The distribution's security update source is configured | `/etc/apt/sources.list.d/ubuntu.sources:41: URIs: http://security.ubuntu.com/ubuntu/; /etc/apt/sources.list.d/ubuntu.sources:42: Suites: noble-security` |
| WW-01 | high | No world-writable files | `3435 paths scanned` |
| WW-02 | medium | World-writable directories have the sticky bit | `3435 paths scanned` |
| WW-03 | medium | No unexpected setuid/setgid programs | `3435 paths scanned; only well-known setuid/setgid programs found` |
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
| SUDO-01 | sudo always asks for a password (no NOPASSWD) | sudo is not installed (/etc/sudoers not found) |
| SUDO-02 | sudo is not open to every user and authentication is not switched off | sudo is not installed (/etc/sudoers not found) |
| SUDO-03 | sudoers files can only be changed by root | sudo is not installed (/etc/sudoers not found) |
| SVC-02 | No legacy network services are listening | only checked on a live host (images and directory trees have no running services) |

---
*Checks are inspired by public hardening guidance (listed in the project README); the wording and thresholds are BaselineAudit's own.*
