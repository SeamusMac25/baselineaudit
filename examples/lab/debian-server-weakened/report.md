# BaselineAudit report: debian-server-weakened

| | |
|---|---|
| Target | debian-server-weakened |
| Operating system | Debian GNU/Linux 13 (trixie) |
| Audited | 2026-12-10 15:33 -0500 |
| Tool | BaselineAudit 0.1.0 (read-only: nothing on the target was changed) |

## Summary

- Checks: **28**: **12 pass**, **15 fail**, 1 not applicable
- Failed by severity: critical **1**, high **3**, medium **9**, low **2**
- Weighted score: **51.4%** (75 of 146 severity points on applicable checks; critical = 10, high = 7, medium = 4, low = 2)

## Failed checks, highest risk first

| # | ID | Severity | Check | Key evidence | Fix |
|---:|---|---|---|---|---|
| 1 | ACC-02 | critical | No account has an empty password | `/etc/shadow:19: deploy has an empty password field` | Lock the account (`passwd -l NAME`) or set a password; an empty field lets anyone log in. |
| 2 | FILE-01 | high | /etc/shadow is not readable by ordinary users | `/etc/shadow is mode 0644; allowed at most 0640 (extra bits 0004)` | `chown root:shadow /etc/shadow && chmod 640 /etc/shadow` (Debian/Ubuntu; RHEL uses 000). |
| 3 | SSH-01 | high | SSH does not allow direct root login | `PermitRootLogin = yes (/etc/ssh/sshd_config.d/00-debug.conf:2)` | Set `PermitRootLogin no` in /etc/ssh/sshd_config (or a file in sshd_config.d) and log in as a named user who then uses sudo. |
| 4 | WW-01 | high | No world-writable files | `/opt/app/config.ini (mode 0666)` | Remove write access for others: `chmod o-w FILE`; find them with `find / -xdev -type f -perm -0002`. |
| 5 | ACC-03 | medium | Passwords must be at least 15 characters | `no pam_pwquality/pam_cracklib in the password stack` | Enable pam_pwquality and set `minlen = 15` in /etc/security/pwquality.conf (NIST SP 800-63B-4 asks for 15 when the password is the only factor). |
| 6 | ACC-04 | medium | Accounts lock after repeated failed logins | `/etc/pam.d/common-auth: no pam_faillock (or pam_tally2) line` | Add pam_faillock to the auth stack (Debian: `pam-auth-update`; RHEL: `authselect enable-feature with-faillock`) with `deny = 5` and an unlock time in /etc/security/faillock.conf. |
| 7 | FW-01 | medium | A host firewall drops unsolicited inbound traffic by default | `no ufw, nftables, iptables-persistent or firewalld configuration found` | Enable a default-deny inbound policy: `ufw default deny incoming && ufw enable`, or an nftables input chain with `policy drop` in /etc/nftables.conf (enable nftables.service). |
| 8 | KRN-01 | medium | Address space layout randomization (ASLR) is fully on | `kernel.randomize_va_space = 0 (/etc/sysctl.d/99-debug.conf:1)` | Remove any `kernel.randomize_va_space` override, or set it to 2 in /etc/sysctl.d/. |
| 9 | SSH-02 | medium | SSH password logins are disabled (keys only) | `PasswordAuthentication = yes (/etc/ssh/sshd_config.d/00-debug.conf:3)` | Set `PasswordAuthentication no` and `KbdInteractiveAuthentication no` once every admin has an SSH key. |
| 10 | SUDO-01 | medium | sudo always asks for a password (no NOPASSWD) | `/etc/sudoers.d/deploy:1: deploy ALL=(ALL) NOPASSWD: ALL` | Remove `NOPASSWD:` from sudoers rules (edit with `visudo`); keep exceptions to specific commands for automation accounts. |
| 11 | UPD-02 | medium | Security updates are installed automatically | `unattended-upgrades package not installed` | `apt install unattended-upgrades` and enable it (`dpkg-reconfigure -plow unattended-upgrades`), which sets APT::Periodic::Unattended-Upgrade "1". |
| 12 | WW-02 | medium | World-writable directories have the sticky bit | `/opt/app/uploads (mode 0777, no sticky bit)` | `chmod +t DIR` so users can't delete each other's files (as on /tmp). |
| 13 | WW-03 | medium | No unexpected setuid/setgid programs | `/usr/local/bin/backup-helper (mode 4755, uid 0)` | Review each one; if it isn't needed, `chmod u-s,g-s FILE` or remove the package that installed it. |
| 14 | SSH-04 | low | SSH X11 forwarding is off | `X11Forwarding = yes (/etc/ssh/sshd_config:92)` | Set `X11Forwarding no` unless graphical apps over SSH are really needed. |
| 15 | SSH-05 | low | Idle SSH sessions are disconnected | `ClientAliveInterval = 0 (OpenSSH default)` | Set `ClientAliveInterval 300` and `ClientAliveCountMax 3` (or lower) so abandoned sessions close. |

### ACC-02: No account has an empty password (critical)

Evidence:

- `/etc/shadow:19: deploy has an empty password field`

Fix: Lock the account (`passwd -l NAME`) or set a password; an empty field lets anyone log in.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [NIST SP 800-63B-4, Digital Identity Guidelines: Authentication](https://pages.nist.gov/800-63-4/sp800-63b.html). NIST SP 800-53 control(s): IA-5.

### FILE-01: /etc/shadow is not readable by ordinary users (high)

Evidence:

- `/etc/shadow is mode 0644; allowed at most 0640 (extra bits 0004)`

Fix: `chown root:shadow /etc/shadow && chmod 640 /etc/shadow` (Debian/Ubuntu; RHEL uses 000).

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [Securing Debian Manual](https://www.debian.org/doc/manuals/securing-debian-manual/). NIST SP 800-53 control(s): AC-3, IA-5.

### SSH-01: SSH does not allow direct root login (high)

Evidence:

- `PermitRootLogin = yes (/etc/ssh/sshd_config.d/00-debug.conf:2)`

Fix: Set `PermitRootLogin no` in /etc/ssh/sshd_config (or a file in sshd_config.d) and log in as a named user who then uses sudo.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [sshd_config(5) manual page (OpenSSH)](https://man.openbsd.org/sshd_config), [NIST SP 800-123, Guide to General Server Security](https://csrc.nist.gov/pubs/sp/800/123/final). NIST SP 800-53 control(s): AC-6, IA-2.

### WW-01: No world-writable files (high)

Evidence:

- `/opt/app/config.ini (mode 0666)`

Fix: Remove write access for others: `chmod o-w FILE`; find them with `find / -xdev -type f -perm -0002`.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [Securing Debian Manual](https://www.debian.org/doc/manuals/securing-debian-manual/). NIST SP 800-53 control(s): AC-3, CM-5.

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

### KRN-01: Address space layout randomization (ASLR) is fully on (medium)

Evidence:

- `kernel.randomize_va_space = 0 (/etc/sysctl.d/99-debug.conf:1)`

Fix: Remove any `kernel.randomize_va_space` override, or set it to 2 in /etc/sysctl.d/.

Guidance: [Linux kernel documentation: /proc/sys/kernel and /proc/sys/fs](https://docs.kernel.org/admin-guide/sysctl/kernel.html), [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks). NIST SP 800-53 control(s): SI-16.

### SSH-02: SSH password logins are disabled (keys only) (medium)

Evidence:

- `PasswordAuthentication = yes (/etc/ssh/sshd_config.d/00-debug.conf:3)`
- `KbdInteractiveAuthentication = no (/etc/ssh/sshd_config:64)`
- `UsePAM = yes (/etc/ssh/sshd_config:87)`
- Note: passwords can be guessed over the network

Fix: Set `PasswordAuthentication no` and `KbdInteractiveAuthentication no` once every admin has an SSH key.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [sshd_config(5) manual page (OpenSSH)](https://man.openbsd.org/sshd_config), [NIST SP 800-63B-4, Digital Identity Guidelines: Authentication](https://pages.nist.gov/800-63-4/sp800-63b.html). NIST SP 800-53 control(s): IA-2, IA-5.

### SUDO-01: sudo always asks for a password (no NOPASSWD) (medium)

Evidence:

- `/etc/sudoers.d/deploy:1: deploy ALL=(ALL) NOPASSWD: ALL`

Fix: Remove `NOPASSWD:` from sudoers rules (edit with `visudo`); keep exceptions to specific commands for automation accounts.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [sudoers(5) manual page](https://www.sudo.ws/docs/man/sudoers.man/), [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). NIST SP 800-53 control(s): AC-6, IA-11.

### UPD-02: Security updates are installed automatically (medium)

Evidence:

- `unattended-upgrades package not installed`

Fix: `apt install unattended-upgrades` and enable it (`dpkg-reconfigure -plow unattended-upgrades`), which sets APT::Periodic::Unattended-Upgrade "1".

Guidance: [Debian wiki: UnattendedUpgrades](https://wiki.debian.org/UnattendedUpgrades), [Ubuntu Server documentation: security](https://documentation.ubuntu.com/server/), [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks). NIST SP 800-53 control(s): SI-2.

### WW-02: World-writable directories have the sticky bit (medium)

Evidence:

- `/opt/app/uploads (mode 0777, no sticky bit)`

Fix: `chmod +t DIR` so users can't delete each other's files (as on /tmp).

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [Securing Debian Manual](https://www.debian.org/doc/manuals/securing-debian-manual/). NIST SP 800-53 control(s): AC-3.

### WW-03: No unexpected setuid/setgid programs (medium)

Evidence:

- `/usr/local/bin/backup-helper (mode 4755, uid 0)`

Fix: Review each one; if it isn't needed, `chmod u-s,g-s FILE` or remove the package that installed it.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). NIST SP 800-53 control(s): AC-6, CM-7.

### SSH-04: SSH X11 forwarding is off (low)

Evidence:

- `X11Forwarding = yes (/etc/ssh/sshd_config:92)`

Fix: Set `X11Forwarding no` unless graphical apps over SSH are really needed.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [sshd_config(5) manual page (OpenSSH)](https://man.openbsd.org/sshd_config). NIST SP 800-53 control(s): CM-7.

### SSH-05: Idle SSH sessions are disconnected (low)

Evidence:

- `ClientAliveInterval = 0 (OpenSSH default)`
- `ClientAliveCountMax = 3 (OpenSSH default)`
- Note: 0 means idle sessions never time out

Fix: Set `ClientAliveInterval 300` and `ClientAliveCountMax 3` (or lower) so abandoned sessions close.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [sshd_config(5) manual page (OpenSSH)](https://man.openbsd.org/sshd_config), [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). NIST SP 800-53 control(s): AC-12.

## Passed checks

| ID | Severity | Check | Evidence |
|---|---|---|---|
| SSH-03 | critical | SSH refuses accounts with empty passwords | `PermitEmptyPasswords = no (OpenSSH default)` |
| SSH-06 | medium | sshd_config can only be changed by root | `/etc/ssh/sshd_config: mode 0644, uid 0, gid 0; /etc/ssh/sshd_config.d/00-debug.conf: mode 0644, uid 0, gid 0` |
| SSH-07 | high | SSH host private keys are readable only by root | `/etc/ssh/ssh_host_ecdsa_key: mode 0600, uid 0, gid 0; /etc/ssh/ssh_host_ed25519_key: mode 0600, uid 0, gid 0` |
| FILE-02 | medium | /etc/gshadow is not readable by ordinary users | `/etc/gshadow: mode 0640, uid 0, gid 42` |
| FILE-03 | high | /etc/passwd and /etc/group can only be changed by root | `/etc/passwd: mode 0644, uid 0, gid 0; /etc/group: mode 0644, uid 0, gid 0` |
| FILE-04 | medium | Cron schedules can only be changed by root | `/etc/cron.daily: mode 0755, uid 0, gid 0` |
| ACC-01 | critical | Only root has user ID 0 | `/etc/passwd:1: root has UID 0` |
| ACC-05 | medium | System accounts cannot log in interactively | `16 system accounts checked (UID < 1000)` |
| SUDO-02 | high | sudo is not open to every user and authentication is not switched off | `7 sudoers lines checked` |
| SUDO-03 | high | sudoers files can only be changed by root | `/etc/sudoers: mode 0440, uid 0, gid 0; /etc/sudoers.d/README: mode 0440, uid 0, gid 0` |
| SVC-01 | high | No legacy cleartext or remote-shell servers are installed | `80 installed dpkg packages checked against 18 legacy names` |
| UPD-01 | medium | The distribution's security update source is configured | `/etc/apt/sources.list.d/debian.sources:10: URIs: http://deb.debian.org/debian-security; /etc/apt/sources.list.d/debian.sources:11: Suites: trixie-security` |

## Not applicable

| ID | Check | Why |
|---|---|---|
| SVC-02 | No legacy network services are listening | only checked on a live host (images and directory trees have no running services) |

---
*Checks are inspired by public hardening guidance (listed in the project README); the wording and thresholds are BaselineAudit's own.*
