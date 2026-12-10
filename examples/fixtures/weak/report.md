# BaselineAudit report: weak fixture

| | |
|---|---|
| Target | weak fixture |
| Operating system | Fixture Linux (weakened) |
| Audited | 2026-12-10 15:33 -0500 |
| Tool | BaselineAudit 0.1.0 (read-only: nothing on the target was changed) |

## Summary

- Checks: **28**: **0 pass**, **27 fail**, 1 not applicable
- Failed by severity: critical **3**, high **8**, medium **14**, low **2**
- Weighted score: **0.0%** (0 of 146 severity points on applicable checks; critical = 10, high = 7, medium = 4, low = 2)

## Failed checks, highest risk first

| # | ID | Severity | Check | Key evidence | Fix |
|---:|---|---|---|---|---|
| 1 | ACC-01 | critical | Only root has user ID 0 | `/etc/passwd:1: root has UID 0` | Give every other account a unique non-zero UID (`usermod -u`), or remove it. |
| 2 | ACC-02 | critical | No account has an empty password | `/etc/shadow:7: guest has an empty password field` | Lock the account (`passwd -l NAME`) or set a password; an empty field lets anyone log in. |
| 3 | SSH-03 | critical | SSH refuses accounts with empty passwords | `PermitEmptyPasswords = yes (/etc/ssh/sshd_config:4)` | Set `PermitEmptyPasswords no` (the OpenSSH default) and remove any override. |
| 4 | FILE-01 | high | /etc/shadow is not readable by ordinary users | `/etc/shadow is mode 0644; allowed at most 0640 (extra bits 0004)` | `chown root:shadow /etc/shadow && chmod 640 /etc/shadow` (Debian/Ubuntu; RHEL uses 000). |
| 5 | FILE-03 | high | /etc/passwd and /etc/group can only be changed by root | `/etc/group is mode 0664; allowed at most 0644 (extra bits 0020)` | `chown root:root /etc/passwd /etc/group && chmod 644 /etc/passwd /etc/group`. |
| 6 | SSH-01 | high | SSH does not allow direct root login | `PermitRootLogin = yes (/etc/ssh/sshd_config:2)` | Set `PermitRootLogin no` in /etc/ssh/sshd_config (or a file in sshd_config.d) and log in as a named user who then uses sudo. |
| 7 | SSH-07 | high | SSH host private keys are readable only by root | `/etc/ssh/ssh_host_ed25519_key is mode 0644; allowed at most 0640 (extra bits 0004)` | `chmod 600 /etc/ssh/ssh_host_*_key` (640 with group ssh_keys on Fedora/RHEL) and `chown root`. |
| 8 | SUDO-02 | high | sudo is not open to every user and authentication is not switched off | `/etc/sudoers.d/90-everyone:2: ALL ALL=(ALL) ALL` | Remove rules that start with `ALL ` (every user) and any `!authenticate` option; grant sudo through an admin group instead. |
| 9 | SUDO-03 | high | sudoers files can only be changed by root | `/etc/sudoers.d/90-everyone is mode 0666; allowed at most 0440 (extra bits 0226)` | `chown root:root /etc/sudoers /etc/sudoers.d/* && chmod 440 /etc/sudoers /etc/sudoers.d/*`. |
| 10 | SVC-01 | high | No legacy cleartext or remote-shell servers are installed | `installed: openbsd-inetd` | Remove them (`apt purge telnetd rsh-server tftpd-hpa nis xinetd ...`) and use SSH/SFTP instead. |
| 11 | WW-01 | high | No world-writable files | `/etc/crontab (mode 0666)` | Remove write access for others: `chmod o-w FILE`; find them with `find / -xdev -type f -perm -0002`. |
| 12 | ACC-03 | medium | Passwords must be at least 15 characters | `no pam_pwquality/pam_cracklib in the password stack` | Enable pam_pwquality and set `minlen = 15` in /etc/security/pwquality.conf (NIST SP 800-63B-4 asks for 15 when the password is the only factor). |
| 13 | ACC-04 | medium | Accounts lock after repeated failed logins | `/etc/pam.d/common-auth: no pam_faillock (or pam_tally2) line` | Add pam_faillock to the auth stack (Debian: `pam-auth-update`; RHEL: `authselect enable-feature with-faillock`) with `deny = 5` and an unlock time in /etc/security/faillock.conf. |
| 14 | ACC-05 | medium | System accounts cannot log in interactively | `/etc/passwd:2: daemon (UID 1) has shell /bin/bash` | Set the shell of service accounts to /usr/sbin/nologin: `usermod -s /usr/sbin/nologin NAME`. |
| 15 | FILE-02 | medium | /etc/gshadow is not readable by ordinary users | `/etc/gshadow is mode 0644; allowed at most 0640 (extra bits 0004)` | `chown root:shadow /etc/gshadow && chmod 640 /etc/gshadow`. |
| 16 | FILE-04 | medium | Cron schedules can only be changed by root | `/etc/crontab is mode 0666; allowed at most 0755 (extra bits 0022)` | Remove group/other write access: `chmod go-w /etc/crontab /etc/cron.*`, owned by root. |
| 17 | FW-01 | medium | A host firewall drops unsolicited inbound traffic by default | `ufw: ENABLED=no, DEFAULT_INPUT_POLICY=ACCEPT` | Enable a default-deny inbound policy: `ufw default deny incoming && ufw enable`, or an nftables input chain with `policy drop` in /etc/nftables.conf (enable nftables.service). |
| 18 | KRN-01 | medium | Address space layout randomization (ASLR) is fully on | `kernel.randomize_va_space = 0 (/etc/sysctl.d/10-debug.conf:2)` | Remove any `kernel.randomize_va_space` override, or set it to 2 in /etc/sysctl.d/. |
| 19 | SSH-02 | medium | SSH password logins are disabled (keys only) | `PasswordAuthentication = yes (/etc/ssh/sshd_config:3)` | Set `PasswordAuthentication no` and `KbdInteractiveAuthentication no` once every admin has an SSH key. |
| 20 | SSH-06 | medium | sshd_config can only be changed by root | `/etc/ssh/sshd_config is mode 0666; allowed at most 0644 (extra bits 0022)` | `chown root:root /etc/ssh/sshd_config && chmod 644 /etc/ssh/sshd_config` (600 is stricter). |
| 21 | SUDO-01 | medium | sudo always asks for a password (no NOPASSWD) | `/etc/sudoers:3: %sudo ALL=(ALL:ALL) NOPASSWD: ALL` | Remove `NOPASSWD:` from sudoers rules (edit with `visudo`); keep exceptions to specific commands for automation accounts. |
| 22 | UPD-01 | medium | The distribution's security update source is configured | `4 source lines, none for security updates` | Add the security suite (Debian: `<release>-security`, Ubuntu: `<release>-security`) to the APT sources. |
| 23 | UPD-02 | medium | Security updates are installed automatically | `unattended-upgrades package not installed` | `apt install unattended-upgrades` and enable it (`dpkg-reconfigure -plow unattended-upgrades`), which sets APT::Periodic::Unattended-Upgrade "1". |
| 24 | WW-02 | medium | World-writable directories have the sticky bit | `/srv/shared (mode 0777, no sticky bit)` | `chmod +t DIR` so users can't delete each other's files (as on /tmp). |
| 25 | WW-03 | medium | No unexpected setuid/setgid programs | `/usr/local/bin/helper (mode 4755, uid 0)` | Review each one; if it isn't needed, `chmod u-s,g-s FILE` or remove the package that installed it. |
| 26 | SSH-04 | low | SSH X11 forwarding is off | `X11Forwarding = yes (/etc/ssh/sshd_config:5)` | Set `X11Forwarding no` unless graphical apps over SSH are really needed. |
| 27 | SSH-05 | low | Idle SSH sessions are disconnected | `ClientAliveInterval = 0 (/etc/ssh/sshd_config:6)` | Set `ClientAliveInterval 300` and `ClientAliveCountMax 3` (or lower) so abandoned sessions close. |

### ACC-01: Only root has user ID 0 (critical)

Evidence:

- `/etc/passwd:1: root has UID 0`
- `/etc/passwd:4: toor has UID 0`

Fix: Give every other account a unique non-zero UID (`usermod -u`), or remove it.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). NIST SP 800-53 control(s): AC-6, IA-2.

### ACC-02: No account has an empty password (critical)

Evidence:

- `/etc/shadow:7: guest has an empty password field`

Fix: Lock the account (`passwd -l NAME`) or set a password; an empty field lets anyone log in.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [NIST SP 800-63B-4, Digital Identity Guidelines: Authentication](https://pages.nist.gov/800-63-4/sp800-63b.html). NIST SP 800-53 control(s): IA-5.

### SSH-03: SSH refuses accounts with empty passwords (critical)

Evidence:

- `PermitEmptyPasswords = yes (/etc/ssh/sshd_config:4)`

Fix: Set `PermitEmptyPasswords no` (the OpenSSH default) and remove any override.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [sshd_config(5) manual page (OpenSSH)](https://man.openbsd.org/sshd_config). NIST SP 800-53 control(s): IA-5.

### FILE-01: /etc/shadow is not readable by ordinary users (high)

Evidence:

- `/etc/shadow is mode 0644; allowed at most 0640 (extra bits 0004)`

Fix: `chown root:shadow /etc/shadow && chmod 640 /etc/shadow` (Debian/Ubuntu; RHEL uses 000).

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [Securing Debian Manual](https://www.debian.org/doc/manuals/securing-debian-manual/). NIST SP 800-53 control(s): AC-3, IA-5.

### FILE-03: /etc/passwd and /etc/group can only be changed by root (high)

Evidence:

- `/etc/group is mode 0664; allowed at most 0644 (extra bits 0020)`

Fix: `chown root:root /etc/passwd /etc/group && chmod 644 /etc/passwd /etc/group`.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [Securing Debian Manual](https://www.debian.org/doc/manuals/securing-debian-manual/). NIST SP 800-53 control(s): AC-3.

### SSH-01: SSH does not allow direct root login (high)

Evidence:

- `PermitRootLogin = yes (/etc/ssh/sshd_config:2)`

Fix: Set `PermitRootLogin no` in /etc/ssh/sshd_config (or a file in sshd_config.d) and log in as a named user who then uses sudo.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [sshd_config(5) manual page (OpenSSH)](https://man.openbsd.org/sshd_config), [NIST SP 800-123, Guide to General Server Security](https://csrc.nist.gov/pubs/sp/800/123/final). NIST SP 800-53 control(s): AC-6, IA-2.

### SSH-07: SSH host private keys are readable only by root (high)

Evidence:

- `/etc/ssh/ssh_host_ed25519_key is mode 0644; allowed at most 0640 (extra bits 0004)`

Fix: `chmod 600 /etc/ssh/ssh_host_*_key` (640 with group ssh_keys on Fedora/RHEL) and `chown root`.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [sshd_config(5) manual page (OpenSSH)](https://man.openbsd.org/sshd_config). NIST SP 800-53 control(s): SC-12, AC-3.

### SUDO-02: sudo is not open to every user and authentication is not switched off (high)

Evidence:

- `/etc/sudoers.d/90-everyone:2: ALL ALL=(ALL) ALL`
- `/etc/sudoers.d/90-everyone:3: Defaults:guest !authenticate`

Fix: Remove rules that start with `ALL ` (every user) and any `!authenticate` option; grant sudo through an admin group instead.

Guidance: [sudoers(5) manual page](https://www.sudo.ws/docs/man/sudoers.man/), [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). NIST SP 800-53 control(s): AC-6.

### SUDO-03: sudoers files can only be changed by root (high)

Evidence:

- `/etc/sudoers.d/90-everyone is mode 0666; allowed at most 0440 (extra bits 0226)`
- `/etc/sudoers.d/90-everyone is owned by uid 1000, not root`

Fix: `chown root:root /etc/sudoers /etc/sudoers.d/* && chmod 440 /etc/sudoers /etc/sudoers.d/*`.

Guidance: [sudoers(5) manual page](https://www.sudo.ws/docs/man/sudoers.man/), [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks). NIST SP 800-53 control(s): CM-5, AC-6.

### SVC-01: No legacy cleartext or remote-shell servers are installed (high)

Evidence:

- `installed: openbsd-inetd`
- `installed: telnetd`

Fix: Remove them (`apt purge telnetd rsh-server tftpd-hpa nis xinetd ...`) and use SSH/SFTP instead.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [NIST SP 800-123, Guide to General Server Security](https://csrc.nist.gov/pubs/sp/800/123/final), [Securing Debian Manual](https://www.debian.org/doc/manuals/securing-debian-manual/). NIST SP 800-53 control(s): CM-7.

### WW-01: No world-writable files (high)

Evidence:

- `/etc/crontab (mode 0666)`
- `/etc/app/app.conf (mode 0666)`
- `/etc/ssh/sshd_config (mode 0666)`
- `/etc/sudoers.d/90-everyone (mode 0666)`

Fix: Remove write access for others: `chmod o-w FILE`; find them with `find / -xdev -type f -perm -0002`.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [Securing Debian Manual](https://www.debian.org/doc/manuals/securing-debian-manual/). NIST SP 800-53 control(s): AC-3, CM-5.

### ACC-03: Passwords must be at least 15 characters (medium)

Evidence:

- `no pam_pwquality/pam_cracklib in the password stack`
- `/etc/pam.d/common-password:1: password [success=1 default=ignore] pam_unix.so obscure minlen=8 yescrypt`
- `minimum length = 8 (pam_unix minlen)`

Fix: Enable pam_pwquality and set `minlen = 15` in /etc/security/pwquality.conf (NIST SP 800-63B-4 asks for 15 when the password is the only factor).

Guidance: [NIST SP 800-63B-4, Digital Identity Guidelines: Authentication](https://pages.nist.gov/800-63-4/sp800-63b.html), [pwquality.conf(5) manual page](https://man7.org/linux/man-pages/man5/pwquality.conf.5.html), [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks). NIST SP 800-53 control(s): IA-5.

### ACC-04: Accounts lock after repeated failed logins (medium)

Evidence:

- `/etc/pam.d/common-auth: no pam_faillock (or pam_tally2) line`

Fix: Add pam_faillock to the auth stack (Debian: `pam-auth-update`; RHEL: `authselect enable-feature with-faillock`) with `deny = 5` and an unlock time in /etc/security/faillock.conf.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [pam_faillock(8) manual page](https://man7.org/linux/man-pages/man8/pam_faillock.8.html), [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). NIST SP 800-53 control(s): AC-7.

### ACC-05: System accounts cannot log in interactively (medium)

Evidence:

- `/etc/passwd:2: daemon (UID 1) has shell /bin/bash`
- `/etc/passwd:4: toor (UID 0) has shell /bin/bash`

Fix: Set the shell of service accounts to /usr/sbin/nologin: `usermod -s /usr/sbin/nologin NAME`.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [Securing Debian Manual](https://www.debian.org/doc/manuals/securing-debian-manual/). NIST SP 800-53 control(s): AC-2, AC-6.

### FILE-02: /etc/gshadow is not readable by ordinary users (medium)

Evidence:

- `/etc/gshadow is mode 0644; allowed at most 0640 (extra bits 0004)`

Fix: `chown root:shadow /etc/gshadow && chmod 640 /etc/gshadow`.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks). NIST SP 800-53 control(s): AC-3.

### FILE-04: Cron schedules can only be changed by root (medium)

Evidence:

- `/etc/crontab is mode 0666; allowed at most 0755 (extra bits 0022)`

Fix: Remove group/other write access: `chmod go-w /etc/crontab /etc/cron.*`, owned by root.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [NIST SP 800-123, Guide to General Server Security](https://csrc.nist.gov/pubs/sp/800/123/final). NIST SP 800-53 control(s): CM-5.

### FW-01: A host firewall drops unsolicited inbound traffic by default (medium)

Evidence:

- `ufw: ENABLED=no, DEFAULT_INPUT_POLICY=ACCEPT`
- Note: containers usually rely on the host's firewall

Fix: Enable a default-deny inbound policy: `ufw default deny incoming && ufw enable`, or an nftables input chain with `policy drop` in /etc/nftables.conf (enable nftables.service).

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), [Ubuntu Server documentation: security](https://documentation.ubuntu.com/server/). NIST SP 800-53 control(s): SC-7.

### KRN-01: Address space layout randomization (ASLR) is fully on (medium)

Evidence:

- `kernel.randomize_va_space = 0 (/etc/sysctl.d/10-debug.conf:2)`

Fix: Remove any `kernel.randomize_va_space` override, or set it to 2 in /etc/sysctl.d/.

Guidance: [Linux kernel documentation: /proc/sys/kernel and /proc/sys/fs](https://docs.kernel.org/admin-guide/sysctl/kernel.html), [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks). NIST SP 800-53 control(s): SI-16.

### SSH-02: SSH password logins are disabled (keys only) (medium)

Evidence:

- `PasswordAuthentication = yes (/etc/ssh/sshd_config:3)`
- `KbdInteractiveAuthentication = yes (OpenSSH default)`
- `UsePAM = yes (/etc/ssh/sshd_config:7)`
- Note: passwords can be guessed over the network

Fix: Set `PasswordAuthentication no` and `KbdInteractiveAuthentication no` once every admin has an SSH key.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [sshd_config(5) manual page (OpenSSH)](https://man.openbsd.org/sshd_config), [NIST SP 800-63B-4, Digital Identity Guidelines: Authentication](https://pages.nist.gov/800-63-4/sp800-63b.html). NIST SP 800-53 control(s): IA-2, IA-5.

### SSH-06: sshd_config can only be changed by root (medium)

Evidence:

- `/etc/ssh/sshd_config is mode 0666; allowed at most 0644 (extra bits 0022)`

Fix: `chown root:root /etc/ssh/sshd_config && chmod 644 /etc/ssh/sshd_config` (600 is stricter).

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [Securing Debian Manual](https://www.debian.org/doc/manuals/securing-debian-manual/). NIST SP 800-53 control(s): CM-5, AC-3.

### SUDO-01: sudo always asks for a password (no NOPASSWD) (medium)

Evidence:

- `/etc/sudoers:3: %sudo ALL=(ALL:ALL) NOPASSWD: ALL`

Fix: Remove `NOPASSWD:` from sudoers rules (edit with `visudo`); keep exceptions to specific commands for automation accounts.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [sudoers(5) manual page](https://www.sudo.ws/docs/man/sudoers.man/), [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). NIST SP 800-53 control(s): AC-6, IA-11.

### UPD-01: The distribution's security update source is configured (medium)

Evidence:

- `4 source lines, none for security updates`

Fix: Add the security suite (Debian: `<release>-security`, Ubuntu: `<release>-security`) to the APT sources.

Guidance: [Securing Debian Manual](https://www.debian.org/doc/manuals/securing-debian-manual/), [Ubuntu Server documentation: security](https://documentation.ubuntu.com/server/), [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). NIST SP 800-53 control(s): SI-2.

### UPD-02: Security updates are installed automatically (medium)

Evidence:

- `unattended-upgrades package not installed`

Fix: `apt install unattended-upgrades` and enable it (`dpkg-reconfigure -plow unattended-upgrades`), which sets APT::Periodic::Unattended-Upgrade "1".

Guidance: [Debian wiki: UnattendedUpgrades](https://wiki.debian.org/UnattendedUpgrades), [Ubuntu Server documentation: security](https://documentation.ubuntu.com/server/), [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks). NIST SP 800-53 control(s): SI-2.

### WW-02: World-writable directories have the sticky bit (medium)

Evidence:

- `/srv/shared (mode 0777, no sticky bit)`

Fix: `chmod +t DIR` so users can't delete each other's files (as on /tmp).

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [Securing Debian Manual](https://www.debian.org/doc/manuals/securing-debian-manual/). NIST SP 800-53 control(s): AC-3.

### WW-03: No unexpected setuid/setgid programs (medium)

Evidence:

- `/usr/local/bin/helper (mode 4755, uid 0)`

Fix: Review each one; if it isn't needed, `chmod u-s,g-s FILE` or remove the package that installed it.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). NIST SP 800-53 control(s): AC-6, CM-7.

### SSH-04: SSH X11 forwarding is off (low)

Evidence:

- `X11Forwarding = yes (/etc/ssh/sshd_config:5)`

Fix: Set `X11Forwarding no` unless graphical apps over SSH are really needed.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [sshd_config(5) manual page (OpenSSH)](https://man.openbsd.org/sshd_config). NIST SP 800-53 control(s): CM-7.

### SSH-05: Idle SSH sessions are disconnected (low)

Evidence:

- `ClientAliveInterval = 0 (/etc/ssh/sshd_config:6)`
- `ClientAliveCountMax = 3 (OpenSSH default)`
- Note: 0 means idle sessions never time out

Fix: Set `ClientAliveInterval 300` and `ClientAliveCountMax 3` (or lower) so abandoned sessions close.

Guidance: [CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)](https://www.cisecurity.org/cis-benchmarks), [sshd_config(5) manual page (OpenSSH)](https://man.openbsd.org/sshd_config), [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). NIST SP 800-53 control(s): AC-12.

## Passed checks

| ID | Severity | Check | Evidence |
|---|---|---|---|

## Not applicable

| ID | Check | Why |
|---|---|---|
| SVC-02 | No legacy network services are listening | only checked on a live host (images and directory trees have no running services) |

---
*Checks are inspired by public hardening guidance (listed in the project README); the wording and thresholds are BaselineAudit's own.*
