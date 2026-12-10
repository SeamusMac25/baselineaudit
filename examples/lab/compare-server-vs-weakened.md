| ID | Severity | Check | debian-server | debian-server-weakened |
|---|---|---|---|---|
| ACC-01 | critical | Only root has user ID 0 | pass | pass |
| ACC-02 | critical | No account has an empty password | pass | fail ← |
| ACC-03 | medium | Passwords must be at least 15 characters | fail | fail |
| ACC-04 | medium | Accounts lock after repeated failed logins | fail | fail |
| ACC-05 | medium | System accounts cannot log in interactively | pass | pass |
| FILE-01 | high | /etc/shadow is not readable by ordinary users | pass | fail ← |
| FILE-02 | medium | /etc/gshadow is not readable by ordinary users | pass | pass |
| FILE-03 | high | /etc/passwd and /etc/group can only be changed by root | pass | pass |
| FILE-04 | medium | Cron schedules can only be changed by root | pass | pass |
| FW-01 | medium | A host firewall drops unsolicited inbound traffic by default | fail | fail |
| KRN-01 | medium | Address space layout randomization (ASLR) is fully on | pass | fail ← |
| SSH-01 | high | SSH does not allow direct root login | fail | fail (evidence changed) |
| SSH-02 | medium | SSH password logins are disabled (keys only) | fail | fail (evidence changed) |
| SSH-03 | critical | SSH refuses accounts with empty passwords | pass | pass |
| SSH-04 | low | SSH X11 forwarding is off | fail | fail |
| SSH-05 | low | Idle SSH sessions are disconnected | fail | fail |
| SSH-06 | medium | sshd_config can only be changed by root | pass | pass (evidence changed) |
| SSH-07 | high | SSH host private keys are readable only by root | pass | pass |
| SUDO-01 | medium | sudo always asks for a password (no NOPASSWD) | pass | fail ← |
| SUDO-02 | high | sudo is not open to every user and authentication is not switched off | pass | pass (evidence changed) |
| SUDO-03 | high | sudoers files can only be changed by root | pass | pass (evidence changed) |
| SVC-01 | high | No legacy cleartext or remote-shell servers are installed | pass | pass |
| SVC-02 | high | No legacy network services are listening | n/a | n/a |
| UPD-01 | medium | The distribution's security update source is configured | pass | pass |
| UPD-02 | medium | Security updates are installed automatically | fail | fail |
| WW-01 | high | No world-writable files | pass | fail ← |
| WW-02 | medium | World-writable directories have the sticky bit | pass | fail ← |
| WW-03 | medium | No unexpected setuid/setgid programs | pass | fail ← |

7 check(s) changed status; 5 more kept their status but the evidence changed.
