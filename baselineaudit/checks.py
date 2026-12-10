"""The hardening checks.

Every check is a small function that reads files through the read-only
filesystem view and returns PASS, FAIL or N/A with the evidence it used.
The checks are our own wording and thresholds, *inspired by* the guidance in
references.py (CIS Benchmarks, NIST, man pages, distro docs).
"""

from __future__ import annotations

import posixpath
import re
import time
from dataclasses import dataclass, field
from typing import Callable

from . import parsers as ps
from .fs import BaseFS, Meta

PASS, FAIL, NA = "pass", "fail", "n/a"
SEVERITY_WEIGHT = {"critical": 10, "high": 7, "medium": 4, "low": 2}
MAX_EVIDENCE = 15


@dataclass
class Result:
    status: str
    evidence: list[str] = field(default_factory=list)
    note: str = ""


@dataclass
class Check:
    id: str
    title: str
    category: str
    severity: str
    remediation: str
    refs: tuple[str, ...]
    nist: str                       # related NIST SP 800-53 control(s)
    fn: Callable[["Context"], Result]


REGISTRY: list[Check] = []


def check(id, title, category, severity, remediation, refs, nist):
    def deco(fn):
        REGISTRY.append(Check(id, title, category, severity, remediation, tuple(refs), nist, fn))
        return fn
    return deco


class Context:
    """Shared, cached reads for one audit."""

    def __init__(self, fs: BaseFS, skip: tuple[str, ...] = (), now: float | None = None):
        self.fs = fs
        self.skip = tuple(skip)
        self.now = now if now is not None else time.time()
        self._cache: dict = {}

    def cached(self, key, fn):
        if key not in self._cache:
            self._cache[key] = fn()
        return self._cache[key]

    @property
    def sshd(self) -> ps.SshdConfig:
        return self.cached("sshd", lambda: ps.sshd_config(self.fs))

    @property
    def ssh_server(self) -> bool:
        return self.fs.exists("/usr/sbin/sshd") or self.sshd.found

    @property
    def packages(self) -> tuple[str, set[str]]:
        return self.cached("pkgs", lambda: ps.installed_packages(self.fs))

    @property
    def accounts(self) -> list[ps.Account]:
        return self.cached("passwd", lambda: ps.passwd(self.fs))

    def read(self, path: str) -> str | None:
        try:
            return self.fs.read_text(path)
        except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
            return None


def _cap(items: list[str]) -> list[str]:
    if len(items) <= MAX_EVIDENCE:
        return items
    return items[:MAX_EVIDENCE] + [f"... and {len(items) - MAX_EVIDENCE} more"]


def perm_issues(ctx: Context, path: str, max_mode: int, owner_root: bool = True) -> tuple[Meta | None, list[str]]:
    """Problems with a file's permission bits (anything beyond max_mode) and owner."""
    m = ctx.fs.meta(path)
    if m is None:
        return None, []
    issues = []
    extra = m.mode & 0o777 & ~max_mode
    if extra:
        issues.append(f"{path} is mode {m.perms}; allowed at most {oct(max_mode)[2:].rjust(4, '0')} "
                      f"(extra bits {oct(extra)[2:].rjust(4, '0')})")
    if owner_root and ctx.fs.ownership_reliable and m.uid != 0:
        issues.append(f"{path} is owned by uid {m.uid}, not root")
    return m, issues


def perm_check(ctx: Context, paths: list[str], max_mode: int, owner_root: bool = True) -> Result:
    found, problems = [], []
    for p in paths:
        m, issues = perm_issues(ctx, p, max_mode, owner_root)
        if m is None:
            continue
        found.append(f"{p}: mode {m.perms}, uid {m.uid}, gid {m.gid}")
        problems += issues
    if not found:
        return Result(NA, note="file(s) not present: " + ", ".join(paths))
    note = "" if ctx.fs.ownership_reliable else "ownership not judged (tree was unpacked by a non-root user)"
    return Result(FAIL if problems else PASS, _cap(problems or found), note)


def no_ssh() -> Result:
    return Result(NA, note="no SSH server installed (no /usr/sbin/sshd or /etc/ssh/sshd_config)")


# ===================================================================== SSH

@check("SSH-01", "SSH does not allow direct root login", "ssh", "high",
       "Set `PermitRootLogin no` in /etc/ssh/sshd_config (or a file in sshd_config.d) and log in as a "
       "named user who then uses sudo.", ["CIS", "SSHD", "NIST-123"], "AC-6, IA-2")
def ssh_root_login(ctx):
    if not ctx.ssh_server:
        return no_ssh()
    val, src = ctx.sshd.get("PermitRootLogin")
    ev = [f"PermitRootLogin = {val} ({src})"]
    return Result(PASS if val == "no" else FAIL, ev,
                  "" if val != "prohibit-password" else "prohibit-password still allows root with a key")


@check("SSH-02", "SSH password logins are disabled (keys only)", "ssh", "medium",
       "Set `PasswordAuthentication no` and `KbdInteractiveAuthentication no` once every admin has an SSH key.",
       ["CIS", "SSHD", "NIST-63B"], "IA-2, IA-5")
def ssh_passwords(ctx):
    if not ctx.ssh_server:
        return no_ssh()
    pw, pw_src = ctx.sshd.get("PasswordAuthentication")
    if "kbdinteractiveauthentication" in ctx.sshd.values:
        kbd, kbd_src = ctx.sshd.get("KbdInteractiveAuthentication")
    elif "challengeresponseauthentication" in ctx.sshd.values:
        kbd, kbd_src = ctx.sshd.get("ChallengeResponseAuthentication")
    else:
        kbd, kbd_src = ctx.sshd.get("KbdInteractiveAuthentication")
    pam, pam_src = ctx.sshd.get("UsePAM")
    ev = [f"PasswordAuthentication = {pw} ({pw_src})", f"KbdInteractiveAuthentication = {kbd} ({kbd_src})",
          f"UsePAM = {pam} ({pam_src})"]
    ok = pw == "no" and (kbd == "no" or pam == "no")
    return Result(PASS if ok else FAIL, ev,
                  "" if ok or pw == "no" else "passwords can be guessed over the network")


@check("SSH-03", "SSH refuses accounts with empty passwords", "ssh", "critical",
       "Set `PermitEmptyPasswords no` (the OpenSSH default) and remove any override.",
       ["CIS", "SSHD"], "IA-5")
def ssh_empty(ctx):
    if not ctx.ssh_server:
        return no_ssh()
    val, src = ctx.sshd.get("PermitEmptyPasswords")
    return Result(PASS if val == "no" else FAIL, [f"PermitEmptyPasswords = {val} ({src})"])


@check("SSH-04", "SSH X11 forwarding is off", "ssh", "low",
       "Set `X11Forwarding no` unless graphical apps over SSH are really needed.",
       ["CIS", "SSHD"], "CM-7")
def ssh_x11(ctx):
    if not ctx.ssh_server:
        return no_ssh()
    val, src = ctx.sshd.get("X11Forwarding")
    return Result(PASS if val == "no" else FAIL, [f"X11Forwarding = {val} ({src})"])


@check("SSH-05", "Idle SSH sessions are disconnected", "ssh", "low",
       "Set `ClientAliveInterval 300` and `ClientAliveCountMax 3` (or lower) so abandoned sessions close.",
       ["CIS", "SSHD", "NIST-53"], "AC-12")
def ssh_idle(ctx):
    if not ctx.ssh_server:
        return no_ssh()
    iv, iv_src = ctx.sshd.get("ClientAliveInterval")
    cm, cm_src = ctx.sshd.get("ClientAliveCountMax")
    try:
        ok = 1 <= int(re.sub(r"[sS]$", "", iv)) <= 900 and 1 <= int(cm) <= 3
    except ValueError:
        ok = False
    return Result(PASS if ok else FAIL, [f"ClientAliveInterval = {iv} ({iv_src})",
                                         f"ClientAliveCountMax = {cm} ({cm_src})"],
                  "" if ok else "0 means idle sessions never time out")


@check("SSH-06", "sshd_config can only be changed by root", "ssh", "medium",
       "`chown root:root /etc/ssh/sshd_config && chmod 644 /etc/ssh/sshd_config` (600 is stricter).",
       ["CIS", "DEBSEC"], "CM-5, AC-3")
def ssh_cfg_perms(ctx):
    if not ctx.ssh_server:
        return no_ssh()
    paths = ["/etc/ssh/sshd_config"] + ctx.fs.glob("/etc/ssh/sshd_config.d/*.conf")
    return perm_check(ctx, paths, 0o644)


@check("SSH-07", "SSH host private keys are readable only by root", "ssh", "high",
       "`chmod 600 /etc/ssh/ssh_host_*_key` (640 with group ssh_keys on Fedora/RHEL) and `chown root`.",
       ["CIS", "SSHD"], "SC-12, AC-3")
def ssh_host_keys(ctx):
    if not ctx.ssh_server:
        return no_ssh()
    keys = ctx.fs.glob("/etc/ssh/ssh_host_*_key")
    if not keys:
        return Result(NA, note="no host keys present (they are usually generated on install or first boot)")
    return perm_check(ctx, keys, 0o640)


# ================================================================== files

@check("FILE-01", "/etc/shadow is not readable by ordinary users", "files", "high",
       "`chown root:shadow /etc/shadow && chmod 640 /etc/shadow` (Debian/Ubuntu; RHEL uses 000).",
       ["CIS", "DEBSEC"], "AC-3, IA-5")
def file_shadow(ctx):
    return perm_check(ctx, ["/etc/shadow"], 0o640)


@check("FILE-02", "/etc/gshadow is not readable by ordinary users", "files", "medium",
       "`chown root:shadow /etc/gshadow && chmod 640 /etc/gshadow`.", ["CIS"], "AC-3")
def file_gshadow(ctx):
    return perm_check(ctx, ["/etc/gshadow"], 0o640)


@check("FILE-03", "/etc/passwd and /etc/group can only be changed by root", "files", "high",
       "`chown root:root /etc/passwd /etc/group && chmod 644 /etc/passwd /etc/group`.",
       ["CIS", "DEBSEC"], "AC-3")
def file_passwd(ctx):
    return perm_check(ctx, ["/etc/passwd", "/etc/group"], 0o644)


@check("FILE-04", "Cron schedules can only be changed by root", "files", "medium",
       "Remove group/other write access: `chmod go-w /etc/crontab /etc/cron.*`, owned by root.",
       ["CIS", "NIST-123"], "CM-5")
def file_cron(ctx):
    paths = ["/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly",
             "/etc/cron.monthly"]
    paths += [p for p in ctx.fs.glob("/etc/cron.d/*") if ctx.fs.is_file(p)]
    return perm_check(ctx, paths, 0o755)


# ========================================================== accounts/policy

@check("ACC-01", "Only root has user ID 0", "accounts", "critical",
       "Give every other account a unique non-zero UID (`usermod -u`), or remove it.",
       ["CIS", "NIST-53"], "AC-6, IA-2")
def acc_uid0(ctx):
    if not ctx.accounts:
        return Result(NA, note="/etc/passwd not found")
    zero = [a for a in ctx.accounts if a.uid == 0]
    ev = [f"/etc/passwd:{a.line}: {a.name} has UID 0" for a in zero]
    return Result(PASS if [a.name for a in zero] == ["root"] else FAIL, ev)


@check("ACC-02", "No account has an empty password", "accounts", "critical",
       "Lock the account (`passwd -l NAME`) or set a password; an empty field lets anyone log in.",
       ["CIS", "NIST-63B"], "IA-5")
def acc_empty_pw(ctx):
    try:
        entries = ps.shadow(ctx.fs)
    except FileNotFoundError:
        return Result(NA, note="/etc/shadow not found")
    except PermissionError:
        return Result(NA, note="/etc/shadow not readable by this user (run as root to check)")
    empty = [f"/etc/shadow:{n}: {u} has an empty password field" for u, pw, n in entries if pw == ""]
    return Result(FAIL if empty else PASS, _cap(empty) or [f"{len(entries)} accounts, none with an empty password"])


PAM_PASSWORD = ["/etc/pam.d/common-password", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth"]
PAM_AUTH = ["/etc/pam.d/common-auth", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth"]


def _pam_lines(ctx, files):
    out = []
    for f in files:
        for n, raw in enumerate((ctx.read(f) or "").splitlines(), 1):
            line = ps.strip_comment(raw)
            if line:
                out.append((f, n, line))
    return out


@check("ACC-03", "Passwords must be at least 15 characters", "accounts", "medium",
       "Enable pam_pwquality and set `minlen = 15` in /etc/security/pwquality.conf "
       "(NIST SP 800-63B-4 asks for 15 when the password is the only factor).",
       ["NIST-63B", "PWQ", "CIS"], "IA-5")
def acc_minlen(ctx):
    lines = _pam_lines(ctx, PAM_PASSWORD)
    if not lines:
        return Result(NA, note="no PAM password configuration found")
    quality = [x for x in lines if re.search(r"pam_(pwquality|cracklib)\.so", x[2])]
    if quality:
        f, n, line = quality[0]
        m = re.search(r"\bminlen=(\d+)", line)
        if m:
            minlen, src = int(m.group(1)), f"{f}:{n}"
        else:
            conf = {}
            for p in ["/etc/security/pwquality.conf"] + sorted(ctx.fs.glob("/etc/security/pwquality.conf.d/*.conf")):
                for k, (v, ln) in ps.key_values(ctx.read(p) or "", "=").items():
                    conf[k] = (v, f"{p}:{ln}")
            v, src = conf.get("minlen", ("8", "pam_pwquality default"))
            minlen = int(v) if v.isdigit() else 0
        ev = [f"{f}:{n}: {line}", f"minimum length = {minlen} ({src})"]
    else:
        unix = [x for x in lines if "pam_unix.so" in x[2]]
        m = re.search(r"\bminlen=(\d+)", unix[0][2]) if unix else None
        minlen = int(m.group(1)) if m else 6
        ev = ["no pam_pwquality/pam_cracklib in the password stack"]
        if unix:
            ev.append(f"{unix[0][0]}:{unix[0][1]}: {unix[0][2]}")
        ev.append(f"minimum length = {minlen} ({'pam_unix minlen' if m else 'pam_unix default'})")
    return Result(PASS if minlen >= 15 else FAIL, ev)


@check("ACC-04", "Accounts lock after repeated failed logins", "accounts", "medium",
       "Add pam_faillock to the auth stack (Debian: `pam-auth-update`; RHEL: `authselect enable-feature "
       "with-faillock`) with `deny = 5` and an unlock time in /etc/security/faillock.conf.",
       ["CIS", "PAMFL", "NIST-53"], "AC-7")
def acc_lockout(ctx):
    lines = _pam_lines(ctx, PAM_AUTH)
    if not lines:
        return Result(NA, note="no PAM auth configuration found")
    fl = [x for x in lines if re.search(r"pam_(faillock|tally2)\.so", x[2])]
    if not fl:
        return Result(FAIL, [f"{PAM_AUTH[0] if ctx.fs.exists(PAM_AUTH[0]) else lines[0][0]}: "
                             "no pam_faillock (or pam_tally2) line"])
    deny, src = 3, "pam_faillock default"
    conf = ps.key_values(ctx.read("/etc/security/faillock.conf") or "", "=")
    if "deny" in conf:
        deny, src = int(conf["deny"][0] or 0), f"/etc/security/faillock.conf:{conf['deny'][1]}"
    for f, n, line in fl:
        m = re.search(r"\bdeny=(\d+)", line)
        if m:
            deny, src = int(m.group(1)), f"{f}:{n}"
    ev = [f"{f}:{n}: {line}" for f, n, line in fl] + [f"deny = {deny} ({src})"]
    return Result(PASS if 1 <= deny <= 10 else FAIL, _cap(ev))


@check("ACC-05", "System accounts cannot log in interactively", "accounts", "medium",
       "Set the shell of service accounts to /usr/sbin/nologin: `usermod -s /usr/sbin/nologin NAME`.",
       ["CIS", "DEBSEC"], "AC-2, AC-6")
def acc_system_shells(ctx):
    if not ctx.accounts:
        return Result(NA, note="/etc/passwd not found")
    defs = ps.key_values(ctx.read("/etc/login.defs") or "")
    uid_min = int(defs.get("UID_MIN", ("1000", 0))[0] or 1000)
    allowed = {"sync", "shutdown", "halt", "root"}
    bad = [f"/etc/passwd:{a.line}: {a.name} (UID {a.uid}) has shell {a.shell}" for a in ctx.accounts
           if a.uid < uid_min and a.name not in allowed and a.uid != 65534
           and not re.search(r"(nologin|false)$", a.shell or "/bin/false")]
    n = sum(1 for a in ctx.accounts if a.uid < uid_min and a.name != "root")
    return Result(FAIL if bad else PASS, _cap(bad) or [f"{n} system accounts checked (UID < {uid_min})"])


# ==================================================================== sudo

def _sudo_rules(ctx):
    return ctx.cached("sudo", lambda: ps.sudoers_rules(ctx.fs))


@check("SUDO-01", "sudo always asks for a password (no NOPASSWD)", "sudo", "medium",
       "Remove `NOPASSWD:` from sudoers rules (edit with `visudo`); keep exceptions to specific commands "
       "for automation accounts.", ["CIS", "SUDOERS", "NIST-53"], "AC-6, IA-11")
def sudo_nopasswd(ctx):
    if not ctx.fs.exists("/etc/sudoers"):
        return Result(NA, note="sudo is not installed (/etc/sudoers not found)")
    hits = [f"{f}:{n}: {line}" for f, n, line in _sudo_rules(ctx) if "NOPASSWD" in line]
    return Result(FAIL if hits else PASS, _cap(hits) or [f"{len(_sudo_rules(ctx))} sudoers lines checked"])


@check("SUDO-02", "sudo is not open to every user and authentication is not switched off", "sudo", "high",
       "Remove rules that start with `ALL ` (every user) and any `!authenticate` option; grant sudo "
       "through an admin group instead.", ["SUDOERS", "NIST-53"], "AC-6")
def sudo_everyone(ctx):
    if not ctx.fs.exists("/etc/sudoers"):
        return Result(NA, note="sudo is not installed (/etc/sudoers not found)")
    hits = [f"{f}:{n}: {line}" for f, n, line in _sudo_rules(ctx)
            if "!authenticate" in line or re.match(r"^ALL\s+\S+\s*=", line)]
    return Result(FAIL if hits else PASS, _cap(hits) or [f"{len(_sudo_rules(ctx))} sudoers lines checked"])


@check("SUDO-03", "sudoers files can only be changed by root", "sudo", "high",
       "`chown root:root /etc/sudoers /etc/sudoers.d/* && chmod 440 /etc/sudoers /etc/sudoers.d/*`.",
       ["SUDOERS", "CIS"], "CM-5, AC-6")
def sudo_perms(ctx):
    if not ctx.fs.exists("/etc/sudoers"):
        return Result(NA, note="sudo is not installed (/etc/sudoers not found)")
    files = ps.sudoers_files(ctx.fs)
    files += [p for p in ctx.fs.glob("/etc/sudoers.d/*") if p not in files and ctx.fs.is_file(p)]
    return perm_check(ctx, files, 0o440)


# ================================================================ services

LEGACY_PACKAGES = {
    "telnetd", "inetutils-telnetd", "telnetd-ssl", "telnet-server", "rsh-server", "rsh-redone-server",
    "rsh-server-krb", "nis", "ypserv", "tftpd", "tftpd-hpa", "atftpd", "tftp-server", "xinetd",
    "openbsd-inetd", "inetutils-inetd", "talkd", "inetutils-talkd",
}
LEGACY_PORTS = {21: "ftp", 23: "telnet", 69: "tftp", 111: "rpcbind", 512: "rexec", 513: "rlogin",
                514: "rsh", 6000: "X11"}


@check("SVC-01", "No legacy cleartext or remote-shell servers are installed", "services", "high",
       "Remove them (`apt purge telnetd rsh-server tftpd-hpa nis xinetd ...`) and use SSH/SFTP instead.",
       ["CIS", "NIST-123", "DEBSEC"], "CM-7")
def svc_legacy_pkgs(ctx):
    kind, pkgs = ctx.packages
    if not kind:
        return Result(NA, note="no dpkg or apk package database found (RPM is not read)")
    bad = sorted(pkgs & LEGACY_PACKAGES)
    return Result(FAIL if bad else PASS, [f"installed: {p}" for p in bad] or
                  [f"{len(pkgs)} installed {kind} packages checked against {len(LEGACY_PACKAGES)} legacy names"])


@check("SVC-02", "No legacy network services are listening", "services", "high",
       "Stop and disable the service (`systemctl disable --now NAME`), or firewall the port.",
       ["CIS", "NIST-123"], "CM-7, SC-7")
def svc_listening(ctx):
    if not ctx.fs.live:
        return Result(NA, note="only checked on a live host (images and directory trees have no running services)")
    socks = ps.listening_tcp(ctx.fs)
    exposed = [(ip, port) for ip, port in socks if not ps.is_loopback(ip)]
    bad = [f"TCP {port} ({LEGACY_PORTS[port]}) listening on {ip}" for ip, port in exposed if port in LEGACY_PORTS]
    ev = bad or [f"{len(socks)} listening TCP sockets, {len(exposed)} not on loopback; none on legacy ports"]
    return Result(FAIL if bad else PASS, ev)


# ================================================================= updates

def _apt_sources(ctx):
    out = []
    for p in ["/etc/apt/sources.list"] + ctx.fs.glob("/etc/apt/sources.list.d/*.list") + \
            ctx.fs.glob("/etc/apt/sources.list.d/*.sources"):
        for n, raw in enumerate((ctx.read(p) or "").splitlines(), 1):
            line = ps.strip_comment(raw)
            if line:
                out.append((p, n, line))
    return out


@check("UPD-01", "The distribution's security update source is configured", "updates", "medium",
       "Add the security suite (Debian: `<release>-security`, Ubuntu: `<release>-security`) to the APT sources.",
       ["DEBSEC", "UBUNTU", "NIST-53"], "SI-2")
def upd_security_source(ctx):
    if ctx.packages[0] != "dpkg":
        return Result(NA, note="only APT-based systems are checked")
    src = _apt_sources(ctx)
    hits = [f"{f}:{n}: {line}" for f, n, line in src if re.search(r"security", line)]
    if not src:
        return Result(FAIL, ["no APT sources configured"])
    return Result(PASS if hits else FAIL, _cap(hits) or [f"{len(src)} source lines, none for security updates"])


@check("UPD-02", "Security updates are installed automatically", "updates", "medium",
       "`apt install unattended-upgrades` and enable it (`dpkg-reconfigure -plow unattended-upgrades`), "
       "which sets APT::Periodic::Unattended-Upgrade \"1\".", ["DEBUPD", "UBUNTU", "CIS"], "SI-2")
def upd_unattended(ctx):
    kind, pkgs = ctx.packages
    if kind != "dpkg":
        return Result(NA, note="only APT-based systems are checked")
    ev = [f"unattended-upgrades package {'installed' if 'unattended-upgrades' in pkgs else 'not installed'}"]
    enabled = False
    for p in ctx.fs.glob("/etc/apt/apt.conf.d/*"):
        for n, raw in enumerate((ctx.read(p) or "").splitlines(), 1):
            m = re.search(r'APT::Periodic::Unattended-Upgrade\s+"(\d+)"', raw)
            if m:
                enabled = m.group(1) != "0"
                ev.append(f"{p}:{n}: {raw.strip()}")
    ok = enabled and "unattended-upgrades" in pkgs
    return Result(PASS if ok else FAIL, ev)


# ================================================================ firewall

@check("FW-01", "A host firewall drops unsolicited inbound traffic by default", "firewall", "medium",
       "Enable a default-deny inbound policy: `ufw default deny incoming && ufw enable`, or an nftables "
       "input chain with `policy drop` in /etc/nftables.conf (enable nftables.service).",
       ["CIS", "NIST-53", "UBUNTU"], "SC-7")
def fw_default_deny(ctx):
    ev = []
    ufw = ps.key_values(ctx.read("/etc/ufw/ufw.conf") or "", "=")
    ufw_def = ps.key_values(ctx.read("/etc/default/ufw") or "", "=")
    if ufw:
        on = ufw.get("ENABLED", ("no", 0))[0].lower() == "yes"
        pol = ufw_def.get("DEFAULT_INPUT_POLICY", ("?", 0))[0].upper()
        ev.append(f"ufw: ENABLED={'yes' if on else 'no'}, DEFAULT_INPUT_POLICY={pol}")
        if on and pol in ("DROP", "REJECT"):
            return Result(PASS, ev)
    nft = ctx.read("/etc/nftables.conf")
    if nft is not None:
        enabled = ctx.fs.exists("/etc/systemd/system/sysinit.target.wants/nftables.service") or \
            ctx.fs.exists("/etc/systemd/system/multi-user.target.wants/nftables.service")
        drop = re.search(r"hook\s+input[^;}]*;[^}]*?policy\s+drop", nft, re.S) or \
            re.search(r"hook\s+input[^}]*policy\s+drop", nft, re.S)
        ev.append(f"/etc/nftables.conf: input chain policy drop={'yes' if drop else 'no'}, "
                  f"nftables.service enabled={'yes' if enabled else 'no'}")
        if drop and enabled:
            return Result(PASS, ev)
    rules = ctx.read("/etc/iptables/rules.v4") or ctx.read("/etc/sysconfig/iptables")
    if rules is not None:
        drop = re.search(r"^:INPUT\s+(DROP|REJECT)", rules, re.M)
        ev.append(f"saved iptables rules: INPUT policy {'DROP' if drop else 'ACCEPT'}")
        if drop:
            return Result(PASS, ev)
    if ctx.fs.exists("/etc/systemd/system/multi-user.target.wants/firewalld.service"):
        ev.append("firewalld.service is enabled (default zone rejects unsolicited inbound)")
        return Result(PASS, ev)
    return Result(FAIL, ev or ["no ufw, nftables, iptables-persistent or firewalld configuration found"],
                  "containers usually rely on the host's firewall" if not ctx.fs.live else "")


# ======================================================== world-writable / SUID

PRUNE = ("/proc", "/sys", "/dev", "/run")
EXPECTED_SUID = {
    "su", "sudo", "sudoedit", "passwd", "chsh", "chfn", "newgrp", "gpasswd", "mount", "umount", "fusermount",
    "fusermount3", "ping", "ping6", "pkexec", "ssh-keysign", "dbus-daemon-launch-helper", "polkit-agent-helper-1",
    "unix_chkpwd", "chage", "expiry", "crontab", "ssh-agent", "wall", "write", "bsd-write", "at", "sg",
    "mount.nfs", "pam_extrausers_chkpwd", "Xorg.wrap", "utempter", "snap-confine", "staprun", "dotlockfile",
    "dmcrypt-get-device", "chrome-sandbox", "mount.cifs", "pppd", "traceroute6.iputils", "vmware-user-suid-wrapper",
}


def _scan(ctx):
    def run():
        ww_files, ww_dirs, suid, n = [], [], [], 0
        prune = PRUNE + ctx.skip
        for path, m in ctx.fs.walk("/", prune=prune, one_filesystem=ctx.fs.live):
            n += 1
            if m.kind == "file" and m.mode & 0o002:
                ww_files.append(f"{path} (mode {m.perms})")
            elif m.kind == "dir" and m.mode & 0o002 and not m.mode & 0o1000:
                ww_dirs.append(f"{path} (mode {m.perms}, no sticky bit)")
            if m.kind == "file" and m.mode & 0o6000 and posixpath.basename(path) not in EXPECTED_SUID:
                suid.append(f"{path} (mode {m.perms}, uid {m.uid})")
        return ww_files, ww_dirs, suid, n
    return ctx.cached("scan", run)


@check("WW-01", "No world-writable files", "world-writable", "high",
       "Remove write access for others: `chmod o-w FILE`; find them with "
       "`find / -xdev -type f -perm -0002`.", ["CIS", "DEBSEC"], "AC-3, CM-5")
def ww_files(ctx):
    files, _, _, n = _scan(ctx)
    return Result(FAIL if files else PASS, _cap(files) or [f"{n} paths scanned"])


@check("WW-02", "World-writable directories have the sticky bit", "world-writable", "medium",
       "`chmod +t DIR` so users can't delete each other's files (as on /tmp).", ["CIS", "DEBSEC"], "AC-3")
def ww_dirs(ctx):
    _, dirs, _, n = _scan(ctx)
    return Result(FAIL if dirs else PASS, _cap(dirs) or [f"{n} paths scanned"])


@check("WW-03", "No unexpected setuid/setgid programs", "world-writable", "medium",
       "Review each one; if it isn't needed, `chmod u-s,g-s FILE` or remove the package that installed it.",
       ["CIS", "NIST-53"], "AC-6, CM-7")
def ww_suid(ctx):
    _, _, suid, n = _scan(ctx)
    return Result(FAIL if suid else PASS, _cap(suid) or
                  [f"{n} paths scanned; only well-known setuid/setgid programs found"])


# ================================================================== kernel

@check("KRN-01", "Address space layout randomization (ASLR) is fully on", "kernel", "medium",
       "Remove any `kernel.randomize_va_space` override, or set it to 2 in /etc/sysctl.d/.",
       ["KERNEL", "CIS"], "SI-16")
def krn_aslr(ctx):
    val, src = ps.sysctl(ctx.fs, "kernel.randomize_va_space")
    if val is None:
        return Result(PASS, [f"kernel.randomize_va_space {src}; the kernel default is 2"])
    return Result(PASS if val == "2" else FAIL, [f"kernel.randomize_va_space = {val} ({src})"])


# ===================================================================== run

@dataclass
class Finding:
    check: Check
    result: Result


def run_checks(fs: BaseFS, skip: tuple[str, ...] = (), only: set[str] | None = None,
               now: float | None = None) -> list[Finding]:
    ctx = Context(fs, skip, now)
    out = []
    for c in REGISTRY:
        if only and c.id not in only:
            continue
        try:
            res = c.fn(ctx)
        except PermissionError as e:
            res = Result(NA, note=f"could not read {e.filename or 'a file'} (permission denied); run as root")
        out.append(Finding(c, res))
    return out
