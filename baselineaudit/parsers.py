"""Small parsers for the configuration files the checks read.

Each parser takes a filesystem view (see fs.py) so it works the same on the
live host, an unpacked directory or container image layers.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field

from .fs import BaseFS


def _read(fs: BaseFS, path: str) -> str | None:
    try:
        return fs.read_text(path)
    except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
        return None


def strip_comment(line: str) -> str:
    return line.split("#", 1)[0].strip()


# ----------------------------------------------------------------- os-release

def os_release(fs: BaseFS) -> dict[str, str]:
    text = _read(fs, "/etc/os-release") or _read(fs, "/usr/lib/os-release") or ""
    out = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            out[k.strip()] = v.strip().strip('"')
    return out


# --------------------------------------------------------------- sshd_config

# OpenSSH's built-in defaults for the settings we check (see sshd_config(5)).
SSHD_DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "kbdinteractiveauthentication": "yes",
    "usepam": "no",
    "permitemptypasswords": "no",
    "x11forwarding": "no",
    "clientaliveinterval": "0",
    "clientalivecountmax": "3",
}


@dataclass
class SshdConfig:
    found: bool
    values: dict[str, tuple[str, str]] = field(default_factory=dict)   # key -> (value, "file:line")
    files: list[str] = field(default_factory=list)

    def get(self, key: str) -> tuple[str, str]:
        """Effective value and where it came from ("default" if not set)."""
        key = key.lower()
        if key in self.values:
            return self.values[key]
        return SSHD_DEFAULTS.get(key, ""), "OpenSSH default"


def sshd_config(fs: BaseFS, path: str = "/etc/ssh/sshd_config") -> SshdConfig:
    """Effective *global* sshd settings: first value wins, Include is followed,
    and settings inside `Match` blocks are ignored (they only apply to some users)."""
    cfg = SshdConfig(found=fs.is_file(path))
    if cfg.found:
        _sshd_file(fs, path, cfg, depth=0)
    return cfg


def _sshd_file(fs: BaseFS, path: str, cfg: SshdConfig, depth: int) -> None:
    text = _read(fs, path)
    if text is None or depth > 8:
        return
    cfg.files.append(path)
    in_match = False
    for n, raw in enumerate(text.splitlines(), 1):
        line = strip_comment(raw)
        if not line:
            continue
        parts = re.split(r"[\s=]+", line, maxsplit=1)
        key = parts[0].lower()
        val = parts[1].strip().strip('"') if len(parts) > 1 else ""
        if key == "match":
            in_match = val.lower() != "all"
            continue
        if in_match:
            continue
        if key == "include":
            for pat in val.split():
                if not pat.startswith("/"):
                    pat = posixpath.join("/etc/ssh", pat)
                for inc in sorted(fs.glob(pat)) if any(c in pat for c in "*?[") else [pat]:
                    _sshd_file(fs, inc, cfg, depth + 1)
            continue
        if key not in cfg.values:
            cfg.values[key] = (val.lower(), f"{path}:{n}")


# ---------------------------------------------------------- key/value files

def key_values(text: str, sep: str | None = None) -> dict[str, tuple[str, int]]:
    """'KEY VALUE' (login.defs) or 'key = value' (pwquality.conf). Last one wins."""
    out = {}
    for n, raw in enumerate(text.splitlines(), 1):
        line = strip_comment(raw)
        if not line:
            continue
        if sep:
            k, s, v = line.partition(sep)
            if not s:
                continue
        else:
            bits = line.split(None, 1)
            k, v = bits[0], bits[1] if len(bits) > 1 else ""
        out[k.strip()] = (v.strip().strip('"'), n)
    return out


# ------------------------------------------------------------ passwd/shadow

@dataclass
class Account:
    name: str
    uid: int
    gid: int
    home: str
    shell: str
    line: int


def passwd(fs: BaseFS) -> list[Account]:
    out = []
    for n, line in enumerate((_read(fs, "/etc/passwd") or "").splitlines(), 1):
        f = line.split(":")
        if len(f) >= 7 and f[2].lstrip("-").isdigit():
            out.append(Account(f[0], int(f[2]), int(f[3]) if f[3].isdigit() else -1, f[5], f[6], n))
    return out


def shadow(fs: BaseFS) -> list[tuple[str, str, int]]:
    """(user, password field, line). Raises PermissionError if unreadable."""
    text = fs.read_text("/etc/shadow")
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        f = line.split(":")
        if len(f) >= 2 and f[0]:
            out.append((f[0], f[1], n))
    return out


# ------------------------------------------------------------------- sudoers

def sudoers_files(fs: BaseFS, path: str = "/etc/sudoers", depth: int = 0) -> list[str]:
    """/etc/sudoers plus everything it includes (sudoers(5) include rules)."""
    if depth > 8 or not fs.is_file(path):
        return []
    files = [path]
    try:
        text = _read(fs, path) or ""
    except PermissionError:
        if depth == 0:
            # Still list sudoers.d so its permissions can be checked without reading it.
            return files + [p for p in fs.glob("/etc/sudoers.d/*") if fs.is_file(p)]
        return files
    for line in text.splitlines():
        m = re.match(r"^\s*[#@](include|includedir)\s+(\S+)", line)
        if not m:
            continue
        kind, target = m.groups()
        if not target.startswith("/"):
            target = posixpath.join(posixpath.dirname(path), target)
        if kind == "include":
            files += sudoers_files(fs, target, depth + 1)
        else:
            for name in fs.listdir(target):
                # sudo skips names containing '.' or ending in '~'
                if "." in name or name.endswith("~"):
                    continue
                files += sudoers_files(fs, posixpath.join(target, name), depth + 1)
    return files


def sudoers_rules(fs: BaseFS) -> list[tuple[str, int, str]]:
    """Logical sudoers lines (continuations joined), comments and includes removed."""
    out = []
    for path in sudoers_files(fs):
        buf, start = "", 0
        for n, raw in enumerate((_read(fs, path) or "").splitlines(), 1):
            if re.match(r"^\s*[#@]include", raw):
                continue
            line = raw.split("#", 1)[0].rstrip()
            if not buf:
                start = n
            if line.endswith("\\"):
                buf += line[:-1] + " "
                continue
            buf += line
            if buf.strip():
                out.append((path, start, " ".join(buf.split())))
            buf = ""
    return out


# ------------------------------------------------------------------ packages

def installed_packages(fs: BaseFS) -> tuple[str, set[str]]:
    """('dpkg'|'apk'|'', names). RPM databases are not read (see README)."""
    text = _read(fs, "/var/lib/dpkg/status")
    if text is not None:
        pkgs, name = set(), None
        for line in text.splitlines():
            if line.startswith("Package:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("Status:") and name and line.split(":", 1)[1].split()[-1] == "installed":
                pkgs.add(name)
        return "dpkg", pkgs
    text = _read(fs, "/lib/apk/db/installed")
    if text is not None:
        return "apk", {ln[2:].strip() for ln in text.splitlines() if ln.startswith("P:")}
    return "", set()


# --------------------------------------------------------------------- sysctl

SYSCTL_FILES = ["/usr/lib/sysctl.d/*.conf", "/lib/sysctl.d/*.conf", "/etc/sysctl.d/*.conf"]


def sysctl(fs: BaseFS, key: str) -> tuple[str | None, str]:
    """Live host: the running kernel value from /proc/sys. Otherwise: the value the
    config files would set at boot (None if nothing sets it)."""
    if fs.live:
        v = _read(fs, "/proc/sys/" + key.replace(".", "/"))
        if v is not None:
            return v.strip(), "/proc/sys (running kernel)"
    # systemd-sysctl order: files sorted by name across dirs (/etc wins on ties), then /etc/sysctl.conf
    by_name: dict[str, str] = {}
    for pat in SYSCTL_FILES:
        for p in fs.glob(pat):
            by_name[posixpath.basename(p)] = p
    files = [by_name[k] for k in sorted(by_name)] + ["/etc/sysctl.conf"]
    value, where = None, "not set in any sysctl config file"
    for p in files:
        for n, raw in enumerate((_read(fs, p) or "").splitlines(), 1):
            line = strip_comment(raw.replace(";", "#", 1) if raw.lstrip().startswith(";") else raw)
            k, s, v = line.partition("=")
            if s and k.strip().replace("/", ".") == key:
                value, where = v.strip(), f"{p}:{n}"
    return value, where


# ------------------------------------------------------------ listening ports

LISTEN = "0A"


def _hex_addr(h: str) -> str:
    addr, port = h.split(":")
    if len(addr) == 8:
        ip = ".".join(str(int(addr[i:i + 2], 16)) for i in (6, 4, 2, 0))
    else:
        words = [addr[i:i + 8] for i in range(0, 32, 8)]
        b = b"".join(bytes.fromhex(w)[::-1] for w in words)
        ip = ":".join(b[i:i + 2].hex() for i in range(0, 16, 2))
    return f"{ip}:{int(port, 16)}"


def listening_tcp(fs: BaseFS) -> list[tuple[str, int]]:
    """(local address, port) for listening TCP sockets, from /proc/net/tcp{,6}. Live host only."""
    out = []
    for p in ("/proc/net/tcp", "/proc/net/tcp6"):
        for line in (_read(fs, p) or "").splitlines()[1:]:
            f = line.split()
            if len(f) > 3 and f[3] == LISTEN:
                addr = _hex_addr(f[1])
                ip, _, port = addr.rpartition(":")
                out.append((ip, int(port)))
    return sorted(set(out), key=lambda x: (x[1], x[0]))


def is_loopback(ip: str) -> bool:
    return ip.startswith("127.") or ip == "0000:0000:0000:0000:0000:0000:0000:0001" or \
        ip.startswith("0000:0000:0000:0000:0000:ffff:7f")
