"""Read-only views of a Linux filesystem.

Two backends share one small interface:

* DirFS  - a directory on disk (``/`` for the live host, or an unpacked tree).
* TarFS  - one or more container image layer tarballs, applied in order
           (later layers win, ``.wh.`` whiteout files delete earlier entries).
           Ownership and permission bits come straight from the tar headers,
           so nothing has to be extracted.

Every path is an absolute path *inside* the audited system ("/etc/shadow").
Symlinks are resolved inside the audited root, never against the host, so an
absolute link in an image cannot make the tool read the auditor's own files.
Nothing here writes, changes permissions or opens a network connection.
"""

from __future__ import annotations

import fnmatch
import os
import posixpath
import stat as st
import tarfile
from dataclasses import dataclass
from typing import Iterator

MAX_LINKS = 40


@dataclass(frozen=True)
class Meta:
    mode: int          # permission bits incl. setuid/setgid/sticky (e.g. 0o4755)
    uid: int
    gid: int
    kind: str          # "file", "dir", "link", "other"
    size: int
    mtime: float
    dev: int = 0       # device id (DirFS only), used to stay on one filesystem

    @property
    def perms(self) -> str:
        return oct(self.mode & 0o7777)[2:].rjust(4, "0")


def norm(path: str) -> str:
    p = posixpath.normpath("/" + path.lstrip("/"))
    return "/" if p in ("/", "//") else p


class BaseFS:
    live = False            # True only for the running host ("/")
    ownership_reliable = True
    label = ""

    # --- implemented by subclasses
    def _lmeta(self, path: str) -> Meta | None: ...
    def _readlink(self, path: str) -> str: ...
    def _read_bytes(self, path: str) -> bytes: ...
    def _listdir(self, path: str) -> list[str]: ...

    # --- shared helpers
    def resolve(self, path: str) -> str | None:
        """Follow symlinks inside the audited root. None if the path doesn't exist."""
        parts = [x for x in norm(path).split("/") if x]
        cur, hops = "/", 0
        while parts:
            name = parts.pop(0)
            nxt = norm(posixpath.join(cur, name))
            m = self._lmeta(nxt)
            if m is None:
                return None
            if m.kind == "link":
                hops += 1
                if hops > MAX_LINKS:
                    return None
                target = self._readlink(nxt)
                base = "/" if target.startswith("/") else cur
                parts = [x for x in norm(posixpath.join(base, target)).split("/") if x] + parts
                cur = "/"
                continue
            cur = nxt
        return cur

    def meta(self, path: str, follow: bool = True) -> Meta | None:
        if not follow:
            return self._lmeta(norm(path))
        real = self.resolve(path)
        return self._lmeta(real) if real else None

    def exists(self, path: str) -> bool:
        return self.meta(path) is not None

    def is_file(self, path: str) -> bool:
        m = self.meta(path)
        return m is not None and m.kind == "file"

    def is_dir(self, path: str) -> bool:
        m = self.meta(path)
        return m is not None and m.kind == "dir"

    def read_text(self, path: str) -> str:
        """Raises FileNotFoundError, or PermissionError if we may not read it."""
        real = self.resolve(path)
        if real is None or self._lmeta(real).kind != "file":
            raise FileNotFoundError(path)
        return self._read_bytes(real).decode("utf-8", errors="replace")

    def listdir(self, path: str) -> list[str]:
        real = self.resolve(path)
        if real is None or self._lmeta(real).kind != "dir":
            return []
        return sorted(self._listdir(real))

    def glob(self, pattern: str) -> list[str]:
        """Simple glob: wildcards only in the last path component (like /etc/ssh/sshd_config.d/*.conf)."""
        d, pat = posixpath.split(norm(pattern))
        return [posixpath.join(d, n) for n in self.listdir(d) if fnmatch.fnmatch(n, pat)]

    def walk(self, top: str = "/", prune: tuple[str, ...] = (),
             one_filesystem: bool = False) -> Iterator[tuple[str, Meta]]:
        """Yield (path, meta) for everything under top, without following symlinks.

        one_filesystem=True stays on the device of `top` (like `find -xdev`),
        which keeps a live audit out of network mounts and pseudo-filesystems.
        """
        top_meta = self._lmeta(norm(top))
        dev = top_meta.dev if top_meta else 0
        stack = [norm(top)]
        while stack:
            d = stack.pop()
            try:
                names = self._listdir(d)
            except (PermissionError, FileNotFoundError, NotADirectoryError):
                continue
            for n in sorted(names, reverse=True):
                p = norm(posixpath.join(d, n))
                if p in prune:
                    continue
                m = self._lmeta(p)
                if m is None:
                    continue
                if one_filesystem and m.dev != dev:
                    continue
                yield p, m
                if m.kind == "dir":
                    stack.append(p)


def _kind(mode: int) -> str:
    if st.S_ISLNK(mode):
        return "link"
    if st.S_ISDIR(mode):
        return "dir"
    if st.S_ISREG(mode):
        return "file"
    return "other"


class DirFS(BaseFS):
    def __init__(self, root: str = "/"):
        self.root = os.path.abspath(root)
        self.live = self.root == "/"
        # Files unpacked by a normal user are owned by that user, so "is it
        # owned by root?" can only be answered for the live host or when
        # running as root.
        self.ownership_reliable = self.live or os.geteuid() == 0
        self.label = "live host" if self.live else f"directory {root}"

    def _host(self, path: str) -> str:
        return os.path.join(self.root, norm(path).lstrip("/"))

    def _lmeta(self, path):
        try:
            s = os.lstat(self._host(path))
        except (FileNotFoundError, NotADirectoryError, PermissionError):
            return None
        return Meta(st.S_IMODE(s.st_mode), s.st_uid, s.st_gid, _kind(s.st_mode), s.st_size, s.st_mtime,
                    s.st_dev)

    def _readlink(self, path):
        return os.readlink(self._host(path))

    def _read_bytes(self, path):
        with open(self._host(path), "rb") as fh:
            return fh.read()

    def _listdir(self, path):
        return os.listdir(self._host(path))


class TarFS(BaseFS):
    """Container image layers (a `docker save` layer.tar, an OCI layer, or a `docker export`)."""

    def __init__(self, layers: list[str]):
        self.label = "image layers " + ", ".join(os.path.basename(x) for x in layers)
        self._entries: dict[str, tuple[tarfile.TarFile, tarfile.TarInfo]] = {"/": (None, None)}
        self._children: dict[str, set[str]] = {"/": set()}
        self._tars = []
        for layer in layers:
            tf = tarfile.open(layer, "r:*")
            self._tars.append(tf)
            members = tf.getmembers()
            # Whiteouts first, so a layer can delete a path and re-create it.
            for m in members:
                p = norm(m.name)
                d, base = posixpath.split(p)
                if base == ".wh..wh..opq":
                    for c in list(self._children.get(d, ())):
                        self._remove(posixpath.join(d, c))
                elif base.startswith(".wh."):
                    self._remove(posixpath.join(d, base[4:]))
            for m in members:
                p = norm(m.name)
                if posixpath.basename(p).startswith(".wh."):
                    continue
                if p == "/":
                    continue
                self._add(p, tf, m)

    def close(self):
        for t in self._tars:
            t.close()

    def _add(self, p, tf, m):
        d = posixpath.dirname(p)
        if d not in self._entries:            # implicit parent directory
            self._add(d, None, None)
        self._entries[p] = (tf, m)
        self._children.setdefault(d, set()).add(posixpath.basename(p))
        if m is None or m.isdir():
            self._children.setdefault(p, set())

    def _remove(self, p):
        p = norm(p)
        for c in list(self._children.get(p, ())):
            self._remove(posixpath.join(p, c))
        self._entries.pop(p, None)
        self._children.pop(p, None)
        self._children.get(posixpath.dirname(p), set()).discard(posixpath.basename(p))

    def _lmeta(self, path):
        e = self._entries.get(norm(path))
        if e is None:
            return None
        tf, m = e
        if m is None:
            return Meta(0o755, 0, 0, "dir", 0, 0.0)
        if m.issym():
            kind = "link"
        elif m.isdir():
            kind = "dir"
        elif m.isfile() or m.islnk():
            kind = "file"
        else:
            kind = "other"
        size = m.size
        if m.islnk():
            tgt = self._entries.get(norm(m.linkname))
            size = tgt[1].size if tgt and tgt[1] is not None else 0
        return Meta(m.mode & 0o7777, m.uid, m.gid, kind, size, float(m.mtime))

    def _readlink(self, path):
        return self._entries[norm(path)][1].linkname

    def _read_bytes(self, path):
        tf, m = self._entries[norm(path)]
        if m.islnk():
            tgt = self._entries.get(norm(m.linkname))
            if tgt is None:
                raise FileNotFoundError(path)
            tf, m = tgt
        fh = tf.extractfile(m)
        return fh.read() if fh else b""

    def _listdir(self, path):
        p = norm(path)
        if p not in self._children:
            raise NotADirectoryError(path)
        return list(self._children[p])


def open_fs(root: str | None = None, image_layers: list[str] | None = None) -> BaseFS:
    if image_layers:
        return TarFS(image_layers)
    return DirFS(root or "/")
