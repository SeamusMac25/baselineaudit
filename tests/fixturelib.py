"""Turn a fixture directory into a container-style layer tarball.

Git can't store owners or modes like 0640, so each fixture has a MANIFEST.csv
listing the special ones; everything else becomes root-owned 0644 files and
0755 directories. Building a tar (instead of chmod-ing files on disk) lets the
tests use real root ownership without running as root.
"""

import csv
import io
import os
import tarfile
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"


def build_tar(name: str, dest: Path) -> Path:
    src = FIXTURES / name
    manifest = {}
    with open(src / "MANIFEST.csv", newline="") as fh:
        for row in csv.DictReader(fh):
            manifest[row["path"]] = row
    out = dest / f"{name}.tar"
    with tarfile.open(out, "w") as tf:
        def add_dir(rel):
            info = tarfile.TarInfo(rel.lstrip("/") or ".")
            info.type, info.mode = tarfile.DIRTYPE, 0o755
            m = manifest.get(rel)
            if m:
                info.mode, info.uid, info.gid = int(m["mode"], 8), int(m["uid"]), int(m["gid"])
            tf.addfile(info)
        seen_dirs = set()
        for dirpath, dirnames, filenames in os.walk(src):
            dirnames.sort()
            rel_dir = "/" + os.path.relpath(dirpath, src).replace(os.sep, "/").lstrip("./")
            rel_dir = "/" if rel_dir in ("/", "/.") else rel_dir
            if rel_dir != "/":
                add_dir(rel_dir)
                seen_dirs.add(rel_dir)
            for fn in sorted(filenames):
                if rel_dir == "/" and fn == "MANIFEST.csv":
                    continue
                rel = (rel_dir.rstrip("/") + "/" + fn)
                data = (Path(dirpath) / fn).read_bytes()
                info = tarfile.TarInfo(rel.lstrip("/"))
                info.size, info.mode = len(data), 0o644
                m = manifest.get(rel)
                if m:
                    info.mode, info.uid, info.gid = int(m["mode"], 8), int(m["uid"]), int(m["gid"])
                tf.addfile(info, io.BytesIO(data))
        for rel, m in manifest.items():
            if m["type"] == "dir" and rel not in seen_dirs:
                add_dir(rel)
            elif m["type"] == "link":
                info = tarfile.TarInfo(rel.lstrip("/"))
                info.type, info.linkname, info.mode = tarfile.SYMTYPE, m["target"], 0o777
                tf.addfile(info)
    return out


def build_dir(name: str, dest: Path) -> Path:
    """Copy a fixture to a real directory and apply the manifest's modes (owners can't be set)."""
    root = dest / name
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(build_tar(name, dest)) as tf:
        for m in tf.getmembers():
            target = root / m.name
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif m.issym():
                target.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(m.linkname, target)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(tf.extractfile(m).read())
        for m in tf.getmembers():
            if not m.issym():
                os.chmod(root / m.name, m.mode)
    return root
