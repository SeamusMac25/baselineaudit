import io
import os
import tarfile

from baselineaudit import fs


def _tar(path, entries):
    """entries: (name, kind, data_or_target, mode, uid)"""
    with tarfile.open(path, "w") as tf:
        for name, kind, payload, mode, uid in entries:
            info = tarfile.TarInfo(name)
            info.mode, info.uid = mode, uid
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            elif kind == "sym":
                info.type, info.linkname = tarfile.SYMTYPE, payload
                tf.addfile(info)
            elif kind == "hard":
                info.type, info.linkname = tarfile.LNKTYPE, payload
                tf.addfile(info)
            else:
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
    return str(path)


def test_dirfs_reads_and_meta(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "shadow").write_text("x")
    os.chmod(tmp_path / "etc" / "shadow", 0o640)
    f = fs.DirFS(str(tmp_path))
    assert f.read_text("/etc/shadow") == "x"
    assert f.meta("/etc/shadow").perms == "0640" and f.is_dir("/etc")
    assert not f.live and fs.DirFS("/").live


def test_symlinks_stay_inside_root(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "real").write_text("inside")
    os.symlink("/etc/real", tmp_path / "etc" / "abs")                 # absolute: must resolve in root
    os.symlink("../../../../../etc/real", tmp_path / "etc" / "climb")  # tries to climb out
    os.symlink("/etc/hostname", tmp_path / "etc" / "host")             # host file that isn't in root
    f = fs.DirFS(str(tmp_path))
    assert f.read_text("/etc/abs") == "inside"
    assert f.read_text("/etc/climb") == "inside"
    assert not f.exists("/etc/host")


def test_symlink_loop_does_not_hang(tmp_path):
    os.symlink("b", tmp_path / "a")
    os.symlink("a", tmp_path / "b")
    assert fs.DirFS(str(tmp_path)).meta("/a") is None


def test_tarfs_layers_whiteouts_and_ownership(tmp_path):
    base = _tar(tmp_path / "l1.tar", [
        ("etc", "dir", None, 0o755, 0),
        ("etc/shadow", "file", b"old", 0o640, 0),
        ("etc/remove-me", "file", b"x", 0o644, 0),
        ("opt/app/a", "file", b"a", 0o644, 0),          # parent dirs implied
        ("opt/app/b", "file", b"b", 0o644, 0),
    ])
    top = _tar(tmp_path / "l2.tar", [
        ("etc/shadow", "file", b"new", 0o600, 0),
        ("etc/.wh.remove-me", "file", b"", 0o644, 0),
        ("opt/app/.wh..wh..opq", "file", b"", 0o644, 0),
        ("opt/app/c", "file", b"c", 0o644, 0),
        ("usr/bin/tool", "file", b"t", 0o4755, 0),
        ("usr/bin/tool2", "hard", "usr/bin/tool", 0o4755, 0),
        ("etc/link", "sym", "/etc/shadow", 0o777, 0),
    ])
    f = fs.TarFS([base, top])
    assert f.read_text("/etc/shadow") == "new" and f.meta("/etc/shadow").perms == "0600"
    assert not f.exists("/etc/remove-me")
    assert f.listdir("/opt/app") == ["c"]
    assert f.read_text("/usr/bin/tool2") == "t" and f.meta("/usr/bin/tool").perms == "4755"
    assert f.read_text("/etc/link") == "new"
    assert f.meta("/etc/link", follow=False).kind == "link"
    assert f.is_dir("/usr/bin")


def test_walk_prune_and_glob(tmp_path):
    t = _tar(tmp_path / "l.tar", [("proc/1/x", "file", b"", 0o644, 0), ("etc/a.conf", "file", b"", 0o644, 0),
                                  ("etc/b.txt", "file", b"", 0o644, 0)])
    f = fs.TarFS([t])
    paths = [p for p, _ in f.walk("/", prune=("/proc",))]
    assert "/etc/a.conf" in paths and not any(p.startswith("/proc") for p in paths)
    assert f.glob("/etc/*.conf") == ["/etc/a.conf"]


def test_open_fs_picks_backend(tmp_path):
    t = _tar(tmp_path / "l.tar", [("etc/x", "file", b"", 0o644, 0)])
    assert isinstance(fs.open_fs(image_layers=[t]), fs.TarFS)
    assert isinstance(fs.open_fs(str(tmp_path)), fs.DirFS)
