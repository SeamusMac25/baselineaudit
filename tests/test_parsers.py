from baselineaudit import parsers as ps


def test_sshd_first_value_wins_include_and_match(tree):
    f = tree({
        "etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"
                               "Match User bob\n  PasswordAuthentication yes\nMatch all\nX11Forwarding no\n",
        "etc/ssh/sshd_config.d/10-a.conf": "PermitRootLogin no\nPasswordAuthentication no\n",
    })
    cfg = ps.sshd_config(f)
    assert cfg.get("PermitRootLogin") == ("no", "/etc/ssh/sshd_config.d/10-a.conf:1")
    assert cfg.get("passwordauthentication")[0] == "no"          # Match block ignored
    assert cfg.get("X11Forwarding")[0] == "no"                    # back to global after "Match all"
    assert cfg.get("ClientAliveInterval") == ("0", "OpenSSH default")


def test_sshd_equals_syntax_and_relative_include(tree):
    f = tree({"etc/ssh/sshd_config": "Include extra.conf\n", "etc/ssh/extra.conf": "PermitRootLogin=no\n"})
    assert ps.sshd_config(f).get("PermitRootLogin")[0] == "no"


def test_sudoers_includes_continuation_and_skipped_names(tree):
    f = tree({
        "etc/sudoers": "root ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n#includedir /etc/sudoers.d\n",
        "etc/sudoers.d/ops": "ops ALL=(ALL) \\\n    NOPASSWD: /bin/systemctl\n",
        "etc/sudoers.d/old.bak": "evil ALL=(ALL) NOPASSWD: ALL\n",      # has a '.', sudo skips it
        "etc/sudoers.d/tmp~": "evil ALL=(ALL) NOPASSWD: ALL\n",
    })
    rules = ps.sudoers_rules(f)
    texts = [r[2] for r in rules]
    assert "ops ALL=(ALL) NOPASSWD: /bin/systemctl" in texts
    assert not any("evil" in t for t in texts)


def test_packages_dpkg_and_apk(tree):
    f = tree({"var/lib/dpkg/status": "Package: a\nStatus: install ok installed\n\n"
                                     "Package: b\nStatus: deinstall ok config-files\n\n"})
    assert ps.installed_packages(f) == ("dpkg", {"a"})


def test_packages_apk(tmp_path):
    from baselineaudit.fs import DirFS
    (tmp_path / "lib/apk/db").mkdir(parents=True)
    (tmp_path / "lib/apk/db/installed").write_text("C:x\nP:musl\nV:1\n\nP:busybox\n")
    assert ps.installed_packages(DirFS(str(tmp_path))) == ("apk", {"musl", "busybox"})


def test_sysctl_order_last_file_wins(tree):
    f = tree({"usr/lib/sysctl.d/50-default.conf": "kernel.randomize_va_space = 2\n",
              "etc/sysctl.d/90-override.conf": "kernel/randomize_va_space=1\n",
              "etc/sysctl.conf": "# nothing\n"})
    assert ps.sysctl(f, "kernel.randomize_va_space") == ("1", "/etc/sysctl.d/90-override.conf:1")
    assert ps.sysctl(f, "fs.suid_dumpable")[0] is None


def test_listening_tcp_parsing(tree):
    f = tree({"proc/net/tcp":
              "  sl  local_address rem_address   st\n"
              "   0: 00000000:0017 00000000:0000 0A 0\n"          # 0.0.0.0:23 LISTEN
              "   1: 0100007F:0CEA 00000000:0000 0A 0\n"          # 127.0.0.1:3306 LISTEN
              "   2: 0100007F:0050 0100007F:A000 01 0\n",         # established, ignored
              "proc/net/tcp6":
              "  sl  local_address rem_address st\n"
              "   0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 0\n"})
    socks = ps.listening_tcp(f)
    assert ("0.0.0.0", 23) in socks and ("127.0.0.1", 3306) in socks
    assert ("0000:0000:0000:0000:0000:0000:0000:0001", 22) in socks
    assert ps.is_loopback("127.0.0.1") and ps.is_loopback("0000:0000:0000:0000:0000:0000:0000:0001")
    assert not ps.is_loopback("0.0.0.0")


def test_passwd_and_key_values(tree):
    f = tree({"etc/passwd": "root:x:0:0:root:/root:/bin/bash\nbroken line\n",
              "etc/login.defs": "# c\nUID_MIN 1000\nUMASK\t027\n"})
    assert [a.name for a in ps.passwd(f)] == ["root"]
    assert ps.key_values(f.read_text("/etc/login.defs"))["UMASK"] == ("027", 3)
