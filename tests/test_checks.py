"""Every check on the two fixture trees, plus edge cases."""

import os

import pytest

from baselineaudit import checks
from baselineaudit.checks import FAIL, NA, PASS
from baselineaudit.fs import DirFS

ALL_IDS = [c.id for c in checks.REGISTRY]
LIVE_ONLY = {"SVC-02"}


def test_catalogue():
    assert len(ALL_IDS) == 28 and len(set(ALL_IDS)) == 28
    for c in checks.REGISTRY:
        assert c.severity in checks.SEVERITY_WEIGHT and c.remediation and c.refs and c.nist


@pytest.mark.parametrize("cid", ALL_IDS)
def test_hardened_fixture_passes(results, cid):
    r = results["hardened"][cid]
    assert r.status == (NA if cid in LIVE_ONLY else PASS), (cid, r)


@pytest.mark.parametrize("cid", ALL_IDS)
def test_weak_fixture_fails(results, cid):
    r = results["weak"][cid]
    assert r.status == (NA if cid in LIVE_ONLY else FAIL), (cid, r)
    if r.status == FAIL:
        assert r.evidence, cid


def test_weak_evidence_points_at_the_problem(results):
    w = results["weak"]
    assert "toor has UID 0" in " ".join(w["ACC-01"].evidence)
    assert "guest has an empty password" in " ".join(w["ACC-02"].evidence)
    assert any("NOPASSWD" in e for e in w["SUDO-01"].evidence)
    assert any("!authenticate" in e for e in w["SUDO-02"].evidence)
    assert any("owned by uid 1000" in e for e in w["SUDO-03"].evidence)
    assert w["SVC-01"].evidence == ["installed: openbsd-inetd", "installed: telnetd"]
    assert any("/usr/local/bin/helper" in e for e in w["WW-03"].evidence)
    assert any("/srv/shared" in e for e in w["WW-02"].evidence)
    assert "10-debug.conf" in w["KRN-01"].evidence[0]


def test_match_block_does_not_leak_into_global(results):
    ev = results["hardened"]["SSH-02"].evidence
    assert ev[0] == "PasswordAuthentication = no (/etc/ssh/sshd_config.d/50-hardening.conf:2)"


# ------------------------------------------------------------------ edge cases
def run(fsys, cid):
    return checks.run_checks(fsys, only={cid})[0].result


def test_no_ssh_server_is_not_applicable(tree):
    f = tree({"etc/ssh/ssh_config": "Host *\n"})
    for cid in [i for i in ALL_IDS if i.startswith("SSH")]:
        assert run(f, cid).status == NA


def test_prohibit_password_default_fails_with_note(tree):
    r = run(tree({"etc/ssh/sshd_config": "# defaults only\n"}), "SSH-01")
    assert r.status == FAIL and "prohibit-password" in r.note
    assert "OpenSSH default" in r.evidence[0]


def test_password_auth_needs_kbd_off_or_no_pam(tree):
    assert run(tree({"etc/ssh/sshd_config": "PasswordAuthentication no\nUsePAM yes\n"}), "SSH-02").status == FAIL
    assert run(tree({"etc/ssh/sshd_config": "PasswordAuthentication no\nUsePAM no\n"}), "SSH-02").status == PASS
    assert run(tree({"etc/ssh/sshd_config": "PasswordAuthentication no\nChallengeResponseAuthentication no\n"}),
               "SSH-02").status == PASS


def test_idle_timeout_bounds(tree):
    ok = tree({"etc/ssh/sshd_config": "ClientAliveInterval 300s\nClientAliveCountMax 3\n"})
    assert run(ok, "SSH-05").status == PASS


def test_sudo_missing_is_not_applicable(tree):
    f = tree({"etc/passwd": "root:x:0:0::/root:/bin/sh\n"})
    assert {run(f, c).status for c in ("SUDO-01", "SUDO-02", "SUDO-03")} == {NA}


def test_no_pam_is_not_applicable(tree):
    f = tree({"etc/passwd": "root:x:0:0::/root:/bin/sh\n"})
    assert run(f, "ACC-03").status == NA and run(f, "ACC-04").status == NA


def test_pwquality_minlen_on_pam_line_wins(tree):
    f = tree({"etc/pam.d/common-password": "password requisite pam_pwquality.so minlen=16\n",
              "etc/security/pwquality.conf": "minlen = 8\n"})
    r = run(f, "ACC-03")
    assert r.status == PASS and "minimum length = 16" in r.evidence[-1]


def test_pwquality_default_is_too_short(tree):
    r = run(tree({"etc/pam.d/common-password": "password requisite pam_pwquality.so\n"}), "ACC-03")
    assert r.status == FAIL and "pam_pwquality default" in r.evidence[-1]


def test_faillock_deny_zero_means_off(tree):
    f = tree({"etc/pam.d/common-auth": "auth requisite pam_faillock.so preauth deny=0\n"})
    assert run(f, "ACC-04").status == FAIL


def test_unreadable_shadow_is_not_applicable(tree):
    if os.geteuid() == 0:
        pytest.skip("root can read anything")
    f = tree({"etc/shadow": "root::1:::::\n"}, modes={"etc/shadow": 0o000})
    r = run(f, "ACC-02")
    assert r.status == NA and "not readable" in r.note


def test_dirfs_ownership_not_judged_when_unpacked_by_user(tree):
    if os.geteuid() == 0:
        pytest.skip("running as root")
    f = tree({"etc/passwd": "root:x:0:0::/root:/bin/sh\n", "etc/group": "root:x:0:\n"})
    r = run(f, "FILE-03")
    assert r.status == PASS and "ownership not judged" in r.note


def test_aslr_unset_uses_kernel_default(tree):
    assert run(tree({"etc/hostname": "x\n"}), "KRN-01").status == PASS


def test_listening_check_only_on_live_host(tree):
    assert run(tree({"proc/net/tcp": "h\n 0: 00000000:0017 00000000:0000 0A 0\n"}), "SVC-02").status == NA


def test_listening_legacy_port_fails_on_live_host(tree):
    f = tree({"proc/net/tcp": "h\n 0: 00000000:0017 00000000:0000 0A 0\n 1: 0100007F:0017 00000000:0000 0A 0\n"})
    f.live = True
    r = run(f, "SVC-02")
    assert r.status == FAIL and r.evidence == ["TCP 23 (telnet) listening on 0.0.0.0"]


def test_firewall_variants(tree):
    ufw = tree({"etc/ufw/ufw.conf": "ENABLED=yes\n", "etc/default/ufw": 'DEFAULT_INPUT_POLICY="DROP"\n'})
    assert run(ufw, "FW-01").status == PASS


def test_firewall_iptables_saved_rules(tmp_path):
    (tmp_path / "etc/iptables").mkdir(parents=True)
    (tmp_path / "etc/iptables/rules.v4").write_text("*filter\n:INPUT DROP [0:0]\nCOMMIT\n")
    assert run(DirFS(str(tmp_path)), "FW-01").status == PASS


def test_skip_paths_leave_scans(tmp_path):
    (tmp_path / "data").mkdir()
    (tmp_path / "data/open").write_text("x")
    os.chmod(tmp_path / "data/open", 0o666)
    f = DirFS(str(tmp_path))
    assert checks.run_checks(f, only={"WW-01"})[0].result.status == FAIL
    assert checks.run_checks(f, skip=("/data",), only={"WW-01"})[0].result.status == PASS
