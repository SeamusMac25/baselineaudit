"""The guidance each check is *inspired by*. Checks and wording are our own;
nothing is copied from these documents. Links point to the public pages."""

REFS = {
    "CIS": ("CIS Benchmarks for Linux (Debian, Ubuntu, RHEL families)",
            "https://www.cisecurity.org/cis-benchmarks"),
    "NIST-53": ("NIST SP 800-53 Rev. 5, Security and Privacy Controls",
                "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"),
    "NIST-123": ("NIST SP 800-123, Guide to General Server Security",
                 "https://csrc.nist.gov/pubs/sp/800/123/final"),
    "NIST-63B": ("NIST SP 800-63B-4, Digital Identity Guidelines: Authentication",
                 "https://pages.nist.gov/800-63-4/sp800-63b.html"),
    "SSHD": ("sshd_config(5) manual page (OpenSSH)", "https://man.openbsd.org/sshd_config"),
    "SUDOERS": ("sudoers(5) manual page", "https://www.sudo.ws/docs/man/sudoers.man/"),
    "LOGINDEFS": ("login.defs(5) manual page", "https://man7.org/linux/man-pages/man5/login.defs.5.html"),
    "DEBSEC": ("Securing Debian Manual", "https://www.debian.org/doc/manuals/securing-debian-manual/"),
    "UBUNTU": ("Ubuntu Server documentation: security", "https://documentation.ubuntu.com/server/"),
    "DEBUPD": ("Debian wiki: UnattendedUpgrades", "https://wiki.debian.org/UnattendedUpgrades"),
    "KERNEL": ("Linux kernel documentation: /proc/sys/kernel and /proc/sys/fs",
               "https://docs.kernel.org/admin-guide/sysctl/kernel.html"),
    "PAMFL": ("pam_faillock(8) manual page", "https://man7.org/linux/man-pages/man8/pam_faillock.8.html"),
    "PWQ": ("pwquality.conf(5) manual page", "https://man7.org/linux/man-pages/man5/pwquality.conf.5.html"),
}


def cite(key: str) -> str:
    name, url = REFS[key]
    return f"[{name}]({url})"
