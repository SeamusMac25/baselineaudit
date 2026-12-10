"""BaselineAudit: a read-only Linux hardening checker.

It reads configuration files and file metadata under a root directory (or
inside container image layers) and reports pass / fail / not applicable for
each check, with evidence, severity and a remediation step. It never writes
to the audited system and never connects to any host.
"""

__version__ = "0.1.0"
