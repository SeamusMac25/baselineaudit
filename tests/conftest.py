import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import fixturelib  # noqa: E402
from baselineaudit import checks, fs  # noqa: E402


@pytest.fixture(scope="session")
def fixture_tars(tmp_path_factory):
    d = tmp_path_factory.mktemp("fixtures")
    return {n: fixturelib.build_tar(n, d) for n in ("hardened", "weak")}


@pytest.fixture(scope="session")
def results(fixture_tars):
    """check id -> Result, for each fixture audited as image layers."""
    out = {}
    for name, tar in fixture_tars.items():
        out[name] = {f.check.id: f.result for f in checks.run_checks(fs.TarFS([str(tar)]))}
    return out


@pytest.fixture
def tree(tmp_path):
    """tree({'etc/passwd': 'text', ...}, modes={'etc/shadow': 0o600}) -> DirFS on a fresh directory."""
    def _make(files: dict, modes: dict | None = None):
        root = tmp_path / "root"
        for rel, text in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        for rel, mode in (modes or {}).items():
            (root / rel).chmod(mode)
        return fs.DirFS(str(root))
    return _make
