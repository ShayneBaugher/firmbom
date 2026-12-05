"""Defects the Liteon Series 2 reference SBOM exposed: SQLite numeric releases and OpenSSH patch levels in CPEs."""

from __future__ import annotations

from firmbom.compare import _cpe_vp
from firmbom.compose.compose import make_cpe, upstream_version, _Comp


def _comp(name, version, cpe):
    return _Comp(key=("k", name), name=name, version=version, type="library", origin="open-source", cpe=cpe)


def test_underscore_patch_level_is_upstreams():
    assert upstream_version("9.9_p2-1") == "9.9p2"
    assert upstream_version("9.9_p2") == "9.9p2"
    assert upstream_version("2.1.21_liteon") == "2.1.21_liteon"  # a vendor tag is not a patch level


def test_cpe_versions():
    assert make_cpe(_comp("libsqlite3-0", "3410200-1", "sqlite:sqlite")) == \
        "cpe:2.3:a:sqlite:sqlite:3.41.2:*:*:*:*:*:*:*"
    assert make_cpe(_comp("sqlite3-cli", "3380500", "sqlite:sqlite")) == "cpe:2.3:a:sqlite:sqlite:3.38.5:*:*:*:*:*:*:*"
    assert make_cpe(_comp("openssh-client", "9.9_p2-1", "openbsd:openssh")) == \
        "cpe:2.3:a:openbsd:openssh:9.9p2:*:*:*:*:*:*:*"


def test_a_wildcard_vendor_reference_cpe_is_not_compared():
    assert _cpe_vp({"cpe": "cpe:2.3:a:*:kmod-foo:5.4:*:*:*:*:*:*:*"}) is None
    assert _cpe_vp({"cpe": "cpe:2.3:a:haxx:curl:8.0:*:*:*:*:*:*:*"}) == ("haxx", "curl")
