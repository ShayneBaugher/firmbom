"""A version below the release the component's own symbol versions require is not its release (corpus A: Ubuntu
22.04's libgcc_s.so.1 and libstdc++.so.6.0.30, which define GCC_12.0.0, reported as gcc 11.4.0 from other files'
compiler banners). Composer-level checks on invented components."""

from __future__ import annotations

from types import SimpleNamespace

from firmbom.compose.compose import Composer, _Comp
from firmbom.model import Evidence


def _composer(*comps: _Comp) -> Composer:
    c = Composer(SimpleNamespace(nodes=[]), facts=None)
    for comp in comps:
        c.comps[comp.key] = comp
    return c


def _gcc(version: str, **props) -> _Comp:
    return _Comp(key=("sig:gcc", version), name="gcc", version=version, type="library", origin="open-source",
                 files={"/usr/lib/x86_64-linux-gnu/libgcc_s.so.1"},
                 properties={"firmbom:version_floor": "12.0.0",
                             "firmbom:version_floor_basis": "ELF version node GCC_12.0.0", **props})


def test_contradicted_version_is_dropped():
    comp = _gcc("11.4.0", **{"firmbom:upstream_version": "11.4.0"})
    _composer(comp)._check_version_floors()
    assert comp.version is None
    assert comp.properties["firmbom:rejected_version"] == "11.4.0"
    assert "older than 12.0.0" in comp.properties["firmbom:version_conflict"]
    assert "firmbom:upstream_version" not in comp.properties
    assert "11.4.0" in comp.conflicts


def test_the_one_stated_release_above_the_floor_is_taken():
    comp = _gcc("11.4.0")
    comp.conflicts = {"12.3.0", "10.2.1"}
    _composer(comp)._check_version_floors()
    assert comp.version == "12.3.0"
    assert comp.conflicts == {"11.4.0", "10.2.1"}


def test_package_database_version_stays():
    comp = _gcc("11.4.0-1ubuntu1~22.04")
    comp.evidence.append(Evidence("package-db:dpkg", "installed package", "/var/lib/dpkg/status", "libgcc-s1", 1.0))
    _composer(comp)._check_version_floors()
    assert comp.version == "11.4.0-1ubuntu1~22.04"
    assert "firmbom:version_conflict" in comp.properties


def test_release_the_component_states_itself_stays():
    # Ubuntu's OpenSSL 3.0.2 backports symbol versions up to OPENSSL_3.0.3; its own banner states 3.0.2
    comp = _Comp(key=("sig:openssl", "3.0.2"), name="openssl", version="3.0.2", type="library", origin="open-source",
                 files={"/usr/lib/x86_64-linux-gnu/libcrypto.so.3"},
                 properties={"firmbom:version_floor": "3.0.3"},
                 evidence=[Evidence("signature:openssl", "version string", "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
                                    "OpenSSL 3.0.2 15 Mar 2022", 0.8)])
    _composer(comp)._check_version_floors()
    assert comp.version == "3.0.2"
    assert "firmbom:version_conflict" in comp.properties


def test_version_at_the_floor_is_kept():
    comp = _gcc("12.3.0")
    _composer(comp)._check_version_floors()
    assert comp.version == "12.3.0"
    assert "firmbom:version_conflict" not in comp.properties
