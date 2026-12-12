"""A project identified without a release (by its code or symbols) that owns its own shared libraries takes the
release their real names state, only for projects that name libraries by release (Mbed TLS: libmbedtls.so.2.28.9)
and only for a full release; an ABI number (libmnl.so.0.2.0 is libmnl 1.0.5) is never read as one."""

from __future__ import annotations

from firmbom.compose.compose import Composer, _Comp
from firmbom.model import Evidence


def _composer(*comps: _Comp) -> Composer:
    c = object.__new__(Composer)
    c.comps = {x.key: x for x in comps}
    c.file_owner = {f: x.key for x in comps if x.owner for f in x.files}
    return c


def _comp(name: str, files: list[str], version: str | None = None, typ: str = "library") -> _Comp:
    return _Comp(key=(f"fp:{name}", version or ""), name=name, version=version, type=typ, origin="open-source",
                 files=set(files), owner=True, group_key=f"fp:{name}",
                 evidence=[Evidence("binary:fingerprint:" + name, "features", confidence=0.6)])


def test_release_named_libraries_give_the_release():
    mb = _comp("mbedtls", ["/usr/lib/libmbedcrypto.so.2.28.9", "/usr/lib/libmbedtls.so.2.28.9",
                           "/usr/lib/libmbedx509.so.2.28.9"])
    c = _composer(mb)
    c._realname_release_versions()
    assert mb.version == "2.28.9"
    assert mb.properties["firmbom:version_basis"] == "library file name"


def test_abi_numbered_libraries_give_no_release():
    mnl = _comp("libmnl", ["/usr/lib/libmnl.so.0.2.0"])
    nftnl = _comp("libnftnl", ["/usr/lib/libnftnl.so.11.6.0"])
    c = _composer(mnl, nftnl)
    c._realname_release_versions()
    assert mnl.version is None and nftnl.version is None


def test_disagreeing_or_short_real_names_give_no_release():
    two = _comp("mbedtls", ["/usr/lib/libmbedcrypto.so.2.28.9", "/usr/lib/libmbedtls.so.3.6.0"])
    c = _composer(two)
    c._realname_release_versions()
    assert two.version is None
    short = _comp("mbedtls", ["/usr/lib/libmbedtls.so.2.28"])
    c = _composer(short)
    c._realname_release_versions()
    assert short.version is None


def test_another_project_library_in_the_component_gives_no_release():
    # a library not named for the project (zlib's libz in an mbedtls component) is not its release
    mb = _comp("mbedtls", ["/usr/lib/libz.so.1.3.1"])
    c = _composer(mb)
    c._realname_release_versions()
    assert mb.version is None
