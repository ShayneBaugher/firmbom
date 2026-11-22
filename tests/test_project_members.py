"""Files a project ships besides the one its signature identifies (signature ``members``)."""

from __future__ import annotations

from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar

ELF = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\xb7\x00" + bytes(44)


def _elf(text: bytes) -> bytes:
    return ELF + b"\x00" + text + b"\x00" + bytes(600)


def test_unattributed_program_joins_the_identified_project(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libxml2.so.16.1.3": _elf(b"21503"),
               "/usr/bin/xmllint": _elf(b"acme lint front end"),
               "/usr/bin/acme-tool": _elf(b"acme tool")})
    r = scan(img, tmp_path / "w", isolate=False)
    lx = [c for c in r.components if c.name == "libxml2"]
    assert len(lx) == 1 and lx[0].version == "2.15.3", [(c.name, c.version) for c in r.components]
    assert any(f.endswith("/usr/bin/xmllint") for f in lx[0].files)
    assert any(e.method == "project-member" for e in lx[0].evidence)
    assert not any(c.name == "xmllint" for c in r.components)
    assert any(c.name == "acme-tool" for c in r.components)


def test_project_libraries_group_by_file_name_when_unidentified(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libnl-3.so.200.26.0": _elf(b"plain code one"),
               "/usr/lib/libnl-genl-3.so.200.26.0": _elf(b"plain code two"),
               "/usr/bin/xmlcatalog": _elf(b"catalog tool")})  # a program name alone joins nothing
    r = scan(img, tmp_path / "w", isolate=False)
    nl = [c for c in r.components if c.name == "libnl"]
    assert len(nl) == 1 and len(nl[0].files) == 2, [(c.name, c.version, c.files) for c in r.components]
    assert nl[0].version is None and nl[0].properties.get("firmbom:abi_version") == "200.26.0"
    assert nl[0].origin == "open-source" and nl[0].licenses
    assert any(c.name == "xmlcatalog" for c in r.components)


def test_what_string_names_the_program_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/sbin/acmed": _elf(b"@(#)acmed build 4.2.1 (2026-10-01) rel-7"),
               "/usr/sbin/acmectl": _elf(b"@(#)libacme-util 9.9.9 linked in")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: c.version for c in r.components}
    assert v.get("acmed") == "4.2.1" and v.get("acmectl") is None, v

def test_directory_qualified_member_beats_a_bare_file_name(tmp_path: Path):
    """lighttpd/mod_x.so (lighttpd's modules directory) is lighttpd's even though Apache names modules mod_*.so."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/sbin/lighttpd": _elf(b"lighttpd/1.4.82 (ssl)"),
               "/usr/lib/lighttpd/mod_acmeauth.so": _elf(b"module code")})
    r = scan(img, tmp_path / "w", isolate=False)
    lt = [c for c in r.components if c.name == "lighttpd"]
    assert len(lt) == 1 and any(f.endswith("/mod_acmeauth.so") for f in lt[0].files), [
        (c.name, c.version, sorted(c.files)) for c in r.components]

def test_script_member_joins_the_identified_project(tmp_path: Path):
    files = {"/usr/bin/openssl": _elf(b"OpenSSL 3.0.13 30 Jan 2024"),
             "/etc/ssl/misc/tsget.pl": b"#!/usr/bin/perl\nprint 1;\n"}
    files.update({f"/usr/bin/acme{i}": _elf(b"acme tool %d" % i) for i in range(30)})  # a managed-looking tree
    img = tmp_path / "img.tar"
    _tar(img, files)
    r = scan(img, tmp_path / "w", isolate=False)
    ossl = [c for c in r.components if c.name == "openssl" and c.type != "cryptographic-asset"]
    assert len(ossl) == 1 and any(f.endswith("/misc/tsget.pl") for f in ossl[0].files), [
        (c.name, sorted(c.files)[:3]) for c in r.components]