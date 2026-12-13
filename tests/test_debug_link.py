"""``.gnu_debugaltlink``: Debian-family builds name dwz's shared debug file after the binary package."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.elf import elf_facts
from firmbom.scan import scan

from test_build_paths import _tar


def _elf_with_altlink(package: str, payload: bytes = b"") -> bytes:
    link = f"/usr/lib/debug/.dwz/x86_64-linux-gnu/{package}.debug".encode() + b"\x00" + bytes(20)
    data = link + payload
    shstr = b"\x00.gnu_debugaltlink\x00.shstrtab\x00"
    off_data = 64
    off_shs = off_data + len(data)
    off_sh = off_shs + len(shstr)
    off_sh += (-off_sh) % 8
    ehdr = (b"\x7fELF\x02\x01\x01" + bytes(9)
            + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, off_sh, 0, 64, 56, 0, 64, 3, 2))
    sh = bytes(64)
    sh += struct.pack("<IIQQQQIIQQ", 1, 1, 0, 0, off_data, len(link), 0, 0, 1, 0)
    sh += struct.pack("<IIQQQQIIQQ", 19, 3, 0, 0, off_shs, len(shstr), 0, 0, 1, 0)
    body = ehdr + data + shstr
    body += bytes(off_sh - len(body))
    return body + sh + bytes(512)


def test_altlink_parsed(tmp_path: Path):
    p = tmp_path / "acme"
    p.write_bytes(_elf_with_altlink("acme-tools"))
    assert elf_facts(p)["debugaltlink"] == "/usr/lib/debug/.dwz/x86_64-linux-gnu/acme-tools.debug"


def test_unattributed_binaries_group_by_their_distro_package(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acme-enable": _elf_with_altlink("acme-tools", b"\x00enable\x00"),
               "/usr/bin/acme-status": _elf_with_altlink("acme-tools", b"\x00status\x00acme-tools 3.2.1\x00"),
               "/usr/lib/x86_64-linux-gnu/libacmeio.so.1.4.0": _elf_with_altlink("libacmeio1", b"\x00io\x00"),
               "/usr/bin/other": b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\x3e\x00" + bytes(700)})
    r = scan(img, tmp_path / "w", isolate=False)
    by = {c.name: c for c in r.components}
    tools = by["acme-tools"]
    assert len(tools.files) == 2 and tools.version == "3.2.1", (tools.files, tools.version)
    assert tools.properties["firmbom:distro_package"] == "acme-tools"
    assert any(e.method == "debug-link" for e in tools.evidence)
    lib = by["libacmeio1"]
    assert lib.version is None and lib.properties.get("firmbom:abi_version") == "1.4.0", lib.properties
    assert "other" in by


def test_debian_build_directory_gives_source_and_version(tmp_path: Path):
    """/build/<source>-<random>/<source>-<version>/ in a binary's strings; a Rust program also carries the
    standard library's build path, which is not its own."""
    rust = b"\x00/build/rustc-Sfhptz/rustc-1.75.0+dfsg0ubuntu1/library/std/src/io.rs\x00"
    own = b"\x00/build/acmesvg-a1B2c3/acmesvg-2.58.0+dfsg/src/lib.rs\x00"
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/x86_64-linux-gnu/libacmesvg.so.2.48.0": _elf_with_altlink("libacmesvg2", rust + own),
               "/usr/bin/acmeasan": _elf_with_altlink("libacmeasan8", b"\x00/build/acc-14-Zz9Yy8/acc-14-14.2.0/src/x.c\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    by = {c.name: c for c in r.components}
    svg = by["libacmesvg2"]
    assert svg.version == "2.58.0" and svg.properties["firmbom:source_package"] == "acmesvg", svg.properties
    assert by["libacmeasan8"].version == "14.2.0", by["libacmeasan8"].properties


def test_sbuild_reproducible_path_gives_source_and_version(tmp_path: Path):
    """sbuild builds in /build/reproducible-path/<source>-<version>/; the prefix map keeps it in the switches."""
    sw = b"\x00GNU C17 14.2.0 -mtune=generic -fdebug-prefix-map=/build/reproducible-path/acme-get-1.25.0=. -O2\x00"
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acme-get": _elf_with_altlink("acme-get", sw)})
    c = {c.name: c for c in scan(img, tmp_path / "w", isolate=False).components}["acme-get"]
    assert c.version == "1.25.0" and c.properties["firmbom:source_package"] == "acme-get", c.properties
    assert c.properties.get("firmbom:version_basis") == "build directory", c.properties

def test_unstated_files_of_an_identified_package_join_it(tmp_path: Path):
    """lsusb states usbutils 018; usbhid-dump, from the same binary package (same debug link), states nothing."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/lsusb": _elf_with_altlink("usbutils", b"\x00lsusb (usbutils) 018\x00"),
               "/usr/bin/usbhid-dump": _elf_with_altlink("usbutils", b"\x00dump hid\x00"),
               "/usr/bin/acme-x": _elf_with_altlink("acme-x", b"\x00lsusb (usbutils) 018\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    us = [c for c in r.components if c.name == "usbutils"]
    assert len(us) == 1, [(c.name, c.version, c.files) for c in us]
    assert us[0].version == "018" and any(f.endswith("/usbhid-dump") for f in us[0].files), us[0].files

def test_ubuntu_single_version_package_gives_the_version(tmp_path: Path, monkeypatch):
    """Ubuntu 22.04 minimal: no dpkg database, no changelog; killall5's dwz link names sysvinit-utils, which 22.04 has
    only ever shipped as 3.01-1ubuntu1 (ubuntu_index). A package the index lacks (updated after release) stays
    unversioned, and so does the same package on another distribution."""
    import json
    import lzma
    pack = tmp_path / "ubuntu.json.xz"
    with lzma.open(pack, "wt", encoding="utf-8") as f:
        json.dump({"format": "firmbom-ubuntu-index/1", "releases": {"22.04": {"lists": [], "packages": {
            "acme-utils": ["3.01-1ubuntu1", "acme"]}}}}, f)
    monkeypatch.setenv("FIRMBOM_UBUNTU_INDEX", str(pack))

    def image(osr: bytes, name: str) -> Path:
        img = tmp_path / name
        _tar(img, {"/etc/os-release": osr,
                   "/usr/sbin/acme-kill": _elf_with_altlink("acme-utils", b"\x00kill all\x00"),
                   "/usr/sbin/acme-decode": _elf_with_altlink("acme-utils", b"\x00decode\x00"),
                   "/usr/bin/newer-tool": _elf_with_altlink("newer-tool", b"\x00newer\x00")})
        return img
    r = scan(image(b'NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="22.04"\n', "u.tar"), tmp_path / "w", isolate=False)
    by = {f.rsplit("/", 1)[-1]: c for c in r.components for f in c.files}
    c = by["acme-kill"]
    assert c.version == "3.01-1ubuntu1" and c.properties["firmbom:source_package"] == "acme", c.properties
    assert any(e.method == "distro-index" for e in c.evidence)
    assert by["newer-tool"].version is None
    r = scan(image(b'ID=debian\nVERSION_ID="12"\n', "d.tar"), tmp_path / "w2", isolate=False)
    by = {f.rsplit("/", 1)[-1]: c for c in r.components for f in c.files}
    assert by["acme-kill"].version is None


def test_package_programs_dwz_left_out_join_the_namesake_program(tmp_path: Path):
    """dwz links lessecho and lesskey to less.debug; less itself, which states "less 668", has no link."""
    plain = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\x3e\x00" + bytes(200)
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/less": plain + b"\x00less 668 (PCRE2 regular expressions)\x00" + bytes(300),
               "/usr/bin/lessecho": _elf_with_altlink("less", b"\x00echo helper\x00"),
               "/usr/bin/lesskey": _elf_with_altlink("less", b"\x00key helper\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    ls = [c for c in r.components if c.name == "less"]
    assert len(ls) == 1, [(c.name, c.version, c.files) for c in ls]
    assert ls[0].version == "668" and any(f.endswith("/lessecho") for f in ls[0].files), ls[0].files