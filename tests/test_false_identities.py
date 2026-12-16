"""Claims that are not true of the image: another project's release, rows of a table read as code, releases quoted in
prose, identifiers of an imported or shared library, template slots and packaging numbers as identities."""

from __future__ import annotations

import struct
from pathlib import Path

from test_build_paths import _tar
from test_fingerprints import _pack, _run
from test_signatures import FakeFacts, FakeView, _node, _write

from firmbom.analyze.detectors import binary_meta
from firmbom.analyze.detectors import fingerprints as fp
from firmbom.analyze.detectors import signature_scan as SS
from firmbom.analyze.detectors.web_assets import library_constants
from firmbom.analyze.rules import index as S
from firmbom.analyze.rules.yara import cites_other_release
from firmbom.core.textscan import parse_kv
from firmbom.scan import scan

ELF = b"\x7fELF" + b"\x00" * 64


def _detect(tmp_path: Path, path: str, blob: bytes, elf: dict | None = None):
    view = FakeView([_node(1, path, "s1")], {"s1": _write(tmp_path, "b.bin", ELF + blob + b"\x00" * 64)})
    return SS.detect_signatures(view, FakeFacts(view, {"s1": elf} if elf else None))


def _named(cands, name: str) -> list:
    return sorted((c.version for c in cands if c.name == name), key=str)


def _magic(entry: int, n: int) -> bytes:
    head = struct.pack("<IIII", 0xF11E041C, 14, n - 1, 1).ljust(entry, b"\x00")
    return head + (b"\x00\x00\x01\x00" + b"\x07" * (entry - 4)) * n


def test_embedded_magic_database_of_any_entry_size():
    for entry in (248, 344, 376, 432):
        data = b"code" * 8 + _magic(entry, 3)
        assert SS.magic_db_span(data) == (32, len(data)), entry
    assert SS.magic_db_span(b"mov r0, " + struct.pack("<I", 0xF11E041C) + b"\x07" * 2000) is None


def test_releases_packed_together_are_a_table_not_builds(tmp_path):
    rows = b"".join(b"GRUB version %s boot sector\x00" % v for v in (b"0.93", b"0.95", b"0.97"))
    assert _named(_detect(tmp_path, "fw/usr/lib/filedesc.so", rows), "grub") == []
    assert _named(_detect(tmp_path, "fw/boot/grub", rows), "grub") == [None]  # its own file: named, no release
    apart = b"".join(b"GRUB version %s\x00" % v + b"\x01" * 3000 + b"\x00" for v in (b"0.93", b"0.95", b"0.97"))
    assert _named(_detect(tmp_path, "fw/usr/lib/filedesc.so", apart), "grub") == ["0.93", "0.95", "0.97"]
    two = b"GRUB version 0.95\x00GRUB version 0.97\x00"
    assert _named(_detect(tmp_path, "fw/usr/lib/filedesc.so", two), "grub") == ["0.95", "0.97"]


def test_release_in_a_comment_or_a_changelog_note_is_not_the_programs():
    def found(text):
        return {(h.sig, h.version) for h in S.scan_strings([(0, text)])}

    assert ("barebox", "2014.11.0") not in found("# barebox v2014.11.0) is booted")
    assert ("barebox", "2021.10.0") in found("barebox 2021.10.0")
    for text, release in [("compatibility below 3.0 was dropped in syslog-ng 3.13", "3.13"),
                          ("has become unsupported in syslog-ng 3.13", "3.13"),
                          ("the default changes starting with syslog-ng 3.22", "3.22"),
                          ("dropped support for POSIX regexp implementations in syslog-ng 3.14", "3.14"),
                          ("# syslog-ng 3.8 is the first to read this", "3.8")]:
        at = text.rindex(release)
        assert cites_other_release(text, at, at + len(release)), text
    for text, release in [("syslog-ng 3.34.1", "3.34.1"), ("# written by syslog-ng 3.34.1", "3.34.1"),
                          ("added by AcmeBoot 2.0", "2.0"), ("Starting syslog-ng 3.34.1", "3.34.1")]:
        at = text.rindex(release)
        assert not cites_other_release(text, at, at + len(release)), text


def test_identifiers_of_imported_functions_are_linkage(tmp_path):
    blob = b"mbedtls_ssl_set_hostname returned %d\x00mbedtls_ssl_handshake returned %d\x00"
    imports = {"imported_sample": ["mbedtls_ssl_handshake", "mbedtls_ssl_set_hostname"], "needed": ["libc.so.6"]}
    assert not _named(_detect(tmp_path, "fw/lib/libacmehttp.so", blob, imports), "mbedtls")
    own = {"imported_sample": ["mbedtls_ssl_handshake"], "defined_symbols": ["mbedtls_ssl_init"],
           "needed": ["libc.so.6"]}
    assert _named(_detect(tmp_path, "fw/lib/libacmehttp.so", blob, own), "mbedtls") == [None]


def test_code_shared_with_the_files_own_project():
    db = S.get_database()
    for path, sig, shared in [("fw/usr/sbin/wpa_supplicant", "hostapd", True), ("fw/usr/sbin/wpad", "hostapd", False),
                              ("fw/usr/sbin/hostapd", "hostapd", False),
                              ("fw/usr/bin/php7-cgi", "kb:libfcgi", True), ("fw/usr/bin/acmed", "kb:libfcgi", False)]:
        if sig in db.signatures:
            assert SS._sibling_code(db, _node(1, path, "s"), sig) is shared, (path, sig)
    assert "hostapd" in db.signatures and "kb:libfcgi" in db.signatures


def test_snapshot_tag_names_its_release(tmp_path):
    blob = b"ip utility, iproute2-ss%s\n\x00200602\x00"
    assert _named(_detect(tmp_path, "fw/sbin/ip", blob), "iproute2") == ["5.7.0"]
    old = b"ip utility, iproute2-ss%s\n\x00051007\x00"  # no release of that date: the tag as stated
    assert _named(_detect(tmp_path, "fw/sbin/ip", old), "iproute2") == ["051007"]


def test_lua_module_is_not_the_c_library(tmp_path):
    cands = _detect(tmp_path, "fw/usr/bin/acme-server", b"lua-cmsgpack 0.4.0\x00")
    assert not _named(cands, "msgpack-c") and _named(cands, "lua-cmsgpack") == ["0.4.0"]
    assert _named(_detect(tmp_path, "fw/usr/bin/acme-server", b"msgpack-c 3.3.0\x00"), "msgpack-c") == ["3.3.0"]


def test_sudo_states_its_release_in_its_client_name(tmp_path):
    assert _named(_detect(tmp_path, "fw/usr/bin/sudo", b"sudoers 1.9.5p2\x00"), "sudo") == ["1.9.5p2"]


def test_lone_release_beside_another_projects_source_file():
    from firmbom.compose.compose import _C_STRING
    from firmbom.compose.passes.releases import _distant_own_release

    def run(data):
        cstrs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
        return _distant_own_release("acme", cstrs, data)
    tail = b"\x01" * 600 + b"\x00acme version %s\n\x00"
    assert run(b"\x00method_index < n\x001.3.3\x00" + tail) == "1.3.3"
    assert run(b"\x00./protobuf-c.c\x00method_index < n\x001.3.3\x00" + tail) is None
    assert run(b"\x00src/acme.c\x00method_index < n\x001.3.3\x00" + tail) == "1.3.3"


def test_literal_beside_a_version_comparison_is_its_argument():
    items = [(0, "Checking for libacme failed: %s < %s"), (37, "3.4.8")]
    assert fp.bare_versions(items) == {}
    assert fp.bare_versions([(0, "acme ready"), (11, "3.4.8")]) == {"3.4.8": "3.4.8"}


def test_web_constant_read_by_a_more_specific_pattern_is_that_librarys():
    text = 'var Vue;function beforeRouteEnter(){}Ft.version="3.4.3",Ft.isNavigationFailure=ct;'
    assert [(n, v) for n, v, *_ in library_constants("www/js/r.min.js", text)] == [("vue-router", "3.4.3")]
    assert ("vue", "2.6.14") in [(n, v) for n, v, *_ in library_constants("www/js/v.js", 'Vue.version="2.6.14";')]


def test_unfilled_template_slots_state_nothing(tmp_path):
    kv = parse_kv('DISTRIB_ID="%D"\nDISTRIB_RELEASE="%C"\nA=@VERSION@\nB=${MAJOR}.${MINOR}\nC=100%\nD=1.0-%R\n')
    assert kv == {"DISTRIB_ID": "", "DISTRIB_RELEASE": "", "A": "", "B": "", "C": "100%", "D": "1.0-%R"}
    img = tmp_path / "img.tar"
    _tar(img, {"/etc/openwrt_release": b'DISTRIB_ID="%D"\nDISTRIB_RELEASE="%C"\n'})
    r = scan(img, tmp_path / "w", isolate=False)
    assert not [c for c in r.components if "%" in c.name or "%" in (c.version or "")]


def test_package_of_placeholders_ships_nothing(tmp_path):
    status = (b"Package: libiconv\nVersion: 7\nStatus: install ok installed\n\n"
              b"Package: acmelib\nVersion: 1.2\nStatus: install ok installed\n")
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/opkg/status": status, "/usr/lib/opkg/info/libiconv.list": b"/tmp/.libiconv-placeholder\n",
               "/usr/lib/opkg/info/acmelib.list": b"/usr/lib/libacme.so\n", "/usr/lib/libacme.so": b"x" * 64,
               "/tmp/.libiconv-placeholder": b""})
    names = {c.name for c in scan(img, tmp_path / "w", isolate=False).components}
    assert "acmelib" in names and "libiconv" not in names


def test_default_assembly_version_is_no_release(tmp_path):
    class Facts:
        def __init__(self, version):
            self.version = version

        def pe(self, node):
            return {"dotnet": {"name": "Acme.Shim", "version": self.version}, "version_info": {}, "is_dll": True}
    view = FakeView([_node(1, "app/Acme.Shim.dll", "s1", fmt="pe")], {})
    assert [c.version for c in binary_meta.detect_dotnet(view, Facts("1.0.0.0"))] == [None]
    assert [c.version for c in binary_meta.detect_dotnet(view, Facts("2.3.0.0"))] == ["2.3.0.0"]


def test_shared_strings_of_a_small_part_name_no_project(tmp_path, monkeypatch):
    shared = [f"shared unicode table entry number {i:02d} of the set" for i in range(20)]
    own = [f"acmeidn core literal {i:03d} for the mapping code" for i in range(70)]  # coverage 0.125, as libidn2's
    other = [f"acmeregex core literal {i:03d} for the matcher code" for i in range(600)]
    pack = _pack(tmp_path, [{"name": "acmeidn", "releases": [("1.0", own), ("2.0", own + shared)]},
                            {"name": "acmeregex", "releases": [("1.0", other), ("2.0", other + shared)]}])
    filler = [f"ordinary program text number {i} here" for i in range(10)]
    assert not [c for c in _run(pack, shared + filler, monkeypatch=monkeypatch) if c.name == "acmeidn"]
    monkeypatch.setattr(fp, "SHARED_ONLY_COVERAGE", 0.0)
    kept = [c for c in _run(pack, shared + filler, monkeypatch=monkeypatch) if c.name == "acmeidn"]
    assert kept and kept[0].properties["firmbom:fingerprint_unique"] == "0"
