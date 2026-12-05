"""Mach-O entitlements from the code signature (analyze/macho.py) and their iOS app properties
(analyze/detectors/ios_meta.py). The thin binaries are built in code, with invented identifiers."""

from __future__ import annotations

import struct

import pytest

from firmbom.analyze import macho
from firmbom.analyze.detectors import ios_meta
from test_ios_meta import _xml_plist
from test_pkgdb import run, scan_dir

SIG_AT = 64  # where the signature blob sits in the file


def _ents_xml(pairs: dict[str, object]) -> bytes:
    rows = []
    for k, v in pairs.items():
        if isinstance(v, bool):
            rows.append(f"<key>{k}</key>{'<true/>' if v else '<false/>'}")
        elif isinstance(v, list):
            rows.append(f"<key>{k}</key><array>" + "".join(f"<string>{x}</string>" for x in v) + "</array>")
        else:
            rows.append(f"<key>{k}</key><string>{v}</string>")
    return ('<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>'
            + "".join(rows) + "</dict></plist>").encode()


def _signature(entitlements: bytes | None, *, magic: int = 0xFADE7171) -> bytes:
    """A SuperBlob (big-endian) with one entitlements slot, or with no slot when ``entitlements`` is None."""
    if entitlements is None:
        return struct.pack(">III", 0xFADE0CC0, 12, 0)
    blob = struct.pack(">II", magic, 8 + len(entitlements)) + entitlements
    index = struct.pack(">II", 5, 20)  # slot 5 (entitlements) at 12 + 8 bytes
    return struct.pack(">III", 0xFADE0CC0, 12 + len(index) + len(blob), 1) + index + blob


def _macho(signature: bytes | None, *, with_command: bool = True, datasize: int | None = None) -> bytes:
    """A little-endian 64-bit arm64 executable whose load commands are LC_CODE_SIGNATURE (when given)."""
    cmds = b""
    ncmds = 0
    if with_command:
        size = len(signature) if signature is not None else 0
        cmds = struct.pack("<IIII", 0x1D, 16, SIG_AT, size if datasize is None else datasize)
        ncmds = 1
    head = struct.pack("<IiiIIII", 0xFEEDFACF, 0x0100000C, 0, 2, ncmds, len(cmds), 0) + struct.pack("<I", 0)
    body = bytearray(head + cmds)
    body += bytes(SIG_AT - len(body))
    if signature is not None:
        body += signature
    return bytes(body)


def _facts(tmp_path, data: bytes) -> dict:
    path = tmp_path / "bin"
    path.write_bytes(data)
    return macho.macho_facts(path)


def test_entitlements_are_read_with_their_value_types(tmp_path):
    xml = _ents_xml({"application-identifier": "ABCD1234.com.acme.app", "get-task-allow": True,
                     "keychain-access-groups": ["ABCD1234.com.acme.app"]})
    facts = _facts(tmp_path, _macho(_signature(xml)))
    assert facts["entitlements"] == {"application-identifier": "ABCD1234.com.acme.app", "get-task-allow": True,
                                     "keychain-access-groups": ["ABCD1234.com.acme.app"]}


def test_no_signature_command_means_no_entitlements_key(tmp_path):
    assert "entitlements" not in _facts(tmp_path, _macho(None, with_command=False))


def test_signature_without_entitlements_slot(tmp_path):
    assert "entitlements" not in _facts(tmp_path, _macho(_signature(None)))


@pytest.mark.parametrize("sig", [
    _signature(b"<plist/>", magic=0xFADE0000),            # wrong entitlements magic
    struct.pack(">III", 0xFADE0CC0, 20, 9) + struct.pack(">II", 9, 20),  # nine slots, none of them entitlements
    struct.pack(">III", 0xFADE0CC0, 12, 64) + bytes(8),  # claims 64 slots, stops at the end of the blob
    b"\x00" * 40,                                         # not a SuperBlob
])
def test_damaged_signatures_add_nothing(tmp_path, sig):
    facts = _facts(tmp_path, _macho(sig))
    assert "entitlements" not in facts


def test_entitlement_blob_past_the_signature_is_refused(tmp_path):
    xml = _ents_xml({"get-task-allow": True})
    sig = _signature(xml)
    assert "entitlements" not in _facts(tmp_path, _macho(sig, datasize=len(sig) - 6))


def test_unparsable_entitlement_xml_adds_nothing(tmp_path):
    facts = _facts(tmp_path, _macho(_signature(b"<plist><dict><key>a</key></dict></plist>")))
    assert "entitlements" not in facts


def test_values_that_are_not_plain_are_dropped(tmp_path):
    xml = (b'<?xml version="1.0"?><plist version="1.0"><dict><key>name</key><string>Acme</string>'
           b'<key>nested</key><dict><key>x</key><string>y</string></dict>'
           b'<key>mixed</key><array><string>a</string><integer>1</integer></array></dict></plist>')
    facts = _facts(tmp_path, _macho(_signature(xml)))
    assert facts["entitlements"] == {"name": "Acme"}  # the dict and the mixed array are dropped


def test_ios_app_reports_entitlements_and_debug_builds(tmp_path):
    xml = _ents_xml({"get-task-allow": True, "aps-environment": "development"})
    data = _xml_plist({"CFBundleIdentifier": "com.acme.signed", "CFBundleShortVersionString": "1.0",
                       "CFBundleExecutable": "Signed"})
    cands = run(ios_meta, scan_dir(tmp_path, {"Signed.app/Info.plist": data, "Signed.app/Signed": _macho(_signature(xml))}))
    (c,) = cands
    assert c.properties["firmbom:entitlements"] == "aps-environment,get-task-allow"
    assert c.properties["firmbom:get_task_allow"] == "true"


def test_release_build_has_entitlements_but_no_debug_flag(tmp_path):
    xml = _ents_xml({"aps-environment": "production"})
    data = _xml_plist({"CFBundleIdentifier": "com.acme.release", "CFBundleShortVersionString": "1.0",
                       "CFBundleExecutable": "Release"})
    (c,) = run(ios_meta, scan_dir(tmp_path, {"Release.app/Info.plist": data,
                                             "Release.app/Release": _macho(_signature(xml))}))
    assert c.properties["firmbom:entitlements"] == "aps-environment"
    assert "firmbom:get_task_allow" not in c.properties
