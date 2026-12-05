"""The iOS Info.plist detector (analyze/detectors/ios_meta.py): app and framework bundles, XML and binary
plists, and the plists it must leave alone. Fixture trees are built in tmp_path from invented names."""

from __future__ import annotations

import datetime as dt
import struct

from firmbom.analyze.detectors import ios_meta
from test_pkgdb import run, scan_dir
from test_plist import make_bplist


def _xml_plist(pairs: dict[str, object]) -> bytes:
    rows = []
    for k, v in pairs.items():
        if isinstance(v, bool):
            rows.append(f"<key>{k}</key>{'<true/>' if v else '<false/>'}")
        elif isinstance(v, int):
            rows.append(f"<key>{k}</key><integer>{v}</integer>")
        else:
            rows.append(f"<key>{k}</key><string>{v}</string>")
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            f'<plist version="1.0"><dict>{"".join(rows)}</dict></plist>').encode()


def test_app_from_a_binary_plist_is_named_by_its_bundle_identifier(tmp_path):
    data = make_bplist({
        "CFBundleIdentifier": "com.acme.tracker",
        "CFBundleShortVersionString": "2.4.1",
        "CFBundleVersion": "381",
        "CFBundleDisplayName": "Tracker",
        "CFBundleExecutable": "Tracker",
        "MinimumOSVersion": "15.0",
    })
    cands = run(ios_meta, scan_dir(tmp_path, {"Payload/Tracker.app/Info.plist": data}))
    assert len(cands) == 1
    c = cands[0]
    assert (c.name, c.version, c.type, c.namespace, c.purl_type) == (
        "com.acme.tracker", "2.4.1", "application", "ios", "generic")
    assert c.properties == {"firmbom:bundle_id": "com.acme.tracker", "firmbom:build": "381",
                            "firmbom:minimum_os": "15.0", "firmbom:label": "Tracker"}
    assert c.owns_files and len(c.files) == 1 and c.files[0].endswith("Payload/Tracker.app/Info.plist")
    assert c.evidence[0].method == "package-metadata:ios-plist"


def test_version_falls_back_to_build_and_numbers_are_not_text(tmp_path):
    data = _xml_plist({"CFBundleIdentifier": "com.acme.build", "CFBundleShortVersionString": "   ",
                       "CFBundleVersion": "9"})
    cands = run(ios_meta, scan_dir(tmp_path / "a", {"Acme.app/Info.plist": data}))
    assert [(c.name, c.version) for c in cands] == [("com.acme.build", "9")]
    numeric = _xml_plist({"CFBundleIdentifier": "com.acme.num", "CFBundleShortVersionString": 3})
    cands = run(ios_meta, scan_dir(tmp_path / "b", {"Acme.app/Info.plist": numeric}))
    assert [(c.name, c.version) for c in cands] == [("com.acme.num", None)]


def test_app_without_identifier_is_not_named(tmp_path):
    data = _xml_plist({"CFBundleShortVersionString": "1.0"})
    assert run(ios_meta, scan_dir(tmp_path, {"Acme.app/Info.plist": data})) == []


def test_framework_is_a_library_named_by_the_framework(tmp_path):
    data = _xml_plist({"CFBundleIdentifier": "org.cocoapods.Zeta", "CFBundleShortVersionString": "5.6.0"})
    cands = run(ios_meta, scan_dir(tmp_path, {"Frameworks/Zeta.framework/Info.plist": data}))
    assert len(cands) == 1
    c = cands[0]
    assert (c.name, c.version, c.type) == ("Zeta", "5.6.0", "library")
    assert c.properties["firmbom:bundle_id"] == "org.cocoapods.Zeta"


def test_framework_with_nothing_to_identify_is_dropped(tmp_path):
    data = _xml_plist({"CFBundleName": "Zeta"})
    assert run(ios_meta, scan_dir(tmp_path, {"Zeta.framework/Info.plist": data})) == []


def test_app_extension_is_read_like_an_app(tmp_path):
    data = _xml_plist({"CFBundleIdentifier": "com.acme.share.ext", "CFBundleShortVersionString": "1.2"})
    cands = run(ios_meta, scan_dir(tmp_path, {"Tracker.app/PlugIns/Share.appex/Info.plist": data}))
    assert [(c.name, c.type) for c in cands] == [("com.acme.share.ext", "application")]


def test_mac_bundle_layout_and_other_plists_are_ignored(tmp_path):
    data = _xml_plist({"CFBundleIdentifier": "com.acme.mac", "CFBundleShortVersionString": "1.0"})
    tree = scan_dir(tmp_path, {"Tracker.app/Contents/Info.plist": data,
                               "config/Info.plist.bak": data,
                               "Acme/prefs.plist": data})
    assert run(ios_meta, tree) == []


def test_unusable_plists_add_nothing_and_do_not_end_the_scan(tmp_path):
    tree = scan_dir(tmp_path, {
        "A.app/Info.plist": b"not a plist at all",
        "B.app/Info.plist": b"<plist><array><string>x</string></array></plist>",
        "C.app/Info.plist": b"<plist><dict><key>CFBundleIdentifier</key></dict></plist>",
        "D.app/Info.plist": b"bplist00" + b"\x00" * 30,
        "E.app/Info.plist": _xml_plist({"CFBundleIdentifier": "com.acme.good", "CFBundleShortVersionString": "7"}),
    })
    assert [c.name for c in run(ios_meta, tree)] == ["com.acme.good"]


def test_date_values_do_not_stop_the_identifier_from_being_read(tmp_path):
    data = make_bplist({"CFBundleIdentifier": "com.acme.dated", "CFBundleShortVersionString": "1",
                        "LastBuild": dt.datetime(2010, 5, 1, tzinfo=dt.timezone.utc)})
    cands = run(ios_meta, scan_dir(tmp_path, {"Dated.app/Info.plist": data}))
    assert [c.name for c in cands] == ["com.acme.dated"]


def _macho64(cryptid: int | None) -> bytes:
    """A 64-bit little-endian arm64 executable whose one load command is LC_ENCRYPTION_INFO_64 with the given
    cryptid (no command at all when None). Invented layout, built in code."""
    cmds = b""
    ncmds = 0
    if cryptid is not None:
        cmds = struct.pack("<IIIIII", 0x2C, 24, 4096, 16384, cryptid, 0)
        ncmds = 1
    head = struct.pack("<IiiIIII", 0xFEEDFACF, 0x0100000C, 0, 2, ncmds, len(cmds), 0) + struct.pack("<I", 0)
    return head + cmds + bytes(16384 - len(head) - len(cmds))


def test_encrypted_app_is_marked_fairplay(tmp_path):
    data = _xml_plist({"CFBundleIdentifier": "com.acme.locked", "CFBundleShortVersionString": "3.0",
                       "CFBundleExecutable": "Locked"})
    tree = scan_dir(tmp_path, {"Locked.app/Info.plist": data, "Locked.app/Locked": _macho64(1)})
    (c,) = run(ios_meta, tree)
    assert c.properties["firmbom:fairplay_encrypted"] == "true"


def test_clear_or_absent_encryption_is_not_marked(tmp_path):
    data = _xml_plist({"CFBundleIdentifier": "com.acme.open", "CFBundleShortVersionString": "3.0",
                       "CFBundleExecutable": "Open"})
    for name, binary in (("clear", _macho64(0)), ("no-command", _macho64(None))):
        tree = scan_dir(tmp_path / name, {"Open.app/Info.plist": data, "Open.app/Open": binary})
        (c,) = run(ios_meta, tree)
        assert "firmbom:fairplay_encrypted" not in c.properties


def test_app_and_framework_own_their_executables(tmp_path):
    app = _xml_plist({"CFBundleIdentifier": "com.acme.own", "CFBundleShortVersionString": "1.0",
                      "CFBundleExecutable": "Own"})
    fw = _xml_plist({"CFBundleIdentifier": "org.acme.Zeta", "CFBundleShortVersionString": "2.0"})
    tree = scan_dir(tmp_path, {"Own.app/Info.plist": app, "Own.app/Own": _macho64(0),
                               "Own.app/Frameworks/Zeta.framework/Info.plist": fw,
                               "Own.app/Frameworks/Zeta.framework/Zeta": _macho64(None),
                               "Own.app/other.bin": b"x"})
    by = {c.name: sorted(p.rsplit("/", 2)[-2] + "/" + p.rsplit("/", 1)[-1] for p in c.files) for c in run(ios_meta, tree)}
    assert by == {"com.acme.own": ["Own.app/Info.plist", "Own.app/Own"],
                  "Zeta": ["Zeta.framework/Info.plist", "Zeta.framework/Zeta"]}


def test_executable_named_by_a_path_or_missing_is_not_read(tmp_path):
    data = _xml_plist({"CFBundleIdentifier": "com.acme.nobin", "CFBundleShortVersionString": "1",
                       "CFBundleExecutable": "../Other"})
    (c,) = run(ios_meta, scan_dir(tmp_path, {"Nobin.app/Info.plist": data, "Other": _macho64(1)}))
    assert "firmbom:fairplay_encrypted" not in c.properties
    (c,) = run(ios_meta, scan_dir(tmp_path / "gone", {"Nobin.app/Info.plist": _xml_plist(
        {"CFBundleIdentifier": "com.acme.gone", "CFBundleExecutable": "Absent"})}))
    assert "firmbom:fairplay_encrypted" not in c.properties


def test_ipa_archive_is_read_from_its_payload(tmp_path):
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Payload/Tracker.app/Info.plist", _xml_plist(
            {"CFBundleIdentifier": "com.acme.ipa", "CFBundleShortVersionString": "4.1"}))
        zf.writestr("Payload/Tracker.app/Frameworks/Zeta.framework/Info.plist", _xml_plist(
            {"CFBundleIdentifier": "org.cocoapods.Zeta", "CFBundleShortVersionString": "2.0"}))
    cands = run(ios_meta, scan_dir(tmp_path, {"Tracker.ipa": buf.getvalue()}))
    assert sorted((c.name, c.type, c.version) for c in cands) == [
        ("Zeta", "library", "2.0"), ("com.acme.ipa", "application", "4.1")]
