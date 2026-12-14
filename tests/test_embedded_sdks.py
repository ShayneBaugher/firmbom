"""Fonts by their name table; a release a file states only as a lone string completing the series another string
gave; source-only strings proving a copy beside a linked library; a project's main library linking its own sibling;
vendor binaries named only by their QNX_info NAME giving way to the project a signature names. Synthetic fixtures
with invented names."""

from __future__ import annotations

import struct

from test_compose_e2e import _binary, _qnx_elf, _scan, _tar
from test_project_members import _elf

from firmbom.analyze.detectors.fonts import _family_base, font_names
from firmbom.analyze.detectors.signature_scan import _linked_not_embedded
from firmbom.analyze.rules.index import Hit, get_database


def _ttf(names: dict[int, str]) -> bytes:
    """A minimal TrueType file: an offset table with one ``name`` table (Windows Unicode English records)."""
    recs, blob = [], b""
    for nid, text in sorted(names.items()):
        data = text.encode("utf-16-be")
        recs.append(struct.pack(">HHHHHH", 3, 1, 0x409, nid, len(data), len(blob)))
        blob += data
    name = struct.pack(">HHH", 0, len(recs), 6 + 12 * len(recs)) + b"".join(recs) + blob
    off = 12 + 16
    head = b"\x00\x01\x00\x00" + struct.pack(">HHHH", 1, 16, 0, 0)
    return head + struct.pack(">4sIII", b"name", 0, off, len(name)) + name + b"\0" * 64


def test_font_names_and_family():
    buf = _ttf({1: "Acme Sans Bold", 5: "Version 1.23; build 4", 8: "Acme Type Foundry",
                13: "Licensed under the SIL Open Font License, Version 1.1"})
    n = font_names(buf)
    assert n["family"] == "Acme Sans Bold" and n["version"].startswith("Version 1.23")
    assert _family_base("Acme Sans Reg Bd") == "Acme Sans" and _family_base("Bold") == "Bold"
    assert _family_base("AcmeGrotesk_S-MediumCondensed") == "AcmeGrotesk S"
    assert _family_base("Acme35XY_T_RgCd") == "Acme35XY T" and _family_base("AcmeNeue-ACKe Rom") == "AcmeNeue ACKe"
    assert font_names(b"not a font at all") == {}
    assert font_names(b"\x00\x01\x00\x00" + b"\xff" * 8) == {}  # truncated table directory


def test_fonts_are_components(tmp_path):
    ofl = "Licensed under the SIL Open Font License, Version 1.1"
    files = {
        "/usr/share/fonts/AcmeSans-Bold.ttf": _ttf({1: "Acme Sans Bold", 5: "Version 1.23", 8: "Acme Type", 13: ofl}),
        "/usr/share/fonts/AcmeSans.ttf": _ttf({1: "Acme Sans", 5: "Version 1.23", 8: "Acme Type", 13: ofl}),
        "/usr/share/fonts/Other.ttf": _ttf({1: "Bolt Serif", 5: "Release 2.0"}),
    }
    img = tmp_path / "fonts.tar"
    _tar(img, files)
    by = {c.name: c for c in _scan(tmp_path, img).components}
    acme = by["acme-sans"]
    assert acme.version == "1.23" and len(acme.files) == 2 and acme.supplier == "Acme Type"
    assert acme.licenses == ["OFL-1.1"] and acme.type == "file"
    assert by["bolt-serif"].version == "2.0"


def test_lone_release_completes_the_series_another_string_states(tmp_path):
    """The data name icudt61l gives ICU 61; the library's bare "61.3" completes it."""
    img = tmp_path / "icu.tar"
    _tar(img, {"/usr/lib/libicuuc.so.61": _binary(b"icudt61l\x0061.3")})
    by = {c.name: c for c in _scan(tmp_path, img).components}
    assert by["icu"].version == "61.3"


def test_source_only_string_is_a_copy_beside_the_linked_library():
    db = get_database()
    vorbis = db.signatures["libvorbis"]
    copy = Hit("libvorbis", "1.3.5", 0, "Xiph.Org libVorbis I 20150105")
    assert not _linked_not_embedded(vorbis, copy, ["libvorbis.so.0"], "acme_parser.so")
    banner = Hit("libvorbis", "1.3.5", 0, "Xiph.Org libVorbis 1.3.5")
    assert _linked_not_embedded(vorbis, banner, ["libvorbis.so.0"], "acme_parser.so")


def test_main_library_linking_its_sibling_keeps_the_hit():
    db = get_database()
    air = db.signatures["apple_airplay_sdk"]
    hit = Hit(air.id, "300.1", 0, "AirPlay/300.1")
    assert not _linked_not_embedded(air, hit, ["libairplaysupport.so"], "libairplay.so")
    # a library whose name grows another word out of the project's still is its consumer
    assert _linked_not_embedded(air, hit, ["libairplay.so"], "libairplayclient.so")


def test_opaque_blob_named_by_vendor_scheme(tmp_path):
    db = get_database()
    assert [(h.sig, h.version) for h in db.match_name("mXT336TAT_0x2a_2.0.AB_PROD.enc")] == [
        ("microchip_maxtouch_firmware", "2.0.AB")]
    assert [(h.sig, h.version) for h in db.match_name("dproxy.patch_3_1_0_7")] == [("ti_navilink_gnss_patch", "3.1.0.7")]
    assert [(h.sig, h.version) for h in db.match_name("mXT336TAT_v2.0.AB_ZERO_NVM.ENC")] == [
        ("microchip_maxtouch_firmware", "2.0.AB")]
    assert [(h.sig, h.version) for h in db.match_name("mXT336T_AC_7_Acme_V2_200101.raw")] == [
        ("microchip_maxtouch_firmware", None)]
    assert db.match_name("mXT336.txt") == [] and db.match_name("dproxy.patch") == []
    img = tmp_path / "blobs.tar"
    _tar(img, {"/etc/touch/mXT336TAT_0x2a_2.0.AB_PROD.enc": bytes(range(256)) * 8})
    by = {c.name: c for c in _scan(tmp_path, img).components}
    fw = by["microchip-maxtouch-firmware"]
    assert fw.version == "2.0.AB" and fw.type == "firmware" and len(fw.files) == 1


def test_header_statement_of_a_data_file_folds_into_the_code_release(tmp_path):
    """A configuration image written by an older release of the project's tool states that release in its
    header; the project's code states another: one component, the code's release, the other a conflict."""
    files = {
        "/usr/sbin/acme_cu": _elf(b"Built from MCP-8.1.0.12_Release tree"),
        "/etc/wlan/acme_cfg.bin": b"MCP-8.1.0.7_Release\x00" + bytes(200),
    }
    sig = get_database().signatures.get("ti_wilink_wlan")
    assert sig is not None
    img = tmp_path / "wl.tar"
    _tar(img, files)
    comps = [c for c in _scan(tmp_path, img).components if c.name == sig.name]
    assert [c.version for c in comps] == ["8.1.0.12"]
    assert comps[0].version_conflicts == [] and len(comps[0].files) == 2
    assert comps[0].properties["firmbom:data_file_version"].startswith("8.1.0.7 (header of ")


def test_application_image_names_its_unattributed_binaries(tmp_path):
    """An image named for its main program (acmehmi.ifs with /acmehmi/bin/acmehmi) is one application; an image
    named otherwise (apps.img with /apps/...) leaves its programs apart."""
    import io
    import tarfile
    inner = io.BytesIO()
    with tarfile.open(fileobj=inner, mode="w") as t:
        for name, data in {"acmehmi/bin/acmehmi": _elf(b"acme hmi main"),
                           "acmehmi/lib/libAcmeCore.so.1": _elf(b"acme hmi core"),
                           "acmehmi/plugins/libclimate.so": _elf(b"acme climate plugin")}.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    img = tmp_path / "pkg.tar"
    _tar(img, {"/images/acmehmi.tar": inner.getvalue(), "/apps/bin/acme-tool": _elf(b"acme tool"),
               "/apps/bin/acme-agent": _elf(b"acme agent")})
    by = {c.name: c for c in _scan(tmp_path, img).components}
    hmi = by["acmehmi"]
    assert len(hmi.files) == 3 and hmi.properties.get("firmbom:grouping") == "application-image"
    assert "acme-tool" in by and "acme-agent" in by


def test_header_only_use_borrows_no_release(tmp_path):
    """A program built with Boost's headers (a shared_ptr control block's type name) does not take the release
    another file states: each build used its own headers."""
    files = {
        "/usr/lib/libacmenav.so": _elf(b"/src/boost_1_61_0/boost/exception/detail/exception_ptr.hpp"),
        "/usr/bin/acme-svc": _elf(b"N5boost6detail17sp_counted_impl_pIN4Acme7ServiceEEE"),
    }
    img = tmp_path / "b.tar"
    _tar(img, files)
    comps = [c for c in _scan(tmp_path, img).components if c.name == "boost"]
    by_file = {c.files[0].rsplit("/", 1)[-1]: c for c in comps}
    assert by_file["libacmenav.so"].version == "1.61.0"
    assert by_file["acme-svc"].version is None
    assert by_file["acme-svc"].properties["firmbom:identity_basis"] == "header-instantiation"


def test_board_graphics_drivers_are_their_own_package(tmp_path):
    scr = {"VERSION": "Screen-service-acme--QNX6.5.0-SP1", "TAGID": "B7"}
    files = {
        "/proc/boot/libc.so.3": _qnx_elf({"NAME": "libc.so", "VERSION": "6.5.0", "TAGID": "650SP1-166"}),
        "/usr/lib/libscreen.so.1": _qnx_elf({"NAME": "libscreen.so", **scr}),
        "/usr/lib/graphics/acmeboard/libWFDacme.so": _qnx_elf(
            {"NAME": "libWFDacme.so", "DESCRIPTION": "OpenWF Display for Acme", **scr}),
        "/usr/lib/graphics/acmeboard/libwfdcfg-generic.so": _qnx_elf({"NAME": "libwfdcfg-generic.so", **scr}),
    }
    img = tmp_path / "gfx.tar"
    _tar(img, files)
    by = {c.name: c for c in _scan(tmp_path, img).components}
    board = by["qnx-graphics-acmeboard"]
    assert sorted(f.rsplit("/", 1)[-1] for f in board.files) == ["libWFDacme.so", "libwfdcfg-generic.so"]
    assert [f.rsplit("/", 1)[-1] for f in by["qnx-screen"].files] == ["libscreen.so.1"]
    assert board.supplier == "BlackBerry QNX"


def test_root_component_is_the_verified_package(tmp_path):
    import hashlib

    from firmbom.scan import scan
    app = b"acme application archive" * 40
    desc = (b"Acme Part Number = AB12-34567-XY\nVersion Number = AcmeHU2.0_1.2.345_PRODUCT\nType = Application\n"
            b"File1 = app.bin\nFile1 Hash Value = " + hashlib.sha256(app).hexdigest().encode() + b"\n")
    img = tmp_path / "pkg.tar"
    _tar(img, {"/Version.inf": desc, "/app.bin": app})
    r = scan(img, tmp_path / "w", isolate=False)
    assert (r.root.name, r.root.version, r.root.supplier) == ("AcmeHU2.0", "1.2.345", "Acme")
    assert r.root.properties["firmbom:part_number"] == "AB12-34567-XY"


def test_package_descriptor_names_the_firmware_package(tmp_path):
    import hashlib
    app = b"acme application archive" * 40
    desc = (b"Acme Part Number = AB12-34567-XY\r\nVersion Number = AcmeHU2.0_1.2.345_PRODUCT\r\nType = Application\r\n"
            b"File1 = app.bin\r\nFile1 Hash Value = " + hashlib.sha256(app).hexdigest().encode() + b"\r\n"
            b"File1 Size = 960\r\nFile2 = boot.bin\r\nFile2 Hash Value = " + b"0" * 64 + b"\r\n")
    signed = b"0\x82\x08\x01\x06\t*\x86H\x86\xf7\r\x01\x07\x02" + desc + b"\x00\x30\x82\x01\x0a"  # CMS-wrapped copy
    img = tmp_path / "pkg.tar"
    _tar(img, {"/Version.inf": desc, "/Version.der": signed, "/app.bin": app})
    by = {c.name: c for c in _scan(tmp_path, img).components}
    pkg = by["AcmeHU2.0"]
    assert pkg.version == "1.2.345" and pkg.type == "firmware" and len(pkg.files) == 2
    assert pkg.properties["firmbom:part_number"] == "AB12-34567-XY"
    assert pkg.properties["firmbom:release_label"] == "PRODUCT"
    assert pkg.properties["firmbom:listed_files_confirmed"] == "app.bin"
    assert pkg.properties["firmbom:lists_files"] == "app.bin, boot.bin"


def test_vendor_binary_named_only_by_qnx_info_gives_way_to_its_project(tmp_path):
    files = {
        "/proc/boot/libc.so.3": _qnx_elf({"NAME": "libc.so", "VERSION": "6.5.0", "TAGID": "650SP1-166"}),
        "/usr/sbin/agnss_acme": _qnx_elf({"NAME": "acme-gnssd", "DESCRIPTION": "Acme GNSS daemon"})
        + b"\x00A-GNSS Connect, Version 1.2.0, \x00",
    }
    img = tmp_path / "qnx.tar"
    _tar(img, files)
    by = {c.name: c for c in _scan(tmp_path, img).components}
    ag = by["ti-agnss-connect"]
    assert ag.version == "1.2.0" and [f.rsplit("/", 1)[-1] for f in ag.files] == ["agnss_acme"]
    assert "acme-gnssd" not in by and "firmbom:built_by" not in ag.properties
