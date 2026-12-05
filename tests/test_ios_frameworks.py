"""Embedded iOS frameworks (analyze/detectors/ios_meta.py): the dependency manager named by the bundle
identifier or the build layout, and the version from the framework binary's install name when its plist has
none. Binaries are built in code (test_binfmt builders); names are invented."""

from __future__ import annotations

from firmbom.analyze.detectors import ios_meta
from test_binfmt import _dylib_cmd, _macho64
from test_ios_meta import _xml_plist
from test_pkgdb import run, scan_dir

LC_ID_DYLIB = 0x0D
ARM64 = 0x0100000C
DYLIB = 6


def _binary(name: str, version: str) -> bytes:
    return _macho64(ARM64, DYLIB, [_dylib_cmd(LC_ID_DYLIB, f"@rpath/{name}.framework/{name}", version)])


def _one(tmp_path, files: dict[str, bytes]):
    (c,) = [c for c in run(ios_meta, scan_dir(tmp_path, files)) if c.type == "library"]
    return c


def test_carthage_build_layout_names_the_manager(tmp_path):
    plist = _xml_plist({"CFBundleIdentifier": "com.acme.zeta", "CFBundleShortVersionString": "2.0.1"})
    c = _one(tmp_path, {"Carthage/Build/iOS/Zeta.framework/Info.plist": plist,
                        "Carthage/Build/iOS/Zeta.framework/Zeta": _binary("Zeta", "2.0.1")})
    assert (c.name, c.version, c.properties["firmbom:ecosystem"]) == ("Zeta", "2.0.1", "carthage")


def test_cocoapods_identifier_wins_over_the_path(tmp_path):
    plist = _xml_plist({"CFBundleIdentifier": "org.cocoapods.Alpha", "CFBundleShortVersionString": "5.0"})
    c = _one(tmp_path, {"Pods/Alpha/Alpha.framework/Info.plist": plist})
    assert c.properties["firmbom:ecosystem"] == "cocoapods"


def test_swiftpm_checkout_layout(tmp_path):
    plist = _xml_plist({"CFBundleIdentifier": "com.acme.beta", "CFBundleShortVersionString": "1.1"})
    c = _one(tmp_path, {"DerivedData/SourcePackages/checkouts/beta/Beta.framework/Info.plist": plist})
    assert c.properties["firmbom:ecosystem"] == "spm"


def test_plain_framework_has_no_ecosystem(tmp_path):
    plist = _xml_plist({"CFBundleIdentifier": "com.acme.gamma", "CFBundleShortVersionString": "3.0"})
    c = _one(tmp_path, {"Frameworks/Gamma.framework/Info.plist": plist})
    assert "firmbom:ecosystem" not in c.properties


def test_version_falls_back_to_the_install_name_of_the_binary(tmp_path):
    plist = _xml_plist({"CFBundleIdentifier": "com.acme.delta"})
    c = _one(tmp_path, {"Frameworks/Delta.framework/Info.plist": plist,
                        "Frameworks/Delta.framework/Delta": _binary("Delta", "4.2.0")})
    assert (c.name, c.version) == ("Delta", "4.2.0")


def test_plist_version_is_preferred_to_the_binary(tmp_path):
    plist = _xml_plist({"CFBundleIdentifier": "com.acme.eps", "CFBundleShortVersionString": "9.9.9"})
    c = _one(tmp_path, {"Frameworks/Eps.framework/Info.plist": plist,
                        "Frameworks/Eps.framework/Eps": _binary("Eps", "1.0.0")})
    assert c.version == "9.9.9"


def test_framework_with_no_identifier_takes_its_version_from_the_binary(tmp_path):
    plist = _xml_plist({"CFBundleName": "Zeta"})
    c = _one(tmp_path, {"Zeta.framework/Info.plist": plist, "Zeta.framework/Zeta": _binary("Zeta", "7.0.0")})
    assert (c.name, c.version) == ("Zeta", "7.0.0")


def test_framework_with_neither_identifier_nor_version_is_dropped(tmp_path):
    plist = _xml_plist({"CFBundleName": "Zeta"})
    assert run(ios_meta, scan_dir(tmp_path, {"Zeta.framework/Info.plist": plist})) == []
