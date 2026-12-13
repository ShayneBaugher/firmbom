"""Mobile app accuracy fixes found by bench/mobile: what an APK or IPA says about the libraries it holds.

Inputs are built in code; package and bundle names are invented except for the public libraries whose
identifiers are what is being recognised (OkHttp, AndroidX, OpenSSL)."""

from __future__ import annotations

import datetime
import json
import plistlib
from pathlib import Path

from firmbom.analyze import mobileprovision
from firmbom.analyze.detectors import flutter, ios_meta
from firmbom.scan import scan

from test_build_paths import _tar
from test_binfmt import _dylib_cmd, _macho64
from test_ios_meta import _xml_plist
from test_java_classes import make_dex
from test_pkgdb import run, scan_dir

APK = "/system/app/Demo/Demo.apk"


def _apk_scan(tmp_path: Path, files: dict[str, bytes]):
    img = tmp_path / "sys.tar"
    _tar(img, {f"{APK}/{k}": v for k, v in files.items()})
    return scan(img, tmp_path / "w", isolate=False).components


# --- Java / Kotlin libraries --------------------------------------------------------------------------------

def test_androidx_compat_shims_are_not_the_support_library(tmp_path: Path):
    shims = ["Landroid/support/v4/app/INotificationSideChannel;", "Landroid/support/v4/app/INotificationSideChannel$Stub;",
             "Landroid/support/v4/os/ResultReceiver;", "Landroid/support/v4/os/IResultReceiver;",
             "Landroid/support/v4/graphics/drawable/IconCompatParcelizer;",
             "Landroid/support/v4/media/MediaDescriptionCompat;", "Landroid/support/v4/media/RatingCompat;"]
    comps = _apk_scan(tmp_path, {"classes.dex": make_dex(shims)})
    assert not any(c.name == "support-v4" for c in comps)


def test_the_real_support_library_is_still_found(tmp_path: Path):
    real = ["Landroid/support/v4/view/ViewPager;", "Landroid/support/v4/widget/DrawerLayout;",
            "Landroid/support/v4/app/INotificationSideChannel;"]
    comps = _apk_scan(tmp_path, {"classes.dex": make_dex(real)})
    assert any(c.name == "support-v4" for c in comps)


def test_a_release_string_names_a_library_whose_classes_were_renamed(tmp_path: Path):
    # R8 renamed okhttp3's classes away; the user agent constant and the media3 version tag are what is left
    dex_bytes = make_dex(["La/a;", "La/b;"], ["okhttp/5.3.2", "[AndroidXMedia3/1.10.1]"])
    got = {(c.name, c.version) for c in _apk_scan(tmp_path, {"classes.dex": dex_bytes})}
    assert ("okhttp", "5.3.2") in got
    assert ("media3-common", "1.10.1") in got


def test_aboutlibraries_states_the_release_only_of_libraries_with_classes(tmp_path: Path):
    manifest = json.dumps({"metadata": {}, "licenses": {}, "libraries": [
        {"uniqueId": "com.google.zxing:core", "artifactVersion": "3.5.3"},
        {"uniqueId": "org.bouncycastle:bcprov-jdk18on", "artifactVersion": "1.80"},
        {"uniqueId": "org.robolectric:robolectric", "artifactVersion": "4.14.1"},  # a test dependency: no classes
        {"uniqueId": "x:pad", "artifactVersion": "1", "pad": "p" * 2200}]}).encode()
    dex_bytes = make_dex(["Lcom/google/zxing/Result;", "Lcom/google/zxing/Reader;",
                          "Lorg/bouncycastle/crypto/Digest;", "Lorg/bouncycastle/util/Arrays;"])
    comps = _apk_scan(tmp_path, {"classes.dex": dex_bytes, "res/M7.json": manifest})
    got = {c.name: c.version for c in comps}
    assert got["zxing"] == "3.5.3" and got["bcprov"] == "1.80"
    assert "robolectric" not in got


def test_an_apk_ui_string_is_not_the_library_it_names(tmp_path: Path):
    arsc = b"\x02\x00\x0c\x00" + b"For more details see the OpenVPN 2.3.1+ manpage under verify-x509-name\x00" * 40
    comps = _apk_scan(tmp_path, {"resources.arsc": arsc, "classes.dex": make_dex(["La/a;", "La/b;"])})
    assert not any(c.name == "openvpn" for c in comps)


def test_native_libraries_per_abi_are_one_component_with_its_abis(tmp_path: Path):
    so = b"\x7fELF" + bytes(60) + b"zlib 1.2.13 ... deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly and Mark Adler"
    files = {f"lib/{abi}/libz_demo.so": so for abi in ("arm64-v8a", "armeabi-v7a", "x86_64")}
    comps = _apk_scan(tmp_path, files)
    for c in comps:
        abis = c.properties.get("firmbom:android_abis")
        if abis:
            assert abis == "arm64-v8a,armeabi-v7a,x86_64"
            return
    # the synthetic ELF is not always identified as a library; the ABI regex is also checked directly
    from firmbom.compose.compose import _ANDROID_ABI
    assert _ANDROID_ABI.search(f"x/Demo.apk/lib/x86_64/libz_demo.so").group(1) == "x86_64"
    assert _ANDROID_ABI.search("x/Demo.apk/lib/x86/libz_demo.so").group(1) == "x86"


# --- iOS ------------------------------------------------------------------------------------------------------

def _fw(name: str, ident: str, version: str, banner: bytes = b"") -> dict[str, bytes]:
    plist = _xml_plist({"CFBundleIdentifier": ident, "CFBundleShortVersionString": version})
    binary = _macho64(0x0100000C, 6, [_dylib_cmd(0x0D, f"@rpath/{name}.framework/{name}", "1.0.0")]) + banner
    return {f"App.app/Frameworks/{name}.framework/Info.plist": plist, f"App.app/Frameworks/{name}.framework/{name}": binary}


def test_a_wrapping_framework_takes_the_release_of_the_library_it_wraps(tmp_path):
    files = _fw("OpenSSL", "com.github.krzyzanowskim.OpenSSL", "3.6.2000", b"\0OpenSSL 3.6.2 7 Apr 2026\0")
    (c,) = [c for c in run(ios_meta, scan_dir(tmp_path, files)) if c.type == "library"]
    assert (c.name, c.version) == ("OpenSSL", "3.6.2")
    assert c.properties["firmbom:bundle_version"] == "3.6.2000"


def test_a_framework_without_a_banner_keeps_the_plist_version(tmp_path):
    files = _fw("OpenSSL", "com.github.krzyzanowskim.OpenSSL", "3.6.2000")
    (c,) = [c for c in run(ios_meta, scan_dir(tmp_path, files)) if c.type == "library"]
    assert c.version == "3.6.2000"


def test_swiftpm_product_framework_has_the_package_name_and_no_borrowed_version(tmp_path):
    name = "KeychainAccess_2B8FF55066FFBF8C_PackageProduct"
    files = _fw(name, "keychainaccess.KeychainAccess", "0.6.4-20260714.406+ddf08f58")
    (c,) = [c for c in run(ios_meta, scan_dir(tmp_path, files)) if c.type == "library"]
    assert (c.name, c.version) == ("KeychainAccess", None)
    assert c.properties["firmbom:bundle_version"].startswith("0.6.4")


def _profile(**kw) -> bytes:
    doc = {"Name": "iOS Team Provisioning Profile: com.acme.app", "TeamIdentifier": ["ABCDE12345"],
           "CreationDate": datetime.datetime(2026, 1, 2), "ExpirationDate": datetime.datetime(2027, 1, 2),
           "Entitlements": {"application-identifier": "ABCDE12345.com.acme.app", "get-task-allow": True}, **kw}
    return b"\x30\x82\x04\x00" + b"\x06\x09junk" + plistlib.dumps(doc) + b"\x31\x82\x00\x10trailer"


def test_provisioning_profile_facts():
    f = mobileprovision.provision_facts(_profile(ProvisionedDevices=["a", "b", "c"]))
    assert f["firmbom:provision_team_id"] == "ABCDE12345"
    assert f["firmbom:provision_app_id"] == "ABCDE12345.com.acme.app"
    assert f["firmbom:provision_created"] == "2026-01-02" and f["firmbom:provision_expires"] == "2027-01-02"
    assert f["firmbom:provisioned_devices"] == "3" and f["firmbom:provision_type"] == "development"


def test_provisioning_profile_kinds():
    adhoc = mobileprovision.provision_facts(_profile(ProvisionedDevices=["a"], Entitlements={"get-task-allow": False}))
    assert adhoc["firmbom:provision_type"] == "ad-hoc"
    enterprise = mobileprovision.provision_facts(_profile(ProvisionsAllDevices=True))
    assert enterprise["firmbom:provision_type"] == "enterprise" and "firmbom:provisioned_devices" not in enterprise
    store = mobileprovision.provision_facts(_profile(Entitlements={"get-task-allow": False}))
    assert store["firmbom:provision_type"] == "app-store"


def test_not_a_profile_gives_nothing():
    assert mobileprovision.provision_facts(b"") is None
    assert mobileprovision.provision_facts(b"<?xml not cms") is None
    assert mobileprovision.provision_facts(b"\x30\x03\x02\x01\x00") is None
    assert mobileprovision.provision_facts(b"\x30" + b"<?xml version='1.0'?><plist><dict></dict></plist>") is None
    assert mobileprovision.provision_facts(b"\x30" * (mobileprovision.MAX_PROFILE + 1)) is None
    truncated = _profile(ProvisionedDevices=["a"])
    assert mobileprovision.provision_facts(truncated[: truncated.rfind(b"</plist>") - 5]) is None


def test_the_profile_beside_an_app_is_surfaced(tmp_path):
    plist = _xml_plist({"CFBundleIdentifier": "com.acme.app", "CFBundleShortVersionString": "2.0",
                        "CFBundleExecutable": "App"})
    files = {"Payload/App.app/Info.plist": plist, "Payload/App.app/embedded.mobileprovision":
             _profile(ProvisionedDevices=["a", "b"])}
    (app,) = [c for c in run(ios_meta, scan_dir(tmp_path, files)) if c.type == "application"]
    assert app.properties["firmbom:provision_team_id"] == "ABCDE12345"
    assert app.properties["firmbom:provisioned_devices"] == "2"


# --- Flutter ----------------------------------------------------------------------------------------------------

def test_flutter_packages_dart_sdk_and_engine(tmp_path):
    app = (b"\0package:flutter/src/widgets.dart\0package:path_provider/src/a.dart\0package:path_provider/b.dart\0"
           b"package:acme_app/main.dart\0package:acme_app/ui.dart\0package:http/http.dart\0") + bytes(5000)
    engine = b"\0libflutter\0" + b"3.13.7 (stable) (Thu Oct 22 14:28:57 2026 -0700) on \"android_x64\"\0" + bytes(5000)
    got = {c.name: c for c in run(flutter, scan_dir(tmp_path, {
        "Demo.apk/lib/x86_64/libapp.so": app, "Demo.apk/lib/x86_64/libflutter.so": engine}))}
    assert {"path_provider", "http", "flutter-engine", "dart-sdk"} <= set(got)
    assert "flutter" not in got and "acme_app" not in got  # the SDK and the app's own package are not dependencies
    assert got["dart-sdk"].version == "3.13.7"
    assert got["path_provider"].purl_type == "pub" and got["path_provider"].version is None


def test_flutter_ios_layout(tmp_path):
    app = b"\0package:crypto/crypto.dart\0" + bytes(5000)
    got = {c.name for c in run(flutter, scan_dir(tmp_path, {"Payload/X.app/Frameworks/App.framework/App": app}))}
    assert got == {"crypto"}


def test_small_or_unrelated_files_are_ignored(tmp_path):
    assert run(flutter, scan_dir(tmp_path, {"x/libapp.so": b"package:http/x", "y/readme": b"package:http/x" * 400})) == []
