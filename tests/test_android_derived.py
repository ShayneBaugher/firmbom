"""Android: ART output follows the file it was compiled from; AOSP interface libraries join the platform."""

from __future__ import annotations

from pathlib import Path

from firmbom.compose.compose import _art_sources
from firmbom.scan import scan

from test_build_paths import _elf, _tar


def test_art_sources():
    assert _art_sources("/system/framework/oat/arm64/am.odex") == [
        "/system/framework/am.jar", "/system/framework/am.apk"]
    assert _art_sources("/system/priv-app/Settings/oat/arm64/Settings.vdex") == [
        "/system/priv-app/Settings/Settings.jar", "/system/priv-app/Settings/Settings.apk"]
    assert _art_sources("/system/framework/arm64/boot-framework.oat") == ["/system/framework/framework.jar"]
    assert _art_sources("/system/framework/oat/arm64/apex@com.android.adservices@javalib@x.jar@classes.odex")[0] == \
        "/system/apex/com.android.adservices.apex"
    assert _art_sources("/system/lib64/libc.so") == []


def test_android_platform_files(tmp_path: Path):
    status = (b"Package: amtool\nVersion: 1.0\nStatus: install ok installed\nArchitecture: arm64\n\n")
    img = tmp_path / "system.tar"
    _tar(img, {
        "/etc/hostname": b"dev\n",
        "/system/build.prop": b"ro.build.version.release=14\nro.build.fingerprint=x/y/z:14/A/1:user/release-keys\n",
        "/usr/lib/opkg/status": status,
        "/usr/lib/opkg/info/amtool.list": b"/system/framework/am.jar\n",
        "/system/framework/am.jar": b"PK\x05\x06" + b"\0" * 18,
        "/system/framework/oat/arm64/am.odex": _elf(b"am"),
        "/system/framework/oat/arm64/am.vdex": b"vdex027\0" + b"\0" * 64,
        "/system/lib64/android.hardware.atrace@1.0.so": _elf(b"atrace"),
        "/system/lib64/android.hardware.audio@7.1-impl.acme.so": _elf(b"vendor impl"),
    })
    res = scan(img, tmp_path / "w", isolate=False)
    owner = {}
    for c in res.components:
        for f in c.files:
            owner[f.rsplit("/system/", 1)[-1]] = (c.name, c.version)
    assert owner["framework/oat/arm64/am.odex"] == ("amtool", "1.0")
    assert owner["framework/oat/arm64/am.vdex"] == ("amtool", "1.0")
    assert owner["lib64/android.hardware.atrace@1.0.so"] == ("android", "14")
    assert owner.get("lib64/android.hardware.audio@7.1-impl.acme.so") != ("android", "14")
    androids = [c for c in res.components if c.name == "android" and c.type == "operating-system"]
    assert len(androids) == 1 and androids[0].cpe  # one platform component: build.prop and the libraries merged


def test_art_apex_jars():
    from firmbom.compose.compose import _art_apex_jars
    jl = {"javalib/service-adservices.jar": [
              "/sys/apex/com.android.adservices.capex/original_apex/apex_payload.img/@0x0.ext4/javalib/service-adservices.jar",
              "/sys/apex/com.android.other.apex/javalib/service-adservices.jar"],
          "javalib/core-libart.jar": ["/sys/apex/com.android.art.capex/p/javalib/core-libart.jar"],
          "javalib/twice.jar": ["/a.apex/javalib/twice.jar", "/b.apex/javalib/twice.jar"]}
    assert _art_apex_jars("/system/framework/oat/arm64/apex@com.android.adservices@javalib@service-adservices.jar"
                          "@classes.odex", jl) == [jl["javalib/service-adservices.jar"][0]]
    assert _art_apex_jars("/system/framework/arm64/boot-core-libart.oat", jl) == jl["javalib/core-libart.jar"]
    assert _art_apex_jars("/system/framework/arm64/boot-twice.oat", jl) == []  # ambiguous
    assert _art_apex_jars("/system/lib64/libc.so", jl) == []

def test_android_package_supplier():
    from firmbom.analyze.detectors.android_meta import package_supplier
    assert package_supplier("com.android.settings") == "Google LLC"
    assert package_supplier("com.google.android.gms") == "Google LLC"
    assert package_supplier("android") == "Google LLC"
    assert package_supplier("com.androidx.fake") is None and package_supplier("com.acme.app") is None
    assert package_supplier(None) is None

def test_art_output_follows_a_jar_named_by_its_manifest(tmp_path: Path):
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nImplementation-Title: acmeframework\r\n"
                                           "Implementation-Version: 2.4.1\r\nImplementation-Vendor: Acme\r\n\r\n")
        z.writestr("classes.dex", b"dex\n035\x00" + bytes(100))
    img = tmp_path / "system.tar"
    _tar(img, {"/system/build.prop": b"ro.build.version.release=14\n",
               "/system/framework/acmeframework.jar": buf.getvalue(),
               "/system/framework/oat/arm64/acmeframework.odex": _elf(b"acme odex")})
    res = scan(img, tmp_path / "w", isolate=False)
    jar = next(c for c in res.components if any(f.endswith("/acmeframework.jar") for f in c.files))
    assert any(f.endswith("/acmeframework.odex") for f in jar.files), [(c.name, c.files) for c in res.components]