"""Libraries generated from AOSP interface definitions are part of the Android platform."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.android_meta import AOSP_INTERFACE, AOSP_PLATFORM_AIDL
from firmbom.scan import scan

from test_build_paths import _tar


def test_names():
    for n in ("aaudio-aidl-cpp.so", "apex_aidl_interface-cpp.so", "netd_aidl_interface-V13-cpp.so",
              "liblpdump_interface-cpp.so", "libupdate_engine_stable-V1-cpp.so", "android.security.apc-ndk.so",
              "android.media.audio.common.types-V2-ndk.so", "android.debug_aidl-cpp.so"):
        assert AOSP_PLATFORM_AIDL.match(n), n
    for n in ("vendor.acme.light-V1-ndk.so", "com.acme.foo-V2-cpp.so", "libcpp.so", "libacme.so", "libc++.so"):
        assert not AOSP_PLATFORM_AIDL.match(n), n
    assert AOSP_INTERFACE.match("android.hardware.light-V2-ndk.so")
    assert not AOSP_INTERFACE.match("android.hardware.light-service.so")


def test_only_system_partition(tmp_path: Path):
    elf = b"\x7fELF\x02\x01\x01" + bytes(57)
    img = tmp_path / "a.tar"
    _tar(img, {"/system/build.prop": b"ro.build.version.release=14\n",
               "/system/lib64/audioflinger-aidl-cpp.so": elf, "/odm/lib64/acme-aidl-cpp.so": elf})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert owner.get("audioflinger-aidl-cpp.so") == "android"
    assert owner.get("acme-aidl-cpp.so") != "android"

def test_boot_image_and_first_stage_init(tmp_path: Path):
    elf = b"\x7fELF\x02\x01\x01" + bytes(57)
    img = tmp_path / "a.tar"
    _tar(img, {"/system/build.prop": b"ro.build.version.release=14\n",
               "/system/framework/arm64/boot.oat": elf, "/system/framework/arm64/boot-framework.oat": elf + b"f",
               "/ramdisk.img.out/init": elf + b"i", "/system/bin/acme_init": elf + b"a"})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert owner.get("boot.oat") == owner.get("boot-framework.oat") == owner.get("init") == "android"
    assert owner.get("acme_init") != "android"

def test_data_only_build_modules_join_the_platform(tmp_path: Path):
    from test_notice_merge import _notice

    elf = b"\x7fELF\x02\x01\x01" + bytes(57)
    img = tmp_path / "a.tar"
    _tar(img, {"/system/build.prop": b"ro.build.version.release=14\n",
               "/system/etc/NOTICE.xml.gz": _notice(("Acme_Chime.ogg", "/system/media/audio/ringtones/Acme_Chime.ogg"),
                                                    ("acme.feature.xml", "/system/etc/permissions/acme.feature.xml"),
                                                    ("libacmecodec", "/system/lib64/libacmecodec.so")),
               "/system/media/audio/ringtones/Acme_Chime.ogg": b"OggS" + bytes(60),
               "/system/etc/permissions/acme.feature.xml": b"<permissions/>",
               "/system/lib64/libacmecodec.so": elf})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert owner["Acme_Chime.ogg"] == owner["acme.feature.xml"] == "android"
    assert owner["libacmecodec.so"] == "libacmecodec"
    assert not [c for c in r.components if c.name in ("Acme_Chime.ogg", "acme.feature.xml")]

def test_interface_only_module_joins_the_platform(tmp_path: Path):
    from test_notice_merge import _notice

    elf = b"\x7fELF\x02\x01\x01" + bytes(57)
    img = tmp_path / "a.tar"
    _tar(img, {"/system/build.prop": b"ro.build.version.release=14\n",
               "/system/etc/NOTICE.xml.gz": _notice(("android.hardware.acme-V1-ndk-source",
                                                     "/system/lib64/android.hardware.acme-V1-ndk.so")),
               "/system/lib64/android.hardware.acme-V1-ndk.so": elf})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert owner["android.hardware.acme-V1-ndk.so"] == "android"

def test_third_party_data_keeps_its_component(tmp_path: Path):
    import gzip

    xml = ('<licenses><file-name contentId="1" lib="acme-fonts">/system/fonts/AcmeSans.ttf</file-name>'
           '<file-content contentId="1"><![CDATA[SIL OPEN FONT LICENSE Version 1.1]]></file-content></licenses>')
    img = tmp_path / "a.tar"
    _tar(img, {"/system/build.prop": b"ro.build.version.release=14\n",
               "/system/etc/NOTICE.xml.gz": gzip.compress(xml.encode()),
               "/system/fonts/AcmeSans.ttf": b"\x00\x01\x00\x00" + bytes(60)})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert owner["AcmeSans.ttf"] == "acme-fonts"