"""An Android NOTICE module and the signature sighting of the same project/version are one component."""

from __future__ import annotations

import gzip
from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar


def test_notice_module_absorbs_signature_twin(tmp_path: Path):
    xml = ('<licenses><file-name contentId="1" lib="curl_v_curl-8_0_1">/system/bin/curl</file-name>'
           '<file-content contentId="1"><![CDATA[Permission is hereby granted, free of charge]]></file-content>'
           '</licenses>')
    banner = b"\x00" * 64 + b"libcurl/8.0.1 OpenSSL/3.0.8\x00curl 8.0.1 (aarch64-linux-android)\x00" + b"\x00" * 64
    img = tmp_path / "sys.tar"
    _tar(img, {
        "/system/build.prop": b"ro.build.version.release=14\n",
        "/system/etc/NOTICE.xml.gz": gzip.compress(xml.encode()),
        "/system/bin/curl": banner,
        "/system/lib64/libvendorhttp.so": banner,  # a static copy in another file
    })
    r = scan(img, tmp_path / "w", isolate=False)
    curls = [c for c in r.components if c.name == "curl"]
    assert len(curls) == 1, [(c.name, c.version, c.files) for c in curls]
    assert curls[0].version == "8.0.1"
    assert {f.rsplit("/", 1)[-1] for f in curls[0].files} == {"curl", "libvendorhttp.so"}


def _notice(*entries: tuple[str, str]) -> bytes:
    names = "".join(f'<file-name contentId="1" lib="{lib}">{path}</file-name>' for lib, path in entries)
    return gzip.compress(f'<licenses>{names}<file-content contentId="1"><![CDATA[Apache License]]>'
                         '</file-content></licenses>'.encode())


def test_unversioned_notice_module_absorbs_unversioned_signature(tmp_path: Path):
    img = tmp_path / "sys.tar"
    _tar(img, {
        "/system/build.prop": b"ro.build.version.release=14\n",
        "/system/etc/NOTICE.xml.gz": _notice(("boringssl", "/system/bin/boringssl_self_test64")),
        "/system/bin/boringssl_self_test64": b"\x7fELF" + bytes(60) + b"BoringSSL self test\x00" + bytes(64),
        "/apex/lib64/libcrypto.so": b"\x7fELF" + bytes(60) + b"BoringSSL\x00" + bytes(64),
    })
    r = scan(img, tmp_path / "w", isolate=False)
    b = [c for c in r.components if c.name == "boringssl"]
    assert len(b) == 1, [(c.name, c.version, c.files) for c in b]
    assert {f.rsplit("/", 1)[-1] for f in b[0].files} >= {"boringssl_self_test64", "libcrypto.so"}


def test_vendor_copy_of_identified_module_joins_it(tmp_path: Path):
    lib = b"\x7fELF" + bytes(60) + b"plain module code\x00" + bytes(64)
    img = tmp_path / "dev.tar"
    _tar(img, {
        "/system/build.prop": b"ro.build.version.release=14\n",
        "/system/etc/NOTICE.xml.gz": _notice(("libacme_pool2", "/system/lib64/libacme_pool2.so")),
        "/system/lib64/libacme_pool2.so": lib,
        "/vendor/lib64/libacme_pool2.so": lib + b"vendor build\x00",
    })
    r = scan(img, tmp_path / "w", isolate=False)
    c = [c for c in r.components if c.name == "libacme_pool2"]
    assert len(c) == 1, [(x.name, x.files) for x in c]
    assert {f.split("/")[1] for f in c[0].files} == {"system", "vendor"}


def test_unversioned_static_copies_take_the_module_version(tmp_path: Path):
    """The NOTICE names the module with its version; static copies elsewhere carry only marker strings."""
    copy = b"\x7fELF" + bytes(60) + b"\x00tcpip_thread\x00pbuf_alloc\x00netif_add\x00tcp_input: short packet\x00" + bytes(64)
    img = tmp_path / "sys.tar"
    _tar(img, {
        "/system/build.prop": b"ro.build.version.release=14\n",
        "/system/etc/NOTICE.xml.gz": _notice(("lwip_v_lwip-2_1_3", "/system/lib64/liblwip.so")),
        "/system/lib64/liblwip.so": b"\x7fELF" + bytes(60) + b"stack\x00" + bytes(64),
        "/system/bin/acme_netd": copy,
        "/system/bin/acme_tether": copy + b"tether\x00",
    })
    r = scan(img, tmp_path / "w", isolate=False)
    lw = [c for c in r.components if c.name == "lwip"]
    assert len(lw) == 1, [(c.name, c.version, c.files) for c in lw]
    assert lw[0].version == "2.1.3"
    assert {f.rsplit("/", 1)[-1] for f in lw[0].files} == {"liblwip.so", "acme_netd", "acme_tether"}


def test_separate_vendor_image_notice(tmp_path: Path):
    """A vendor partition image is mounted at /vendor: its NOTICE sits at /etc/NOTICE.xml.gz and lists
    /vendor/... paths."""
    vend = tmp_path / "vendor.img"
    _tar(vend, {
        "/etc/NOTICE.xml.gz": _notice(("android.hardware.acme-service", "/vendor/bin/hw/android.hardware.acme-service")),
        "/bin/hw/android.hardware.acme-service": b"\x7fELF" + bytes(60) + b"acme hal\x00" + bytes(64),
    })
    img = tmp_path / "dev.tar"
    _tar(img, {"/system/build.prop": b"ro.build.version.release=14\n", "/vendor.img": vend.read_bytes()})
    r = scan(img, tmp_path / "w", isolate=False)
    c = [x for x in r.components if x.name == "android.hardware.acme-service"]
    assert len(c) == 1 and any(e.method == "android-notice" for e in c[0].evidence), [
        (x.name, [e.method for e in x.evidence]) for x in c]


def test_same_maven_package_in_two_places_is_one_component(tmp_path: Path):
    import io
    import zipfile

    def jar(manifest: str | None, pom: str | None) -> bytes:
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            if manifest:
                z.writestr("META-INF/MANIFEST.MF", manifest)
            if pom:
                z.writestr("META-INF/maven/com.acme.net/acmehttp/pom.properties", pom)
            z.writestr("com/acme/net/Client.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34")
        return b.getvalue()

    img = tmp_path / "apps.tar"
    _tar(img, {
        "/opt/app1/lib/acmehttp-3.1.0.jar": jar("Manifest-Version: 1.0\nImplementation-Title: acmehttp\n"
                                                "Implementation-Version: 3.1.0\n", None),
        "/opt/app2/lib/acmehttp.jar": jar(None, "groupId=com.acme.net\nartifactId=acmehttp\nversion=3.1.0\n"),
    })
    r = scan(img, tmp_path / "w", isolate=False)
    c = [x for x in r.components if x.name == "acmehttp"]
    assert len(c) == 1, [(x.purl, x.version, x.files) for x in c]
    assert c[0].purl == "pkg:maven/com.acme.net/acmehttp@3.1.0" and len(c[0].files) == 2


def _jar(manifest: bytes) -> bytes:
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", manifest)
        z.writestr("classes.dex", b"dex\n035\x00" + bytes(100))
    return buf.getvalue()


def test_platform_java_and_aosp_package_join_the_os(tmp_path: Path):
    bare = _jar(b"Manifest-Version: 1.0\r\nCreated-By: soong\r\n\r\n")
    img = tmp_path / "sys.tar"
    _tar(img, {
        "/system/build.prop": b"ro.build.version.release=14\n",
        "/system/etc/NOTICE.xml.gz": _notice(("Android", "/system/app/AcmeGallery/AcmeGallery.apk")),
        "/system/app/AcmeGallery/AcmeGallery.apk": b"PK\x05\x06" + bytes(18),
        "/system/framework/acme-cmd.jar": bare,
        "/system/framework/oat/arm64/acme-cmd.odex": b"\x7fELF" + bytes(60) + b"oat\n" + bytes(64),
        "/system/apex/com.acme.thing.apex/javalib/framework-acme.jar": bare,
    })
    r = scan(img, tmp_path / "w", isolate=False)
    names = {c.name for c in r.components}
    assert not names & {"acme-cmd", "framework-acme", "Android"}, names
    osc = next(c for c in r.components if c.name == "android")
    tails = {f.rsplit("/", 1)[-1] for f in osc.files}
    assert {"acme-cmd.jar", "acme-cmd.odex", "framework-acme.jar", "AcmeGallery.apk"} <= tails, tails


def test_bare_manifest_outside_android_names_nothing(tmp_path: Path):
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/opt/acme/lib/acme-tool.jar": _jar(b"Manifest-Version: 1.0\r\n\r\n"),
               "/opt/acme/lib/acme-core-2.3.1.jar": _jar(b"Manifest-Version: 1.0\r\n\r\n")})
    r = scan(img, tmp_path / "w", isolate=False)
    found = {(c.name, c.version) for c in r.components if c.purl and c.purl.startswith("pkg:maven/")}
    assert ("acme-core", "2.3.1") in found and not any(n == "acme-tool" for n, _ in found), found

def _multi_notice(*entries: tuple[str, str, str, str]) -> bytes:
    """(lib, path, contentId, licence text) entries."""
    names = "".join(f'<file-name contentId="{cid}" lib="{lib}">{path}</file-name>' for lib, path, cid, _ in entries)
    texts = {cid: body for _, _, cid, body in entries}
    contents = "".join(f'<file-content contentId="{cid}"><![CDATA[{body}]]></file-content>' for cid, body in texts.items())
    return gzip.compress(f"<licenses>{names}{contents}</licenses>".encode())


def test_static_links_and_all_licence_texts(tmp_path: Path):
    apache = "Apache License, Version 2.0"
    bsd2 = "Redistribution and use in source and binary forms, with or without modification, are permitted"
    img = tmp_path / "sys.tar"
    _tar(img, {
        "/system/build.prop": b"ro.build.version.release=14\n",
        "/system/etc/NOTICE.xml.gz": _multi_notice(
            ("Android", "/system/bin/mkfs.acmefs", "a", apache),
            ("libcxx", "/system/bin/mkfs.acmefs", "c", "Permission is hereby granted, free of charge, to any "
                                                       "person obtaining a copy"),
            ("acmefs-utils_v1.5", "/system/bin/mkfs.acmefs", "u", "# Notice\nAcme contributors"),
            ("acmefs-utils_v1.5", "/system/bin/mkfs.acmefs", "v", apache),
            ("libzippy_v2.0.1", "/system/bin/mkfs.acmefs", "z", bsd2),
            ("libzippy_v2.0.1", "/system/lib64/libzippy.so", "z", bsd2),
        ),
        "/system/bin/mkfs.acmefs": b"\x7fELF" + bytes(60) + b"mkfs\x00" + bytes(64),
        "/system/lib64/libzippy.so": b"\x7fELF" + bytes(60) + b"zippy\x00" + bytes(64),
    })
    r = scan(img, tmp_path / "w", isolate=False)
    by = {c.name: c for c in r.components}
    assert "acmefs-utils" in by and by["acmefs-utils"].version == "1.5", sorted(by)
    assert any(f.endswith("/mkfs.acmefs") for f in by["acmefs-utils"].files)
    assert "Apache-2.0" in by["acmefs-utils"].licenses  # from the module's second text
    zippy = by["libzippy"]
    assert {f.rsplit("/", 1)[-1] for f in zippy.files} == {"libzippy.so", "mkfs.acmefs"}, zippy.files
    assert "libcxx" not in by  # the C++ runtime is in every binary

def test_unversioned_notice_module_joins_the_versioned_identification(tmp_path: Path):
    img = tmp_path / "sys.tar"
    _tar(img, {
        "/system/build.prop": b"ro.build.version.release=14\n",
        "/system/etc/NOTICE.xml.gz": _notice(("acme-messaging", "/system/app/AcmeChat/AcmeChat.apk")),
        "/system/app/AcmeChat/AcmeChat.apk": b"PK\x05\x06" + bytes(18),
        "/usr/lib/node_modules/acme-messaging/package.json":
            b'{"name": "acme-messaging", "version": "21.0.1", "license": "Apache-2.0"}',
    })
    r = scan(img, tmp_path / "w", isolate=False)
    found = [c for c in r.components if c.name == "acme-messaging"]
    assert len(found) == 1 and found[0].version == "21.0.1", [(c.name, c.version, c.files) for c in found]
    assert any(f.endswith("AcmeChat.apk") for f in found[0].files)

def test_rust_crate_module_is_a_cargo_package(tmp_path: Path):
    """AOSP builds external/rust/crates/<crate> as lib<crate>.dylib.so; OSV keys crates on the cargo purl."""
    img = tmp_path / "sys.tar"
    _tar(img, {
        "/system/build.prop": b"ro.build.version.release=14\n",
        "/system/etc/NOTICE.xml.gz": _notice(("acme-bytes_v_1.4.2", "/system/lib64/libacme_bytes.dylib.so"),
                                             ("libstd", "/system/lib64/libstd.dylib.so")),
        "/system/lib64/libacme_bytes.dylib.so": b"\x7fELF" + bytes(60) + b"crate code\x00" + bytes(64),
        "/system/lib64/libstd.dylib.so": b"\x7fELF" + bytes(60) + b"std code\x00" + bytes(64),
    })
    r = scan(img, tmp_path / "w", isolate=False)
    c = [x for x in r.components if x.name == "acme-bytes"]
    assert len(c) == 1 and c[0].purl == "pkg:cargo/acme-bytes@1.4.2", [(x.name, x.purl) for x in c]
    assert all(not (x.purl or "").startswith("pkg:cargo/libstd") for x in r.components)