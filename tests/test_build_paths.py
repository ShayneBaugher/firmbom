"""Source packages named by build-system paths compiled into binaries."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.build_paths import build_paths
from firmbom.scan import scan

STRINGS = [
    b"/usr/src/debug/openssl/3.0.8-r0/crypto/err/err.c",
    b"/home/b/poky/build/tmp/work/cortexa7t2hf-neon-poky-linux-gnueabi/acme-daemon/1.4.2+gitAUTOINC+0123abcd-r3/git/src/main.c",
    b"/home/b/poky/build/tmp/work-shared/gcc-12.2.0-r0/gcc-12.2.0/libgcc/unwind-dw2.c",
    b"/home/b/br/output/build/linux-headers-5.10.7/include/linux/x.h",
    b"/home/b/br/output/build/host-gcc-final-12.3.0/libgcc/x.c",  # host tool: ignored
    b"/home/b/owrt/build_dir/target-mips_24kc_musl/busybox-default/busybox-1.36.1/libbb/xfuncs.c",
    b"/home/b/owrt/build_dir/target-mips_24kc_musl/ustream-ssl-2023-02-25-498f6e26/ustream-io-fd.c",
    b"/usr/src/debug/zlib-native/1.3-r0/adler32.c",  # native: ignored
    # a -ffile-prefix-map flag the program records: its build directory ends at "="
    b"-ffile-prefix-map=/b/sdk/build_dir/target-x86_64_musl/acmescheme-5.2.0=acmescheme-5.2.0 -Wformat",
]


def test_build_paths():
    found = {(s, n, v) for s, n, v, _ in build_paths(b"\0".join(STRINGS))}
    assert found == {
        ("yocto", "openssl", "3.0.8"),
        ("yocto", "acme-daemon", "1.4.2+gitAUTOINC+0123abcd"),
        ("yocto", "gcc", "12.2.0"),
        ("buildroot", "linux-headers", "5.10.7"),
        ("openwrt", "busybox", "1.36.1"),
        ("openwrt", "ustream-ssl", "2023-02-25-498f6e26"),
        ("openwrt", "acmescheme", "5.2.0"),
    }, found


def _tar(path: Path, files: dict[str, bytes]) -> None:
    import io
    import tarfile
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))


def _elf(*paths: bytes) -> bytes:
    return b"\x7fELF\x01\x01\x01" + b"\0" * 9 + b"\x02\x00\x28\x00" + b"\0" * 600 + b"\0".join(paths) + b"\0" * 64


def test_binaries_go_to_the_package_of_their_recipe(tmp_path: Path):
    status = (b"Package: tool-utils\nVersion: 0.12-r0\nSource: tool-utils_0.12.bb\nStatus: install ok installed\n"
              b"Architecture: cortexa7hf\n\n"
              b"Package: tool-utils-extra\nVersion: 0.12-r0\nSource: tool-utils_0.12.bb\n"
              b"Status: install ok installed\nArchitecture: cortexa7hf\n\n"
              b"Package: pyext\nVersion: 1.0-r0\nSource: pyext_1.0.bb\nStatus: install ok installed\n"
              b"Architecture: cortexa7hf\n\n")
    img = tmp_path / "rootfs.tar"
    _tar(img, {
        "/etc/hostname": b"dev\n",
        "/usr/lib/opkg/status": status,
        "/usr/bin/canlog": _elf(b"/usr/src/debug/tool-utils/0.12/src/canlog.c"),
        "/usr/bin/tool-utils-extra": _elf(b"/usr/src/debug/tool-utils/0.12/src/extra.c"),
        # its own recipe plus the statically linked Rust std (a runtime: never the owner)
        "/usr/lib/pyext/_ext.so": _elf(b"/usr/src/debug/pyext/1.0/src/lib.rs",
                                       b"/usr/src/debug/libstd-rs/1.92.0/rustc-1.92.0-src/library/core/src/x.rs"),
    })
    res = scan(img, tmp_path / "w", isolate=False)
    by = {(c.name, c.version): c for c in res.components}
    main = by[("tool-utils", "0.12-r0")]
    extra = by[("tool-utils-extra", "0.12-r0")]
    assert any(f.endswith("/usr/bin/canlog") for f in main.files), main.files
    assert any(f.endswith("/usr/bin/tool-utils-extra") for f in extra.files), extra.files
    assert main.properties.get("firmbom:upstream_version") == "0.12"
    assert ("tool-utils", "0.12") not in by  # folded into the package, not listed twice
    std = next(c for c in res.components if c.name == "rust-std")
    assert std.version == "1.92.0" and any(f.endswith("_ext.so") for f in std.files)
    assert any(f.endswith("_ext.so") for f in by[("pyext", "1.0-r0")].files)
    assert ("pyext", "1.0") not in by


def test_language_recipe_folds_into_the_pip_package(tmp_path: Path):
    site = "/usr/lib/python3.12/site-packages"
    img = tmp_path / "rootfs.tar"
    _tar(img, {
        "/etc/hostname": b"dev\n",
        f"{site}/pydantic_core-2.18.4.dist-info/METADATA": b"Metadata-Version: 2.1\nName: pydantic_core\n"
                                                           b"Version: 2.18.4\nLicense: MIT\n",
        f"{site}/pydantic_core-2.18.4.dist-info/RECORD": b"pydantic_core/_core.so,,\n",
        f"{site}/pydantic_core/_core.so": _elf(b"/usr/src/debug/python3-pydantic-core/2.18.4/src/lib.rs"),
    })
    res = scan(img, tmp_path / "w", isolate=False)
    names = sorted((c.name, c.version) for c in res.components)
    assert ("pydantic_core", "2.18.4") in names, names
    assert ("python3-pydantic-core", "2.18.4") not in names, names


def test_vendored_source_trees():
    from firmbom.analyze.detectors.build_paths import _sig_index, _vendored_names, vendored_dirs
    names = _vendored_names(_sig_index())
    buf = b"\0".join([
        b"z:/ci/w/1a2b3c/protobuf-2.5.0/src/google/protobuf/message.cc",
        b"/builds/ws/third_party/boost_1_66_0/libs/system/src/error_code.cpp",
        b"/builds/ws/expat-2.1.0/lib/xmlparse.c",
        b"/builds/ws/openssl-1.0.2k/include/openssl/ssl.h",  # header: included, not compiled in
        b"/home/u/linux-5.10.110/drivers/net/x.c",  # kernel tree of an out-of-tree module
        b"/builds/ws/myproduct-3.2.1/src/main.c",  # not a known project
        b"/usr/include/glib-2.0/gobject/gobjectnotifyqueue.c",  # an installed header directory (API series)
    ]) + b"\0"
    found = {(n, v) for _, n, v, _ in vendored_dirs(buf, names)}
    assert found == {("protobuf", "2.5.0"), ("boost", "1.66.0"), ("expat", "2.1.0")}, found


def test_vendored_source_trees_patch_bare_and_dashless_names():
    """ASUSTOR build paths: ntp-4.2.8p17 (patch release), kmod-32 (whole-number releases, kmod's release_form),
    dbusglib-0.100.2 (dbus-glib without its dash)."""
    from firmbom.analyze.detectors.build_paths import _bare_names, _sig_index, _vendored_names, vendored_dirs
    idx = _sig_index()
    names = _vendored_names(idx)
    bare = _bare_names(idx, names)
    assert "kmod" in bare and "openssl" not in bare
    buf = b"\0".join([
        b"/source/ntp-4.2.8p17/ntpdate/ntpdate.c",
        b"/source/kmod-32/libkmod/libkmod.c",
        b"/source/dbusglib-0.100.2/dbus/dbus-gproxy.c",
        b"/source/expat-2/lib/xmlparse.c",  # a bare number for a project with dotted releases
    ]) + b"\0"
    found = {(n.lower(), v) for _, n, v, _ in vendored_dirs(buf, names, bare=bare)}
    assert found == {("ntp", "4.2.8p17"), ("kmod", "32"), ("dbusglib", "0.100.2")}, found


def test_prefix_mapped_paths():
    from firmbom.analyze.detectors.build_paths import vendored_dirs
    buf = b"\0" + b"\0".join([
        b"backports-6.1.110-1/net/mac80211/rx.c",
        b"libnl-tiny-2023-07-27-bc92a280/msg.c",
        b"linux-5.15.150/drivers/x.c",  # kernel
        b"gcc-12.3.0/libgcc/x.c",  # toolchain dir names are dropped later by the detector
        b"src/main.c",
        b"x" * 600 + b"/zlib-1.3/inflate.c",  # start of the string unknown
    ]) + b"\0"
    found = {(s, n, v) for s, n, v, _ in vendored_dirs(buf, frozenset())}
    assert found == {("prefix-map", "backports", "6.1.110-1"), ("prefix-map", "libnl-tiny", "2023-07-27-bc92a280"),
                     ("prefix-map", "gcc", "12.3.0")}, found


def test_vendored_tree_never_claims_the_binary(tmp_path: Path):
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/hostname": b"dev\n",
               "/usr/bin/hmi": _elf(b"/ci/w/protobuf-2.5.0/src/google/protobuf/message.cc")})
    res = scan(img, tmp_path / "w", isolate=False)
    pb = next(c for c in res.components if c.name == "protobuf" and c.version == "2.5.0")
    assert pb.properties.get("firmbom:embedded") == "true"


def test_two_recipes_in_one_file_claim_nothing(tmp_path: Path):
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/hostname": b"dev\n",
               "/usr/bin/mixed": _elf(b"/usr/src/debug/alpha-tool/2.0/a.c", b"/usr/src/debug/beta-lib/3.1/b.c")})
    res = scan(img, tmp_path / "w", isolate=False)
    by = {(c.name, c.version): c for c in res.components}
    assert ("alpha-tool", "2.0") in by and ("beta-lib", "3.1") in by
    assert by[("beta-lib", "3.1")].properties.get("firmbom:embedded") == "true"


def test_build_path_components(tmp_path: Path):
    img = tmp_path / "fw.bin"
    img.write_bytes(b"\x00\x20\x00\x20" + b"\xff" * 1024 + b"\0".join(STRINGS) + b"\xff" * 1024)
    res = scan(img, tmp_path / "w", isolate=False)
    by = {(c.name, c.version): c for c in res.components}
    ssl = by[("openssl", "3.0.8")]
    assert ssl.origin == "open-source" and ssl.properties["firmbom:build_system"] == "yocto"
    daemon = by[("acme-daemon", "1.4.2+gitAUTOINC+0123abcd")]
    assert daemon.origin == "unknown"
    assert ("busybox", "1.36.1") in by


def test_openwrt_host_directory_is_the_toolchain():
    """build_dir/target-<arch>/host/ holds host tools for the target toolchain: Rust's staged std sources are the
    std library compiled into the program (never its own recipe); any other host tool is no package of it."""
    found = {(s, n, v) for s, n, v, _ in build_paths(b"\0".join([
        b"/b/owrt/build_dir/target-x86_64_musl/host/rustc-1.85.0-src/library/std/src/panicking.rs",
        b"/b/owrt/build_dir/target-x86_64_musl/host/acme-hosttool-2.1/x.c"]))}
    assert found == {("openwrt", "libstd-rs", "1.85.0")}, found


def test_github_tag_tarball_doubles_the_name():
    """UniFi: OpenWrt unpacks the tag "cryptodev-linux-1.12" of the repository cryptodev-linux into
    "cryptodev-linux-cryptodev-linux-1.12": the package is the repository, once."""
    found = {(s, n, v) for s, n, v, _ in build_paths(b"\0".join([
        b"/build_dir/target-aarch64-linux-gnu_glibc/linux-acme/acmedev-linux-acmedev-linux-1.12/main.c",
        b"/build_dir/target-aarch64-linux-gnu_glibc/acme-acmetool-2.0/x.c"]))}
    assert found == {("openwrt", "acmedev-linux", "1.12"), ("openwrt", "acme-acmetool", "2.0")}, found


def test_linked_library_stem():
    from firmbom.analyze.detectors.build_paths import _lib_stem
    assert _lib_stem("libwebsockets.so.19") == _lib_stem("libwebsockets") == "websockets"
    assert _lib_stem("zlib") == "zlib"


def test_alpine_aports_build_directory():
    found = {(s, n, v) for s, n, v, _ in build_paths(b"\0".join([
        b"/home/buildozer/aports/community/acmelog/src/acmelog-1.15.3/include/acmelog/details/x.h",
        b"/home/buildozer/aports/community/acmebox/src/acmebox-2024.03.29~eb9bcb64/avl.c",
        b"/home/buildozer/aports/testing/rtl_433/src/rtl_433-25.02/src/rtl_433.c",
        b"/home/buildozer/aports/community/acmecloud/src/ACMECLOUD-2.8.4-src/io/x.cpp"]))}
    assert found == {("alpine", "acmelog", "1.15.3"), ("alpine", "acmebox", "2024.03.29"),
                     ("alpine", "rtl_433", "25.02"), ("alpine", "acmecloud", "2.8.4")}, found


def test_alpine_build_directory_versions_a_known_project_only(tmp_path: Path):
    def elf(body: bytes) -> bytes:
        return b"\x7fELF\x02\x01\x01" + b"\0" * 57 + body + b"\0" * 600
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libspdlog.so.1.15": elf(b"\0/home/buildozer/aports/community/spdlog/src/spdlog-1.15.3/"
                                                    b"include/spdlog/details/os-inl.h\0"),
               "/usr/bin/acmetool": elf(b"\0/home/buildozer/aports/community/acmetool/src/acmetool-9.9/main.c\0")})
    r = scan(img, tmp_path / "w", isolate=False)
    bp = {(c.name, c.version) for c in r.components if "alpine" in c.properties.get("firmbom:build_system", "")}
    assert ("spdlog", "1.15.3") in bp and not any(n == "acmetool" for n, _ in bp), bp

def test_alpine_build_directory_skips_extra_sources_and_snapshots():
    found = {(s, n, v) for s, n, v, _ in build_paths(b"\0".join([
        b"/home/buildozer/aports/community/acmesdl/src/ACMESDL-3.2.16/src/gpu/gpu.c",
        b"/home/buildozer/aports/main/acmehttpd/src/array-var-acmehttpd-module-0.06/ --add-module",
        b"/home/buildozer/aports/community/acme-rs/src/acme-rs-6bc6b97206ae681ab4b675c7d782ef7985b7a7f4/out/x"]))}
    assert found == {("alpine", "acmesdl", "3.2.16")}, found


def test_alpine_build_directory_in_another_programs_file_is_embedded(tmp_path: Path):
    def elf(body: bytes) -> bytes:
        return b"\x7fELF\x02\x01\x01" + b"\0" * 57 + body + b"\0" * 600
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmeeditor": elf(b"\0/home/buildozer/aports/community/spdlog/src/spdlog-1.15.3/"
                                          b"src/async.cpp\0")})
    r = scan(img, tmp_path / "w", isolate=False)
    bp = [c for c in r.components if "alpine" in c.properties.get("firmbom:build_system", "")]
    assert bp and all(c.properties.get("firmbom:embedded") == "true" for c in bp), [(c.name, c.properties) for c in bp]

def test_rust_crate_paths_are_no_c_projects(tmp_path: Path):
    """A crate's registry directory ("bzip2-0.5.0") is the Rust crate, not bzip2; a -sys crate's relative C path
    ("xz-5.2/src/liblzma/...") is vendored xz, not the program's own package."""
    img = tmp_path / "img.tar"
    reg = b"/build/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/"
    _tar(img, {"/usr/bin/acmedot": _elf(b"acmedot_main", reg + b"bzip2-0.5.0/src/bufread.rs",
                                        reg + b"xz2-0.1.7/src/stream.rs", b"xz-5.2/src/liblzma/common/common.c")})
    r = scan(img, tmp_path / "w", isolate=False)
    cpes = {(c.name, c.version, c.cpe) for c in r.components if c.cpe}
    assert not any("bzip" in cpe for _, _, cpe in cpes), cpes
    assert not any(n == "xz" and v != "5.2" for n, v, _ in cpes), cpes
    assert any(c.name == "acmedot" for c in r.components), [(c.name, c.version) for c in r.components]

def test_yocto_opkg_namespace_without_os_release(tmp_path: Path):
    status = (b"Package: acmed\nVersion: 2.1-r0\nSource: acmed_2.1.bb\nStatus: install ok installed\n"
              b"Architecture: cortexa7hf\n\n")
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/hostname": b"dev\n", "/usr/lib/opkg/status": status})
    res = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in res.components if c.name == "acmed")
    assert c.purl.startswith("pkg:opkg/yocto/acmed@")

def test_yocto_opkg_namespace_from_control_file(tmp_path: Path):
    status = b"Package: acmed\nVersion: 2.1-r0\nStatus: install ok installed\nArchitecture: cortexa7hf\n\n"
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/hostname": b"dev\n", "/var/lib/opkg/status": status,
               "/var/lib/opkg/info/acmed.control": b"Package: acmed\nVersion: 2.1-r0\nSource: acmed_2.1.bb\n"})
    res = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in res.components if c.name == "acmed")
    assert c.purl.startswith("pkg:opkg/yocto/acmed@")

def test_yocto_opkg_namespace_from_licence_manifest(tmp_path: Path):
    status = b"Package: acmed\nVersion: 2.1-r0\nStatus: install ok installed\nArchitecture: cortexa7hf\n\n"
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/hostname": b"dev\n", "/usr/lib/opkg/status": status,
               "/usr/share/common-licenses/license.manifest": b"PACKAGE NAME: acmed\nPACKAGE VERSION: 2.1\n"
                                                              b"RECIPE NAME: acmed\nLICENSE: MIT\n\n"})
    res = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in res.components if c.name == "acmed")
    assert c.purl.startswith("pkg:opkg/yocto/acmed@")

def test_debian_packaging_copyright_names_the_supplier(tmp_path: Path):
    dep5 = (b"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\nUpstream-Name: acmetool\n\n"
            b"Files: *\nCopyright: 2020 Acme Developers\nLicense: MIT\n Permission is hereby granted, free of charge, "
            b"to any person obtaining a copy of this software\n")
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/os-release": b'NAME="Debian GNU/Linux"\nID=debian\nVERSION_ID="13"\n',
               "/usr/bin/acmetool": _elf(b"acmetool helper"),
               "/usr/share/doc/acmetool/copyright": dep5})
    res = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in res.components if c.name == "acmetool")
    assert c.supplier == "Debian"
    assert c.properties["firmbom:supplier_basis"] == "distribution package (packaging copyright file)"
    assert "firmbom:distro_copyright" not in c.properties

def test_debian_changelog_versions_a_package_without_a_database(tmp_path: Path):
    import gzip
    cr = (b"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\nUpstream-Name: acmetool\n\n"
          b"Files: *\nCopyright: 2020 Acme Developers\nLicense: MIT\n Permission is hereby granted, free of charge, "
          b"to any person obtaining a copy of this software\n")
    log = gzip.compress(b"acmetool (1:2.4.1-3+deb13u1) trixie-security; urgency=medium\n\n  * Fix.\n")
    other = gzip.compress(b"acmeother (5.0-1) unstable; urgency=low\n")
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/os-release": b'NAME="Debian GNU/Linux"\nID=debian\nVERSION_ID="13"\n',
               "/usr/bin/acmetool": _elf(b"acmetool helper"),
               "/usr/share/doc/acmetool/copyright": cr,
               "/usr/share/doc/acmetool/changelog.Debian.gz": log,
               "/usr/bin/acmeutil": _elf(b"acmeutil helper"),
               "/usr/share/doc/acmeutil/copyright": cr.replace(b"acmetool", b"acmeutil"),
               "/usr/share/doc/acmeutil/changelog.Debian.gz": other})
    res = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in res.components if c.name == "acmetool")
    assert c.version == "1:2.4.1-3+deb13u1"
    assert c.purl == "pkg:deb/debian/acmetool@1%3A2.4.1-3%2Bdeb13u1"
    assert c.properties["firmbom:upstream_version"] == "2.4.1"
    assert c.properties["firmbom:source_package"] == "acmetool"
    assert c.supplier == "Debian"
    # the changelog of another source package says nothing about this component
    u = next(c for c in res.components if c.name == "acmeutil")
    assert u.version is None


def test_debian_copyright_template_name_does_not_disown_the_changelog(tmp_path: Path):
    import gzip
    # libtirpc in Debian 13: "Upstream-Name: package" is the template's unfilled field; Source names the project
    cr = (b"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\nUpstream-Name: package\n"
          b"Source: https://sourceforge.net/projects/acmerpc/\n\nFiles: *\nCopyright: 2005 Acme\nLicense: MIT\n")
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/os-release": b'NAME="Debian GNU/Linux"\nID=debian\nVERSION_ID="13"\n',
               "/usr/lib/libacmerpc.so.3": _elf(b"acmerpc library"),
               "/usr/share/doc/libacmerpc3/copyright": cr,
               "/usr/share/doc/libacmerpc3/changelog.Debian.gz": gzip.compress(
                   b"acmerpc (1.3.6+ds-1) unstable; urgency=medium\n\n  * New.\n")})
    res = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in res.components if "acmerpc" in (c.name or ""))
    assert c.version == "1.3.6+ds-1"


def test_debian_changelog_takes_over_only_the_release_the_binary_states(tmp_path: Path):
    import gzip
    cr = (b"Copyright 2020 Acme\nLicense: MIT\n Permission is hereby granted, free of charge, to any person "
          b"obtaining a copy of this software\n")
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/os-release": b'ID=debian\nVERSION_ID="13"\n',
               "/usr/bin/acmetool": _elf(b"Usage: acmetool [options]\x00acmetool 2.4.1\x00"),
               "/usr/share/doc/acmetool/copyright": cr,
               "/usr/share/doc/acmetool/changelog.Debian.gz": gzip.compress(b"acmetool (2.4.1-3) unstable; urgency=low\n"),
               "/usr/bin/acmeold": _elf(b"Usage: acmeold [options]\x00acmeold 2.4.2\x00"),
               "/usr/share/doc/acmeold/copyright": cr,
               "/usr/share/doc/acmeold/changelog.Debian.gz": gzip.compress(b"acmeold (2.4.1-3) unstable; urgency=low\n")})
    res = scan(img, tmp_path / "w", isolate=False)
    by = {c.name: c for c in res.components}
    assert by["acmetool"].version == "2.4.1-3" and by["acmetool"].purl == "pkg:deb/debian/acmetool@2.4.1-3"
    assert by["acmetool"].properties["firmbom:binary_version"] == "2.4.1"
    # the binary states another release than the package: not a build of it, its own version stays
    assert by["acmeold"].version == "2.4.2" and by["acmeold"].purl == "pkg:generic/acmeold@2.4.2"