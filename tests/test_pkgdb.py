"""Tests for the package-database and metadata detectors (analyze/detectors/pkg_*.py, os_release.py, android_meta.py).

Fixture trees are built in tmp_path (no binary fixtures are committed). Each test scans the tree
with the real extraction engine and runs one detector module against it.
"""

from __future__ import annotations

import gzip
import io
import os
import sqlite3
import struct
import tarfile
import zipfile
from pathlib import Path

from firmbom.analyze.detectors import android_meta, os_release, pkg_apk, pkg_dpkg, pkg_lang, pkg_opkg, pkg_rpm
from firmbom.analyze.detectors.pkg_rpm import (TAG_BASENAMES, TAG_DIRINDEXES, TAG_DIRNAMES)
from firmbom.analyze.facts import FactCache
from firmbom.analyze.view import ScanView
from firmbom.extract.engine import Extractor

ALL_MODULES = [pkg_opkg, pkg_dpkg, pkg_apk, pkg_rpm, pkg_lang, os_release, android_meta]


# --- helpers -------------------------------------------------------------------------

def write_files(base: Path, files: dict[str, bytes | str]) -> None:
    for rel, data in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)


def scan_dir(tmp_path: Path, files: dict[str, bytes | str]):
    """Tree whose root is tmp_path/'img' (virtual paths start with 'img/')."""
    img = tmp_path / "img"
    write_files(img, files)
    return Extractor(tmp_path / "w").scan_dir(img)


def run(mod, tree) -> list:
    view = ScanView(tree)
    out = mod.DETECTORS[0](view, FactCache(view))
    assert isinstance(out, list)
    return out


def by_name(cands) -> dict:
    return {c.name: c for c in cands}


def files_ending(cand, suffix: str) -> bool:
    return any(f.endswith(suffix) for f in cand.files)


# --- opkg ----------------------------------------------------------------------------

OPKG_STATUS = """Package: busybox
Version: 1.36.1-1
Architecture: mips_24kc
Maintainer: OpenWrt devel
Source: busybox
Status: install user installed
Description: tiny shell
 with a continuation line

Package: libc
Version: 1.2.5-1
Architecture: mips_24kc
License: LGPL-2.1-or-later
Status: install user installed

Package: vendorapp
Version: 3.1
License: Proprietary
Status: install user installed

Package: gone
Version: 9
Status: install ok not-installed
"""


def test_opkg_status_control_list_origin_and_rom(tmp_path):
    tree = scan_dir(tmp_path, {
        "usr/lib/opkg/status": OPKG_STATUS,
        "usr/lib/opkg/info/busybox.control": "Package: busybox\nLicense: GPL-2.0-only\nMaintainer: x\n",
        "usr/lib/opkg/info/busybox.list": "/bin/busybox\n/bin/sh\n/usr/share/doc/missing\n/bin\n",
        "bin/busybox": b"\x7fELF-busybox",
        "bin/sh": b"sh",
        "usr/bin/vendorapp": b"v",
        "etc/openwrt_release": "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.2'\n",
        "etc/os-release": 'ID="openwrt"\nNAME="OpenWrt"\nVERSION_ID="23.05.2"\n',
        "rom/usr/lib/opkg/status": "Package: romonly\nVersion: 2.0\nStatus: install user installed\nLicense: MIT\n",
        "rom/usr/lib/opkg/info/romonly.list": "/usr/bin/romonly\n",
        "rom/usr/bin/romonly": b"r",
    })
    c = by_name(run(pkg_opkg, tree))
    bb = c["busybox"]
    assert bb.version == "1.36.1-1"
    assert bb.purl_type == "opkg" and bb.namespace == "openwrt"
    assert bb.licenses == ["GPL-2.0-only"]  # from the control file (status had no License)
    assert bb.origin == "open-source"
    assert bb.supplier == "OpenWrt devel"
    assert bb.type == "application"
    assert bb.group_key == "pkg:opkg:busybox"
    assert bb.properties["firmbom:arch"] == "mips_24kc"
    assert bb.properties["firmbom:source_package"] == "busybox"
    assert files_ending(bb, "img/bin/busybox") and files_ending(bb, "img/bin/sh")
    assert not any("missing" in f for f in bb.files)
    assert bb.owns_files is True
    assert bb.evidence[0].method == "package-db:opkg"
    assert bb.evidence[0].quote == "Package: busybox\nVersion: 1.36.1-1"
    assert bb.evidence[0].location == "img/usr/lib/opkg/status"
    assert "gone" not in c
    assert c["libc"].licenses == ["LGPL-2.1-or-later"] and c["libc"].origin == "open-source"
    assert c["libc"].files == [] and c["libc"].type == "library"
    assert c["vendorapp"].origin == "proprietary"
    assert files_ending(c["romonly"], "img/rom/usr/bin/romonly")


def test_opkg_list_with_modes(tmp_path):
    # opkg >= 0.4 (Yocto) writes "path<TAB>mode" lines
    tree = scan_dir(tmp_path, {
        "usr/lib/opkg/status": "Package: e2fsprogs-badblocks\nVersion: 1.47.0-r0\nStatus: install user installed\n",
        "usr/lib/opkg/info/e2fsprogs-badblocks.list": "/sbin\t040755\n/sbin/badblocks\t0100755\n"
                                                      "/usr/share/a file\t0100644\n",
        "sbin/badblocks": b"\x7fELF-bb",
        "usr/share/a file": b"x",
    })
    c = by_name(run(pkg_opkg, tree))["e2fsprogs-badblocks"]
    assert files_ending(c, "img/sbin/badblocks") and files_ending(c, "img/usr/share/a file")


def test_opkg_wrapped_tar_root(tmp_path):
    src = tmp_path / "rootfs.tar"
    _make_tar(src, {
        "rootfs/usr/lib/opkg/status": "Package: tinyx\nVersion: 0.1\nLicense: BSD-3-Clause\n"
                                      "Status: install user installed\n",
        "rootfs/usr/lib/opkg/info/tinyx.list": "/usr/bin/tinyx\n",
        "rootfs/usr/bin/tinyx": b"t",
        "rootfs/etc/openwrt_release": "DISTRIB_ID='OpenWrt'\n",
        "rootfs/etc/os-release": "ID=openwrt\n",
    })
    tree = Extractor(tmp_path / "w").scan(src)
    c = by_name(run(pkg_opkg, tree))
    assert c["tinyx"].origin == "open-source"
    assert files_ending(c["tinyx"], "rootfs/usr/bin/tinyx")


# --- dpkg ----------------------------------------------------------------------------

DPKG_STATUS = """Package: bash
Status: install ok installed
Architecture: arm64
Version: 5.2-1
Maintainer: Ubuntu Developers <x@example.org>
Source: bash (5.2-1)

Package: zlib1g
Status: install ok installed
Version: 1:1.2.13.dfsg-1
Architecture: arm64

Package: gone
Status: deinstall ok config-files
Version: 9
"""


ZLIB_LIST = "var/lib/dpkg/info/zlib1g:arm64.list" if os.name != "nt" else "var/lib/dpkg/info/zlib1g.list"


def test_dpkg_status_copyright_list_and_distroless(tmp_path):
    tree = scan_dir(tmp_path, {
        "etc/os-release": 'ID=ubuntu\nNAME="Ubuntu"\nVERSION_ID="22.04"\n',
        "var/lib/dpkg/status": DPKG_STATUS,
        "var/lib/dpkg/info/bash.list": "/.\n/bin\n/bin/bash\n/usr/share/doc/bash\n",
        # ':' in a file name is an NTFS stream separator on Windows, so the multi-arch name is used on POSIX only
        ZLIB_LIST: "/lib/aarch64-linux-gnu/libz.so.1.2.13\n",
        "usr/share/doc/bash/copyright": "Format: DEP-5\nLicense: GPL-3+\n Files: *\n",
        "bin/bash": b"bash",
        "lib/aarch64-linux-gnu/libz.so.1.2.13": b"z",
        "var/lib/dpkg/status.d/ca-certificates": "Package: ca-certificates\nVersion: 2023.1\nArchitecture: all\n",
    })
    c = by_name(run(pkg_dpkg, tree))
    bash = c["bash"]
    assert bash.version == "5.2-1"
    assert bash.purl_type == "deb" and bash.namespace == "ubuntu"
    assert bash.licenses == ["GPL-3+"] and bash.origin == "open-source"
    assert bash.supplier == "Ubuntu Developers <x@example.org>"
    assert bash.properties["firmbom:source_package"] == "bash"
    assert bash.properties["firmbom:arch"] == "arm64"
    assert bash.files == ["img/bin/bash"]
    assert bash.type == "application"
    z = c["zlib1g"]
    assert z.version == "1:1.2.13.dfsg-1"
    assert z.licenses == [] and z.origin == "unknown"
    assert files_ending(z, "img/lib/aarch64-linux-gnu/libz.so.1.2.13")
    assert z.type == "library"
    assert "gone" not in c
    assert c["ca-certificates"].evidence[0].method == "package-db:dpkg-distroless"


# --- apk -----------------------------------------------------------------------------

APK_INSTALLED = (
    "C:Q1abc=\n"
    "P:musl\nV:1.2.4-r2\nA:x86_64\nL:MIT\no:musl\nm:Alpine Dev <dev@example.org>\n"
    "F:lib\nR:ld-musl-x86_64.so.1\n"
    "\n"
    "P:busybox\nV:1.36.1-r15\nL:GPL-2.0-only\no:busybox\nm:Sören\n"
    "F:bin\nR:busybox\nF:usr/bin\nR:env-missing\n"
    "\n"
)


def test_apk_installed(tmp_path):
    tree = scan_dir(tmp_path, {
        "lib/apk/db/installed": APK_INSTALLED,
        "lib/ld-musl-x86_64.so.1": b"m",
        "bin/busybox": b"b",
    })
    c = by_name(run(pkg_apk, tree))
    musl = c["musl"]
    assert musl.version == "1.2.4-r2" and musl.purl_type == "apk" and musl.namespace == "alpine"
    assert musl.licenses == ["MIT"] and musl.origin == "open-source"
    assert musl.supplier == "Alpine Dev <dev@example.org>"
    assert musl.files == ["img/lib/ld-musl-x86_64.so.1"]
    bb = c["busybox"]
    assert bb.files == ["img/bin/busybox"]  # the listed usr/bin/env-missing does not exist
    assert bb.type == "application"
    assert bb.supplier == "Sören"


# --- rpm -----------------------------------------------------------------------------

def encode_header(tags: list[tuple[int, int, object]]) -> bytes:
    store = bytearray()
    index = b""
    for tag, typ, val in tags:
        if typ == 4:
            while len(store) % 4:
                store.append(0)
        off = len(store)
        if typ == 6:
            data = str(val).encode() + b"\x00"
            cnt = 1
        elif typ == 8:
            data = b"".join(v.encode() + b"\x00" for v in val)
            cnt = len(val)
        elif typ == 4:
            data = b"".join(struct.pack(">i", v) for v in val)
            cnt = len(val)
        else:
            raise AssertionError(typ)
        store += data
        index += struct.pack(">IIiI", tag, typ, off, cnt)
    return struct.pack(">II", len(tags), len(store)) + index + bytes(store)


def rpm_blob(name: str, version: str, release: str, *, epoch: int | None = None, license_: str = "GPLv2",
             vendor: str = "Acme", arch: str = "aarch64", srpm: str | None = None,
             files: tuple[str, ...] = (), description: str | None = None) -> bytes:
    tags: list[tuple[int, int, object]] = [(1000, 6, name), (1001, 6, version), (1002, 6, release)]
    if epoch is not None:
        tags.append((1003, 4, [epoch]))
    tags += [(1014, 6, license_), (1011, 6, vendor), (1022, 6, arch)]
    if srpm:
        tags.append((1044, 6, srpm))
    if description:
        tags.append((1005, 6, description))
    if files:
        dirs = sorted({f.rsplit("/", 1)[0] + "/" for f in files})
        tags.append((TAG_DIRNAMES, 8, dirs))
        tags.append((TAG_BASENAMES, 8, [f.rsplit("/", 1)[1] for f in files]))
        tags.append((TAG_DIRINDEXES, 4, [dirs.index(f.rsplit("/", 1)[0] + "/") for f in files]))
    return encode_header(tags)


def make_bdb(pairs: list[tuple[bytes, bytes]], pagesize: int = 4096, big_endian: bool = False) -> bytes:
    """Minimal BDB hash database: meta page 0, one hash page per pair, overflow chains for big values."""
    e = ">" if big_endian else "<"
    meta = bytearray(pagesize)
    struct.pack_into(e + "I", meta, 12, 0x061561)
    struct.pack_into(e + "I", meta, 16, 9)
    struct.pack_into(e + "I", meta, 20, pagesize)
    meta[25] = 8
    pages = {0: bytes(meta)}
    nxt = 1
    for key, val in pairs:
        key_item = b"\x01" + key
        if len(val) <= pagesize - 128:
            val_item = b"\x01" + val
        else:
            cap = pagesize - 26
            chunks = [val[i:i + cap] for i in range(0, len(val), cap)]
            pgnos = list(range(nxt, nxt + len(chunks)))
            nxt += len(chunks)
            for j, (pg, chunk) in enumerate(zip(pgnos, chunks)):
                pb = bytearray(pagesize)
                struct.pack_into(e + "I", pb, 8, pg)
                struct.pack_into(e + "I", pb, 16, pgnos[j + 1] if j + 1 < len(pgnos) else 0)
                struct.pack_into(e + "H", pb, 22, len(chunk))
                pb[25] = 7
                pb[26:26 + len(chunk)] = chunk
                pages[pg] = bytes(pb)
            val_item = struct.pack(e + "BxxxII", 3, pgnos[0], len(val))
        items = [key_item, val_item]
        pb = bytearray(pagesize)
        off = pagesize
        offs = []
        for it in items:
            off -= len(it)
            pb[off:off + len(it)] = it
            offs.append(off)
        struct.pack_into(e + "I", pb, 8, nxt)
        struct.pack_into(e + "H", pb, 20, len(items))
        struct.pack_into(e + "H", pb, 22, off)
        pb[25] = 13
        for i, o in enumerate(offs):
            struct.pack_into(e + "H", pb, 26 + 2 * i, o)
        pages[nxt] = bytes(pb)
        nxt += 1
    buf = bytearray(nxt * pagesize)
    for pg, data in pages.items():
        buf[pg * pagesize:(pg + 1) * pagesize] = data
    return bytes(buf)


def make_ndb(blobs: list[bytes]) -> bytes:
    out = bytearray(b"RpmP" + b"\x00" * 60)
    for b in blobs:
        out += b"BlbS" + b"\x00" * 12 + b
    return bytes(out)


def make_sqlite(path: Path, blobs: list[bytes]) -> bytes:
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
    for i, b in enumerate(blobs, 1):
        con.execute("INSERT INTO Packages VALUES (?, ?)", (i, b))
    con.commit()
    con.close()
    return path.read_bytes()


RPM_FILES = ("/usr/bin/bash", "/lib/libz.so")


def test_rpm_sqlite_bdb_ndb_all_formats(tmp_path):
    sqlite_bytes = make_sqlite(tmp_path / "src.sqlite", [
        rpm_blob("bash", "5.2.15", "r0", epoch=1, license_="GPLv3+", vendor="Poky",
                 srpm="bash-5.2.15-r0.src.rpm", files=RPM_FILES),
    ])
    bdb_bytes = make_bdb([
        (struct.pack("<I", 1), rpm_blob("bdbpkg", "1.0", "1")),
        (struct.pack("<I", 2), rpm_blob("bigpkg", "2.0", "3", description="d" * 6000)),
    ])
    ndb_bytes = make_ndb([rpm_blob("ndbpkg", "2.0", "1", license_="MIT")])
    tree = scan_dir(tmp_path, {
        "var/lib/rpm/rpmdb.sqlite": sqlite_bytes,
        "var/lib/rpm/Packages": bdb_bytes,
        "var/lib/rpm/Packages.db": ndb_bytes,
        "usr/bin/bash": b"b",
        "lib/libz.so": b"z",
        "etc/os-release": "ID=poky\nNAME=Poky\nVERSION_ID=4.0\n",
    })
    c = by_name(run(pkg_rpm, tree))
    assert {"bash", "bdbpkg", "bigpkg", "ndbpkg"} <= set(c), sorted(c)
    bash = c["bash"]
    assert bash.version == "1:5.2.15-r0"
    assert bash.purl_type == "rpm" and bash.namespace == "poky"
    assert bash.licenses == ["GPLv3+"] and bash.origin == "open-source"
    assert bash.supplier == "Poky"
    assert bash.properties["firmbom:arch"] == "aarch64"
    assert bash.properties["firmbom:source_package"] == "bash"
    assert bash.properties["firmbom:rpm_sourcerpm"] == "bash-5.2.15-r0.src.rpm"
    assert files_ending(bash, "img/usr/bin/bash") and files_ending(bash, "img/lib/libz.so")
    assert c["bdbpkg"].version == "1.0-1"
    assert c["bigpkg"].version == "2.0-3"  # value spilled over overflow pages
    assert c["ndbpkg"].licenses == ["MIT"]


def test_rpm_header_parser_direct():
    blob = rpm_blob("x", "1", "2", epoch=0)
    assert pkg_rpm.parse_rpm_header(blob)[pkg_rpm.TAG_NAME] == "x"
    intro = b"\x8e\xad\xe8\x01" + b"\x00" * 4
    assert pkg_rpm.parse_rpm_header(intro + blob)[pkg_rpm.TAG_VERSION] == "1"


# --- language ecosystems ---------------------------------------------------------------

def make_jar(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in entries.items():
            z.writestr(name, text)
    return buf.getvalue()


def test_python_npm_maven(tmp_path):
    tree = scan_dir(tmp_path, {
        "usr/lib/python3/dist-packages/requests-2.31.0.dist-info/METADATA":
            "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\nLicense: Apache 2.0\n"
            "Author: Kenneth Reitz\n\nLong description: License: MIT\n",
        "usr/lib/python3/dist-packages/requests-2.31.0.dist-info/RECORD":
            "requests/__init__.py,sha256=abc,10\nrequests-2.31.0.dist-info/METADATA,,\n",
        "usr/lib/python3/dist-packages/requests/__init__.py": "x = 1\n",
        "usr/lib/python3/site-packages/foo.egg-info/PKG-INFO": "Name: foo\nVersion: 0.1\nLicense: UNKNOWN\n",
        "app/node_modules/left-pad/package.json": '{"name": "left-pad", "version": "1.3.0", "license": "WTFPL"}',
        "app/package.json": '{"name": "myapp", "version": "0.0.1", "author": {"name": "Dev"}}',
        "app/stray/package.json": '{"name": "only-name"}',
        "usr/share/java/guava.jar": make_jar({
            "META-INF/maven/com.google.guava/guava/pom.properties":
                "groupId=com.google.guava\nartifactId=guava\nversion=32.1.2-jre\n",
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nImplementation-Title: Guava\n"
                                    "Implementation-Version: 32.1.2\n",
        }),
        "usr/share/java/bundle.jar": make_jar({
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nBundle-SymbolicName: org.example.bundle;"
                                    "singleton:=true\nBundle-Version: 1.0.0\nImplementation-Vendor: Example\n",
        }),
        "usr/share/java/commons-io-2.11.0.jar": make_jar({
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nCreated-By: Maven\n",
        }),
    })
    c = run(pkg_lang, tree)
    py = [x for x in c if x.purl_type == "pypi"]
    assert {x.name for x in py} == {"requests", "foo"}
    req = next(x for x in py if x.name == "requests")
    assert req.version == "2.31.0" and req.licenses == ["Apache 2.0"] and req.origin == "open-source"
    assert req.supplier == "Kenneth Reitz"
    assert req.owns_files is True
    assert files_ending(req, "img/usr/lib/python3/dist-packages/requests/__init__.py")
    assert req.group_key == "pkg:pypi:requests"  # the version is part of the component key
    foo = next(x for x in py if x.name == "foo")
    assert foo.licenses == [] and foo.owns_files is False
    npm = {x.name: x for x in c if x.purl_type == "npm"}
    assert set(npm) == {"left-pad", "myapp"}
    assert npm["left-pad"].licenses == ["WTFPL"] and npm["left-pad"].version == "1.3.0"
    maven = [x for x in c if x.purl_type == "maven"]
    guava = [x for x in maven if x.name == "guava"]
    assert len(guava) == 1, "jar with pom.properties must not also yield a manifest candidate"
    assert guava[0].namespace == "com.google.guava" and guava[0].version == "32.1.2-jre"
    assert files_ending(guava[0], "img/usr/share/java/guava.jar")
    bundle = next(x for x in maven if x.name == "org.example.bundle")
    assert bundle.version == "1.0.0" and bundle.supplier == "Example"
    cio = next(x for x in maven if x.name == "commons-io")  # version from the jar name
    assert cio.version == "2.11.0"


def test_jar_manifest_bundle_name_of_a_known_library(tmp_path):
    """An OSGi symbolic name that is a known library's root package names its Maven artifact (ASUSTOR's
    gson-2.1.jar: "com.google.gson" is gson, as its classes say), not a second component."""
    tree = scan_dir(tmp_path, {
        "usr/share/java/gson-2.1.jar": make_jar({
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nBundle-SymbolicName: com.google.gson\nBundle-Version: 2.1\n",
        }),
    })
    maven = [x for x in run(pkg_lang, tree) if x.purl_type == "maven"]
    assert [(x.namespace, x.name, x.version) for x in maven] == [("com.google.code.gson", "gson", "2.1")]


# --- OS identity -----------------------------------------------------------------------

def test_os_release_debian_with_weak_evidence(tmp_path):
    tree = scan_dir(tmp_path, {
        "etc/os-release": 'ID=debian\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nBUILD_ID=rolling\n',
        "etc/debian_version": "12.5\n",
    })
    c = [x for x in run(os_release, tree) if x.group_key == "os:debian"]
    assert len(c) == 1
    os_c = c[0]
    assert os_c.type == "operating-system"
    assert os_c.name == "Debian GNU/Linux" and os_c.version == "12"
    assert os_c.purl_type == "deb" and os_c.namespace == "debian"
    assert os_c.cpe == "debian:debian_linux"
    assert os_c.properties["firmbom:build_id"] == "rolling"
    methods = [e.method for e in os_c.evidence]
    assert "fs:os-release" in methods and "fs:debian_version" in methods


def test_os_openwrt_and_yocto(tmp_path):
    tree = scan_dir(tmp_path, {
        "etc/openwrt_release": "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.2'\n"
                               "DISTRIB_REVISION='r23497'\nDISTRIB_TARGET='ath79/generic'\n",
    })
    ow = [x for x in run(os_release, tree) if x.group_key == "os:openwrt"]
    assert ow and ow[0].version == "23.05.2"
    assert ow[0].properties["firmbom:target"] == "ath79/generic"
    assert ow[0].cpe == "openwrt:openwrt"

    tree2 = scan_dir(tmp_path / "y", {
        "etc/build": "DISTRO = poky\nDISTRO_VERSION = 4.0.14\nMACHINE = qemuarm\n"
                     "LAYER_REV_meta = 0123abcd\n",
        "etc/version": "2024-05-01-12-00\n",
    })
    y = [x for x in run(os_release, tree2) if x.group_key == "os:yocto"]
    assert len(y) == 1
    assert y[0].version == "4.0.14" and y[0].cpe == "yoctoproject:yocto"
    assert y[0].properties["firmbom:machine"] == "qemuarm"
    assert y[0].properties["firmbom:layer:LAYER_REV_meta"] == "0123abcd"
    assert y[0].properties["firmbom:build_stamp"] == "2024-05-01-12-00"


def test_os_android_build_prop(tmp_path):
    tree = scan_dir(tmp_path, {
        "system/build.prop": (
            "ro.build.version.release=14\nro.build.version.sdk=34\n"
            "ro.build.version.security_patch=2024-05-01\n"
            "ro.build.fingerprint=acme/x1/x1:14/UQ1A/123:user/release-keys\n"
            "ro.product.manufacturer=Acme\nro.product.model=ACME-X1\nro.product.brand=acme\n"
            "ro.build.id=UQ1A\nro.build.incremental=123456\n"),
        "vendor/build.prop": "ro.product.model=IGNORED-SECOND\n",
    })
    c = run(os_release, tree)
    android = next(x for x in c if x.group_key == "os:android")
    assert android.version == "14" and android.supplier == "Acme"
    assert android.cpe == "google:android"
    assert android.properties["firmbom:security_patch"] == "2024-05-01"
    assert android.properties["firmbom:fingerprint"].startswith("acme/x1/x1:14")
    dev = next(x for x in c if x.group_key == "android-device:ACME-X1")
    assert dev.type == "application" and dev.origin == "proprietary"
    assert dev.version == "UQ1A" and dev.supplier == "Acme"


def test_os_qnx_version_only_when_stated(tmp_path):
    tree = scan_dir(tmp_path, {
        "etc/system/config/hostname": "QNX Neutrino 7.1.0 build 2019\n",
        "proc/boot/readme": "x",
    })
    q = [x for x in run(os_release, tree) if x.name == "qnx-neutrino"]
    assert len(q) == 1 and q[0].version == "7.1.0"
    assert q[0].cpe == "blackberry:qnx_neutrino_rtos"

    tree2 = scan_dir(tmp_path / "noversion", {"etc/system/config/x.conf": "no version here\n"})
    q2 = [x for x in run(os_release, tree2) if x.name == "qnx-neutrino"]
    assert len(q2) == 1 and q2[0].version is None


def test_os_issue_only_as_fallback(tmp_path):
    tree = scan_dir(tmp_path, {"etc/issue": "Ubuntu 22.04.3 LTS \\n \\l\n"})
    c = [x for x in run(os_release, tree) if x.group_key == "os:ubuntu"]
    assert len(c) == 1 and c[0].version == "22.04.3"
    assert c[0].evidence[0].confidence < 0.5


# --- Android metadata ----------------------------------------------------------------------

TYPE_STRING = 0x03


def make_axml(elements: list[tuple[str, list[tuple[str, str, object]]]]) -> bytes:
    """Binary XML with a UTF-8 string pool; attrs are (name, 'str'|'int', value)."""
    strings: list[str] = []

    def s(x: str) -> int:
        if x not in strings:
            strings.append(x)
        return strings.index(x)

    for name, attrs in elements:
        s(name)
        for an, kind, val in attrs:
            s(an)
            if kind == "str":
                s(val)
    encoded = []
    for x in strings:
        b = x.encode("utf-8")
        encoded.append(bytes([len(x), len(b)]) + b + b"\x00")
    offsets, data = [], b""
    for e in encoded:
        offsets.append(len(data))
        data += e
    while len(data) % 4:
        data += b"\x00"
    strings_start = 28 + 4 * len(strings)
    pool_size = strings_start + len(data)
    pool = (struct.pack("<HHI", 0x0001, 28, pool_size)
            + struct.pack("<IIIII", len(strings), 0, 0x100, strings_start, 0)
            + b"".join(struct.pack("<I", o) for o in offsets) + data)
    chunks = b""
    for name, attrs in elements:
        n = len(attrs)
        chunk = struct.pack("<HHI", 0x0102, 16, 36 + 20 * n) + struct.pack("<II", 1, 0xFFFFFFFF)
        chunk += struct.pack("<II", 0xFFFFFFFF, s(name))
        chunk += struct.pack("<HHHHHH", 20, 20, n, 0, 0, 0)
        for an, kind, val in attrs:
            if kind == "str":
                chunk += struct.pack("<IIIHBBI", 0xFFFFFFFF, s(an), s(val), 8, 0, TYPE_STRING, s(val))
            else:
                chunk += struct.pack("<IIIHBBI", 0xFFFFFFFF, s(an), 0xFFFFFFFF, 8, 0, 0x10, val)
        chunks += chunk
        chunks += (struct.pack("<HHI", 0x0103, 16, 24) + struct.pack("<II", 1, 0xFFFFFFFF)
                   + struct.pack("<II", 0xFFFFFFFF, s(name)))
    return struct.pack("<HHI", 0x0003, 8, 8 + len(pool) + len(chunks)) + pool + chunks


def manifest_axml(package: str, version: str, code: int, label: str) -> bytes:
    return make_axml([
        ("manifest", [("package", "str", package), ("versionName", "str", version),
                      ("versionCode", "int", code)]),
        ("application", [("label", "str", label)]),
    ])


def test_framework_res_joins_android_os(tmp_path):
    from firmbom.scan import scan
    from test_build_paths import _tar

    apk = io.BytesIO()
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", manifest_axml("android", "14", 34, "Android System"))
        z.writestr("resources.arsc", b"res")
    img = tmp_path / "sys.tar"
    _tar(img, {"/system/build.prop": b"ro.build.version.release=14\nro.build.version.sdk=34\n",
               "/system/framework/framework-res.apk": apk.getvalue()})
    r = scan(img, tmp_path / "w", isolate=False)
    a = [c for c in r.components if c.name == "android"]
    assert len(a) == 1, [(c.name, c.version, c.purl) for c in a]
    assert a[0].type == "operating-system" and any(f.endswith("framework-res.apk") for f in a[0].files)


def test_apk_manifest_and_apex(tmp_path):
    apk = io.BytesIO()
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", manifest_axml("com.example.app", "2.1", 21, "Example"))
        z.writestr("classes.dex", b"dex")
    tree = scan_dir(tmp_path, {
        "app/Foo.apk": apk.getvalue(),
        "apex/com.android.foo/apex_manifest.json": '{"name": "com.android.foo", "version": 300000000}',
        "apex/com.android.bar/apex_manifest.pb": b"\x0a\x0fcom.android.bar\x10\x2a",
    })
    c = run(android_meta, tree)
    app = next(x for x in c if x.group_key == "apk:com.example.app")
    assert app.version == "2.1" and app.namespace == "android"
    assert app.properties["firmbom:label"] == "Example"
    assert files_ending(app, "img/app/Foo.apk")
    foo = next(x for x in c if x.name == "com.android.foo")
    assert foo.version == "300000000" and foo.type == "framework"
    bar = next(x for x in c if x.name == "com.android.bar")
    assert bar.version == "42"


def test_android_notice_groups_files_by_build_module(tmp_path):
    xml = (
        "<licenses>\n"
        '<file-name contentId="1" lib="libfoo">/system/lib64/libfoo.so</file-name>\n'
        '<file-name contentId="1" lib="libfoo">/system/lib/libfoo.so</file-name>\n'
        '<file-name contentId="2" lib="toolbox">/system/bin/tool</file-name>\n'
        '<file-name contentId="3" lib="vendorblob">/system/bin/missing</file-name>\n'
        '<file-content contentId="1"><![CDATA[Apache License\nVersion 2.0, January 2004]]></file-content>\n'
        '<file-content contentId="2"><![CDATA[Permission is hereby granted, free of charge]]></file-content>\n'
        "</licenses>\n"
    )
    tree = scan_dir(tmp_path, {
        "system/etc/NOTICE.xml.gz": gzip.compress(xml.encode()),
        "system/lib64/libfoo.so": b"x", "system/lib/libfoo.so": b"y", "system/bin/tool": b"z",
    })
    c = {x.name: x for x in run(android_meta, tree) if x.group_key and x.group_key.startswith("android-module:")}
    assert set(c) == {"libfoo", "toolbox"}  # modules whose files are not in the image are not listed
    assert c["libfoo"].licenses == ["Apache-2.0"] and len(c["libfoo"].files) == 2 and c["libfoo"].owns_files
    assert c["libfoo"].origin == "open-source" and c["libfoo"].type == "library"
    assert c["toolbox"].licenses == ["MIT"]


def test_android_notice_module_versions():
    m = android_meta.module_identity
    assert m("anyhow_v_1.0.69") == ("anyhow", "1.0.69", None)
    assert m("curl_v_curl-8_0_1") == ("curl", "8.0.1", None)
    assert m("expat_v_R_2_5_0") == ("expat", "2.5.0", None)
    assert m("libnl_v_libnl3_7_0") == ("libnl", "3.7.0", None)
    assert m("libpcre2_v_pcre2-10.42") == ("libpcre2", "10.42", None)
    assert m("libevent_v_release-2.1.12-stable") == ("libevent", "2.1.12-stable", None)
    assert m("mksh_v_mksh-R59c") == ("mksh", "R59c", None)
    assert m("zlib_v_" + "a1" * 20) == ("zlib", None, "a1" * 20)
    assert m("libfoo") == ("libfoo", None, None) and m("x_v_abc") == ("x_v_abc", None, None)
    assert m("libpng_v1.6.39") == ("libpng", "1.6.39", None)
    assert m("acme_depth_v_222429857") == ("acme_depth", None, None) and m("acmedate_v_20230102")[1] == "20230102"
    assert m("iptables_v1.8.7") == ("iptables", "1.8.7", None)
    assert m("Acme-soft/fast-routines_v23.01") == ("Acme-soft/fast-routines", "23.01", None)
    assert m("libfoo_vendor") == ("libfoo_vendor", None, None)
    assert android_meta.upstream_name("acmedev/calc") == ("calc", "acmedev/calc")
    assert android_meta.upstream_name("frameworks/av") == ("frameworks/av", None)
    assert android_meta.upstream_name("external_acmecrypt_license") == ("acmecrypt", None)
    p = android_meta.platform_module
    assert p("frameworks/av") and p("system/core") and p("art_license") and p("packages_modules_adb_license")
    assert p("Android") and p("Android Neural Networks API") and p("art")
    f = android_meta._file_owner
    assert f("/vendor/lib64/hw/acme.default.so", ["Android", "acme.default"]) == "Android"
    assert f("/vendor/lib64/libacme_codec_avcdec.so", ["Android", "libavc_v1.1.1", "libacme_codec_avcdec"]) == "Android"
    assert f("/system/bin/mkfs.acmefs", ["Android", "acmefs-utils_v1.5", "lz4_v1.9.4"]) == "acmefs-utils_v1.5"
    assert f("/system/lib64/libacme.so", ["libcxx", "libacme"]) == "libacme"
    assert not p("external_acmecrypt_license") and not p("acmedev/calc") and not p("libpng") and not p("Androidx")


def test_android_notice_versioned_module(tmp_path):
    xml = ('<licenses><file-name contentId="1" lib="curl_v_curl-8_0_1">/system/bin/curl</file-name>'
           '<file-content contentId="1"><![CDATA[Permission is hereby granted, free of charge]]></file-content>'
           '</licenses>')
    tree = scan_dir(tmp_path, {"system/etc/NOTICE.xml.gz": gzip.compress(xml.encode()), "system/bin/curl": b"x"})
    c = next(x for x in run(android_meta, tree) if x.group_key == "android-module:curl")
    assert (c.name, c.version) == ("curl", "8.0.1")
    assert c.properties["firmbom:android_module"] == "curl_v_curl-8_0_1"


def test_android_notice_legacy_formats_parse_but_add_no_components(tmp_path):
    xml = ('<licenses><file-name content-id="1">/system/lib64/libfoo.so</file-name>'
           '<file-content content-id="1"><![CDATA[Apache License\nVersion 2.0]]></file-content></licenses>')
    html = ("<html><h2>libbar.so</h2><p>Redistribution and use. Neither the name of the author "
            "may be used. BSD</p><h2>libbaz.so</h2><p>OpenSSL License</p></html>")
    assert android_meta.notice_entries(xml)[0][0] == "/system/lib64/libfoo.so"
    assert [p for p, _ in android_meta.notice_entries(html)] == ["libbar.so", "libbaz.so"]
    assert android_meta.license_ids(android_meta.notice_entries(html)[0][1]) == ["BSD-3-Clause"]
    tree = scan_dir(tmp_path, {"system/etc/NOTICE.xml.gz": gzip.compress(xml.encode()),
                               "product/etc/NOTICE.xml.gz": html.encode(), "system/lib64/libfoo.so": b"x"})
    assert not [x for x in run(android_meta, tree) if x.group_key and x.group_key.startswith("android-module:")]


# --- hostile input -----------------------------------------------------------------------

def test_hostile_inputs_never_raise(tmp_path):
    good_bdb = make_bdb([(struct.pack("<I", 1), rpm_blob("p", "1", "1"))])
    files = {
        "usr/lib/opkg/status": b"\xff\x00\x01 garbage\n:::\n\n Package:\n",
        "usr/lib/opkg/info/x.list": b"\x00\x00\n\xff\n",
        "var/lib/dpkg/status": b"Package: trunc\nStatus: install ok inst",
        "var/lib/dpkg/status.d/bad": b"\x00\xff" * 100,
        "lib/apk/db/installed": b"P:\nR:\nF:\n\n\x00\x01",
        "var/lib/rpm/rpmdb.sqlite": b"SQLite format 3\x00" + b"\x00" * 50,
        "var/lib/rpm/Packages": good_bdb[:5000],       # truncated
        "var/lib/rpm/Packages.db": b"RpmP" + b"BlbS" + b"\xff" * 40,
        "usr/share/java/bad.jar": b"PK\x03\x04garbage",
        "app/node_modules/x/package.json": b"{not json",
        "usr/lib/python3/x.dist-info/METADATA": b"\xff\xfe\x00",
        "usr/lib/python3/x.dist-info/RECORD": b"a,b\n\n,,,\n",
        "etc/os-release": b"\xff\xfe=\n=\n",
        "etc/openwrt_release": b"DISTRIB_ID=\n",
        "system/build.prop": b"ro.build.version.release=\n\x00\x00",
        "system/etc/NOTICE.xml.gz": b"\x1f\x8b\x08garbage",
        "apex/a/apex_manifest.pb": b"\x0a\xff\xff\xff",
        "apex/b/apex_manifest.json": b"[1,2]",
        "app/Bad.apk": b"PK\x03\x04" + b"\x00" * 200,
    }
    tree = scan_dir(tmp_path, files)
    for mod in ALL_MODULES:
        out = run(mod, tree)
        assert all(hasattr(c, "name") for c in out)


def test_bad_axml_and_bdb_direct():
    import pytest

    with pytest.raises(ValueError):
        android_meta.parse_axml(b"nope")
    # truncated AXML: the parser stops at the broken chunk instead of raising
    data = manifest_axml("p", "1", 1, "l")
    assert isinstance(android_meta.parse_axml(data[: len(data) // 2]), list)
    assert pkg_rpm.bdb_hash_pairs(b"\x00" * 1000) == []
    assert pkg_rpm.bdb_hash_pairs(make_bdb([(b"k", b"v")])[:100]) == []
    assert pkg_rpm.ndb_header_payloads(b"xxxx") == []


def test_bdb_pairs_roundtrip_little_and_big_endian():
    pairs_in = [(b"\x01\x00\x00\x00", b"hello"), (b"\x02\x00\x00\x00", b"w" * 5000)]
    for be in (False, True):
        pairs = pkg_rpm.bdb_hash_pairs(make_bdb(pairs_in, big_endian=be))
        assert (b"\x01\x00\x00\x00", b"hello") in pairs, be
        assert any(v == b"w" * 5000 for _, v in pairs), be


def test_bdb_big_endian_rpm_packages(tmp_path):
    data = make_bdb([(struct.pack(">I", 1), rpm_blob("befoo", "3.0", "1"))], big_endian=True)
    tree = scan_dir(tmp_path, {"var/lib/rpm/Packages": data})
    assert [c.name for c in run(pkg_rpm, tree)] == ["befoo"]


def test_apk_parse_installed_records():
    recs = pkg_apk.parse_installed(APK_INSTALLED)
    assert [r["P"] for r, _ in recs] == ["musl", "busybox"]
    assert recs[0][1] == ["/lib/ld-musl-x86_64.so.1"]


def test_classify_origin_rules():
    from firmbom.analyze.detectors._util import classify_origin

    assert classify_origin(["Proprietary"]) == "proprietary"
    assert classify_origin(["All rights reserved"]) == "proprietary"
    assert classify_origin(["GPL-2.0+"]) == "open-source"
    assert classify_origin(["BSD-3-Clause"]) == "open-source"
    assert classify_origin(["Public Domain"]) == "open-source"
    assert classify_origin(["MyCustomLicense"]) == "unknown"
    assert classify_origin([]) == "unknown"


# --- helper used above -----------------------------------------------------------------

def _make_tar(path: Path, files: dict[str, str | bytes]) -> None:
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            raw = data.encode() if isinstance(data, str) else data
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            tf.addfile(info, io.BytesIO(raw))


def test_os_qnx_series_from_libc_soname(tmp_path):
    tree = scan_dir(tmp_path, {"etc/system/config/x.conf": "no version here\n", "proc/boot/libc.so.5": "elf"})
    q = [x for x in run(os_release, tree) if x.name == "qnx-neutrino"]
    assert len(q) == 1 and q[0].version == "7.1"
    assert q[0].properties["firmbom:version_basis"].startswith("C library soname libc.so.5")
    tree2 = scan_dir(tmp_path / "stated", {"etc/system/config/h": "QNX Neutrino 7.1.0\n", "proc/boot/libc.so.5": "elf"})
    q2 = [x for x in run(os_release, tree2) if x.name == "qnx-neutrino"]
    assert q2[0].version == "7.1.0" and "firmbom:version_basis" not in q2[0].properties

def test_distribution_supplies_packages_without_a_maintainer(tmp_path):
    from firmbom.scan import scan
    from test_build_paths import _tar
    status = (b"Package: quiet\nVersion: 1.0-1\nStatus: install ok installed\n\n"
              b"Package: loud\nVersion: 2.0-1\nMaintainer: Jane Roe <jane@example.org>\nStatus: install ok installed\n\n")
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/openwrt_release": b"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.5'\n",
               "/etc/os-release": b"NAME=\"OpenWrt\"\nID=\"openwrt\"\nVERSION_ID=\"23.05.5\"\n",
               "/usr/lib/opkg/status": status})
    r = scan(img, tmp_path / "w", isolate=False)
    by = {c.name: c for c in r.components}
    assert by["quiet"].supplier == "OpenWrt" and by["quiet"].properties["firmbom:supplier_basis"] == "distribution"
    assert by["loud"].supplier.startswith("Jane Roe") and "firmbom:supplier_basis" not in by["loud"].properties
