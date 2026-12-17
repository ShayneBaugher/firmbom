"""Hostile-input harness for the detectors and for what runs after them (composition and the output writers).

    python bench/fuzz_detectors.py --out DIR [--corpus DIR] [--rounds N] [--seed S] [--timeout SEC]

The trees fuzzed are a built-in one (every path the detectors look for, unpacked by the real extractor) and, with
--corpus, the trees the test suite builds, captured with

    FIRMBOM_FUZZ_CAPTURE=DIR PYTHONPATH="src;bench" python -m pytest -p fuzz_detectors tests/test_pkgdb.py ...

A trial rewrites the content of the files (and the string values of node metadata) and runs every detector, then
composition and every writer. Trials: "clean", "rand:<n>" (truncation, flips, invalid UTF-8, NULs, wrong JSON types,
huge numbers, deep nesting, repeats) and "adv:<token>" (one token repeated to tens of kilobytes, which is what
exposes backtracking and quadratic loops). Trials are reproducible from --seed, tree name and trial name.

Reported: exceptions a detector let out, exceptions it swallowed and logged, detector runs over --slow seconds (with
a profile), runs over --timeout seconds (the process is killed and restarted), malformed candidates, and documents
that do not validate.
"""

from __future__ import annotations

import argparse
import cProfile
import dataclasses
import faulthandler
import gzip
import hashlib
import io
import json
import logging
import os
import pstats
import random
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from firmbom.analyze.detectors import detectors  # noqa: E402
from firmbom.analyze.detectors._util import well_formed  # noqa: E402
from firmbom.analyze.facts import FactCache  # noqa: E402
from firmbom.analyze.view import ScanView  # noqa: E402
from firmbom.extract.engine import Extractor, Tree  # noqa: E402
from firmbom.model import Candidate, Node  # noqa: E402

MAX_BLOB = 1 << 20  # a captured file larger than this is cut
ADV_BYTES = 60_000  # size of an adversarial payload: quadratic work over it takes seconds, linear work nothing

# ---------------------------------------------------------------- built-in seed tree


def elf(extra: bytes = b"", sections: dict[str, bytes] | None = None, machine: int = 62, etype: int = 3) -> bytes:
    """A 64-bit little-endian ELF with the given sections and ``extra`` in .rodata."""
    secs = dict(sections or {})
    secs.setdefault(".rodata", extra or b"\x00")
    names = b"\0"
    offs = []
    body = b""
    for name, data in secs.items():
        offs.append((len(names), 64 + len(body), len(data)))
        names += name.encode() + b"\0"
        body += data
    str_name = len(names)
    names += b".shstrtab\0"
    str_off = 64 + len(body)
    body += names
    shoff = 64 + len(body)
    sh = bytes(64)
    for nm, off, size in offs:
        sh += struct.pack("<IIQQQQIIQQ", nm, 1, 2, off, off, size, 0, 0, 1, 0)
    sh += struct.pack("<IIQQQQIIQQ", str_name, 3, 0, 0, str_off, len(names), 0, 0, 1, 0)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    head = ident + struct.pack("<HHIQQQIHHHHHH", etype, machine, 1, 0, 0, shoff, 0, 64, 56, 0, 64, len(secs) + 2,
                               len(secs) + 1)
    return head + body + sh


def _zip(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, data in files.items():
            z.writestr(zipfile.ZipInfo(name), data)
    return out.getvalue()


def _tgz(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return gzip.compress(out.getvalue(), mtime=0)


def _ar(files: dict[str, bytes]) -> bytes:
    out = b"!<arch>\n"
    for name, data in files.items():
        out += f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode() + data
        out += b"\n" * (len(data) % 2)
    return out


def _json(doc) -> bytes:
    return json.dumps(doc, indent=1).encode()


_SBOM_CDX = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"name": "acme", "version": "1"}},
             "components": [{"type": "library", "name": "zlib", "version": "1.2.13", "purl": "pkg:generic/zlib@1.2.13",
                             "licenses": [{"license": {"id": "Zlib"}}], "supplier": {"name": "Acme"},
                             "components": [{"name": "minizip", "version": "1.1"}]}]}
_SBOM_SPDX = {"spdxVersion": "SPDX-2.3", "name": "acme", "packages": [
    {"name": "openssl", "SPDXID": "SPDXRef-a", "versionInfo": "3.0.8", "licenseDeclared": "Apache-2.0",
     "supplier": "Organization: OpenSSL", "externalRefs": [{"referenceType": "purl",
                                                            "referenceLocator": "pkg:generic/openssl@3.0.8"}]}]}
_PKG_XML = (b'<?xml version="1.0"?>\n<package format="3">\n <name>acme_nav</name>\n <version>1.2.3</version>\n'
            b' <license>Apache-2.0</license>\n <maintainer email="a@example.org">Acme</maintainer>\n'
            b' <depend>rclcpp</depend>\n <url type="repository">https://example.org/acme</url>\n</package>\n')
_PLIST = (b'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>'
          b'<key>CFBundleIdentifier</key><string>org.example.acme</string><key>CFBundleName</key><string>Acme</string>'
          b'<key>CFBundleShortVersionString</key><string>2.3.4</string><key>CFBundleVersion</key><string>5</string>'
          b'<key>CFBundleExecutable</key><string>Acme</string><key>MinimumOSVersion</key><string>15.0</string>'
          b'</dict></plist>\n')


def seed_files() -> dict[str, bytes]:
    """Real-shaped content for the paths and names the detectors look for."""
    deb_control = (b"Package: acme-agent\nVersion: 1.4-2\nArchitecture: amd64\nMaintainer: Acme <a@example.org>\n"
                   b"Depends: libc6 (>= 2.31), libssl3 | libssl1.1\nLicense: MIT\nDescription: agent\n long text\n")
    lock = {"name": "acme", "lockfileVersion": 3, "packages": {
        "": {"name": "acme", "version": "1.0.0"},
        "node_modules/left-pad": {"version": "1.3.0", "license": "MIT", "resolved": "https://r.example/a.tgz"}},
        "dependencies": {"ws": {"version": "8.0.0", "dependencies": {"a": {"version": "1.0.0"}}}}}
    s: dict[str, bytes] = {
        # OS identity
        "etc/os-release": b'NAME="Acme Linux"\nVERSION_ID="1.0"\nID=acme\nPRETTY_NAME="Acme 1.0"\n',
        "etc/openwrt_release": b"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.3'\nDISTRIB_REVISION='r23809'\n"
                               b"DISTRIB_TARGET='ath79/generic'\nDISTRIB_ARCH='mips_24kc'\n",
        "etc/openwrt_version": b"r23809-234f1a2efa\n",
        "etc/lsb-release": b"DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\n",
        "etc/debian_version": b"12.4\n",
        "etc/alpine-release": b"3.19.1\n",
        "etc/redhat-release": b"Red Hat Enterprise Linux release 9.3 (Plow)\n",
        "etc/buildinfo": b"Build Configuration: acme\n -----------------------\nDISTRO = poky\nDISTRO_VERSION = 4.0\n"
                         b"MACHINE = acme\nMetadata Revision\n -----\nmeta                 = kirkstone:abc\n"
                         b"meta-acme-layer = main:def\n",
        "etc/issue": b"Welcome to Acme OS 2.1 \\n \\l\n",
        "etc/system/config/useful.txt": b"QNX\n",
        "system/build.prop": b"ro.build.version.release=13\nro.build.version.security_patch=2023-05-05\n"
                             b"ro.product.manufacturer=Acme\nro.build.id=TQ1A\nro.build.fingerprint=a/b/c:13\n",
        "proc/boot/build/info": b"QNX 7.1.0\n",
        # package databases
        "usr/lib/opkg/status": b"Package: foo\nVersion: 1.2.3-1\nDepends: libc, zlib (>= 1.2)\nProvides: foo-any\n"
                               b"Status: install user installed\nArchitecture: mips_24kc\nConffiles:\n"
                               b" /etc/config/foo 0123\nInstalled-Time: 1700000000\n\n",
        "usr/lib/opkg/info/foo.list": b"/usr/bin/foo\n/etc/config/foo\n",
        "usr/lib/opkg/info/foo.control": b"Package: foo\nVersion: 1.2.3-1\nLicense: GPL-2.0\nSource: package/foo\n"
                                         b"Maintainer: Acme <a@example.org>\n",
        "var/lib/dpkg/status": b"Package: bar\nStatus: install ok installed\nVersion: 2.0-1\nArchitecture: amd64\n"
                               b"Source: barsrc (2.0-0)\nDepends: libc6 (>= 2.36)\nConffiles:\n /etc/bar 0123\n\n",
        "var/lib/dpkg/info/bar.list": b"/usr/bin/bar\n/usr/share/doc/bar/copyright\n",
        "var/lib/dpkg/info/bar.md5sums": b"d41d8cd98f00b204e9800998ecf8427e  usr/bin/bar\n",
        "usr/share/doc/bar/copyright": b"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"
                                       b"Files: *\nLicense: MIT\nCopyright: 2020 Acme\n\nLicense: MIT\n Text\n",
        "usr/share/doc/bar/changelog.Debian.gz": gzip.compress(b"barsrc (2.0-1) bookworm; urgency=low\n\n  * x\n\n"
                                                               b" -- A <a@x.org>  Mon, 01 Jan 2024 00:00:00 +0000\n",
                                                               mtime=0),
        "lib/apk/db/installed": b"P:musl\nV:1.2.4-r2\nA:x86_64\nL:MIT\no:musl\nD:so:libc.musl\np:so:libc=1\n"
                                b"m:A <a@example.org>\nF:lib\nR:ld-musl.so\nZ:Q1qqqqqqqqqqqqqqqqqqqqqqqqqqq=\n\n",
        "var/lib/pacman/local/zlib-1.3-1/desc": b"%NAME%\nzlib\n\n%VERSION%\n1:1.3-1\n\n%ARCH%\nx86_64\n\n%LICENSE%\n"
                                                b"Zlib\n\n%DEPENDS%\nglibc\n\n",
        "var/lib/pacman/local/zlib-1.3-1/files": b"%FILES%\nusr/\nusr/lib/libz.so.1.3\n\n",
        "var/lib/pacman/local/ALPM_DB_VERSION": b"9\n",
        "var/db/pkg/dev-libs/openssl-3.0.12-r1/CONTENTS": b"obj /usr/lib64/libssl.so.3 0123 1700000000\n"
                                                          b"sym /usr/lib64/libssl.so -> libssl.so.3 1700000000\n",
        "var/db/pkg/dev-libs/openssl-3.0.12-r1/PF": b"openssl-3.0.12-r1\n",
        "var/db/pkg/dev-libs/openssl-3.0.12-r1/LICENSE": b"Apache-2.0\n",
        "var/db/pkg/dev-libs/openssl-3.0.12-r1/SLOT": b"0/3\n",
        "etc/config/qpkg.conf": b"[Acme]\nName = Acme\nDisplay_Name = Acme App\nVersion = 1.2.3\nAuthor = Acme\n"
                                b"Install_Path = /share/Acme\nEnable = TRUE\n",
        "var/packages/Acme/INFO": b'package="Acme"\nversion="1.2-3"\nmaintainer="Acme"\narch="x86_64"\n'
                                  b'install_dep_packages="Node.js_v18>=18.0"\ndisplayname="Acme"\n',
        "usr/local/lib/python3.11/dist-packages/requests-2.31.0.dist-info/METADATA":
            b"Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\nLicense: Apache 2.0\nAuthor-email: A <a@x.org>\n"
            b"Requires-Dist: idna (<4,>=2.5)\nRequires-Dist: PySocks ; extra == 'socks'\nClassifier: License :: OSI "
            b"Approved :: Apache Software License\nHome-page: https://example.org\n\nbody\n",
        "usr/local/lib/python3.11/dist-packages/requests-2.31.0.dist-info/RECORD":
            b"requests/__init__.py,sha256=abc,10\nrequests-2.31.0.dist-info/METADATA,,\n",
        "usr/lib/python3/dist-packages/old-1.0.egg-info/PKG-INFO": b"Name: old\nVersion: 1.0\nLicense: BSD\n",
        "usr/lib/python3/dist-packages/old-1.0.egg-info/installed-files.txt": b"../old/__init__.py\n",
        "usr/lib/python3.11/site-packages/six.py": b'__version__ = "1.16.0"\n__author__ = "B"\n',
        "usr/lib/python3.11/site-packages/nometa/__init__.py": b'__version__ = "0.4"\nVERSION = (0, 4)\n',
        "usr/lib/node_modules/express/package.json": _json({
            "name": "express", "version": "4.18.2", "license": "MIT", "author": {"name": "TJ", "email": "t@x.org"},
            "dependencies": {"accepts": "~1.3.8"}, "repository": {"url": "git+https://x/e.git"}, "licenses": []}),
        "app/package.json": _json({"name": "@acme/ui", "version": "0.3.0", "license": {"type": "MIT"}}),
        "app/package-lock.json": _json(lock),
        "app/yarn.lock": b'# yarn lockfile v1\n\n"left-pad@^1.3.0", left-pad@~1.3:\n  version "1.3.0"\n'
                         b'  resolved "https://r.example/left-pad-1.3.0.tgz#abc"\n\n"@a/b@npm:^1":\n  version: 1.0.0\n',
        "app/pnpm-lock.yaml": b"lockfileVersion: '6.0'\npackages:\n  /left-pad@1.3.0:\n    resolution: {integrity: x}\n"
                              b"  /@a/b@1.0.0(c@2):\n    dev: false\n",
        "app/composer.lock": _json({"packages": [{"name": "acme/x", "version": "v1.0.0", "license": ["MIT"],
                                                  "require": {"php": ">=8"}}], "packages-dev": []}),
        "app/Cargo.lock": b'[[package]]\nname = "serde"\nversion = "1.0.190"\n'
                          b'source = "registry+https://github.com/rust-lang/crates.io-index"\ndependencies = [\n "x",\n]\n',
        "app/poetry.lock": b'[[package]]\nname = "idna"\nversion = "3.4"\noptional = false\n',
        "app/uv.lock": b'[[package]]\nname = "idna"\nversion = "3.4"\nsource = { registry = "https://p" }\n',
        "app/Pipfile.lock": _json({"default": {"idna": {"version": "==3.4", "hashes": ["sha256:0"]}}, "develop": {}}),
        "app/Gemfile.lock": b"GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.0.6)\n    rack (3.0.8)\n"
                            b"      webrick (>= 1)\n\nPLATFORMS\n  ruby\n",
        "app/go.sum": b"golang.org/x/net v0.17.0 h1:abc=\ngolang.org/x/net v0.17.0/go.mod h1:def=\n",
        "app/Package.resolved": _json({"pins": [{"identity": "x", "location": "https://github.com/a/x.git",
                                                 "state": {"version": "1.0.0"}}], "version": 2}),
        "app/Podfile.lock": b"PODS:\n  - Alamofire (5.8.0)\n  - A/B (1.0):\n    - Alamofire\n\nDEPENDENCIES:\n  - A\n",
        "app/pubspec.lock": b'packages:\n  http:\n    dependency: "direct main"\n    source: hosted\n    version: "1.1.0"\n',
        "app/mix.lock": b'%{\n  "plug": {:hex, :plug, "1.15.0", "abc", [:mix], [], "hexpm", "def"},\n}\n',
        "app/packages.lock.json": _json({"version": 1, "dependencies": {"net8.0": {"Newtonsoft.Json": {
            "type": "Direct", "resolved": "13.0.3"}}}}),
        "app/acme.deps.json": _json({"runtimeTarget": {"name": ".NETCoreApp,Version=v8.0"}, "targets": {
            ".NETCoreApp,Version=v8.0": {"Newtonsoft.Json/13.0.3": {"runtime": {"lib/a.dll": {}}}}},
            "libraries": {"Newtonsoft.Json/13.0.3": {"type": "package", "path": "newtonsoft.json/13.0.3"}}}),
        "app/conanfile.txt": b"[requires]\nzlib/1.3\nopenssl/3.1.0@user/stable\n",
        "app/conan.lock": _json({"version": "0.5", "requires": ["zlib/1.3#abc%1.0"]}),
        "app/requirements.txt": b"requests==2.31.0 ; python_version > '3'\nidna>=3\n",
        "app/packages.config": b'<?xml version="1.0"?><packages><package id="NLog" version="5.2.0" /></packages>',
        "app/acme.nuspec": b"<package><metadata><id>Acme</id><version>1.0.0</version><authors>A</authors>"
                           b"<license type=\"expression\">MIT</license></metadata></package>",
        "app/acme.csproj": b'<Project><ItemGroup><PackageReference Include="NLog" Version="5.2.0"/></ItemGroup></Project>',
        "usr/lib/ruby/gems/3.0.0/specifications/rake-13.0.6.gemspec":
            b'Gem::Specification.new do |s|\n  s.name = "rake".freeze\n  s.version = "13.0.6"\n'
            b'  s.licenses = ["MIT".freeze]\n  s.authors = ["J".freeze]\n  s.homepage = "https://x".freeze\nend\n',
        "usr/lib/luarocks/rocks-5.1/lpeg/1.0.2-1/lpeg-1.0.2-1.rockspec":
            b'package = "lpeg"\nversion = "1.0.2-1"\ndescription = { license = "MIT", homepage = "https://x" }\n',
        "usr/lib/pkgconfig/zlib.pc": b"prefix=/usr\nlibdir=${prefix}/lib\nName: zlib\nDescription: z\nVersion: 1.3\n"
                                     b"Requires: foo >= 1\nLibs: -L${libdir} -lz\nURL: https://zlib.net\n",
        "usr/share/swidtag/acme.swidtag": b'<SoftwareIdentity name="Acme" version="2.1" tagId="x"><Entity name="Acme" '
                                          b'role="softwareCreator"/></SoftwareIdentity>',
        "opt/conda/conda-meta/numpy-1.26.0-py311.json": _json({"name": "numpy", "version": "1.26.0",
                                                               "license": "BSD-3-Clause", "files": ["lib/a.py"]}),
        "usr/share/maven-repo/org/acme/x/1.0/x-1.0.pom":
            b"<project><groupId>org.acme</groupId><artifactId>x</artifactId><version>1.0</version></project>",
        "usr/lib/R/library/acme/DESCRIPTION": b"Package: acme\nVersion: 0.1\nLicense: GPL-3\n",
        # stores
        "nix/store/0123456789abcdfghijklmnpqrsvwxyz-openssl-3.0.12/lib/x": b"x",
        "gnu/store/0123456789abcdfghijklmnpqrsvwxyz-zlib-1.3/lib/x": b"x",
        "root/.conan/data/zlib/1.3/_/_/package/abc/conaninfo.txt": b"[settings]\n os=Linux\n",
        "root/.conan/data/zlib/1.3/_/_/export/conanfile.py": b'class Z:\n  name = "zlib"\n  version = "1.3"\n'
                                                             b'  license = "Zlib"\n',
        "opt/vcpkg/installed/vcpkg/status": b"Package: zlib\nVersion: 1.3\nArchitecture: x64-linux\n"
                                            b"Status: install ok installed\n\n",
        "opt/vcpkg/installed/vcpkg/info/zlib_1.3_x64-linux.list": b"x64-linux/lib/libz.a\n",
        # applications
        "var/lib/flatpak/app/org.example.App/x86_64/stable/active/metadata":
            b"[Application]\nname=org.example.App\nruntime=org.example.Platform/x86_64/1\n",
        "var/lib/flatpak/app/org.example.App/x86_64/stable/active/files/share/metainfo/org.example.App.metainfo.xml":
            b'<component type="desktop"><id>org.example.App</id><name>App</name><project_license>MIT</project_license>'
            b'<releases><release version="1.2" timestamp="1700000000"/></releases></component>',
        "usr/share/metainfo/org.example.Tool.appdata.xml":
            b'<component><id>org.example.Tool</id><releases type="external" url="x"/></component>',
        "usr/share/metainfo/releases/org.example.Tool.releases.xml":
            b'<releases><release version="3.0" date="2024-01-02"/></releases>',
        "ostree/deploy/acme/deploy/" + "a" * 64 + ".0.origin": b"[origin]\nrefspec=acme:acme/x86_64/stable\n",
        "meta/snap.yaml": b"name: acme\nversion: '1.0'\nbase: core22\nsummary: x\nlicense: MIT\n",
        "var/lib/snapd/snap/x/meta/snap.yaml": b"name: x\nversion: 2\n",
        "snap/manifest.yaml": b"name: acme\nparts:\n  a:\n    stage-packages:\n    - libssl3=3.0.2-0ubuntu1\n"
                              b"primed-stage-packages:\n- zlib1g=1.0\n",
        "var/lib/docker/manifest.json": _json([{"Config": "c.json", "RepoTags": ["acme:1"], "Layers": ["l.tar"]}]),
        "var/lib/docker/c.json": _json({"config": {"Labels": {"org.opencontainers.image.version": "1.0"}}}),
        "img/oci-layout": b'{"imageLayoutVersion": "1.0.0"}',
        "img/index.json": _json({"schemaVersion": 2, "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:" + "1" * 64, "size": 2,
            "annotations": {"org.opencontainers.image.ref.name": "acme:1.2"}}]}),
        "img/blobs/sha256/" + "1" * 64: _json({"schemaVersion": 2, "config": {"digest": "sha256:" + "2" * 64},
                                               "layers": []}),
        "img/blobs/sha256/" + "2" * 64: _json({"config": {"Labels": {"org.opencontainers.image.title": "acme",
                                                                     "org.opencontainers.image.version": "1.2"}}}),
        "usr/lib/erlang/lib/stdlib-4.3/ebin/stdlib.app": b'{application,stdlib,[{description,"ERTS"},{vsn,"4.3"},'
                                                         b'{applications,[kernel]}]}.\n',
        "usr/lib/erlang/erts-13.1/bin/erl_call": elf(b"erts"),
        "usr/lib/erlang/releases/25/OTP_VERSION": b"25.3\n",
        "usr/lib/x86_64-linux-gnu/perl5/5.36/auto/Acme/Core/.packlist": b"/usr/share/perl5/Acme/Core.pm\n",
        "usr/share/perl5/Acme/Core.pm": b"package Acme::Core;\nour $VERSION = '1.20';\n1;\n",
        "usr/lib/perl5/.meta/Acme-Core-1.20/install.json": _json({"name": "Acme::Core", "version": "1.20",
                                                                  "dist": "Acme-Core-1.20", "provides": {}}),
        "usr/lib/perl5/.meta/Acme-Core-1.20/MYMETA.json": _json({"name": "Acme-Core", "version": "1.20",
                                                                 "license": ["perl_5"]}),
        "usr/share/acme_nav/package.xml": _PKG_XML,
        "opt/ros/humble/share/acme_nav/package.xml": _PKG_XML,
        "opt/ros/humble/share/ament_index/resource_index/packages/acme_nav": b"",
        "usr/share/sbom/acme.cdx.json": _json(_SBOM_CDX),
        "usr/share/sbom/acme.spdx.json": _json(_SBOM_SPDX),
        "usr/share/sbom/acme.spdx": b"SPDXVersion: SPDX-2.3\nPackageName: zlib\nSPDXID: SPDXRef-z\nPackageVersion: 1.3\n"
                                    b"PackageLicenseDeclared: Zlib\nExternalRef: PACKAGE-MANAGER purl pkg:generic/zlib@1\n",
        "usr/share/sbom/acme.cdx.xml": b'<bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components><component '
                                       b'type="library"><name>x</name><version>1</version></component></components></bom>',
        "usr/share/licenses/license.manifest": b"PACKAGE NAME: busybox\nPACKAGE VERSION: 1.36.1\nRECIPE NAME: busybox\n"
                                               b"LICENSE: GPL-2.0-only\n\n",
        "usr/share/buildroot/manifest.csv": b'"PACKAGE","VERSION","LICENSE","LICENSE FILES","SOURCE ARCHIVE","SOURCE SITE"\n'
                                            b'"busybox","1.36.1","GPL-2.0","LICENSE","b.tar","https://x"\n',
        "usr/share/common-licenses/NOTICE": b"============================================================\n"
                                            b"Notices for file(s):\n/system/lib/libz.so\n----\nzlib license\n",
        "system/etc/NOTICE.xml.gz": gzip.compress(b'<?xml version="1.0"?><licenses><file-name contentId="a">/system/lib/'
                                                  b'libz.so</file-name><file-content contentId="a"><![CDATA[zlib license]]>'
                                                  b"</file-content></licenses>", mtime=0),
        "system/etc/NOTICE.html.gz": gzip.compress(b'<html><body><h3>Notices for files:</h3><ul><li><a href="#id0">'
                                                   b"/system/lib/libz.so</a></li></ul><pre>zlib</pre></body></html>",
                                                   mtime=0),
        "system/apex/com.acme/apex_manifest.json": _json({"name": "com.android.acme", "version": 340000000}),
        "system/lib64/android.hardware.audio@7.0.so": elf(b"android.hardware.audio@7.0::IDevice\x00"),
        # services and configuration
        "etc/init.d/dnsmasq": b"#!/bin/sh /etc/rc.common\nSTART=19\nPROG=/usr/sbin/dnsmasq\nstart_service() {\n"
                              b"  procd_set_param command $PROG -C /var/etc/dnsmasq.conf\n}\n",
        "etc/rc.d/S50telnet": b"#!/bin/sh\nstart-stop-daemon -S -x /usr/sbin/telnetd -- -l /bin/sh\n",
        "etc/inetd.conf": b"ftp stream tcp nowait root /usr/sbin/ftpd ftpd -l\n",
        "etc/inittab": b"::sysinit:/etc/init.d/rcS\ntty1::respawn:/sbin/getty -L tty1 115200\n",
        "lib/systemd/system/sshd.service": b"[Unit]\nDescription=x\n[Service]\nExecStart=/usr/sbin/sshd -D\n"
                                           b"User=root\n[Install]\nWantedBy=multi-user.target\n",
        "lib/systemd/system/sshd.socket": b"[Socket]\nListenStream=22\nService=sshd.service\n",
        "etc/systemd/system/multi-user.target.wants/sshd.service": b"[Service]\nExecStart=/usr/sbin/sshd\n",
        "etc/ssh/sshd_config": b"Include /etc/ssh/sshd_config.d/*.conf\nPort 22\nPermitRootLogin yes\n"
                               b"Ciphers aes128-ctr,aes256-gcm@openssh.com\nMatch User x\n  X11Forwarding no\n",
        "etc/ssh/sshd_config.d/10.conf": b"PasswordAuthentication yes\n",
        "etc/dnsmasq.conf": b"port=53\ndhcp-range=192.168.1.10,192.168.1.100,12h\n",
        "etc/config/network": b"config interface 'lan'\n\toption proto 'static'\n\tlist dns '1.1.1.1'\n",
        "etc/config/dropbear": b"config dropbear\n\toption PasswordAuth 'on'\n\toption Port '22'\n",
        "etc/config/uhttpd": b"config uhttpd 'main'\n\tlist listen_http '0.0.0.0:80'\n\toption home '/www'\n",
        "etc/config/firewall": b"config zone\n\toption name 'wan'\n\toption input 'ACCEPT'\n",
        # update bundles and boot
        "version.inf": b"[info]\nversion=1.0.0\nproduct=Acme\n",
        "sw-description": b'software =\n{\n    version = "1.2.0";\n    description = "Acme";\n    acme = {\n'
                          b'      hardware-compatibility: [ "1.0" ];\n      images: ( { filename = "rootfs.ext4";\n'
                          b'        version = "2"; name = "rootfs"; device = "/dev/mmcblk0p2"; } );\n    };\n}\n',
        "manifest.raucm": b"[update]\ncompatible=acme\nversion=2024.1\n\n[image.rootfs]\nfilename=rootfs.ext4\n",
        "header-info": _json({"artifact_provides": {"artifact_name": "acme-2.0"}, "artifact_depends": {
            "device_type": ["acme"]}, "payloads": [{"type": "rootfs-image"}]}),
        "header/type-info": _json({"type": "rootfs-image", "artifact_provides": {"rootfs-image.version": "acme-2.0"}}),
        "meta.conf": b'meta-product="Acme"\nmeta-version="3.1"\nmeta-platform="x"\n',
        "boot/uboot.env": struct.pack("<I", 0) + b"bootcmd=run x\x00bootargs=console=ttyS0\x00ver=U-Boot 2022.04\x00"
                                                 b"\x00" * 200,
        "boot/config-5.15.0": b"#\n# Automatically generated file; DO NOT EDIT.\n# Linux/x86 5.15.0 Kernel "
                              b"Configuration\n#\nCONFIG_NET=y\n# CONFIG_BPF is not set\nCONFIG_LOCALVERSION=\"\"\n",
        "lib/modules/5.15.0/.config": b"# Linux/arm 5.15.0 Kernel Configuration\nCONFIG_ARM=y\n",
        "lib/modules/5.15.0/modules.builtin": b"kernel/fs/ext4/ext4.ko\n",
        "lib/modules/5.15.0/kernel/drivers/acme.ko": elf(sections={
            ".modinfo": b"vermagic=5.15.0 SMP mod_unload\x00license=GPL\x00version=1.0\x00name=acme\x00depends=\x00",
            "__ksymtab_strings": b"acme_probe\x00acme_remove\x00"}, etype=1),
        "lib/firmware/brcm/brcmfmac43455-sdio.bin": b"\x00" * 64 + b"43455c0-roml/sdio Version: 7.45.234 (abc) CRC: 1 "
                                                    b"Date: Thu 2021-04-15 03:06:00 PDT FWID 01-996384e2\x00",
        "lib/firmware/ath10k/QCA988X/hw2.0/firmware-5.bin": b"QCA-ATH10K\x00\x00\x00\x00\x00\x00\x00\x00\x0d\x00\x00"
                                                            b"\x0010.2.4.70.67\x00\x00\x00",
        "lib/firmware/iwlwifi-7265D-29.ucode": b"\x00\x00\x00\x00IWL\n" + b"29.198743027.0".ljust(64, b"\x00"),
        "lib/firmware/nvidia/x.bin": b"NVIDIA firmware version 535.54.03\x00",
        "lib/firmware/intel-ucode/06-9e-09": struct.pack("<IIIIIIIII", 1, 0xf4, 0x02052023, 0x906e9, 0, 1, 0x2a, 1984,
                                                         2048) + b"\x00" * 2012,
        "lib/firmware/amd-ucode/microcode_amd.bin": b"DMA\x00" + struct.pack("<II", 0, 16) + b"\x00" * 80,
        # linker map, diagnostic descriptions, web assets
        "build/acme.map": b"Archive member included to satisfy reference by file (symbol)\n\n"
                          b"/usr/lib/libc.a(memcpy.o)\n                              main.o (memcpy)\n\n"
                          b"Linker script and memory map\n\nLOAD /opt/zephyr/kernel/libkernel.a\n"
                          b".text 0x08000000 0x100 ./components/lwip/liblwip.a(tcp.o)\n",
        "build/acme.a2l": b'ASAP2_VERSION 1 71\n/begin PROJECT acme ""\n /begin MODULE ECU ""\n  /begin MOD_PAR ""\n'
                          b'   EPK "ACME_SW_1.2.3"\n   ADDR_EPK 0x80000\n  /end MOD_PAR\n  /begin MEASUREMENT x "" UBYTE\n'
                          b"  /end MEASUREMENT\n /end MODULE\n/end PROJECT\n",
        "build/acme.arxml": b'<?xml version="1.0"?><AUTOSAR xmlns="http://autosar.org/schema/r4.0"><AR-PACKAGES>'
                            b"<AR-PACKAGE><SHORT-NAME>Acme</SHORT-NAME><ELEMENTS><BSW-MODULE-DESCRIPTION><SHORT-NAME>Can"
                            b"</SHORT-NAME><MODULE-ID>80</MODULE-ID><SW-VERSION>1.2.3</SW-VERSION><VENDOR-ID>1</VENDOR-ID>"
                            b"</BSW-MODULE-DESCRIPTION></ELEMENTS></AR-PACKAGE></AR-PACKAGES></AUTOSAR>",
        "build/acme.odx-f": b'<ODX MODEL-VERSION="2.2.0"><FLASH ID="f"><SHORT-NAME>F</SHORT-NAME><SESSIONS><SESSION>'
                            b"<SHORT-NAME>s</SHORT-NAME><EXPECTED-IDENTS><EXPECTED-IDENT><SHORT-NAME>SW</SHORT-NAME>"
                            b"<IDENT-VALUES><IDENT-VALUE>1.2</IDENT-VALUE></IDENT-VALUES></EXPECTED-IDENT>"
                            b"</EXPECTED-IDENTS></SESSION></SESSIONS></FLASH></ODX>",
        "build/cmake/ZLIBConfigVersion.cmake": b'set(PACKAGE_VERSION "1.3")\n',
        "usr/lib/cmake/Acme/AcmeConfigVersion.cmake": b"set(PACKAGE_VERSION 2.1.0)\n",
        "www/index.html": b'<html><head><script src="jquery-3.6.0.min.js"></script></head><body>Acme</body></html>\n',
        "www/js/jquery.min.js": b"/*! jQuery v3.6.0 | (c) OpenJS Foundation | jquery.org/license */\n!function(){}\n",
        "www/js/bundle.js": b'/*! For license information please see bundle.js.LICENSE.txt */\n'
                            b'(self.webpackChunk=[]).push({"./node_modules/react/index.js":function(e){},'
                            b'"./node_modules/@a/b/i.js":function(){}});\n// node_modules/lodash-es/lodash.js\n',
        "www/js/bundle.js.LICENSE.txt": b"/*!\n * React v18.2.0\n * @license MIT\n */\n",
        "www/css/bootstrap.css": b"/*!\n * Bootstrap v5.3.0 (https://getbootstrap.com/)\n * Licensed under MIT\n */\n",
        "usr/lib/qt5/plugins/imageformats/libqjpeg.so": elf(b"QTMETADATA !qbjs\x01\x00\x00\x00" + b"\x00" * 32),
        "usr/lib/flutter/libapp.so": elf(b"package:http/http.dart\x00package:flutter/src/widgets.dart\x00"
                                         b"3.2.0 (stable) (Tue Nov 1) on \"android_arm64\"\x00"),
        "usr/lib/flutter/libflutter.so": elf(b"3.2.0 (stable) (Tue Nov 1) on \"linux_x64\"\x00Flutter\x00"),
        "app/index.android.bundle": struct.pack("<QI", 0x1F1903C103BC1FC6, 96) + b"\x00" * 128,
        "app/frozen.pyz_extracted/acme.pyc": b"\x6f\x0d\x0d\x0a" + b"\x00" * 12 + b"__version__\x005.0\x00",
        "usr/bin/foo": elf(b"foo version 1.2.3\x00usage: foo [-h]\x00BusyBox v1.36.1 (2024-01-01) multi-call binary.\x00"
                           b"/build/zlib-1.3/inflate.c\x00/home/a/.cargo/registry/src/index.crates.io-6f17d22bba15001f/"
                           b"serde-1.0.190/src/lib.rs\x00go1.21.5\x00path\tacme\ndep\tgolang.org/x/net\tv0.17.0\th1:x\n"
                           b"\x00OpenSSL 3.0.8 7 Feb 2023\x00libcurl/7.88.1\x00VxWorks (for acme) version 6.9\x00"
                           b"/root/go/pkg/mod/github.com/pkg/errors@v0.9.1/errors.go\x00Upack! UPX 4.0\x00",
                           sections={".comment": b"GCC: (Acme 12.2.0-14) 12.2.0\x00"}),
        "usr/bin/bar": elf(b"bar 2.0\x00mbed TLS 2.28.1\x00lwIP/2.1.3\x00FreeRTOS Kernel V10.4.3\x00"),
        "usr/lib/libz.so.1.3": elf(b"deflate 1.3 Copyright 1995-2023 Jean-loup Gailly and Mark Adler\x00"),
        "usr/lib/libssl.so.3": elf(b"OpenSSL 3.0.8 7 Feb 2023\x00OPENSSL_3.0.0\x00"),
        "usr/lib/php/20220829/curl.so": elf(b"zend_extension\x00API20220829,NTS\x008.2.7\x00"),
        "keys/server.pem": b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIKurq6urq6urq6urq6urq6urq6urq6urq6urq6urq6ur\n"
                           b"-----END PRIVATE KEY-----\n",
        "keys/pub.asc": b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQENBF0AAAABCADAAAA=\n=abcd\n"
                        b"-----END PGP PUBLIC KEY BLOCK-----\n",
        "keys/id_rsa.pub": b"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7 a@b\n",
        "etc/shadow": b"root:$1$abc$def:19000:0:99999:7:::\n",
        # containers the extractor unpacks
        "app/acme.apk": _zip({
            "AndroidManifest.xml": _axml(), "classes.dex": _dex(), "META-INF/CERT.RSA": b"0\x82\x01\x00",
            "res/raw/aboutlibraries.json": _json({"libraries": [{"uniqueId": "a:b", "name": "B",
                                                                 "artifactVersion": "1.0", "licenses": ["x"]}]}),
            "META-INF/androidx.core_core.version": b"1.9.0\n",
            "META-INF/maven/org.acme/x/pom.properties": b"groupId=org.acme\nartifactId=x\nversion=1.0\n"}),
        "app/acme.jar": _zip({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\nBundle-Name: Acme\nBundle-Version: 1.0\n"
                                                     b"Implementation-Title: x\nImplementation-Version: 2.0\n",
                              "META-INF/maven/org.acme/y/pom.properties": b"groupId=org.acme\nartifactId=y\n"
                                                                          b"version=1.1\n",
                              "org/apache/commons/io/IOUtils.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x34"}),
        "app/acme.aab": _zip({"base/manifest/AndroidManifest.xml": b"\x0a\x20\x12\x1e\x1a\x08manifest",
                              "BundleConfig.pb": b"\x0a\x04\x0a\x021."}),
        "app/acme.xapk": _zip({"manifest.json": _json({"package_name": "org.acme", "version_name": "1.0",
                                                       "name": "Acme", "permissions": ["a"]}),
                               "base.apk": _zip({"AndroidManifest.xml": _axml()})}),
        "app/acme.ipa": _zip({"Payload/Acme.app/Info.plist": _PLIST, "Payload/Acme.app/Acme": b"\xcf\xfa\xed\xfe" + bytes(60),
                              "Payload/Acme.app/Frameworks/X.framework/Info.plist": _PLIST,
                              "Payload/Acme.app/embedded.mobileprovision": b"0\x80<?xml?>" + _PLIST}),
        "pool/acme.deb": _ar({"debian-binary": b"2.0\n", "control.tar.gz": _tgz({"./control": deb_control}),
                              "data.tar.gz": _tgz({"./usr/bin/acme": b"#!/bin/sh\n"})}),
        "pool/acme.ipk": _tgz({"./debian-binary": b"2.0\n", "./control.tar.gz": _tgz({"./control": deb_control}),
                               "./data.tar.gz": _tgz({"./usr/bin/x": b"#!/bin/sh\n"})}),
        "pool/acme.spk": _zip({"INFO": b'package="acme"\nversion="1.0-1"\nmaintainer="A"\n'}),
    }
    return s


def _axml() -> bytes:
    """A minimal binary AndroidManifest: <manifest package versionName><uses-sdk/></manifest>."""
    strings = ["manifest", "package", "org.acme.app", "versionName", "1.2.3", "uses-sdk", "uses-permission", "name",
               "android.permission.INTERNET"]
    data = b""
    offs = []
    for s in strings:
        offs.append(len(data))
        data += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\0\0"
    data += b"\0" * (-len(data) % 4)
    n = len(strings)
    pool = struct.pack("<HHIIIIII", 1, 28, 28 + 4 * n + len(data), n, 0, 0, 28 + 4 * n, 0) + \
        struct.pack(f"<{n}I", *offs) + data

    def start(name: int, attrs: list[tuple[int, int]]) -> bytes:
        body = struct.pack("<iiHHHHHH", -1, name, 20, 20, len(attrs), 0, 0, 0)
        for an, av in attrs:
            body += struct.pack("<iiiHBBI", -1, an, av, 8, 0, 3, av)
        return struct.pack("<HHIiI", 0x0102, 16, 16 + len(body), 1, 0xFFFFFFFF) + body

    def end(name: int) -> bytes:
        return struct.pack("<HHIiIii", 0x0103, 16, 24, 1, -1 & 0xFFFFFFFF, -1, name)

    chunks = pool + start(0, [(1, 2), (3, 4)]) + start(5, []) + end(5) + start(6, [(7, 8)]) + end(6) + end(0)
    return struct.pack("<HHI", 3, 8, 8 + len(chunks)) + chunks


def _dex() -> bytes:
    """A dex header with a small string table naming two classes."""
    strings = ["Lokhttp3/OkHttpClient;", "Lorg/acme/Main;", "okhttp/4.11.0"]
    head = 0x70
    ids_off = head
    data_off = ids_off + 4 * len(strings) + 8 + 64
    data = b""
    offs = []
    for s in strings:
        offs.append(data_off + len(data))
        data += bytes([len(s)]) + s.encode() + b"\0"
    type_off = ids_off + 4 * len(strings)
    class_off = type_off + 8
    body = struct.pack(f"<{len(strings)}I", *offs) + struct.pack("<II", 0, 1)
    body += struct.pack("<8I", 0, 1, 0, 0, 0, 0, 0, 0) + struct.pack("<8I", 1, 1, 0, 0, 0, 0, 0, 0)
    hdr = bytearray(head)
    hdr[0:8] = b"dex\n035\0"
    total = data_off + len(data)
    struct.pack_into("<IIIIII", hdr, 0x20, total, head, 0x12345678, 0, 0, 0)
    struct.pack_into("<IIII", hdr, 0x38, len(strings), ids_off, 2, type_off)
    struct.pack_into("<II", hdr, 0x60, 2, class_off)
    return bytes(hdr) + body + data


def add_synthetic(tree: Tree, tmp: Path) -> None:
    """Nodes whose detectors read metadata the extractor sets (installer, rpm and firmware headers, gaps)."""
    top = tree.nodes[0]

    def add(name: str, data: bytes, fmt: str | None, meta: dict) -> None:
        sha = hashlib.sha256(data).hexdigest()
        p = tmp / sha
        p.write_bytes(data)
        tree.external[sha] = p
        tree.add(path=f"{top.path}/{name}", kind="file", parent=top.id, size=len(data), sha256=sha, fmt=fmt, meta=meta,
                 root=top.id, rel="/" + name)

    add("setup.exe", b"MZ" + bytes(200), "mz", {"format_info": {
        "installer_name": "Acme Tool 2.1 (x64)", "installer_version": "2.1.0", "installer_publisher": "Acme",
        "installer_format": "nsis", "upx": {"version": "3.96", "method": "NRV2E"}}})
    add("acme.rpm", b"\xed\xab\xee\xdb" + bytes(200), "rpm", {"format_info": {
        "rpm_name": "acme", "rpm_version": "1.0", "rpm_release": "1.el9", "rpm_arch": "x86_64",
        "rpm_license": "MIT", "rpm_vendor": "Acme", "rpm_sourcerpm": "acme-1.0-1.el9.src.rpm"}})
    add("ecu.vbf", b"vbf_version = 2.6;\nheader {}\n" + bytes(64), "vbf", {
        "vbf_sw_part_number": "ACME-1 A", "vbf_sw_version": "1.2", "vbf_sw_part_type": "EXE",
        "vbf_ecu_address": "0x720", "vbf_description": "acme"})
    add("app.signed.bin", struct.pack("<IIHHI", 0x96F3B83D, 0, 32, 0, 100) + bytes(300), "mcuboot",
        {"mcuboot_version": "1.2.3+4", "format_info": {"mcuboot_version": "1.2.3+4"}})
    add("driver.efi", b"MZ" + bytes(100), "pe", {"uefi_guid": "01234567-89ab-cdef-0123-456789abcdef",
                                                 "uefi_name": "AcmeDxe", "uefi_version": "1.0", "uefi_type": "driver",
                                                 "uefi_dependencies": ["a"]})
    add("wince.dll", b"MZ" + bytes(100), "pe", {"wince_module": "coredll.dll", "format_info": {
        "wince_module": "coredll.dll", "wince_version": "6.0"}})
    add("flash.bin", bytes(64) + b"U-Boot 2022.04 (Jan 01 2024)\x00\xd0\x0d\xfe\xed" + bytes(200), None,
        {"gaps": [(0, 64), (100, 100)], "gap_bytes": 164, "unknown_blob": True})


@dataclasses.dataclass
class Case:
    name: str
    nodes: list[dict]
    blobs: dict[str, bytes]


def case_from_tree(tree: Tree, name: str) -> Case:
    nodes, blobs = [], {}
    for n in tree.nodes:
        d = dataclasses.asdict(n)
        if n.sha256 and n.sha256 not in blobs:
            try:
                with open(tree.blob_path(n), "rb") as f:
                    blobs[n.sha256] = f.read(MAX_BLOB)
            except (OSError, AssertionError):
                pass
        nodes.append(d)
    return Case(name, nodes, blobs)


def seed_case(tmp: Path) -> Case:
    """The built-in tree: seed_files() on disk, unpacked by the real extractor, plus the metadata-only nodes."""
    src = tmp / "seedfs"
    for rel, data in seed_files().items():
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    ex = Extractor(tmp / "seedwork", isolate=False)
    tree = ex.scan_dir(src)
    extra = tmp / "synthetic"
    extra.mkdir(exist_ok=True)
    add_synthetic(tree, extra)
    return case_from_tree(tree, "seed")


def save_case(case: Case, out: Path) -> None:
    (out / "blobs").mkdir(parents=True, exist_ok=True)
    (out / "trees").mkdir(parents=True, exist_ok=True)
    key = hashlib.sha256(json.dumps([(n["path"], n["sha256"], n["fmt"]) for n in case.nodes],
                                    default=str).encode()).hexdigest()[:20]
    dest = out / "trees" / f"{key}.json"
    if dest.exists():
        return
    for sha, data in case.blobs.items():
        p = out / "blobs" / sha
        if not p.exists():
            p.write_bytes(data)
    dest.write_text(json.dumps(case.nodes, default=_encode), encoding="utf-8")


def _encode(value):
    return {"__bytes__": value.hex()} if isinstance(value, bytes) else str(value)


def _decode(d: dict):
    return bytes.fromhex(d["__bytes__"]) if set(d) == {"__bytes__"} else d


def load_corpus(path: Path) -> list[Case]:
    out = []
    for f in sorted((path / "trees").glob("*.json")):
        nodes = json.loads(f.read_text(encoding="utf-8"), object_hook=_decode)
        blobs = {}
        for n in nodes:
            sha = n.get("sha256")
            if sha and (path / "blobs" / sha).exists():
                blobs[sha] = (path / "blobs" / sha).read_bytes()
        out.append(Case(f.stem, nodes, blobs))
    return out


# ---------------------------------------------------------------- mutation

HOSTILE_STRINGS = ["", " ", "\x00", "a\x00b", "\ud800", "x\udcff", "\x1b[31m", "1\n2", "%n%s", "../../..", "@", "/",
                   "a/b/c/", "x" * 3000, "9" * 5000, "1." * 500, "(", ")", "((((", "|", "OR", "MIT OR " * 200,
                   "pkg:?#@", "é‮中", "\U0001f600", "-", ".", "{}", "<a>", '"', "\\", "0x" + "f" * 100]
ADV_TOKENS = [b"{", b"[", b"(", b"<", b"<a ", b"<x>", b'"', b"'", b"\\", b"/", b"a.", b"a-", b"1.", b"@v", b"/*",
              b"-", b" ", b"\t", b"\n", b" \n", b"=", b":", b",", b"#", b"=\n", b"a ", b"version ", b"lib", b"\x00",
              b"A\x00", b"$", b"${a}", b"%", b"a/", b"__", b"+", b"0", b"v1.", b" x\n"]


def _json_mutate(rng: random.Random, doc, depth: int = 0):
    if rng.random() < 0.12:
        return rng.choice([None, True, -1, 0, 10 ** 30, 1.5e308, [], {}, "", [1], {"a": 1}, ["x"] * 3,
                           rng.choice(HOSTILE_STRINGS), [[[["x"]]]], {"name": []}])
    if isinstance(doc, dict):
        out = {}
        for k, v in doc.items():
            if rng.random() < 0.05:
                k = rng.choice(HOSTILE_STRINGS)
            out[k] = _json_mutate(rng, v, depth + 1)
        return out
    if isinstance(doc, list):
        out = [_json_mutate(rng, v, depth + 1) for v in doc]
        if out and rng.random() < 0.1:
            out = out * rng.choice([2, 50])
        return out
    if isinstance(doc, str) and rng.random() < 0.15:
        return rng.choice(HOSTILE_STRINGS)
    return doc


def _one_op(rng: random.Random, data: bytes) -> bytes:
    op = rng.randrange(14)
    n = len(data)
    at = rng.randrange(n + 1)
    if op == 0:
        return data[:at]
    if op == 1:
        b = bytearray(data)
        for _ in range(rng.choice([1, 4, 32])):
            if b:
                b[rng.randrange(len(b))] = rng.randrange(256)
        return bytes(b)
    if op == 2:
        return data[:at] + rng.choice([b"\xff\xfe", b"\xc3", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\x80" * 9]) + data[at:]
    if op == 3:
        return data[:at] + b"\x00" * rng.choice([1, 7, 4096]) + data[at:]
    if op == 4:  # huge number in place of one number
        nums = list(re.finditer(rb"\d+", data[:65536]))
        if nums:
            m = rng.choice(nums)
            return data[:m.start()] + rng.choice([b"9" * 5000, b"99999999999999999999", b"-1", b"4294967295"]) + data[m.end():]
        return data
    if op == 5:  # repeat one line
        lines = data.split(b"\n")
        i = rng.randrange(len(lines))
        return b"\n".join(lines[:i] + [lines[i]] * rng.choice([2, 300]) + lines[i + 1:])[:200_000]
    if op == 6:  # drop one line or separator
        lines = data.split(b"\n")
        del lines[rng.randrange(len(lines))]
        return b"\n".join(lines)
    if op == 7:  # repeat one slice
        a = rng.randrange(n + 1)
        piece = data[a:a + rng.choice([1, 3, 12])]
        return data[:a] + piece * rng.choice([50, 2000]) + data[a:]
    if op == 8:  # JSON with other types
        try:
            doc = json.loads(data.decode("utf-8", "strict"))
        except (ValueError, RecursionError):
            return data[:at] + rng.choice([b"{", b"]", b'"', b"\\ud800"]) + data[at:]
        return json.dumps(_json_mutate(rng, doc)).encode()
    if op == 9:  # deep nesting
        d = rng.choice([200, 20_000])
        kind = rng.randrange(3)
        if kind == 0:
            return b"[" * d + b"]" * d
        if kind == 1:
            return b'{"a":' * d + b"1" + b"}" * d
        return data[:at] + b"<a>" * d + b"</a>" * d + data[at:]
    if op == 10:  # 32-bit words of a binary header
        b = bytearray(data)
        for _ in range(rng.choice([1, 3, 8])):
            if len(b) >= 4:
                o = rng.randrange(min(len(b) - 3, 4096))
                b[o:o + 4] = rng.choice([b"\xff\xff\xff\xff", b"\x00\x00\x00\x00", b"\xff\xff\xff\x7f", b"\x01\x00\x00\x80"])
        return bytes(b)
    if op == 11:  # control characters and lone-surrogate escapes inside a quoted value
        return data.replace(b'"', rng.choice([b'"\\ud800', b'"\\u0000', b'"\x01', b'"\\udcff']), rng.choice([1, 5, 50]))
    if op == 12:  # a separator swapped for another
        a, b2 = rng.choice([(b":", b"="), (b"=", b" "), (b"\n\n", b"\n"), (b"\n", b"\r\n"), (b" ", b""), (b"/", b"//")])
        return data.replace(a, b2)
    return data[:at] + data[at:] * 2


def mutate(rng: random.Random, data: bytes) -> bytes:
    for _ in range(rng.choice([1, 1, 2, 3])):
        data = _one_op(rng, data)[:2 * MAX_BLOB]
    return data


def adversarial(data: bytes, token: bytes, mode: int) -> bytes:
    """``token`` repeated, behind the file's own head (so the format is still recognised)."""
    body = token * (ADV_BYTES // len(token))
    if mode == 0:
        return data[:96] + body
    if mode == 1:  # after the first line that carries a separator: inside a record
        cut = data.find(b"\n")
        cut = len(data) if cut < 0 else cut
        return data[:cut] + body + data[cut:cut + 4096]
    mid = min(len(data) // 2, 2048)
    return data[:mid] + body + data[mid:mid + 4096]


def hostile_meta(rng: random.Random, value, depth: int = 0):
    if isinstance(value, dict):
        return {k: hostile_meta(rng, v, depth + 1) for k, v in value.items()}
    if isinstance(value, str) and rng.random() < 0.25:
        return rng.choice(HOSTILE_STRINGS)
    if isinstance(value, int) and not isinstance(value, bool) and depth and rng.random() < 0.1:
        return rng.choice([0, 1 << 40])
    return value


def build_tree(case: Case, trial: str, seed: int, blobs: Path) -> Tree:
    """The case's tree with its file contents rewritten for ``trial``."""
    rng = random.Random(f"{seed}:{case.name}:{trial}")
    tree = Tree(store=None)
    cache: dict[str, str] = {}
    for d in case.nodes:
        d = dict(d)
        d.pop("id", None)
        d["meta"] = dict(d.get("meta") or {})
        sha = d.get("sha256")
        data = case.blobs.get(sha) if sha else None
        if data is not None:
            if sha not in cache:
                new = data
                if trial.startswith("rand:") and rng.random() < 0.55:
                    new = mutate(rng, data)
                elif trial.startswith("adv:"):
                    token = ADV_TOKENS[int(trial.split(":")[1])]
                    new = adversarial(data, token, rng.randrange(3))
                key = hashlib.sha256(new).hexdigest()
                p = blobs / key
                if not p.exists():
                    p.write_bytes(new)
                tree.external[key] = p
                cache[sha] = key
                cache[f"size:{sha}"] = len(new)
            d["sha256"] = cache[sha]
            if d.get("kind") == "file":
                d["size"] = cache[f"size:{sha}"]
        if trial.startswith("rand:") and d["meta"] and rng.random() < 0.3:
            d["meta"] = {k: (v if k in ("is_root", "false_carve") else hostile_meta(rng, v, 1))
                         for k, v in d["meta"].items()}
        tree.add(**d)
    tree.stats.nodes = len(tree.nodes)
    return tree


# ---------------------------------------------------------------- the checks


def candidate_problems(c: Candidate) -> list[str]:
    bad = []
    if not isinstance(c.name, str) or not c.name.strip():
        bad.append(f"name {c.name!r}"[:100])
    for field in ("version", "supplier", "purl_type", "namespace", "cpe", "group_key", "description"):
        v = getattr(c, field)
        if v is not None and not isinstance(v, str):
            bad.append(f"{field} {type(v).__name__}")
    if not isinstance(c.type, str):
        bad.append(f"type {c.type!r}"[:100])
    if not all(isinstance(x, str) for x in c.files):
        bad.append("files not str")
    if not all(isinstance(x, str) for x in c.licenses):
        bad.append(f"licenses {[type(x).__name__ for x in c.licenses]}")
    if not all(isinstance(k, str) and isinstance(v, str) for k, v in c.properties.items()):
        bad.append(f"properties {[(k, type(v).__name__) for k, v in c.properties.items() if not isinstance(v, str)]}"[:200])
    for e in c.evidence:
        if not isinstance(e.method, str) or not isinstance(e.detail, str) or \
                not isinstance(e.location, (str, type(None))) or not isinstance(e.quote, (str, type(None))):
            bad.append("evidence field not str")
            break
        if not isinstance(e.confidence, (int, float)) or not 0 <= e.confidence <= 1:
            bad.append(f"confidence {e.confidence!r}")
            break
    return bad


_SURROGATE = re.compile("[\ud800-\udfff]")


def surrogates(doc) -> bool:
    stack = [doc]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            if _SURROGATE.search(v):
                return True
        elif isinstance(v, dict):
            stack.extend(v.keys())
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
    return False


class _TreeExtractor:
    """Stands in for the Extractor: scan() then runs everything after extraction on a prepared tree."""

    tree: Tree

    def __init__(self, *_args, **_kwargs):
        self.external_tools, self.unavailable_tools = {}, {}

    def scan(self, _path):
        return self.tree

    scan_dir = scan


def run_pipeline(tree: Tree, cands: list, work: Path, validate: tuple[str, ...]) -> tuple[list[str], float]:
    """Composition, the overviews and every writer on the detectors' candidates: the documents' problems and the
    seconds taken before validation. ``validate``: the documents checked against their schema."""
    from firmbom import scan as scan_mod
    from firmbom.output.write import write_outputs

    image = work / "fw.bin"
    if not image.exists():
        image.write_bytes(b"x")
    old = scan_mod.Extractor, scan_mod.run_all
    _TreeExtractor.tree = tree
    scan_mod.Extractor = _TreeExtractor
    scan_mod.run_all = lambda _view, _facts, _errors, _timings: list(cands)
    t0 = time.monotonic()
    try:
        res = scan_mod.scan(image, work / "w", isolate=False, no_packs=True)
    finally:
        scan_mod.Extractor, scan_mod.run_all = old
    out = work / "out"
    written = write_outputs(res, out, ["cyclonedx", "spdx", "spdx3", "json", "html", "tree"])
    seconds = time.monotonic() - t0
    problems = [f"overview failed: {e['where']}: {e['error']}"[:300] for e in res.errors
                if "overview" in e.get("where", "") or e.get("where") in ("identification coverage",
                                                                          "certificate verdicts")]
    kinds = {"cyclonedx": "cyclonedx-1.6", "spdx": "spdx-2.3", "spdx3": "spdx-3.0.1", "json": None}
    for name, kind in kinds.items():
        doc = json.loads(written[name].read_text(encoding="utf-8"))
        if surrogates(doc):
            problems.append(f"{name}: lone surrogate in the document")
        if name in validate:
            from firmbom.sbomtools import schemas
            errs = schemas.errors(kind, doc)
            problems.extend(f"{name} schema: {e}"[:300] for e in errs[:3])
        if name == "cyclonedx":
            problems.extend(_purl_problems(doc))
    return problems, seconds


def _purl_problems(doc: dict) -> list[str]:
    try:
        from packageurl import PackageURL
    except ImportError:
        return []
    out = []
    stack = list(doc.get("components", []))
    while stack:
        c = stack.pop()
        stack.extend(c.get("components", []))
        if c.get("purl"):
            try:
                PackageURL.from_string(c["purl"])
            except ValueError as e:
                out.append(f"purl {c['purl'][:120]!r}: {e}")
    return out[:3]


class _Swallowed(logging.Handler):
    """Exceptions a detector caught and only logged."""

    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records: list[dict] = []

    def emit(self, record):
        exc = record.exc_info[1] if record.exc_info and record.exc_info[1] is not None else None
        if exc is None:
            args = record.args if isinstance(record.args, tuple) else ()
            exc = next((a for a in args if isinstance(a, BaseException)), None)
        if exc is None:
            return
        # item() records a failure in the scan errors: only the kinds a hostile file cannot explain are of interest
        if str(record.msg) in ("%s: could not be read", "%s: skipped") and \
                type(exc).__name__ not in ("TypeError", "AttributeError", "KeyError", "IndexError", "NameError",
                                           "UnboundLocalError", "AssertionError", "ZeroDivisionError", "MemoryError"):
            return
        self.records.append({"logger": record.name, "message": str(record.msg)[:80], "exc": type(exc).__name__,
                             "frame": _frame(exc), "text": str(exc)[:160]})


def _frame(exc: BaseException) -> str:
    tb = traceback.extract_tb(exc.__traceback__)
    mine = [f for f in tb if "src/firmbom/" in f.filename.replace("\\", "/")]
    if not mine:
        return ""
    f = mine[-1]
    return f"{Path(f.filename).name}:{f.lineno} {f.name}: {(f.line or '')[:90]}"


def _profile(fn, view, facts) -> list[str]:
    prof = cProfile.Profile()
    prof.enable()
    try:
        fn(view, facts)
    except Exception:  # noqa: BLE001 - already recorded by the first run
        pass
    prof.disable()
    stats = pstats.Stats(prof).stats
    top = sorted(stats.items(), key=lambda kv: -kv[1][2])[:4]
    return [f"{Path(k[0]).name}:{k[1]}({k[2]}) tottime={v[2]:.2f} calls={v[1]}" for k, v in top]


def trials_for(case: Case, rounds: int) -> list[str]:
    if case.name == "seed":
        return ["clean"] + [f"rand:{i}" for i in range(rounds * 6)] + [f"adv:{i}" for i in range(len(ADV_TOKENS))]
    pick = random.Random(case.name)
    return [f"rand:{i}" for i in range(rounds)] + [f"adv:{i}" for i in pick.sample(range(len(ADV_TOKENS)), rounds)]


def run_job(case: Case, trial: str, args, tmp: Path, emit, skip: set, watch) -> None:
    """Every detector, then the pipeline, on one trial of one case."""
    blobs = tmp / "blobs"
    blobs.mkdir(exist_ok=True)
    tree = build_tree(case, trial, args.seed, blobs)
    view = ScanView(tree)
    facts = FactCache(view)
    handler = _Swallowed()
    logger = logging.getLogger("firmbom")
    logger.addHandler(handler)
    cands: list = []
    base = {"case": case.name, "trial": trial}
    try:
        for name, fn in detectors():
            if name in skip or (args.only and not any(o in name for o in args.only)):
                continue
            watch(name)
            handler.records.clear()
            t0 = time.monotonic()
            try:
                res = [c for c in fn(view, facts) or [] if isinstance(c, Candidate) and c.name]
            except Exception as e:  # noqa: BLE001 - what the harness looks for
                res = []
                emit({"type": "crash", "detector": name, "exc": type(e).__name__, "frame": _frame(e),
                      "text": str(e)[:200], "traceback": traceback.format_exc()[-3000:], **base})
            dt = time.monotonic() - t0
            for r in handler.records:
                emit({"type": "swallowed", "detector": name, **r, **base})
            if dt > args.slow:
                # measured again with fresh facts: a first run also pays for one-time loads (signature data, imports)
                watch(name)
                t0 = time.monotonic()
                profile = _profile(fn, ScanView(tree), FactCache(ScanView(tree)))
                again = time.monotonic() - t0
                if again > args.slow:
                    emit({"type": "slow", "detector": name, "seconds": round(min(dt, again), 2), "profile": profile,
                          **base})
            for c in res:
                for p in candidate_problems(c):
                    emit({"type": "candidate", "detector": name, "problem": p, "what": f"{c.name!r} {c.version!r}"[:200],
                          **base})
            cands.extend(c for c in res if well_formed(c) is not None)  # as run_all hands them on
        if "pipeline" not in skip and not args.no_pipeline:
            watch("pipeline")
            # schema validation is slow (SPDX 3 above all), so only some trials pay for it
            validate = ("cyclonedx", "spdx", "spdx3") if trial in ("clean", "rand:0") else \
                ("cyclonedx", "spdx") if trial.startswith("rand:") else ()
            with tempfile.TemporaryDirectory(dir=tmp) as work:
                try:
                    problems, seconds = run_pipeline(tree, cands, Path(work), validate)
                    for p in problems:
                        emit({"type": "document", "problem": p, **base})
                    if seconds > args.slow * 4:
                        emit({"type": "slow", "detector": "pipeline", "seconds": round(seconds, 2), "profile": [],
                              **base})
                except Exception as e:  # noqa: BLE001
                    emit({"type": "crash", "detector": "pipeline", "exc": type(e).__name__, "frame": _frame(e),
                          "text": str(e)[:200], "traceback": traceback.format_exc()[-3000:], **base})
    finally:
        logger.removeHandler(handler)


def worker(args) -> int:
    out = Path(args.out)
    logging.getLogger("firmbom").setLevel(logging.DEBUG)
    logging.getLogger("firmbom").propagate = False
    logging.getLogger("firmbom").addHandler(logging.NullHandler())
    with tempfile.TemporaryDirectory(dir=out) as td, \
            open(out / "events.jsonl", "a", encoding="utf-8") as events, \
            open(out / "progress.txt", "a", encoding="utf-8") as progress, \
            open(out / "hang.txt", "w", encoding="utf-8") as hang:
        tmp = Path(td)
        cases = [seed_case(tmp)] if not args.no_seed else []
        if args.corpus:
            cases += load_corpus(Path(args.corpus))
        jobs = [(c, t) for c in cases for t in trials_for(c, args.rounds)]
        skip = set(filter(None, args.skip.split(",")))
        deadline = time.monotonic() + args.budget if args.budget else None

        def emit(ev: dict) -> None:
            events.write(json.dumps(ev, ensure_ascii=True) + "\n")
            events.flush()

        for j in range(args.start, len(jobs)):
            case, trial = jobs[j]
            if args.jobs_match and args.jobs_match not in f"{case.name}/{trial}":
                continue

            def watch(name: str, j=j) -> None:
                progress.write(f"{j}\t{name}\t{case.name}\t{trial}\n")
                progress.flush()
                faulthandler.cancel_dump_traceback_later()
                faulthandler.dump_traceback_later(args.timeout, exit=True, file=hang)

            run_job(case, trial, args, tmp, emit, skip if j == args.start else set(), watch)
            faulthandler.cancel_dump_traceback_later()
            for p in (tmp / "blobs").iterdir():
                p.unlink()
            if deadline and time.monotonic() > deadline:
                emit({"type": "budget", "jobs_done": j + 1, "jobs": len(jobs)})
                break
        emit({"type": "done", "jobs": len(jobs), "cases": len(cases)})
    return 0


def summarise(out: Path) -> dict:
    groups: dict[tuple, dict] = {}
    done = None
    for line in (out / "events.jsonl").read_text(encoding="utf-8").splitlines():
        ev = json.loads(line)
        kind = ev.pop("type")
        if kind in ("done", "budget"):
            done = ev
            continue
        if kind in ("crash", "swallowed"):
            key = (kind, ev["detector"], ev["exc"], ev["frame"])
        elif kind == "slow":
            key = (kind, ev["detector"])
        elif kind == "hang":
            key = (kind, ev["detector"], ev["stack"][:200])
        elif kind == "candidate":
            key = (kind, ev["detector"], ev["problem"][:60])
        else:
            key = (kind, ev["problem"][:60])
        g = groups.setdefault(key, {"count": 0, "first": ev})
        g["count"] += 1
        if kind == "slow" and ev["seconds"] > g["first"]["seconds"]:
            g["first"] = ev
    return {"done": done, "findings": [{"key": list(k), **v} for k, v in sorted(groups.items())]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--corpus")
    ap.add_argument("--rounds", type=int, default=2)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--slow", type=float, default=1.5)
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--budget", type=float, default=0, help="stop after this many seconds (0: all jobs)")
    ap.add_argument("--only", action="append", help="only detectors whose name contains this")
    ap.add_argument("--jobs-match", help="only jobs whose case/trial contains this")
    ap.add_argument("--no-seed", action="store_true")
    ap.add_argument("--no-pipeline", action="store_true")
    ap.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--start", type=int, default=0, help=argparse.SUPPRESS)
    ap.add_argument("--skip", default="", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    args.out = str(out)
    if args.worker:
        return worker(args)
    for name in ("events.jsonl", "progress.txt", "hang.txt"):
        (out / name).unlink(missing_ok=True)
    raw = list(sys.argv[1:] if argv is None else argv)
    start, skip, began, hangs = 0, set(), time.monotonic(), 0
    while True:
        cmd = [sys.executable, str(Path(__file__).resolve()), *raw, "--worker", "--start", str(start),
               "--skip", ",".join(sorted(skip))]
        if args.budget:
            cmd += ["--budget", str(max(1.0, args.budget - (time.monotonic() - began)))]
        rc = subprocess.run(cmd, check=False).returncode
        if rc == 0:
            break
        lines = (out / "progress.txt").read_text(encoding="utf-8").splitlines() if (out / "progress.txt").exists() else []
        stack = (out / "hang.txt").read_text(encoding="utf-8", errors="replace") if (out / "hang.txt").exists() else ""
        hangs += 1
        if not lines or "Timeout" not in stack or hangs > 60:
            print(f"worker failed (exit {rc}) {stack[-2000:]}", file=sys.stderr)
            break
        job, det, case, trial = lines[-1].split("\t")
        frames = [ln.strip() for ln in stack.splitlines() if "src/firmbom/" in ln.replace("\\", "/")]
        with open(out / "events.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({"type": "hang", "detector": det, "case": case, "trial": trial,
                                "stack": " | ".join(frames[:8]) or stack[:2000]}) + "\n")
        skip = (skip if int(job) == start else set()) | {det}
        start = int(job)
    report = summarise(out)
    (out / "report.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    for f in report["findings"]:
        first = f["first"]
        extra = first.get("seconds", "") or first.get("text", "") or first.get("what", "")
        print(f["count"], *f["key"], extra, f"[{first.get('case')}/{first.get('trial')}]")
    print("done:", report["done"], f"findings: {len(report['findings'])}")
    return 1 if report["findings"] else 0


# ---------------------------------------------------------------- pytest plugin: capture the test suite's trees

_SEEN: list[Tree] = []


def pytest_configure(config):
    if not os.environ.get("FIRMBOM_FUZZ_CAPTURE"):
        return
    from firmbom.analyze import view as view_mod
    init = view_mod.ScanView.__init__

    def recording(self, tree):
        init(self, tree)
        if not any(t is tree for t in _SEEN):
            _SEEN.append(tree)

    view_mod.ScanView.__init__ = recording


def pytest_runtest_teardown(item):
    out = os.environ.get("FIRMBOM_FUZZ_CAPTURE")
    if not out:
        return
    for tree in _SEEN:
        if 0 < len(tree.nodes) <= 400:
            save_case(case_from_tree(tree, "captured"), Path(out))
    _SEEN.clear()


if __name__ == "__main__":
    raise SystemExit(main())
