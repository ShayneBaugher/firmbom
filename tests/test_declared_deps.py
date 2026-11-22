"""Dependency edges from what package databases declare."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors._util import deb_relations, token_relations
from firmbom.scan import scan

from test_build_paths import _tar


def test_relation_parsers():
    assert deb_relations("libc6 (>= 2.34), libssl3 (>= 3.0.0) | libssl1.1, perl:any", None) == \
        [["libc6"], ["libssl3", "libssl1.1"], ["perl"]]
    assert deb_relations("") == []
    assert token_relations("so:libc.musl-x86_64.so.1 so:libcrypto.so.3 busybox>=1.36 !foo".split()) == \
        [["so:libc.musl-x86_64.so.1"], ["so:libcrypto.so.3"], ["busybox"]]
    assert token_relations(["libc.so.6()(64bit)", "rpmlib(PayloadIsXz) <= 5.2-1", "/bin/sh", "openssl-libs >= 1:3"]) \
        == [["libc.so.6"], ["openssl-libs"]]


def _ref(r, name):
    return next(c.bom_ref for c in r.components if c.name == name)


def test_dpkg_depends_and_provides(tmp_path: Path):
    status = (
        "Package: curl\nStatus: install ok installed\nVersion: 8.5.0-2\nArchitecture: amd64\n"
        "Depends: libc6 (>= 2.34), libcurl4t64 (= 8.5.0-2) | libcurl4, zlib1g, not-installed-pkg\n\n"
        "Package: libcurl4t64\nStatus: install ok installed\nVersion: 8.5.0-2\nArchitecture: amd64\n"
        "Provides: libcurl4 (= 8.5.0-2)\nDepends: libc6\n\n"
        "Package: libc6\nStatus: install ok installed\nVersion: 2.39-0ubuntu8\nArchitecture: amd64\n\n"
        "Package: zlib-alt\nStatus: install ok installed\nVersion: 1.3\nArchitecture: amd64\nProvides: zlib1g\n\n"
    )
    img = tmp_path / "deb.tar"
    _tar(img, {"/etc/os-release": b"ID=ubuntu\n", "/var/lib/dpkg/status": status.encode(), "/usr/bin/curl": b"x"})
    r = scan(img, tmp_path / "w", isolate=False)
    curl, lib, libc, z = (_ref(r, n) for n in ("curl", "libcurl4t64", "libc6", "zlib-alt"))
    assert set(r.dependencies[curl]) >= {lib, libc, z}  # the virtual zlib1g resolves to its provider
    assert r.dependencies[lib] == [libc]
    c = next(c for c in r.components if c.name == "curl")
    assert not any(k.startswith("firmbom:pkg_") for k in c.properties)  # internal properties stay internal


def test_apk_so_provides(tmp_path: Path):
    db = ("P:curl\nV:8.9.1-r0\nD:so:libc.musl-x86_64.so.1 so:libcurl.so.4\nR:x\n\n"
          "P:libcurl\nV:8.9.1-r0\np:so:libcurl.so.4=4.8.0\nD:so:libc.musl-x86_64.so.1\n\n"
          "P:musl\nV:1.2.5-r0\np:so:libc.musl-x86_64.so.1=1\n\n")
    img = tmp_path / "alpine.tar"
    _tar(img, {"/etc/os-release": b"ID=alpine\n", "/lib/apk/db/installed": db.encode()})
    r = scan(img, tmp_path / "w", isolate=False)
    assert set(r.dependencies[_ref(r, "curl")]) == {_ref(r, "libcurl"), _ref(r, "musl")}


def test_npm_and_python_requirements(tmp_path: Path):
    sp = "/usr/lib/python3.12/site-packages"
    files = {
        "/opt/app/package.json": b'{"name": "app", "version": "1.0.0", "dependencies": {"express": "^4", "left-pad": "1"}}',
        "/opt/app/node_modules/express/package.json": b'{"name": "express", "version": "4.19.2", "license": "MIT"}',
        f"{sp}/requests-2.32.3.dist-info/METADATA": (
            b"Metadata-Version: 2.1\nName: requests\nVersion: 2.32.3\nRequires-Dist: charset_normalizer<4,>=2\n"
            b"Requires-Dist: PySocks!=1.5.7,>=1.5.6; extra == \"socks\"\nRequires-Dist: urllib3<3,>=1.21.1\n"),
        f"{sp}/charset_normalizer-3.3.2.dist-info/METADATA": b"Metadata-Version: 2.1\nName: charset-normalizer\nVersion: 3.3.2\n",
        f"{sp}/urllib3-2.2.2.dist-info/METADATA": b"Metadata-Version: 2.1\nName: urllib3\nVersion: 2.2.2\n",
        f"{sp}/PySocks-1.7.1.dist-info/METADATA": b"Metadata-Version: 2.1\nName: PySocks\nVersion: 1.7.1\n",
    }
    img = tmp_path / "lang.tar"
    _tar(img, files)
    r = scan(img, tmp_path / "w", isolate=False)
    assert r.dependencies[_ref(r, "app")] == [_ref(r, "express")]
    assert set(r.dependencies[_ref(r, "requests")]) == {_ref(r, "charset-normalizer"), _ref(r, "urllib3")}
