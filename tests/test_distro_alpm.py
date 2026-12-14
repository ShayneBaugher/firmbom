"""Arch Linux package learner: .pkg.tar.zst, .pkg.tar.xz and .pkg.tar.gz, with .PKGINFO after the files.

The packages are built in memory from invented names (acme-arch); no distribution file is read.
"""

from __future__ import annotations

import gzip
import io
import lzma
import tarfile

import pytest

from firmbom.knowledge import distro_alpm as da
from firmbom.knowledge import known_files as kf

SCRIPT = b"#!/bin/sh\n" + b"echo acme arch tool\n" * 12
LIB = b"\x7fELF" + b"\x00" * 300


def _tar(members: list[tuple[str, bytes, int, str | None]], pkginfo_last: bool = True) -> bytes:
    """A tar of (name, data, mode, link target). The .PKGINFO goes last unless ``pkginfo_last`` is False."""
    pkginfo = (b"pkgname = acme-arch\npkgbase = acme\npkgver = 2:1.8.0-2\npkgdesc = Invented test package\n"
               b"arch = x86_64\n")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        items = [(".PKGINFO", pkginfo, 0o644, None)] + members
        if pkginfo_last:
            items = members + [(".PKGINFO", pkginfo, 0o644, None)]
        for name, data, mode, link in items:
            ti = tarfile.TarInfo(name)
            ti.mtime = 1700000000
            ti.mode = mode
            if link is not None:
                ti.type = tarfile.SYMTYPE
                ti.linkname = link
                t.addfile(ti)
            else:
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


MEMBERS = [
    (".BUILDINFO", b"builddate = 1\n", 0o644, None),
    ("usr/bin/acme-tool", SCRIPT, 0o755, None),
    ("usr/lib/libacme.so.1.8.0", LIB, 0o755, None),
    ("usr/lib/libacme.so.1", b"", 0o777, "libacme.so.1.8.0"),
    ("usr/share/doc/acme/README", b"short\n", 0o644, None),
]


def _pkg(tmp_path, compressor: str, pkginfo_last: bool = True):
    raw = _tar(MEMBERS, pkginfo_last)
    if compressor == "zst":
        import zstandard
        data = zstandard.ZstdCompressor().compress(raw)
    elif compressor == "xz":
        data = lzma.compress(raw, format=lzma.FORMAT_XZ)
    elif compressor == "gz":
        data = gzip.compress(raw, mtime=0)
    else:
        raise ValueError(compressor)
    p = tmp_path / f"acme-arch-1.8.0-2-x86_64.pkg.tar.{compressor}"   # (no colon: Windows file names)
    p.write_bytes(data)
    return p


@pytest.mark.parametrize("compressor", ["zst", "xz", "gz"])
def test_learns_the_code_files_of_each_compression(tmp_path, compressor):
    p = _pkg(tmp_path, compressor)
    db = kf.empty()
    assert da.learn_alpm(p, db) == 2
    names = {v["file"] for v in db["files"].values() if isinstance(v, dict)}
    assert names == {"acme-tool", "libacme.so.1.8.0"}


def test_pkginfo_after_the_files_names_every_record(tmp_path):
    p = _pkg(tmp_path, "zst", pkginfo_last=True)
    db = kf.empty()
    da.learn_alpm(p, db)
    rec = next(v for v in db["files"].values() if isinstance(v, dict) and v["file"] == "acme-tool")
    assert rec["name"] == "acme-arch"
    assert rec["version"] == "2:1.8.0-2"                 # pkgver: epoch, version, release
    assert rec["type"] == "alpm"
    assert rec["source"] == "acme"                       # pkgbase


def test_symlink_is_a_link_record(tmp_path):
    p = _pkg(tmp_path, "xz")
    db = kf.empty()
    da.learn_alpm(p, db)
    assert kf.link_key("usr/lib/libacme.so.1", "libacme.so.1.8.0") in db["links"]


def test_learn_package_dispatches_pkg_tar(tmp_path):
    p = _pkg(tmp_path, "gz")
    db = kf.empty()
    assert kf.learn_package(p, db) == 2
    assert kf.package_files(tmp_path) == [p]


def test_missing_pkginfo_is_refused(tmp_path):
    raw = _tar(MEMBERS, pkginfo_last=True)
    # drop the .PKGINFO member: a tar with the files only
    buf = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as src, tarfile.open(fileobj=buf, mode="w") as dst:
        for m in src.getmembers():
            if m.name != ".PKGINFO":
                dst.addfile(m, src.extractfile(m) if m.isfile() else None)
    p = tmp_path / "acme-arch-broken.pkg.tar.gz"
    p.write_bytes(gzip.compress(buf.getvalue(), mtime=0))
    with pytest.raises(ValueError):
        da.learn_alpm(p, kf.empty())


def test_unknown_suffix_is_refused(tmp_path):
    p = tmp_path / "acme-arch.pkg.tar.lz4"
    p.write_bytes(b"\0" * 64)
    with pytest.raises(ValueError):
        da.learn_alpm(p, kf.empty())


def test_pkginfo_entry_needs_name_and_version():
    assert da.pkginfo_entry("pkgname = a\n") is None
    assert da.pkginfo_entry("pkgname = a\npkgver = 1-1\n") == {"name": "a", "version": "1-1", "type": "alpm"}
