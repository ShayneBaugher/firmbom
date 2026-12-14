"""Alpine (apk-tools 2) known-file packs: the index parser, the package checks and the learner.

The packages here are built in memory from invented names (acme-tool, acme-lib); no distribution file is read.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile

import pytest

from firmbom.knowledge import distro_apk as da
from firmbom.knowledge import known_files as kf


def _tar(members: list[tuple[str, bytes, int]]) -> bytes:
    """A plain tar of (name, data, mode); a name ending in '/' is a directory."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as t:
        for name, data, mode in members:
            ti = tarfile.TarInfo(name)
            ti.mtime = 1700000000
            ti.mode = mode
            if name.endswith("/"):
                ti.type = tarfile.DIRTYPE
                t.addfile(ti)
            else:
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _gz(raw: bytes) -> bytes:
    # mtime 0 keeps the bytes (and so the checksums) the same on every run
    return gzip.compress(raw, mtime=0)


SCRIPT = b"#!/bin/sh\n" + b"echo acme tool\n" * 20          # 260 bytes: interpreted code, over the minimum
LIB = b"\x7fELF" + b"\x00" * 300                             # not a real ELF: no build ID, but an ELF head


def _apk(pkgname: str = "acme-tool", pkgver: str = "1.4.2-r1", origin: str = "acme", script: bytes = SCRIPT,
         tamper_data: bool = False) -> bytes:
    """An apk-tools 2 file: signature, control and data segments (three gzip members, concatenated)."""
    data_tar = _tar([("usr/", b"", 0o755), ("usr/bin/", b"", 0o755), ("usr/bin/acme-tool", script, 0o755),
                     ("usr/lib/", b"", 0o755), ("usr/lib/libacme.so", LIB, 0o644)])
    datahash = hashlib.sha256(_gz(data_tar)).hexdigest()
    pkginfo = (f"pkgname = {pkgname}\npkgver = {pkgver}\norigin = {origin}\npkgdesc = Invented test package\n"
               f"datahash = {datahash}\n").encode()
    control_tar = _tar([(".PKGINFO", pkginfo, 0o644)])
    sig_tar = _tar([(".SIGN.RSA.acme.pub", b"not a real key", 0o644)])
    data_seg = _gz(data_tar)
    if tamper_data:
        data_seg = _gz(_tar([("usr/bin/acme-tool", SCRIPT + b"# changed\n", 0o755)]))
    return _gz(sig_tar) + _gz(control_tar) + data_seg


def _write(tmp_path, name: str, data: bytes):
    p = tmp_path / name
    p.write_bytes(data)
    return p


def _index_item(path, name: str = "acme-tool", version: str = "1.4.2-r1") -> da.Item:
    """The index record the real mirror would give for this file: S: its size, C: the SHA-1 of its control segment."""
    data = path.read_bytes()
    cs, ce = da.gzip_bounds(path, 2)[1]
    sha1 = hashlib.sha1(data[cs:ce]).hexdigest()
    return da.Item(name=name, version=version, arch="x86_64", origin="acme", size=len(data), sha1=sha1,
                   repo="main", release="v3.20")


def test_checksum_field_roundtrip():
    sha = "23b03c3642a4747dc995e6241fddd4ff30cc69ba"
    c = da.sha1_of_c(sha)
    assert c.startswith("Q1")
    assert da.checksum_field_sha1(c) == sha
    assert da.checksum_field_sha1("Q1!!") is None
    assert da.checksum_field_sha1("XX" + c[2:]) is None


def test_parse_apkindex_keeps_arch_and_checksum():
    sha_a = "ab" * 20
    text = "\n\n".join([
        f"C:{da.sha1_of_c(sha_a)}\nP:acme-tool\nV:1.4.2-r1\nA:x86_64\nS:3371\no:acme\nT:Invented\n",
        f"C:{da.sha1_of_c(sha_a)}\nP:acme-arm\nV:1.4.2-r1\nA:aarch64\nS:3371\no:acme\n",
        "C:Q1bogus\nP:acme-bad\nV:1.0-r0\nA:x86_64\nS:10\n",
        "P:acme-nosum\nV:1.0-r0\nA:x86_64\nS:10\n",
    ])
    items = da.parse_apkindex(text, "v3.20", "main", "x86_64")
    assert [(i.name, i.version, i.size, i.sha1) for i in items] == [("acme-tool", "1.4.2-r1", 3371, sha_a)]
    assert items[0].url() == "https://dl-cdn.alpinelinux.org/alpine/v3.20/main/x86_64/acme-tool-1.4.2-r1.apk"


def test_gzip_bounds_find_the_three_segments(tmp_path):
    p = _write(tmp_path, "acme-tool-1.4.2-r1.apk", _apk())
    bounds = da.gzip_bounds(p, 3)
    assert len(bounds) == 3
    assert bounds[0][0] == 0 and bounds[0][1] == bounds[1][0] and bounds[1][1] == bounds[2][0]
    assert bounds[2][1] == p.stat().st_size


def test_verify_accepts_the_index_record(tmp_path):
    p = _write(tmp_path, "acme-tool-1.4.2-r1.apk", _apk())
    item = _index_item(p)
    assert da.verify_package(p, item) == (True, "")


def test_verify_rejects_wrong_size_sha1_and_data(tmp_path):
    good = _apk()
    p = _write(tmp_path, "acme-tool-1.4.2-r1.apk", good)
    item = _index_item(p)
    # size
    bad_size = da.Item(**{**item.__dict__, "size": item.size + 1})
    assert not da.verify_package(p, bad_size)[0]
    # control segment SHA-1
    bad_sha = da.Item(**{**item.__dict__, "sha1": "0" * 40})
    ok, why = da.verify_package(p, bad_sha)
    assert not ok and "control segment" in why
    # data segment: the control (and so the index's SHA-1) is unchanged, the datahash catches the change
    q = _write(tmp_path, "tampered-1.4.2-r1.apk", _apk(tamper_data=True))
    ok, why = da.verify_package(q, _index_item(q))
    assert not ok and "data segment" in why


def test_learn_apk_records_code_files_and_skips_metadata(tmp_path):
    p = _write(tmp_path, "acme-tool-1.4.2-r1.apk", _apk())
    db = kf.empty()
    learned = kf.learn_apk(p, db)
    assert learned == 2                                # the script and the library
    names = {v["file"] for v in db["files"].values() if isinstance(v, dict)}
    assert names == {"acme-tool", "libacme.so"}
    entry = next(v for v in db["files"].values() if isinstance(v, dict) and v["file"] == "acme-tool")
    assert entry["name"] == "acme-tool" and entry["version"] == "1.4.2-r1" and entry["type"] == "apk"
    assert entry["source"] == "acme"                   # the origin (source package) names the package's project
    # no record for the signature key or the control file
    assert all(".SIGN" not in v.get("file", "") for v in db["files"].values() if isinstance(v, dict))


def test_learn_apk_names_the_origin_when_it_differs(tmp_path):
    p = _write(tmp_path, "acme-lib-1.4.2-r1.apk", _apk(pkgname="acme-lib", origin="acme"))
    db = kf.empty()
    kf.learn_apk(p, db)
    rec = next(v for v in db["files"].values() if isinstance(v, dict))
    assert rec["name"] == "acme-lib" and rec["source"] == "acme"


def test_learn_apk_rejects_a_file_without_pkginfo(tmp_path):
    raw = _gz(_tar([(".SIGN.RSA.acme.pub", b"x", 0o644)])) + _gz(_tar([("usr/bin/acme-tool", SCRIPT, 0o755)]))
    p = _write(tmp_path, "broken-1.0-r0.apk", raw)
    with pytest.raises(ValueError):
        kf.learn_apk(p, kf.empty())


def test_learn_package_dispatches_apk(tmp_path):
    p = _write(tmp_path, "acme-tool-1.4.2-r1.apk", _apk())
    db = kf.empty()
    assert kf.learn_package(p, db) == 2
    assert kf.package_files(tmp_path) == [p]
