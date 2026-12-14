"""RPM known-file learner: header and cpio readers, the three payload compressors, and the learner's records.

The packages are built in memory from invented names (acme-rpm, acme-lib); no distribution file is read.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import struct
import zlib
from pathlib import Path

import pytest

from firmbom.knowledge import distro_rpm as dr
from firmbom.knowledge import known_files as kf

SCRIPT = b"#!/bin/sh\n" + b"echo acme rpm tool\n" * 12          # interpreted code over the minimum size
LIB = b"\x7fELF" + b"\x00" * 300                                # an ELF head: a code file, no build ID


def _header(tags: list[tuple[int, int, bytes | list[bytes] | list[int], int]]) -> bytes:
    """An RPM header: index entries and a data area. Types: 4 INT32, 6 STRING, 8 STRING_ARRAY."""
    data = b""
    index = b""
    for tag, typ, value, count in tags:
        while len(data) % 4:
            data += b"\0"
        off = len(data)
        if typ == 4:
            data += b"".join(struct.pack(">I", v) for v in value)
        elif typ == 6:
            data += value + b"\0"
        elif typ == 8:
            data += b"".join(v + b"\0" for v in value)
        index += struct.pack(">IIII", tag, typ, off, count)
    return b"\x8e\xad\xe8\x01" + b"\0\0\0\0" + struct.pack(">II", len(tags), len(data)) + index + data


def _cpio_member(name: str, mode: int, data: bytes, mtime: int = 1700000000) -> bytes:
    nb = name.encode() + b"\0"
    hdr = b"070701" + b"".join(f"{v:08x}".encode() for v in
                               [1, mode, 0, 0, 1, mtime, len(data), 0, 0, 0, 0, len(nb), 0])
    out = hdr + nb + b"\0" * ((4 - (110 + len(nb)) % 4) % 4)
    out += data + b"\0" * ((4 - len(data) % 4) % 4)
    return out


def _cpio(members: list[bytes]) -> bytes:
    return b"".join(members) + _cpio_member("TRAILER!!!", 0, b"")


def _rpm(compressor: str = "gzip", tamper: bool = False, release: str = "3.fc40",
         srpm: str = "acme-rpm-2.7.0-3.fc40.src.rpm") -> bytes:
    """An RPM with the acme-rpm 2.7.0 header (epoch 1) and a cpio payload in ``compressor``."""
    cpio = _cpio([
        _cpio_member("./usr/", 0o40755, b""),
        _cpio_member("./usr/bin/acme-tool", 0o100755, SCRIPT),
        _cpio_member("./usr/lib64/libacme.so.2.7.0", 0o100755, LIB),
        _cpio_member("./usr/lib64/libacme.so.2", 0o120777, b"libacme.so.2.7.0"),
        _cpio_member("./usr/share/doc/acme/README", 0o100644, b"short\n"),
    ])
    if compressor == "gzip":
        payload = gzip.compress(cpio, mtime=0)
    elif compressor == "xz":
        payload = lzma.compress(cpio, format=lzma.FORMAT_XZ)
    elif compressor == "bzip2":
        payload = bz2.compress(cpio)
    elif compressor == "zstd":
        import zstandard
        payload = zstandard.ZstdCompressor().compress(cpio)
    else:
        raise ValueError(compressor)
    if tamper:
        payload = payload[: len(payload) // 2]
    main = _header([
        (dr.TAG_NAME, 6, b"acme-rpm", 1),
        (dr.TAG_VERSION, 6, b"2.7.0", 1),
        (dr.TAG_RELEASE, 6, release.encode(), 1),
        (dr.TAG_EPOCH, 4, [1], 1),
        (dr.TAG_ARCH, 6, b"x86_64", 1),
        (dr.TAG_SOURCERPM, 6, srpm.encode(), 1),
        (dr.TAG_PAYLOADFORMAT, 6, b"cpio", 1),
        (dr.TAG_PAYLOADCOMPRESSOR, 6, compressor.encode(), 1),
    ])
    lead = b"\xed\xab\xee\xdb" + b"\0" * (96 - 4)
    sig = _header([])                          # an empty signature header: 16 bytes, already 8-aligned
    main_pos = len(lead) + len(sig)
    pad = (8 - main_pos % 8) % 8
    return lead + sig + b"\0" * pad + main + payload


def _write(tmp_path: Path, data: bytes, name: str = "acme-rpm-2.7.0-3.fc40.x86_64.rpm") -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


@pytest.mark.parametrize("compressor", ["gzip", "xz", "bzip2", "zstd"])
def test_learner_reads_every_payload_compressor(tmp_path, compressor):
    p = _write(tmp_path, _rpm(compressor))
    db = kf.empty()
    assert dr.learn_rpm(p, db) == 2                    # the script and the library (not the README, not the link)
    code = {v["file"]: v for v in db["files"].values() if isinstance(v, dict)}
    assert set(code) == {"acme-tool", "libacme.so.2.7.0"}


def test_records_name_epoch_version_release_and_source(tmp_path):
    p = _write(tmp_path, _rpm())
    db = kf.empty()
    dr.learn_rpm(p, db)
    rec = next(v for v in db["files"].values() if isinstance(v, dict) and v["file"] == "acme-tool")
    assert rec["name"] == "acme-rpm"
    assert rec["version"] == "1:2.7.0-3.fc40"
    assert rec["type"] == "rpm"
    assert "source" not in rec                          # the source RPM's name is the package's own name here


def test_symlink_is_a_link_record_keyed_by_its_target(tmp_path):
    p = _write(tmp_path, _rpm())
    db = kf.empty()
    dr.learn_rpm(p, db)
    key = kf.link_key("usr/lib64/libacme.so.2", "libacme.so.2.7.0")
    assert key in db["links"]
    assert db["links"][key]["name"] == "acme-rpm"


def test_learn_package_dispatches_rpm(tmp_path):
    p = _write(tmp_path, _rpm())
    db = kf.empty()
    assert kf.learn_package(p, db) == 2
    assert kf.package_files(tmp_path) == [p]


def test_truncated_payload_is_a_value_error(tmp_path):
    p = _write(tmp_path, _rpm(tamper=True))
    with pytest.raises((ValueError, EOFError, OSError, lzma.LZMAError, zlib.error)):
        dr.learn_rpm(p, kf.empty())


def test_not_an_rpm_is_refused(tmp_path):
    p = _write(tmp_path, b"!<arch>\n" + b"\0" * 200, name="acme-rpm-2.7.0-3.fc40.x86_64.rpm")
    with pytest.raises(ValueError):
        dr.learn_rpm(p, kf.empty())


def test_header_values_are_read_back(tmp_path):
    p = _write(tmp_path, _rpm())
    main, _ = dr.read_package_header(p)
    ident = dr.package_identity(main)
    assert ident == {"name": "acme-rpm", "version": "1:2.7.0-3.fc40", "arch": "x86_64", "source": "acme-rpm",
                     "source_version": "2.7.0-3.fc40"}


def test_opensuse_style_package_with_a_different_source(tmp_path):
    # openSUSE release strings (lp156.2.1) and a source RPM named for another project (acme-lib)
    p = _write(tmp_path, _rpm("xz", release="lp156.2.1",
                              srpm="acme-lib-2.7.0-lp156.2.1.src.rpm"), name="acme-rpm-2.7.0-lp156.2.1.x86_64.rpm")
    db = kf.empty()
    assert dr.learn_rpm(p, db) == 2
    rec = next(v for v in db["files"].values() if isinstance(v, dict) and v["file"] == "acme-tool")
    assert rec["version"] == "1:2.7.0-lp156.2.1"
    assert rec["source"] == "acme-lib"


def test_cpio_rejects_a_non_cpio_payload():
    with pytest.raises(ValueError):
        list(dr.iter_cpio(io.BytesIO(b"x" * 200)))
