"""Hardening: round-1 defects fixed by the harden lane."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.handlers import legacy_archives as la


def lh0(name: bytes, data: bytes, crc: int) -> bytes:
    body = (b"-lh0-" + struct.pack("<IIHHBB", len(data), len(data), 0, 0x2100, 0x20, 0) + bytes([len(name)]) + name
            + struct.pack("<H", crc))
    return bytes([len(body), sum(body) & 0xFF]) + body + data


def run(handler, path, size):
    ctx = ExtractContext(BlobStore(path.parent / "bs"), Limits(), path.parent / "tmp")
    with open(path, "rb") as f:
        m = handler.probe(f, 0, size)
    assert m is not None
    handler.extract(path, 0, m.length, ctx, m)
    return ctx


def test_lzh_member_failing_its_crc_is_not_emitted(tmp_path):
    good, bad = b"hello world", b"other bytes"
    blob = lh0(b"ok.txt", good, la.crc16(good)) + lh0(b"bad.txt", bad, la.crc16(bad) ^ 1) + b"\0"
    p = tmp_path / "x.lzh"
    p.write_bytes(blob)
    ctx = run(la.Lzh(), p, len(blob))
    assert ctx.entries["ok.txt"].kind == "file"
    assert ctx.entries["bad.txt"].kind == "other"
    assert any("CRC-16 mismatch" in w for w in ctx.warnings)


def _vrs(pad: int, iso_sectors: int = 0) -> bytes:
    vsd = b"".join(b"\x01CD001\x01" + bytes(2041) for _ in range(iso_sectors))
    vsd += b"\x00BEA01\x01" + bytes(2041) + b"\x00NSR02\x01" + bytes(2041) + b"\x00TEA01\x01" + bytes(2041)
    return bytes(pad) + bytes(0x8000) + vsd + bytes(4096)


def test_udf_unread_is_not_claimed_behind_a_header():
    from firmbom.extract.handlers.unread_fs import UdfUnread
    import io
    h = UdfUnread()
    plain = _vrs(0)
    padded = _vrs(4096)
    assert h.probe(io.BytesIO(plain), 0, len(plain)) is not None
    assert h.probe(io.BytesIO(padded), 0, len(padded)) is None      # offset 0 behind a 4096-byte header
    assert h.probe(io.BytesIO(padded), 4096, len(padded)) is not None
    bridge = _vrs(0, iso_sectors=2)
    assert h.probe(io.BytesIO(bridge), 0, len(bridge)) is not None

def _newc(mode: bytes, filesize: bytes = b"00000000", namesize: bytes = b"0000000B") -> bytes:
    fields = [b"00000001", mode, b"00000000", b"00000000", b"00000001", b"00000000", filesize, b"00000000",
              b"00000000", b"00000000", b"00000000", namesize, b"00000000"]
    return b"070701" + b"".join(fields)


def test_cpio_header_fields_are_digits_only(tmp_path):
    """A mode wider than 16 bits raised OverflowError out of stat.S_IFMT (Windows); int() also took signs, blanks and\n    underscores in header fields."""
    from firmbom.extract.handlers import archives as ar
    good = _newc(b"000081A4", b"00000005", b"0000000A") + b"hello.txt\x00" + b"hello\x00\x00\x00"
    trailer = _newc(b"00000000", b"00000000", b"0000000B") + b"TRAILER!!!\x00\x00\x00\x00"
    for bad_mode in (b"-0000001", b"+00081A4", b"00 081A4", b"0_00081A", b"FFFFFFFF", b"000181A4"):
        blob = _newc(bad_mode, b"00000005", b"0000000A") + b"hello.txt\x00" + b"hello\x00\x00\x00" + trailer
        p = tmp_path / "x.cpio"
        p.write_bytes(blob)
        with open(p, "rb") as f:
            m = ar.Cpio().probe(f, 0, len(blob))
        if m is not None:  # a probe may accept the first header; extract must not raise anything untyped
            ctx = ExtractContext(BlobStore(tmp_path / "bs"), Limits(), tmp_path)
            ar.Cpio().extract(p, 0, None, ctx, m)
            assert not ctx.entries or all(e.kind != "file" or e.mode is None or e.mode >= 0 for e in ctx.entries.values())
    blob = good + trailer
    p = tmp_path / "ok.cpio"
    p.write_bytes(blob)
    with open(p, "rb") as f:
        m = ar.Cpio().probe(f, 0, len(blob))
    assert m is not None
    ctx = ExtractContext(BlobStore(tmp_path / "bs2"), Limits(), tmp_path)
    ar.Cpio().extract(p, 0, None, ctx, m)
    assert "hello.txt" in ctx.entries

def test_tar_cut_at_a_member_boundary_or_inside_data_is_reported(tmp_path):
    import io
    import tarfile
    from firmbom.extract.handlers import archives as ar
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w") as t:
        for n, body in (("a.txt", b"alpha" * 100), ("b.txt", b"beta" * 3000)):
            ti = tarfile.TarInfo(n)
            ti.size = len(body)
            t.addfile(ti, io.BytesIO(body))
    whole = bio.getvalue()
    assert whole[-1024:] == bytes(1024)

    def run(blob, name):
        p = tmp_path / name
        p.write_bytes(blob)
        with open(p, "rb") as f:
            m = ar.Tar().probe(f, 0, len(blob))
        assert m is not None
        ctx = ExtractContext(BlobStore(tmp_path / ("bs" + name)), Limits(), tmp_path)
        ar.Tar().extract(p, 0, m.length, ctx, m)
        return ctx

    assert not run(whole, "whole.tar").warnings
    first = 512 + 512  # header + one data block of a.txt (500 bytes)
    ctx = run(whole[:first], "boundary.tar")
    assert list(ctx.entries) == ["a.txt"] and any("end-of-archive" in w for w in ctx.warnings)
    ctx = run(whole[:first + 512 + 2048], "inside.tar")
    assert ctx.warnings, "a member cut inside its data must not pass silently"

def test_asar_file_data_past_the_end_is_reported_not_stored_short(tmp_path):
    import json
    from firmbom.extract.handlers import archives as ar
    body = b"Acme asar file body"
    j = json.dumps({"files": {"a.txt": {"size": len(body), "offset": "0"}}}).encode()
    pad = (-len(j)) % 4
    jp = j + b"\0" * pad
    payload = 4 + len(jp)
    blob = struct.pack("<4I", 4, payload + 4, payload, len(j)) + jp + body
    for cut, ok in ((len(blob), True), (len(blob) - 5, False)):
        p = tmp_path / f"a{cut}.asar"
        p.write_bytes(blob[:cut])
        with open(p, "rb") as f:
            m = ar.Asar().probe(f, 0, cut)
        assert m is not None
        ctx = ExtractContext(BlobStore(tmp_path / f"bs{cut}"), Limits(), tmp_path)
        ar.Asar().extract(p, 0, m.length, ctx, m)
        assert ("a.txt" in ctx.entries) == ok and bool(ctx.warnings) == (not ok)

def test_squashfs_legacy_fallback_goes_to_the_external_reader(tmp_path, monkeypatch):
    """SquashfsLegacy.extract imported names the pure reader no longer has (ImportError for every image it got)."""
    from firmbom.extract.handlers import fs_a
    img = Path(__file__).parent / "fixtures" / "squashfs_legacy" / "sq31-le-zlib.sqsh"
    calls = []
    monkeypatch.setattr(fs_a, "_squashfs_external", lambda *a, **k: calls.append(a))
    h = fs_a.SquashfsLegacy()
    with open(img, "rb") as f:
        m = h.probe(f, 0, img.stat().st_size)
    assert m is not None
    ctx = ExtractContext(BlobStore(tmp_path / "bs"), Limits(), tmp_path)
    h.extract(img, 0, m.length, ctx, m)
    assert calls


@pytest.mark.parametrize("handler,name", [("burn", "find-burn-short-section.bin"), ("izpack", "find-izpack-zip-version.bin"),
                                          ("qnx-ifs", "find-qnx-ifs-wide-mode.bin")])
def test_fuzz_findings_end_in_a_typed_outcome(tmp_path, handler, name):
    """Inputs found by bench.fuzzall (kept as found): a short .wixburn section, a zip central directory naming
    version 8.4, a QNX IFS entry with a 32-bit mode. Each used to end in struct.error, NotImplementedError and
    OverflowError; now the probe says no or the handler raises NotThisFormat or finishes."""
    from firmbom.extract.base import ExtractContext, NotThisFormat
    from firmbom.extract.registry import by_name
    p = tmp_path / "in.bin"
    p.write_bytes((Path(__file__).parent / "fixtures" / "hard" / name).read_bytes())
    h = by_name(handler)
    with open(p, "rb") as f:
        m = h.probe(f, 0, p.stat().st_size)
    if m is None:
        return
    ctx = ExtractContext(BlobStore(tmp_path / "store"), Limits(), tmp_path / "work")
    try:
        h.extract(p, 0, m.length, ctx, m)
    except NotThisFormat:
        pass