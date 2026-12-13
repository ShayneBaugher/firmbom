"""Unix compress (.Z), Snappy framing, Pack200 and UPX reporting."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import compress_extra as ce

FIX = Path(__file__).parent / "fixtures" / "compress"


def ctx_for(tmp: Path) -> ExtractContext:
    return ExtractContext(BlobStore(tmp / "blobs"), Limits(), tmp)


def run(handler, path: Path, tmp: Path):
    ctx = ctx_for(tmp)
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        m = handler.probe(f, 0, size)
    assert m is not None
    handler.extract(path, 0, m.length, ctx, m)
    return ctx


def test_unlzw_iso_fixture():
    d = (FIX / "test_read_format_iso.iso.Z").read_bytes()
    out = ce.unlzw(d[3:], d[2] & 31, bool(d[2] & 0x80), 1 << 30)
    assert len(out) == 98304 and out[:32768] == bytes(32768) and out[0x8001:0x8006] == b"CD001"


def test_unlzw_tar_fixtures():
    for n, size in (("test_compat_uudecode_large.tar.Z", 133632), ("test_compat_mac-2.tar.Z", 10240)):
        d = (FIX / n).read_bytes()
        out = ce.unlzw(d[3:], d[2] & 31, bool(d[2] & 0x80), 1 << 30)
        assert len(out) == size and out[257:262] == b"ustar" or out[257:262] == b"ustar"


def test_scan_extracts_tar_inside_Z(tmp_path):
    src = tmp_path / "pkg.tar.Z"
    src.write_bytes((FIX / "test_compat_mac-2.tar.Z").read_bytes())
    tree = Extractor(tmp_path / "w").scan(src)
    assert any(n.path.endswith("/myfile") for n in tree.nodes), [n.path for n in tree.nodes]


def test_Z_truncated_and_garbage_do_not_crash(tmp_path):
    d = (FIX / "test_compat_uudecode_large.tar.Z").read_bytes()
    for cut in (4, 100, 5000, len(d) // 2):
        try:
            ce.unlzw(d[3:cut], d[2] & 31, True, 1 << 30)
        except ce.LzwError:
            pass
    with pytest.raises(ce.LzwError):
        ce.unlzw(bytes([0xFF] * 40), 16, True, 1 << 20)


def test_Z_output_limit():
    d = (FIX / "test_read_format_iso.iso.Z").read_bytes()
    with pytest.raises(ce.LzwError):
        ce.unlzw(d[3:], d[2] & 31, True, 1000)


def snappy_literal(b: bytes) -> bytes:
    assert len(b) < 60
    return bytes([(len(b) - 1) << 2]) + b


def varint(n: int) -> bytes:
    out = b""
    while True:
        c = n & 0x7F
        n >>= 7
        out += bytes([c | (0x80 if n else 0)])
        if not n:
            return out


def test_snappy_raw_block_with_copies():
    # "abcd" literal, copy 8 bytes from offset 4 (overlapping), copy-1 element
    raw = varint(4 + 8 + 5) + snappy_literal(b"abcd") + bytes([((8 - 1) << 2) | 2]) + struct.pack("<H", 4) \
        + bytes([((5 - 4) << 2) | 1, 4])
    assert ce.snappy_decompress(raw) == b"abcd" + b"abcdabcd" + b"abcda"


def test_snappy_rejects_bad_offsets():
    with pytest.raises(ce.SnappyError):
        ce.snappy_decompress(varint(8) + snappy_literal(b"ab") + bytes([((6 - 1) << 2) | 2]) + struct.pack("<H", 9))
    with pytest.raises(ce.SnappyError):
        ce.snappy_decompress(varint(1 << 40) + b"\x00")


def framed(chunks: list[bytes]) -> bytes:
    out = ce.SNAPPY_ID
    for c in chunks:
        out += c
    return out


def chunk(kind: int, payload: bytes) -> bytes:
    return bytes([kind]) + len(payload).to_bytes(3, "little") + payload


def test_snappy_framed_handler(tmp_path):
    text = b"hello snappy framing " * 2
    comp = varint(len(text)) + snappy_literal(text[:30]) + bytes([((len(text) - 30 - 1) << 2) | 2]) + struct.pack("<H", 21)
    assert ce.snappy_decompress(comp) == text
    crc = ce._masked(ce.crc32c(text))
    data = framed([chunk(0, struct.pack("<I", crc) + comp), chunk(1, struct.pack("<I", ce._masked(ce.crc32c(b"tail"))) + b"tail")])
    p = tmp_path / "x.sz"
    p.write_bytes(data)
    ctx = run(ce.SnappyFramed(), p, tmp_path)
    (e,) = [e for e in ctx.entries.values() if e.kind == "file"]
    assert ctx.store.path(e.sha256).read_bytes() == text + b"tail"
    assert not ctx.warnings


def test_snappy_framed_bad_crc_reported(tmp_path):
    data = framed([chunk(1, struct.pack("<I", 12345) + b"tail")])
    p = tmp_path / "bad.sz"
    p.write_bytes(data)
    ctx = run(ce.SnappyFramed(), p, tmp_path)
    assert any("CRC" in w for w in ctx.warnings)


def test_crc32c_known_value():
    assert ce.crc32c(b"123456789") == 0xE3069283


def test_pack200_reported(tmp_path):
    p = tmp_path / "x.pack"
    p.write_bytes(b"\xca\xfe\xd0\x0d" + bytes([7, 150]) + bytes(100))
    ctx = run(ce.Pack200(), p, tmp_path)
    assert ctx.entries["pack200"].kind == "other" and any("Pack200" in w for w in ctx.warnings)


def test_upx_packed_executable_reported(tmp_path):
    hdr = b"UPX!" + bytes([13, 12, 3, 8]) + struct.pack("<IIIII", 1, 2, 5000, 1000, 5000) + bytes([0, 0, 0, 0])
    body = b"\x7fELF" + bytes(200) + hdr + bytes(1000)
    p = tmp_path / "packed"
    p.write_bytes(body)
    ctx = run(ce.UpxPacked(), p, tmp_path)
    assert ctx.meta["upx"]["method"] == "NRV2B-8"
    assert any("UPX" in w for w in ctx.warnings)
    tree = Extractor(tmp_path / "w").scan(p)
    assert any(n.path.endswith("upx-packed") for n in tree.nodes)
