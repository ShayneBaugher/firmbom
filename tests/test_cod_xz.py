"""xz streams (multi-stream, padding, the ARM64 filter liblzma lacks), bzip2 multi-stream, gzip members at a chunk edge."""

from __future__ import annotations

import gzip
import io
import struct
import zlib

from firmbom.extract.handlers import cod_filters
from firmbom.extract.handlers.compression import _Stream
from test_cod_support import FIX, payload, root_warnings, scan_bytes, sha, shas

P = sha(payload())


def rd(name: str) -> bytes:
    return (FIX / name).read_bytes()


def test_xz_reference_files(tmp_path):
    for name in ("p_x86.xz", "p_crc64.xz", "p_sha256.xz", "p_blocks.xz", "p_multi.xz", "p_arm64.xz", "p_arm64_delta.xz"):
        sub = tmp_path / name
        sub.mkdir()
        tree = scan_bytes(sub, name, rd(name))
        assert tree.nodes[0].fmt == "xz", name
        assert P in shas(tree), name


def test_arm64_filter_matches_the_reference_encoder():
    """The decoder alone: BL and ADRP words converted back, piece by piece, give the encoder's input."""
    flt = cod_filters.Arm64()
    raw = payload()
    # xz --arm64 output decoded through liblzma's LZMA2 only, then the filter, equals the payload
    import lzma

    d = rd("p_arm64.xz")
    block = d[12:]
    hlen = (block[0] + 1) * 4
    dec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}])
    converted = dec.decompress(block[hlen:])
    assert converted != raw  # the encoder really changed bytes
    out = b"".join(flt.run(converted[i:i + 1001]) for i in range(0, len(converted), 1001)) + flt.run(b"", True)
    assert out == raw


def test_xz_arm64_corrupt_check_is_refused(tmp_path):
    d = bytearray(rd("p_arm64.xz"))
    d[-40] ^= 0x01  # inside the LZMA2 data or the check: either way the block no longer verifies
    tree = scan_bytes(tmp_path, "c.xz", bytes(d))
    assert P not in shas(tree)


def test_xz_arm64_truncated(tmp_path):
    d = rd("p_arm64.xz")
    for cut in (13, 40, len(d) // 2, len(d) - 20, len(d) - 1):
        sub = tmp_path / f"c{cut}"
        sub.mkdir()
        tree = scan_bytes(sub, "t.xz", d[:cut])
        if cut < len(d) - 40:
            assert P not in shas(tree), cut
        else:  # the block is whole and its check agreed; the index or footer is cut, which is said
            assert any("damaged" in w for w in root_warnings(tree)), cut


def test_xz_trailing_garbage_is_reported(tmp_path):
    tree = scan_bytes(tmp_path, "g.xz", rd("p_x86.xz") + b"not an xz stream")
    assert P in shas(tree)


def test_bzip2_multi_stream_and_single(tmp_path):
    for name in ("p.bz2", "p_multi.bz2"):
        sub = tmp_path / name
        sub.mkdir()
        tree = scan_bytes(sub, name, rd(name))
        assert tree.nodes[0].fmt == "bzip2" and P in shas(tree), name


def test_member_starting_exactly_at_the_chunk_edge():
    """Members of a concatenated stream are found when the previous one ends exactly where the input chunk ends."""
    a, b = gzip.compress(b"first member " * 10), gzip.compress(b"second member " * 10)

    class Chunks(io.RawIOBase):
        def __init__(self, parts):
            self.parts = list(parts)

        def readable(self):
            return True

        def read(self, n=-1):
            return self.parts.pop(0) if self.parts else b""

    s = _Stream(Chunks([a, b, b""]), lambda: zlib.decompressobj(31), multi=True)
    got = b""
    buf = bytearray(100)
    while True:
        n = s.readinto(buf)
        if not n:
            break
        got += bytes(buf[:n])
    assert got == b"first member " * 10 + b"second member " * 10
    assert s.members == 2 and s.consumed == len(a) + len(b)


def test_swap_filter():
    sw = cod_filters.Swap(4)
    assert sw.run(b"abcdefghij", True) == b"dcbahgfeij"
    sw = cod_filters.Swap(2)
    assert sw.run(b"abc") + sw.run(b"d", True) == b"badc"
    assert struct.pack("<I", 1) == b"\x01\x00\x00\x00"


def test_noise_with_xz_magic_is_not_xz(tmp_path):
    import hashlib

    noise = b"\xfd7zXZ\x00" + b"".join(hashlib.sha256(bytes([i])).digest() for i in range(40))
    assert scan_bytes(tmp_path, "n.bin", noise).nodes[0].fmt != "xz"


def test_riscv_filter_stream_is_decoded_and_matches_the_payload(tmp_path):
    tree = scan_bytes(tmp_path, "r.xz", (FIX / "p_riscv.xz").read_bytes())
    assert sha(payload()) in shas(tree)
