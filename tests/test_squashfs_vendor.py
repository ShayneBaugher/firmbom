"""Vendor SquashFS 2.x/3.x variants (squashfs_legacy.py): the vendor magic table, the byte-order trial, the
5-byte-header LZMA block, and a metadata span that starts in one block and reaches into the next.

No vendor image is committed. The image tests rewrite only the four magic bytes of the real mksquashfs 3.4
fixtures in tests/fixtures/squashfs_legacy/ (sq31-le-zlib.sqsh, sq31-be-zlib.sqsh). The vendor LZMA block is
tested with streams encoded by liblzma (the lzma module). See tests/fixtures/squashfs_vendor/README.md.
"""

from __future__ import annotations

import io
import lzma
import stat
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import squashfs_legacy as sl

FIX = Path(__file__).parent / "fixtures" / "squashfs_legacy"
LE_IMAGE = FIX / "sq31-le-zlib.sqsh"
BE_IMAGE = FIX / "sq31-be-zlib.sqsh"
VENDOR_MAGICS = ["shsq", "qshs", "sqlz", "tqsh", "hsqt"]
LZMA_PROPS = [(3, 0, 2), (0, 2, 0), (1, 2, 1)]


def _scan(work: Path, path: Path):
    return Extractor(work).scan(path)


def _nodes(tree) -> dict[str, tuple]:
    out = {}
    for n in tree.nodes:
        if n.root is not None and n.rel is not None:
            out[n.rel.lstrip("/")] = (n.kind, n.size, getattr(n, "sha256", None), n.link_target,
                                      stat.S_IMODE(n.mode or 0))
    return out


def _with_magic(tmp_path: Path, src: Path, magic: bytes) -> Path:
    data = bytearray(src.read_bytes())
    assert bytes(data[:4]) in (b"hsqs", b"sqsh")
    data[:4] = magic
    out = tmp_path / f"{magic.decode()}-{src.name}"
    out.write_bytes(bytes(data))
    return out


def _superblock(be: bool = False, **kw) -> sl.Super:
    fields = dict(major=3, minor=0, be=be, inodes=1, block_size=4096, block_log=12, fragments=0, flags=0,
                  root_block=0, root_off=0, bytes_used=100, inode_table=0, dir_table=0, frag_table=0)
    fields.update(kw)
    return sl.Super(**fields)


def _hdr5_block(data: bytes, lc: int, lp: int, pb: int, dict_size: int = 1 << 16) -> bytes:
    """Vendor block layout: properties byte, 32-bit dictionary size, raw LZMA1 stream (no size field)."""
    props = (pb * 5 + lp) * 9 + lc
    stream = lzma.compress(data, format=lzma.FORMAT_RAW,
                           filters=[{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": dict_size}])
    return bytes([props]) + struct.pack("<I", dict_size) + stream


def _text(lines: int) -> bytes:
    return b"".join(b"Acme router rootfs record %05d\n" % i for i in range(lines))


# ---------------------------------------------------------------- image level

@pytest.mark.parametrize("magic", VENDOR_MAGICS)
@pytest.mark.parametrize("base", [LE_IMAGE, BE_IMAGE], ids=["le", "be"])
def test_vendor_magic_reads_like_the_standard_image(tmp_path, base, magic):
    ref = _nodes(_scan(tmp_path / f"ref-{base.name}", base))
    assert ref, "the reference image must list entries"
    img = _with_magic(tmp_path, base, magic.encode())
    tree = _scan(tmp_path / f"vendor-{magic}-{base.name}", img)
    assert tree.nodes[0].fmt == "squashfs", tree.nodes[0].fmt
    assert _nodes(tree) == ref


def test_vendor_magic_on_garbage_is_not_squashfs(tmp_path):
    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"shsq" + bytes((i * 37) % 256 for i in range(4000)))
    tree = _scan(tmp_path / "junk-work", junk)
    assert not any(n.fmt == "squashfs" for n in tree.nodes)


# ---------------------------------------------------------------- superblock and byte order

def _head_and_size(path: Path, magic: bytes) -> tuple[bytes, int]:
    data = path.read_bytes()
    return magic + data[4:128], len(data)


def test_shsq_is_little_endian_and_qshs_big_endian():
    head, size = _head_and_size(LE_IMAGE, b"shsq")
    sb = sl.parse_superblock(head, size)
    assert sb.be is False and sb.major == 3
    head, size = _head_and_size(BE_IMAGE, b"qshs")
    sb = sl.parse_superblock(head, size)
    assert sb.be is True and sb.major == 3


def test_byte_order_is_taken_from_the_superblock_not_the_magic():
    # a big-endian image under the little-endian-first magic: the LE parse is insane, so BE is used
    head, size = _head_and_size(BE_IMAGE, b"shsq")
    assert sl.parse_superblock(head, size).be is True
    head, size = _head_and_size(LE_IMAGE, b"qshs")
    assert sl.parse_superblock(head, size).be is False


def test_trial_rejects_a_superblock_whose_first_block_does_not_decode():
    head, size = _head_and_size(LE_IMAGE, b"shsq")
    with pytest.raises(sl._Bad):
        sl.parse_superblock(head, size, trial=lambda sb: False)


def test_magic_table_keeps_the_standard_magics_single_order():
    assert sl.MAGIC_ORDER[b"hsqs"] == (False,)
    assert sl.MAGIC_ORDER[b"sqsh"] == (True,)
    for m in VENDOR_MAGICS:
        assert len(sl.MAGIC_ORDER[m.encode()]) == 2


# ---------------------------------------------------------------- vendor LZMA block

@pytest.mark.parametrize("lc,lp,pb", LZMA_PROPS)
def test_hdr5_block_round_trips(lc, lp, pb):
    data = _text(200)
    payload = _hdr5_block(data, lc, lp, pb)
    assert sl._lzma_hdr5_decode(payload, sl.MAX_META, None) == data
    assert sl._lzma_hdr5_decode(payload, len(data), len(data)) == data


def test_hdr5_block_with_a_larger_expected_length_is_rejected():
    data = _text(50)
    payload = _hdr5_block(data, 3, 0, 2)
    with pytest.raises(sl._Bad):
        sl._lzma_hdr5_decode(payload, len(data) + 10, len(data) + 10)


def test_hdr5_rejects_short_header_and_bad_properties():
    with pytest.raises(sl._Bad):
        sl._lzma_hdr5_decode(b"\x5d\x00\x00", sl.MAX_META, None)
    with pytest.raises(sl._Bad):
        sl._lzma_hdr5_decode(bytes([225]) + b"\x00" * 16, sl.MAX_META, None)


def test_hdr5_is_tried_after_the_standard_codecs_and_then_sticks():
    data = _text(120)
    payload = _hdr5_block(data, 3, 0, 2)
    rd = sl._Reader(io.BytesIO(b""), 0, 0, _superblock())
    assert rd._decode(payload, sl.MAX_META, None) == data
    assert rd.order[0] == "lzma-hdr5"


# ---------------------------------------------------------------- metadata span across blocks

def test_span_follows_an_offset_past_the_end_of_its_block():
    b1 = bytes((i * 7) % 256 for i in range(sl.MAX_META))
    b2 = b"0123456789abcdefgh"
    img = struct.pack("<H", 0x8000 | len(b1)) + b1 + struct.pack("<H", 0x8000 | len(b2)) + b2
    rd = sl._Reader(io.BytesIO(img), 0, len(img), _superblock())
    # an inode that starts near the end of block 1 has its block list in block 2
    assert rd._span(0, sl.MAX_META + 8, 6) == b2[8:14]
    assert rd._span(0, sl.MAX_META, 4) == b2[0:4]
    assert rd._span(0, sl.MAX_META - 2, 4) == b1[-2:] + b2[0:2]
