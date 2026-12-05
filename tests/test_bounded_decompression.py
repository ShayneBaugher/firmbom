"""Decompression inside container handlers is bounded by what the container declares, not by what the compressed
bytes can expand to: 7z coders decode in OUT_STEP pieces, a VMDK grain decodes at most one grain, a QNX imagefs
block at most MAX_BLOCK_OUT, PyInstaller entries stream up to their declared size and PYZ modules share an
in-memory cap. Each bomb below is small on disk and would inflate to hundreds of MiB in one call."""
from __future__ import annotations

import bz2
import io
import lzma
import marshal
import struct
import tracemalloc
import zlib

import pytest

from firmbom.extract.handlers import pyinstaller, qnx, sevenzip

BOMB_OUT = 512 << 20  # each bomb inflates to 512 MiB
MAX_PEAK = 64 << 20


def _deflate_raw(n: int) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    out, left = [], n
    block = b"\x00" * (16 << 20)
    while left:
        k = min(left, len(block))
        out.append(c.compress(block[:k]))
        left -= k
    return b"".join(out) + c.flush()


def _peak(fn):
    tracemalloc.start()
    try:
        result = fn()
        return result, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


@pytest.fixture(scope="module")
def zlib_bomb():
    c = zlib.compressobj(9)
    return c.compress(b"\x00" * BOMB_OUT) + c.flush()


# ------------------------------------------------------------------------------------------------- 7z
@pytest.mark.parametrize("cid,make", [
    (sevenzip.DEFLATE, lambda n: _deflate_raw(n)),
    (sevenzip.BZIP2, lambda n: bz2.compress(b"\x00" * n, 9)),
], ids=["deflate", "bzip2"])
def test_7z_folder_decodes_in_bounded_steps(cid, make):
    packed = make(BOMB_OUT)
    folder = sevenzip._Folder(coders=[sevenzip._Coder(cid, 1, 1, b"")], binds=[], packed=[0], unpack_sizes=[4096])
    out = io.BytesIO()
    written, peak = _peak(lambda: sevenzip._decode_folder(io.BytesIO(packed), 0, folder, 0, len(packed), out,
                                                           limit=1 << 30))
    assert written == 4096 and out.getvalue() == b"\x00" * 4096
    assert peak < MAX_PEAK, f"{peak >> 20} MiB"


def test_7z_lzma_steps_match_one_shot_output():
    data = bytes(range(256)) * 40_000  # 10 MiB, several OUT_STEP pieces
    filters = [{"id": lzma.FILTER_LZMA2, "preset": 1}]
    packed = lzma.compress(data, format=lzma.FORMAT_RAW, filters=filters)
    feed = sevenzip._stepped(lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters))
    pieces = list(feed(packed))
    assert b"".join(pieces) == data
    assert max(len(p) for p in pieces) <= sevenzip.OUT_STEP


# ------------------------------------------------------------------------------------------------ QNX
def test_qnx_zlib_block_past_the_cap_is_an_error(zlib_bomb):
    def run():
        with pytest.raises(ValueError, match="inflates past"):
            qnx._inflate_block(zlib_bomb)

    _, peak = _peak(run)
    assert peak < MAX_PEAK, f"{peak >> 20} MiB"


def test_qnx_zlib_block_normal_and_truncated():
    data = b"imagefs block " * 4000
    assert qnx._inflate_block(zlib.compress(data)) == data
    with pytest.raises(zlib.error):
        qnx._inflate_block(zlib.compress(data)[:-10])


# ---------------------------------------------------------------------------------------- PyInstaller
def _pyz(entries: list[tuple[str, int, bytes]]) -> bytes:
    """PYZ with the given (name, typecode, compressed blob) entries; blobs may repeat (overlapping TOC)."""
    body, toc, seen = b"", [], {}
    for name, typ, blob in entries:
        if blob not in seen:
            seen[blob] = 12 + len(body)
            body += blob
        toc.append((name.encode(), (typ, seen[blob], len(blob))))
    toc_off = 12 + len(body)
    return b"PYZ\0" + b"\x00" * 4 + struct.pack("!i", toc_off) + body + marshal.dumps(toc)


def test_pyz_modules_share_an_in_memory_cap(zlib_bomb):
    good = zlib.compress(b"code object")
    data = _pyz([("ok", 0, good)] + [(f"bomb{i}", 0, zlib_bomb) for i in range(8)])
    mods, peak = _peak(lambda: pyinstaller.pyz_modules(data, max_out=1 << 20))
    assert [m[0] for m in mods] == ["ok"]
    assert peak < MAX_PEAK, f"{peak >> 20} MiB"


def test_pyz_modules_normal_and_truncated():
    data = _pyz([("a", 0, zlib.compress(b"A" * 100)), ("pkg", 1, zlib.compress(b"P" * 50)),
                 ("cut", 0, zlib.compress(b"C" * 1000)[:-6])])
    assert pyinstaller.pyz_modules(data) == [("a", False, b"A" * 100), ("pkg", True, b"P" * 50)]
