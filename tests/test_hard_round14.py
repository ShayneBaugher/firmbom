"""Hostile-input limits for the round 13 readers (harden lane, round 14): KCD and XAR XML, bsdiff streams and
operations of an Android delta payload.

Same helpers and promises as ``test_hard_round4.py``; nothing large is committed."""

from __future__ import annotations

import bz2
import io
import struct
import tracemalloc

import pytest
import test_hard_round4 as R4

from firmbom.extract.handlers import eng13_bspatch as bsp
from firmbom.extract.handlers import eng13_payloaddelta as pd

KCD_HEAD = (b'<?xml version="1.0"?><NetworkDefinition xmlns="http://kayak.2codeornot2code.org/1.0">'
            b'<Document name="a" version="1"/>')


def test_kcd_nested_deeper_than_the_limit_is_typed(tmp_path):
    depth = 30000
    doc = KCD_HEAD + b"<Bus name='b'>" * depth + b"</Bus>" * depth + b"</NetworkDefinition>"
    tree, secs = R4.run(tmp_path, doc, "a.kcd")
    R4.check(tree, secs, "kcd deep", 15.0)
    assert [e["error"] for e in tree.stats.errors] == ["NotThisFormat: XML nested deeper than 256 levels"]


def test_kcd_still_opens_a_normal_file(tmp_path):
    doc = (KCD_HEAD + b'<Node id="1" name="N"/><Bus name="b"><Message id="0x1" name="M" length="8">'
           b'<Signal name="S" offset="0" length="8"/></Message></Bus></NetworkDefinition>')
    tree, secs = R4.run(tmp_path, doc, "a.kcd")
    assert any(n.fmt == "kcd" for n in tree.nodes)


def _offt(x: int) -> bytes:
    return struct.pack("<Q", x if x >= 0 else (-x) | (1 << 63))


def _bs(ctrl, diff_c: bytes, new: int) -> bytes:
    c = bz2.compress(b"".join(_offt(a) + _offt(b) + _offt(z) for a, b, z in ctrl))
    return b"BSDIFF40" + _offt(len(c)) + _offt(len(diff_c)) + _offt(new) + c + diff_c + bz2.compress(b"")


class _Stop(Exception):
    pass


def test_bsdiff_diff_stream_is_not_decoded_ahead_of_its_consumer():
    """A 200 KB-class bzip2 diff stream of 300 MiB of zeros: the reader held all of it (800 MB peak for 400 MiB)
    because it decoded a whole 64 KiB input chunk at once. It now asks the decoder for what the control entry needs."""
    n = 300 << 20
    patch = _bs([(n, 0, 0)], bz2.compress(bytes(n), 9), n)
    got = [0]

    def write(b: bytes) -> None:
        got[0] += len(b)
        if got[0] > (8 << 20):
            raise _Stop

    tracemalloc.start()
    try:
        with pytest.raises(_Stop):
            bsp.apply(io.BytesIO(b""), 0, patch, write)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 64 << 20, peak


def test_bsdiff_brotli_stream_is_not_decoded_ahead_of_its_consumer():
    brotli = pytest.importorskip("brotli")
    n = 200 << 20
    dz = brotli.compress(bytes(n), quality=5)
    ctrl = bz2.compress(_offt(n) + _offt(0) + _offt(0))
    patch = b"BSDF2\x01\x02\x01" + _offt(len(ctrl)) + _offt(len(dz)) + _offt(n) + ctrl + dz + bz2.compress(b"")
    got = [0]

    def write(b: bytes) -> None:
        got[0] += len(b)
        if got[0] > (8 << 20):
            raise _Stop

    tracemalloc.start()
    try:
        with pytest.raises(_Stop):
            bsp.apply(io.BytesIO(b""), 0, patch, write)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 64 << 20, peak


def test_bsdiff_stream_decoded_in_pieces_gives_the_same_bytes():
    old = bytes(range(256)) * 40
    diff = bytes([3] * 5000)
    patch = _bs([(5000, 0, 0)], bz2.compress(diff), 5000)
    out = bytearray()
    bsp.apply(io.BytesIO(old), len(old), patch, out.extend)
    assert bytes(out) == bytes((a + 3) & 255 for a in old[:5000])


def test_bsdiff_idle_control_entries_end_fast():
    """4 M entries of (0, 0, 0) took 19 s of Python loop; the entries that produce nothing are now counted."""
    patch = _bs([(0, 0, 0)] * (1 << 20), bz2.compress(b""), 1)
    with pytest.raises(bsp.PatchError, match="produce nothing"):
        bsp.apply(io.BytesIO(b""), 0, patch, lambda b: None)


def _op(src, dst, dst_len=None):
    return {"type": pd.OP_SOURCE_BSDIFF, "src_ext": src, "dst": dst, "dst_len": dst_len}


def _apply(op, patch=b"", base=b"0" * 4096):
    return pd.apply(_Ctx(), op, lambda: patch, io.BytesIO(base), len(base), 4096, io.BytesIO(), pd.Path("."))


class _Ctx:
    def check(self):
        pass


def test_delta_patch_claiming_more_than_the_destination_is_refused_before_it_runs():
    patch = _bs([(1, 0, 0)], bz2.compress(b"x"), 1 << 50)
    with pytest.raises(ValueError, match="new size"):
        _apply(_op([(0, 1)], [(0, 1)]), patch)


def test_delta_source_extent_of_a_trillion_blocks_is_refused():
    for t in (pd.OP_SOURCE_COPY, pd.OP_SOURCE_BSDIFF):
        op = _op([(0, 1 << 40)], [(0, 1)])
        op["type"] = t
        with pytest.raises(ValueError, match="far larger"):
            _apply(op, _bs([(1, 0, 0)], bz2.compress(b"x"), 4096))
    hole = _op([((1 << 64) - 1, 1 << 40)], [(0, 1)])
    hole["type"] = pd.OP_SOURCE_COPY
    with pytest.raises(ValueError, match="far larger"):
        _apply(hole)


def test_delta_copy_still_applies():
    op = _op([(0, 1)], [(0, 1)])
    op["type"] = pd.OP_SOURCE_COPY
    assert _apply(op) == (0, 0)


# ---- JFFS2 typed-candidate walk -------------------------------------------------------------------------------------


def test_jffs2_walk_over_sixteen_mib_of_typed_candidates_is_bounded_by_work(tmp_path):
    """4 M candidates of ``85 19 01 e0`` each cost a header test (29 s in the walks that have no gap stop). After 65,536
    candidates in a row that are not nodes the walk ends; the nodes before the noise are all found."""
    import time
    from pathlib import Path

    from firmbom.extract.handlers import fs_b
    fix = Path(__file__).parent / "fixtures" / "fs_b" / "jffs2_le.img"
    j = fix.read_bytes().rstrip(b"\xff")
    j += b"\0" * ((-len(j)) % 4)
    blob = j + b"\x85\x19\x01\xe0" * ((16 << 20) // 4)
    img = tmp_path / "t.bin"
    img.write_bytes(blob)
    clean = tmp_path / "c.bin"
    clean.write_bytes(j)
    t0 = time.time()
    with open(img, "rb") as f, open(clean, "rb") as g:
        got = list(fs_b._j_nodes(f, 0, len(blob)))
        want = list(fs_b._j_nodes(g, 0, len(j)))
    assert time.time() - t0 < 8.0
    assert got == want and len(want) > 4
