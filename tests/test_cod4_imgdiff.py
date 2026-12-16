"""imgdiff (IMGDIFF2): named with its chunk statistics. Built from the documented layout (no tool writes it here), with
real bsdiff patches (fixtures/cod4/bsdiff) as the chunk patches: not verified on a real sample."""

from __future__ import annotations

import io
import struct
from pathlib import Path

from test_cod_support import scan_bytes

from firmbom.extract.handlers import cod4_imgdiff as I

FIX = Path(__file__).parent / "fixtures" / "cod4" / "bsdiff"
P40 = (FIX / "p40.patch").read_bytes()


def build(chunks):
    """chunks: ('normal', src_start, src_len), ('deflate', src_start, src_len), ('raw', data)."""
    head = bytearray(b"IMGDIFF2" + struct.pack("<I", len(chunks)))
    sizes = {"normal": 4 + 24, "deflate": 4 + 60}
    table = sum(sizes.get(c[0], 8 + len(c[1]) if c[0] == "raw" else 0) for c in chunks)
    patch_at = 12 + table
    body = bytearray()
    for c in chunks:
        if c[0] == "raw":
            head += struct.pack("<Ii", 3, len(c[1])) + c[1]
            continue
        off = patch_at + len(body)
        body += P40
        if c[0] == "normal":
            head += struct.pack("<Iqqq", 0, c[1], c[2], off)
        else:
            head += struct.pack("<Iqqq", 2, c[1], c[2], off) + struct.pack("<qq", c[2] * 2, 4096)
            head += struct.pack("<5i", 6, 8, -15, 8, 0)
    return bytes(head + body)


def test_chunk_table_is_walked_and_named(tmp_path):
    data = build([("normal", 0, 1000), ("raw", b"literal bytes"), ("deflate", 2000, 500)])
    m = I.Cod4Imgdiff().probe(io.BytesIO(data), 0, len(data))
    assert m.info["chunks"] == 3 and m.info["raw_bytes"] == 13 and m.info["patched_chunks"] == 2
    assert m.info["base_min_size"] == 2500
    tree = scan_bytes(tmp_path, "boot.imgdiff", data)
    assert tree.nodes[0].fmt == "imgdiff"
    assert any("not applied" in w for w in tree.nodes[0].meta["warnings"])


def test_bad_tables_are_not_imgdiff():
    good = build([("normal", 0, 1000), ("raw", b"xx")])
    h = I.Cod4Imgdiff()
    assert h.probe(io.BytesIO(good[:20]), 0, 20) is None  # cut in the table
    bad = bytearray(good)
    struct.pack_into("<q", bad, 12 + 4 + 16, 5)  # patch offset inside the table
    assert h.probe(io.BytesIO(bytes(bad)), 0, len(bad)) is None
    bad = bytearray(good)
    struct.pack_into("<I", bad, 12, 7)  # unknown chunk type
    assert h.probe(io.BytesIO(bytes(bad)), 0, len(bad)) is None
    bad = bytearray(good)
    struct.pack_into("<I", bad, 8, 1 << 30)  # absurd chunk count
    assert h.probe(io.BytesIO(bytes(bad)), 0, len(bad)) is None
    noise = b"IMGDIFF2" + bytes(range(256)) * 8
    assert h.probe(io.BytesIO(noise), 0, len(noise)) is None
