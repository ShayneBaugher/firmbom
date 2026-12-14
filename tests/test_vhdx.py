"""VHDX expansion: dynamic image built in code, differencing report, hostile headers."""

import struct
import uuid
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.vhdx import G_BAT, G_META, G_PARAMS, G_SIZE, G_LSECT

MB = 1 << 20


def make_vhdx(blocks, vsize=3 * MB, parent=False):
    """blocks: {index: bytes} fully present payload blocks of 1 MiB."""
    img = bytearray(4 * MB + len(blocks) * MB)
    img[0:8] = b"vhdxfile"
    img[64 * 1024:64 * 1024 + 4] = b"head"
    img[128 * 1024:128 * 1024 + 4] = b"head"
    rt = bytearray(65536)
    rt[:4] = b"regi"
    struct.pack_into("<II", rt, 8, 2, 0)
    for i, (g, off, ln) in enumerate(((G_BAT, 2 * MB, MB), (G_META, MB, MB))):
        rt[16 + 32 * i:32 + 32 * i] = g.bytes_le
        struct.pack_into("<QII", rt, 32 + 32 * i, off, ln, 1)
    img[192 * 1024:192 * 1024 + 65536] = rt
    items = {G_PARAMS: struct.pack("<II", MB, 2 if parent else 0), G_SIZE: struct.pack("<Q", vsize),
             G_LSECT: struct.pack("<I", 512)}
    meta = bytearray(MB)
    meta[:8] = b"metadata"
    struct.pack_into("<H", meta, 10, len(items))
    pos = 64 * 1024
    for i, (g, d) in enumerate(items.items()):
        meta[32 + 32 * i:48 + 32 * i] = g.bytes_le
        struct.pack_into("<II", meta, 48 + 32 * i, pos, len(d))
        meta[pos:pos + len(d)] = d
        pos += len(d)
    img[MB:2 * MB] = meta
    bat = bytearray(MB)
    n = (vsize + MB - 1) // MB
    nxt = 4
    for i in range(n):
        if i in blocks:
            struct.pack_into("<Q", bat, 8 * i, (nxt << 20) | 6)
            img[nxt * MB:nxt * MB + MB] = blocks[i].ljust(MB, b"\0")
            nxt += 1
    img[2 * MB:3 * MB] = bat
    return bytes(img[:nxt * MB])


def _disk(tmp_path, blob):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / "d.vhdx"
    p.write_bytes(blob)
    tree = Extractor(tmp_path / "w").scan(p)
    return tree, [n for n in tree.nodes if n.path.endswith("/disk.raw") and n.sha256]


def test_dynamic_vhdx(tmp_path):
    a, b = b"first block " * 1000, b"third block " * 500
    tree, d = _disk(tmp_path, make_vhdx({0: a, 2: b}))
    assert len(d) == 1
    assert tree.blob_path(d[0]).read_bytes() == a.ljust(MB, b"\0") + bytes(MB) + b.ljust(MB, b"\0")


def test_differencing_reported(tmp_path):
    tree, d = _disk(tmp_path, make_vhdx({0: b"x" * 100}, parent=True))
    assert len(d) == 1
    assert tree.nodes[0].meta["format_info"]["vhdx"]["differencing"] is True


def test_hostile_vhdx(tmp_path):
    import random
    base = make_vhdx({0: b"y" * 300})
    rng = random.Random(4)
    for i in range(20):
        x = bytearray(base)
        for _ in range(rng.randint(1, 8)):
            k = rng.choice([rng.randrange(0, 300 * 1024), rng.randrange(MB, MB + 80 * 1024), rng.randrange(2 * MB, 2 * MB + 64)])
            x[k] = rng.randrange(256)
        p = tmp_path / f"c{i}.vhdx"
        p.write_bytes(bytes(x))
        tree = Extractor(tmp_path / f"w{i}").scan(p)
        assert not [e for e in tree.stats.errors if not str(e.get("error", "")).startswith(("NotThisFormat", "not "))]
    t, d = _disk(tmp_path / "t", base[:200 * 1024])
    assert not d
