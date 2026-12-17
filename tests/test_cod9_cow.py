"""Android COW (virtual A/B snapshot) files, version 2 and 3: parsed, decoded and written as a sparse image.

The fixtures were written by AOSP's own CowWriter; ``*.dump.txt`` is what AOSP's own CowReader printed for each (operation
type, block, data length and the SHA-256 of the decoded data); ``expected.json`` holds the SHA-256 of the image the writer
script describes (tests/fixtures/cod9/README.md).
"""

from __future__ import annotations

import hashlib
import io
import json
import lzma
import re
import struct
from pathlib import Path

import pytest

from firmbom.extract.codecs import CodecError, cow as C
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import cod9_cow as H

FIX = Path(__file__).parent / "fixtures" / "cod9" / "cow"
META = json.loads((FIX / "expected.json").read_text())
NAMES = sorted(META["files"])


def load(name: str) -> bytes:
    return lzma.decompress((FIX / (name + ".xz")).read_bytes())


def parse(data: bytes) -> C.Cow:
    return C.parse(lambda off, n: data[off:off + n], len(data))


@pytest.mark.parametrize("name", NAMES)
def test_operations_and_data_equal_aosp_reader(name):
    data = load(name)
    cow = parse(data)
    dump = [ln for ln in (FIX / (name + ".dump.txt")).read_text().splitlines() if ln.startswith("op ")]
    ops = [o for o in cow.ops if o.type not in (C.CLUSTER, C.FOOTER, C.SEQUENCE)]
    assert len(ops) in (len(dump), len(dump) - 1)  # AOSP's iterator also lists the trailing cluster operation of version 2
    replaced = 0
    for o, line in zip(ops, dump):
        m = re.match(r"op type=(\d+) new_block=(\d+) data_length=(\d+)(?: cbits=\d+)?(?: read=(-?\d+) sha=([0-9a-f]+))?", line)
        assert (int(m.group(1)), int(m.group(2)), int(m.group(3))) == (o.type, o.new_block, o.data_length)
        if o.type == C.REPLACE:
            out = C.decode(cow, o, data[o.source:o.source + o.data_length])
            assert len(out) == int(m.group(4)) and hashlib.sha256(out).hexdigest() == m.group(5)
            replaced += 1
    assert replaced > 0


@pytest.mark.parametrize("name", NAMES)
def test_scan_writes_the_sparse_image_of_the_carried_blocks(tmp_path, name):
    p = tmp_path / name
    p.write_bytes(load(name))
    w = tmp_path / "w"
    w.mkdir()
    tree = Extractor(w).scan(p)
    simg = [n for n in tree.nodes if n.path.endswith("/blocks.simg")]
    raws = [n for n in tree.nodes if n.path.endswith("/blocks.raw")]
    assert len(simg) == 1 and len(raws) == 1
    raw = tree.blob_path(raws[0]).read_bytes()
    assert len(raw) == META["image_blocks"] * 4096
    assert hashlib.sha256(raw).hexdigest() == META["expected_image_sha256"]
    root = tree.nodes[0]
    assert root.fmt == "android-cow"
    info = root.meta["format_info"]
    assert info["cow_replaced_blocks"] == 36 and info["cow_zero_blocks"] == 8
    assert any("DONT_CARE" in str(x) for x in root.meta["warnings"])


def test_simple_counts_and_complete_flag():
    cow = parse(load("v2_gz_4096.cow"))
    assert cow.version == 2 and cow.complete and cow.block_size == 4096
    cow3 = parse(load("v3_zstd_65536.cow"))
    assert cow3.version == 3 and cow3.algo == 4
    assert sorted({o.factor for o in cow3.ops if o.type == C.REPLACE}) == [2, 3, 4]  # 16, 32 and 64 KiB units


def test_probe_header_only_and_noise():
    h = H.Cod9Cow()
    data = load("v3_lz4_16384.cow")
    m = h.probe(io.BytesIO(data), 0, len(data))
    assert m is not None and m.info["version"] == 3
    noise = C.MAGIC + bytes(range(256)) * 4
    assert h.probe(io.BytesIO(noise), 0, len(noise)) is None
    v1 = bytearray(data[:C.H3])
    struct.pack_into("<H", v1, 8, 1)
    assert h.probe(io.BytesIO(bytes(v1)), 0, len(v1)) is None


def test_hostile_files_are_refused_not_decoded():
    good = load("v3_gz_16384.cow")
    for cut in (0, 20, 60, 100):
        with pytest.raises(CodecError):
            parse(good[:cut])
    for cut in (len(good) // 3, 2 * len(good) // 3):  # table intact, data cut: the parser checks the data span
        with pytest.raises(CodecError):
            parse(good[:cut])
    bad = bytearray(good)
    struct.pack_into("<Q", bad, 38 + 20, 1 << 62)  # an absurd op_count_max
    with pytest.raises(CodecError):
        parse(bytes(bad))
    v2 = load("v2_gz_4096.cow")
    bad = bytearray(v2)
    struct.pack_into("<I", bad, 20, 1000)  # block size not a power of two
    with pytest.raises(CodecError):
        parse(bytes(bad))
    cow = parse(v2)
    op = next(o for o in cow.ops if o.type == C.REPLACE)
    with pytest.raises(CodecError):  # damaged compressed data never decodes to guessed bytes
        C.decode(cow, op, v2[op.source:op.source + op.data_length][:-4] + b"\xff\xff\xff\xff")


def test_damaged_operation_is_left_out_not_guessed(tmp_path):
    data = bytearray(load("v3_gz_16384.cow"))
    cow = parse(bytes(data))
    victim = next(o for o in cow.ops if o.type == C.REPLACE and o.new_block == 0)
    for i in range(victim.source + 8, victim.source + 40):
        data[i] ^= 0xFF
    p = tmp_path / "damaged.cow"
    p.write_bytes(bytes(data))
    w = tmp_path / "w"
    w.mkdir()
    tree = Extractor(w).scan(p)
    root = tree.nodes[0]
    assert root.meta["format_info"]["cow_unreadable_ops"] >= 1
    raw = next(tree.blob_path(n).read_bytes() for n in tree.nodes if n.path.endswith("/blocks.raw"))
    assert raw[:4 * 4096] == bytes(4 * 4096)  # the blocks of the damaged operation are DONT_CARE, i.e. zeros, not wrong data
