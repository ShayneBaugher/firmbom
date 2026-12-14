"""UDIF .dmg expansion (plist block tables, every chunk type we decode) and the Apple decompressors."""

import base64
import bz2
import plistlib
import struct
import zlib
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers._applecomp import AppleCompError, adc_decompress, lzfse_decompress, lzvn_decompress

LZVN_SAMPLE = bytes([0xE4]) + b"abcd" + bytes([0x28, 0x04]) + bytes([0x06]) + bytes(7)  # "abcd" + 8 copied bytes


def lzfse_wrap(lz: bytes, raw_n: int) -> bytes:
    return b"bvxn" + struct.pack("<II", raw_n, len(lz)) + lz + b"bvx$"


def make_dmg(chunks, start_sector=0, rsrc=False):
    """chunks: list of (type, sectors, payload_bytes|None) laid out from sector 0."""
    data = b""
    entries = b""
    sec = 0
    for typ, nsec, payload in chunks:
        coff = len(data)
        clen = len(payload) if payload is not None else 0
        if payload is not None:
            data += payload
        entries += struct.pack(">IIQQQQ", typ, 0, sec, nsec, coff, clen)
        sec += nsec
    entries += struct.pack(">IIQQQQ", 0xFFFFFFFF, 0, sec, 0, len(data), 0)
    mish = b"mish" + struct.pack(">IQQQII", 1, start_sector, sec, 0, 0, len(chunks) + 1)
    mish = mish.ljust(200, b"\0") + struct.pack(">I", len(chunks) + 1) + entries
    pl = plistlib.dumps({"resource-fork": {"blkx": [{"Name": "disk image (Apple_HFS : 1)", "ID": "0",
                                                      "Data": mish}]}}).strip()
    xml_off = len(data)
    trailer = bytearray(512)
    trailer[:4] = b"koly"
    struct.pack_into(">III", trailer, 4, 4, 512, 1)
    struct.pack_into(">QQ", trailer, 24, 0, len(data))
    struct.pack_into(">QQ", trailer, 216, xml_off, len(pl))
    struct.pack_into(">Q", trailer, 492, sec)
    return data + pl + bytes(trailer)


def _disk(tmp_path, blob):
    tmp_path.mkdir(parents=True, exist_ok=True)
    img = tmp_path / "a.dmg"
    img.write_bytes(blob)
    tree = Extractor(tmp_path / "w").scan(img)
    d = [n for n in tree.nodes if n.kind == "file" and n.path.endswith("/disk.raw") and n.sha256]
    return tree, d


def test_decompressors():
    assert lzvn_decompress(LZVN_SAMPLE, 12) == b"abcd" + b"abcdabcd"
    assert lzfse_decompress(lzfse_wrap(LZVN_SAMPLE, 12), 100) == b"abcdabcdabcd"
    # ADC: literal run of 4, then a 4-byte match at distance 4 (0b00 LLLL len 3+... => 0x04 0x03)
    out = adc_decompress(bytes([0x83]) + b"wxyz" + bytes([0x04, 0x03]), 8)
    assert out == b"wxyzwxyz"
    with pytest.raises(AppleCompError):
        lzvn_decompress(bytes([0x28, 0x04]), 8)  # match before any data


def test_dmg_all_chunk_types(tmp_path):
    raw1 = (b"RAWSECTOR" * 50).ljust(512, b".")
    z = b"zlib data " * 200
    zc = zlib.compress(z)
    b = b"bzip chunk " * 150
    adc = bytes([0x83]) + b"wxyz" + bytes([0x04, 0x03])
    nsz = (len(z) + 511) // 512
    nsb = (len(b) + 511) // 512
    lz = lzfse_wrap(LZVN_SAMPLE, 12)
    blob = make_dmg([(1, 1, raw1), (0, 2, None), (0x80000005, nsz, zc), (0x80000006, nsb, bz2.compress(b)),
                     (0x80000004, 1, adc), (0x80000007, 1, lz), (2, 1, None)])
    tree, d = _disk(tmp_path, blob)
    assert len(d) == 1
    out = tree.blob_path(d[0]).read_bytes()
    want = raw1 + bytes(1024) + z.ljust(nsz * 512, b"\0") + b.ljust(nsb * 512, b"\0") \
        + b"wxyzwxyz".ljust(512, b"\0") + b"abcdabcdabcd".ljust(512, b"\0") + bytes(512)
    assert out == want


def test_dmg_undecodable_chunk_is_reported_and_zero(tmp_path):
    blob = make_dmg([(1, 1, b"A" * 512), (0x80000005, 1, b"not zlib at all")])
    tree, d = _disk(tmp_path, blob)
    assert tree.blob_path(d[0]).read_bytes() == b"A" * 512 + bytes(512)
    root = tree.nodes[0]
    assert root.meta["format_info"]["dmg"]["undecoded_chunks"] == 1


def test_dmg_truncated_and_corrupt_never_raise(tmp_path):
    import random
    base = make_dmg([(1, 1, b"B" * 512), (0x80000005, 1, zlib.compress(b"C" * 512))])
    rng = random.Random(9)
    for i in range(30):
        x = bytearray(base)
        for _ in range(rng.randint(1, 6)):
            x[rng.randrange(len(x))] = rng.randrange(256)
        p = tmp_path / f"c{i}.dmg"
        p.write_bytes(bytes(x))
        tree = Extractor(tmp_path / f"w{i}").scan(p)
        assert not [e for e in tree.stats.errors if not str(e.get("error", "")).startswith(("NotThisFormat", "not "))]
    t2, d2 = _disk(tmp_path / "t", base[:-100])
    assert not d2
