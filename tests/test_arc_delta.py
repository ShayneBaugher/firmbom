"""Delta and index files named with their base requirement."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import arc_delta as ad

FIX = Path(__file__).parent / "fixtures" / "arc" / "delta"


def probe(h, data: bytes, tmp: Path):
    p = tmp / "x.bin"
    p.write_bytes(data)
    with open(p, "rb") as f:
        return h.probe(f, 0, len(data))


def scan(tmp: Path, name: str, data: bytes | None = None):
    p = tmp / name
    p.write_bytes((FIX / name).read_bytes() if data is None else data)
    return Extractor(tmp / "w").scan(p)


def test_bsdiff40_base_requirement_matches_the_real_base(tmp_path):
    old = (FIX / "old.bin").read_bytes()
    new = (FIX / "new.bin").read_bytes()
    m = probe(ad.Bsdiff40(), (FIX / "acme.bsdiff").read_bytes(), tmp_path)
    assert m.info["new_size"] == len(new) and m.info["base_min_size"] == len(old)
    tree = scan(tmp_path, "acme.bsdiff")
    assert tree.nodes[0].fmt == "bsdiff"
    assert any("30000 bytes" in w for w in tree.nodes[0].meta["warnings"])


def test_vcdiff_window_chain_and_base(tmp_path):
    new = (FIX / "new.bin").read_bytes()
    m = probe(ad.Vcdiff(), (FIX / "acme.vcdiff").read_bytes(), tmp_path)
    assert m.info["target_size"] == len(new) and m.info["base_min_size"] == 30000 and m.info["windows"] == 1
    assert m.info["app_header"].startswith("new.bin")


def test_vcdiff_trailing_or_truncated_is_not_a_match(tmp_path):
    d = (FIX / "acme.vcdiff").read_bytes()
    assert probe(ad.Vcdiff(), d + b"\x00", tmp_path) is None
    assert probe(ad.Vcdiff(), d[:-5], tmp_path) is None
    assert probe(ad.Vcdiff(), d[:9], tmp_path) is None


def test_bsdiff_corrupt_headers(tmp_path):
    d = bytearray((FIX / "acme.bsdiff").read_bytes())
    bad = bytes(d[:24]) + struct.pack("<Q", 12345) + bytes(d[32:])  # new size no longer the sum of the controls
    assert probe(ad.Bsdiff40(), bad, tmp_path) is None
    bad2 = bytes(d[:8]) + struct.pack("<Q", 1 << 40) + bytes(d[16:])
    assert probe(ad.Bsdiff40(), bad2, tmp_path) is None
    assert probe(ad.Bsdiff40(), bytes(d[:100]), tmp_path) is None


def test_casync_indexes_chunks_and_sizes(tmp_path):
    for name, size in (("acme.caibx", 20480), ("acme.caidx", 8338)):
        m = probe(ad.CasyncIndex(), (FIX / name).read_bytes(), tmp_path)
        assert m.info["chunks"] == 1 and m.info["described_size"] == size


def test_casync_index_tail_checked(tmp_path):
    d = bytearray((FIX / "acme.caibx").read_bytes())
    d[-1] ^= 1
    assert probe(ad.CasyncIndex(), bytes(d), tmp_path) is None
    assert probe(ad.CasyncIndex(), bytes((FIX / "acme.caibx").read_bytes())[:-8], tmp_path) is None


def test_zucchini_header(tmp_path):
    hdr = b"Zucc" + struct.pack("<HHIIII", 1, 0, 1000, 0xDEADBEEF, 1200, 0x01020304) + bytes(16)
    m = probe(ad.Zucchini(), hdr, tmp_path)
    assert m.info["old_size"] == 1000 and m.info["old_crc"] == "deadbeef" and m.info["new_size"] == 1200
    tree = scan(tmp_path, "z.patch", hdr)
    assert tree.nodes[0].fmt == "zucchini"
    assert probe(ad.Zucchini(), b"Zucc" + bytes(8), tmp_path) is None


def test_bsdiff43_header(tmp_path):
    d = b"ENDSLEY/BSDIFF43" + struct.pack("<Q", 777) + bytes(40)
    assert probe(ad.Bsdiff43(), d, tmp_path).info["new_size"] == 777


def test_random_data_matches_nothing(tmp_path):
    import random
    r = random.Random(5)
    blob = bytes(r.getrandbits(8) for _ in range(4000))
    for h in (ad.Bsdiff40(), ad.Bsdiff43(), ad.Vcdiff(), ad.Zucchini(), ad.CasyncIndex()):
        assert probe(h, blob, tmp_path) is None
    # right magic, garbage after it
    assert probe(ad.Vcdiff(), b"\xd6\xc3\xc4\x00" + blob, tmp_path) is None
    assert probe(ad.Bsdiff40(), b"BSDIFF40" + blob, tmp_path) is None
