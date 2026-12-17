"""ZPAQ: journaling and streaming archives written by zpaq 7.15 / libzpaq 7.15 (recipes: fixtures/cod6/README.md)."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from firmbom.extract.codecs import CodecError, zpaq
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import cod6_zpaq as hz

FIX = Path(__file__).parent / "fixtures" / "cod6" / "zpaq"
MANIFEST = json.loads((FIX / "manifest.json").read_text())

# what the reference tool (zpaq x) writes for the three-transaction archive: the extra file is added by the second
# transaction, the third deletes in/sub/rand.bin
VERSIONS = {"in/extra.txt", "in/notes.txt", "in/small.txt", "in/sub/empty.txt"}


def scan(tmp: Path, data: bytes, name: str = "x.zpaq"):
    p = tmp / name
    p.write_bytes(data)
    return Extractor(tmp / "w").scan(p)


def files_of(tree) -> dict[str, str]:
    root = tree.nodes[0].path
    return {n.path[len(root) + 1:]: n.sha256 for n in tree.nodes if n.kind == "file" and n.path != root and n.sha256}


@pytest.mark.parametrize("name", sorted(MANIFEST))
def test_matches_reference_tool(tmp_path, name):
    tree = scan(tmp_path, (FIX / name).read_bytes(), name)
    assert tree.nodes[0].fmt == "zpaq"
    assert files_of(tree) == MANIFEST[name]
    assert not tree.nodes[0].meta.get("warnings")


def test_versions_follow_the_latest_transaction():
    assert set(MANIFEST["z_versions.zpaq"]) == VERSIONS


def test_compressed_methods_are_not_stored():
    sizes = {m: (FIX / f"z_m{m}.zpaq").stat().st_size for m in range(6)}
    assert sizes[0] > 2 * sizes[2]  # level 0 stores, the others compress: the decoder really ran


def test_levels_cover_components():
    kinds = set()
    for f in sorted(FIX.glob("*.zpaq")):
        data = f.read_bytes()
        p = data.find(zpaq.TAG + b"zPQ")
        while p >= 0:
            h = hz._header_at(data, p)
            if h:
                kinds.update(c[0] for c in h[1].comps)
            p = data.find(zpaq.TAG + b"zPQ", p + 1)
    assert kinds == set(range(1, 10))  # const cm icm match avg mix2 mix isse sse


def test_skip_agrees_with_decode():
    for f in sorted(FIX.glob("z_m*.zpaq")):
        data = f.read_bytes()
        h = hz._header_at(data, 0)
        level, hdr, p = h
        assert data[p] == 1
        e = data.index(b"\x00", p + 1)
        e2 = data.index(b"\x00", e + 1)
        start = e2 + 2
        out, end = zpaq.Block(hdr).decode_segment(data, start, 1 << 20)
        assert zpaq.skip_segment(data, start, bool(hdr.comps)) == end


def test_truncated_archives_never_emit_wrong_bytes(tmp_path):
    good = {sha for m in MANIFEST.values() for sha in m.values()}
    data = (FIX / "z_m2.zpaq").read_bytes()
    for i, cut in enumerate((60, len(data) // 2, len(data) - 40, len(data) - 3)):
        sub = tmp_path / f"t{i}"
        sub.mkdir()
        tree = scan(sub, data[:cut])
        assert set(files_of(tree).values()) <= good


def test_corrupt_bytes_never_emit_wrong_bytes(tmp_path):
    good = {sha for m in MANIFEST.values() for sha in m.values()}
    rng = random.Random(4)
    for name in ("z_m2.zpaq", "s_allcomp.zpaq", "z_versions.zpaq"):
        data = bytearray((FIX / name).read_bytes())
        for k in range(3):
            bad = bytearray(data)
            for _ in range(3):
                bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
            sub = tmp_path / f"{name}{k}"
            sub.mkdir()
            tree = scan(sub, bytes(bad), name)
            assert set(files_of(tree).values()) <= good


def test_random_after_tag_is_not_zpaq(tmp_path):
    rng = random.Random(1)
    blob = zpaq.TAG + b"zPQ\x01\x01" + bytes(rng.getrandbits(8) for _ in range(300))
    tree = scan(tmp_path, blob)
    assert tree.nodes[0].fmt != "zpaq"


def test_header_errors():
    with pytest.raises(zpaq.ZpaqError):
        zpaq.read_header(b"\x05\x00\x01", 0)
    with pytest.raises(zpaq.ZpaqError):  # invalid component type
        zpaq.read_header(bytes([9, 0, 0, 0, 0, 0, 1, 77, 0]) + bytes(8), 0)


def _hostile_block(hcomp: bytes, hh: int = 0, hm: int = 0, comps: bytes = b"\x03\x04", n: int = 1):
    comp_list = comps * n if comps else b""
    body = bytes([hh, hm, 0, 0, n]) + comp_list + b"\x00" + hcomp
    cend = 2 + 5 + len(comp_list) + 1  # libzpaq counts the size bytes and the COMP END; hsize = cend - 2 + HCOMP + END
    hsize = cend - 2 + len(hcomp) + 1
    return bytes([hsize & 255, hsize >> 8]) + body + b"\x00"


def test_memory_and_instruction_limits():
    big = zpaq.read_header(_hostile_block(b"\x38", comps=b"\x02\x20\x00"), 0)[0]  # cm with 2^32 entries
    with pytest.raises(zpaq.ZpaqLimit):
        zpaq.Block(big, max_memory=1e6)
    loop = zpaq.read_header(_hostile_block(b"\x3f\xfe", comps=b"\x03\x01"), 0)[0]  # a JMP -2 that never halts
    blk = zpaq.Block(loop, max_steps=10_000)
    with pytest.raises(CodecError):
        blk.decode_segment(bytes([0, 0, 0, 0]) + bytes(40), 0, 100)


def test_output_limit():
    data = (FIX / "z_m1.zpaq").read_bytes()
    level, hdr, p = hz._header_at(data, 0)
    e = data.index(b"\x00", p + 1)
    start = data.index(b"\x00", e + 1) + 2
    with pytest.raises(zpaq.ZpaqLimit):
        zpaq.Block(hdr).decode_segment(data, start, 3)
