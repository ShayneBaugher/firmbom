"""Byte order, bit order, interleaved ROM halves and XOR keys (salvage item 3): applied only when a format validates."""

from __future__ import annotations

import io
import random
import zipfile
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.salvage import transform as tf
from firmbom.extract import unmask

FIX = Path(__file__).parent / "fixtures" / "salvage"
SQ_FILES = {
    "f6bfc387eb7b9e5733babc983500c0b57e9aca2c7bda77ce0a88e57f6e0080b5",
    "449e436143ea6b7bdc4520f8f185876f187a5c98463c9c2421e2739ecd6cc290",
}


def _img() -> bytes:
    return (FIX / "squashfs_small.img").read_bytes()


def _scan(tmp_path: Path, data: bytes, name: str = "fw.bin"):
    p = tmp_path / name
    p.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(p)


def _hashes(tree) -> set[str]:
    return {n.sha256 for n in tree.nodes if n.sha256}


def _transform_meta(tree) -> dict:
    return next(n.meta["transform"] for n in tree.nodes if "transform" in n.meta)


def test_functions_roundtrip():
    d = random.Random(1).randbytes(1001)
    assert tf.swap(tf.swap(d, 2), 2) == d and tf.swap(tf.swap(d, 4), 4) == d
    assert tf.bitrev(tf.bitrev(d)) == d
    assert tf.xor(tf.xor(d, b"\x01\x02\x03", 0), b"\x01\x02\x03", 0) == d
    assert tf.xor(d[5:], b"abc", 5) == tf.xor(d, b"abc", 0)[5:]
    assert tf.interleave(d[0::2], d[1::2]) == d


@pytest.mark.parametrize("name,fn,kind", [
    ("swap16", lambda d: tf.swap(d, 2), "byteswap"),
    ("swap32", lambda d: tf.swap(d, 4), "byteswap"),
    ("bitrev", tf.bitrev, "bitrev"),
])
def test_single_stream_transforms_are_undone(tmp_path: Path, name, fn, kind):
    tree = _scan(tmp_path, fn(_img()))
    assert SQ_FILES <= _hashes(tree)
    meta = _transform_meta(tree)
    assert meta["kind"] == kind and meta["validated"]["format"] == "squashfs"


def test_transform_behind_an_unknown_header(tmp_path: Path):
    tree = _scan(tmp_path, random.Random(2).randbytes(256) + tf.swap(_img(), 2))
    assert SQ_FILES <= _hashes(tree)
    assert _transform_meta(tree)["validated"]["offset"] == 256


def test_halves_of_one_file_are_deinterleaved(tmp_path: Path):
    d = _img()
    tree = _scan(tmp_path, d[0::2] + d[1::2])
    assert SQ_FILES <= _hashes(tree)
    assert _transform_meta(tree)["kind"] == "deinterleave"


def _zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for n, b in members.items():
            z.writestr(zipfile.ZipInfo(n, (2023, 1, 1, 0, 0, 0)), b)
    return buf.getvalue()


@pytest.mark.parametrize("hi,lo", [("rom_hi.bin", "rom_lo.bin"), ("rom_u2.bin", "rom_u1.bin"),
                                   ("ROM.ODD", "ROM.EVEN")])
def test_sibling_rom_pair_is_interleaved(tmp_path: Path, hi, lo):
    d = _img()
    # the odd bytes are the "hi"/"odd" chip, the even bytes the "lo"/"even" chip; u1/u2 give no order (both tried)
    members = {hi: d[1::2], lo: d[0::2]}
    if hi == "ROM.ODD":
        members = {"ROM.ODD": d[1::2], "ROM.EVEN": d[0::2]}
    tree = _scan(tmp_path, _zip(members), "roms.zip")
    assert SQ_FILES <= _hashes(tree)
    meta = _transform_meta(tree)
    assert meta["kind"] == "interleave" and meta["even_lane"] == lo


def test_odd_length_rom_pair(tmp_path: Path):
    d = _img() + b"\x00"  # 4097 bytes: the even chip is one byte longer
    tree = _scan(tmp_path, _zip({"fw_lo.bin": d[0::2], "fw_hi.bin": d[1::2]}), "roms.zip")
    assert SQ_FILES <= _hashes(tree)


def test_unrelated_siblings_are_not_paired(tmp_path: Path):
    rng = random.Random(4)
    tree = _scan(tmp_path, _zip({"a_hi.bin": rng.randbytes(3000), "b_lo.bin": rng.randbytes(3000)}), "x.zip")
    assert not any("transform" in n.meta for n in tree.nodes)


@pytest.mark.parametrize("key", [b"\x5a", b"\xc3\x17", bytes([1, 2, 3, 4]), bytes(range(7, 23))])
def test_xor_key_found_from_padding(tmp_path: Path, key: bytes):
    tree = _scan(tmp_path, tf.xor(_img(), key, 0))
    assert SQ_FILES <= _hashes(tree)
    assert _transform_meta(tree)["kind"] == "xor"


def _cpio(files: dict[str, bytes]) -> bytes:
    out = bytearray()
    for i, rel in enumerate(sorted(files), 1):
        name = rel.encode() + b"\x00"
        out += ("070701" + "".join(f"{v:08X}" for v in (i, 0o100644, 0, 0, 1, 0, len(files[rel]), 0, 0, 0, 0,
                                                       len(name), 0))).encode() + name
        out += b"\x00" * (-len(out) % 4) + files[rel]
        out += b"\x00" * (-len(out) % 4)
    name = b"TRAILER!!!\x00"
    out += ("070701" + "".join(f"{v:08X}" for v in (0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(name), 0))).encode() + name
    return bytes(out) + b"\x00" * (-len(out) % 4)


def test_xor_key_found_by_a_known_magic(tmp_path: Path):
    # cpio's six-byte magic gives a 2..4 byte key without any padding in the data
    files = {"a.txt": b"acme anvil\n" * 20, "b.bin": random.Random(8).randbytes(2000)}
    data = _cpio(files)
    tree = _scan(tmp_path, tf.xor(data, b"\x5a\xc3\x17", 0))
    assert {__import__("hashlib").sha256(v).hexdigest() for v in files.values()} <= _hashes(tree)


def test_random_data_gets_no_transform(tmp_path: Path):
    rng = random.Random(21)
    for i in range(30):
        d = tmp_path / f"r{i}"
        d.mkdir()
        tree = _scan(d, rng.randbytes(rng.choice([700, 5000, 70_000])))
        assert len(tree.nodes) == 1 and not tree.nodes[0].meta.get("transform")


def test_plain_image_is_not_transformed(tmp_path: Path):
    tree = _scan(tmp_path, _img())
    assert not any("transform" in n.meta for n in tree.nodes)


def test_xor_candidates_cost_nothing_on_compressed_data():
    d = random.Random(5).randbytes(1 << 17)
    assert unmask.xor_candidates(d, []) == []


def test_transform_pass_cap_is_recorded(tmp_path: Path, monkeypatch):
    from firmbom.extract.salvage import steps
    monkeypatch.setattr(steps, "MAX_VERIFY", 0)
    monkeypatch.setattr(steps, "CHEAP_SIZE", 0)
    tree = _scan(tmp_path, tf.swap(_img(), 2))
    assert any("transform search stopped" in s for s in tree.stats.limits_hit)
    assert not SQ_FILES <= _hashes(tree)
