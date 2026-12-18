"""Round 11 engine lane: the carve scan skips runs of one repeated byte, and a btrfs device set is joined."""

from __future__ import annotations

import gzip
import random
import struct
import zipfile
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.salvage.runs import RUN_BLOCK, scan_spans
from firmbom.extract.handlers import eng11_btrfsset as bs
from firmbom.extract.registry import handlers

FIX = Path(__file__).parent / "fixtures" / "eng11"
MAGICS = [m for h in handlers() if h.carvable for (_o, m) in h.magics]


def _all_hits(buf: bytes, magic: bytes) -> list[int]:
    out, i = [], buf.find(magic)
    while i != -1:
        out.append(i)
        i = buf.find(magic, i + 1)
    return out


def _span_hits(buf: bytes, magic: bytes) -> list[int]:
    out = []
    for lo, hi in scan_spans(buf):
        i = buf.find(magic, lo, hi)
        while i != -1:
            out.append(i)
            i = buf.find(magic, i + 1, hi)
    return out


def test_no_carvable_magic_is_one_repeated_byte():
    assert MAGICS and not any(len(set(m)) == 1 for m in MAGICS)


def test_spans_find_what_the_whole_buffer_holds():
    rng = random.Random(11)
    magics = [b"\x7fELF", b"PK\x03\x04", b"\x00\x00\xff\xff", b"hsqs", b"\xff\xff\x00\x00\x01"]
    for trial in range(40):
        parts = []
        for _ in range(rng.randrange(3, 9)):
            fill = rng.choice([b"\x00", b"\xff", b"\xaa"])
            parts.append(fill * rng.randrange(0, 6 * RUN_BLOCK))
            parts.append(rng.choice(magics))  # a magic planted at, before and after run edges
            parts.append(bytes(rng.randrange(256) for _ in range(rng.randrange(0, 40))))
        buf = b"".join(parts)
        for m in magics:
            assert _span_hits(buf, m) == _all_hits(buf, m), (trial, m)


def test_a_magic_across_the_edge_of_two_runs_is_kept():
    buf = b"\x00" * (3 * RUN_BLOCK) + b"\xff" * (4 * RUN_BLOCK)
    edge = 3 * RUN_BLOCK
    buf = buf[:edge - 2] + b"\x01\x02" + b"\x03\x04" + buf[edge + 2:]
    assert _span_hits(buf, b"\x01\x02\x03\x04") == [edge - 2]
    assert scan_spans(buf) != [(0, len(buf))]


def test_runs_shrink_the_work_and_plain_data_is_one_span():
    assert scan_spans(b"\x00" * (20 * RUN_BLOCK)) == [(0, 64)] or scan_spans(b"\x00" * (20 * RUN_BLOCK)) == []
    rnd = random.Random(1).randbytes(8 * RUN_BLOCK)
    assert scan_spans(rnd) == [(0, len(rnd))]
    assert scan_spans(b"\x00" * 100) == [(0, 100)]


def test_empty_exfat_volume_is_one_named_node(tmp_path):
    img = tmp_path / "e.exfat"
    img.write_bytes(gzip.decompress((FIX / "empty8m.exfat.gz").read_bytes()))
    tree = Extractor(tmp_path / "w", isolate=False).scan(img)
    assert [n.fmt for n in tree.nodes] == ["exfat"]
    assert "exfat image accepted" in tree.nodes[0].meta["unextracted"]


def _gz(name: str, head: int | None = None) -> bytes:
    """A fixture image; ``head`` keeps its first bytes only (the superblocks lie in the first 68 KiB: a join test does not
    need the 128 MiB of free space after the metadata)."""
    data = gzip.decompress((FIX / name).read_bytes())
    return data if head is None else data[:head]


def _zip(tmp_path: Path, members: dict[str, bytes]) -> Path:
    zp = tmp_path / "disks.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_STORED) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return zp


def test_superblock_reads_a_real_device_and_its_checksum():
    import io
    a, b, solo = _gz("btrfs_raid1_a.img.gz"), _gz("btrfs_raid1_b.img.gz"), _gz("btrfs_single.img.gz")
    ia, ib, isolo = (bs.superblock(io.BytesIO(x)) for x in (a, b, solo))
    assert ia[0] == ib[0] and ia[0] != isolo[0]
    assert (ia[1], ib[1]) == (1, 2) and ia[2] == ib[2] == 2 and isolo[2] == 1
    assert ia[4] == "acme-pool" and isolo[4] == "solo"
    bad = bytearray(a)
    bad[bs.SB_OFF + 200] ^= 1  # a field changed: the checksum no longer agrees
    assert bs.superblock(io.BytesIO(bytes(bad))) is None


def test_crc32c_known_answer():
    assert bs.crc32c(b"123456789") == 0xE3069283


def test_two_devices_are_joined_into_one_set(tmp_path):
    a, b, solo = (_gz(n, 4 << 20) for n in ("btrfs_raid1_a.img.gz", "btrfs_raid1_b.img.gz", "btrfs_single.img.gz"))
    tree = Extractor(tmp_path / "w", isolate=False).scan(_zip(tmp_path, {"d/p1.img": a, "d/p2.img": b, "d/s.img": solo}))
    sets = [n for n in tree.nodes if n.path.endswith(".btrfsset")]
    assert len(sets) == 1 and sets[0].path.endswith("d/acme-pool.btrfsset")
    assert sets[0].meta["joined_from"] == ["d/p1.img", "d/p2.img"] and sets[0].meta["split_kind"] == "btrfs"
    raw = tree.blob_path(sets[0]).read_bytes()
    assert raw[:8] == b"FBBTRSET" and struct.unpack_from("<II", raw, 8) == (1, 2)
    la, lb = struct.unpack_from("<QQ", raw, 16)
    assert (la, lb) == (len(a), len(b)) and raw[32:32 + la] == a and raw[32 + la:] == b
    members = {n.path.rsplit("/", 1)[-1]: n for n in tree.nodes if n.path.endswith(".img")}
    assert members["p1.img"].meta["set_member_of"].endswith("acme-pool.btrfsset")
    assert "set_member_of" not in members["s.img"].meta


def test_a_lone_device_or_a_corrupt_superblock_is_not_joined(tmp_path):
    a, b = _gz("btrfs_raid1_a.img.gz", 4 << 20), bytearray(_gz("btrfs_raid1_b.img.gz", 4 << 20))
    one = Extractor(tmp_path / "w1", isolate=False).scan(_zip(tmp_path, {"d/p1.img": a}))
    assert not [n for n in one.nodes if n.path.endswith(".btrfsset")]
    b[bs.SB_OFF + 300] ^= 0xFF
    (tmp_path / "x").mkdir()
    two = Extractor(tmp_path / "w2", isolate=False).scan(_zip(tmp_path / "x", {"d/p1.img": a, "d/p2.img": bytes(b)}))
    assert not [n for n in two.nodes if n.path.endswith(".btrfsset")]

