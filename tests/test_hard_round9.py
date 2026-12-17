"""Hostile-input limits for the round 8 readers (harden lane, round 9): git packs (delta chains), docker/OCI image
archives (layer counts and sizes, merged view), and the known-stream reader (``salvage/known.py``).

Inputs are built in process; nothing large is committed. Same helpers and promises as ``test_hard_round4.py``."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import lzma
import random
import struct
import tarfile
import time
import zlib
from pathlib import Path

import pytest
import test_hard_round4 as R4

from firmbom.extract.base import Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.salvage.known import known_stream


# ---------------------------------------------------------------- git packs


def _varint_hdr(typ: int, size: int) -> bytes:
    b = (typ << 4) | (size & 15)
    size >>= 4
    out = bytearray()
    while size:
        out.append(b | 0x80)
        b = size & 0x7F
        size >>= 7
    out.append(b)
    return bytes(out)


def _ofs(back: int) -> bytes:
    out = [back & 0x7F]
    back >>= 7
    while back:
        back -= 1
        out.append(0x80 | (back & 0x7F))
        back >>= 7
    return bytes(reversed(out))


def _dvar(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _copy(off: int, size: int) -> bytes:
    cmd, args = 0x80, bytearray()
    for i in range(4):
        if (off >> (8 * i)) & 0xFF:
            cmd |= 1 << i
            args.append((off >> (8 * i)) & 0xFF)
    for i in range(3):
        if (size >> (8 * i)) & 0xFF:
            cmd |= 0x10 << i
            args.append((size >> (8 * i)) & 0xFF)
    return bytes([cmd]) + bytes(args)


def _delta(base_len: int, ops: bytes, out_len: int) -> bytes:
    return _dvar(base_len) + _dvar(out_len) + ops


class _Pack:
    def __init__(self) -> None:
        self.body = bytearray()
        self.count = 0

    def pos(self) -> int:
        return 12 + len(self.body)

    def blob(self, data: bytes) -> int:
        at = self.pos()
        self.body += _varint_hdr(3, len(data)) + zlib.compress(data, 1)
        self.count += 1
        return at

    def ofs_delta(self, base_at: int, delta: bytes) -> int:
        at = self.pos()
        self.body += _varint_hdr(6, len(delta)) + _ofs(at - base_at) + zlib.compress(delta, 1)
        self.count += 1
        return at

    def ref_delta(self, base_id: bytes, delta: bytes) -> int:
        at = self.pos()
        self.body += _varint_hdr(7, len(delta)) + base_id + zlib.compress(delta, 1)
        self.count += 1
        return at

    def bytes(self) -> bytes:
        raw = b"PACK" + struct.pack(">II", 2, self.count) + bytes(self.body)
        return raw + hashlib.sha1(raw).digest()


def _blob_id(data: bytes) -> bytes:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).digest()


def test_long_ofs_delta_chain_resolves_every_link(tmp_path):
    base = bytes(range(256)) * 4
    pk = _Pack()
    at = pk.blob(base)
    size = len(base)
    for _ in range(300):  # each result is its base plus one byte
        at = pk.ofs_delta(at, _delta(size, _copy(0, size) + b"\x01Z", size + 1))
        size += 1
    tree, secs = R4.run(tmp_path, pk.bytes(), "chain.pack")
    R4.check(tree, secs, "ofs chain", 60)
    root = tree.nodes[0]
    assert root.fmt == "git-pack" and root.meta["format_info"]["unresolved_deltas"] == 0
    assert root.meta["format_info"]["objects"] == 301


def test_ref_delta_chain_stored_last_link_first_is_bounded(tmp_path):
    """Ref-deltas may come in any order; a chain stored in reverse is the worst case for a resolve loop."""
    base = bytes(range(256)) * 4
    datas = [base]
    for _ in range(250):
        datas.append(datas[-1] + b"Z")
    pk = _Pack()
    for i in range(len(datas) - 1, 0, -1):  # link n first, its base (link n-1) later; the root blob last
        pk.ref_delta(_blob_id(datas[i - 1]), _delta(len(datas[i - 1]), _copy(0, len(datas[i - 1])) + b"\x01Z",
                                                    len(datas[i])))
    pk.blob(base)
    tree, secs = R4.run(tmp_path, pk.bytes(), "rev.pack")
    R4.check(tree, secs, "reverse ref chain", 60)


class _Room:
    def file_room(self):
        return (1 << 30, 0)


class _Ctx:
    budget = _Room()

    def check(self):
        pass

    def warn(self, msg):
        pass


def _reference_passes(pending: list, have: set[int]) -> list[int]:
    """The order of repeated passes over the list: a base made earlier in a pass serves later records in it."""
    done, left, progress = [], list(pending), True
    while left and progress:
        progress, nxt = False, []
        for rec in left:
            if rec[1][1] not in have:
                nxt.append(rec)
                continue
            done.append(rec[3])
            have.add(rec[3])
            progress = True
        left = nxt
    return done


def test_resolve_keeps_the_order_of_repeated_passes():
    from firmbom.extract.handlers.real8_gitpack import GitPack

    rng = random.Random(3)
    for trial in range(40):
        n = rng.randrange(2, 40)
        length = {0: 1}
        pending = []
        for i in range(1, n + 1):  # record i (at position i) is a delta on an earlier position
            parent = rng.randrange(0, i)
            length[i] = length[parent] + 1
            pending.append((6, ("ofs", parent), _delta(length[parent], _copy(0, length[parent]) + b"\x01Z",
                                                       length[i]), i))
        rng.shuffle(pending)
        want = _reference_passes(pending, {0})
        g, seen, orig = GitPack(), [], GitPack._finish
        g._finish = lambda objs, order, by_pos, typ, data, pos: (seen.append(pos),
                                                                 orig(objs, order, by_pos, typ, data, pos))[1]
        by_pos = {0: (3, b"R")}
        left = g._resolve(list(pending), {}, [], by_pos, _Ctx(), [0])
        assert left == 0 and seen == want, (trial, seen, want)


def test_resolve_of_a_reverse_ref_delta_chain_is_not_quadratic():
    from firmbom.extract.handlers.real8_gitpack import GitPack

    base = bytes(range(256)) * 4
    datas = [base]
    for _ in range(6000):
        datas.append(datas[-1] + b"Z")
    pending = [(7, ("ref", _blob_id(datas[i - 1]).hex()),
                _delta(len(datas[i - 1]), _copy(0, len(datas[i - 1])) + b"\x01Z", len(datas[i])), i)
               for i in range(len(datas) - 1, 0, -1)]
    g, objs, order, by_pos = GitPack(), {}, [], {}
    g._finish(objs, order, by_pos, 3, base, 0)
    t0 = time.time()
    assert g._resolve(pending, objs, order, by_pos, _Ctx(), [0]) == 0
    assert len(order) == 6001
    assert time.time() - t0 < 20  # about 4 s before the fix at 4000 links (each pass walked all that was left)


def test_delta_expansion_chain_stops_at_the_budget(tmp_path):
    """Each link copies its 64 KiB..: the base 255 times; the chain would reach terabytes."""
    base = b"\x00" * 65536
    pk = _Pack()
    at = pk.blob(base)
    size = len(base)
    for _ in range(12):
        ops = _copy(0, min(size, 0xFFFFFF)) * 255 if size <= 0xFFFFFF else _copy(0, 0xFFFFFF) * 255
        out = (min(size, 0xFFFFFF)) * 255
        at = pk.ofs_delta(at, _delta(size, ops, out))
        size = out
    tree, secs = R4.run(tmp_path, pk.bytes(), "expand.pack")
    R4.check(tree, secs, "delta expansion", 60)
    assert tree.stats is not None


def test_delta_declaring_a_huge_result_is_skipped(tmp_path):
    base = b"abc" * 100
    pk = _Pack()
    at = pk.blob(base)
    pk.ofs_delta(at, _delta(len(base), _copy(0, 300), 1 << 40))
    tree, secs = R4.run(tmp_path, pk.bytes(), "huge.pack")
    R4.check(tree, secs, "huge delta result", 30)


# ---------------------------------------------------------------- docker / OCI images


def _layer(members: list[tuple[str, bytes | None]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in members:
            ti = tarfile.TarInfo(name)
            ti.mtime = 1700000000
            if data is None:
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            else:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _docker(layers: list[bytes], order: list[int] | None = None, gz: bool = True) -> bytes:
    members: dict[str, bytes] = {}
    names = []
    for data in layers:
        name = f"{hashlib.sha256(data).hexdigest()}/layer.tar"
        members[name] = gzip.compress(data, 9, mtime=0) if gz else data
        names.append(name)
    listed = [names[i] for i in order] if order is not None else names
    members["manifest.json"] = json.dumps([{"Config": "c.json", "RepoTags": ["acme/x:1"], "Layers": listed}]).encode()
    members["c.json"] = b"{}"
    return _layer(list(members.items()))


def _scan_oci(tmp: Path, data: bytes, leaf: str, limits: Limits):
    d = tmp / leaf
    d.mkdir(parents=True, exist_ok=True)
    p = d / "img.tar"
    p.write_bytes(data)
    t0 = time.time()
    tree = Extractor(d / "work", limits, isolate=False).scan(p)
    return tree, time.time() - t0


OCI_LIM = Limits(oci_merged_view=True, max_total_bytes=96 << 20, max_container_bytes=64 << 20,
                 ratio_floor_bytes=8 << 20, container_timeout_s=30)


def test_thousands_of_layers_listing_one_layer_are_bounded(tmp_path):
    one = _layer([("etc/a", b"x" * 100)])
    img = _docker([one], order=[0] * 5000)
    tree, secs = _scan_oci(tmp_path, img, "many", OCI_LIM)
    R4.check(tree, secs, "5000 layer references", 60)


def test_layer_whose_content_is_a_gzip_bomb_is_stopped(tmp_path):
    big = _layer([("opt/zero", b"\x00" * (300 << 20))])  # ~300 KB compressed
    img = _docker([big])
    assert len(img) < (1 << 20)
    tree, secs = _scan_oci(tmp_path, img, "bomb", OCI_LIM)
    R4.check(tree, secs, "gzip layer bomb", 60)


def test_many_layers_with_many_whiteouts_are_bounded(tmp_path):
    layers = [_layer([(f"d{i}/f{j}", b"") for j in range(120)] + [(f"d{i}/.wh.f{j}", b"") for j in range(0, 120, 2)])
              for i in range(20)]
    tree, secs = _scan_oci(tmp_path, _docker(layers), "wh", OCI_LIM)
    R4.check(tree, secs, "whiteout layers", 60)


def test_nested_image_inside_a_layer_is_bounded(tmp_path):
    inner = _docker([_layer([("a", b"1")])])
    for _ in range(6):
        inner = _docker([_layer([("img.tar", inner)])])
    tree, secs = _scan_oci(tmp_path, inner, "nest", OCI_LIM)
    R4.check(tree, secs, "image in image", 60)


def test_mutated_docker_image_with_merged_view_never_crashes(tmp_path):
    """In-process mutation of a real-shaped image, merged view on (the standalone fuzzer runs with it off)."""
    layers = [_layer([("etc/", None), ("etc/os-release", b"ID=acme\n"), ("usr/lib/liba.so", b"v1\n")]),
              _layer([("etc/os-release", b"ID=acme2\n"), (".wh.tmp", b""), ("usr/lib/.wh.liba.so", b"")]),
              _layer([("etc/.wh..wh..opq", b""), ("etc/c", b"three\n")])]
    data = _docker(layers, gz=False)
    rng = random.Random(9)
    for i in range(40):
        bad = bytearray(data)
        for _ in range(rng.choice((1, 4, 16))):
            at = rng.randrange(len(bad))
            bad[at] = rng.choice((0, 0xFF, rng.randrange(256)))
        tree, secs = _scan_oci(tmp_path, bytes(bad), f"m{i % 3}", OCI_LIM)
        R4.check(tree, secs, f"mutant {i}", 30)


# ---------------------------------------------------------------- known streams


def _zstd_frames(blocks: int, rle: bool = True) -> bytes:
    """A zstd frame of ``blocks`` one-byte RLE blocks (4 bytes each): each declares a 1-byte regenerated size."""
    hdr = struct.pack("<IBB", 0xFD2FB37D, 0x00, 0x00)  # no content size, window descriptor 0
    out = bytearray(hdr)
    for i in range(blocks):
        last = 1 if i == blocks - 1 else 0
        v = last | (1 << 1) | (1 << 3)  # RLE block, size 1
        out += v.to_bytes(3, "little") + b"A"
    return bytes(out)


def test_known_stream_on_valid_streams(tmp_path):
    data = random.Random(1).randbytes(5000)
    p = tmp_path / "a.xz"
    p.write_bytes(lzma.compress(data, check=lzma.CHECK_CRC32) + b"\x00" * 8)
    got = known_stream(p, p.stat().st_size)
    assert got and got["format"] == "xz" and got["uncompressed"] == 5000
    z = tmp_path / "a.zst"
    z.write_bytes(_zstd_frames(10))
    got = known_stream(z, z.stat().st_size)
    assert got and got["format"] == "zstd"


@pytest.mark.parametrize("kind", ["xz", "zstd"])
def test_known_stream_mutants_and_cuts_return_typed_results_fast(tmp_path, kind):
    rng = random.Random(5)
    if kind == "xz":
        good = lzma.compress(rng.randbytes(3000), check=lzma.CHECK_CRC32) + lzma.compress(b"q" * 900) + b"\x00" * 4
    else:
        good = _zstd_frames(40) + _zstd_frames(3)
    p = tmp_path / f"m.{kind}"
    t0 = time.time()
    for i in range(1500):
        bad = bytearray(good)
        for _ in range(rng.choice((1, 2, 8))):
            bad[rng.randrange(len(bad))] = rng.randrange(256)
        if i % 5 == 0:
            del bad[rng.randrange(1, len(bad)):]
        p.write_bytes(bytes(bad))
        got = known_stream(p, len(bad))
        assert got is None or (isinstance(got, dict) and got["format"] == kind)
    assert time.time() - t0 < 60


def test_known_stream_xz_index_with_absurd_record_count_is_rejected(tmp_path):
    """A forged index (record count 2^62, a 12-byte footer and an index CRC that agree) must not loop on the count."""
    idx = bytes([0]) + b"\xff" * 8 + b"\x3f" + b"\x00" * 2
    idx += b"\x00" * (-len(idx) % 4 or 0)
    idx += struct.pack("<I", zlib.crc32(idx))
    flags = b"\x00\x04"
    foot_body = struct.pack("<I", len(idx) // 4 - 1) + flags
    foot = struct.pack("<I", zlib.crc32(foot_body)) + foot_body + b"YZ"
    data = b"\xfd7zXZ\x00" + flags + struct.pack("<I", zlib.crc32(flags)) + idx + foot
    p = tmp_path / "forged.xz"
    p.write_bytes(data)
    t0 = time.time()
    assert known_stream(p, len(data)) is None
    assert time.time() - t0 < 5


def test_known_stream_zstd_with_millions_of_blocks_is_fast_enough(tmp_path):
    p = tmp_path / "many.zst"
    p.write_bytes(_zstd_frames(1_000_000))  # 4 MB, a million blocks
    t0 = time.time()
    got = known_stream(p, p.stat().st_size)
    secs = time.time() - t0
    assert got and got["format"] == "zstd"
    assert secs < 15, f"{secs:.1f} s for a million blocks (66 s before the block-header window)"
