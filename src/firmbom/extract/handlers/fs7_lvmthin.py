"""LVM2 thin volumes (device-mapper thin provisioning) and classic copy-on-write snapshots, on one physical volume.

Layout of the thin-pool metadata from the Linux kernel's ``drivers/md/dm-thin-metadata.c`` and the persistent-data
library (``dm-btree``, ``dm-block-manager``) and the snapshot exception store from ``drivers/md/dm-snap-persistent.c``;
read to learn the layout, nothing is copied. (LVM2 records the volumes in its text metadata: a ``thin-pool`` segment
names the hidden metadata and data volumes, a ``thin`` segment names its pool and a ``device_id``, a ``snapshot``
segment names an origin and a ``cow_store``; ``fs5_lvm`` calls ``attach`` for the volumes it could not map linearly.)

* The pool's metadata volume starts with a superblock (magic 27022010, crc32c of the block after its checksum field,
  xor 160774) naming two B-trees. The device-details tree is not needed; the data-mapping tree is keyed by device id
  and its values are the roots of one tree per device, keyed by virtual block, whose value is ``data block << 24 | time``.
  B-tree nodes (checksum xor 121107) hold ``nr_entries`` keys followed by the values; internal nodes hold child block
  numbers. A virtual block that is not mapped reads as zeros; a mapped one lies at ``data_block * data_block_size``
  sectors of the pool's data volume. A thin snapshot is just another device id sharing data blocks.
* A classic snapshot's copy-on-write volume has a header chunk (magic ``SnAp``) and areas of (old chunk, new chunk)
  pairs; a chunk of the snapshot is the origin's chunk unless an exception redirects it to the copy-on-write volume.
  The snapshot is the origin as it was when the snapshot was taken only while the origin has not been written beyond
  what the exceptions record, which is exactly what the store guarantees; an invalidated store is named closed.

Every B-tree node is checked against its checksum and block number; a damaged mapping stops that volume with a warning.
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass
from typing import Callable, Iterator

from ..base import CHUNK, read_at
from .fs_util import crc32c

THIN_MAGIC = 27022010
SB_XOR, NODE_XOR = 160774, 121107
MAX_NODES = 2_000_000
MAX_MAPPED = 8_000_000
SNAP_MAGIC = 0x70416E53


class ThinBad(OSError):
    """Metadata that cannot be trusted (an OSError so that a stream failing half-way ends that one file)."""


class Runs:
    """Random access over the runs (byte offset in the file, length) that make up one logical volume."""

    def __init__(self, f, base: int, runs: list[tuple[int, int]]):
        self.f, self.base, self.runs = f, base, runs
        self.size = sum(n for _p, n in runs)

    def read(self, off: int, n: int) -> bytes:
        if off < 0 or n < 0 or off + n > self.size:
            raise ThinBad("read outside the volume")
        out, pos = [], 0
        for p, ln in self.runs:
            if off + n <= pos:
                break
            if off < pos + ln:
                a = max(off, pos) - pos
                take = min(ln - a, off + n - max(off, pos))
                chunk = read_at(self.f, self.base + p + a, take)
                if len(chunk) != take:
                    raise ThinBad("image ends inside the volume")
                out.append(chunk)
            pos += ln
        return b"".join(out)


def _csum(block: bytes, xor: int) -> int:
    return (crc32c(block[4:]) ^ 0xFFFFFFFF ^ xor) & 0xFFFFFFFF


class ThinMeta:
    def __init__(self, meta: Runs):
        self.meta = meta
        sb = meta.read(0, 4096)
        if struct.unpack_from("<Q", sb, 32)[0] != THIN_MAGIC:
            raise ThinBad("thin-pool metadata has no superblock")
        if struct.unpack_from("<I", sb, 0)[0] != _csum(sb, SB_XOR):
            raise ThinBad("thin-pool superblock checksum mismatch")
        self.version = struct.unpack_from("<I", sb, 40)[0]
        self.mapping_root = struct.unpack_from("<Q", sb, 320)[0]
        self.data_block_sectors = struct.unpack_from("<I", sb, 336)[0]
        self.block = struct.unpack_from("<I", sb, 340)[0] * 512
        if self.block not in (4096, 8192, 16384, 32768, 65536) or self.data_block_sectors == 0:
            raise ThinBad("thin-pool block sizes out of range")
        self._nodes = 0

    def _node(self, blk: int) -> tuple[int, int, bytes, bytes]:
        self._nodes += 1
        if self._nodes > MAX_NODES:
            raise ThinBad("too many B-tree nodes")
        raw = self.meta.read(blk * self.block, self.block)
        if struct.unpack_from("<I", raw, 0)[0] != _csum(raw, NODE_XOR):
            raise ThinBad(f"B-tree node {blk} checksum mismatch")
        flags, bn, n, mx, vs = struct.unpack_from("<IQIII", raw, 4)
        if bn != blk or n > mx or vs not in (8, 16) or 32 + mx * (8 + vs) > self.block or flags not in (1, 2):
            raise ThinBad(f"B-tree node {blk} header out of range")
        return flags, n, raw[32:32 + 8 * n], raw[32 + 8 * mx:32 + 8 * mx + vs * n]

    def walk(self, root: int, depth: int = 0) -> Iterator[tuple[int, int]]:
        """(key, first value word) of every leaf entry below ``root``, in key order."""
        if depth > 8:
            raise ThinBad("B-tree too deep")
        flags, n, keys, vals = self._node(root)
        for i in range(n):
            k = struct.unpack_from("<Q", keys, 8 * i)[0]
            v = struct.unpack_from("<Q", vals, (len(vals) // n) * i)[0]
            if flags == 1:
                yield from self.walk(v, depth + 1)
            else:
                yield k, v

    def mappings(self, dev_id: int) -> dict[int, int]:
        """virtual block -> data block of one thin device."""
        root = None
        for k, v in self.walk(self.mapping_root):
            if k == dev_id:
                root = v
                break
        if root is None:
            raise ThinBad(f"thin device {dev_id} is not in the pool's metadata")
        out: dict[int, int] = {}
        for k, v in self.walk(root):
            out[k] = v >> 24
            if len(out) > MAX_MAPPED:
                raise ThinBad("too many mapped blocks")
        return out


class _Stream(io.RawIOBase):
    def __init__(self, gen: Iterator[bytes]):
        self._it, self._buf = gen, b""

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:  # type: ignore[override]
        while not self._buf:
            try:
                self._buf = next(self._it)
            except StopIteration:
                return 0
        n = min(len(b), len(self._buf))
        b[:n] = self._buf[:n]
        self._buf = self._buf[n:]
        return n


def thin_open(f, base: int, meta_runs, data_runs, dev_id: int, size: int, check: Callable[[], None]):
    meta, data = Runs(f, base, meta_runs), Runs(f, base, data_runs)
    tm = ThinMeta(meta)
    maps = tm.mappings(dev_id)
    bs = tm.data_block_sectors * 512

    def gen() -> Iterator[bytes]:
        left, vb = size, 0
        while left > 0:
            check()
            take = min(bs, left)
            blk = maps.get(vb)
            if blk is None:
                yield from _zero(take)
            else:
                yield data.read(blk * bs, take)
            left -= take
            vb += 1
    return _Stream(gen())


def _zero(n: int) -> Iterator[bytes]:
    while n > 0:
        k = min(n, CHUNK)
        yield bytes(k)
        n -= k


def snapshot_open(f, base: int, origin_runs, cow_runs, chunk_sectors: int, size: int, check: Callable[[], None]):
    origin, cow = Runs(f, base, origin_runs), Runs(f, base, cow_runs)
    cb = chunk_sectors * 512
    hdr = cow.read(0, 16)
    magic, valid, version, csz = struct.unpack("<IIII", hdr)
    if magic != SNAP_MAGIC:
        raise ThinBad("copy-on-write volume has no snapshot header")
    if not valid:
        raise ThinBad("the snapshot was invalidated (its copy-on-write volume overflowed)")
    if version != 1 or csz != chunk_sectors:
        raise ThinBad("snapshot header does not match the volume's metadata")
    per = cb // 16
    exc: dict[int, int] = {}
    area = 1
    while area * cb + cb <= cow.size and len(exc) < MAX_MAPPED:
        check()
        raw = cow.read(area * cb, cb)
        full = True
        for i in range(per):
            old, new = struct.unpack_from("<QQ", raw, 16 * i)
            if new == 0:  # an unused slot ends the store
                full = False
                break
            exc[old] = new
        if not full:
            break
        area += per + 1

    def gen() -> Iterator[bytes]:
        left, c = size, 0
        while left > 0:
            check()
            take = min(cb, left)
            if c in exc:
                yield cow.read(exc[c] * cb, take)
            else:
                yield origin.read(c * cb, take) if c * cb + take <= origin.size else bytes(take)
            left -= take
            c += 1
    return _Stream(gen())


@dataclass
class Attach:
    opener: Callable


def attach(vg: dict, lvs: list, extent_bytes: int) -> None:
    """Give the thin volumes and snapshots among ``lvs`` (``fs5_lvm.Lv``) an ``opener`` when everything they need is
    readable; leave them closed otherwise. ``lv.closed`` is cleared and ``lv.size`` set for those that are opened."""
    by = {lv.name: lv for lv in lvs}
    defs = vg.get("logical_volumes") or {}
    for lv in lvs:
        d = defs.get(lv.name)
        if not lv.closed or not isinstance(d, dict) or d.get("segment_count") != 1:
            continue
        s = d.get("segment1")
        if not isinstance(s, dict):
            continue
        kind = s.get("type")
        try:
            if kind == "thin":
                _thin(lv, s, defs, by, extent_bytes)
            elif kind == "snapshot":
                _snap(lv, s, by, extent_bytes)
        except ThinBad as ex:
            lv.closed = str(ex)


def _res(by: dict, name) -> list[tuple[int, int]]:
    v = by.get(name)
    if v is None or v.closed or not v.segments:
        raise ThinBad(f"volume {name!r} is not readable here")
    return v.segments


def _thin(lv, s: dict, defs: dict, by: dict, extent_bytes: int) -> None:
    pool = s.get("thin_pool")
    ps = (defs.get(pool) or {}).get("segment1") if isinstance(defs.get(pool), dict) else None
    if not isinstance(ps, dict) or ps.get("type") != "thin-pool" or not isinstance(s.get("device_id"), int):
        raise ThinBad("thin volume without a usable thin pool")
    meta, data = _res(by, ps.get("metadata")), _res(by, ps.get("pool"))
    dev_id, size = s["device_id"], int(s.get("extent_count", 0)) * extent_bytes
    if size <= 0:
        raise ThinBad("thin volume without extents")
    lv.size, lv.closed = size, ""
    lv.opener = lambda f, base, check: thin_open(f, base, meta, data, dev_id, size, check)


def _snap(lv, s: dict, by: dict, extent_bytes: int) -> None:
    origin, cow = _res(by, s.get("origin")), _res(by, s.get("cow_store"))
    size = int(s.get("extent_count", 0)) * extent_bytes
    chunk = s.get("chunk_size")
    if size <= 0 or not isinstance(chunk, int) or chunk <= 0:
        raise ThinBad("snapshot without a size or chunk size")
    lv.size, lv.closed, lv.display = size, "", str(s.get("cow_store"))
    lv.opener = lambda f, base, check: snapshot_open(f, base, origin, cow, chunk, size, check)
