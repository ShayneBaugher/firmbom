"""ZFS pools spread over several device files: RAID-Z (1, 2, 3), mirrors, and pools of several top-level devices.

``fs6_zfs`` reads a pool from one file. A RAID-Z vdev scatters every block over all its disks, and a pool with several
top-level vdevs keeps blocks on other files, so the files have to be read together. The members of a container have no
device names, so the engine's member hook (see ``fs6_lvmset.join_entries``, which calls ``join_entries`` below) looks at
the members of one directory, reads each file's ZFS label (the XDR configuration at 16 KiB: pool guid, top-level vdev
tree, this device's guid), groups the files by pool guid and, for every pool that needs more than one file (RAID-Z or
several top-level vdevs) and has two or more files present, writes one member ``<pool>.zfsset``: an envelope
(``FBZFSSET``, version, count, the length of each file) followed by the files byte for byte. The files stay.

Layout of RAID-Z (``vdev_raidz.c`` in OpenZFS; read to learn the map, nothing is copied): a block of ``size`` bytes at
vdev offset ``off`` (a DVA offset, after the 4 MiB of labels) starts on column ``(off >> ashift) % disks``; with
``s = size >> ashift`` data sectors, ``q, r = divmod(s, disks - parity)``, the first ``r + parity`` columns hold ``q+1``
sectors and the others ``q`` (when ``q == 0`` only ``r + parity`` columns are used); the first ``parity`` columns are
parity, the rest are the data in order; a column that wraps past the last disk sits one sector row lower; RAID-Z1 swaps
the first two columns when bit 20 of the offset is set. A mirror holds the same bytes at the same offset on each side.
A column on a file that is not present is rebuilt from the P parity column when it is the only one missing; anything
more is named closed for that block (the checksum of the block pointer decides whether any bytes are used).
"""

from __future__ import annotations

import os
import struct
import tempfile
from pathlib import Path
from typing import Callable, Iterator

from ..base import Entry, Handler, NotThisFormat, read_at
from . import fs6_zfs as Z
from .fs6_zfs import _Bad, _Closed

MAGIC = b"FBZFSSET"
HEAD = 16
MAX_PARTS = 64
MIN_DEV = 1 << 20
LABEL_MAGIC = b"\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"
MAX_CANDIDATES = 4096


def _safe(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in name)[:64] or "pool"


def _label(f, size: int):
    """(config, uberblock array) of the first label of a device file, or None."""
    if len(read_at(f, Z.NV_OFF, 12)) < 12 or read_at(f, Z.NV_OFF, 12) != LABEL_MAGIC:
        return None
    try:
        cfg, _lo, arr = Z._read_config(f, 0, size)
    except NotThisFormat:
        return None
    return cfg, arr


def _needs_set(cfg: dict) -> bool:
    tree = cfg.get("vdev_tree") or {}
    return tree.get("type") in ("raidz", "draid") or int(cfg.get("vdev_children", 1) or 1) > 1


def join_entries(entries: list[Entry], blob_path: Callable[[str], Path], store, max_bytes: int | None = None,
                 ) -> tuple[list[Entry], list[str]]:
    by_dir: dict[str, list[Entry]] = {}
    for e in entries:
        if e.kind == "file" and e.sha256 and (e.size or 0) >= MIN_DEV:
            by_dir.setdefault(e.rel.rpartition("/")[0], []).append(e)
    new: list[Entry] = []
    warns: list[str] = []
    taken = {e.rel for e in entries}
    scanned = 0
    for d in sorted(by_dir):
        pools: dict[int, dict] = {}
        for e in sorted(by_dir[d], key=lambda x: x.rel):
            if scanned >= MAX_CANDIDATES:
                break
            try:
                with open(blob_path(e.sha256), "rb") as f:
                    if read_at(f, Z.NV_OFF, 12) != LABEL_MAGIC:
                        continue
                    scanned += 1
                    found = _label(f, os.fstat(f.fileno()).st_size)
            except (OSError, ValueError, struct.error):
                continue
            if found is None or not isinstance(found[0].get("pool_guid"), int):
                continue
            g = pools.setdefault(found[0]["pool_guid"], {"name": found[0].get("name", "pool"), "need": False, "files": {}})
            g["need"] = g["need"] or _needs_set(found[0])
            guid = found[0].get("guid")
            if guid in g["files"]:
                warns.append(f"{e.rel}: same device guid as {g['files'][guid].rel}; not used")
                continue
            g["files"][guid] = e
        pre = f"{d}/" if d else ""
        for _pg, g in sorted(pools.items()):
            if not g["need"] or len(g["files"]) < 2:
                continue
            parts = sorted(g["files"].values(), key=lambda x: x.rel)[:MAX_PARTS]
            rel = f"{pre}{_safe(str(g['name']))}.zfsset"
            if rel in taken:
                continue
            total = sum(p.size or 0 for p in parts)
            if max_bytes is not None and total > max_bytes:
                warns.append(f"{rel}: pool not joined: {total} bytes exceed the budget {max_bytes}")
                continue
            sha, size = _write(parts, blob_path, store)
            for p in parts:
                p.meta["set_member_of"] = rel
            new.append(Entry(rel, "file", sha256=sha, size=size,
                             meta={"joined_from": [p.rel for p in parts], "split_kind": "zfs"}))
            taken.add(rel)
    return new, warns


def _write(parts: list[Entry], blob_path, store) -> tuple[str, int]:
    paths = [blob_path(p.sha256) for p in parts]
    sizes = [p.stat().st_size for p in paths]
    fd, tmp = tempfile.mkstemp(dir=store.tmp)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(MAGIC + struct.pack("<II", 1, len(paths)) + b"".join(struct.pack("<Q", s) for s in sizes))
            for p in paths:
                with open(p, "rb") as f:
                    while True:
                        chunk = f.read(1 << 20)
                        if not chunk:
                            break
                        out.write(chunk)
        with open(tmp, "rb") as f:
            return store.put_stream(f)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _layout(f, size: int) -> list[tuple[int, int]]:
    head = read_at(f, 0, HEAD)
    if len(head) < HEAD or head[:8] != MAGIC:
        raise NotThisFormat("not a ZFS device set")
    version, count = struct.unpack_from("<II", head, 8)
    if version != 1 or not 1 <= count <= MAX_PARTS:
        raise NotThisFormat("unknown envelope version or file count")
    table = read_at(f, HEAD, 8 * count)
    if len(table) != 8 * count:
        raise NotThisFormat("file table cut")
    lens = struct.unpack(f"<{count}Q", table)
    pos = HEAD + 8 * count
    if pos + sum(lens) != size:
        raise NotThisFormat("file lengths do not add up to the envelope")
    out = []
    for ln in lens:
        out.append((pos, ln))
        pos += ln
    return out


# --------------------------------------------------------------------------- RAID-Z map

def raidz_columns(off: int, size: int, disks: int, parity: int, ashift: int) -> list[tuple[int, int, int]]:
    """(disk index, offset on that disk, bytes) of each column of a block, parity columns first."""
    b, s = off >> ashift, size >> ashift
    if disks <= parity or s == 0:
        raise _Bad("raidz geometry")
    q, r = divmod(s, disks - parity)
    bc = 0 if r == 0 else r + parity
    acols = bc if q == 0 else disks
    f, o = b % disks, (b // disks) << ashift
    cols = []
    for c in range(acols):
        col, coff = f + c, o
        if col >= disks:
            col -= disks
            coff += 1 << ashift
        cols.append([col, coff, (q + (1 if c < bc else 0)) << ashift])
    if parity == 1 and off & (1 << 20) and len(cols) >= 2:
        cols[0][0], cols[1][0] = cols[1][0], cols[0][0]
        cols[0][1], cols[1][1] = cols[1][1], cols[0][1]
    return [tuple(c) for c in cols]


class _Top:
    def __init__(self, tree: dict):
        self.type = tree.get("type")
        self.ashift = tree.get("ashift") if isinstance(tree.get("ashift"), int) else 9
        self.parity = tree.get("nparity") if isinstance(tree.get("nparity"), int) else 0
        kids = tree.get("children")
        if isinstance(kids, list) and kids:
            ordered = sorted((k for k in kids if isinstance(k, dict)), key=lambda k: k.get("id", 0))
            self.guids = [k.get("guid") for k in ordered]
        else:
            self.guids = [tree.get("guid")]


class MultiPool(Z._Pool):
    """A pool whose top-level devices are laid out over several files (``readers``: leaf guid -> read function)."""

    def __init__(self, tops: dict[int, _Top], readers: dict[int, Callable[[int, int], bytes]]):
        super().__init__(None, 0, 1 << 62, -1)
        self.tops, self.readers = tops, readers

    def _leaf(self, guid, off: int, n: int) -> bytes | None:
        rd = self.readers.get(guid)
        return None if rd is None else rd(off + Z.BOOT, n)

    def dva_read(self, vdev: int, off: int, n: int) -> bytes:
        for raw in self.dva_copies(vdev, off, n):
            return raw
        raise _Bad("no readable copy")

    def dva_copies(self, vdev: int, off: int, n: int) -> Iterator[bytes]:
        top = self.tops.get(vdev)
        if top is None:
            raise _Closed(f"top-level device {vdev} is not among the files")
        if top.type in ("disk", "file", "mirror"):
            got = 0
            for g in top.guids:
                raw = self._leaf(g, off, n)
                if raw is not None:
                    got += 1
                    yield raw
            if not got:
                raise _Closed(f"top-level device {vdev}: none of its files is present")
        elif top.type == "raidz":
            yield self._raidz(top, off, n)
        else:
            raise _Closed(f"vdev type {top.type!r} is not read")

    def _raidz(self, top: _Top, off: int, n: int) -> bytes:
        unit = 1 << top.ashift
        full = -(-n // unit) * unit  # the vdev works in whole sectors
        cols = raidz_columns(off, full, len(top.guids), top.parity, top.ashift)
        data: list[bytes | None] = []
        for disk, coff, sz in cols:
            data.append(self._leaf(top.guids[disk], coff, sz))
        missing = [i for i in range(top.parity, len(cols)) if data[i] is None]
        if missing:
            if len(missing) > 1 or data[0] is None:
                raise _Closed("raidz: more columns are missing than the P parity can rebuild")
            acc = bytearray(data[0])
            for i in range(top.parity, len(cols)):
                if i != missing[0]:
                    for k, v in enumerate(data[i]):
                        acc[k] ^= v
            data[missing[0]] = bytes(acc[:cols[missing[0]][2]])
        return b"".join(data[top.parity:])[:n]


class ZfsSet(Handler):
    name = "zfs-vdev-set"
    magics = [(0, MAGIC)]
    is_filesystem = True
    carvable = False
    priority = 70

    def probe(self, f, offset, size):
        f.seek(0, 2)
        try:
            _layout(f, f.tell())
        except NotThisFormat:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            parts = _layout(f, f.tell())
            labels = []
            for base, ln in parts:
                try:
                    cfg, _lo, arr = Z._read_config(f, base, ln)
                except NotThisFormat:
                    continue
                labels.append((base, ln, cfg, arr))
            if not labels:
                raise NotThisFormat("zfs set: no readable label")
            tops: dict[int, _Top] = {}
            readers: dict = {}
            best = None
            for base, ln, cfg, arr in labels:
                tree = cfg.get("vdev_tree") or {}
                if isinstance(tree.get("id"), int) and tree["id"] not in tops:
                    tops[tree["id"]] = _Top(tree)
                if cfg.get("guid") is not None:
                    readers[cfg["guid"]] = self._reader(f, base, ln)
                ub = Z._best_uberblock(arr, tree.get("ashift", 9) if isinstance(tree.get("ashift", 9), int) else 9)
                if ub and (best is None or ub[0] > best[0]):
                    best = ub
            if best is None:
                raise NotThisFormat("zfs set: no uberblock")
            cfg0 = labels[0][2]
            want = int(cfg0.get("vdev_children", 1) or 1)
            if len(tops) < want:
                ctx.warn(f"zfs: only {len(tops)} of {want} top-level devices have a file here")
            ctx.meta["zfs"] = {"pool": cfg0["name"], "guid": cfg0["pool_guid"], "txg": best[0], "files": len(parts),
                               "top_level": {str(k): v.type for k, v in sorted(tops.items())}}
            pool = MultiPool(tops, readers)
            try:
                Z.Zfs()._walk(pool, best[1][40:40 + Z.BP], cfg0["name"], ctx)
            except _Closed as ex:
                Z.Zfs._closed(ctx, str(ex))
            except (_Bad, struct.error, KeyError, IndexError, ValueError, OSError) as ex:
                if not ctx.entries:
                    raise NotThisFormat(f"zfs: {ex}") from ex
                ctx.warn(f"zfs: reading stopped ({ex})")

    @staticmethod
    def _reader(f, base: int, ln: int):
        def read(off: int, n: int) -> bytes:
            if off < 0 or n <= 0 or off + n > ln:
                raise _Bad("block lies outside the device file")
            data = read_at(f, base + off, n)
            if len(data) != n:
                raise _Bad("device file ends inside a block")
            return data
        return read


HANDLERS = [ZfsSet]
