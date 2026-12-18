"""Btrfs filesystems spread over several device files (RAID0, RAID1, RAID10, RAID1C3/C4, RAID5/6, DUP, single).

``btrfs.py`` reads one device. A multi-device filesystem keeps its chunks on several devices, and every device holds one
superblock (``_BHRfS_M`` at 64 KiB) naming the filesystem (``fsid``), its own ``devid`` and ``num_devices``. The member
hook of the engine (``eng11_btrfsset.py``) groups the device files of a directory by ``fsid`` and writes one envelope
member ``<label>.btrfsset``: ``FBBTRSET``, u32 version (1), u32 count, count x u64 file lengths, then the files byte for
byte (the same shape as ``fs7_zfsset``). This handler reads the envelope, opens every device of the set in one
``btrfs._Btrfs`` and walks it with the ordinary single-device code: the chunk tree gives each logical range its stripes
(device id + offset), and ``btrfs._Btrfs.read_logical`` maps them (RAID0/10 striping, RAID5/6 rotation, copies of RAID1 and
DUP). A device missing from the set is tolerated where the profile has another copy (RAID1, RAID1C3/C4, RAID10 pairs, DUP)
or parity (RAID5, RAID6 up to two devices); blocks that cannot be read are named in a warning and the file is truncated
there, as in the single-device reader.

Layout facts come from the btrfs on-disk format documentation (https://btrfs.readthedocs.io/en/latest/dev/On-disk-format.html)
and the chunk/stripe mapping rules of the Linux ``fs/btrfs/volumes.c``; code written here.
"""

from __future__ import annotations

import struct
from typing import Any

from ..base import ExtractContext, Handler, NotThisFormat, read_at
from . import btrfs as B

MAGIC = b"FBBTRSET"
HEAD = 16
MAX_PARTS = 64
MIN_DEV = 1 << 20


def device_info(f: Any, base: int = 0) -> tuple[bytes, int, int, int, str] | None:
    """(fsid, devid, num_devices, generation, label) of the btrfs superblock of an open device file, or None."""
    sb = read_at(f, base + B.SB_OFF, B.SB_SIZE)
    if len(sb) < 0x32B or sb[B.MAGIC_OFF:B.MAGIC_OFF + 8] != B.MAGIC:
        return None
    if struct.unpack_from("<Q", sb, 48)[0] != B.SB_OFF:
        return None
    generation, = struct.unpack_from("<Q", sb, 72)
    num, = struct.unpack_from("<Q", sb, 136)
    devid, = struct.unpack_from("<Q", sb, 201)
    label = sb[299:555].split(b"\0", 1)[0].decode("utf-8", "replace")
    return bytes(sb[32:48]), devid, num, generation, label


def _layout(f, size: int) -> list[tuple[int, int]]:
    head = read_at(f, 0, HEAD)
    if len(head) < HEAD or head[:8] != MAGIC:
        raise NotThisFormat("not a btrfs device set")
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


def read_set(files: list[tuple[Any, int, int]], ctx: ExtractContext) -> None:
    """Extract a filesystem from device files given as ``(open file, base offset, length)`` in any order."""
    found: dict[int, tuple[tuple, tuple]] = {}
    fsid = None
    for dev in files:
        f, base, ln = dev
        info = device_info(f, base)
        if info is None:
            ctx.warn("btrfs set: a file has no btrfs superblock; not used")
            continue
        if fsid is None:
            fsid = info[0]
        elif info[0] != fsid:
            ctx.warn("btrfs set: a file belongs to another filesystem; not used")
            continue
        old = found.get(info[1])
        if old is not None:
            ctx.warn(f"btrfs set: two files claim device {info[1]}; the one with the newer generation is used")
            if old[0][3] >= info[3]:
                continue
        found[info[1]] = (info, dev)
    if not found:
        raise NotThisFormat("btrfs set: no usable device")
    newest = max(found.values(), key=lambda v: (v[0][3], -v[0][1]))
    gens = {v[0][3] for v in found.values()}
    if len(gens) > 1:
        ctx.warn("btrfs set: the devices carry different generations (stale members); the newest superblock is used")
    devices = {devid: (v[1][0], v[1][1], v[1][1] + v[1][2]) for devid, v in found.items()}
    f, base, ln = newest[1]
    try:
        fs = B._Btrfs(f, base, base + ln, devices)
    except B._Unsupported as ex:
        ctx.add_other("btrfs-volume", "btrfs-unsupported")
        ctx.warn(f"btrfs: not read: {ex}")
        return
    except (B._Bad, struct.error) as ex:
        raise NotThisFormat(str(ex)) from ex
    want = newest[0][2]
    if len(found) < want:
        ctx.warn(f"btrfs set: {len(found)} of {want} devices are present as files")
    ctx.meta["btrfs_set"] = {"devices_present": sorted(found), "devices": want}
    B.read_volume(ctx, fs)


class BtrfsSet(Handler):
    name = "btrfs-device-set"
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
            read_set([(f, base, ln) for base, ln in parts], ctx)


HANDLERS = [BtrfsSet]
