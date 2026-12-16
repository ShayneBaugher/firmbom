"""ext2/3/4 helpers for damaged volumes: backup superblock salvage and jbd2 journal replay (as a read overlay).

* Backup superblocks. When the primary superblock (1024 bytes at offset 1024) or the first group descriptor is
  unusable, the backup in block group 1, 3, 5, 7 or 9 (``s_block_group_nr`` equal to the group, same magic and
  consistency checks as the primary) is used: the volume is read through an overlay that shows the backup superblock
  and the backup group descriptor table in place of the primary ones. Layout: kernel documentation "ext4 Data
  Structures and Algorithms" (https://docs.kernel.org/filesystems/ext4/), chapters Super Block and Block Group
  Descriptors.
* Journal replay. A journal whose superblock says ``start != 0`` holds committed transactions that were not written
  to their home blocks. They are replayed the way ``e2fsck`` and the kernel do (descriptor blocks, tags, escape flag,
  revoke records, commit blocks, wrap-around), into an overlay of replacement blocks; the image itself is not
  changed. Layout: the same documentation, chapter "The Journal (jbd2)". Checksums (journal checksum v2/v3) are not
  verified. Only an internal journal (inode 8) is replayed; fast-commit areas are ignored.

Both are used by ``fs_a.Ext``; this module has no handler of its own.
"""

from __future__ import annotations

import io
import struct
from typing import Callable

from ..base import ExtractContext

JBD2_MAGIC = b"\xc0\x3b\x39\x98"
MAX_REPLAY_BYTES = 64 << 20
BACKUP_GROUPS = (1, 3, 5, 7, 9)
SB_SIZE = 1024


class Overlay(io.RawIOBase):
    """A read-only view of ``base`` where some byte ranges (patches) and whole blocks are replaced."""

    def __init__(self, base, block_size: int, patches: list[tuple[int, bytes]] | None = None,
                 blocks: dict[int, bytes] | None = None):
        self.base = base
        self.bs = block_size
        self.patches = patches or []
        self.blocks = blocks or {}
        self.pos = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, pos: int, whence: int = 0) -> int:
        if whence == 0:
            self.pos = pos
        elif whence == 1:
            self.pos += pos
        else:
            self.base.seek(0, 2)
            self.pos = self.base.tell() + pos
        self.pos = max(0, self.pos)
        return self.pos

    def tell(self) -> int:
        return self.pos

    def readinto(self, b) -> int:  # type: ignore[override]
        n = len(b)
        self.base.seek(self.pos)
        data = bytearray(self.base.read(n))
        if not data:
            return 0
        end = self.pos + len(data)
        if self.blocks:
            first, last = self.pos // self.bs, (end - 1) // self.bs
            for blk in range(first, last + 1):
                rep = self.blocks.get(blk)
                if rep is None:
                    continue
                lo = max(blk * self.bs, self.pos)
                hi = min((blk + 1) * self.bs, end)
                data[lo - self.pos:hi - self.pos] = rep[lo - blk * self.bs:hi - blk * self.bs]
        for start, rep in self.patches:
            lo, hi = max(start, self.pos), min(start + len(rep), end)
            if lo < hi:
                data[lo - self.pos:hi - self.pos] = rep[lo - start:hi - start]
        b[:len(data)] = data
        self.pos = end
        return len(data)


def _le32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def backup_candidates(primary: bytes | None, size: int) -> list[tuple[int, int, int]]:
    """(group, byte offset of the backup superblock, block size) to try, most likely first."""
    out: list[tuple[int, int, int]] = []
    seen: set[tuple[int, int]] = set()
    sizes = [1024, 2048, 4096]
    bpg_guess: dict[int, int] = {bs: 8 * bs for bs in sizes}
    if primary is not None and len(primary) >= 0x30:
        log_bs, bpg = _le32(primary, 0x18), _le32(primary, 0x20)
        if log_bs <= 6 and 0 < bpg <= 8 * (1024 << log_bs):
            bpg_guess[1024 << log_bs] = bpg
    for g in BACKUP_GROUPS:
        for bs in sizes:
            first_data = 1 if bs == 1024 else 0
            off = (first_data + g * bpg_guess[bs]) * bs
            if off + SB_SIZE <= size and (g, off) not in seen:
                seen.add((g, off))
                out.append((g, off, bs))
    return out


def salvage_patches(f, offset: int, size: int, bs: int, group: int, backup_off: int, groups: int,
                    desc_size: int) -> list[tuple[int, bytes]]:
    """Patches that show the backup superblock and group descriptors at the primary positions."""
    f.seek(offset + backup_off)
    sb = bytearray(f.read(SB_SIZE))
    struct.pack_into("<H", sb, 0x5A, 0)  # s_block_group_nr: the primary is group 0
    first_data = 1 if bs == 1024 else 0
    n_desc_bytes = groups * desc_size
    n_blocks = (n_desc_bytes + bs - 1) // bs
    f.seek(offset + backup_off - (backup_off % bs) + bs)  # the block after the backup superblock's block
    gdt = f.read(n_blocks * bs)
    return [(SB_SIZE, bytes(sb)), ((first_data + 1) * bs, gdt)]


class JournalError(Exception):
    pass


def _tag_bytes(incompat: int) -> int:
    if incompat & 0x10:  # csum v3
        return 16
    size = 12
    if incompat & 0x08:  # csum v2
        size += 2
    return size if incompat & 0x02 else size - 4


def replay_journal(read_jblock: Callable[[int], bytes], bs: int, ctx: ExtractContext) -> dict[int, bytes]:
    """Committed transactions of the journal as {file system block: new contents}; {} for a clean journal."""
    jsb = read_jblock(0)
    if jsb[:4] != JBD2_MAGIC or struct.unpack_from(">I", jsb, 4)[0] not in (3, 4):
        raise JournalError("journal superblock magic is wrong")
    jbs, maxlen, first, seq, start = struct.unpack_from(">5I", jsb, 12)
    incompat = struct.unpack_from(">I", jsb, 40)[0]
    if jbs != bs or not 0 < first < maxlen:
        raise JournalError("journal geometry is inconsistent")
    if start == 0:
        return {}
    tag_size = _tag_bytes(incompat)
    wide = bool(incompat & 0x02)
    pos = start
    txns: list[tuple[int, list[tuple[int, int, int]], list[int]]] = []
    tags: list[tuple[int, int, int]] = []
    revokes: list[int] = []
    for _ in range(maxlen):
        ctx.check()
        blk = read_jblock(pos)
        if blk[:4] != JBD2_MAGIC:
            break
        btype, bseq = struct.unpack_from(">II", blk, 4)
        if bseq != seq:
            break
        nxt = pos + 1
        if btype == 1:
            o = 12
            first_tag = True
            while o + tag_size <= bs:
                fsb = struct.unpack_from(">I", blk, o)[0]
                flags = struct.unpack_from(">I", blk, o + 4)[0] if tag_size == 16 else struct.unpack_from(">H", blk, o + 6)[0]
                if wide:
                    fsb |= struct.unpack_from(">I", blk, o + 8)[0] << 32
                o += tag_size
                if not flags & 2:
                    o += 16  # the UUID follows the tag
                first_tag = False
                tags.append((fsb, nxt if nxt < maxlen else first + nxt - maxlen, flags))
                nxt += 1
                if nxt >= maxlen:
                    nxt = first
                if flags & 8:
                    break
            if first_tag:
                break
        elif btype == 5:
            count = struct.unpack_from(">I", blk, 12)[0]
            step = 8 if wide else 4
            for o in range(16, min(count, bs), step):
                if o + step > bs:
                    break
                revokes.append(int.from_bytes(blk[o:o + step], "big"))
        elif btype == 2:
            txns.append((seq, tags, revokes))
            tags, revokes = [], []
            seq = (seq + 1) & 0xFFFFFFFF
        else:
            break
        pos = nxt if nxt < maxlen else first
    revoked: dict[int, int] = {}
    for s, _t, rv in txns:
        for b in rv:
            revoked[b] = max(revoked.get(b, -1), s)
    out: dict[int, bytes] = {}
    for s, tg, _rv in txns:
        for fsb, jpos, flags in tg:
            if revoked.get(fsb, -1) >= s:
                continue
            data = read_jblock(jpos)
            if flags & 1:
                data = JBD2_MAGIC + data[4:]
            out[fsb] = data
            if len(out) * bs > MAX_REPLAY_BYTES:
                raise JournalError("journal replay larger than the replay limit")
    return out
