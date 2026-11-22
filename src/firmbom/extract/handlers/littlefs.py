"""LittleFS v2 (MicroPython, Zephyr, ESP-IDF, Mbed OS, nRF Connect, Arduino/PlatformIO data partitions).

On-disk format (littlefs SPEC.md):
- Blocks of ``block_size``; the superblock is metadata pair {0, 1}: name tag "littlefs" at offset 8, then an
  inline struct {u32 version, u32 block_size, u32 block_count, u32 name_max, u32 file_max, u32 attr_max}.
- A metadata block is {u32 revision} then commits. Each tag is a big-endian u32 XORed with the previous tag
  (the first with 0xFFFFFFFF): bit 31 set = invalid (end), bits 20-30 type, 10-19 id, 0-9 length (0x3FF =
  deleted). A commit ends with a CRC tag (type 0x5xx) whose data starts with the CRC-32 (init 0xFFFFFFFF, no
  final XOR) of the block from its start through that tag; the CRC tag's lowest type bit flips the valid
  bit expected of the next commit. The pair's newer block is the one with the larger revision (sequence
  comparison).
- Types: name 0x001 file, 0x002 dir, 0x0FF superblock; struct 0x200 dir (a metadata pair), 0x201 inline
  data, 0x202 CTZ list {u32 head, u32 size}; 0x401 create / 0x4FF delete (insert or remove an id, shifting
  the ids after it); 0x600 soft tail, 0x601 hard tail (the directory continues in that pair).
- CTZ skip list: block i > 0 starts with ctz(i) + 1 little-endian pointers (pointer 0 = block i - 1), then
  data; block 0 is all data. The head is the last block.
"""

from __future__ import annotations

import struct
import zlib

from ..base import Handler, NotThisFormat, read_at

MAGIC = b"littlefs"
MAX_DEPTH = 32
MAX_FILES = 100_000
MAX_PAIRS = 10_000
MIN_BLOCK = 128
MAX_BLOCK = 1 << 20

T_REG, T_DIR, T_SUPER = 0x001, 0x002, 0x0FF
T_DIRSTRUCT, T_INLINE, T_CTZ = 0x200, 0x201, 0x202
T_CREATE, T_DELETE = 0x401, 0x4FF
T_HARDTAIL = 0x601


def _lfs_crc(data: bytes, crc: int = 0xFFFFFFFF) -> int:
    """littlefs's CRC-32: reflected 0xEDB88320, caller-supplied initial value, no final XOR."""
    return zlib.crc32(data, crc ^ 0xFFFFFFFF) ^ 0xFFFFFFFF


def _ctz(i: int) -> int:
    return (i & -i).bit_length() - 1


def _seq_newer(a: int, b: int) -> bool:
    return ((a - b) & 0xFFFFFFFF) < 0x80000000 and a != b


def parse_metadata_block(block: bytes) -> tuple[int, list[tuple[int, int, bytes]]] | None:
    """(revision, tags of every CRC-valid commit as (type, id, data or None-length marker)).

    Data of a deleted-length tag (0x3FF) is returned as b"" with type kept; callers treat it as removal.
    Returns None when the first commit is not valid."""
    if len(block) < 12:
        return None
    rev = struct.unpack_from("<I", block, 0)[0]
    out: list[tuple[int, int, bytes]] = []
    pending: list[tuple[int, int, bytes]] = []
    off, ptag, crc_start, commits = 4, 0xFFFFFFFF, 0, 0
    while off + 4 <= len(block):
        raw = struct.unpack_from(">I", block, off)[0]
        tag = raw ^ ptag
        if tag & 0x80000000:
            break
        typ, tid, size = (tag >> 20) & 0x7FF, (tag >> 10) & 0x3FF, tag & 0x3FF
        dsize = 0 if size == 0x3FF else size
        if off + 4 + dsize > len(block):
            break
        if typ & 0x780 == 0x500:  # commit CRC (0x5FF is the forward CRC of the next commit: data only)
            if dsize < 4:
                break
            want = struct.unpack_from("<I", block, off + 4)[0]
            if _lfs_crc(block[crc_start:off + 4]) != want:
                break
            out.extend(pending)
            pending = []
            commits += 1
            off += 4 + dsize
            crc_start = off
            ptag = tag ^ ((typ & 1) << 31)
            continue
        pending.append((typ, tid, b"" if size == 0x3FF else block[off + 4:off + 4 + dsize]))
        ptag = tag
        off += 4 + dsize
    if not commits:
        return None
    return rev, out


def apply_tags(tags: list[tuple[int, int, bytes]]) -> tuple[list[dict[int, bytes]], dict[int, bytes]]:
    """Entries (id order) of one metadata block, each a {type: data} map after creates/deletes, and the
    block's tail pointers {0x600 soft / 0x601 hard: pair}."""
    entries: list[dict[int, bytes]] = []
    tails: dict[int, bytes] = {}
    for typ, tid, data in tags:
        if typ == T_CREATE:
            entries.insert(min(tid, len(entries)), {})
        elif typ == T_DELETE:
            if tid < len(entries):
                entries.pop(tid)
        elif typ & 0x700 in (0x000, 0x200, 0x300):
            if tid == 0x3FF:
                continue
            while tid >= len(entries) and len(entries) < 0x3FF:
                entries.append({})  # compacted blocks have no creates: a tag's id implies the entry
            fam = typ & 0x700
            e = entries[tid]
            for k in [k for k in e if k & 0x700 == fam and fam != 0x300]:
                del e[k]  # a newer name or struct replaces the old one
            e[typ] = data
        elif typ & 0x700 == 0x600:
            tails.pop(0x600, None)
            tails.pop(0x601, None)
            if data:
                tails[typ] = data
    return entries, tails


class _Fs:
    def __init__(self, f, base: int, block_size: int, block_count: int, end: int):
        self.f, self.base, self.bs, self.count, self.end = f, base, block_size, block_count, end
        self.pairs_seen = 0

    def block(self, n: int) -> bytes | None:
        if not 0 <= n < self.count:
            return None
        pos = self.base + n * self.bs
        if pos + self.bs > self.end:
            return None
        return read_at(self.f, pos, self.bs)

    def pair(self, a: int, b: int) -> list[dict[int, bytes]] | None:
        """Entries of the newer valid block of a metadata pair, following hard tails."""
        out: list[dict[int, bytes]] = []
        seen: set[tuple[int, int]] = set()
        cur: tuple[int, int] | None = (a, b)
        while cur is not None and cur not in seen:
            seen.add(cur)
            self.pairs_seen += 1
            if self.pairs_seen > MAX_PAIRS:
                return out
            best = None
            for n in cur:
                blk = self.block(n)
                parsed = parse_metadata_block(blk) if blk is not None else None
                if parsed and (best is None or _seq_newer(parsed[0], best[0])):
                    best = parsed
            if best is None:
                return out or None
            entries, tails = apply_tags(best[1])
            hard = tails.get(T_HARDTAIL)
            cur = struct.unpack_from("<II", hard) if hard and len(hard) >= 8 else None
            out.extend(entries)
        return out

    def ctz_read(self, head: int, size: int, limit: int) -> bytes | None:
        if size == 0:
            return b""
        # index of the last block: block 0 holds bs bytes, block i > 0 holds bs - 4 * (ctz(i) + 1)
        n, left = 0, size - self.bs
        while left > 0:
            n += 1
            left -= self.bs - 4 * (_ctz(n) + 1)
            if n > self.count:
                return None
        blocks = [head]
        cur = head
        for i in range(n, 0, -1):
            blk = self.block(cur)
            if blk is None:
                return None
            cur = struct.unpack_from("<I", blk, 0)[0]
            blocks.append(cur)
        blocks.reverse()
        parts: list[bytes] = []
        total = 0
        for i, b in enumerate(blocks):
            blk = self.block(b)
            if blk is None:
                return None
            piece = blk if i == 0 else blk[4 * (_ctz(i) + 1):]
            parts.append(piece)
            total += len(piece)
            if total >= min(size, limit):
                break
        return b"".join(parts)[:min(size, limit)]


def superblock(f, offset: int, end: int) -> tuple[int, int, int] | None:
    """(version, block_size, block_count) when a littlefs superblock starts at ``offset``."""
    head = read_at(f, offset, 64)
    if len(head) < 64 or head[8:16] != MAGIC:
        return None
    # the superblock's inline struct follows the name: find it by parsing the block's first commit
    for bs in _guess_sizes(f, offset, end):
        blk = read_at(f, offset, bs)
        parsed = parse_metadata_block(blk)
        if not parsed:
            continue
        for e in apply_tags(parsed[1])[0]:
            if e.get(T_SUPER) == MAGIC and len(e.get(T_INLINE, b"")) >= 12:
                version, bsize, bcount = struct.unpack_from("<III", e[T_INLINE])
                if bsize == bs and bcount >= 2 and version >> 16 == 2:
                    return version, bsize, bcount
    return None


def _guess_sizes(f, offset: int, end: int):
    """Candidate block sizes: the superblock's inline struct sits within the first commit, whose CRC is
    only checkable once the block size bounds the read; any power of two from 128 B to 1 MiB."""
    bs = MIN_BLOCK
    while bs <= MAX_BLOCK and offset + bs <= end:
        yield bs
        bs <<= 1


class LittleFs(Handler):
    name = "littlefs"
    magics = [(8, MAGIC)]
    is_filesystem = True
    priority = 60

    def probe(self, f, offset, size):
        sb = superblock(f, offset, size)
        if sb is None:
            return None
        _v, bs, count = sb
        return self.match(offset, min(bs * count, size - offset), block_size=bs, block_count=count,
                          version=f"{sb[0] >> 16}.{sb[0] & 0xFFFF}")

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            sb = superblock(f, offset, end)
            if sb is None:
                raise NotThisFormat("littlefs superblock")
            _v, bs, count = sb
            fs = _Fs(f, offset, bs, count, end)
            root = fs.pair(0, 1)
            if root is None:
                raise NotThisFormat("littlefs root")
            ctx.meta["block_size"], ctx.meta["block_count"] = bs, count
            files = 0
            stack: list[tuple[str, list[dict[int, bytes]], int]] = [("", root, 0)]
            seen_dirs: set[tuple[int, int]] = {(0, 1), (1, 0)}
            while stack:
                ctx.check()
                prefix, entries, depth = stack.pop()
                for e in entries:
                    if T_SUPER in e:
                        continue
                    if T_REG in e:
                        name, kind = e[T_REG], "file"
                    elif T_DIR in e:
                        name, kind = e[T_DIR], "dir"
                    else:
                        continue
                    nm = name.decode("utf-8", "replace").replace("/", "_")
                    if not nm or nm in (".", ".."):
                        continue
                    rel = f"{prefix}/{nm}"
                    if kind == "dir":
                        ctx.add_dir(rel)
                        pair = e.get(T_DIRSTRUCT)
                        if pair and len(pair) >= 8 and depth < MAX_DEPTH:
                            a, b = struct.unpack_from("<II", pair)
                            if (a, b) not in seen_dirs:
                                seen_dirs.update({(a, b), (b, a)})
                                sub = fs.pair(a, b)
                                if sub is not None:
                                    stack.append((rel, sub, depth + 1))
                        continue
                    files += 1
                    if files > MAX_FILES:
                        ctx.warn("littlefs: too many files; stopped")
                        return
                    if T_INLINE in e:
                        ctx.add_file(rel, e[T_INLINE])
                    elif T_CTZ in e and len(e[T_CTZ]) >= 8:
                        head, fsize = struct.unpack_from("<II", e[T_CTZ])
                        data = fs.ctz_read(head, fsize, fsize)
                        if data is None or len(data) < fsize:
                            ctx.warn(f"littlefs: {rel} has a broken block list")
                            if data:
                                ctx.add_file(rel, data)
                            continue
                        ctx.add_file(rel, data)
                    else:
                        ctx.add_file(rel, b"")


HANDLERS = [LittleFs]

