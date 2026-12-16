"""NILFS2 (log-structured file system of the Linux kernel), read-only, newest checkpoint.

Layout from the kernel's ``include/uapi/linux/nilfs2_ondisk.h`` field list and ``Documentation/filesystems/
nilfs2.rst`` (https://www.kernel.org/doc/html/latest/filesystems/nilfs2.html); written here without copying code.

The superblock (1 KiB into the volume, a second copy in the last 4 KiB-aligned block) carries the block size, the
segment geometry and the position (``s_last_pseg``) of the newest partial segment known to it. Each partial segment
starts with a summary block (magic ``0x1eaffa11``, a CRC over the summary, the sequence number, the chain pointer
``ss_next``); the newest log that carries a *super root* (flag SR, always the last block of that partial segment)
is found by following the chain from the superblock's pointer, like the kernel's roll-forward. The super root
holds the inodes of three metadata files: the DAT (virtual -> physical block numbers), the checkpoint file and the
segment usage file. The checkpoint file holds one inode (the ifile) per checkpoint; the ifile holds the inode table
of that checkpoint. Every file's blocks are found through ``i_bmap``: a direct table of six block pointers, or a
B-tree whose root lives in the inode and whose nodes are blocks. Block pointers of every file but the DAT are
virtual and go through the DAT. DAT, ifile and the other metadata files are "palloc" files: groups of one bitmap
block followed by the entry blocks, with group descriptor blocks interleaved. Directories are ext2-style records
with 64-bit inode numbers.

Read: the newest checkpoint (the state a mount would present); older checkpoints and snapshots are counted, not
extracted. Checksums verified: superblock, segment summary, super root. Data blocks have no checksums of their own.
"""

from __future__ import annotations

import stat
import struct
import zlib
from pathlib import Path
from typing import Any, Iterator

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from .fs4_util import add_sparse_stream
from .fs_util import Reader, decode_name

SB_OFF = 1024
SS_MAGIC = 0x1EAFFA11
SS_SR = 4
ROOT_INO = 2
MAX_DEPTH = 256
MAX_LOG_WALK = 1_000_000
MAX_SYMLINK = 4096
MAX_DAT_CACHE = 16384
CP_SNAPSHOT, CP_INVALID = 1, 2


class _Bad(Exception):
    """Corrupt or out-of-bounds structure inside an otherwise plausible NILFS2 volume."""


def _crc(seed: int, data: bytes) -> int:
    """Linux ``crc32_le(seed, data)`` (no inversion), the checksum NILFS2 uses everywhere."""
    return (~zlib.crc32(data, ~seed & 0xFFFFFFFF)) & 0xFFFFFFFF


def parse_sb(raw: bytes) -> dict[str, Any] | None:
    """The superblock fields, or None when this is not a plausible, checksum-correct NILFS2 superblock."""
    if len(raw) < 400 or raw[6:8] != b"\x34\x34":
        return None
    rev, _minor, _magic, nbytes, _flags, seed, csum, logbs = struct.unpack_from("<IHHHHIII", raw, 0)
    if rev != 2 or not 0x100 <= nbytes <= 1024 or logbs > 6:
        return None
    body = raw[:nbytes]
    body = body[:16] + bytes(4) + body[20:]
    if _crc(seed, body) != csum:
        return None
    (nsegs, dev_size, first_data, bps, _pct, last_cno, last_pseg, last_seq, _free, _ct, _mt,
     wtime) = struct.unpack_from("<QQQIIQQQQQQQ", raw, 24)
    state = struct.unpack_from("<H", raw, 116)[0]
    first_ino, isize, dat_es, cp_size, su_size = struct.unpack_from("<IHHHH", raw, 140)
    bs = 1024 << logbs
    if (nsegs == 0 or bps < 16 or isize < 128 or isize > bs or dat_es < 32 or dat_es > bs or cp_size < 192
            or cp_size > bs or not first_data < nsegs * bps):
        return None
    return {"seed": seed, "bs": bs, "nsegs": nsegs, "dev_size": dev_size, "first_data": first_data, "bps": bps,
            "last_cno": last_cno, "last_pseg": last_pseg, "last_seq": last_seq, "wtime": wtime, "state": state,
            "isize": isize, "dat_es": dat_es, "cp_size": cp_size, "uuid": raw[152:168].hex(),
            "label": raw[168:248].split(b"\0", 1)[0].decode("utf-8", "replace"), "first_ino": first_ino}


def _inode(raw: bytes) -> dict[str, Any]:
    blocks, size, _ct, mtime = struct.unpack_from("<QQQQ", raw, 0)
    uid, gid, mode, links, flags = struct.unpack_from("<IIHHI", raw, 40)
    return {"blocks": blocks, "size": size, "mtime": mtime, "uid": uid, "gid": gid, "mode": mode, "links": links,
            "bmap": raw[56:112]}


class _Nilfs(Reader):
    def __init__(self, f: Any, base: int, end: int, sb: dict[str, Any]):
        super().__init__(f, base, end, _Bad)
        self.sb, self.bs = sb, sb["bs"]
        self.nblocks = self.limit // self.bs
        self._cache: dict[int, bytes] = {}
        self.dat_map: dict[int, int] = {}

    def blk(self, n: int) -> bytes:
        if n <= 0 or n >= self.nblocks:
            raise _Bad(f"block {n} outside the volume")
        got = self._cache.get(n)
        if got is None:
            got = self.read(n * self.bs, self.bs)
            if len(self._cache) >= MAX_DAT_CACHE:
                self._cache.clear()
            self._cache[n] = got
        return got

    # -- log -----------------------------------------------------------------------------------------
    def summary(self, pseg: int) -> dict[str, Any] | None:
        """The segment summary at block ``pseg`` when it is intact, else None."""
        if pseg <= 0 or pseg >= self.nblocks:
            return None
        b = self.blk(pseg)
        (_dsum, sumsum, magic, nbytes, flags, seq, _create, nxt, nblk, _nfinfo, sumbytes, _pad,
         _cno) = struct.unpack_from("<IIIHHQQQIIIIQ", b, 0)
        if magic != SS_MAGIC or nbytes < 64 or nblk == 0 or pseg + nblk > self.nblocks:
            return None
        if sumbytes < nbytes or sumbytes > nblk * self.bs or sumbytes > 1 << 24:
            return None
        crc = _crc(self.sb["seed"], b[8:min(sumbytes, self.bs)])
        left, n = sumbytes - self.bs, pseg + 1
        while left > 0:
            crc = _crc(crc, self.blk(n)[:min(left, self.bs)])
            left -= self.bs
            n += 1
        if crc != sumsum:
            return None
        return {"flags": flags, "seq": seq, "next": nxt, "nblocks": nblk}

    def super_root(self, sb: dict[str, Any], ctx: ExtractContext) -> bytes | None:
        """Block of the newest intact super root reachable from the superblock's last partial segment."""
        pseg, seq, best = sb["last_pseg"], sb["last_seq"], None
        bps = sb["bps"]
        for _ in range(MAX_LOG_WALK):
            ctx.check()
            s = self.summary(pseg)
            if s is None or s["seq"] != seq:
                break
            if s["flags"] & SS_SR:
                blk = self.blk(pseg + s["nblocks"] - 1)
                sr_bytes = struct.unpack_from("<H", blk, 4)[0]
                if 16 + 3 * sb["isize"] <= sr_bytes <= self.bs and _crc(sb["seed"], blk[4:sr_bytes]) == \
                        struct.unpack_from("<I", blk, 0)[0]:
                    best = blk
            nxt = s["next"]
            if nxt // bps != pseg // bps:
                seq += 1
            if nxt <= pseg and nxt // bps == pseg // bps:
                break
            pseg = nxt
        return best

    # -- block maps ----------------------------------------------------------------------------------
    def translate(self, v: int) -> int:
        """Physical block of virtual block ``v`` through the DAT."""
        es = self.sb["dat_es"]
        blkoff = self.palloc_blkoff(v, es)
        pb = self.dat_map.get(blkoff)
        if pb is None:
            raise _Bad(f"virtual block {v} has no DAT block")
        b = self.blk(pb)
        epb = self.bs // es
        off = ((v % (self.bs * 8)) % epb) * es
        phys = struct.unpack_from("<Q", b, off)[0]
        if phys == 0:
            raise _Bad(f"virtual block {v} is unmapped")
        return phys

    def palloc_blkoff(self, nr: int, es: int) -> int:
        """File block holding entry ``nr`` of a palloc file (DAT, ifile) with ``es``-byte entries."""
        epb = self.bs // es
        epg = self.bs * 8
        bpg = (epg + epb - 1) // epb + 1
        gpd = self.bs // 4
        group, goff = divmod(nr, epg)
        return (group // gpd) * (gpd * bpg + 1) + 1 + (group % gpd) * bpg + 1 + goff // epb

    def items(self, bmap: bytes, virtual: bool, ctx: ExtractContext, limit: int) -> dict[int, int]:
        """Block index -> block pointer (physical when ``virtual`` is False, translated otherwise), at most
        ``limit`` blocks of the file."""
        out: dict[int, int] = {}
        if bmap[0] & 1 == 0:  # direct: six pointers after an 8-byte flags word
            for i in range(6):
                p = struct.unpack_from("<Q", bmap, 8 + 8 * i)[0]
                if p and i < limit:
                    out[i] = self._phys(p, virtual)
            return out
        level, nch = bmap[1], struct.unpack_from("<H", bmap, 2)[0]
        if not 1 <= level <= 14 or nch > 3:
            raise _Bad("bad B-tree root")
        keys = [struct.unpack_from("<Q", bmap, 8 + 8 * i)[0] for i in range(nch)]
        ptrs = [struct.unpack_from("<Q", bmap, 32 + 8 * i)[0] for i in range(nch)]
        stack = [(level, keys, ptrs)]
        seen: set[int] = set()
        while stack:
            ctx.check()
            lvl, ks, ps = stack.pop()
            if lvl == 1:
                for k, p in zip(ks, ps):
                    if p and k < limit:
                        out[k] = self._phys(p, virtual)
                continue
            kids = []
            for p in ps:
                pb = self._phys(p, virtual)
                if pb in seen or len(seen) > 4 * min(limit, 1 << 22) + 64:
                    raise _Bad("B-tree node reused or more nodes than the file has blocks")
                seen.add(pb)
                b = self.blk(pb)
                nl, nn = b[1], struct.unpack_from("<H", b, 2)[0]
                nmax = (self.bs - 16) // 16
                if nl != lvl - 1 or nn > nmax:
                    raise _Bad("bad B-tree node")
                kk = [struct.unpack_from("<Q", b, 16 + 8 * i)[0] for i in range(nn)]
                pp = [struct.unpack_from("<Q", b, 16 + 8 * nmax + 8 * i)[0] for i in range(nn)]
                kids.append((nl, kk, pp))
            stack.extend(reversed(kids))
        return out

    def _phys(self, p: int, virtual: bool) -> int:
        return self.translate(p) if virtual else p

    def file_map(self, ino: dict[str, Any], ctx: ExtractContext) -> dict[int, int]:
        n = (ino["size"] + self.bs - 1) // self.bs
        return self.items(ino["bmap"], True, ctx, n)

    def read_file(self, ino: dict[str, Any], m: dict[int, int], ctx: ExtractContext | None,
                  name: str) -> Iterator[bytes]:
        size, pos, n = ino["size"], 0, 0
        try:
            while pos < size:
                want = min(self.bs, size - pos)
                p = m.get(n)
                yield bytes(want) if p is None else self.blk(p)[:want]
                pos += want
                n += 1
        except _Bad as ex:
            if ctx is not None:
                ctx.warn(f"{name}: data truncated: {ex}")


class _Volume:
    """The state of one checkpoint: the ifile map and the inode reader."""

    def __init__(self, fs: _Nilfs, ctx: ExtractContext):
        self.fs, self.ctx = fs, ctx
        self.ifile_map: dict[int, int] = {}
        self.inodes: dict[int, dict[str, Any]] = {}

    def load(self, sr: bytes) -> dict[str, Any]:
        fs, sb = self.fs, self.fs.sb
        isz = sb["isize"]
        dat = _inode(sr[16:16 + isz])
        cpfile = _inode(sr[16 + isz:16 + 2 * isz])
        fs.dat_map = fs.items(dat["bmap"], False, self.ctx, fs.nblocks)
        cp_map = fs.items(cpfile["bmap"], True, self.ctx, fs.nblocks)
        cps = sb["cp_size"]
        per = fs.bs // cps
        best, nsnap, ncp = None, 0, 0
        for key in sorted(cp_map, reverse=True):
            b = fs.blk(cp_map[key])
            for slot in range(per - 1, -1, -1):
                o = slot * cps
                flags, _cnt = struct.unpack_from("<II", b, o)
                cno = struct.unpack_from("<Q", b, o + 24)[0]
                if cno == 0 or flags & CP_INVALID or cno != key * per + slot:
                    continue
                ncp += 1
                nsnap += 1 if flags & CP_SNAPSHOT else 0
                if best is None:
                    best = (cno, _inode(b[o + 64:o + 64 + isz]))
        if best is None:
            raise _Bad("no valid checkpoint")
        self.ifile_map = fs.items(best[1]["bmap"], True, self.ctx, fs.nblocks)
        return {"checkpoint": best[0], "checkpoints": ncp, "snapshots": nsnap}

    def inode(self, n: int) -> dict[str, Any]:
        got = self.inodes.get(n)
        if got is not None:
            return got
        fs = self.fs
        isz = fs.sb["isize"]
        blkoff = fs.palloc_blkoff(n, isz)
        pb = self.ifile_map.get(blkoff)
        if pb is None:
            raise _Bad(f"inode {n} is not in the inode file")
        b = fs.blk(pb)
        off = (n % (fs.bs * 8) % (fs.bs // isz)) * isz
        got = _inode(b[off:off + 128])
        got["ino"] = n
        self.inodes[n] = got
        return got

    def entries(self, d: dict[str, Any]) -> Iterator[tuple[bytes, int]]:
        fs = self.fs
        m = fs.file_map(d, self.ctx)
        for k in sorted(m):
            self.ctx.check()
            b = fs.blk(m[k])
            pos = 0
            while pos + 12 <= fs.bs:
                ino, rec, nlen = struct.unpack_from("<QHB", b, pos)
                if rec < 12 or rec % 8 or pos + rec > fs.bs or 12 + nlen > rec:
                    raise _Bad("bad directory record")
                if ino:
                    yield b[pos + 12:pos + 12 + nlen], ino
                pos += rec


def _emit(ctx: ExtractContext, vol: _Volume) -> None:
    fs = vol.fs
    root = vol.inode(ROOT_INO)
    if stat.S_IFMT(root["mode"]) != stat.S_IFDIR:
        raise _Bad("root inode is not a directory")
    stack: list[tuple[dict[str, Any], str, int]] = [(root, "", 0)]
    seen: set[int] = set()
    while stack:
        ctx.check()
        st, rel, depth = stack.pop()
        mode, kind = st["mode"], stat.S_IFMT(st["mode"])
        meta = {"mtime": st["mtime"]}
        if kind == stat.S_IFDIR:
            if st["ino"] in seen or depth > MAX_DEPTH:
                ctx.warn(f"directory loop or nesting too deep at {rel or '/'}")
                continue
            seen.add(st["ino"])
            if rel:
                ctx.add_dir(rel, mode=mode & 0o7777)
            kids = []
            try:
                for name, ino in vol.entries(st):
                    if not name or b"/" in name or name in (b".", b".."):
                        continue
                    nm = decode_name(name)
                    try:
                        kids.append((vol.inode(ino), f"{rel}/{nm}" if rel else nm, depth + 1))
                    except _Bad as ex:
                        ctx.warn(f"{rel}/{nm}: {ex}")
            except _Bad as ex:
                ctx.warn(f"directory {rel or '/'}: {ex}")
            stack.extend(reversed(kids))
        elif kind == stat.S_IFLNK:
            try:
                if st["size"] > MAX_SYMLINK:
                    raise _Bad("symlink too long")
                tgt = b"".join(fs.read_file(st, fs.file_map(st, ctx), None, rel))
                if len(tgt) < st["size"]:
                    raise _Bad("short symlink")
            except _Bad as ex:
                ctx.warn(f"symlink {rel}: {ex}")
                ctx.add_other(rel, "truncated", mode=mode & 0o7777)
                continue
            ctx.add_symlink(rel, tgt.split(b"\0", 1)[0], mode=mode & 0o7777, meta=meta)
        elif kind == stat.S_IFREG:
            try:
                m = fs.file_map(st, ctx)
            except _Bad as ex:
                ctx.warn(f"{rel}: block map unreadable: {ex}")
                m = {}
            add_sparse_stream(ctx, rel, st["size"], len(m) * fs.bs, fs.read_file(st, m, ctx, rel),
                              mode=mode & 0o7777, meta=meta)
        else:
            what = {stat.S_IFCHR: "device", stat.S_IFBLK: "device", stat.S_IFIFO: "fifo",
                    stat.S_IFSOCK: "socket"}.get(kind, "unknown")
            ctx.add_other(rel, what, mode=mode & 0o7777)


def _sb2_offset(total: int) -> int:
    return ((total >> 12) - 1) << 12


class Nilfs2(Handler):
    name = "nilfs2"
    fmt = "nilfs2"
    magics = [(SB_OFF + 6, b"\x34\x34")]
    is_filesystem = True
    carvable = False
    priority = 47

    def probe(self, f, offset, size):
        sb = parse_sb(read_at(f, offset + SB_OFF, 1024))
        if sb is None:
            return None
        dev = sb["dev_size"]
        return self.match(offset, dev if 0 < dev <= size - offset else None, revision=2, block_size=sb["bs"],
                          label=sb["label"], segments=sb["nsegs"])

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            cands = []
            for off in (SB_OFF, _sb2_offset(end - offset)):
                sb = parse_sb(read_at(f, offset + off, 1024)) if off >= SB_OFF else None
                if sb is not None:
                    cands.append(sb)
            if not cands:
                raise NotThisFormat("nilfs2: no valid superblock")
            cands.sort(key=lambda s: -s["wtime"])
            sb0 = cands[0]
            ctx.meta.update({"block_size": sb0["bs"], "label": sb0["label"], "uuid": sb0["uuid"],
                             "segments": sb0["nsegs"], "last_checkpoint": sb0["last_cno"]})
            problem = "no intact super root"
            for sb in cands:
                fs = _Nilfs(f, offset, end, sb)
                try:
                    sr = fs.super_root(sb, ctx)
                    if sr is None:
                        continue
                    vol = _Volume(fs, ctx)
                    ctx.meta.update(vol.load(sr))
                    _emit(ctx, vol)
                    if sb["dev_size"] > fs.limit:
                        ctx.warn("nilfs2: image is shorter than the volume it describes")
                    return
                except (_Bad, OSError, struct.error) as ex:
                    problem = str(ex)
                    if ctx.entries:
                        ctx.warn(f"nilfs2 tree truncated: {ex}")
                        return
            ctx.add_other("nilfs2-volume", "nilfs2")
            ctx.warn(f"nilfs2: volume {sb0['label']!r} not read: {problem}")


HANDLERS = [Nilfs2]
