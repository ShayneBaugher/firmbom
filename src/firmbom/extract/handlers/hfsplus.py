"""HFS+ and HFSX volumes (macOS disk images, installers, Time Machine and iOS-era firmware dumps).

Layout (all big-endian): the volume header at byte 1024 ("H+" version 4, "HX" version 5 case-sensitive), five
special-file forks (allocation, extents overflow, catalog, attributes, startup), each fork holding eight inline
extents. A volume inside an old HFS wrapper ("BD" master directory block with an embedded "H+" extent) is found
through the wrapper. The catalog B-tree maps (parent CNID, UTF-16 name) to folder and file records; file records
carry the BSD mode, the data and resource fork descriptors. Forks with more than eight extents continue in the
extents-overflow B-tree.

Handled: directories, regular files, symlinks (the data fork holds the target), device/fifo/socket entries (listed),
file hard links (``hlnk`` files resolved through "HFS+ Private Data"), and transparently compressed files (decmpfs
attribute, types 3/4 zlib, 7/8 LZVN, 9/10 stored, 11/12 LZFSE; LZFSE FSE blocks are reported). The private
directories and the journal are not emitted; journals are not replayed. Extended attributes (attributes B-tree,
inline and fork records with their extents-continuation records) become members ``<path>#xattr/<name>`` (the volume
root's are ``#xattr/<name>``); a non-empty resource fork becomes ``<path>#rsrc`` unless decmpfs consumed it. The
Finder info of the catalog record is not an attribute and is not emitted. Spec: Apple TN1150 (HFS Plus Volume Format).
"""

from __future__ import annotations

import struct
import zlib
from typing import Iterator

from ..base import CHUNK, Handler, NotThisFormat, read_at
from ._applecomp import AppleCompError, lzfse_decompress, lzvn_decompress
from ._fsio import MAX_DEPTH, add_stream, read_region
from .partitions import file_end

MAX_ITEMS = 2_000_000
MAX_TREE_BYTES = 512 << 20
ROOT = 2
UF_COMPRESSED = 0x20


class _Bad(Exception):
    pass


def _vh(f, base: int, end: int) -> dict:
    h = read_at(f, base + 1024, 512)
    if len(h) < 512:
        raise NotThisFormat("short volume header")
    sig = h[:2]
    if sig == b"BD":  # HFS wrapper: the HFS+ volume is embedded
        blk = struct.unpack_from(">I", h, 0x14)[0]
        first = struct.unpack_from(">H", h, 0x1C)[0]
        if h[0x7C:0x7E] != b"H+" or blk == 0:
            raise NotThisFormat("plain HFS (not HFS+) volume")
        start, cnt = struct.unpack_from(">HH", h, 0x7E)
        inner = base + first * 512 + start * blk
        v = _vh(f, inner, end)
        v["wrapper_len"] = cnt * blk
        return v
    if sig not in (b"H+", b"HX"):
        raise NotThisFormat("no HFS+ signature")
    version, attrs = struct.unpack_from(">HI", h, 2)
    bsize, total = struct.unpack_from(">II", h, 40)
    if version not in (4, 5) or bsize < 512 or bsize > (1 << 26) or bsize & (bsize - 1) or total == 0:
        raise NotThisFormat("implausible HFS+ volume header")
    forks = {n: h[off:off + 80] for n, off in (("alloc", 112), ("extents", 192), ("catalog", 272), ("attrs", 352))}
    cat_size = struct.unpack_from(">Q", forks["catalog"], 0)[0]
    if cat_size == 0 or cat_size > MAX_TREE_BYTES:
        raise NotThisFormat("HFS+ catalog fork implausible")
    return {"base": base, "bsize": bsize, "total": total, "case_sensitive": sig == b"HX", "forks": forks,
            "attrs": attrs, "files": struct.unpack_from(">I", h, 32)[0], "folders": struct.unpack_from(">I", h, 36)[0]}


def _extents(fork: bytes) -> list[tuple[int, int]]:
    out = []
    for i in range(8):
        s, c = struct.unpack_from(">II", fork, 16 + 8 * i)
        if c:
            out.append((s, c))
    return out


class _Vol:
    def __init__(self, f, vh: dict, end: int):
        self.f, self.vh, self.end = f, vh, end
        self.bs = vh["bsize"]
        self.base = vh["base"]
        self.overflow: dict[tuple[int, int], list[tuple[int, list[tuple[int, int]]]]] = {}

    def stream(self, extents: list[tuple[int, int]], size: int) -> Iterator[bytes]:
        left = size
        for s, c in extents:
            if left <= 0:
                return
            n = min(c * self.bs, left)
            pos = self.base + s * self.bs
            if pos >= self.end:
                return
            got = 0
            for b in read_region(self.f, pos, min(n, self.end - pos)):
                got += len(b)
                yield b
            if got < n:
                yield bytes(n - got)
            left -= n

    def read(self, extents, pos: int, n: int) -> bytes:
        """Read ``n`` bytes at logical ``pos`` of a fork given by its extents."""
        out = b""
        skip = pos
        for s, c in extents:
            span = c * self.bs
            if skip >= span:
                skip -= span
                continue
            take = min(span - skip, n - len(out))
            out += read_at(self.f, self.base + s * self.bs + skip, take)
            skip = 0
            if len(out) >= n:
                break
        return out

    def fork_extents(self, fork: bytes, fileid: int, ftype: int) -> list[tuple[int, int]]:
        ext = _extents(fork)
        have = sum(c for _s, c in ext)
        total = struct.unpack_from(">I", fork, 12)[0]
        if have < total:
            for start, more in self.overflow.get((ftype, fileid), []):
                if start == have:
                    ext += more
                    have += sum(c for _s, c in more)
        return ext


class _Tree:
    def __init__(self, vol: _Vol, fork: bytes, fileid: int):
        self.vol = vol
        self.ext = vol.fork_extents(fork, fileid, 0)
        self.size = struct.unpack_from(">Q", fork, 0)[0]
        hdr = vol.read(self.ext, 14, 106)
        if len(hdr) < 106:
            raise _Bad("B-tree header unreadable")
        _depth, _root, _leafrecs, first, _last, nsize, _maxkey, total = struct.unpack_from(">HIIIIHHI", hdr, 0)
        if nsize < 512 or nsize > 65536 or nsize & (nsize - 1):
            raise _Bad("bad B-tree node size")
        self.nsize, self.first, self.total = nsize, first, total

    def leaves(self) -> Iterator[bytes]:
        node, seen = self.first, 0
        while node and seen <= self.total:
            seen += 1
            buf = self.vol.read(self.ext, node * self.nsize, self.nsize)
            if len(buf) < self.nsize:
                raise _Bad("B-tree node outside the volume")
            flink, _b, kind, _h, nrec = struct.unpack_from(">IIbBH", buf, 0)
            if kind != -1:
                raise _Bad("B-tree leaf chain reaches a non-leaf node")
            offs = [struct.unpack_from(">H", buf, self.nsize - 2 * (i + 1))[0] for i in range(nrec + 1)]
            for i in range(nrec):
                a, b = offs[i], offs[i + 1]
                if 14 <= a < b <= self.nsize:
                    yield buf[a:b]
            node = flink


def _uni(b: bytes) -> str:
    return b.decode("utf-16-be", "replace")


def _rec_data(rec: bytes) -> tuple[bytes, bytes]:
    klen = struct.unpack_from(">H", rec, 0)[0]
    pos = 2 + klen
    pos += pos & 1
    return rec[:2 + klen], rec[pos:]


def _decmpfs(vol, attr: bytes, rsrc, usize_hint: int | None):
    """(uncompressed size, generator of the bytes) for a decmpfs attribute; ``rsrc`` is a callable returning the
    resource fork bytes when the type keeps data there."""
    if len(attr) < 16 or attr[:4] != b"fpmc":
        raise AppleCompError("no decmpfs header")
    typ, size = struct.unpack_from("<IQ", attr, 4)
    body = attr[16:]

    def inline(fn):
        def g():
            if typ in (3,) and body[:1] and body[0] & 0x0F == 0x0F:
                yield body[1:size + 1]
            elif typ in (7, 11) and body[:1] == b"\xff":
                yield body[1:size + 1]
            else:
                yield fn(body, size)
        return g()

    if typ == 3:
        return size, inline(lambda b, n: zlib.decompressobj().decompress(b, n))
    if typ == 7:
        return size, inline(lzvn_decompress)
    if typ == 11:
        return size, inline(lzfse_decompress)
    if typ == 9:
        return size, iter([body[1:size + 1]])
    if typ in (4, 8, 10, 12):
        def g():
            rf = rsrc()
            if typ == 10:
                yield rf[:size]
                return
            if typ == 4:
                base = 0x100
                # the zlib resource fork: resource header, then a little-endian table of (offset, size) pairs
                nblk = struct.unpack_from("<I", rf, base + 4)[0]
                if nblk > (size >> 12) + 2:
                    raise AppleCompError("decmpfs block count")
                tbl = [struct.unpack_from("<II", rf, base + 8 + 8 * i) for i in range(nblk)]
                chunks = [rf[base + 4 + o:base + 4 + o + n] for o, n in tbl]
            else:
                nblk = (size + 65535) // 65536
                offs = struct.unpack_from(f"<{nblk + 1}I", rf, 0)
                chunks = [rf[offs[i]:offs[i + 1]] for i in range(nblk)]
            left = size
            for c in chunks:
                want = min(65536, left)
                if typ == 4:
                    out = c[1:want + 1] if c[:1] and c[0] & 0x0F == 0x0F else zlib.decompressobj().decompress(c, want)
                elif c[:1] == b"\x06":
                    out = c[1:want + 1]
                else:
                    out = (lzvn_decompress if typ == 8 else lzfse_decompress)(c, want)
                yield out
                left -= len(out)
        return size, g()
    raise AppleCompError(f"decmpfs type {typ} not supported")


class HfsPlus(Handler):
    name = "hfsplus"
    magics = [(1024, b"H+"), (1024, b"HX"), (1024, b"BD")]
    is_filesystem = True
    carvable = False
    priority = 50

    def probe(self, f, offset, size):
        try:
            v = _vh(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        n = v.get("wrapper_len") or v["total"] * v["bsize"]
        return self.match(offset, min(n, size - offset), hfs_kind="HFSX" if v["case_sensitive"] else "HFS+")

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            vh = _vh(f, offset, end)
            vol = _Vol(f, vh, end)
            ctx.meta["hfsplus"] = {"block_size": vh["bsize"], "blocks": vh["total"], "case_sensitive": vh["case_sensitive"],
                                   "files": vh["files"], "folders": vh["folders"]}
            try:
                self._walk(vol, vh, ctx)
            except (_Bad, struct.error, IndexError, zlib.error, OSError, ValueError) as ex:
                if not ctx.entries:
                    raise NotThisFormat(f"hfs+: {ex}") from ex
                ctx.warn(f"hfs+ tree truncated: {ex}")

    def _attributes(self, vol: _Vol, vh: dict, ctx) -> tuple[dict[int, bytes], dict[int, list]]:
        """The attributes B-tree: (decmpfs payloads, every other extended attribute by CNID).

        Records: 0x10 inline data, 0x20 fork data (a fork descriptor, more extents in 0x30 records keyed by the
        first block they map). Each xattr becomes ``(name, bytes | (size, extents))``."""
        decmp: dict[int, bytes] = {}
        xattrs: dict[int, list] = {}
        more: dict[tuple[int, str], list[tuple[int, list[tuple[int, int]]]]] = {}
        fork_attrs: list[tuple[int, str, int, list[tuple[int, int]], int]] = []
        if vh["forks"]["attrs"][:8] == bytes(8) or not struct.unpack_from(">I", vh["forks"]["attrs"], 12)[0]:
            return decmp, xattrs
        n = 0
        try:
            for rec in _Tree(vol, vh["forks"]["attrs"], 8).leaves():
                key, data = _rec_data(rec)
                if len(key) < 14 or len(data) < 16:
                    continue
                fid, start = struct.unpack_from(">II", key, 4)
                nlen = struct.unpack_from(">H", key, 12)[0]
                name = _uni(key[14:14 + 2 * nlen])
                rtype = struct.unpack_from(">I", data, 0)[0]
                n += 1
                if n % 4096 == 0:
                    ctx.check()
                if n > MAX_ITEMS:
                    ctx.warn("hfs+: attribute record limit reached")
                    break
                if rtype == 0x10:
                    sz = struct.unpack_from(">I", data, 12)[0]
                    val = data[16:16 + sz]
                    if name == "com.apple.decmpfs":
                        decmp[fid] = val
                    else:
                        xattrs.setdefault(fid, []).append((name, val))
                elif rtype == 0x20 and len(data) >= 88:
                    fork = data[8:88]
                    fork_attrs.append((fid, name, struct.unpack_from(">Q", fork, 0)[0], _extents(fork),
                                       struct.unpack_from(">I", fork, 12)[0]))
                elif rtype == 0x30 and len(data) >= 72:
                    more.setdefault((fid, name), []).append(
                        (start, [(s, c) for s, c in struct.iter_unpack(">II", data[8:72]) if c]))
        except _Bad as ex:
            ctx.warn(f"hfs+ attributes tree unreadable: {ex}")
        for fid, name, size, ext, total in fork_attrs:
            have = sum(c for _s, c in ext)
            for start, ex2 in sorted(more.get((fid, name), []), key=lambda t: t[0]):
                if start == have and have < total:
                    ext += ex2
                    have += sum(c for _s, c in ex2)
            if have * vol.bs < size:
                ctx.warn(f"hfs+: attribute {name!r} of CNID {fid}: extents cover {have * vol.bs} of {size} bytes")
            if name == "com.apple.decmpfs":
                if size <= (1 << 20):
                    decmp[fid] = b"".join(vol.stream(ext, size))
            else:
                xattrs.setdefault(fid, []).append((name, (size, ext)))
        return decmp, xattrs

    def _emit_xattrs(self, vol: _Vol, ctx, xattrs: dict, rel: str, fid: int) -> None:
        """Extended attributes of one catalog entry as members ``<path>#xattr/<name>``."""
        for name, val in sorted(xattrs.get(fid, ()), key=lambda t: t[0]):
            safe = name.replace("/", "_").replace("\x00", "_")
            if safe in ("", ".", ".."):
                safe = "_" + safe
            tgt = f"{rel}#xattr/{safe}" if rel else f"#xattr/{safe}"
            if isinstance(val, bytes):
                ctx.add_file(tgt, val, meta={"hfsplus_xattr": name})
            else:
                add_stream(ctx, tgt, val[0], vol.stream(val[1], val[0]), meta={"hfsplus_xattr": name})

    def _emit_rsrc(self, vol: _Vol, ctx, rel: str, fid: int, rfork: bytes) -> None:
        """A resource fork as the member ``<path>#rsrc``."""
        rs = struct.unpack_from(">Q", rfork, 0)[0]
        if rs:
            add_stream(ctx, f"{rel}#rsrc", rs, vol.stream(vol.fork_extents(rfork, fid, 0xFF), rs),
                       meta={"hfsplus_fork": "resource"})

    def _walk(self, vol: _Vol, vh: dict, ctx) -> None:
        if vh["forks"]["extents"][:8] != bytes(8):
            for rec in _Tree(vol, vh["forks"]["extents"], 3).leaves():
                key, data = _rec_data(rec)
                if len(key) < 12 or len(data) < 64:
                    continue
                ftype, fid, start = struct.unpack_from(">xxBxII", key, 0)
                vol.overflow.setdefault((ftype, fid), []).append(
                    (start, [(s, c) for s, c in struct.iter_unpack(">II", data[:64]) if c]))
        decmp, xattrs = self._attributes(vol, vh, ctx)
        kids: dict[int, list[tuple[str, bytes]]] = {}
        n = 0
        for rec in _Tree(vol, vh["forks"]["catalog"], 4).leaves():
            key, data = _rec_data(rec)
            if len(key) < 8 or len(data) < 2:
                continue
            rtype = struct.unpack_from(">H", data, 0)[0]
            if rtype not in (1, 2):
                continue
            parent = struct.unpack_from(">I", key, 2)[0]
            nlen = struct.unpack_from(">H", key, 6)[0]
            kids.setdefault(parent, []).append((_uni(key[8:8 + 2 * nlen]), data))
            n += 1
            if n % 4096 == 0:
                ctx.check()
            if n > MAX_ITEMS:
                ctx.warn("hfs+: catalog entry limit reached")
                break
        priv = {}
        for nm, rec in kids.get(ROOT, []):
            if nm.startswith("\x00\x00\x00\x00HFS+ Private Data") and rec[:2] == b"\x00\x01":
                priv = {n2: r2 for n2, r2 in kids.get(struct.unpack_from(">I", rec, 8)[0], [])}
        stack = [(ROOT, "", 0)]
        seen = {ROOT}
        while stack:
            ctx.check()
            cnid, prefix, depth = stack.pop()
            if depth > MAX_DEPTH:
                ctx.warn("hfs+: directory depth limit")
                continue
            for nm, rec in kids.get(cnid, []):
                nm = nm.replace("/", "_")
                rel = f"{prefix}/{nm}" if prefix else nm
                mode = struct.unpack_from(">H", rec, 42)[0] & 0o7777 or None
                if rec[:2] == b"\x00\x01":  # folder
                    fid = struct.unpack_from(">I", rec, 8)[0]
                    if nm.startswith(("\x00\x00\x00\x00HFS+ Private", ".HFS+ Private")) and cnid == ROOT:
                        continue
                    ctx.add_dir(rel, mode)
                    self._emit_xattrs(vol, ctx, xattrs, rel, fid)
                    if fid not in seen:
                        seen.add(fid)
                        stack.append((fid, rel, depth + 1))
                    continue
                self._file(vol, ctx, rel, rec, priv, decmp, xattrs)
        if xattrs.get(ROOT):
            self._emit_xattrs(vol, ctx, xattrs, "", ROOT)

    def _file(self, vol: _Vol, ctx, rel: str, rec: bytes, priv: dict, decmp: dict, xattrs: dict) -> None:
        if rec[48:56] == b"hlnk" + b"hfs+":
            inode = struct.unpack_from(">I", rec, 44)[0]
            tgt = priv.get(f"iNode{inode}")
            if tgt is None:
                ctx.warn(f"hfs+: {rel}: hard link target iNode{inode} missing")
                ctx.add_other(rel, "hardlink")
                return
            rec = tgt
        fid = struct.unpack_from(">I", rec, 8)[0]
        kept = self._file_data(vol, ctx, rel, rec, decmp)
        self._emit_xattrs(vol, ctx, xattrs, rel, fid)
        # a resource fork that carries decmpfs data (types 4, 8, 10, 12) is consumed by the decompression
        if kept is False:
            try:
                self._emit_rsrc(vol, ctx, rel, fid, rec[168:248])
            except (struct.error, IndexError, ValueError, OSError) as ex:
                ctx.warn(f"hfs+: {rel}: resource fork unreadable ({ex})")

    def _file_data(self, vol: _Vol, ctx, rel: str, rec: bytes, decmp: dict) -> bool | None:
        """Emit the data fork. None: not a regular file; True: the resource fork was consumed (decmpfs);
        False: a regular file whose resource fork is still to be emitted."""
        fid = struct.unpack_from(">I", rec, 8)[0]
        mode = struct.unpack_from(">H", rec, 42)[0]
        fmt = mode & 0o170000
        dfork, rfork = rec[88:168], rec[168:248]
        size = struct.unpack_from(">Q", dfork, 0)[0]
        perm = mode & 0o7777 or None
        if fmt == 0o120000:
            tgt = b"".join(vol.stream(vol.fork_extents(dfork, fid, 0), min(size, 4096)))
            ctx.add_symlink(rel, tgt.split(b"\0")[0], perm)
            return None
        if fmt in (0o020000, 0o060000, 0o010000, 0o140000):
            ctx.add_other(rel, {0o020000: "chardev", 0o060000: "blockdev", 0o010000: "fifo", 0o140000: "socket"}[fmt])
            return None
        owner_flags = rec[41]
        if owner_flags & UF_COMPRESSED and fid in decmp and size == 0:
            def rsrc():
                rs = struct.unpack_from(">Q", rfork, 0)[0]
                if rs > (1 << 30):
                    raise AppleCompError("resource fork too large")
                return b"".join(vol.stream(vol.fork_extents(rfork, fid, 0xFF), rs))
            try:
                usize, gen = _decmpfs(vol, decmp[fid], rsrc, None)
            except AppleCompError as ex:
                ctx.warn(f"hfs+: {rel}: {ex}; compressed content not read")
                ctx.add_other(rel, "decmpfs-unread")
                return False

            def safe():
                try:
                    yield from gen
                except (AppleCompError, zlib.error, struct.error, ValueError) as ex:
                    ctx.warn(f"hfs+: {rel}: compressed data damaged ({ex}); padded with zeros")
            add_stream(ctx, rel, usize, safe(), mode=perm)
            return struct.unpack_from("<I", decmp[fid], 4)[0] in (4, 8, 10, 12)
        add_stream(ctx, rel, size, vol.stream(vol.fork_extents(dfork, fid, 0), size), mode=perm)
        return False


HANDLERS = [HfsPlus]
