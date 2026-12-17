"""Windows Imaging (WIM) archives: install.wim, boot.wim, winre.wim, captured system images.

Header (little-endian, 208 bytes): "MSWIM\\0\\0\\0", flags (0x20000 XPRESS, 0x40000 LZX, 0x80000 LZMS), chunk size,
image count and the resource entries for the offset (lookup) table, the XML data and the boot metadata.
A resource entry is (size | flags << 56, offset, original size); a compressed resource is a table of chunk
offsets followed by independently compressed chunks (a chunk whose stored size equals its size is raw).
The lookup table maps SHA-1 hashes to resources; each image's metadata resource holds the security block and the
directory tree (dentries with the hash of the unnamed data stream). XPRESS (Huffman), LZX and LZMS (handlers/fs4_lzms.py) are decoded here, including the solid resources of version 3584
WIMs and ESD files (one resource holds many streams: its 16-byte header gives the size, compression and chunk size; the
chunk table lists compressed chunk sizes; the lookup table holds a resource entry flagged 0x10 with the size field
0x100000000 and, for each stream, an entry whose offset is counted from the start of the run of solid resources).
Split WIMs (.swm) are read for the parts that are present.
"""

from __future__ import annotations

import struct
from typing import Iterator

from ..base import Handler, NotThisFormat, read_at
from ..lzx import LzxError
from ._fsio import MAX_DEPTH, add_stream, fit, room
from .fs4_lzms import LzmsError
from .partitions import file_end, safe_name

MAGIC = b"MSWIM\0\0\0"
F_COMPRESSION, F_XPRESS, F_LZX, F_LZMS = 0x2, 0x20000, 0x40000, 0x80000
R_METADATA, R_COMPRESSED, R_SOLID = 0x02, 0x04, 0x10
SOLID_MAGIC = 1 << 32
MAX_SOLID_CHUNK = 1 << 28
MAX_META = 512 << 20
MAX_ENTRIES = 2_000_000
ZERO_HASH = bytes(20)


class _Bad(Exception):
    pass


# ----------------------------------------------------------------------------------------------- XPRESS

def xpress_decompress(data: bytes, out_len: int) -> bytes:
    """XPRESS with Huffman coding ([MS-XCA] 2.1): 256 bytes of 4-bit code lengths, then the bit stream."""
    if len(data) < 256:
        raise _Bad("XPRESS chunk too short")
    lens = [0] * 512
    for i in range(256):
        b = data[i]
        lens[2 * i], lens[2 * i + 1] = b & 15, b >> 4
    table = [0] * (1 << 15)
    code = 0
    for ln in range(1, 16):
        for sym in range(512):
            if lens[sym] != ln:
                continue
            span = 1 << (15 - ln)
            start = code << (15 - ln)
            if start + span > 1 << 15:
                raise _Bad("over-subscribed XPRESS code")
            table[start:start + span] = [(sym << 4) | ln] * span
            code += 1
        code <<= 1
    pos = 256
    n = len(data)

    def word(p: int) -> int:
        return data[p] | (data[p + 1] << 8) if p + 1 < n else 0

    bitbuf = (word(pos) << 16) | word(pos + 2)
    pos += 4
    left = 32
    out = bytearray()
    while len(out) < out_len:
        e = table[(bitbuf >> (32 - 15)) & 0x7FFF]
        ln = e & 15
        if ln == 0:
            raise _Bad("invalid XPRESS code")
        sym = e >> 4
        bitbuf = (bitbuf << ln) & 0xFFFFFFFF
        left -= ln
        if left < 16:
            bitbuf |= word(pos) << (16 - left)
            pos += 2
            left += 16
        if sym < 256:
            out.append(sym)
            continue
        sym -= 256
        length = sym & 15
        obits = sym >> 4
        if length == 15:
            if pos >= n:
                raise _Bad("XPRESS truncated")
            length = data[pos]
            pos += 1
            if length == 255:
                length = word(pos)
                pos += 2
                if length == 0:
                    length = struct.unpack_from("<I", data, pos)[0]
                    pos += 4
            else:
                length += 15
        length += 3
        off = (1 << obits) | (bitbuf >> (32 - obits) if obits else 0)
        bitbuf = (bitbuf << obits) & 0xFFFFFFFF
        left -= obits
        if left < 16:
            bitbuf |= word(pos) << (16 - left)
            pos += 2
            left += 16
        if off > len(out):
            raise _Bad("XPRESS offset before the start")
        for _ in range(length):
            out.append(out[-off])
        if pos > n + 8:
            raise _Bad("XPRESS input exhausted")
    return bytes(out[:out_len])


# ----------------------------------------------------------------------------------------------- reader

class _Wim:
    def __init__(self, f, base: int, end: int, h: bytes):
        self.f, self.base, self.end = f, base, end
        self.flags = struct.unpack_from("<I", h, 16)[0]
        self.chunk = struct.unpack_from("<I", h, 20)[0]
        self.nimages = struct.unpack_from("<I", h, 44)[0]
        self.h = h
        self.solids: list[list] = []  # [offset in file, compressed size, uncompressed size, ctype, chunk, chunk offsets]
        self._chunk_cache: tuple[int, int, bytes] | None = None
        self._chunk_failed: dict[tuple[int, int], str] = {}  # a chunk that failed once is not decoded again per stream

    def decomp(self, ctype: int, data: bytes, ulen: int, cs: int) -> bytes:
        try:
            if ctype == 1:
                return xpress_decompress(data, ulen)
            if ctype == 2:
                from ..lzx import decompress
                return decompress(data, max(15, (cs - 1).bit_length()), ulen, wim=True)
            if ctype == 3:
                from .fs4_lzms import decompress as lzms
                return lzms(data, ulen)
        except (LzxError, LzmsError, IndexError, struct.error, ValueError) as ex:
            raise _Bad(f"chunk of {len(data)} bytes: {ex}") from ex
        raise _Bad(f"unsupported compression type {ctype}")

    def solid_chunks(self, idx: int, off: int, n: int) -> Iterator[bytes]:
        """Bytes [off, off + n) of solid resource ``idx``, decompressing only the chunks they touch."""
        pos, size, usize, ctype, cs, offs = self.solids[idx]
        nch = (usize + cs - 1) // cs
        if offs is None:
            raw = read_at(self.f, pos + 16, 4 * nch)
            if len(raw) != 4 * nch:
                raise _Bad("solid chunk table truncated")
            sizes = struct.unpack_from("<%dI" % nch, raw)
            offs = [16 + 4 * nch]
            for s in sizes:
                offs.append(offs[-1] + s)
            if offs[-1] > size:
                raise _Bad("solid chunks larger than the resource")
            self.solids[idx][5] = offs
        while n > 0:
            ci = off // cs
            ulen = min(cs, usize - ci * cs)
            if ci >= nch or ulen <= 0:
                raise _Bad("solid read past the resource")
            if (idx, ci) in self._chunk_failed:
                raise _Bad(self._chunk_failed[(idx, ci)])
            if self._chunk_cache and self._chunk_cache[:2] == (idx, ci):
                data = self._chunk_cache[2]
            else:
                comp = read_at(self.f, pos + offs[ci], offs[ci + 1] - offs[ci])
                if len(comp) != offs[ci + 1] - offs[ci]:
                    raise _Bad("truncated solid chunk")
                try:
                    data = comp if len(comp) == ulen else self.decomp(ctype, comp, ulen, cs)
                except _Bad as ex:
                    self._chunk_failed[(idx, ci)] = str(ex)
                    raise
                self._chunk_cache = (idx, ci, data)
            a = off - ci * cs
            take = min(n, ulen - a)
            yield data[a:a + take]
            off += take
            n -= take

    @staticmethod
    def entry(b: bytes, o: int) -> tuple[int, int, int, int]:
        sz, off, orig = struct.unpack_from("<QQQ", b, o)
        return sz & ((1 << 56) - 1), sz >> 56, off, orig

    def chunks(self, res: tuple[int, int, int, int]) -> Iterator[bytes]:
        size, flags, off, orig = res
        if flags & R_SOLID:
            yield from self.solid_chunks(flags >> 8, off, orig)
            return
        pos = self.base + off
        if pos + size > self.end:
            raise _Bad("resource lies outside the file")
        if not flags & R_COMPRESSED or not self.flags & F_COMPRESSION:
            left = size if not flags & R_COMPRESSED else orig
            f = self.f
            f.seek(pos)
            while left > 0:
                b = f.read(min(1 << 20, left))
                if not b:
                    return
                left -= len(b)
                yield b
            return
        cs = self.chunk
        if cs < 512 or cs > (1 << 26):
            raise _Bad("bad chunk size")
        nch = (orig + cs - 1) // cs
        w = 8 if orig > 0xFFFFFFFF else 4
        tbl_len = (nch - 1) * w
        if tbl_len > size:
            raise _Bad("chunk table larger than the resource")
        raw = read_at(self.f, pos, tbl_len)
        offs = [0] + [int.from_bytes(raw[i * w:(i + 1) * w], "little") for i in range(nch - 1)] + [size - tbl_len]
        for i in range(nch):
            a, b = offs[i], offs[i + 1]
            if b < a or b > size - tbl_len:
                raise _Bad("chunk offsets out of order")
            ulen = min(cs, orig - i * cs)
            data = read_at(self.f, pos + tbl_len + a, b - a)
            if len(data) != b - a:
                raise _Bad("truncated chunk")
            if b - a == ulen:
                yield data
            else:
                yield self.decomp(1 if self.flags & F_XPRESS else 2 if self.flags & F_LZX else 3 if self.flags & F_LZMS
                                  else 0, data, ulen, cs)

    def read_all(self, res, limit: int) -> bytes:
        if res[3] > limit:
            raise _Bad("resource larger than the limit")
        return b"".join(self.chunks(res))[:res[3]]


class Wim(Handler):
    name = "wim"
    magics = [(0, MAGIC)]
    is_filesystem = True
    priority = 55

    def probe(self, f, offset, size):
        h = read_at(f, offset, 208)
        if len(h) < 208 or h[:8] != MAGIC or struct.unpack_from("<I", h, 8)[0] != 208:
            return None
        if struct.unpack_from("<I", h, 12)[0] not in (0x10D00, 0xE00, 0x10C00):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            h = read_at(f, offset, 208)
            if len(h) < 208 or h[:8] != MAGIC:
                raise NotThisFormat("no WIM header")
            w = _Wim(f, offset, end, h)
            part, parts = struct.unpack_from("<HH", h, 40)
            if parts > 1:
                ctx.warn(f"wim: part {part} of {parts}; resources held by other parts are missing")
            try:
                self._read(w, h, ctx)
            except (_Bad, struct.error, IndexError, ValueError, OSError) as ex:
                if not ctx.entries:
                    raise NotThisFormat(f"wim: {ex}") from ex
                ctx.warn(f"wim tree truncated: {ex}")

    def _read(self, w: _Wim, h: bytes, ctx) -> None:
        lsize, lflags, loff, lorig = w.entry(h, 48)
        if not lsize or lsize > (256 << 20):
            raise _Bad("no lookup table")
        table = w.read_all((lsize, lflags, loff, lorig), 256 << 20)
        by_hash, metas = self._lookup(w, table, ctx)
        info = {"images": w.nimages, "compression": "xpress" if w.flags & F_XPRESS else "lzx" if w.flags & F_LZX
                else "lzms" if w.flags & F_LZMS else "none", "chunk_size": w.chunk}
        if w.solids:
            info["solid_resources"] = len(w.solids)
        xsize, xflags, xoff, xorig = w.entry(h, 72)
        names = []
        if xorig and xorig < (64 << 20):
            try:
                xml = w.read_all((xsize, xflags, xoff, xorig), 64 << 20)
                text = xml[2:].decode("utf-16-le", "replace") if xml[:2] == b"\xff\xfe" else xml.decode("utf-16-le", "replace")
                import re
                for mm in re.finditer(r"<IMAGE INDEX=\"(\d+)\">(.*?)</IMAGE>", text, re.S):
                    nm = re.search(r"<NAME>(.*?)</NAME>", mm.group(2), re.S)
                    names.append((mm.group(1), nm.group(1) if nm else ""))
                info["image_names"] = [n for _i, n in names][:32]
                ver = re.search(r"<PRODUCTNAME>(.*?)</PRODUCTNAME>", text, re.S)
                if ver:
                    info["product"] = ver.group(1)[:100]
            except _Bad:
                pass
        ctx.meta["wim"] = info
        if not metas:
            raise _Bad("no image metadata resources")
        multi = len(metas) > 1
        for idx, res in enumerate(metas, 1):
            label = ""
            if multi:
                nm = dict(names).get(str(idx), "")
                label = f"{idx}-{safe_name(nm, 'image')}"
            try:
                meta = w.read_all(res, MAX_META)
            except _Bad as ex:
                ctx.warn(f"wim: image {idx} metadata unreadable: {ex}")
                continue
            self._tree(w, meta, by_hash, label, ctx)

    @staticmethod
    def _streams(meta: bytes, pos: int, count: int, hv: bytes, ctx) -> tuple[int, bytes]:
        """Skip ``count`` stream entries (length, reserved, SHA-1, name length, name) from ``pos``; return the new
        position and the hash of the unnamed stream (or ``hv`` when there is none). Named streams are not extracted."""
        named = 0
        for _ in range(count):
            if pos + 38 > len(meta):
                raise _Bad("stream entry out of range")
            ln = struct.unpack_from("<Q", meta, pos)[0]
            if ln < 38 or pos + ln > len(meta):
                raise _Bad("stream entry out of range")
            if struct.unpack_from("<H", meta, pos + 36)[0] == 0:
                if meta[pos + 16:pos + 36] != ZERO_HASH or hv == ZERO_HASH:
                    hv = meta[pos + 16:pos + 36]
            else:
                named += 1
            pos += (ln + 7) & ~7
        if named:
            ctx.warn(f"wim: {named} named (alternate) data stream(s) not extracted")
        return pos, hv

    @staticmethod
    def _lookup(w: _Wim, table: bytes, ctx) -> tuple[dict, list]:
        """Hash -> resource for every stream, and the metadata resources. A run of entries flagged solid holds resource
        entries (size field 0x100000000) and stream entries whose offsets run through the run's resources in order."""
        by_hash: dict[bytes, tuple[int, int, int, int]] = {}
        metas: list[tuple[int, int, int, int]] = []
        run_res: list[int] = []
        run_blobs: list[tuple[bytes, int, int]] = []

        def flush() -> None:
            for hv, off, size in run_blobs:
                for k in run_res:
                    usize = w.solids[k][2]
                    if off + size <= usize:
                        by_hash.setdefault(hv, (size, R_SOLID | k << 8, off, size))
                        break
                    off -= usize
                else:
                    ctx.warn("wim: a stream does not fit the solid resources of its run")
            run_res.clear()
            run_blobs.clear()

        for i in range(len(table) // 50):
            e = table[i * 50:(i + 1) * 50]
            size, flags, off, orig = w.entry(e, 0)
            hv = e[30:50]
            if flags & R_SOLID:
                if orig == SOLID_MAGIC:
                    head = read_at(w.f, w.base + off, 16)
                    if len(head) < 16 or size < 16:
                        raise _Bad("solid resource header truncated")
                    usize, cs, ctype = struct.unpack("<QII", head)
                    if cs < 512 or cs & (cs - 1) or cs > MAX_SOLID_CHUNK or ctype not in (0, 1, 2, 3):
                        raise _Bad(f"solid resource with chunk size {cs}, compression {ctype}")
                    if usize > (1 << 40) or off + size > w.end - w.base:
                        raise _Bad("solid resource lies outside the file")
                    w.solids.append([w.base + off, size, usize, ctype, cs, None])
                    run_res.append(len(w.solids) - 1)
                else:
                    run_blobs.append((hv, off, size))
                continue
            if run_res or run_blobs:
                flush()
            if flags & R_METADATA:
                metas.append((size, flags, off, orig))
            else:
                by_hash[hv] = (size, flags, off, orig)
        flush()
        return by_hash, metas

    def _tree(self, w: _Wim, meta: bytes, by_hash: dict, label: str, ctx) -> None:
        sec = struct.unpack_from("<I", meta, 0)[0]
        root = (sec + 7) & ~7
        if sec < 8 or root >= len(meta):
            raise _Bad("bad security block")
        stack = [(root, label, 0)]
        count = 0
        while stack:
            ctx.check()
            pos, prefix, depth = stack.pop()
            if depth > MAX_DEPTH:
                ctx.warn("wim: directory depth limit")
                continue
            first = True
            while pos + 102 <= len(meta):
                ln = struct.unpack_from("<Q", meta, pos)[0]
                if ln == 0:
                    break
                if ln < 102 or pos + ln > len(meta):
                    raise _Bad("dentry out of range")
                count += 1
                if count > MAX_ENTRIES:
                    ctx.warn("wim: entry limit reached")
                    return
                attrs, _secid, sub = struct.unpack_from("<IiQ", meta, pos + 8)
                hv = meta[pos + 64:pos + 84]
                tag = struct.unpack_from("<I", meta, pos + 88)[0]
                nlen = struct.unpack_from("<H", meta, pos + 100)[0]
                name = meta[pos + 102:pos + 102 + nlen].decode("utf-16-le", "replace")
                here = pos
                pos += (ln + 7) & ~7
                nstreams = struct.unpack_from("<H", meta, here + 96)[0]
                if nstreams:  # stream entries follow the dentry; the unnamed one holds the data hash of such a file
                    pos, hv = self._streams(meta, pos, nstreams, hv, ctx)
                if depth == 0 and first and not name:
                    first = False
                    if attrs & 0x10 and sub:
                        stack.append((sub, prefix, depth + 1))
                    continue
                first = False
                rel = f"{prefix}/{name}" if prefix else name
                if attrs & 0x10 and not attrs & 0x400:
                    ctx.add_dir(rel)
                    if sub:
                        stack.append((sub, rel, depth + 1))
                    continue
                res = by_hash.get(hv)
                if attrs & 0x400 and tag in (0xA000000C, 0xA0000003) and res is not None:
                    try:
                        buf = b"\0" * 8 + w.read_all(res, 1 << 16)
                        tgt = _reparse_target(struct.pack("<I", tag) + buf[4:])
                    except _Bad:
                        tgt = None
                    if tgt:
                        ctx.add_symlink(rel, tgt)
                        continue
                if hv == ZERO_HASH:
                    ctx.add_file(rel, b"")
                elif res is None:
                    ctx.warn(f"wim: {rel}: content resource missing (another part of a split WIM?)")
                    ctx.add_other(rel, "missing-resource")
                else:
                    failed: list[str] = []

                    def gen(res=res):
                        try:
                            yield from w.chunks(res)
                        except _Bad as ex:
                            failed.append(str(ex))

                    if add_stream(ctx, rel, res[3], gen()) and failed:
                        ctx.warn(f"wim: {rel}: {failed[0]}; padded with zeros")


def _reparse_target(v: bytes) -> str | None:
    if len(v) < 16:
        return None
    tag = struct.unpack_from("<I", v, 0)[0]
    so, sl, po, pl = struct.unpack_from("<HHHH", v, 8)
    buf = v[20:] if tag == 0xA000000C else v[16:]
    name = buf[po:po + pl].decode("utf-16-le", "replace") or buf[so:so + sl].decode("utf-16-le", "replace")
    return name.replace("\\??\\", "").replace("\\", "/") or None


HANDLERS = [Wim]
