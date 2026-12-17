"""UDF 1.02 - 2.60 (DVD and Blu-ray images, UDF-only discs, UDF/ISO 9660 bridge discs), read-only.

Read path (ECMA-167 / OSTA UDF): the anchor volume descriptor pointer at sector 256 gives the volume descriptor
sequence; its partition descriptors (start block) and logical volume descriptor (block size, partition maps, file
set location) give the address space. Type-1 maps (including sparable ones, read without remapping), the UDF
2.50 metadata partition (a file whose extents hold the metadata) and virtual (VAT) partitions (write-once media: the
table in the last recorded block, 1.50 trailer or 2.00 header form, maps virtual to physical blocks) are supported. The file set descriptor gives the root directory ICB; File Entries (261) and Extended File
Entries (266) hold the data as short or long allocation descriptors (with continuation extents) or inline. Directories are
runs of file identifier descriptors; symbolic links are decoded from their path components.

On a bridge disc the UDF tree is used unless the ISO 9660 tree it carries has more entries, in which case the
ISO reader (pycdlib) takes over.
"""

from __future__ import annotations

import struct
from typing import Iterator

from ..base import CHUNK, Handler, NotThisFormat, read_at
from ._fsio import MAX_DEPTH, add_stream, fit
from .partitions import file_end

MAX_ITEMS = 2_000_000
MAX_DIR = 64 << 20
MAX_EXTENTS = 1 << 20


class _Bad(Exception):
    pass


def _tag(b: bytes, want: int | None = None) -> int | None:
    if len(b) < 16:
        return None
    ident = struct.unpack_from("<H", b, 0)[0]
    if (sum(b[:4]) + sum(b[5:16])) & 0xFF != b[4]:
        return None
    return ident if want is None or ident == want else None


def _chars(b: bytes) -> str:
    if not b:
        return ""
    if b[0] == 16:
        return b[1:].decode("utf-16-be", "replace")
    return b[1:].decode("latin-1")


class _Udf:
    def __init__(self, f, base: int, end: int):
        self.f, self.base, self.end = f, base, end
        self.bs = 0
        for bs in (2048, 512, 4096, 1024):
            b = read_at(f, base + 256 * bs, 32)
            if len(b) >= 32 and _tag(b, 2) is not None and struct.unpack_from("<I", b, 12)[0] == 256:
                self.bs = bs
                self.avdp = b
                break
        if not self.bs:
            raise NotThisFormat("no UDF anchor volume descriptor pointer")
        self.parts: dict[int, tuple[int, int]] = {}  # partition number -> (start block, blocks)
        self.maps: list[tuple] = []
        self.lb = 0
        self.fsd: tuple[int, int, int] | None = None
        self._vds()

    def block(self, n: int, count: int = 1) -> bytes:
        if n < 0:
            raise _Bad("negative block")
        return read_at(self.f, self.base + n * self.bs, count * self.bs)

    def _vds(self) -> None:
        length, loc = struct.unpack_from("<II", self.avdp, 16)
        lvd = None
        for i in range(min(max(length // self.bs, 1), 256)):
            b = self.block(loc + i)
            ident = _tag(b)
            if ident is None or ident == 8:
                if ident == 8:
                    break
                continue
            if ident == 5 and len(b) >= 196:
                num = struct.unpack_from("<H", b, 22)[0]
                start, plen = struct.unpack_from("<II", b, 188)
                self.parts[num] = (start, plen)
            elif ident == 6 and len(b) >= 440:
                lvd = b
        if lvd is None or not self.parts:
            raise NotThisFormat("UDF volume descriptor sequence lacks a logical volume")
        self.lb = struct.unpack_from("<I", lvd, 212)[0]
        if self.lb != self.bs:
            raise NotThisFormat("UDF logical block size differs from the sector size")
        self.fsd = self._long_ad(lvd, 248)
        nmaps = struct.unpack_from("<I", lvd, 268)[0]
        mlen = struct.unpack_from("<I", lvd, 264)[0]
        pos = 440
        for _ in range(min(nmaps, 64)):
            if pos + 6 > 440 + mlen or pos + 6 > len(lvd):
                break
            t, ln = lvd[pos], lvd[pos + 1]
            if t == 1:
                self.maps.append(("p", struct.unpack_from("<H", lvd, pos + 4)[0]))
            elif t == 2:
                rid = lvd[pos + 5:pos + 36]
                if b"Virtual" in rid:
                    self.maps.append(("virtual",))
                elif b"Metadata" in rid:
                    pn = struct.unpack_from("<H", lvd, pos + 38)[0]
                    loc = struct.unpack_from("<I", lvd, pos + 40)[0]
                    self.maps.append(("meta", pn, loc))
                else:  # sparable: read without remapping
                    self.maps.append(("p", struct.unpack_from("<H", lvd, pos + 38)[0]))
            else:
                self.maps.append(("unknown",))
            pos += max(ln, 6)
        if not self.maps:
            raise NotThisFormat("no partition maps")
        self._vat_cache: tuple[int, ...] | None = None
        self.meta_ext: dict[int, list[tuple[int, int, int]]] = {}

    @staticmethod
    def _long_ad(b: bytes, o: int) -> tuple[int, int, int]:
        ln, lbn, pref = struct.unpack_from("<IIH", b, o)
        return ln & 0x3FFFFFFF, lbn, pref

    def abs_block(self, pref: int, lbn: int) -> int:
        if pref >= len(self.maps):
            raise _Bad("partition reference out of range")
        m = self.maps[pref]
        if m[0] == "p":
            if m[1] not in self.parts:
                raise _Bad("partition missing")
            return self.parts[m[1]][0] + lbn
        if m[0] == "virtual":
            vat = self._vat()
            if not 0 <= lbn < len(vat):
                raise _Bad("block outside the virtual allocation table")
            if vat[lbn] == 0xFFFFFFFF:
                raise _Bad("unallocated virtual block")
            under = next((i for i, x in enumerate(self.maps) if x[0] == "p"), None)
            if under is None:
                raise _Bad("virtual partition without a physical partition")
            return self.abs_block(under, vat[lbn])
        if m[0] == "virtual":
            vat = self._vat()
            if not 0 <= lbn < len(vat):
                raise _Bad("block outside the virtual allocation table")
            if vat[lbn] == 0xFFFFFFFF:
                raise _Bad("unallocated virtual block")
            under = next((i for i, x in enumerate(self.maps) if x[0] == "p"), None)
            if under is None:
                raise _Bad("virtual partition without a physical partition")
            return self.abs_block(under, vat[lbn])
        if m[0] == "meta":
            ext = self.meta_ext.get(pref)
            if ext is None:
                under = next((i for i, x in enumerate(self.maps) if x[0] == "p" and x[1] == m[1]), None)
                if under is None:
                    raise _Bad("metadata partition's underlying partition missing")
                fe = self.block(self.abs_block(under, m[2]))
                _info, _typ, _flags, ads, _data = self.parse_fe(fe)
                ext, pos = [], 0
                for typ, ln, ablk in self.resolve_ads(ads, under):
                    ext.append((pos, ln // self.bs, ablk))
                    pos += ln // self.bs
                self.meta_ext[pref] = ext
            for start, n, ablk in ext:
                if start <= lbn < start + n:
                    return ablk + (lbn - start)
            raise _Bad("block outside the metadata partition")
        raise _Bad(f"unsupported partition map {m[0]}")

    def _vat(self) -> tuple[int, ...]:
        """Virtual allocation table (UDF 1.50 trailer form or the 2.00+ header form) from the last recorded block."""
        if self._vat_cache is not None:
            return self._vat_cache
        under = next((i for i, x in enumerate(self.maps) if x[0] == "p"), None)
        if under is None:
            raise _Bad("virtual partition without a physical partition")
        start = self.parts[self.maps[under][1]][0] if self.maps[under][1] in self.parts else 0
        last = (self.end - self.base) // self.bs - 1
        for blk in range(last, max(last - 64, start), -1):
            b = self.block(blk)
            if _tag(b) in (261, 266) and len(b) > 40 and b[27] == 248 and struct.unpack_from("<I", b, 12)[0] == blk - start:
                break
        else:
            raise _Bad("virtual allocation table not found")
        info, _ftype, gen = self.data(b, under)
        if info > 16 << 20:
            raise _Bad("virtual allocation table too large")
        raw = b"".join(gen)
        if len(raw) >= 36 and raw[-36:-36 + 22] == b"*UDF Virtual Alloc Tbl":
            body = raw[:-36]
        else:
            hdr = struct.unpack_from("<H", raw, 0)[0] if len(raw) >= 2 else 0
            if hdr < 36 or hdr > len(raw):
                raise _Bad("bad virtual allocation table header")
            body = raw[hdr:]
        self._vat_cache = struct.unpack_from("<%dI" % (len(body) // 4), body)
        return self._vat_cache

    def _vat(self) -> tuple[int, ...]:
        """Virtual allocation table (UDF 1.50 trailer form or the 2.00+ header form) from the last recorded block."""
        if self._vat_cache is not None:
            return self._vat_cache
        under = next((i for i, x in enumerate(self.maps) if x[0] == "p"), None)
        if under is None:
            raise _Bad("virtual partition without a physical partition")
        start = self.parts[self.maps[under][1]][0] if self.maps[under][1] in self.parts else 0
        last = (self.end - self.base) // self.bs - 1
        for blk in range(last, max(last - 64, start), -1):
            b = self.block(blk)
            if _tag(b) in (261, 266) and len(b) > 40 and b[27] == 248 and struct.unpack_from("<I", b, 12)[0] == blk - start:
                break
        else:
            raise _Bad("virtual allocation table not found")
        info, _ftype, gen = self.data(b, under)
        if info > 16 << 20:
            raise _Bad("virtual allocation table too large")
        raw = b"".join(gen)
        if len(raw) >= 36 and raw[-36:-36 + 22] == b"*UDF Virtual Alloc Tbl":
            body = raw[:-36]
        else:
            hdr = struct.unpack_from("<H", raw, 0)[0] if len(raw) >= 2 else 0
            if hdr < 36 or hdr > len(raw):
                raise _Bad("bad virtual allocation table header")
            body = raw[hdr:]
        self._vat_cache = struct.unpack_from("<%dI" % (len(body) // 4), body)
        return self._vat_cache

    def parse_fe(self, b: bytes):
        ident = _tag(b)
        if ident not in (261, 266):
            raise _Bad("not a file entry")
        ftype = b[27]
        flags = struct.unpack_from("<H", b, 34)[0]
        if ident == 261:
            info = struct.unpack_from("<Q", b, 56)[0]
            lea, lad = struct.unpack_from("<II", b, 168)
            base = 176
        else:
            info = struct.unpack_from("<Q", b, 56)[0]
            lea, lad = struct.unpack_from("<II", b, 208)
            base = 216
        ads = b[base + lea:base + lea + lad]
        return info, ftype, flags, ads, ads

    def resolve_ads(self, ads: bytes, pref_default: int, kind: int = 0, depth: int = 0) -> Iterator[tuple[int, int, int]]:
        """(type, length bytes, absolute block) for each extent."""
        step = 16 if kind == 1 else 8
        n = 0
        for o in range(0, len(ads) - step + 1, step):
            n += 1
            if n > MAX_EXTENTS:
                raise _Bad("too many extents")
            raw = struct.unpack_from("<I", ads, o)[0]
            typ, ln = raw >> 30, raw & 0x3FFFFFFF
            if kind == 1:
                lbn, pref = struct.unpack_from("<IH", ads, o + 4)
            else:
                lbn, pref = struct.unpack_from("<I", ads, o + 4)[0], pref_default
            if ln == 0:
                return
            if typ == 3:  # continuation: ln bytes of further descriptors at lbn
                if depth > 16:
                    raise _Bad("allocation extent chain too deep")
                cont = read_at(self.f, self.base + self.abs_block(pref, lbn) * self.bs, min(ln, 1 << 20))
                if _tag(cont, 258) is None:
                    raise _Bad("bad allocation extent descriptor")
                clen = struct.unpack_from("<I", cont, 20)[0]
                yield from self.resolve_ads(cont[24:24 + clen], pref, kind, depth + 1)
                return
            yield typ, ln, self.abs_block(pref, lbn) if typ == 0 else 0

    def data(self, fe_blk: bytes, pref: int) -> tuple[int, int, Iterator[bytes]]:
        info, ftype, flags, ads, _ = self.parse_fe(fe_blk)
        kind = flags & 7
        if kind == 3:
            return info, ftype, iter([ads[:info]])
        if kind not in (0, 1):
            raise _Bad("unsupported allocation descriptor type")
        exts = list(self.resolve_ads(ads, pref, kind))
        return info, ftype, fit(self._stream(exts, info), info)

    def _stream(self, exts, info: int) -> Iterator[bytes]:
        left = info
        for typ, ln, ablk in exts:
            n = min(ln, left)
            if n <= 0:
                return
            if typ == 0:
                at = self.base + ablk * self.bs
                got = 0
                while got < n:
                    k = min(CHUNK, n - got)
                    b = read_at(self.f, at + got, k) if at + got < self.end else b""
                    yield b + bytes(k - len(b))
                    got += k
            else:
                yield from fit([], n)
            left -= n


def _symlink_target(data: bytes) -> str:
    parts, i = [], 0
    while i + 4 <= len(data):
        t, ln = data[i], data[i + 1]
        comp = data[i + 4:i + 4 + ln]
        i += 4 + ln
        if t == 2:
            parts = [""]
        elif t == 3:
            parts.append("..")
        elif t == 4:
            parts.append(".")
        elif t == 5:
            parts.append(_chars(comp) if comp[:1] in (b"\x08", b"\x10") else comp.decode("latin-1"))
    return "/".join(parts) if parts != [""] else "/"


class Udf(Handler):
    name = "udf"
    magics = [(0x8001 + 0x800 * i, b"BEA01") for i in range(8)]  # after the ISO 9660 descriptors on a bridge disc
    is_filesystem = True
    carvable = False
    priority = 62  # above iso9660: a bridge disc is read as UDF unless its ISO tree is larger

    def probe(self, f, offset, size):
        try:
            u = _Udf(f, offset, size)
        except (NotThisFormat, _Bad, struct.error):
            return None
        if u.fsd is None or u.fsd[0] == 0:
            return None
        return self.match(offset, None, block_size=u.bs)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            u = _Udf(f, offset, end)
            entries: list[tuple] = []
            try:
                self._walk(u, ctx, entries)
            except (_Bad, struct.error, IndexError, ValueError, OSError) as ex:
                if not entries:
                    raise NotThisFormat(f"udf: {ex}") from ex
                ctx.warn(f"udf tree truncated: {ex}")
            if not entries:
                raise NotThisFormat("udf: empty tree")
            if any(read_at(f, offset + 0x8001 + 0x800 * i, 5) == b"CD001" for i in range(4)):
                n_iso = self._iso_count(f, offset, end)
                if n_iso > len(entries):
                    ctx.warn(f"udf: the ISO 9660 tree has more entries ({n_iso} > {len(entries)}); read as ISO 9660")
                    from .fs_b import Iso9660
                    Iso9660().extract(src, offset, length, ctx, m)
                    return
            for e in entries:
                ctx.check()
                kind, rel = e[0], e[1]
                if kind == "dir":
                    ctx.add_dir(rel)
                elif kind == "link":
                    ctx.add_symlink(rel, e[2])
                elif kind == "other":
                    ctx.add_other(rel, e[2])
                else:
                    _k, rel, flbn, pref = e
                    try:
                        info, _t, gen = u.data(u.block(u.abs_block(pref, flbn)), pref)
                    except _Bad as ex:
                        ctx.warn(f"udf: {rel}: {ex}")
                        ctx.add_other(rel, "damaged")
                        continue
                    add_stream(ctx, rel, info, gen)
            ctx.meta["udf"] = {"block_size": u.bs, "entries": len(entries)}

    @staticmethod
    def _iso_count(f, offset: int, end: int) -> int:
        try:
            import io
            import pycdlib
            from ..base import Window

            win = io.BufferedReader(Window(f, offset, end - offset), 1 << 16)
            iso = pycdlib.PyCdlib()
            iso.open_fp(win)
            kw = "rr_path" if iso.has_rock_ridge() else "joliet_path" if iso.has_joliet() else "iso_path"
            n, stack, seen = 0, ["/"], set()
            while stack and n < 200_000:
                p = stack.pop()
                if p in seen:
                    continue
                seen.add(p)
                for c in iso.list_children(**{kw: p}):
                    ident = c.file_identifier()
                    if ident in (b".", b"..", b"\x00", b"\x01"):
                        continue
                    n += 1
                    if c.is_dir() and ident not in (b".", b".."):
                        name = (c.rock_ridge.name() if kw == "rr_path" and c.rock_ridge is not None else ident).decode(
                            "utf-16-be" if kw == "joliet_path" else "utf-8", "replace")
                        stack.append(p.rstrip("/") + "/" + name)
            iso.close()
            return n
        except Exception:  # noqa: BLE001 - the ISO view is optional
            return 0

    def _walk(self, u: _Udf, ctx, entries: list) -> None:
        ln, lbn, pref = u.fsd
        fsd = u.block(u.abs_block(pref, lbn))
        if _tag(fsd, 256) is None:
            raise _Bad("no file set descriptor")
        rlen, rlbn, rpref = u._long_ad(fsd, 400)
        stack = [(rlbn, rpref, "", 0)]
        seen = {(rlbn, rpref)}
        count = 0
        while stack:
            ctx.check()
            lbn, pref, prefix, depth = stack.pop()
            if depth > MAX_DEPTH:
                ctx.warn("udf: directory depth limit")
                continue
            fe = u.block(u.abs_block(pref, lbn))
            info, ftype, gen = u.data(fe, pref)
            if ftype != 4 or info > MAX_DIR:
                raise _Bad("directory ICB is not a directory")
            buf = b"".join(gen)
            i = 0
            while i + 38 <= len(buf):
                if _tag(buf[i:i + 16], 257) is None:
                    break
                chars = buf[i + 18]
                lfi = buf[i + 19]
                licb, ilbn, ipref = u._long_ad(buf, i + 20)
                liu = struct.unpack_from("<H", buf, i + 36)[0]
                name = _chars(buf[i + 38 + liu:i + 38 + liu + lfi])
                i += (38 + liu + lfi + 3) & ~3
                if chars & 0x0C:  # deleted or parent
                    continue
                count += 1
                if count > MAX_ITEMS:
                    ctx.warn("udf: entry limit reached")
                    return
                rel = f"{prefix}/{name.replace('/', '_')}" if prefix else name.replace("/", "_")
                try:
                    cfe = u.block(u.abs_block(ipref, ilbn))
                    cinfo, ctype, cflags, ads, _ = u.parse_fe(cfe)
                except _Bad as ex:
                    ctx.warn(f"udf: {rel}: {ex}")
                    entries.append(("other", rel, "damaged"))
                    continue
                if chars & 2 or ctype == 4:
                    entries.append(("dir", rel))
                    if (ilbn, ipref) not in seen:
                        seen.add((ilbn, ipref))
                        stack.append((ilbn, ipref, rel, depth + 1))
                elif ctype == 12:
                    _i, _t, g = u.data(cfe, ipref)
                    entries.append(("link", rel, _symlink_target(b"".join(g)[:4096])))
                elif ctype in (5, 0):
                    entries.append(("file", rel, ilbn, ipref))
                else:
                    entries.append(("other", rel, f"udf-type-{ctype}"))


HANDLERS = [Udf]
