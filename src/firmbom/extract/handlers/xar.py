"""XAR archives (macOS flat .pkg installers, Safari extensions) and pbzx streams (macOS Payload files).

XAR: a 28-byte big-endian header ("xar!", header size, version 1, compressed and uncompressed TOC lengths,
checksum algorithm), a zlib-compressed XML table of contents, then the heap. Each <file> in the TOC names its
data by heap offset, stored length, extracted size and an encoding (none, zlib/gzip, bzip2, lzma/xz).
A flat .pkg is a XAR holding Distribution, PackageInfo, Bom, Scripts and Payload members; PackageInfo and
Distribution are parsed for the package identifier and version (``ctx.meta["pkg"]``). Payload is a gzip or
pbzx stream around a cpio archive; the engine unpacks it from there. Bom is listed, not parsed.

pbzx: "pbzx", the chunk size, then chunks of (flags, length, data); data starting with an xz header is xz,
otherwise raw; flag bit 24 says another chunk follows.
"""

from __future__ import annotations

import bz2
import lzma
import struct
import zlib
import xml.etree.ElementTree as ET
from typing import Iterator

from ..base import CHUNK, Handler, NotThisFormat, read_at
from ._fsio import MAX_DEPTH, add_stream, fit, read_region, room
from .partitions import GenReader

MAX_TOC = 64 << 20
MAX_FILES = 500_000
SMALL_XML = 1 << 20


def _header(f, offset: int, size: int) -> tuple[int, int, int, int]:
    h = read_at(f, offset, 28)
    if len(h) < 28 or h[:4] != b"xar!":
        raise NotThisFormat("no xar header")
    hsize, ver, toc_c, toc_u, _alg = struct.unpack_from(">HHQQI", h, 4)
    if hsize < 28 or hsize > 4096 or ver != 1 or not 0 < toc_c <= size - offset - hsize \
            or not 0 < toc_u <= MAX_TOC:
        raise NotThisFormat("implausible xar header")
    return hsize, ver, toc_c, toc_u


class _Bad(Exception):
    pass


def _inflate(f, pos: int, clen: int, kind: str, limit: int) -> Iterator[bytes]:
    """Decode ``clen`` stored bytes at ``pos``; never yields more than ``limit`` bytes."""
    if kind == "none":
        yield from read_region(f, pos, min(clen, limit))
        return
    if kind == "gzip":
        d = zlib.decompressobj(47)
    elif kind == "bzip2":
        d = bz2.BZ2Decompressor()
    elif kind == "lzma":
        d = lzma.LZMADecompressor(lzma.FORMAT_AUTO)
    else:
        raise _Bad(f"unsupported encoding {kind}")
    out = 0
    is_z = kind == "gzip"
    try:
        for blk in read_region(f, pos, clen):
            data = blk
            while True:
                room_left = limit - out
                if room_left <= 0:
                    return
                piece = d.decompress(data, min(CHUNK, room_left))
                data = d.unconsumed_tail if is_z else b""
                if piece:
                    out += len(piece)
                    yield piece
                if getattr(d, "eof", False):
                    return
                if is_z:
                    if not data:
                        break
                elif d.needs_input:
                    break
    except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError) as ex:
        raise _Bad(f"{kind} data: {ex}") from ex

def _kind(style: str) -> str:
    s = style.lower()
    if "gzip" in s or "zlib" in s or "deflate" in s:
        return "gzip"
    if "bzip2" in s:
        return "bzip2"
    if "lzma" in s or "xz" in s:
        return "lzma"
    return "none"


def _text(e, tag: str) -> str | None:
    c = e.find(tag)
    return c.text if c is not None and c.text is not None else None


def _small_xml(data: bytes):
    if b"<!DOCTYPE" in data[:4096].upper() or b"<!ENTITY" in data.upper():
        return None
    try:
        return ET.fromstring(data)
    except ET.ParseError:
        return None


def _pkg_meta(name: str, data: bytes, out: list) -> None:
    root = _small_xml(data)
    if root is None:
        return
    base = name.rsplit("/", 1)[-1]
    if base == "PackageInfo" and root.tag.endswith("pkg-info"):
        out.append({"path": name, "identifier": root.get("identifier"), "version": root.get("version"),
                    "install_location": root.get("install-location")})
    elif base == "Distribution":
        for e in root.iter():
            if e.tag in ("pkg-ref", "product") and (e.get("id") and e.get("version")):
                out.append({"path": name, "identifier": e.get("id"), "version": e.get("version"),
                            "element": e.tag})
        title = root.find("title")
        if title is not None and title.text:
            out.append({"path": name, "title": title.text.strip()[:200]})


class Xar(Handler):
    name = "xar"
    magics = [(0, b"xar!")]
    is_filesystem = True
    priority = 55

    def probe(self, f, offset, size):
        try:
            _header(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            hsize, _v, toc_c, toc_u = _header(f, offset, end)
            raw = read_at(f, offset + hsize, toc_c)
            d = zlib.decompressobj()
            try:
                toc = d.decompress(raw, toc_u + 1)
            except zlib.error as ex:
                raise NotThisFormat(f"xar TOC: {ex}") from ex
            if len(toc) > toc_u or b"<!ENTITY" in toc.upper() or b"<!DOCTYPE" in toc.upper():
                raise NotThisFormat("xar TOC rejected (size or DTD)")
            try:
                root = ET.fromstring(toc)
            except ET.ParseError as ex:
                raise NotThisFormat(f"xar TOC XML: {ex}") from ex
            heap = offset + hsize + toc_c
            toc_el = root.find("toc")
            if toc_el is None:
                raise NotThisFormat("xar without <toc>")
            by_id: dict[str, tuple[str, object]] = {}
            pkg: list = []
            count = [0]
            ctx.consumed = None

            def walk(parent, prefix: str, depth: int) -> None:
                if depth > MAX_DEPTH:
                    ctx.warn("xar: directory depth limit")
                    return
                for e in parent.findall("file"):
                    count[0] += 1
                    if count[0] > MAX_FILES:
                        ctx.warn("xar: entry limit reached")
                        return
                    ctx.check()
                    nm = _text(e, "name") or "_unnamed"
                    rel = f"{prefix}/{nm}" if prefix else nm
                    typ_el = e.find("type")
                    typ = (typ_el.text or "file") if typ_el is not None else "file"
                    mode = None
                    try:
                        mode = int(_text(e, "mode") or "", 8) & 0o7777
                    except ValueError:
                        pass
                    by_id[e.get("id", "")] = (rel, e)
                    if typ == "directory":
                        ctx.add_dir(rel, mode)
                        walk(e, rel, depth + 1)
                        continue
                    link = e.find("link")
                    if typ == "symlink" or (link is not None and link.get("type") == "symbolic"):
                        ctx.add_symlink(rel, (link.text or "") if link is not None else "", mode)
                        continue
                    src_el = e
                    if typ == "hardlink" and typ_el is not None:
                        tgt = by_id.get(typ_el.get("link", ""))
                        if tgt is None:
                            ctx.warn(f"xar: {rel}: hardlink target missing")
                            ctx.add_other(rel, "hardlink")
                            continue
                        src_el = tgt[1]
                    elif typ not in ("file", "hardlink"):
                        ctx.add_other(rel, typ)
                        continue
                    self._file(f, src_el, rel, mode, heap, end, ctx, pkg)

            walk(toc_el, "", 0)
            if pkg:
                ctx.meta["pkg"] = pkg[:64]
            ctx.meta["xar"] = {"files": count[0], "pkg": any(p.get("identifier") for p in pkg)}

    @staticmethod
    def _file(f, e, rel: str, mode, heap: int, end: int, ctx, pkg: list) -> None:
        data = e.find("data")
        if data is None:
            ctx.add_file(rel, b"", mode=mode)
            return
        try:
            off = int(_text(data, "offset") or "0")
            clen = int(_text(data, "length") or "0")
            size = int(_text(data, "size") or "0")
        except ValueError:
            ctx.warn(f"xar: {rel}: bad data record")
            ctx.add_other(rel, "damaged")
            return
        enc = data.find("encoding")
        kind = _kind(enc.get("style", "") if enc is not None else "")
        if heap + off + clen > end or off < 0 or clen < 0:
            ctx.warn(f"xar: {rel}: data lies outside the archive")
            ctx.add_other(rel, "truncated")
            return
        if size > room(ctx):
            ctx.warn(f"xar: {rel}: {size} bytes exceed the output budget")
            ctx.add_other(rel, "too-large")
            return
        base = rel.rsplit("/", 1)[-1]
        if base in ("PackageInfo", "Distribution") and size <= SMALL_XML:
            try:
                buf = b"".join(_inflate(f, heap + off, clen, kind, size))
            except _Bad as ex:
                ctx.warn(f"xar: {rel}: {ex}")
                ctx.add_other(rel, "damaged")
                return
            _pkg_meta(rel, buf, pkg)
            ctx.add_file(rel, buf, mode=mode)
            return
        failed: list[str] = []

        def gen() -> Iterator[bytes]:
            try:
                yield from _inflate(f, heap + off, clen, kind, size)
            except _Bad as ex:
                failed.append(str(ex))

        if not add_stream(ctx, rel, size, gen(), mode=mode):
            return
        if failed:
            ctx.warn(f"xar: {rel}: {failed[0]}; padded with zeros")


# ------------------------------------------------------------------------------------------------ pbzx

class Pbzx(Handler):
    name = "pbzx"
    magics = [(0, b"pbzx")]
    priority = 55

    def probe(self, f, offset, size):
        h = read_at(f, offset, 28)
        if len(h) < 28 or h[:4] != b"pbzx":
            return None
        chunk, flags, ln = struct.unpack_from(">QQQ", h, 4)
        if not 0 < ln <= size - offset or chunk == 0 or chunk > (1 << 32):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            hdr = read_at(f, offset, 12)
            if hdr[:4] != b"pbzx":
                raise NotThisFormat("no pbzx header")
            csize = struct.unpack_from(">Q", hdr, 4)[0]
            if csize == 0 or csize > (1 << 32):
                raise NotThisFormat("implausible pbzx chunk size")

            def gen() -> Iterator[bytes]:
                pos = offset + 12
                total = 0
                while pos + 16 <= end:
                    ctx.check()
                    flags, ln = struct.unpack(">QQ", read_at(f, pos, 16))
                    pos += 16
                    if ln > end - pos:
                        ctx.warn("pbzx: chunk runs past the end of the file")
                        ln = end - pos
                    first = read_at(f, pos, 6)
                    if first == b"\xfd7zXZ\x00":
                        d = lzma.LZMADecompressor()
                        try:
                            for blk in read_region(f, pos, ln):
                                data = blk
                                while True:
                                    piece = d.decompress(data, CHUNK)
                                    if piece:
                                        total += len(piece)
                                        yield piece
                                    if d.eof or d.needs_input:
                                        break
                                    data = b""
                        except lzma.LZMAError as ex:
                            ctx.warn(f"pbzx: xz chunk damaged: {ex}")
                            return
                    else:
                        for blk in read_region(f, pos, ln):
                            total += len(blk)
                            yield blk
                    pos += ln
                    if not flags & 0x01000000:
                        break
                ctx.consumed = pos - offset

            ctx.add_file("payload.cpio", GenReader(gen()))


HANDLERS = [Xar, Pbzx]


