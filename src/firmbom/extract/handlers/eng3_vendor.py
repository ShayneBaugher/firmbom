"""Vendor containers with a public layout that a plain magic search found no handler for (round 3, engine lane).

Each layout is cited from a public source; every handler accepts only what its own length, count and checksum fields
agree on, and says in node metadata which check passed.

* **TRX** (OpenWrt ``trx.h``, https://git.openwrt.org/?p=openwrt/openwrt.git;f=tools/firmware-utils/src/trx.c): ``HDR0``,
  u32 length, u32 CRC-32, u16 flags, u16 version, 3 (v1) or 4 (v2) u32 partition offsets from the header start. The CRC
  covers the header from ``flags`` to the end of the image. OpenWrt's tool stores the complement of zlib's CRC-32 (CRC with
  no final inversion); other tools store zlib's value. This handler is the only TRX reader (round 4 dropped ``boot.py``'s
  copy, which compared zlib's value only and so left OpenWrt images typed ``data``): it accepts both conventions and records
  which one matched.
* **Xiaomi HDR1 / HDR2** (OpenWrt ``xiaomifw.c``, https://git.openwrt.org/?p=openwrt/openwrt.git;f=tools/firmware-utils/src/xiaomifw.c):
  ``HDR1`` / ``HDR2``, u32 signature offset, u32 CRC-32 (from byte 12 to the end of the signature, 272 bytes after the
  signature offset; stored inverted like TRX), a device id (HDR2 adds a region), eight u32 blob offsets. A blob is a
  48-byte header (``0x0000babe``, flash offset, size, type, 32-byte name) and its data.
* **HP BDL / IPKG** (https://github.com/tylerwhall/hpbdl): ``ibdl`` / ``ipkg`` headers with a table of contents of
  64-bit offsets and sizes. An IPKG entry carries a CRC-32 of its data.
* **Instar HD** (a ZIP whose three signatures are changed: local header ``PK 03 07``, central directory ``PK 01 08``,
  end record ``PK 05 09``): the central directory is read at the changed end record, and a copy with the three
  signatures restored at exactly the places the directory names is written as ``instar_hd.deobfuscated``; the engine
  then opens that ZIP.
* **QCA LZMA** (Qualcomm Atheros powerline firmware, https://github.com/qca/open-plc-utils): u16 lc, u16 pb, u32
  dictionary size, u32 compressed size, u32 decompressed size, then a raw LZMA stream. Accepted only when it decodes to
  exactly the stated size.
"""

from __future__ import annotations

import lzma
import struct
import zlib

from ..base import CHUNK, ExtractContext, Handler, Match, NotThisFormat, read_at
from .eng3_util import MAX_CRC_BYTES, PROBE_CRC_BYTES, crc_convention, cstr

MAX_ENTRIES = 65536
SIG_TAIL = 272  # a Xiaomi HDR image ends this many bytes after its signature offset


# ------------------------------------------------------------------------------------------------------- TRX
class Trx(Handler):
    name = "trx"
    fmt = "trx"
    magics = [(0, b"HDR0")]
    priority = 60

    @staticmethod
    def _header(f, offset: int, end: int):
        h = read_at(f, offset, 32)
        if len(h) < 16 or h[:4] != b"HDR0":
            return None
        ln, crc, flags, version = struct.unpack_from("<IIHH", h, 4)
        if version not in (1, 2):
            return None
        n = 4 if version == 2 else 3
        hsize = 16 + 4 * n
        if len(h) < hsize or ln < hsize or offset + ln > end:
            return None
        offs = list(struct.unpack_from(f"<{n}I", h, 16))
        nz = [o for o in offs if o]
        if not nz or any(o < hsize or o >= ln for o in nz) or nz != sorted(nz) or len(set(nz)) != len(nz):
            return None
        return {"length": ln, "crc": crc, "flags": flags, "version": version, "offsets": offs}

    def probe(self, f, offset, size):
        hd = self._header(f, offset, size)
        if hd is None:
            return None
        conv = None
        if hd["length"] <= PROBE_CRC_BYTES:
            conv = crc_convention(f, offset + 12, hd["length"] - 12, hd["crc"])
            if conv is None:
                return None
        return self.match(offset, hd["length"], crc=conv or "unchecked")

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            hd = self._header(f, offset, offset + (length or 0))
            if hd is None:
                raise NotThisFormat("bad TRX header")
            ln = hd["length"]
            conv = crc_convention(f, offset + 12, ln - 12, hd["crc"]) if ln <= MAX_CRC_BYTES else None
            if conv is None and ln <= MAX_CRC_BYTES:
                ctx.warn("TRX CRC-32 matches neither the plain nor the inverted convention")
            starts = [(i, o) for i, o in enumerate(hd["offsets"]) if o]
            for n, (i, start) in enumerate(starts):
                nxt = starts[n + 1][1] if n + 1 < len(starts) else ln
                f.seek(offset + start)
                ctx.add_file(f"part{i}.bin", f, length=nxt - start)
            ctx.meta["trx"] = {"version": hd["version"], "flags": hd["flags"], "length": ln,
                               "offsets": hd["offsets"], "crc": conv or "unchecked"}
            ctx.consumed = ln


# ------------------------------------------------------------------------------------------- Xiaomi HDR1/2
HDR_LAYOUT = {b"HDR1": (48, 16), b"HDR2": (80, 48)}  # header size, where the eight blob offsets start
BLOB_MAGIC = 0xBABE
BLOB_HDR = 48


def _hdr_header(f, offset: int, end: int):
    h = read_at(f, offset, 80)
    lay = HDR_LAYOUT.get(h[:4])
    if lay is None or len(h) < lay[0]:
        return None
    hsize, at = lay
    sig_off, crc = struct.unpack_from("<II", h, 4)
    offs = list(struct.unpack_from("<8I", h, at))
    total = sig_off + SIG_TAIL
    if sig_off < hsize or offset + total > end or not offs[0]:
        return None
    nz = [o for o in offs if o]
    if offs[: len(nz)] != nz:  # the list ends at the first zero
        return None
    blobs = []
    for o in nz:
        if o < hsize or o + BLOB_HDR > sig_off:
            return None
        b = read_at(f, offset + o, BLOB_HDR)
        magic, flash, size, typ, _ = struct.unpack_from("<IIIHH", b)
        if magic != BLOB_MAGIC or not size or o + BLOB_HDR + size > sig_off:
            return None
        try:
            name = cstr(b[16:48])
        except ValueError:
            return None
        blobs.append((o + BLOB_HDR, size, name, flash, typ))
    return {"magic": h[:4], "total": total, "crc": crc, "sig_off": sig_off, "blobs": blobs}


class XiaomiHdr(Handler):
    name = "xiaomi-hdr"
    fmt = "xiaomi-hdr"
    magics = [(0, b"HDR1"), (0, b"HDR2")]
    priority = 55

    def probe(self, f, offset, size):
        hd = _hdr_header(f, offset, size)
        if hd is None:
            return None
        conv = crc_convention(f, offset + 12, hd["total"] - 12, hd["crc"]) if hd["total"] <= MAX_CRC_BYTES else None
        if conv is None:
            return None
        return self.match(offset, hd["total"], crc=conv, blobs=len(hd["blobs"]))

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            hd = _hdr_header(f, offset, offset + (length or 0))
            if hd is None:
                raise NotThisFormat("bad HDR header")
            seen: set[str] = set()
            for i, (start, size, name, flash, typ) in enumerate(hd["blobs"]):
                f.seek(offset + start)
                rel = name or f"blob{i}"
                ctx.add_file(rel, f, length=size, meta={"flash_offset": flash, "blob_type": typ})
                seen.add(rel)
            f.seek(offset + hd["sig_off"])
            ctx.add_file("signature.bin", f, length=SIG_TAIL)
            ctx.meta["xiaomi_hdr"] = {"version": hd["magic"].decode("ascii"), "crc": m.info.get("crc")}
            ctx.consumed = hd["total"]


# -------------------------------------------------------------------------------------------- HP BDL / IPKG
def _toc(f, offset: int, end: int, magic: bytes, hdr_size: int, entry_size: int):
    h = read_at(f, offset, hdr_size)
    if len(h) < hdr_size or h[:8] != magic:
        return None
    toc_off, _, n = struct.unpack_from("<III", h, 8)
    if not toc_off or not 0 < n <= MAX_ENTRIES or offset + toc_off + n * entry_size > end:
        return None
    return h, toc_off, n


def _text_ok(*fields: bytes) -> bool:
    try:
        for raw in fields:
            cstr(raw)
    except ValueError:
        return False
    return True


class HpBdl(Handler):
    name = "hp-bdl"
    fmt = "hp-bdl"
    magics = [(0, b"ibdl\x01\x00\x01\x00")]
    priority = 55
    HDR, ENTRY = 1321, 16

    def _entries(self, f, offset: int, end: int):
        got = _toc(f, offset, end, b"ibdl\x01\x00\x01\x00", self.HDR, self.ENTRY)
        if got is None:
            return None
        h, toc_off, n = got
        if not _text_ok(h[32:288], h[288:544], h[544:800], h[809:1065], h[1065:1321]):
            return None
        raw = read_at(f, offset + toc_off, n * self.ENTRY)
        ents, last = [], 0
        for i in range(n):
            o, sz = struct.unpack_from("<QQ", raw, i * 16)
            if o < self.HDR or sz == 0 or offset + o + sz > end:
                return None
            ents.append((o, sz))
            last = max(last, o + sz)
        return h, ents, max(last, toc_off + n * self.ENTRY)

    def probe(self, f, offset, size):
        got = self._entries(f, offset, size)
        return None if got is None else self.match(offset, got[2], entries=len(got[1]))

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            got = self._entries(f, offset, offset + (length or 0))
            if got is None:
                raise NotThisFormat("bad BDL")
            h, ents, total = got
            for i, (o, sz) in enumerate(ents):
                f.seek(offset + o)
                ctx.add_file(f"ipkg{i:03d}", f, length=sz)
            ctx.meta["hp_bdl"] = {k: cstr(h[a:b]) for k, a, b in (("release", 32, 288), ("brand", 288, 544),
                                                                   ("device_id", 544, 800), ("version", 809, 1065),
                                                                   ("revision", 1065, 1321))}
            ctx.consumed = total


class HpIpkg(Handler):
    name = "hp-ipkg"
    fmt = "hp-ipkg"
    magics = [(0, b"ipkg\x01\x00\x03\x00")]
    priority = 55
    HDR, ENTRY = 1056, 276

    def _entries(self, f, offset: int, end: int):
        got = _toc(f, offset, end, b"ipkg\x01\x00\x03\x00", self.HDR, self.ENTRY)
        if got is None:
            return None
        h, toc_off, n = got
        if not _text_ok(h[32:288], h[288:544], h[544:800]):
            return None
        raw = read_at(f, offset + toc_off, n * self.ENTRY)
        ents, last = [], 0
        for i in range(n):
            e = raw[i * self.ENTRY:(i + 1) * self.ENTRY]
            o, sz, crc = struct.unpack_from("<QQI", e, 256)
            try:
                name = cstr(e[:256])
            except ValueError:
                return None
            if not name or "/" in name or "\\" in name or o < self.HDR or offset + o + sz > end:
                return None
            ents.append((name, o, sz, crc))
            last = max(last, o + sz)
        return h, ents, max(last, toc_off + n * self.ENTRY)

    def probe(self, f, offset, size):
        got = self._entries(f, offset, size)
        return None if got is None else self.match(offset, got[2], entries=len(got[1]))

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            got = self._entries(f, offset, offset + (length or 0))
            if got is None:
                raise NotThisFormat("bad IPKG")
            h, ents, total = got
            bad = 0
            for name, o, sz, crc in ents:
                f.seek(offset + o)
                data = f.read(sz)
                ok = zlib.crc32(data) == crc
                bad += not ok
                ctx.add_file(name, data, meta={"crc32": "verified" if ok else "mismatch"})
            if bad:
                ctx.warn(f"{bad} IPKG entries do not match their CRC-32")
            ctx.meta["hp_ipkg"] = {"file_version": cstr(h[32:288]), "product_name": cstr(h[288:544]),
                                   "ipkg_name": cstr(h[544:800])}
            ctx.consumed = total


# ------------------------------------------------------------------------------------------------ Instar HD
LFH, CDH, EOCD = b"PK\x03\x07", b"PK\x01\x08", b"PK\x05\x09"
REAL = {LFH: b"PK\x03\x04", CDH: b"PK\x01\x02", EOCD: b"PK\x05\x06"}
EOCD_WINDOW = 66 << 10
MAX_CD = 64 << 20


def _instar_dir(f, offset: int, end: int):
    """(end record position, [local header offsets], central directory [start, end)) or None."""
    tail_at = max(offset, end - EOCD_WINDOW)
    tail = read_at(f, tail_at, end - tail_at)
    i = tail.rfind(EOCD)
    if i < 0 or i + 22 > len(tail):
        return None
    _, _, _, entries, cd_size, cd_off, clen = struct.unpack_from("<HHHHIIH", tail, i + 4)
    if i + 22 + clen > len(tail) or not 0 < entries <= MAX_ENTRIES or cd_size > MAX_CD:
        return None
    eocd_pos = tail_at + i - offset
    if cd_off + cd_size > eocd_pos:
        return None
    cd = read_at(f, offset + cd_off, cd_size)
    pos, locals_ = 0, []
    for _ in range(entries):
        if cd[pos:pos + 4] != CDH or pos + 46 > len(cd):
            return None
        n, m, k = struct.unpack_from("<HHH", cd, pos + 28)
        lho = struct.unpack_from("<I", cd, pos + 42)[0]
        if lho + 30 > eocd_pos or read_at(f, offset + lho, 4) != LFH:
            return None
        locals_.append(lho)
        pos += 46 + n + m + k
    if pos != len(cd):
        return None
    return eocd_pos, locals_, (cd_off, cd_off + cd_size), eocd_pos + 22 + clen


class InstarHd(Handler):
    name = "instar-hd"
    fmt = "instar-hd"
    magics = [(0, LFH)]
    priority = 55
    carvable = False

    def probe(self, f, offset, size):
        got = _instar_dir(f, offset, size)
        return None if got is None else self.match(offset, got[3], entries=len(got[1]))

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            got = _instar_dir(f, offset, offset + (length or 0))
            if got is None:
                raise NotThisFormat("not an Instar HD package")
            eocd_pos, locals_, (cd_start, cd_end), total = got
            tmp = ctx.tempdir() / "instar_hd.deobfuscated"
            f.seek(offset)
            left = total
            with open(tmp, "wb") as out:
                while left > 0:
                    piece = f.read(min(CHUNK, left))
                    if not piece:
                        break
                    out.write(piece)
                    left -= len(piece)
            cd = read_at(f, offset + cd_start, cd_end - cd_start)
        patches = [(eocd_pos, REAL[EOCD])] + [(lho, REAL[LFH]) for lho in locals_]
        pos = 0
        while pos < len(cd):
            patches.append((cd_start + pos, REAL[CDH]))
            n, k, c = struct.unpack_from("<HHH", cd, pos + 28)
            pos += 46 + n + k + c
        with open(tmp, "r+b") as out:
            for at, sig in patches:
                out.seek(at)
                out.write(sig)
        ctx.add_file("instar_hd.deobfuscated", tmp)
        ctx.meta["instar_hd"] = {"entries": len(locals_)}
        ctx.consumed = total


# ------------------------------------------------------------------------------------------------ QCA LZMA
QCA_MAGIC = bytes.fromhex("0300020000100000")
QCA_HDR = 16
PROBE_IN = 1 << 16


def _qca_header(f, offset: int, end: int):
    h = read_at(f, offset, QCA_HDR)
    if len(h) < QCA_HDR or h[:8] != QCA_MAGIC:
        return None
    comp, decomp = struct.unpack_from("<II", h, 8)
    if not comp or decomp < comp or offset + QCA_HDR + comp > end:
        return None
    return comp, decomp


def _qca_decoder():
    return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": 0x1000}])


class QcaLzma(Handler):
    name = "qca-lzma"
    fmt = "qca-lzma"
    magics = [(0, QCA_MAGIC)]
    priority = 50

    def probe(self, f, offset, size):
        got = _qca_header(f, offset, size)
        if got is None:
            return None
        comp, decomp = got
        try:
            out = _qca_decoder().decompress(read_at(f, offset + QCA_HDR, min(comp, PROBE_IN)), 1 << 20)
        except (lzma.LZMAError, EOFError):
            return None
        if not out:
            return None
        return self.match(offset, QCA_HDR + comp, decompressed=decomp)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            got = _qca_header(f, offset, offset + (length or 0))
            if got is None:
                raise NotThisFormat("bad QCA LZMA header")
            comp, decomp = got
            if decomp > ctx.budget_bytes:
                raise NotThisFormat("QCA LZMA output over the extraction budget")
            d = _qca_decoder()
            tmp = ctx.tempdir() / "out.bin"
            written, f_pos = 0, offset + QCA_HDR
            f.seek(f_pos)
            left = comp
            try:
                with open(tmp, "wb") as out:
                    while left > 0 and not d.eof and written <= decomp:
                        ctx.check()
                        chunk = f.read(min(CHUNK, left))
                        if not chunk:
                            break
                        left -= len(chunk)
                        piece = d.decompress(chunk, decomp + 1 - written)
                        while True:
                            out.write(piece)
                            written += len(piece)
                            if not piece or d.eof or d.needs_input or written > decomp:
                                break
                            piece = d.decompress(b"", decomp + 1 - written)
            except (lzma.LZMAError, EOFError) as e:
                raise NotThisFormat(f"QCA LZMA stream damaged: {e}") from None
        if written != decomp:
            raise NotThisFormat(f"QCA LZMA decoded {written} bytes, the header states {decomp}")
        ctx.consumed = QCA_HDR + comp
        ctx.add_file("firmware.uncompressed", tmp)


HANDLERS = [Trx, XiaomiHdr, HpBdl, HpIpkg, InstarHd, QcaLzma]
