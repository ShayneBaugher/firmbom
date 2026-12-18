"""Legacy archives: LZH/LHA, ARJ, and BSD/Linux dump(8) volumes (reported).

* LZH/LHA: header levels 0-3. Methods -lh0- (stored), -lh4- to -lh7- (LZ77 + static Huffman, decoded) are read;
  -lhd- is a directory. -lh1- (adaptive Huffman), -lzs-, -lz5- and the rest are listed and reported unread.
  Each decoded member is checked against the CRC-16 in its header.
* ARJ: archives of methods 0 (stored), 1-3 (LZ77 + Huffman) and 4 (fastest). A decoded member whose CRC-32 does not
  match is reported unread instead of being stored (the ARJ decoders have only been checked on synthetic input).
  Encrypted (garbled) members and multi-volume continuations are reported.
* dump(8) (BSD ``dump`` / Linux ``dump``, ufs/ext2 backups): the tape header is recognised (checksum 84446) and the
  volume is reported with its date, label, file system and host; the inode stream is not unpacked.
"""

from __future__ import annotations

import struct
import time
from zlib import crc32

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from ..rarlz import BitReader, RarError, build_table

MAX_HEADERS = 1_000_000
MAX_OUT = 1 << 30


def _dec(br: BitReader, tab) -> int:
    if tab[0] is None:
        return tab[1]
    return br.decode(tab)


def _read_pt(br: BitReader, nn: int, nbit: int, special: int):
    n = br.bits(nbit)
    if n == 0:
        return (None, br.bits(nbit))
    if n > nn:
        raise RarError("bad Huffman table size")
    lens = [0] * nn
    i = 0
    while i < n:
        c = br.bits(3)
        if c == 7:
            while br.bits(1):
                c += 1
                if c > 16:
                    raise RarError("bad code length")
        lens[i] = c
        i += 1
        if i == special:
            i += br.bits(2)
            if i > n:
                raise RarError("bad zero run")
    return build_table(lens)


def _read_c(br: BitReader, pt):
    n = br.bits(9)
    if n == 0:
        return (None, br.bits(9))
    if n > 510:
        raise RarError("bad Huffman table size")
    lens = [0] * 510
    i = 0
    while i < n:
        c = _dec(br, pt)
        if c <= 2:
            c = 1 if c == 0 else (br.bits(4) + 3 if c == 1 else br.bits(9) + 20)
            i += c
            if i > n + 0 and i > 510:
                raise RarError("bad zero run")
        else:
            if c - 2 > 16:
                raise RarError("bad code length")
            lens[i] = c - 2
            i += 1
    return build_table(lens)


def lh_decode(data: bytes, orig: int, np_: int, pbit: int) -> bytes:
    """The static-Huffman LZ77 decoder shared by LHA -lh4- to -lh7- and ARJ methods 1-3."""
    if orig > MAX_OUT:
        raise RarError("original size too large")
    br = BitReader(data)
    out = bytearray()
    while len(out) < orig:
        blocksize = br.bits(16)
        if blocksize == 0:
            raise RarError("empty block")
        pt = _read_pt(br, 19, 5, 3)
        ct = _read_c(br, pt)
        dt = _read_pt(br, np_, pbit, -1)
        for _ in range(blocksize):
            c = _dec(br, ct)
            if c < 256:
                out.append(c)
            else:
                length = c - 253
                p = _dec(br, dt)
                if p:
                    p = (1 << (p - 1)) + br.bits(p - 1)
                dist = p + 1
                n = len(out)
                if dist > n:
                    raise RarError("distance before the start of the data")
                s = n - dist
                if dist >= length:
                    out += out[s:s + length]
                else:
                    out += (out[s:] * (length // dist + 1))[:length]
            if len(out) >= orig:
                break
        if br.overrun():
            raise RarError("compressed data ends early")
    del out[orig:]
    return bytes(out)


def arj_fast_decode(data: bytes, orig: int) -> bytes:
    """ARJ method 4: gamma-like length and pointer codes, no Huffman tables."""
    if orig > MAX_OUT:
        raise RarError("original size too large")
    br = BitReader(data)
    out = bytearray()
    while len(out) < orig:
        c = plus = 0
        pwr = 1
        while c < 7 and br.bits(1):
            c += 1
            plus += pwr
            pwr <<= 1
        length = (br.bits(c) if c else 0) + plus
        if length == 0:
            out.append(br.bits(8))
            continue
        length += 2
        c = plus = 0
        pwr = 1 << 9
        while c < 4 and br.bits(1):
            c += 1
            plus += pwr
            pwr <<= 1
        ptr = br.bits(9 + c) + plus
        dist = ptr + 1
        n = len(out)
        if dist > n:
            raise RarError("distance before the start of the data")
        s = n - dist
        if dist >= length:
            out += out[s:s + length]
        else:
            out += (out[s:] * (length // dist + 1))[:length]
        if br.overrun():
            raise RarError("compressed data ends early")
    del out[orig:]
    return bytes(out)


def crc16_arc(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


_CRC16 = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ 0xA001 if _c & 1 else _c >> 1
    _CRC16.append(_c)
del _i, _c


def crc16(data: bytes) -> int:
    c = 0
    t = _CRC16
    for b in data:
        c = t[(c ^ b) & 255] ^ (c >> 8)
    return c


def _dos_time(v: int) -> int | None:
    import calendar
    try:
        d, t = v >> 16, v & 0xFFFF
        return calendar.timegm((1980 + (d >> 9), (d >> 5) & 15 or 1, d & 31 or 1, t >> 11, (t >> 5) & 63,
                                min((t & 31) * 2, 59)))
    except (ValueError, OverflowError):
        return None


# ------------------------------------------------------------------------------------------------- LZH
LHA_METHODS = (b"-lh0-", b"-lh1-", b"-lh2-", b"-lh3-", b"-lh4-", b"-lh5-", b"-lh6-", b"-lh7-", b"-lhd-", b"-lzs-",
               b"-lz4-", b"-lz5-", b"-lhx-", b"-pm0-", b"-pm2-")
LH_PARAMS = {b"-lh4-": (14, 4), b"-lh5-": (14, 4), b"-lh6-": (16, 5), b"-lh7-": (17, 5)}


def parse_lha_header(f, pos: int, end: int):
    """One LHA header at ``pos``: dict or None (end of archive / not a header)."""
    head = read_at(f, pos, 2)
    if len(head) < 2 or head[0] == 0:
        return None
    pre = read_at(f, pos, 32)
    if len(pre) < 22 or pre[2:7] not in LHA_METHODS:
        raise NotThisFormat("no LHA method")
    level = pre[20]
    method = bytes(pre[2:7])
    packed, orig = struct.unpack_from("<II", pre, 7)
    ent = {"method": method, "packed": packed, "orig": orig, "level": level, "name": "", "dir": "", "mode": None,
           "mtime": None, "crc": None, "os": None}
    if level in (0, 1):
        hsize = pre[0]
        total = hsize + 2
        raw = read_at(f, pos, total)
        if len(raw) < total or total < 24 or sum(raw[2:]) & 0xFF != raw[1]:
            raise NotThisFormat("LHA header checksum mismatch")
        nl = raw[21]
        if 22 + nl + 2 > total:
            raise NotThisFormat("bad name length")
        ent["name"] = raw[22:22 + nl].decode("cp932", "replace")
        ent["crc"] = struct.unpack_from("<H", raw, 22 + nl)[0]
        ent["mtime"] = _dos_time(struct.unpack_from("<I", raw, 15)[0])
        p = pos + total
        if level == 0 and total >= 24 + nl + 10 and raw[24 + nl] == 0x55:  # unix extension: 'U', minor, time, mode
            ent["mtime"] = struct.unpack_from("<I", raw, 26 + nl)[0]
            ent["mode"] = struct.unpack_from("<H", raw, 30 + nl)[0]
        if level == 1:
            if total >= 22 + nl + 3:
                ent["os"] = raw[24 + nl:25 + nl]
            sz = struct.unpack_from("<H", raw, total - 2)[0]
            extra = 0
            while sz:
                if sz < 3 or extra > 65536:
                    raise NotThisFormat("bad extended header")
                body = read_at(f, p, sz - 2)
                nxt = read_at(f, p + sz - 2, 2)
                if len(body) < sz - 2 or len(nxt) < 2:
                    raise NotThisFormat("truncated extended header")
                _ext(ent, body)
                p += sz
                extra += sz
                sz = struct.unpack("<H", nxt)[0]
            ent["packed"] = packed - extra
            if ent["packed"] < 0:
                raise NotThisFormat("extended headers larger than the packed size")
        ent["data"] = p
    elif level in (2, 3):
        if level == 2:
            total = struct.unpack_from("<H", pre, 0)[0]
        else:
            if struct.unpack_from("<H", pre, 0)[0] != 4:
                raise NotThisFormat("bad level-3 word size")
            total = struct.unpack_from("<I", pre, 24)[0]
        if total < 26 or total > 1 << 20:
            raise NotThisFormat("bad header size")
        raw = read_at(f, pos, total)
        if len(raw) < total:
            raise NotThisFormat("truncated header")
        ent["crc"] = struct.unpack_from("<H", raw, 21)[0]
        ent["mtime"] = struct.unpack_from("<I", raw, 15)[0]
        ent["os"] = raw[23:24]
        p = 24 if level == 2 else 32
        w = 2 if level == 2 else 4
        if level == 3:
            p = 28
        closed = False
        while p + w <= total:
            sz = int.from_bytes(raw[p:p + w], "little")
            if sz == 0:
                closed = True
                break
            if sz < w + 1 or p + sz > total:
                break
            _ext(ent, raw[p + w:p + sz])
            p += sz
        if level == 2 and not closed and p == total and read_at(f, pos + total, 2) == b"\0\0":
            total += 2  # OS-9 LHA leaves the closing zero word out of the header size
        ent["data"] = pos + total
    else:
        raise NotThisFormat("unknown LHA header level")
    if ent["data"] + ent["packed"] > end:
        ent["truncated"] = True
    return ent


def _ext(ent: dict, body: bytes) -> None:
    if not body:
        return
    t, d = body[0], body[1:]
    if t == 0x01:
        ent["name"] = d.decode("cp932", "replace")
    elif t == 0x02:
        ent["dir"] = d.replace(b"\xff", b"/").decode("cp932", "replace")
    elif t == 0x50 and len(d) >= 2:
        ent["mode"] = struct.unpack_from("<H", d)[0]
    elif t == 0x54 and len(d) >= 4:
        ent["mtime"] = struct.unpack_from("<I", d)[0]


def lha_entries(f, base: int, size: int):
    pos = base
    out = []
    for _ in range(MAX_HEADERS):
        try:
            ent = parse_lha_header(f, pos, size)
        except NotThisFormat:
            if not out:
                raise
            break  # a damaged later header ends the list; the members before it stay
        if ent is None:
            pos += 1
            break
        out.append(ent)
        pos = ent["data"] + ent["packed"]
        if pos >= size:
            break
    return out, min(pos, size)


class Lzh(Handler):
    name = "lzh"
    fmt = "lzh"
    magics = [(2, m) for m in (b"-lh0-", b"-lh1-", b"-lh4-", b"-lh5-", b"-lh6-", b"-lh7-", b"-lhd-", b"-lzs-",
                               b"-lz5-", b"-lh2-", b"-lh3-")]
    is_filesystem = True
    priority = 55

    def probe(self, f, offset, size):
        try:
            ents, end = lha_entries(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        if not ents:
            return None
        return self.match(offset, end - offset, entries=len(ents))

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            end = size if length is None else min(size, offset + length)
            ents, _ = lha_entries(f, offset, end)
            for e in ents:
                ctx.check()
                self._one(f, e, ctx)
        ctx.consumed = length

    @staticmethod
    def _one(f, e: dict, ctx: ExtractContext) -> None:
        d = e["dir"].replace("\\", "/")
        name = (d if d.endswith("/") else d + "/") + e["name"].replace("\\", "/") if d else e["name"].replace("\\", "/")
        method = e["method"]
        meta = {"mtime": e["mtime"]} if e["mtime"] else {}
        mode = e["mode"] & 0xFFF if e["mode"] else None
        link = None
        if "|" in name and e["mode"] and (e["mode"] & 0xF000) == 0xA000:
            name, link = name.split("|", 1)
        if link is not None:
            ctx.add_symlink(name, link, mode=mode, meta=meta)
            return
        if method == b"-lhd-":
            ctx.add_dir(name, mode=mode)
            return
        if e.get("truncated"):
            ctx.add_other(name, "lzh-truncated")
            ctx.warn(f"{name}: data runs past the end of the archive")
            return
        room = ctx.budget.file_room()[0]
        if e["orig"] > room:
            ctx.add_other(name, "lzh-too-large")
            ctx.warn(f"{name}: unpacked size {e['orig']} exceeds the extraction budget")
            return
        raw = read_at(f, e["data"], e["packed"])
        try:
            if method in (b"-lh0-", b"-lz4-", b"-pm0-"):
                data = raw[:e["orig"]]
            elif method in LH_PARAMS:
                np_, pbit = LH_PARAMS[method]
                data = lh_decode(raw, e["orig"], np_, pbit)
            else:
                raise RarError(f"method {method.decode('latin-1')} is not supported")
        except (RarError, struct.error, IndexError) as ex:
            ctx.add_other(name, "lzh-unread")
            ctx.warn(f"{name}: not decoded: {ex}")
            return
        if e["crc"] is not None and len(data) <= 256 << 20 and crc16(data) != e["crc"]:
            ctx.add_other(name, "lzh-crc-mismatch")
            ctx.warn(f"{name}: CRC-16 mismatch after extraction; content not stored")
            return
        if e["os"] == b"m":
            data = _strip_macbinary(data, e["name"])
        ctx.add_file(name, data, mode=mode, meta=meta)


def _strip_macbinary(data: bytes, name: str) -> bytes:
    """MacLHA (OS id ``m``) puts a 128-byte MacBinary header before the data fork; keep the data fork only.

    There is no magic: the header is taken only when its fixed fields are zero, its name equals the member name and its two
    fork lengths add up to the rest of the data, less padding to a multiple of 128 (the checks MacLHA's own output satisfies).
    """
    if len(data) < 128 or data[0] or data[0x4A] or data[0x52] or data[0x63:0x65] != b"\0\0" or any(data[0x65:0x80]):
        return data
    n = data[1]
    raw = name.rsplit("/", 1)[-1].encode("cp932", "replace")
    if not 1 <= n <= 63 or data[2:2 + n] != raw or any(data[2 + n:0x41]):
        return data
    dl, rl = struct.unpack_from(">II", data, 0x53)
    rest = len(data) - 128
    if not 0 <= rest - dl - rl < 256 or rest % 128:  # the forks, padded to a multiple of 128
        return data
    return data[128:128 + dl]


# ------------------------------------------------------------------------------------------------- ARJ
ARJ_ID = b"\x60\xea"


def _arj_header(f, pos: int, end: int):
    """(basic header bytes, next position after its CRC and extended headers) or None at the end mark."""
    h = read_at(f, pos, 4)
    if len(h) < 4 or h[:2] != ARJ_ID:
        raise NotThisFormat("no ARJ header ID")
    bsize = struct.unpack_from("<H", h, 2)[0]
    if bsize == 0:
        return None
    if bsize > 2600 or pos + 4 + bsize + 4 > end:
        raise NotThisFormat("bad ARJ header size")
    body = read_at(f, pos + 4, bsize + 4)
    if len(body) < bsize + 4 or crc32(body[:bsize]) & 0xFFFFFFFF != struct.unpack_from("<I", body, bsize)[0]:
        raise NotThisFormat("ARJ header CRC mismatch")
    p = pos + 4 + bsize + 4
    for _ in range(64):
        sz = struct.unpack("<H", read_at(f, p, 2).ljust(2, b"\0"))[0]
        p += 2
        if sz == 0:
            break
        p += sz + 4
    return body[:bsize], p


def parse_arj(f, base: int, end: int):
    first = _arj_header(f, base, end)
    if first is None:
        raise NotThisFormat("empty ARJ")
    main, pos = first
    if len(main) < 30 or main[6] != 2:
        raise NotThisFormat("first ARJ header is not the archive header")
    ents = []
    for _ in range(MAX_HEADERS):
        r = _arj_header(f, pos, end)
        if r is None:
            pos += 4
            break
        body, data = r
        if len(body) < 30:
            raise NotThisFormat("short ARJ file header")
        hs = body[0]
        (ver, minver, host, flags, method, ftype, _res, mtime, comp, orig, fcrc, _ep, access,
         _hd) = struct.unpack_from("<BBBBBBBIIIIHHH", body, 1)
        z = body.find(b"\0", hs)
        name = body[hs:z if z >= 0 else len(body)].decode("cp437" if host == 0 else "utf-8", "replace")
        ents.append({"name": name, "method": method, "type": ftype, "flags": flags, "mtime": _dos_time(mtime),
                     "packed": comp, "orig": orig, "crc": fcrc, "host": host, "access": access, "data": data})
        pos = data + comp
        if pos > end:
            ents[-1]["truncated"] = True
            break
    return main, ents, min(pos, end)


class Arj(Handler):
    name = "arj"
    fmt = "arj"
    magics = [(0, ARJ_ID)]
    is_filesystem = True
    priority = 55

    def probe(self, f, offset, size):
        try:
            _main, ents, end = parse_arj(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, end - offset, entries=len(ents))

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            end = size if length is None else min(size, offset + length)
            main, ents, _ = parse_arj(f, offset, end)
            if main[4] & 0x04:
                ctx.warn("ARJ multi-volume archive: entries continued from or into other volumes are incomplete")
            for e in ents:
                ctx.check()
                self._one(f, e, ctx)
        ctx.consumed = length

    @staticmethod
    def _one(f, e: dict, ctx: ExtractContext) -> None:
        name = e["name"].replace("\\", "/")
        meta = {"mtime": e["mtime"]} if e["mtime"] else {}
        mode = e["access"] & 0xFFF if e["host"] in (2, 9, 11) and e["access"] else None  # unix hosts
        if e["type"] == 3:
            ctx.add_dir(name, mode=mode)
            return
        if e["type"] == 4:  # volume label
            return
        if e["flags"] & 0x01:
            ctx.add_other(name, "arj-encrypted")
            ctx.warn(f"{name}: encrypted (garbled) ARJ entry is not decoded")
            return
        if e["flags"] & 0x04 or e["flags"] & 0x08 or e.get("truncated"):
            ctx.add_other(name, "arj-incomplete")
            ctx.warn(f"{name}: continues in another volume or runs past the end of the archive")
            return
        room = ctx.budget.file_room()[0]
        if e["orig"] > room:
            ctx.add_other(name, "arj-too-large")
            ctx.warn(f"{name}: unpacked size {e['orig']} exceeds the extraction budget")
            return
        raw = read_at(f, e["data"], e["packed"])
        method = e["method"]
        data = None
        err = ""
        try:
            if method == 0:
                data = raw[:e["orig"]]
            elif method in (1, 2, 3):
                for np_ in (17, 16):  # the distance alphabet size differs between ARJ versions
                    try:
                        cand = lh_decode(raw, e["orig"], np_, 5)
                    except RarError as ex:
                        err = str(ex)
                        continue
                    if crc32(cand) & 0xFFFFFFFF == e["crc"]:
                        data = cand
                        break
                    err = "decoded data failed its CRC-32"
            elif method == 4:
                cand = arj_fast_decode(raw, e["orig"])
                if crc32(cand) & 0xFFFFFFFF == e["crc"]:
                    data = cand
                else:
                    err = "decoded data failed its CRC-32"
            else:
                err = f"unknown ARJ method {method}"
        except (RarError, struct.error, IndexError) as ex:
            err = str(ex)
        if data is None:
            ctx.add_other(name, "arj-unread")
            ctx.warn(f"{name}: not decoded (method {method}): {err}")
            return
        if method == 0 and crc32(data) & 0xFFFFFFFF != e["crc"]:
            ctx.warn(f"{name}: CRC-32 mismatch after extraction")
        ctx.add_file(name, data, mode=mode, meta=meta)


# ------------------------------------------------------------------------------------------------- dump
DUMP_CHECKSUM = 84446
DUMP_MAGICS = (60011, 60012, 0x00011954, 0x19540119)


def _dump_header(rec: bytes):
    if len(rec) < 1024:
        return None
    for endian in "<>":
        words = struct.unpack(endian + "256i", rec[:1024])
        if sum(words) & 0xFFFFFFFF == DUMP_CHECKSUM and 1 <= words[0] <= 6:
            return endian
    return None


class DumpVolume(Handler):
    name = "dump"
    fmt = "dump"
    magics = [(24, b"\x6b\xea\x00\x00"), (24, b"\x6c\xea\x00\x00"), (24, b"\x00\x00\xea\x6b"), (24, b"\x00\x00\xea\x6c")]
    carvable = False
    priority = 5

    def probe(self, f, offset, size):
        if size < 2048 or offset != 0:
            return None
        rec = read_at(f, 0, 1024)
        endian = _dump_header(rec)
        if endian is None:
            return None
        magic = struct.unpack_from(endian + "I", rec, 24)[0]
        if magic not in (60011, 60012):
            return None
        return self.match(0, None, endian=endian)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            rec = read_at(f, 0, 1024)
        e = m.info["endian"]
        date, ddate = struct.unpack_from(e + "ii", rec, 4)

        def text(off: int, n: int) -> str:
            return rec[off:off + n].split(b"\0", 1)[0].decode("latin-1")

        info = {"dump_date": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(max(0, date))),
                "previous_dump_date": time.strftime("%Y-%m-%d", time.gmtime(max(0, ddate)))}
        # Linux dump: label, level, file system, device, host follow the 512-byte address map
        base = 676
        info.update(label=text(base, 16), filesys=text(base + 20, 64), device=text(base + 84, 64),
                    host=text(base + 148, 64))
        ctx.meta["dump"] = info
        ctx.add_other("dump-volume", "dump")
        ctx.warn("dump(8) volume recognised (" + ", ".join(f"{k}={v}" for k, v in info.items() if v)
                 + "); its inode stream is not unpacked (reported only)")


HANDLERS = [Lzh, Arj, DumpVolume]
