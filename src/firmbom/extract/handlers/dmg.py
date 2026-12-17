"""Apple disk images (UDIF .dmg): expanded to one raw disk, so the partition map and HFS+/APFS inside are found as
for any disk.

A UDIF image ends in a 512-byte "koly" trailer (big-endian) giving the data fork and either an XML property list
(modern images) or a classic resource fork (old images) that holds the ``blkx`` tables. Each blkx table
("mish") maps a run of 512-byte sectors of the disk to chunks: zero fill, raw, ADC, zlib, bzip2, LZFSE or xz
(LZMA). The tables are placed by their start sector; gaps read as zeros. LZFSE chunks that use FSE-coded blocks
are reported and read as zeros. Encrypted images ("encrcdsa") are reported, not read.
"""

from __future__ import annotations

import base64
import bz2
import lzma
import plistlib
import struct
import zlib
from typing import Iterator

from ..base import CHUNK, Handler, LimitExceeded, NotThisFormat, read_at
from ._applecomp import AppleCompError, adc_decompress, lzfse_decompress
from .partitions import GenReader, budget, file_end

SECTOR = 512
MAX_XML = 64 << 20
MAX_CHUNKS = 4_000_000
MAX_CHUNK_BYTES = 64 << 20
MISH = b"mish"
KOLY = b"koly"

T_ZERO, T_RAW, T_IGNORE, T_ADC, T_ZLIB, T_BZ2, T_LZFSE, T_LZMA, T_COMMENT, T_END = (
    0, 1, 2, 0x80000004, 0x80000005, 0x80000006, 0x80000007, 0x80000008, 0x7FFFFFFE, 0xFFFFFFFF)


def koly_trailer(f, end: int, offset: int = 0) -> dict:
    if end - offset < 512:
        raise NotThisFormat("too short for a UDIF trailer")
    t = read_at(f, end - 512, 512)
    if t[:4] != KOLY:
        raise NotThisFormat("no koly trailer")
    version, hsize, flags = struct.unpack_from(">III", t, 4)
    data_off, data_len, rsrc_off, rsrc_len = struct.unpack_from(">QQQQ", t, 24)
    xml_off, xml_len = struct.unpack_from(">QQ", t, 216)
    if hsize != 512 or version not in (4, 5, 6):
        raise NotThisFormat("implausible UDIF trailer")
    span = end - offset
    if data_off + data_len > span or xml_off + xml_len > span or rsrc_off + rsrc_len > span or xml_len > MAX_XML:
        raise NotThisFormat("UDIF trailer offsets out of range")
    if not xml_len and not rsrc_len:
        raise NotThisFormat("UDIF trailer without block tables")
    return {"flags": flags, "data_off": data_off, "xml": (xml_off, xml_len), "rsrc": (rsrc_off, rsrc_len),
            "sectors": struct.unpack_from(">Q", t, 492)[0]}


def _blkx_from_plist(raw: bytes) -> list[tuple[str, bytes]]:
    try:
        pl = plistlib.loads(raw)
    except Exception as ex:  # noqa: BLE001
        raise NotThisFormat(f"UDIF property list: {ex}") from ex
    out = []
    for ent in (pl.get("resource-fork", {}) or {}).get("blkx", []) or []:
        d = ent.get("Data")
        if isinstance(d, str):
            d = base64.b64decode(d)
        if isinstance(d, (bytes, bytearray)):
            out.append((str(ent.get("Name", ent.get("CFName", "")))[:200], bytes(d)))
    return out


def _blkx_from_resource_fork(rf: bytes) -> list[tuple[str, bytes]]:
    """Classic Mac resource fork: pick the 'blkx' resources."""
    if len(rf) < 16:
        return []
    doff, moff, _dlen, _mlen = struct.unpack_from(">IIII", rf, 0)
    tl = moff + struct.unpack_from(">H", rf, moff + 24)[0]
    nl = moff + struct.unpack_from(">H", rf, moff + 26)[0]
    ntypes = struct.unpack_from(">H", rf, tl)[0] + 1
    out = []
    for t in range(min(ntypes, 64)):
        typ, cnt, ref = struct.unpack_from(">4sHH", rf, tl + 2 + 8 * t)
        if typ != b"blkx":
            continue
        for r in range(cnt + 1):
            _id, name_off, attr_off = struct.unpack_from(">hHI", rf, tl + ref + 12 * r)
            off = doff + (attr_off & 0xFFFFFF)
            ln = struct.unpack_from(">I", rf, off)[0]
            name = ""
            if name_off != 0xFFFF:
                nlen = rf[nl + name_off]
                name = rf[nl + name_off + 1:nl + name_off + 1 + nlen].decode("mac_roman", "replace")
            out.append((name, rf[off + 4:off + 4 + ln]))
    return out


def parse_mish(blk: bytes) -> dict:
    if len(blk) < 204 or blk[:4] != MISH:
        raise NotThisFormat("no mish block table")
    _v, start, count, data_off, _bufs, _desc = struct.unpack_from(">IQQQII", blk, 4)
    n = struct.unpack_from(">I", blk, 200)[0]
    if n > MAX_CHUNKS or 204 + 40 * n > len(blk):
        raise NotThisFormat("mish chunk table out of range")
    chunks = []
    for i in range(n):
        typ, _c, sec, cnt, coff, clen = struct.unpack_from(">IIQQQQ", blk, 204 + 40 * i)
        if typ == T_END:
            break
        if typ == T_COMMENT:
            continue
        chunks.append((typ, sec, cnt, coff, clen))
    return {"start": start, "count": count, "data_off": data_off, "chunks": chunks}


def _decode(typ: int, raw: bytes, want: int) -> bytes:
    if typ == T_RAW:
        return raw[:want]
    if typ == T_ZLIB:
        return zlib.decompressobj().decompress(raw, want)
    if typ == T_BZ2:
        return bz2.BZ2Decompressor().decompress(raw, want)
    if typ == T_LZMA:
        return lzma.LZMADecompressor().decompress(raw, want)
    if typ == T_ADC:
        return adc_decompress(raw, want)
    if typ == T_LZFSE:
        return lzfse_decompress(raw, want)
    raise AppleCompError(f"chunk type {typ:#x}")


class Dmg(Handler):
    name = "dmg"
    tail_magics = [(512, KOLY)]
    carvable = False
    priority = 60

    def probe(self, f, offset, size):
        try:
            koly_trailer(f, size, offset)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        try:
            end = file_end(f, offset, length)
            t = koly_trailer(f, end, offset)
            if t["xml"][1]:
                blks = _blkx_from_plist(read_at(f, offset + t["xml"][0], t["xml"][1]))
            else:
                blks = _blkx_from_resource_fork(read_at(f, offset + t["rsrc"][0], min(t["rsrc"][1], MAX_XML)))
            tables = []
            for name, b in blks:
                try:
                    tables.append(parse_mish(b))
                except (NotThisFormat, struct.error):
                    ctx.warn(f"dmg: block table {name!r} is damaged; not expanded")
            if not tables:
                raise NotThisFormat("UDIF image without readable block tables")
            tables.sort(key=lambda x: x["start"])
            size = max(x["start"] + x["count"] for x in tables) * SECTOR
            if size == 0 or size > budget(ctx):
                raise LimitExceeded(f"disk of {size} bytes exceeds the output budget")
        except BaseException:
            f.close()
            raise
        unread: list[str] = []
        base = offset + t["data_off"]

        def gen() -> Iterator[bytes]:
            pos = 0

            def zeros(n: int) -> Iterator[bytes]:
                while n > 0:
                    k = min(CHUNK, n)
                    yield bytes(k)
                    n -= k
            try:
                for tb in tables:
                    ctx.check()
                    a = tb["start"] * SECTOR
                    if a > pos:
                        yield from zeros(a - pos)
                        pos = a
                    elif a < pos:
                        continue  # overlapping table: the first one wins
                    for typ, sec, cnt, coff, clen in tb["chunks"]:
                        ctx.check()
                        a = (tb["start"] + sec) * SECTOR
                        n = cnt * SECTOR
                        if a < pos:
                            continue
                        if a > pos:
                            yield from zeros(a - pos)
                            pos = a
                        if n > MAX_CHUNK_BYTES and typ not in (T_ZERO, T_IGNORE):
                            unread.append(f"chunk of {n} bytes")
                            yield from zeros(n)
                        elif typ in (T_ZERO, T_IGNORE):
                            yield from zeros(n)
                        else:
                            at = base + tb["data_off"] + coff
                            raw = read_at(f, at, clen) if at + clen <= end else b""
                            try:
                                if len(raw) != clen:
                                    raise AppleCompError("chunk lies outside the file")
                                data = _decode(typ, raw, n)
                            except (AppleCompError, zlib.error, OSError, EOFError, lzma.LZMAError, ValueError) as ex:
                                unread.append(f"type {typ:#x}: {ex}")
                                data = b""
                            yield data + bytes(n - len(data)) if len(data) < n else data[:n]
                        pos += n
                if pos < size:
                    yield from zeros(size - pos)
            finally:
                f.close()

        ctx.consumed = end - offset
        ctx.meta["dmg"] = {"sectors": size // SECTOR, "tables": [t_["count"] for t_ in tables][:32],
                           "flags": t["flags"]}
        try:
            ctx.add_file("disk.raw", GenReader(gen()))
        finally:
            if unread:
                ctx.warn(f"dmg: {len(unread)} chunk(s) not decoded and read as zeros (first: {unread[0]})")
                ctx.meta["dmg"]["undecoded_chunks"] = len(unread)


class DmgEncrypted(Handler):
    """An encrypted UDIF image: recognised and reported, not decrypted.

    Version 2 (FileVault, hdiutil -encryption) starts with a big-endian header (vfdecrypt's cencrypted_v2_header):
    "encrcdsa", version (2), IV size, five words, a 16-byte UUID, block size, data size (64-bit), data offset (64-bit).
    The magic alone is not enough: the salvage step solves XOR keys that turn a file's first bytes into a known magic,
    so a header whose fields are not plausible (a Zephyr image's vector table decoded with such a key) is not one.
    Version 1 keeps its "cdsaencr" signature in a trailer at the end of the file, never at its start."""
    name = "dmg-encrypted"
    magics = [(0, b"encrcdsa")]
    carvable = False
    priority = 50

    def probe(self, f, offset, size):
        head = read_at(f, offset, 72)
        if len(head) < 72 or head[:8] != b"encrcdsa":
            return None
        version, iv_size = struct.unpack_from(">II", head, 8)
        block, data_size, data_off = struct.unpack_from(">IQQ", head, 52)
        if (version != 2 or iv_size not in (8, 16, 32) or block < 512 or block > (1 << 20) or block & (block - 1)
                or not 72 <= data_off <= size - offset or data_size > size - offset):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        ctx.add_other("encrypted.dmg", "dmg-encrypted")
        ctx.warn("dmg: encrypted disk image (AES, passphrase or certificate needed); not read")
        ctx.meta["dmg_encrypted"] = True


HANDLERS = [Dmg, DmgEncrypted]
