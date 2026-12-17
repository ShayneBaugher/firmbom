"""UEFI / PI firmware volumes (BIOS and UEFI flash images, OVMF, capsule payloads).

A firmware volume (``_FVH`` at offset 40) holds FFS files (PI spec vol. 3): each file has a GUID name,
a type (PEIM, DXE driver, application, raw, nested volume, ...) and, except for raw files, a stream of
sections. Sections are unpacked recursively: compression sections (EFI 1.1 / Tiano "standard"
compression), GUID-defined sections (LZMA, LZMA + x86 BCJ, Tiano, CRC32, signed contents) and nested
firmware volumes. Each file becomes ``<GUID>[ <UI name>]/`` with its PE32/TE image as ``<name>.efi`` /
``<name>.te`` and other leaf sections beside it; the GUID, file type, UI name and version string are
attached as metadata. Volumes of non-FFS file systems (NVRAM stores) are recorded, not unpacked.

Pure Python. Every length is bounds-checked; damaged input yields warnings, never exceptions other than
NotThisFormat / LimitExceeded.
"""

from __future__ import annotations

import lzma
import struct
import uuid
import zlib
from typing import Any

from ..base import ExtractContext, Handler, NotThisFormat, read_at

MAX_FV = 256 << 20
MAX_DEPTH = 8
MAX_OUT = 64 << 20

FFS_GUIDS = {
    "7A9354D9-0468-444A-81CE-0BF617D890DF": "FFS1",
    "8C8CE578-8A3D-4F1C-9935-896185C32DD3": "FFS2",
    "5473C07A-3DCB-4DCA-BD6F-1E9689E7349A": "FFS3",
}
FV_ERASE_POLARITY = 0x800
FFS_ATTRIB_LARGE_FILE = 0x01
FILE_TYPES = {
    0x01: "raw", 0x02: "freeform", 0x03: "security-core", 0x04: "pei-core", 0x05: "dxe-core", 0x06: "peim",
    0x07: "driver", 0x08: "combined-peim-driver", 0x09: "application", 0x0A: "mm", 0x0B: "firmware-volume-image",
    0x0C: "combined-mm-dxe", 0x0D: "mm-core", 0x0E: "mm-standalone", 0x0F: "mm-core-standalone", 0xF0: "pad",
}
SEC_COMPRESSION, SEC_GUID_DEFINED, SEC_DISPOSABLE = 0x01, 0x02, 0x03
SEC_PE32, SEC_PIC, SEC_TE, SEC_DXE_DEPEX, SEC_VERSION, SEC_UI = 0x10, 0x11, 0x12, 0x13, 0x14, 0x15
SEC_COMPAT16, SEC_FV_IMAGE, SEC_FREEFORM_GUID, SEC_RAW, SEC_PEI_DEPEX, SEC_MM_DEPEX = 0x16, 0x17, 0x18, 0x19, 0x1B, 0x1C
GUID_LZMA = "EE4E5898-3914-4259-9D6E-DC7BD79403CF"
GUID_LZMA_X86 = "D42AE6BD-1352-4BFB-909A-CA72A6EAE889"
GUID_TIANO = "A31280AD-481E-41B6-95E8-127F4C984779"
GUID_CRC32 = "FC1BCDB0-7D31-49AA-936A-A4600D9DD083"
GUID_SIGNED = "0F9D89E8-9259-4F76-A5AF-0C89E34023DF"
GUID_BROTLI = "3D532050-5CDA-4FD0-879E-0F7F630D5AFB"
GUID_GZIP = "1D301FE9-BE79-4353-91C2-D23BC959AE0C"  # a gzip member (Qualcomm XBL's firmware volume)
GUIDED_PROCESSING_REQUIRED = 0x01


class UefiError(Exception):
    """Malformed volume, file, section or compressed stream."""


def guid_str(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=bytes(b[:16]))).upper()


def _u24(b: bytes, pos: int) -> int:
    return b[pos] | b[pos + 1] << 8 | b[pos + 2] << 16


# ------------------------------------------------------------------ EFI 1.1 / Tiano decompression
# Port of EDK2 MdePkg BaseUefiDecompressLib (UefiDecompress, PBIT 4) and its Tiano variant (PBIT 5).

BITBUFSIZ = 32
MAXMATCH = 256
THRESHOLD = 3
CODE_BIT = 16
NC = 0xFF + MAXMATCH + 2 - THRESHOLD  # 510
CBIT = 9
MAXPBIT = 5
TBIT = 5
MAXNP = (1 << MAXPBIT) - 1
NT = CODE_BIT + 3
NPT = max(NT, MAXNP)


class _Lzh:
    def __init__(self, src: bytes, orig: int, pbit: int):
        self.src = src
        self.pos = 0
        self.comp = len(src)
        self.orig = orig
        self.pbit = pbit
        self.bitbuf = 0
        self.subbitbuf = 0
        self.bitcount = 0
        self.left = [0] * (2 * NC - 1)
        self.right = [0] * (2 * NC - 1)
        self.clen = [0] * NC
        self.ptlen = [0] * NPT
        self.ctable = [0] * 4096
        self.pttable = [0] * 256
        self.blocksize = 0
        self.fill(BITBUFSIZ)

    def fill(self, n: int) -> None:
        self.bitbuf = (self.bitbuf << n) & 0xFFFFFFFF
        while n > self.bitcount:
            n -= self.bitcount
            self.bitbuf |= (self.subbitbuf << n) & 0xFFFFFFFF
            if self.pos < self.comp:
                self.subbitbuf = self.src[self.pos]
                self.pos += 1
            else:
                self.subbitbuf = 0
            self.bitcount = 8
        self.bitcount -= n
        self.bitbuf |= self.subbitbuf >> self.bitcount

    def bits(self, n: int) -> int:
        v = self.bitbuf >> (BITBUFSIZ - n)
        self.fill(n)
        return v

    def make_table(self, nchar: int, bitlen: list[int], tablebits: int, table: list[int]) -> None:
        count = [0] * 17
        weight = [0] * 17
        start = [0] * 18
        for i in range(nchar):
            if bitlen[i] > 16:
                raise UefiError("bad code length")
            count[bitlen[i]] += 1
        for i in range(1, 17):
            start[i + 1] = (start[i] + (count[i] << (16 - i))) & 0xFFFF
        if start[17] != 0:
            raise UefiError("bad Huffman table")
        jubits = 16 - tablebits
        for i in range(1, tablebits + 1):
            start[i] >>= jubits
            weight[i] = 1 << (tablebits - i)
        for i in range(tablebits + 1, 17):
            weight[i] = 1 << (16 - i)
        idx = start[tablebits + 1] >> jubits
        if idx != 0:
            for k in range(idx, 1 << tablebits):
                table[k] = 0
        avail = nchar
        mask = 1 << (15 - tablebits)
        maxnode = 2 * NC - 1
        for ch in range(nchar):
            ln = bitlen[ch]
            if ln == 0 or ln >= 17:
                continue
            nextcode = (start[ln] + weight[ln]) & 0xFFFF
            if ln <= tablebits:
                if nextcode > len(table) or start[ln] > nextcode:
                    raise UefiError("Huffman table overflow")
                for k in range(start[ln], nextcode):
                    table[k] = ch
            else:
                idx3 = start[ln]
                ref = ("t", idx3 >> jubits)
                for _ in range(ln - tablebits):
                    arr, ai = ref
                    cur = table[ai] if arr == "t" else (self.right[ai] if arr == "r" else self.left[ai])
                    if cur == 0:
                        if avail >= maxnode:
                            raise UefiError("Huffman tree overflow")
                        self.right[avail] = self.left[avail] = 0
                        cur = avail
                        avail += 1
                        if arr == "t":
                            table[ai] = cur
                        elif arr == "r":
                            self.right[ai] = cur
                        else:
                            self.left[ai] = cur
                    ref = ("r", cur) if idx3 & mask else ("l", cur)
                    idx3 = (idx3 << 1) & 0xFFFF
                arr, ai = ref
                if arr == "t":
                    table[ai] = ch
                elif arr == "r":
                    self.right[ai] = ch
                else:
                    self.left[ai] = ch
            start[ln] = nextcode

    def read_ptlen(self, nn: int, nbit: int, special: int) -> None:
        number = self.bits(nbit)
        if number == 0:
            ch = self.bits(nbit)
            for k in range(256):
                self.pttable[k] = ch
            for k in range(nn):
                self.ptlen[k] = 0
            return
        i = 0
        while i < number and i < NPT:
            ch = self.bitbuf >> (BITBUFSIZ - 3)
            if ch == 7:
                mask = 1 << (BITBUFSIZ - 1 - 3)
                while mask & self.bitbuf:
                    mask >>= 1
                    ch += 1
                    if ch > 16:
                        raise UefiError("bad code length")
            self.fill(3 if ch < 7 else ch - 3)
            self.ptlen[i] = ch
            i += 1
            if i == special:
                c = self.bits(2)
                while c > 0 and i < NPT:
                    self.ptlen[i] = 0
                    i += 1
                    c -= 1
        while i < nn and i < NPT:
            self.ptlen[i] = 0
            i += 1
        self.make_table(nn, self.ptlen, 8, self.pttable)

    def read_clen(self) -> None:
        number = self.bits(CBIT)
        if number == 0:
            ch = self.bits(CBIT)
            for k in range(NC):
                self.clen[k] = 0
            for k in range(4096):
                self.ctable[k] = ch
            return
        i = 0
        while i < number and i < NC:
            ch = self.pttable[self.bitbuf >> (BITBUFSIZ - 8)]
            if ch >= NT:
                mask = 1 << (BITBUFSIZ - 1 - 8)
                for _ in range(32):
                    ch = self.right[ch] if mask & self.bitbuf else self.left[ch]
                    mask >>= 1
                    if ch < NT:
                        break
                else:
                    raise UefiError("bad position tree")
            self.fill(self.ptlen[ch])
            if ch <= 2:
                if ch == 0:
                    ch = 1
                elif ch == 1:
                    ch = self.bits(4) + 3
                else:
                    ch = self.bits(CBIT) + 20
                while ch > 0 and i < NC:
                    self.clen[i] = 0
                    i += 1
                    ch -= 1
            else:
                self.clen[i] = ch - 2
                i += 1
        while i < NC:
            self.clen[i] = 0
            i += 1
        self.make_table(NC, self.clen, 12, self.ctable)

    def decode_c(self) -> int:
        if self.blocksize == 0:
            self.blocksize = self.bits(16)
            self.read_ptlen(NT, TBIT, 3)
            self.read_clen()
            self.read_ptlen(MAXNP, self.pbit, -1)
        self.blocksize -= 1
        idx = self.ctable[self.bitbuf >> (BITBUFSIZ - 12)]
        if idx >= NC:
            mask = 1 << (BITBUFSIZ - 1 - 12)
            for _ in range(32):
                idx = self.right[idx] if self.bitbuf & mask else self.left[idx]
                mask >>= 1
                if idx < NC:
                    break
            else:
                raise UefiError("bad character tree")
        self.fill(self.clen[idx])
        return idx

    def decode_p(self) -> int:
        val = self.pttable[self.bitbuf >> (BITBUFSIZ - 8)]
        if val >= MAXNP:
            mask = 1 << (BITBUFSIZ - 1 - 8)
            for _ in range(32):
                val = self.right[val] if self.bitbuf & mask else self.left[val]
                mask >>= 1
                if val < MAXNP:
                    break
            else:
                raise UefiError("bad position tree")
        self.fill(self.ptlen[val])
        pos = val
        if val > 1:
            pos = (1 << (val - 1)) + self.bits(val - 1)
        return pos

    def run(self) -> bytes:
        out = bytearray()
        orig = self.orig
        while len(out) < orig:
            c = self.decode_c()
            if c < 256:
                out.append(c)
                continue
            n = c - (0xFF + 1 - THRESHOLD)
            back = self.decode_p() + 1
            if back > len(out):
                raise UefiError("match before the start of the output")
            s = len(out) - back
            for k in range(min(n, orig - len(out))):
                out.append(out[s + k])
            if self.pos > self.comp + 8:
                raise UefiError("compressed stream overrun")
        return bytes(out)


def lzh_decompress(data: bytes, tiano: bool | None = None, cap: int = MAX_OUT) -> bytes:
    """EFI 1.1 (``tiano=False``) or Tiano (``True``) compressed buffer: CompSize u32, OrigSize u32, bits.
    ``None`` tries EFI first, then Tiano (vendors use both under the "standard" compression type)."""
    if len(data) < 8:
        raise UefiError("truncated compressed header")
    comp, orig = struct.unpack_from("<II", data, 0)
    if orig > min(cap, MAX_OUT) or comp > len(data) - 8 + 8:
        raise UefiError("compressed sizes out of range")
    body = data[8:8 + comp]
    tries = (False, True) if tiano is None else (tiano,)
    last: Exception | None = None
    for t in tries:
        try:
            return _Lzh(body, orig, 5 if t else 4).run()
        except (UefiError, IndexError) as ex:
            last = ex
    raise UefiError(f"EFI/Tiano decompression failed: {last}")


# ------------------------------------------------------------------ LZMA GUIDed sections

def _lzma_alone(data: bytes, x86: bool, cap: int = MAX_OUT) -> bytes:
    if len(data) < 13:
        raise UefiError("truncated LZMA header")
    props = data[0]
    dict_size = struct.unpack_from("<I", data, 1)[0]
    size = struct.unpack_from("<Q", data, 5)[0]
    if props >= 9 * 5 * 5:
        raise UefiError("bad LZMA properties")
    lc, rest = props % 9, props // 9
    lp, pb = rest % 5, rest // 5
    cap = min(cap, MAX_OUT)
    limit = cap if size == 0xFFFFFFFFFFFFFFFF else size
    if limit > cap:
        raise UefiError("LZMA output too large")
    # the decoder allocates the whole dictionary up front: never more than the output can use
    dict_size = max(4096, min(dict_size, 1 << 27, 1 << max(12, (limit - 1).bit_length())))
    filters: list[dict[str, Any]] = [{"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
                                      "lc": lc, "lp": lp, "pb": pb}]
    if x86:
        filters.insert(0, {"id": lzma.FILTER_X86})
    try:
        d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filters)
        out = d.decompress(data[13:], max_length=limit)
    except lzma.LZMAError as ex:
        raise UefiError(f"LZMA: {ex}") from ex
    if size != 0xFFFFFFFFFFFFFFFF and len(out) != size:
        raise UefiError("LZMA stream shorter than its header says")
    if size == 0xFFFFFFFFFFFFFFFF and len(out) >= limit and not d.eof:
        raise UefiError("LZMA output exceeds the decompression budget")  # never a silently truncated stream
    return out


# ------------------------------------------------------------------ sections

MAX_SECTION_BYTES = 128 << 20  # all bytes one file's section tree may decompress or copy, at every depth


def _gzip_section(data: bytes, cap: int = MAX_OUT) -> bytes:
    """A gzip GUID-defined section: one gzip member, its CRC and length checked, within `cap`."""
    d = zlib.decompressobj(31)
    try:
        out = d.decompress(data, cap + 1)
    except zlib.error as e:
        raise UefiError(f"gzip section: {e}") from None
    if len(out) > cap:
        raise UefiError("gzip output exceeds the decompression budget")
    if not d.eof:
        raise UefiError("truncated gzip section")
    return out


def _brotli_section(data: bytes, cap: int = MAX_OUT) -> bytes:
    """EDK2 Brotli GUID-defined section: u64 decoded size, optionally a u8 scratch size, then one Brotli stream.
    Needs the optional ``brotli`` (or ``brotlicffi``) module; the output must match the declared size."""
    try:
        import brotli  # type: ignore[import-not-found]
    except ImportError:
        try:
            import brotlicffi as brotli  # type: ignore[import-not-found, no-redef]
        except ImportError:
            raise UefiError("Brotli section needs the optional 'brotli' module") from None
    if len(data) < 9:
        raise UefiError("truncated Brotli section")
    want = struct.unpack_from("<Q", data, 0)[0]
    if want > cap:
        raise UefiError("Brotli output exceeds the decompression budget")
    last: Exception | None = None
    for skip in (8, 9):
        try:
            d = brotli.Decompressor()
            out = bytearray()
            src = memoryview(data)[skip:]
            for i in range(0, len(src), 1 << 16):
                out += d.process(bytes(src[i:i + (1 << 16)]))
                if len(out) > want:
                    raise UefiError("Brotli output larger than declared")
            if len(out) == want:
                return bytes(out)
            last = UefiError("Brotli output shorter than declared")
        except UefiError as ex:
            last = ex
        except Exception as ex:  # noqa: BLE001 - brotli.error: a damaged stream
            last = UefiError(f"Brotli: {ex}")
    raise last or UefiError("Brotli: undecodable")


class _Budget:
    """Bytes a section tree may still decompress or copy: nested wrappers (each up to MAX_OUT) must not
    multiply into gigabytes from a few hundred input bytes."""

    def __init__(self, n: int = MAX_SECTION_BYTES):
        self.left = n

    def take(self, n: int) -> None:
        if n > self.left:
            raise UefiError("section tree exceeds its decompression budget")
        self.left -= n


def parse_sections(data: bytes, depth: int = 0, warn=None, budget: _Budget | None = None) -> list[dict[str, Any]]:
    """Leaf sections of a section stream, with compression and GUID-defined wrappers removed.
    Each item: {"type": int, "data": bytes, "guid": str | None}."""
    out: list[dict[str, Any]] = []
    if depth > MAX_DEPTH:
        raise UefiError("sections nested too deeply")
    if budget is None:
        budget = _Budget()

    def sub(inner: bytes) -> list[dict[str, Any]]:
        budget.take(len(inner))
        return parse_sections(inner, depth + 1, warn, budget)

    pos = 0
    n = len(data)
    while pos + 4 <= n:
        size = _u24(data, pos)
        typ = data[pos + 3]
        hdr = 4
        if size == 0xFFFFFF:
            if pos + 8 > n:
                break
            size = struct.unpack_from("<I", data, pos + 4)[0]
            hdr = 8
        if size == 0 and typ == 0:
            break  # zero padding
        if size < hdr or pos + size > n:
            raise UefiError(f"section at {pos:#x} overruns its stream")
        body = data[pos + hdr:pos + size]
        if typ == SEC_COMPRESSION:
            if len(body) < 5:
                raise UefiError("truncated compression section")
            ulen, ctype = struct.unpack_from("<IB", body, 0)
            inner = body[5:]
            if ctype == 0:
                if len(inner) < ulen:
                    raise UefiError("compression section shorter than declared")
                out += sub(inner[:ulen])
            elif ctype == 1:
                # "standard" compression is EFI 1.1 per spec, but some vendors store Tiano here; a
                # wrong-variant decode need not fail, so the result must also be a valid section stream
                if ulen > budget.left:
                    raise UefiError("section tree exceeds its decompression budget")
                err: Exception | None = None
                for variant in (False, True):
                    try:
                        dec = lzh_decompress(inner, tiano=variant, cap=budget.left)
                        if len(dec) != ulen:
                            raise UefiError("decompressed size differs from the section header")
                        out += sub(dec)
                        break
                    except (UefiError, struct.error, IndexError) as ex:
                        if "budget" in str(ex):
                            raise
                        err = ex
                else:
                    raise UefiError(f"standard compression: {err}")
            else:
                raise UefiError(f"unknown compression type {ctype}")
        elif typ == SEC_GUID_DEFINED:
            if len(body) < 20:
                raise UefiError("truncated GUID-defined section")
            g = guid_str(body[:16])
            doff, attrs = struct.unpack_from("<HH", body, 16)
            if doff < hdr + 20 or doff > size:
                raise UefiError("bad GUID-defined data offset")
            payload = data[pos + doff:pos + size]
            if g == GUID_LZMA:
                out += sub(_lzma_alone(payload, False, cap=budget.left))
            elif g == GUID_LZMA_X86:
                out += sub(_lzma_alone(payload, True, cap=budget.left))
            elif g == GUID_TIANO:
                out += sub(lzh_decompress(payload, tiano=True, cap=budget.left))
            elif g == GUID_BROTLI:
                out += sub(_brotli_section(payload, cap=budget.left))
            elif g == GUID_GZIP:
                out += sub(_gzip_section(payload, cap=budget.left))
            elif g in (GUID_CRC32, GUID_SIGNED) or not attrs & GUIDED_PROCESSING_REQUIRED:
                out += sub(payload)
            else:
                budget.take(len(payload))
                out.append({"type": typ, "data": payload, "guid": g})
        elif typ == SEC_DISPOSABLE:
            pass
        else:
            budget.take(len(body))
            out.append({"type": typ, "data": body, "guid": guid_str(body[:16]) if typ == SEC_FREEFORM_GUID else None})
        pos = (pos + size + 3) & ~3
    return out


def _ucs2(b: bytes) -> str:
    s = b.decode("utf-16-le", "replace")
    return s.split("\x00", 1)[0].strip()


# ------------------------------------------------------------------ volumes and files

def parse_fv_header(hdr: bytes) -> dict[str, Any] | None:
    if len(hdr) < 56 or hdr[40:44] != b"_FVH":
        return None
    length = struct.unpack_from("<Q", hdr, 32)[0]
    attrs = struct.unpack_from("<I", hdr, 44)[0]
    hlen, csum, ext_off = struct.unpack_from("<HHH", hdr, 48)
    rev = hdr[55]
    if hlen < 56 or hlen > length or length > MAX_FV or hlen % 2 or rev not in (1, 2):
        return None
    return {"length": length, "attrs": attrs, "header_length": hlen, "ext_offset": ext_off, "revision": rev,
            "fs_guid": guid_str(hdr[16:32])}


def _checksum16(b: bytes) -> int:
    return sum(struct.unpack_from(f"<{len(b) // 2}H", b)) & 0xFFFF


def iter_files(fv: bytes, info: dict[str, Any], warn) -> list[dict[str, Any]]:
    polarity = 0xFF if info["attrs"] & FV_ERASE_POLARITY else 0x00
    pos = info["header_length"]
    if info["ext_offset"] and info["ext_offset"] + 20 <= len(fv):
        ext_size = struct.unpack_from("<I", fv, info["ext_offset"] + 16)[0]
        if 20 <= ext_size and info["ext_offset"] + ext_size <= len(fv):
            info["fv_name"] = guid_str(fv[info["ext_offset"]:info["ext_offset"] + 16])
            pos = info["ext_offset"] + ext_size
    pos = (pos + 7) & ~7
    files: list[dict[str, Any]] = []
    while pos + 24 <= len(fv):
        hdr = fv[pos:pos + 24]
        if hdr == bytes([polarity]) * 24:
            break  # free space
        typ, attrs = hdr[18], hdr[19]
        size = _u24(hdr, 20)
        hlen = 24
        ffs = FFS_GUIDS.get(info["fs_guid"])
        if attrs & FFS_ATTRIB_LARGE_FILE and ffs == "FFS3":
            if pos + 32 > len(fv):
                break
            size = struct.unpack_from("<Q", fv, pos + 24)[0]
            hlen = 32
        if size < hlen or pos + size > len(fv):
            warn(f"FFS file at {pos:#x} overruns the volume")
            break
        end = pos + size
        if attrs & 0x01 and ffs == "FFS1":  # Framework FFS_ATTRIB_TAIL_PRESENT: 2-byte integrity tail
            end -= 2
        state = hdr[23] if polarity == 0 else (~hdr[23] & 0xFF)
        if typ != 0xF0 and state & 0x04 and not state & 0x10:  # DATA_VALID, not DELETED
            files.append({"guid": guid_str(hdr[:16]), "type": typ, "attrs": attrs, "offset": pos,
                          "data": fv[pos + hlen:max(pos + hlen, end)]})
        pos = (pos + size + 7) & ~7
    return files


def _emit_file(ctx: ExtractContext, f: dict[str, Any], prefix: str) -> None:
    tname = FILE_TYPES.get(f["type"], f"type-{f['type']:#04x}")
    meta: dict[str, Any] = {"uefi_guid": f["guid"], "uefi_file_type": tname}
    if f["type"] == 0x01:  # raw file: no sections
        ctx.add_file(f"{prefix}{f['guid']}/raw.bin", f["data"], meta=meta)
        return
    try:
        secs = parse_sections(f["data"], 0, ctx.warn)
    except (UefiError, struct.error, IndexError) as ex:
        ctx.warn(f"{f['guid']} ({tname}): {ex}")
        ctx.add_file(f"{prefix}{f['guid']}/sections.bin", f["data"], meta={**meta, "uefi_error": str(ex)})
        return
    ui = next((_ucs2(s["data"]) for s in secs if s["type"] == SEC_UI), "")
    ver = next((_ucs2(s["data"][2:]) for s in secs if s["type"] == SEC_VERSION and len(s["data"]) > 2), "")
    if ui:
        meta["uefi_name"] = ui
    if ver:
        meta["uefi_version"] = ver
    safe = "".join(c if c.isalnum() or c in "._-+" else "_" for c in ui)[:80]
    base = f"{prefix}{f['guid']}" + (f" {safe}" if safe else "")
    stem = safe or f["guid"]
    for i, s in enumerate(secs):
        t = s["type"]
        if t in (SEC_UI, SEC_VERSION):
            continue
        if t in (SEC_PE32, SEC_PIC):
            name = f"{stem}.efi"
        elif t == SEC_TE:
            name = f"{stem}.te"
        elif t == SEC_FV_IMAGE:
            name = f"volume-{i}.fv"
        elif t in (SEC_DXE_DEPEX, SEC_PEI_DEPEX, SEC_MM_DEPEX):
            name = f"depex-{i}.bin"
        elif t == SEC_COMPAT16:
            name = f"{stem}.csm16"
        elif t == SEC_GUID_DEFINED:
            name = f"guided-{s['guid']}.bin"
            ctx.warn(f"{f['guid']}: GUID-defined section {s['guid']} not decoded")
        else:
            name = f"section-{i}-{t:#04x}.bin"
        ctx.add_file(f"{base}/{name}", s["data"], meta=meta)


class UefiFv(Handler):
    name = "uefi-fv"
    fmt = "uefi-fv"
    magics = [(40, b"_FVH")]
    priority = 60

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 72)
        info = parse_fv_header(hdr)
        if info is None or offset + info["length"] > size:
            return None
        full = read_at(f, offset, info["header_length"])
        if len(full) != info["header_length"]:
            return None
        if _checksum16(full) != 0 and info["fs_guid"] not in FFS_GUIDS:
            return None
        return self.match(offset, info["length"], fs=FFS_GUIDS.get(info["fs_guid"], info["fs_guid"]))

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            hdr = read_at(f, offset, 72)
            info = parse_fv_header(hdr)
            if info is None:
                raise NotThisFormat("not a firmware volume")
            fv = read_at(f, offset, info["length"])
        if len(fv) != info["length"]:
            raise NotThisFormat("truncated firmware volume")
        ctx.meta.update({"fs_guid": info["fs_guid"], "length": info["length"], "revision": info["revision"],
                         "header_checksum_ok": _checksum16(fv[:info["header_length"]]) == 0})
        if info["fs_guid"] not in FFS_GUIDS:
            ctx.meta["note"] = "not an FFS volume (e.g. an NVRAM variable store); contents not unpacked"
            return
        files = iter_files(fv, info, ctx.warn)
        if "fv_name" in info:
            ctx.meta["fv_name"] = info["fv_name"]
        ctx.meta["files"] = len(files)
        for fobj in files:
            ctx.check()
            _emit_file(ctx, fobj, "")


HANDLERS = [UefiFv]
