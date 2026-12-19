"""The .xz container decoded block by block, for streams whose filter chain liblzma (the standard library's) cannot run.

Layout: the xz file format specification (https://tukaani.org/xz/xz-file-format.txt): stream header, blocks (header with
the filter chain, LZMA2 data, padding, check), index, footer. The LZMA2 data is decoded by liblzma's raw decoder; the
filters it lacks (ARM64, id 0x0A; RISC-V, id 0x0B) are run by ``cod_filters`` on the result. Every block's check (CRC-32, CRC-64,
SHA-256) is verified, and so are the header and index CRCs and the sizes the index lists.

The unsupported filter may sit anywhere before LZMA2; filters listed before it must be Delta (`xz --delta=dist=N --arm64\n--lzma2`, run by `cod15_xzchain`), those after it go to liblzma. Other arrangements are named and left. No handler of its own.
"""

from __future__ import annotations

import hashlib
import lzma
import struct
import zlib
from typing import Iterator

from ..base import read_at
from .cod15_xzchain import post_filter
from .cod_filters import Arm64, Riscv
from .cod_stream import OUT_STEP, READ_STEP

HANDLERS: list = []

MAGIC = b"\xfd7zXZ\x00"
FILTER_LZMA2 = 0x21
OWN_FILTERS = {0x0A: "ARM64", 0x0B: "RISCV"}
LIBLZMA = {0x03: lzma.FILTER_DELTA, 0x04: lzma.FILTER_X86, 0x05: lzma.FILTER_POWERPC, 0x06: lzma.FILTER_IA64,
           0x07: lzma.FILTER_ARM, 0x08: lzma.FILTER_ARMTHUMB, 0x09: lzma.FILTER_SPARC}
DICT_CAP = 256 << 20  # the largest dictionary allocated for a block (the standard path's memory limit)
CHECK_SIZE = {0: 0, 1: 4, 4: 8, 10: 32}
_CRC64 = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ (0xC96C5795D7870F42 if _c & 1 else 0)
    _CRC64.append(_c)


def crc64(data: bytes, crc: int = 0) -> int:
    crc ^= 0xFFFFFFFFFFFFFFFF
    t = _CRC64
    for b in data:
        crc = t[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFFFFFFFFFF


class XzError(Exception):
    pass


def varint(buf: bytes, pos: int) -> tuple[int, int]:
    v = 0
    for i in range(9):
        if pos + i >= len(buf):
            raise XzError("truncated number")
        b = buf[pos + i]
        v |= (b & 0x7F) << (7 * i)
        if not b & 0x80:
            return v, pos + i + 1
    raise XzError("number too long")


def block_header(h: bytes) -> dict:
    """Parse a whole block header (``h`` is exactly its declared size)."""
    if zlib.crc32(h[:-4]) != struct.unpack("<I", h[-4:])[0]:
        raise XzError("block header CRC-32 mismatch")
    flags = h[1]
    if flags & 0x3C:
        raise XzError("reserved block flags")
    pos = 2
    csize = usize = None
    if flags & 0x40:
        csize, pos = varint(h, pos)
    if flags & 0x80:
        usize, pos = varint(h, pos)
    filters = []
    for _ in range((flags & 3) + 1):
        fid, pos = varint(h, pos)
        n, pos = varint(h, pos)
        if pos + n > len(h) - 4:
            raise XzError("filter properties overrun")
        filters.append((fid, h[pos:pos + n]))
        pos += n
    if any(h[pos:len(h) - 4]):
        raise XzError("block header padding is not zero")
    return {"csize": csize, "usize": usize, "filters": filters}


def needs_own(f, offset: int) -> list[str] | None:
    """Names of the filters of the first block that liblzma lacks and this module runs, or None when there are none (or the
    header is not parseable: the standard decoder then reports it)."""
    try:
        h = read_at(f, offset + 12, 1)
        if not h or h[0] == 0:
            return None
        bh = block_header(read_at(f, offset + 12, (h[0] + 1) * 4))
    except (XzError, struct.error):
        return None
    names = [OWN_FILTERS[fid] for fid, _ in bh["filters"] if fid in OWN_FILTERS]
    return names or None


def _chain(filters: list[tuple[int, bytes]]):
    """(liblzma raw filter list, own filter object or None, filters to run after it) for a block's chain, in decoding terms.
    The own filter (ARM64, RISC-V) may sit anywhere before LZMA2; those listed before it are Delta filters run by this module
    on its output, those listed after it go to liblzma together with LZMA2."""
    if not filters or filters[-1][0] != FILTER_LZMA2:
        raise XzError("the last filter is not LZMA2")
    own = None
    post: list = []
    mid = filters[:-1]
    idx = [i for i, (fid, _) in enumerate(mid) if fid in OWN_FILTERS]
    if len(idx) > 1:
        raise XzError("two filters this decoder runs itself in one chain")
    if idx:
        k = idx[0]
        fid, props = mid[k]
        if len(props) not in (0, 4):
            raise XzError(f"{OWN_FILTERS[fid]} filter with odd properties")
        own = (Arm64 if fid == 0x0A else Riscv)(struct.unpack("<I", props)[0] if props else 0)
        try:
            post = [post_filter(f, p) for f, p in reversed(mid[:k])]
        except ValueError as e:
            raise XzError(f"{OWN_FILTERS[fid]} filter in an arrangement this decoder does not run ({e})") from None
        mid = mid[k + 1:]
    lib: list[dict] = []
    for fid, props in mid:
        if fid in LIBLZMA:
            if fid == 0x03:
                lib.append({"id": lzma.FILTER_DELTA, "dist": (props[0] + 1) if props else 1})
            elif props:
                raise XzError("branch filter with a start offset is not decoded")
            else:
                lib.append({"id": LIBLZMA[fid]})
        else:
            raise XzError(f"unknown filter {fid:#x}")
    ds = lzma._decode_filter_properties(lzma.FILTER_LZMA2, filters[-1][1])  # noqa: SLF001 - liblzma's own props decoder
    if ds.get("dict_size", 0) > DICT_CAP:
        raise XzError("LZMA2 dictionary larger than the decoder's cap")
    return lib + [ds], own, post


def streams(f, start: int, end: int, state: dict) -> Iterator[bytes]:
    """Decode the xz streams from ``start`` (concatenated streams, zero padding between them allowed); yields output.
    ``state['end']`` is the offset after the last complete stream; XzError names damage."""
    pos = start
    n_streams = 0
    while True:
        hd = read_at(f, pos, 12)
        if len(hd) < 12 or hd[:6] != MAGIC:
            if n_streams == 0:
                raise XzError("no stream header")
            return
        if zlib.crc32(hd[6:8]) != struct.unpack_from("<I", hd, 8)[0] or hd[6] or hd[7] & 0xF0:
            raise XzError("stream header damaged")
        check = hd[7] & 0x0F
        csz = CHECK_SIZE.get(check)
        if csz is None:
            raise XzError(f"check type {check} is not one this decoder verifies")
        cur = pos + 12
        records = []
        while True:
            first = read_at(f, cur, 1)
            if not first:
                raise XzError("stream ends before its index")
            if first[0] == 0:
                break
            hlen = (first[0] + 1) * 4
            bh = block_header(read_at(f, cur, hlen))
            lib, own, post = _chain(bh["filters"])
            dec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=lib)
            body = cur + hlen
            c_crc = zlib.crc32(b"")
            c_crc64 = 0
            sha = hashlib.sha256()
            produced = 0
            read_to = body
            while not dec.eof:
                if dec.needs_input:
                    data = read_at(f, read_to, min(READ_STEP, end - read_to) if end > read_to else 0)
                    if not data:
                        raise XzError("block data ends early")
                    read_to += len(data)
                    out = dec.decompress(data, OUT_STEP)
                else:
                    out = dec.decompress(b"", OUT_STEP)
                if out:
                    if own is not None:
                        out = own.run(out)
                        for pf in post:
                            out = pf.run(out)
                    produced += len(out)
                    c_crc = zlib.crc32(out, c_crc)
                    if check == 4:
                        c_crc64 = crc64(out, c_crc64)
                    elif check == 10:
                        sha.update(out)
                    if out:
                        yield out
            if own is not None:
                tail = own.run(b"", True)
                for pf in post:
                    tail = pf.run(tail, True)
                if tail:
                    produced += len(tail)
                    c_crc = zlib.crc32(tail, c_crc)
                    if check == 4:
                        c_crc64 = crc64(tail, c_crc64)
                    elif check == 10:
                        sha.update(tail)
                    yield tail
            used = (read_to - body) - len(dec.unused_data)
            unpadded = hlen + used + csz
            pad = (-(hlen + used)) % 4
            tail_at = body + used
            fin = read_at(f, tail_at, pad + csz)
            if len(fin) < pad + csz or any(fin[:pad]):
                raise XzError("block padding damaged")
            want = fin[pad:]
            if (bh["usize"] is not None and bh["usize"] != produced) or (bh["csize"] is not None and bh["csize"] != used):
                raise XzError("block sizes disagree with its header")
            ok = True
            if check == 1:
                ok = want == struct.pack("<I", c_crc)
            elif check == 4:
                ok = want == struct.pack("<Q", c_crc64)
            elif check == 10:
                ok = want == sha.digest()
            if not ok:
                raise XzError("block check mismatch: the output of the block is wrong")
            records.append((unpadded, produced))
            cur = tail_at + pad + csz
        # index
        buf = read_at(f, cur, 1 + 18 * (len(records) + 1) + 16)
        p = 1
        n, p = varint(buf, p)
        if n != len(records):
            raise XzError("index lists a different number of blocks")
        for rec in records:
            u, p = varint(buf, p)
            s, p = varint(buf, p)
            if (u, s) != rec:
                raise XzError("index sizes disagree with the blocks")
        p += (-p) % 4
        if zlib.crc32(buf[:p]) != struct.unpack_from("<I", buf, p)[0]:
            raise XzError("index CRC-32 mismatch")
        cur += p + 4
        ft = read_at(f, cur, 12)
        if len(ft) < 12 or ft[10:] != b"YZ" or zlib.crc32(ft[4:10]) != struct.unpack_from("<I", ft)[0] \
                or ft[8:10] != hd[6:8] or (struct.unpack_from("<I", ft, 4)[0] + 1) * 4 != p + 4:
            raise XzError("stream footer damaged")
        cur += 12
        n_streams += 1
        state["end"] = cur
        # padding of zeros between streams
        nxt = cur
        while True:
            z = read_at(f, nxt, 4)
            if len(z) == 4 and z == b"\0\0\0\0":
                nxt += 4
            else:
                break
        if read_at(f, nxt, 6) != MAGIC:
            return
        pos = nxt
