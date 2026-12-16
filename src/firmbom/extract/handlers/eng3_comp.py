"""Compressed-image wrappers with a public layout and no handler yet (round 3, engine lane).

* **FreeBSD uzip** (``sys/geom/uzip`` of the FreeBSD source tree, https://github.com/freebsd/freebsd-src/tree/main/sys/geom/uzip,
  BSD licence; ``mkuzip(8)``): a 16-byte magic that is the start of a shell script (``#!/bin/sh\\n#V2.0 `` zlib,
  ``#!/bin/sh\\n#L3.0\\n`` xz, ``#!/bin/sh\\n#Z4.0 `` zstd), a 112-byte format string, big-endian u32 block size (a multiple of 512)
  and block count, then block count + 1 big-endian u64 offsets. Block *i* is the bytes between offsets *i* and *i* + 1; equal
  offsets are a hole of zeros. Each block must decode as a complete stream (zlib and xz carry their own checksum) to at
  most one block size. Holes after the last stored block are not written; they are counted in node metadata.
* **LZFSE** (Apple, https://github.com/lzfse/lzfse, BSD licence): blocks ``bvx-`` (stored), ``bvxn`` (LZVN), ``bvx1`` and
  ``bvx2`` (FSE) ended by ``bvx$``. Every block header states the block's decoded size at byte 4; the decoded stream must
  have exactly the summed length. Decoding reuses the pure-Python decoder of ``_lzfse.py``.
* **QNX deflate** (a block compressed file of QNX's ``deflate`` / ``inflator``, ``iwlyfmbp`` signature; layout from the
  public unblob reader, MIT, https://github.com/onekey-sec/unblob): 16-byte file header (signature, u32 size, u16 block size,
  u8 method 0 = LZO1X / 1 = UCL NRV2B, u8 flags), then blocks of an 8-byte header (previous offset, next offset, previous
  and this block's decoded size, all u16) and data, ended by a header whose next offset is 0. Every block must decode to
  its stated size and the file to the stated total.
* **PAR2** (https://parchive.github.io/doc/Parity_Volume_Set_Specification_v2.0.html): a recovery set holds checksums
  and parity, never the protected files. It is named; ``files.txt`` lists the protected files (name, size, MD5) from the
  File Description packets, each packet checked by its own MD5.

LZO1X is decoded by ``lzo1x_decompress`` below, written from the public stream description in the Linux kernel's
``Documentation/staging/lzo.rst``; it raises ``ValueError`` on malformed input and is bounded by its caller.
"""

from __future__ import annotations

import hashlib
import io
import lzma
import struct
import zlib

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from ..codecs import CodecError, copy_match
from ..ucl import UclError, nrv2b_decompress
from ._lzfse import lzfse_decompress
from .compression import _out_name

MAX_BLOCKS = 1 << 22
RATIO = 2000


# ----------------------------------------------------------------------------------------------- LZO1X
def lzo1x_decompress(src: bytes, max_out: int) -> bytes:
    """Decode one LZO1X block (ends at the end marker ``11 00 00``)."""
    n = len(src)
    out = bytearray()
    ip = 0

    def need(k: int) -> None:
        if ip + k > n:
            raise ValueError("lzo: input ends inside an instruction")

    def run(t: int) -> int:
        """A literal-run or match length extended by zero bytes (each adds 255) and a final byte."""
        nonlocal ip
        while True:
            need(1)
            if src[ip] != 0:
                break
            t += 255
            ip += 1
            if t > max_out + 1024:
                raise ValueError("lzo: length runs away")
        return t + src[ip]

    def literals(k: int) -> None:
        nonlocal ip
        need(k)
        if len(out) + k > max_out:
            raise ValueError("lzo: output over the limit")
        out.extend(src[ip:ip + k])
        ip += k

    state = 0
    if n and src[0] > 17:
        k = src[0] - 17
        ip = 1
        literals(k)
        state = k if k < 4 else 4
    while True:
        need(1)
        t = src[ip]
        ip += 1
        if t < 16:
            if state == 0:
                if t == 0:
                    t = run(15)
                    ip += 1
                literals(t + 3)
                state = 4
                continue
            need(1)
            dist = (t >> 2) + (src[ip] << 2) + (1 if state != 4 else 0x801)
            ip += 1
            length, nxt = (2 if state != 4 else 3), t & 3
        elif t >= 64:
            need(1)
            dist = ((t >> 2) & 7) + (src[ip] << 3) + 1
            ip += 1
            length, nxt = (t >> 5) + 1, t & 3
        elif t >= 32:
            length = t & 31
            if length == 0:
                length = run(31)
                ip += 1
            length += 2
            need(2)
            w = src[ip] | (src[ip + 1] << 8)
            ip += 2
            dist, nxt = (w >> 2) + 1, w & 3
        else:
            length = t & 7
            if length == 0:
                length = run(7)
                ip += 1
            length += 2
            need(2)
            w = src[ip] | (src[ip + 1] << 8)
            ip += 2
            dist = ((t & 8) << 11) + (w >> 2)
            if dist == 0:
                if length != 3:
                    raise ValueError("lzo: bad end marker")
                return bytes(out)
            dist += 0x4000
            nxt = w & 3
        try:
            copy_match(out, dist, length, max_out)
        except CodecError as e:
            raise ValueError(f"lzo: {e}") from None
        state = nxt
        if nxt:
            literals(nxt)


# --------------------------------------------------------------------------------------------------- uzip
UZIP_MAGICS = {b"#!/bin/sh\n#V2.0 ": "zlib", b"#!/bin/sh\n#L3.0\n": "xz", b"#!/bin/sh\n#Z4.0 ": "zstd"}
UZIP_HDR = 136
UZIP_MAX_BLOCK = 1 << 24


def _uzip_header(f, offset: int, end: int):
    h = read_at(f, offset, UZIP_HDR)
    method = UZIP_MAGICS.get(h[:16])
    if method is None or len(h) < UZIP_HDR:
        return None
    bs, count = struct.unpack_from(">II", h, 128)
    if not bs or bs % 512 or bs > UZIP_MAX_BLOCK or not 0 < count <= MAX_BLOCKS:
        return None
    toc_end = UZIP_HDR + 8 * (count + 1)
    if offset + toc_end > end:
        return None
    raw = read_at(f, offset + UZIP_HDR, 8 * (count + 1))
    toc = struct.unpack(f">{count + 1}Q", raw)
    if toc[0] < toc_end or any(a > b for a, b in zip(toc, toc[1:])) or offset + toc[-1] > end:
        return None
    return method, bs, count, toc


def _uzip_block(method: str, data: bytes, bs: int) -> bytes:
    if method == "zlib":
        d = zlib.decompressobj()
        out = d.decompress(data, bs + 1)
        if not d.eof and not out:
            raise ValueError("zlib block incomplete")
        if not d.eof:
            out += d.flush()
        if not d.eof:
            raise ValueError("zlib block incomplete")
    elif method == "xz":
        d = lzma.LZMADecompressor()
        out = d.decompress(data, bs + 1)
        if not d.eof:
            raise ValueError("xz block incomplete")
    else:
        import zstandard
        out = zstandard.ZstdDecompressor().decompress(data, max_output_size=bs + 1)
    if len(out) > bs:
        raise ValueError("block decodes past the block size")
    return out


class Uzip(Handler):
    name = "uzip"
    fmt = "uzip"
    uses_source_name = True
    magics = [(0, m) for m in UZIP_MAGICS]
    priority = 60

    def probe(self, f, offset, size):
        got = _uzip_header(f, offset, size)
        if got is None:
            return None
        method, bs, count, toc = got
        first = next((i for i in range(count) if toc[i + 1] > toc[i]), None)
        if first is None:
            return None
        try:  # the first stored block must decode
            _uzip_block(method, read_at(f, offset + toc[first], toc[first + 1] - toc[first]), bs)
        except Exception:  # noqa: BLE001 - any decoder error: not this format
            return None
        return self.match(offset, toc[-1], method=method, blocks=count, block_size=bs)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            got = _uzip_header(f, offset, offset + (length or 0))
            if got is None:
                raise NotThisFormat("bad uzip header")
            method, bs, count, toc = got
            last = max((i for i in range(count) if toc[i + 1] > toc[i]), default=-1)
            if last < 0:
                raise NotThisFormat("uzip image with no stored block")
            tmp = ctx.tempdir() / "image.bin"
            if (last + 1) * bs > ctx.budget_bytes:
                raise NotThisFormat("uzip output over the extraction budget")
            damaged = 0
            with open(tmp, "wb") as out:
                for i in range(last + 1):
                    ctx.check()
                    a, b = toc[i], toc[i + 1]
                    if a == b:
                        out.write(bytes(bs))
                        continue
                    try:
                        piece = _uzip_block(method, read_at(f, offset + a, b - a), bs)
                    except Exception as e:  # noqa: BLE001
                        ctx.warn(f"uzip block {i} does not decode ({type(e).__name__}); zeros written")
                        damaged += 1
                        out.write(bytes(bs))
                        continue
                    out.write(piece if len(piece) == bs or i == last else piece + bytes(bs - len(piece)))
        if damaged == last + 1:
            raise NotThisFormat("no uzip block decodes")
        ctx.meta["uzip"] = {"method": method, "block_size": bs, "blocks": count, "trailing_hole_blocks": count - last - 1,
                            "damaged_blocks": damaged}
        ctx.consumed = toc[-1]
        ctx.add_file(_out_name(m, (".uzip", ".ulzma", ".uzst"), ".img"), tmp)


# --------------------------------------------------------------------------------------------------- LZFSE
LZ_END, LZ_RAW, LZ_LZVN, LZ_V1, LZ_V2 = b"bvx$", b"bvx-", b"bvxn", b"bvx1", b"bvx2"
LZFSE_MAX_IN = 64 << 20


def _lzfse_blocks(f, offset: int, end: int):
    """(stream length, decoded length, [(start, size, tag)]) from the block headers, or None."""
    pos, raw_total, chain = offset, 0, []
    while True:
        h = read_at(f, pos, 12)
        tag = h[:4]
        if tag == LZ_END:
            return pos + 4 - offset, raw_total, chain
        if len(h) < 8 or len(chain) > 1 << 16:
            return None
        n_raw = struct.unpack_from("<I", h, 4)[0]
        if tag == LZ_RAW:
            size = 8 + n_raw
        elif tag == LZ_LZVN:
            if len(h) < 12:
                return None
            size = 12 + struct.unpack_from("<I", h, 8)[0]
        elif tag == LZ_V1:
            hh = read_at(f, pos, 32)
            if len(hh) < 32:
                return None
            size = 772 + struct.unpack_from("<I", hh, 20)[0] + struct.unpack_from("<I", hh, 24)[0]
        elif tag == LZ_V2:
            hh = read_at(f, pos, 32)
            if len(hh) < 32:
                return None
            p0, p1, p2 = struct.unpack_from("<QQQ", hh, 8)
            size = (p2 & 0xFFFFFFFF) + ((p0 >> 20) & 0xFFFFF) + ((p1 >> 40) & 0xFFFFF)
        else:
            return None
        if size <= 0 or pos + size + 4 > end:
            return None
        raw_total += n_raw
        chain.append((pos - offset, size, tag))
        pos += size


class Lzfse(Handler):
    name = "lzfse-stream"
    fmt = "lzfse"
    uses_source_name = True
    magics = [(0, LZ_RAW), (0, LZ_LZVN), (0, LZ_V1), (0, LZ_V2)]
    priority = 40

    def probe(self, f, offset, size):
        got = _lzfse_blocks(f, offset, size)
        if got is None or got[0] > LZFSE_MAX_IN:
            return None
        return self.match(offset, got[0], decoded=got[1])

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            got = _lzfse_blocks(f, offset, offset + (length or 0))
            if got is None:
                raise NotThisFormat("bad LZFSE block chain")
            n, total, chain = got
            if total > min(ctx.budget_bytes, max(64 << 20, RATIO * n)):
                raise NotThisFormat("LZFSE output over the limit")
            data = read_at(f, offset, n)
        # a bvx1 block header is 772 bytes (its structure is padded to 4 bytes); the shared decoder (handlers/_lzfse.py,
        # outside this lane) reads the payload at 770: the two pad bytes are taken out of the copy it is given
        data = b"".join(data[s:s + 770] + data[s + 772:s + sz] if tag == LZ_V1 else data[s:s + sz]
                        for s, sz, tag in chain) + LZ_END
        try:
            out = lzfse_decompress(data, total) if total else b""
        except Exception as e:  # noqa: BLE001 - AppleCompError and struct errors
            raise NotThisFormat(f"LZFSE stream does not decode: {e}") from None
        if len(out) != total:
            raise NotThisFormat(f"LZFSE decoded {len(out)} bytes, the blocks state {total}")
        ctx.consumed = n
        ctx.add_file(_out_name(m, (".lzfse",), ".bin"), io.BytesIO(out), length=len(out))


# ----------------------------------------------------------------------------------------------- QNX deflate
QNX_SIG = b"iwlyfmbp"
QNX_BLOCKS = (4096, 8192, 16384, 32768)


def _qnx_chain(f, offset: int, end: int):
    h = read_at(f, offset, 16)
    if len(h) < 16 or h[:8] != QNX_SIG:
        return None
    usize, blk, cmp_, flags = struct.unpack_from("<iHBB", h, 8)
    if usize <= 0 or blk not in QNX_BLOCKS or cmp_ not in (0, 1):
        return None
    pos, blocks, total = offset + 16, [], 0
    while True:
        hh = read_at(f, pos, 8)
        if len(hh) < 8:
            return None
        prev, nxt, pu, us = struct.unpack("<4H", hh)
        if nxt == 0:
            pos += 8
            break
        if nxt < 8 or pos + nxt + 8 > end or len(blocks) > MAX_BLOCKS or us > blk:
            return None
        blocks.append((pos + 8, nxt - 8, us))
        total += us
        pos += nxt
    if total != usize:
        return None
    return cmp_, blocks, usize, pos - offset


class QnxDeflate(Handler):
    name = "qnx-deflate"
    fmt = "qnx-deflate"
    uses_source_name = True
    magics = [(0, QNX_SIG)]
    priority = 50

    def probe(self, f, offset, size):
        got = _qnx_chain(f, offset, size)
        return None if got is None else self.match(offset, got[3], method="lzo" if got[0] == 0 else "ucl",
                                                    decoded=got[2])

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            got = _qnx_chain(f, offset, offset + (length or 0))
            if got is None:
                raise NotThisFormat("bad QNX deflate chain")
            cmp_, blocks, usize, used = got
            if usize > ctx.budget_bytes:
                raise NotThisFormat("QNX deflate output over the extraction budget")
            out = bytearray()
            for pos, ln, us in blocks:
                ctx.check()
                data = read_at(f, pos, ln)
                try:
                    if ln == us:
                        piece = data  # stored: the block did not shrink
                    elif cmp_ == 0:
                        piece = lzo1x_decompress(data, us)
                    else:
                        piece = nrv2b_decompress(data, us)
                except (ValueError, UclError) as e:
                    raise NotThisFormat(f"QNX deflate block does not decode: {e}") from None
                if len(piece) != us:
                    raise NotThisFormat(f"QNX deflate block decoded {len(piece)} bytes, the header states {us}")
                out += piece
        ctx.consumed = used
        ctx.meta["qnx_deflate"] = {"method": "lzo" if cmp_ == 0 else "ucl", "blocks": len(blocks)}
        ctx.add_file(_out_name(m, (".deflated",), ".bin"), io.BytesIO(bytes(out)), length=len(out))


# --------------------------------------------------------------------------------------------------- PAR2
PAR_MAGIC = b"PAR2\x00PKT"
T_FILE = b"PAR 2.0\x00FileDesc"
T_MAIN = b"PAR 2.0\x00Main\x00\x00\x00\x00"
T_CREATOR = b"PAR 2.0\x00Creator\x00"
T_RECOVERY = b"PAR 2.0\x00RecvSlic"
PROBE_MD5 = 1 << 20
MAX_PACKETS = 1 << 20


def _par_packet(f, pos: int, end: int, check_md5: bool):
    h = read_at(f, pos, 64)
    if len(h) < 64 or h[:8] != PAR_MAGIC:
        return None
    ln = struct.unpack_from("<Q", h, 8)[0]
    if ln < 64 or ln % 4 or pos + ln > end:
        return None
    if check_md5:
        md5 = hashlib.md5(usedforsecurity=False)
        f.seek(pos + 32)
        left = ln - 32
        while left > 0:
            piece = f.read(min(1 << 20, left))
            if not piece:
                return None
            md5.update(piece)
            left -= len(piece)
        if md5.digest() != h[16:32]:
            return None
    return ln, h[32:48], h[48:64]


class Par2(Handler):
    name = "par2"
    fmt = "par2"
    magics = [(0, PAR_MAGIC)]
    priority = 40

    def probe(self, f, offset, size):
        got = _par_packet(f, offset, size, True) if size - offset <= PROBE_MD5 else _par_packet(f, offset, size, False)
        if got is None:
            return None
        pos, n = offset, 0
        while n < MAX_PACKETS:
            pk = _par_packet(f, pos, size, False)
            if pk is None:
                break
            pos += pk[0]
            n += 1
        return self.match(offset, pos - offset, set_id=got[1].hex(), packets=n)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        end = offset + (length or 0)
        files, creator, block_size, recovery, bad, pos = [], "", None, 0, 0, offset
        with open(src, "rb") as f:
            for _ in range(MAX_PACKETS):
                ctx.check()
                pk = _par_packet(f, pos, end, True)
                if pk is None:
                    if pos < end:
                        bad += 1
                    break
                ln, set_id, typ = pk
                body = read_at(f, pos + 64, min(ln - 64, 1 << 20))
                if typ == T_FILE and len(body) >= 56:
                    fid, md5, md5_16k, size = body[:16], body[16:32], body[32:48], struct.unpack_from("<Q", body, 48)[0]
                    name = body[56:].rstrip(b"\x00").decode("utf-8", "replace")
                    files.append((name, size, md5.hex()))
                elif typ == T_MAIN and len(body) >= 12:
                    block_size = struct.unpack_from("<Q", body)[0]
                elif typ == T_CREATOR:
                    creator = body.rstrip(b"\x00").decode("utf-8", "replace")
                elif typ == T_RECOVERY:
                    recovery += 1
                pos += ln
        if not files and not recovery:
            raise NotThisFormat("PAR2 file without a file description or recovery packet")
        text = "".join(f"{md5}  {size:>12}  {name}\n" for name, size, md5 in sorted(files)).encode()
        ctx.add_file("files.txt", text)
        ctx.meta["par2"] = {"files": len(files), "block_size": block_size, "recovery_slices": recovery,
                            "creator": creator, "content": "checksums and recovery data only; the protected files are not in it"}
        if bad:
            ctx.warn("a PAR2 packet failed its MD5; the rest of the file was not read")
        ctx.consumed = pos - offset


HANDLERS = [Uzip, Lzfse, QnxDeflate, Par2]
