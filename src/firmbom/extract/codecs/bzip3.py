"""bzip3 blocks (``BZ3v1`` files), written from the format document
(https://github.com/kspalaiologos/bzip3/blob/master/doc/file_format.md) and checked against streams written by the
reference ``bzip3`` 1.4.0. The reference library (LGPL-3.0, Kamila Szewczyk) was read to learn the coder's constants; this
decoder is an independent pure-Python rewrite.

A block is ``u32 crc, s32 bwt_index`` and then either the raw bytes (index -1, at most 64 of them) or a model byte
(bit 1: LZP stage, bit 2: run-length stage), one ``u32`` size per stage and a binary arithmetic-coded body. Decoding undoes
the stages in reverse order: the context-mixing coder (three adaptive bit predictors mixed by fixed weights, refined by an
interpolating adaptive-probability map keyed by the bit context and a run flag), the inverse Burrows-Wheeler transform,
LZP, run-length. The block checksum is a CRC-32C (Castagnoli polynomial, initial value 1, no final xor) of the original bytes;
a block is only returned when it matches.
"""

from __future__ import annotations

import struct
from array import array

from . import CodecError, OutputLimit

LZP_DICT = 18
LZP_MIN_MATCH = 40
MATCH = 0xF2
MIN_BLOCK = 65 << 10
MAX_BLOCK = 511 << 20


def _crc_table() -> list[int]:
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
        t.append(c)
    return t


_CRC = _crc_table()


def crc(data: bytes, init: int = 1) -> int:
    """CRC-32C (reflected, no final xor) as bzip3 computes it (initial value 1)."""
    c = init
    tab = _CRC
    for b in data:
        c = tab[(c ^ b) & 255] ^ (c >> 8)
    return c


def bound(block_size: int) -> int:
    return block_size + block_size // 50 + 32


def _cm_decode(src: memoryview | bytes, size: int, progress=None) -> bytes:
    """Arithmetic-coded body -> ``size`` bytes."""
    n = len(src)
    c0 = [1 << 15] * 256
    c1 = [1 << 15] * 65536
    c2 = [0] * (512 * 17)
    for i in range(512):
        for k in range(17):
            c2[i * 17 + k] = (k << 12) - (k == 16)
    out = bytearray(size)
    pos = 0
    code = 0
    for _ in range(4):
        code = ((code << 8) + (src[pos] if pos < n else -1)) & 0xFFFFFFFF
        pos += 1
    high, low = 0xFFFFFFFF, 0
    cc1 = cc2 = run = 0
    for i in range(size):
        if progress is not None and not i & 0x3FFF:
            progress()
        run = run + 1 if cc1 == cc2 else 0
        f = 1 if run > 2 else 0
        ctx = 1
        base1 = cc1 << 8
        base2 = cc2 << 8
        while ctx < 256:
            p0 = c0[ctx]
            p1 = c1[base1 + ctx]
            p = ((p0 + p1) * 7 + 2 * c1[base2 + ctx]) >> 4
            j = p >> 12
            k = (2 * ctx + f) * 17 + j
            x1 = c2[k]
            x2 = c2[k + 1]
            ssep = x1 + (((x2 - x1) * (p & 4095)) >> 12)
            mid = low + (((high - low) * (ssep * 3 + p)) >> 18)
            if code <= mid:
                high = mid
                c0[ctx] = p0 + ((p0 ^ 65535) >> 2)
                c1[base1 + ctx] = p1 + ((p1 ^ 65535) >> 4)
                c2[k] = x1 + ((x1 ^ 65535) >> 6)
                c2[k + 1] = x2 + ((x2 ^ 65535) >> 6)
                ctx += ctx + 1
            else:
                low = mid + 1
                c0[ctx] = p0 - (p0 >> 2)
                c1[base1 + ctx] = p1 - (p1 >> 4)
                c2[k] = x1 - (x1 >> 6)
                c2[k + 1] = x2 - (x2 >> 6)
                ctx += ctx
            while (low ^ high) < (1 << 24):
                low = (low << 8) & 0xFFFFFFFF
                high = ((high << 8) + 255) & 0xFFFFFFFF
                code = ((code << 8) + (src[pos] if pos < n else -1)) & 0xFFFFFFFF
                pos += 1
        cc2 = cc1
        cc1 = ctx & 255
        out[i] = cc1
    return bytes(out)


def _unbwt(last: bytes, idx: int) -> bytes:
    """Inverse Burrows-Wheeler transform of ``last`` (the sentinel row removed) with the primary index ``idx``."""
    n = len(last)
    if idx > n:
        raise CodecError("bzip3 BWT index out of range")
    if n == 0:
        return b""
    counts = [last.count(bytes((c,))) for c in range(256)]
    start = [0] * 256
    tot = 1  # row 0 starts with the sentinel
    for c in range(256):
        start[c] = tot
        tot += counts[c]
    lf = array("i", bytes(4 * (n + 1)))
    seen = start[:]
    for r in range(n + 1):
        if r == idx:
            lf[r] = 0
            continue
        c = last[r if r < idx else r - 1]
        lf[r] = seen[c]
        seen[c] += 1
    out = bytearray(n)
    r = 0
    for k in range(n - 1, -1, -1):
        if r == idx:
            raise CodecError("bzip3 BWT chain ends early")
        out[k] = last[r if r < idx else r - 1]
        r = lf[r]
    if r != idx:
        raise CodecError("bzip3 BWT chain does not close")
    return bytes(out)


def _lzp_decode(data: bytes, max_out: int) -> bytes:
    n = len(data)
    if n < 4:
        raise CodecError("bzip3 LZP block shorter than 4 bytes")
    lut = [0] * (1 << LZP_DICT)
    out = bytearray(data[:4])
    i = 4
    ctx = out[-1] | out[-2] << 8 | out[-3] << 16 | out[-4] << 24
    mask = (1 << LZP_DICT) - 1
    while i < n and len(out) < max_out:
        idx = (ctx >> 15 ^ ctx ^ ctx >> 3) & mask
        val = lut[idx]
        lut[idx] = len(out)
        if data[i] == MATCH and val > 0:
            i += 1
            if i == n:
                raise CodecError("bzip3 LZP stream cut short")
            if data[i] != 255:
                length = LZP_MIN_MATCH
                while True:
                    if i == n:
                        raise CodecError("bzip3 LZP stream cut short")
                    length += data[i]
                    i += 1
                    if data[i - 1] != 254:
                        break
                length = min(length, max_out - len(out))
                for k in range(length):  # the source may overlap the bytes being written
                    out.append(out[val + k])
                ctx = out[-1] | out[-2] << 8 | out[-3] << 16 | out[-4] << 24
            else:
                i += 1
                out.append(MATCH)
                ctx = ((ctx << 8) | MATCH) & 0xFFFFFFFF
        else:
            b = data[i]
            i += 1
            out.append(b)
            ctx = ((ctx << 8) | b) & 0xFFFFFFFF
    return bytes(out)


def _rle_decode(data: bytes, out_len: int) -> bytes:
    if len(data) < 32:
        raise CodecError("bzip3 RLE block shorter than its table")
    flags = [(data[i >> 3] >> (i & 7)) & 1 for i in range(256)]
    out = bytearray()
    ip, n = 32, len(data)
    while len(out) < out_len and ip < n:
        c = data[ip]
        ip += 1
        if flags[c]:
            run = 0
            while ip < n:
                b = data[ip]
                ip += 1
                if b != 255:
                    run += b + 1
                    break
                run += 255
            out += bytes((c,)) * min(run, out_len - len(out))
        else:
            out.append(c)
    if len(out) != out_len:
        raise CodecError("bzip3 RLE output has the wrong size")
    return bytes(out)


def decode_block(block: bytes, orig_size: int, block_size: int, progress=None) -> bytes:
    """One block (as stored after its two size words) -> the original bytes; verified by the stored checksum."""
    if len(block) < 8 or orig_size < 0 or orig_size > block_size:
        raise CodecError("bzip3 block header")
    stored = struct.unpack_from("<I", block, 0)[0]
    idx = struct.unpack_from("<i", block, 4)[0]
    if idx == -1:
        raw = block[8:]
        if len(raw) > 64 or len(raw) != orig_size:
            raise CodecError("bzip3 stored block has the wrong size")
        data = raw
    else:
        if len(block) < 9:
            raise CodecError("bzip3 block cut short")
        model = block[8]
        if model & ~6:
            raise CodecError("bzip3 unknown model flags")
        p = 9
        lzp_size = rle_size = -1
        if model & 2:
            lzp_size = struct.unpack_from("<i", block, p)[0] if p + 4 <= len(block) else -1
            p += 4
        if model & 4:
            rle_size = struct.unpack_from("<i", block, p)[0] if p + 4 <= len(block) else -1
            p += 4
        lim = bound(block_size)
        if ((model & 2) and not 0 <= lzp_size <= lim) or ((model & 4) and not 0 <= rle_size <= lim) or p > len(block):
            raise CodecError("bzip3 stage sizes")
        before = lzp_size if model & 2 else rle_size if model & 4 else orig_size
        if before > bound(orig_size) or before > 2048 * (len(block) - p + 64):
            # the stages before the coder leave little of redundant data: a body this short cannot state this much
            raise CodecError("bzip3 size before the transform")
        data = _unbwt(_cm_decode(memoryview(block)[p:], before, progress), idx)
        if model & 2:
            data = _lzp_decode(data, rle_size if model & 4 else orig_size)
        if model & 4:
            data = _rle_decode(data, orig_size)
        if len(data) != orig_size:
            raise CodecError("bzip3 block decodes to the wrong size")
    if crc(data) != stored:
        raise CodecError("bzip3 block checksum differs")
    return data


def decompress(data: bytes, max_out: int, progress=None) -> bytes:
    """A whole ``BZ3v1`` stream (as ``bzip3`` writes it: block size, then blocks until the end)."""
    if len(data) < 9 or data[:5] != b"BZ3v1":
        raise CodecError("not a bzip3 stream")
    block = struct.unpack_from("<I", data, 5)[0]
    if not MIN_BLOCK <= block <= MAX_BLOCK:
        raise CodecError("bzip3 block size")
    out = bytearray()
    pos, n = 9, len(data)
    lim = bound(block)
    while pos < n:
        if pos + 8 > n:
            raise CodecError("bzip3 block header cut short")
        csize, osize = struct.unpack_from("<II", data, pos)
        pos += 8
        if csize > lim or osize > block or pos + csize > n:
            raise CodecError("bzip3 block sizes")
        if len(out) + osize > max_out:
            raise OutputLimit(f"bzip3 output passes {max_out} bytes")
        out += decode_block(data[pos:pos + csize], osize, block, progress)
        pos += csize
    return bytes(out)
