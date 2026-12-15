"""QuickLZ block decoder, levels 1, 2 and 3 (QuickLZ 1.5.x by Lasse Mikkel Reinhold, http://www.quicklz.com/;
the layout below follows ``qlz_decompress_core`` in the 1.5 reference source).

Block header: byte 0 holds bit 0 compressed, bit 1 long header (9 bytes: u32 compressed size, u32 decompressed size;
else 3 bytes of u8 sizes), bits 2-3 the level, bit 6 always set, bits 4-5 the streaming-buffer size. The body is a
sequence of 32-bit control words (least significant bit first, a set bit is a match) interleaved with the items.
Levels 1 and 2 encode a match as an index into a hash table that the decoder rebuilds from its own output, so the
decoder here keeps those tables exactly as the reference does. A block made with a streaming buffer may refer to
bytes of earlier blocks; ``history`` supplies them (a block alone cannot be decoded without them).
"""

from __future__ import annotations

from . import CodecError, OutputLimit

UNCONDITIONAL_MATCHLEN = 6
UNCOMPRESSED_END = 4
CWORD_LEN = 4
LEVEL_PARAMS = {1: (1, 4096), 2: (4, 2048), 3: (16, 4096)}


def header(data: bytes) -> tuple[int, int, int, int, bool]:
    """(header size, compressed size, decompressed size, level, compressed flag) of a block."""
    if len(data) < 3:
        raise CodecError("quicklz: block too short")
    flags = data[0]
    if not flags & 0x40:
        raise CodecError("quicklz: header marker bit clear")
    level = (flags >> 2) & 3
    if level not in LEVEL_PARAMS:
        raise CodecError(f"quicklz: level {level}")
    if flags & 2:
        if len(data) < 9:
            raise CodecError("quicklz: block too short")
        csize = int.from_bytes(data[1:5], "little")
        dsize = int.from_bytes(data[5:9], "little")
        hdr = 9
    else:
        csize, dsize, hdr = data[1], data[2], 3
    if csize < hdr or dsize == 0:
        raise CodecError("quicklz: impossible sizes in header")
    return hdr, csize, dsize, level, bool(flags & 1)


def decompress(data: bytes, max_out: int, history: bytes = b"") -> bytes:
    hdr, csize, dsize, level, compressed = header(data)
    if dsize > max_out:
        raise OutputLimit(f"quicklz: block declares {dsize} bytes, over {max_out}")
    if csize > len(data):
        raise CodecError("quicklz: block is cut short")
    if not compressed:
        if hdr + dsize > len(data):
            raise CodecError("quicklz: stored block is cut short")
        return bytes(data[hdr:hdr + dsize])
    src = bytes(data[:csize]) + bytes(8)  # the reference reads four bytes at a time past the last item
    last_src = csize - 1
    buf = bytearray(history)
    base = len(buf)
    size = dsize
    last_dst = base + size - 1
    last_matchstart = last_dst - UNCONDITIONAL_MATCHLEN - UNCOMPRESSED_END
    pointers, nhash = LEVEL_PARAMS[level]
    table: list[list[int]] = [[] for _ in range(nhash)] if level != 3 else []
    counters = [0] * nhash if level == 2 else []
    ip = hdr
    cword = 1
    last_hashed = base - 1

    def hash_at(pos: int) -> int:
        v = buf[pos] | (buf[pos + 1] << 8) | (buf[pos + 2] << 16)
        if level == 2:
            return ((v >> 9) ^ (v >> 13) ^ v) & (nhash - 1)
        return ((v >> 12) ^ v) & (nhash - 1)

    def update_upto(upto: int) -> None:
        nonlocal last_hashed
        while last_hashed < upto:
            last_hashed += 1
            if last_hashed + 2 >= len(buf):
                continue
            h = hash_at(last_hashed)
            if level == 1:
                table[h] = [last_hashed]
            else:
                c = counters[h]
                slots = table[h]
                while len(slots) < pointers:
                    slots.append(-1)
                slots[c & (pointers - 1)] = last_hashed
                counters[h] = (c + 1) & 0xFF

    while True:
        if cword == 1:
            if ip + CWORD_LEN - 1 > last_src:
                raise CodecError("quicklz: control word past the end of the block")
            cword = int.from_bytes(src[ip:ip + 4], "little")
            ip += CWORD_LEN
        if ip + 3 > last_src:
            raise CodecError("quicklz: data runs out before the output is complete")
        fetch = int.from_bytes(src[ip:ip + 4], "little")
        if cword & 1:
            cword >>= 1
            if level == 1:
                h = (fetch >> 4) & 0xFFF
                if (fetch & 0xF) != 0:
                    mlen = (fetch & 0xF) + 2
                    ip += 2
                else:
                    mlen = src[ip + 2]
                    ip += 3
                slot = table[h]
                if not slot:
                    raise CodecError("quicklz: match through an empty hash entry")
                off2 = slot[0]
            elif level == 2:
                h = (fetch >> 5) & 0x7FF
                c = fetch & 3
                if (fetch & 28) != 0:
                    mlen = ((fetch >> 2) & 7) + 2
                    ip += 2
                else:
                    mlen = src[ip + 2]
                    ip += 3
                slots = table[h]
                off2 = slots[c] if c < len(slots) else -1
                if off2 < 0:
                    raise CodecError("quicklz: match through an empty hash entry")
            else:
                if (fetch & 3) == 0:
                    offset, mlen = (fetch & 0xFF) >> 2, 3
                    ip += 1
                elif (fetch & 2) == 0:
                    offset, mlen = (fetch & 0xFFFF) >> 2, 3
                    ip += 2
                elif (fetch & 1) == 0:
                    offset, mlen = (fetch & 0xFFFF) >> 6, ((fetch >> 2) & 15) + 3
                    ip += 2
                elif (fetch & 127) != 3:
                    offset, mlen = (fetch >> 7) & 0x1FFFF, ((fetch >> 2) & 0x1F) + 2
                    ip += 3
                else:
                    offset, mlen = fetch >> 15, ((fetch >> 7) & 255) + 3
                    ip += 4
                off2 = len(buf) - offset
            dst = len(buf)
            if off2 < 0 or off2 > dst - 3:
                raise CodecError("quicklz: match distance outside the decoded data")
            if mlen > last_dst - dst + 1:
                raise CodecError("quicklz: match runs past the end of the output")
            for k in range(mlen):  # overlapping copy
                buf.append(buf[off2 + k])
            if level != 3:
                update_upto(len(buf) - mlen)
                last_hashed = len(buf) - 1
        else:
            dst = len(buf)
            if dst < last_matchstart:
                n = (4, 0, 1, 0, 2, 0, 1, 0, 3, 0, 1, 0, 2, 0, 1, 0)[cword & 0xF]
                buf += src[ip:ip + n]
                cword >>= n
                ip += n
                if level != 3:
                    update_upto(len(buf) - 3)
            else:
                while len(buf) <= last_dst:
                    if cword == 1:
                        ip += CWORD_LEN
                        cword = 1 << 31
                    if ip > last_src:
                        raise CodecError("quicklz: data runs out before the output is complete")
                    buf.append(src[ip])
                    ip += 1
                    cword >>= 1
                break
        if len(buf) - base > size:
            raise CodecError("quicklz: output overruns its declared size")
    out = bytes(buf[base:])
    if len(out) != size:
        raise CodecError("quicklz: output differs from its declared size")
    return out
