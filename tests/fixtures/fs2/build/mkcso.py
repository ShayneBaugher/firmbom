"""Write a CSO (deflate) or ZSO (LZ4) file from a raw image, following the CISO format description (own writer, since no
reference tool is available): ``mkcso.py cso|zso <in> <out> [block=2048] [align=0]``. Blocks that do not shrink are stored
as is (bit 31). The LZ4 side uses the plain-literal and greedy-match encoder below, which is enough to exercise the
decoder (literals, short and long matches, overlapping copies)."""
import struct
import sys
import zlib


def lz4_block(data: bytes) -> bytes:
    out = bytearray()
    i, n, anchor = 0, len(data), 0
    table: dict[bytes, int] = {}
    while i + 12 < n:
        key = data[i:i + 4]
        j = table.get(key, -1)
        table[key] = i
        if j >= 0 and i - j < 65536:
            ln = 4
            while i + ln < n - 5 and data[j + ln] == data[i + ln]:
                ln += 1
            lit = i - anchor
            tok = (min(lit, 15) << 4) | min(ln - 4, 15)
            out.append(tok)
            if lit >= 15:
                r = lit - 15
                while r >= 255:
                    out.append(255)
                    r -= 255
                out.append(r)
            out += data[anchor:i]
            out += struct.pack("<H", i - j)
            if ln - 4 >= 15:
                r = ln - 4 - 15
                while r >= 255:
                    out.append(255)
                    r -= 255
                out.append(r)
            i += ln
            anchor = i
        else:
            i += 1
    lit = n - anchor
    out.append(min(lit, 15) << 4)
    if lit >= 15:
        r = lit - 15
        while r >= 255:
            out.append(255)
            r -= 255
        out.append(r)
    out += data[anchor:]
    return bytes(out)


def main(kind, src, dst, block=2048, align=0):
    raw = open(src, "rb").read()
    n = -(-len(raw) // block)
    pos = 24 + 4 * (n + 1)
    index, body = [], bytearray()
    for i in range(n):
        blk = raw[i * block:(i + 1) * block].ljust(block, b"\0")
        c = lz4_block(blk) if kind == "zso" else zlib.compress(blk, 9)[2:-4]
        plain = len(c) >= block
        if plain:
            c = blk
        pad = (-(pos + len(body))) % (1 << align)
        body += bytes(pad)
        index.append(((pos + len(body)) >> align) | (0x80000000 if plain else 0))
        body += c
    pad = (-(pos + len(body))) % (1 << align)
    body += bytes(pad)
    index.append((pos + len(body)) >> align)
    hdr = (b"ZISO" if kind == "zso" else b"CISO") + struct.pack("<IQIBB2x", 24, len(raw), block, 1, align)
    open(dst, "wb").write(hdr + struct.pack(f"<{n + 1}I", *index) + body)


if __name__ == "__main__":
    a = sys.argv
    main(a[1], a[2], a[3], int(a[4]) if len(a) > 4 else 2048, int(a[5]) if len(a) > 5 else 0)
