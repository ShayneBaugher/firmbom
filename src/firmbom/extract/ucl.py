"""UCL NRV2B decompression (the ``ucl_nrv2b_decompress_8`` algorithm), pure Python.

QNX ``mkifs -c ucl`` images store the imagefs as length-prefixed blocks, each an independent NRV2B
stream of at most 64 KiB output. No pip package provides UCL, so this is a straightforward port;
it is bounded by ``max_out`` and never reads outside ``src`` (malformed input raises ``UclError``).
"""

from __future__ import annotations


class UclError(ValueError):
    pass


def nrv2b_decompress(src: bytes, max_out: int = 1 << 20) -> bytes:
    n = len(src)
    dst = bytearray()
    ilen = 0
    bb = 0
    last_m_off = 1

    # getbit: bb holds the remaining bits of the current byte shifted left, with a sentinel bit;
    # when only the sentinel is left (bb & 0x7f == 0) the next byte is fetched from the stream.
    while True:
        # literals
        while True:
            if bb & 0x7F:
                bb = (bb << 1) & 0x1FF
            else:
                if ilen >= n:
                    raise UclError("input overrun")
                bb = src[ilen] * 2 + 1
                ilen += 1
            if not (bb >> 8) & 1:
                break
            if ilen >= n:
                raise UclError("input overrun")
            dst.append(src[ilen])
            ilen += 1
            if len(dst) > max_out:
                raise UclError("output overrun")
        # match offset (gamma code)
        m_off = 1
        while True:
            if bb & 0x7F:
                bb = (bb << 1) & 0x1FF
            else:
                if ilen >= n:
                    raise UclError("input overrun")
                bb = src[ilen] * 2 + 1
                ilen += 1
            m_off = m_off * 2 + ((bb >> 8) & 1)
            if m_off > 0x1000002:
                raise UclError("lookbehind overrun")
            if bb & 0x7F:
                bb = (bb << 1) & 0x1FF
            else:
                if ilen >= n:
                    raise UclError("input overrun")
                bb = src[ilen] * 2 + 1
                ilen += 1
            if (bb >> 8) & 1:
                break
        if m_off == 2:
            m_off = last_m_off
        else:
            if ilen >= n:
                raise UclError("input overrun")
            m_off = ((m_off - 3) * 256 + src[ilen]) & 0xFFFFFFFF
            ilen += 1
            if m_off == 0xFFFFFFFF:
                break  # end marker
            m_off += 1
            last_m_off = m_off
        # match length
        bits = []
        for _ in range(2):
            if bb & 0x7F:
                bb = (bb << 1) & 0x1FF
            else:
                if ilen >= n:
                    raise UclError("input overrun")
                bb = src[ilen] * 2 + 1
                ilen += 1
            bits.append((bb >> 8) & 1)
        m_len = bits[0] * 2 + bits[1]
        if m_len == 0:
            m_len = 1
            while True:
                if bb & 0x7F:
                    bb = (bb << 1) & 0x1FF
                else:
                    if ilen >= n:
                        raise UclError("input overrun")
                    bb = src[ilen] * 2 + 1
                    ilen += 1
                m_len = m_len * 2 + ((bb >> 8) & 1)
                if m_len > max_out:
                    raise UclError("length overrun")
                if bb & 0x7F:
                    bb = (bb << 1) & 0x1FF
                else:
                    if ilen >= n:
                        raise UclError("input overrun")
                    bb = src[ilen] * 2 + 1
                    ilen += 1
                if (bb >> 8) & 1:
                    break
            m_len += 2
        m_len += 1 if m_off > 0xD00 else 0
        count = m_len + 1
        start = len(dst) - m_off
        if start < 0:
            raise UclError("lookbehind overrun")
        if len(dst) + count > max_out:
            raise UclError("output overrun")
        if m_off >= count:
            dst += dst[start:start + count]
        else:  # overlapping copy (run-length style)
            for i in range(count):
                dst.append(dst[start + i])
    return bytes(dst)
