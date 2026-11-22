"""A small NRV2B (UCL) encoder for tests: greedy matching, literals and back-references, so the
decoder's match, repeat-offset and long-offset paths are exercised. Not used by firmbom itself."""

from __future__ import annotations


class _Bits:
    def __init__(self):
        self.out = bytearray()
        self.pos = -1  # index of the current bit-buffer byte in out
        self.n = 8

    def bit(self, b: int) -> None:
        if self.n == 8:
            self.pos = len(self.out)
            self.out.append(0)
            self.n = 0
        if b:
            self.out[self.pos] |= 0x80 >> self.n
        self.n += 1

    def gamma(self, v: int) -> None:
        assert v >= 2
        bits = bin(v)[3:]  # drop the leading 1
        for i, c in enumerate(bits):
            self.bit(int(c))
            self.bit(1 if i == len(bits) - 1 else 0)

    def byte(self, b: int) -> None:
        self.out.append(b)


def nrv2b_compress(data: bytes, window: int = 0x8000) -> bytes:
    w = _Bits()
    i = 0
    last_off = 0
    index: dict[bytes, list[int]] = {}
    n = len(data)
    while i < n:
        best_len, best_off = 0, 0
        if i + 3 <= n:
            for j in reversed(index.get(data[i:i + 3], [])[-32:]):
                off = i - j
                if off > window:
                    break
                ln = 0
                while i + ln < n and data[j + ln] == data[i + ln] and ln < 1000:
                    ln += 1
                if ln > best_len:
                    best_len, best_off = ln, off
        min_len = 3 if best_off > 0xD00 else 2
        if best_len >= min_len:
            w.bit(0)
            if best_off == last_off:
                w.gamma(2)
            else:
                w.gamma(((best_off - 1) >> 8) + 3)
                w.byte((best_off - 1) & 0xFF)
                last_off = best_off
            raw = best_len - 1 - (1 if best_off > 0xD00 else 0)
            if raw <= 3:
                w.bit(raw >> 1)
                w.bit(raw & 1)
            else:
                w.bit(0)
                w.bit(0)
                w.gamma(raw - 2)
            step = best_len
        else:
            w.bit(1)
            w.byte(data[i])
            step = 1
        for k in range(i, min(i + step, n - 2)):
            index.setdefault(data[k:k + 3], []).append(k)
        i += step
    w.bit(0)
    w.gamma(0x1000002)
    w.byte(0xFF)
    return bytes(w.out)
