"""A small Quantum encoder and CAB writer for tests (the decoder under test is ``firmbom.extract.codecs.quantum``).

The encoder follows the model and arithmetic-coder rules of the decoder; its output is judged by an independent decoder
(cabextract / libmspack) in the fixture recipe, not by the code in this file."""

from __future__ import annotations

import struct

from firmbom.extract.codecs import quantum as q


def _slot(offset: int) -> tuple[int, int, int]:
    """(position slot, extra bits, extra value) of a match offset (1-based)."""
    v = offset - 1
    s = max(i for i in range(42) if q.POSITION_BASE[i] <= v)
    return s, q.EXTRA_BITS[s], v - q.POSITION_BASE[s]


class _Out:
    def __init__(self) -> None:
        self.bits: list[int] = []

    def put(self, v: int, n: int) -> None:
        for k in range(n - 1, -1, -1):
            self.bits.append((v >> k) & 1)


def encode_frame(data: bytes, start: int, window_bits: int, models, history: bytes) -> bytes:
    """Encode ``data`` (one frame) given ``history`` (all bytes before it, within the window)."""
    m, m4, m5, m6, m6len, m7 = models
    L, H, pending = 0, 0xFFFF, 0
    out = _Out()
    window = 1 << window_bits
    buf = bytearray(history)
    full = bytes(history) + data
    base = len(history)
    nshift = 0

    def emit(bit: int) -> None:
        nonlocal pending
        out.bits.append(bit)
        out.bits.extend([bit ^ 1] * pending)
        pending = 0

    raws: list[tuple[int, int, int]] = []  # (arithmetic bits the decoder has read by then, value, width)

    def raw(v: int, n: int) -> None:
        if n:
            raws.append((16 + nshift, v, n))

    def sym(model, s: int) -> None:
        nonlocal L, H, pending, nshift
        k = model.sym.index(s, 0, model.n)
        cum = model.cum
        rng = (H - L) + 1
        tot = cum[0]
        H, L = (L + (cum[k] * rng) // tot - 1) & 0xFFFF, (L + (cum[k + 1] * rng) // tot) & 0xFFFF
        for j in range(k + 1):
            cum[j] += 8
        if cum[0] > 3800:
            model.update()
        while True:
            if (L & 0x8000) != (H & 0x8000):
                if (L & 0x4000) and not (H & 0x4000):
                    pending += 1
                    L &= 0x3FFF
                    H |= 0x4000
                    L = (L << 1) & 0xFFFF
                    H = ((H << 1) | 1) & 0xFFFF
                    nshift += 1
                    continue
                break
            emit(L >> 15)
            L = (L << 1) & 0xFFFF
            H = ((H << 1) | 1) & 0xFFFF
            nshift += 1

    i = 0
    n = len(data)
    while i < n:
        best = (0, 0)
        for off in (1, 2, 3, 4, 7, 8, 16, 32, 100, 255, 256, 1000, 4000, 20000):
            if off > base + i or off > window:
                continue
            ln = 0
            while i + ln < n and ln < 40 and full[base + i - off + ln] == data[i + ln]:
                ln += 1
            if ln > best[0]:
                best = (ln, off)
        ln, off = best
        if ln >= 3:
            s, eb, ev = _slot(off)
            if ln == 3 and s < m4.n:
                sym(m7, 4)
                sym(m4, s)
                raw(ev, eb)
            elif ln == 4 and s < m5.n:
                sym(m7, 5)
                sym(m5, s)
                raw(ev, eb)
            elif ln >= 5 and s < m6.n:
                ln = min(ln, 258)
                ls = max(k for k in range(27) if q.LENGTH_BASE[k] + 5 <= ln)
                ln = min(ln, q.LENGTH_BASE[ls] + (1 << q.LENGTH_EXTRA[ls]) - 1 + 5)
                sym(m7, 6)
                sym(m6len, ls)
                raw(ln - 5 - q.LENGTH_BASE[ls], q.LENGTH_EXTRA[ls])
                sym(m6, s)
                raw(ev, eb)
            else:
                ln = 0
        if ln < 3:
            b = data[i]
            sym(m7, b >> 6)
            sym(m[b >> 6], b)
            ln = 1
        i += ln
    # flush (Witten-Neal-Cleary). The decoder reads 16 code bits ahead, so its raw reads (extra bits) come 16 + shifts
    # bits into the stream: merge the raw groups with the arithmetic bits in the order the decoder reads them
    pending += 1
    emit(0 if L < 0x4000 else 1)
    ab = out.bits + [0] * max(0, 16 + nshift - len(out.bits))
    stream: list[int] = []
    k = 0
    for r in range(16 + nshift):
        while k < len(raws) and raws[k][0] == r:
            stream.extend((raws[k][1] >> j) & 1 for j in range(raws[k][2] - 1, -1, -1))
            k += 1
        stream.append(ab[r])
    while k < len(raws):
        stream.extend((raws[k][1] >> j) & 1 for j in range(raws[k][2] - 1, -1, -1))
        k += 1
    stream.extend(ab[16 + nshift:])
    consumed = 16 + nshift + sum(n for _, _, n in raws)
    need = max((len(stream) + 7) // 8, 2 * ((consumed + 15) // 16))
    stream.extend([0] * (need * 8 - len(stream)))
    return bytes(int("".join(map(str, stream[k:k + 8])), 2) for k in range(0, len(stream), 8))

def _raw(out: _Out, v: int, n: int) -> None:
    out.put(v, n)


def encode(data: bytes, window_bits: int) -> list[tuple[bytes, int]]:
    """CFDATA payloads of a folder: (compressed frame, uncompressed size)."""
    i2 = window_bits * 2
    # the models persist across frames; only the arithmetic coder restarts
    models = ([q.Model(0, 64), q.Model(64, 64), q.Model(128, 64), q.Model(192, 64)], q.Model(0, min(i2, 24)),
              q.Model(0, min(i2, 36)), q.Model(0, i2), q.Model(0, 27), q.Model(0, 7))
    blocks = []
    window = 1 << window_bits
    for start in range(0, len(data), q.FRAME):
        frame = data[start:start + q.FRAME]
        hist = data[max(0, start - window):start]
        blocks.append((encode_frame(frame, start, window_bits, models, hist), len(frame)))
    return blocks


def make_cab(files: list[tuple[str, bytes]], window_bits: int) -> bytes:
    """A one-folder cabinet whose folder is Quantum compressed (CFDATA checksums left zero)."""
    blob = b"".join(d for _, d in files)
    blocks = encode(blob, window_bits)
    names = b"".join(struct.pack("<IIHHHH", len(d), sum(len(x) for _, x in files[:k]), 0, 0x21B3, 0x6000, 0x20)
                     + n.encode() + b"\x00" for k, (n, d) in enumerate(files))
    cfdata = b"".join(struct.pack("<IHH", 0, len(b), u) + b for b, u in blocks)
    coff_files = 36 + 8
    coff_data = coff_files + len(names)
    total = coff_data + len(cfdata)
    head = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, total, 0, coff_files, 0, 3, 1, 1, len(files), 0, 1234, 0)
    folder = struct.pack("<IHH", coff_data, len(blocks), 2 | (window_bits << 8))
    return head + folder + names + cfdata
