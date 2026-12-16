"""Writes the zip fixtures of Shrink, Reduce and Implode (no tool writes them any more): small encoders written from the
APPNOTE 6.3.10 descriptions. The archives are then decoded by Info-ZIP ``unzip`` 6.00 (``unzip -t`` and ``unzip -p``, the
reference decoder) and by firmbom; both must give the original bytes.

    python3 make_zipold.py OUTDIR

Encoders are deliberately simple (greedy matching, simple trees); what matters is that every feature of the decoders is
used: Shrink code widths 9-13 and the partial clear, Reduce with follower sets of every size and all four factors, Implode with 2
and 3 trees and both window sizes."""

from __future__ import annotations

import random
import struct
import sys
import zlib
from pathlib import Path


class BitWriter:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, value: int, k: int) -> None:
        self.acc |= (value & ((1 << k) - 1)) << self.n
        self.n += k
        while self.n >= 8:
            self.out.append(self.acc & 255)
            self.acc >>= 8
            self.n -= 8

    def finish(self) -> bytes:
        if self.n:
            self.out.append(self.acc & 255)
        return bytes(self.out)


def sample(kind: str) -> bytes:
    r = random.Random(11)
    words = [bytes(r.choice(b"abcdefghijklmnopqrstuvwxyz") for _ in range(r.randint(2, 9))) for _ in range(400)]
    if kind == "text":
        return b" ".join(r.choice(words) for _ in range(40000))
    if kind == "mixed":
        return (b" ".join(r.choice(words) for _ in range(3000)) + bytes(r.getrandbits(8) for _ in range(5000))
                + b"\x90\x90\x90" + bytes(3000) + b"AB" * 4000 + bytes(r.getrandbits(8) for _ in range(300)))
    if kind == "small":
        return b"hello shrink, hello reduce, hello implode\n"
    raise KeyError(kind)


# ---------------------------------------------------------------------------------------------------- shrink
def shrink(data: bytes) -> bytes:
    bw = BitWriter()
    size = 9
    parent = [-1] * 8192
    used = [False] * 8192
    for i in range(256):
        used[i] = True
    table: dict[tuple[int, int], int] = {}
    free = 257

    def lowest_free() -> int:
        nonlocal free
        while free < 8192 and used[free]:
            free += 1
        return free

    def emit(code: int) -> None:
        nonlocal size
        while code >= 1 << size:
            bw.put(256, size)
            bw.put(1, size)
            size += 1
        bw.put(code, size)

    def partial_clear() -> None:
        nonlocal free
        has_child = [False] * 8192
        for c in range(257, 8192):
            if used[c] and parent[c] >= 256:
                has_child[parent[c]] = True
        for c in range(257, 8192):
            if used[c] and not has_child[c]:
                used[c] = False
                del table[(parent[c], suffix[c])]
        free = 257

    suffix = [0] * 8192
    w = data[0]
    for c in data[1:]:
        if (w, c) in table:
            w = table[(w, c)]
            continue
        emit(w)
        slot = lowest_free()
        if slot >= 8192:
            bw.put(256, size)
            bw.put(2, size)
            partial_clear()  # frees the prefix of the pending entry too, as Info-ZIP's decoder does
            slot = lowest_free()
        if slot < 8192:
            parent[slot], suffix[slot], used[slot] = w, c, True
            table[(w, c)] = slot
        w = c
    emit(w)
    return bw.finish()


# ---------------------------------------------------------------------------------------------------- reduce
def _bits_for(n: int) -> int:
    return (n - 1).bit_length() if n > 1 else 0


def reduce_(data: bytes, factor: int) -> bytes:
    lbits = {1: 7, 2: 6, 3: 5, 4: 4}[factor]
    lmask = (1 << lbits) - 1
    maxdist = (1 << (8 - lbits)) * 256  # (v >> lbits) has 8 - lbits bits
    # the stream after the repeat-marker transform
    seq: list[int] = []
    i = 0
    n = len(data)
    while i < n:
        best = (0, 0)
        for dist in (1, 2, 3, 4, 5, 6, 8, 16, 100, 300, 511, 1000, 4000):
            if dist > i or dist > maxdist:
                continue
            ln = 0
            while i + ln < n and ln < 3 + lmask + 255 and data[i + ln - dist] == data[i + ln]:
                ln += 1
            if ln > best[0]:
                best = (ln, dist)
        if best[0] >= 4:
            ln, dist = best
            dist -= 1
            code = ln - 3
            v = ((dist >> 8) << lbits) | min(code, lmask)
            seq += [0x90, v] + ([code - lmask] if code >= lmask else []) + [dist & 255]
            i += ln
        elif data[i] == 0x90:
            seq += [0x90, 0]
            i += 1
        else:
            seq.append(data[i])
            i += 1
    # follower sets: the (up to 32) most frequent followers of each byte
    counts: dict[int, dict[int, int]] = {}
    prev = 0
    for b in seq:
        counts.setdefault(prev, {}).setdefault(b, 0)
        counts[prev][b] += 1
        prev = b
    follow = {x: [b for b, _c in sorted(counts.get(x, {}).items(), key=lambda kv: (-kv[1], kv[0]))[:32]] for x in range(256)}
    bw = BitWriter()
    for x in range(255, -1, -1):
        fs = follow[x]
        bw.put(len(fs), 6)
        for b in fs:
            bw.put(b, 8)
    prev = 0
    for b in seq:
        fs = follow[prev]
        if not fs:
            bw.put(b, 8)
        elif b in fs:
            bw.put(0, 1)
            bw.put(fs.index(b), _bits_for(len(fs)))
        else:
            bw.put(1, 1)
            bw.put(b, 8)
        prev = b
    return bw.finish()


# ---------------------------------------------------------------------------------------------------- implode
def _lengths_for(freq: list[int], limit: int = 15) -> list[int]:
    """Code lengths 1..limit for every symbol (symbols never used still get a code): a simple length-limited Huffman."""
    import heapq

    n = len(freq)
    heap = [(f + 1, i, [i]) for i, f in enumerate(freq)]
    heapq.heapify(heap)
    depth = [0] * n
    uid = n
    while len(heap) > 1:
        a = heapq.heappop(heap)
        b = heapq.heappop(heap)
        for s in a[2] + b[2]:
            depth[s] += 1
        heapq.heappush(heap, (a[0] + b[0], uid, a[2] + b[2]))
        uid += 1
    while max(depth) > limit:  # flatten: not needed for the small inputs used here, kept as a safety net
        depth = [min(d, limit) for d in depth]
        break
    return [max(d, 1) for d in depth]


def _write_lengths(bw: BitWriter, lengths: list[int]) -> None:
    runs: list[int] = []
    i = 0
    while i < len(lengths):
        j = i
        while j + 1 < len(lengths) and lengths[j + 1] == lengths[i] and j - i < 15:
            j += 1
        runs.append(((j - i) << 4) | (lengths[i] - 1))
        i = j + 1
    bw.put(len(runs) - 1, 8)
    for b in runs:
        bw.put(b, 8)


def _codes(lengths: list[int]) -> list[tuple[int, int]]:
    """(reversed code, length) for each symbol, the APPNOTE 5.4 construction."""
    order = sorted(range(len(lengths)), key=lambda i: (lengths[i], i))
    code = incr = last = 0
    res: dict[int, tuple[int, int]] = {}
    for sym in reversed(order):
        code += incr
        if lengths[sym] != last:
            last = lengths[sym]
            incr = 1 << (16 - last)
        n = lengths[sym]
        res[sym] = (int(format(code >> (16 - n), f"0{n}b")[::-1], 2), n)
    assert code < 1 << 16
    return [res[i] for i in range(len(lengths))]


def implode(data: bytes, big_window: bool, literal_tree: bool) -> tuple[bytes, int]:
    low = 7 if big_window else 6
    window = 8192 if big_window else 4096
    minlen = 3 if literal_tree else 2
    items: list[tuple] = []
    i = 0
    n = len(data)
    index: dict[bytes, list[int]] = {}
    while i < n:
        best = (0, 0)
        key = data[i:i + 3]
        if len(key) == 3:
            for j in reversed(index.get(key, [])[-32:]):
                if i - j > window:
                    break
                ln = 0
                while i + ln < n and ln < 320 and data[j + ln] == data[i + ln]:
                    ln += 1
                if ln > best[0]:
                    best = (ln, i - j)
        if best[0] >= max(minlen, 3) + (1 if literal_tree else 0):
            items.append(("m", best[0], best[1]))
            step = best[0]
        else:
            items.append(("l", data[i]))
            step = 1
        for k in range(i, min(i + step, n - 2)):
            index.setdefault(data[k:k + 3], []).append(k)
        i += step
    lit_f, len_f, dist_f = [0] * 256, [0] * 64, [0] * 64
    for it in items:
        if it[0] == "l":
            lit_f[it[1]] += 1
        else:
            ln, dist = it[1] - minlen, it[2] - 1
            len_f[min(ln, 63)] += 1
            dist_f[dist >> low] += 1
    bw = BitWriter()
    lit_l = _lengths_for(lit_f)
    len_l = _lengths_for(len_f)
    dist_l = _lengths_for(dist_f)
    if literal_tree:
        _write_lengths(bw, lit_l)
    _write_lengths(bw, len_l)
    _write_lengths(bw, dist_l)
    lit_c, len_c, dist_c = _codes(lit_l), _codes(len_l), _codes(dist_l)
    for it in items:
        if it[0] == "l":
            bw.put(1, 1)
            if literal_tree:
                bw.put(*lit_c[it[1]])
            else:
                bw.put(it[1], 8)
        else:
            ln, dist = it[1] - minlen, it[2] - 1
            bw.put(0, 1)
            bw.put(dist & ((1 << low) - 1), low)
            bw.put(*dist_c[dist >> low])
            bw.put(*len_c[min(ln, 63)])
            if ln >= 63:
                bw.put(ln - 63, 8)
    return bw.finish(), (2 if big_window else 0) | (4 if literal_tree else 0)


# ---------------------------------------------------------------------------------------------------- zip writer
def zip_member(name: bytes, method: int, flags: int, comp: bytes, orig: bytes) -> tuple[bytes, bytes]:
    crc = zlib.crc32(orig)
    local = (b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, flags, method, 0, 0x21, crc, len(comp), len(orig), len(name), 0)
             + name + comp)
    return local, struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, flags, method, 0, 0x21, crc, len(comp), len(orig),
                              len(name), 0, 0, 0, 0, 0, 0) + name


def write_zip(path: Path, members: list[tuple[bytes, int, int, bytes, bytes]]) -> None:
    body = bytearray()
    cd = bytearray()
    for name, method, flags, comp, orig in members:
        local, central = zip_member(name, method, flags, comp, orig)
        central = central[:42] + struct.pack("<I", len(body)) + central[46:]
        body += local
        cd += central
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(members), len(members), len(cd), len(body), 0)
    path.write_bytes(bytes(body + cd) + end)


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    shrunk = []
    for kind in ("small", "mixed", "text"):
        d = sample(kind)
        shrunk.append((f"shrink_{kind}.bin".encode(), 1, 0, shrink(d), d))
    write_zip(out / "shrink.zip", shrunk)
    for f in (1, 2, 3, 4):
        d = sample("mixed")
        write_zip(out / f"reduce{f}.zip", [(f"reduce{f}_mixed.bin".encode(), f + 1, 0, reduce_(d, f), d),
                                             (b"reduce_small.bin", f + 1, 0, reduce_(sample("small"), f), sample("small"))])
    mem = []
    for big in (False, True):
        for lit in (False, True):
            d = sample("mixed")
            comp, fl = implode(d, big, lit)
            mem.append((f"implode_{'8k' if big else '4k'}_{'3' if lit else '2'}trees.bin".encode(), 6, fl, comp, d))
    write_zip(out / "implode.zip", mem)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
