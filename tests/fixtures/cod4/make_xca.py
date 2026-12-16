"""Builds the Microsoft-compression fixtures in WSL. ``python3 make_xca.py OUTDIR``.

Needs ``wimlib-imagex`` (Debian/Ubuntu ``wimlib``) and, for LZNT1, ``pip install lznt1`` (0.2). The independent decoders
used for checking (``dissect.util`` 3.24, ``libfwnt-python`` 20260602) are run by the caller, not here.

* ``xh64.bin``: the first two 65536-byte chunks of a WIM resource written by ``wimlib-imagex capture --compress=XPRESS
  --chunk-size=65536`` (Xpress-Huffman blocks), concatenated: one two-block stream; ``xh64.raw`` is the data it decodes
  to. ``xh1.bin`` / ``xh1.raw``: a one-block stream (a 20 KB file captured the same way).
* ``lznt1.bin`` / ``lznt1.raw``: ``lznt1.compress`` of the same text.
"""

from __future__ import annotations

import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def text(n: int, seed: int) -> bytes:
    import random

    r = random.Random(seed)
    words = [b"alpha", b"bravo", b"charlie", b"delta", b"echo", b"firmware", b"kernel", b"bootloader", b"table", b"0x7f"]
    out = bytearray()
    while len(out) < n:
        out += b" ".join(r.choice(words) for _ in range(9)) + b"\n"
        if r.random() < 0.15:
            out += bytes(r.getrandbits(8) for _ in range(30))
    return bytes(out[:n])


def xpress_compress(data: bytes) -> bytes:
    """A greedy LZ77 encoder for plain Xpress ([MS-XCA] 2.3), written for the tests: hash of 3 bytes, window 8192."""
    out = bytearray()
    heads: dict[bytes, int] = {}
    flag_at = -1
    nflags = 0
    flags = 0
    nib_at = -1

    def new_item(bit: int) -> None:
        nonlocal flag_at, nflags, flags
        if nflags == 0:
            flag_at = len(out)
            out.extend(b"\0\0\0\0")
        flags = (flags << 1) | bit
        nflags += 1
        if nflags == 32:
            out[flag_at:flag_at + 4] = flags.to_bytes(4, "little")
            nflags = flags = 0

    i = 0
    while i < len(data):
        key = data[i:i + 3]
        j = heads.get(key, -1)
        heads[key] = i
        n = 0
        if j >= 0 and i - j <= 8192:
            while i + n < len(data) and data[j + n] == data[i + n] and n < 1 << 16:
                n += 1
        if n < 3:
            new_item(0)
            out.append(data[i])
            i += 1
            continue
        new_item(1)
        base = n - 3
        out += (((i - j - 1) << 3) | min(base, 7)).to_bytes(2, "little")
        if base >= 7:
            rest = base - 7
            if nib_at >= 0:
                out[nib_at] |= min(rest, 15) << 4
                nib_at = -1
            else:
                nib_at = len(out)
                out.append(min(rest, 15))
            if rest >= 15:
                if rest - 15 < 255:
                    out.append(rest - 15)
                else:
                    out.append(255)
                    out += base.to_bytes(2, "little")
        i += n
    if nflags:
        flags = (flags << (32 - nflags)) | ((1 << (32 - nflags)) - 1)  # unused flags are set, as the specification pads them
        out[flag_at:flag_at + 4] = flags.to_bytes(4, "little")
    return bytes(out)


def wim_chunks(data: bytes, chunk: int) -> list[bytes]:
    """The compressed chunks of the only data resource of a WIM that wimlib wrote for ``data`` (one file)."""
    with tempfile.TemporaryDirectory() as td:
        src = Path(td, "src")
        src.mkdir()
        (src / "f.bin").write_bytes(data)
        wim = Path(td, "t.wim")
        subprocess.run(["wimlib-imagex", "capture", str(src), str(wim), "--compress=XPRESS", f"--chunk-size={chunk}",
                        "--no-acls"], check=True, capture_output=True)
        w = wim.read_bytes()
    off, size = struct.unpack_from("<QQ", w, 0x30 + 8)[0], struct.unpack_from("<Q", w, 0x30)[0] & 0x00FFFFFFFFFFFFFF
    for p in range(off, off + size, 50):
        csize = struct.unpack_from("<Q", w, p)[0] & 0x00FFFFFFFFFFFFFF
        flags = w[p + 7]
        roff, orig = struct.unpack_from("<QQ", w, p + 8)
        if flags & 0x02 or orig != len(data):
            continue
        n = -(-orig // chunk)
        table = struct.unpack_from(f"<{n - 1}I", w, roff) if n > 1 else ()
        base = roff + 4 * (n - 1)
        ends = list(table) + [csize - 4 * (n - 1)]
        starts = [0] + list(table)
        return [w[base + a:base + b] for a, b in zip(starts, ends)]
    raise SystemExit("data resource not found")


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    small = text(20000, 6)
    (out / "xh1.bin").write_bytes(wim_chunks(small, 65536)[0])
    (out / "xh1.raw").write_bytes(small)
    mixed = text(9000, 8) + b"A" * 3000 + text(6000, 9) + bytes(range(256)) * 20 + b"\0" * 70000 + text(2000, 10)
    (out / "xp.raw").write_bytes(mixed)
    (out / "xp.bin").write_bytes(xpress_compress(mixed))
    import lznt1

    big = text(30000, 5)
    (out / "lznt1.raw").write_bytes(big)
    (out / "lznt1.bin").write_bytes(lznt1.compress(big))