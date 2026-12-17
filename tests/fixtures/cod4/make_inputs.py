"""Deterministic inputs the cod4 fixtures were built from. ``python make_inputs.py OUTDIR`` writes old.bin and new.bin."""

from __future__ import annotations

import random
import sys
from pathlib import Path


def old_new() -> tuple[bytes, bytes]:
    r = random.Random(41)
    words = [b"alpha", b"bravo", b"charlie", b"delta", b"echo", b"firmware", b"kernel", b"bootloader", b"table"]
    old = bytearray()
    while len(old) < 14000:
        old += b" ".join(r.choice(words) for _ in range(8)) + b"\n"
        if r.random() < 0.3:
            old += bytes(r.getrandbits(8) for _ in range(40))
    new = bytearray(old)
    new[500:520] = b"NEW-SECTION-REPLACED"
    new[3000:3000] = b"inserted block of fresh text that the old file does not have; " * 6
    del new[9000:9100]
    new += b"\ntrailer appended to the new file\n" * 3
    return bytes(old), bytes(new)


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    o, n = old_new()
    (out / "old.bin").write_bytes(o)
    (out / "new.bin").write_bytes(n)
