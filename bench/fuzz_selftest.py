"""Self-test handler for bench/fuzz.py: one planted IndexError and one planted hang. Never registered with firmbom.

Format: b"TOY" magic, then five header bytes. ``data[5] >= 0xF0`` hangs; ``data[4] >= 4`` raises IndexError
from ``table[data[4]]``. Both are reachable by single-byte mutations from the seed.
"""

from __future__ import annotations

from pathlib import Path

from firmbom.extract.base import Handler


class ToyIndexError(Handler):
    name = "toy-selftest"
    magics = [(0, b"TOY")]
    carvable = False
    fuzz_seeds = (b"TOY\x00\x00\x00hello",)  # read by bench/fuzz.py: no corpus file has this format

    def probe(self, f, offset, size):
        f.seek(offset)
        head = f.read(6)
        if len(head) < 6 or head[:3] != b"TOY":
            return None
        return self.match(offset, size)

    def extract(self, src, offset, length, ctx, match):
        data = Path(src).read_bytes()
        if data[5] >= 0xF0:
            while True:  # the planted hang
                pass
        table = b"abcd"
        if table[data[4]] == 0x41:  # the planted IndexError: data[4] >= 4
            ctx.add_file("a.txt", data[6:])
        else:
            ctx.add_file("b.txt", data[6:])


HANDLERS = [ToyIndexError]
