"""A raw Cortex-M firmware image, named by its vector table (a "named leaf": it is never opened).

A bare ``.bin`` of an Arm Cortex-M microcontroller (the flash image of a CAN adapter, a sensor board, a bootloader
stage) has no magic and no container: it is the exception vector table followed by code. Arm v6-M / v7-M / v8-M
Architecture Reference Manuals, "The vector table": word 0 is the initial main stack pointer, word 1 the reset
vector, word 2 NMI, word 3 HardFault, words 4-6 the v7-M fault handlers, words 7-10 are reserved (zero), word 11
SVCall, 12-13 reserved or DebugMonitor/PendSV, 14 PendSV, 15 SysTick. Every handler word is a code address with bit 0
set (Thumb state).

The rule is strict, because there is nothing else to check (a random 64-byte head passes with probability below
1e-7):

* 256 bytes to 16 MiB;
* word 0 is word aligned and lies in 0x10000000-0x3FFFFFFF (SRAM);
* words 7-10 are zero;
* words 1, 2 and 3 (reset, NMI, HardFault) are non-zero, and at least one more of words 4-6 and 11-15 is non-zero
  (a Cortex-M0 sets only reset, NMI, HardFault and SysTick);
* every non-zero handler word has bit 0 set, and all of them lie within one 16 MiB window, whose span is below the
  file size.

The handler never extracts: ``Handler.named_leaf`` makes the engine record ``cortexm-image`` in the node meta (the format stays ``data``) and
``meta["named_leaf"]`` while it stays a leaf, so the detectors that scan raw ``data`` leaves still read it.
"""

from __future__ import annotations

import struct

from ..base import Handler, Match, NotThisFormat, read_at

MIN_SIZE = 256
MAX_SIZE = 16 << 20
SRAM = (0x10000000, 0x3FFFFFFF)
WINDOW = 16 << 20
HANDLER_WORDS = (1, 2, 3, 4, 5, 6, 11, 12, 13, 14, 15)
RESERVED_WORDS = (7, 8, 9, 10)
REQUIRED = (1, 2, 3)
OPTIONAL = (4, 5, 6, 11, 12, 13, 14, 15)


def vector_table(head: bytes, size: int) -> dict | None:
    """The facts of a vector table at the start of ``head`` (the first 64 bytes of a file of ``size`` bytes), or None."""
    if not MIN_SIZE <= size <= MAX_SIZE or len(head) < 64:
        return None
    w = struct.unpack_from("<16I", head, 0)
    if w[0] & 3 or not SRAM[0] <= w[0] <= SRAM[1]:
        return None
    if any(w[i] for i in RESERVED_WORDS) or not all(w[i] for i in REQUIRED):
        return None
    if not any(w[i] for i in OPTIONAL):
        return None
    handlers = [w[i] for i in HANDLER_WORDS if w[i]]
    if any(not v & 1 for v in handlers):
        return None
    lo, hi = min(handlers) & ~1, max(handlers) & ~1
    if hi - lo >= WINDOW or hi - lo >= size:
        return None
    return {"initial_sp": f"{w[0]:#010x}", "reset_vector": f"{w[1]:#010x}", "handlers": len(handlers),
            "handler_span": hi - lo, "load_window": f"{lo & ~0xFFFFFF:#010x}"}


class CortexMImage(Handler):
    name = "cortexm-image"
    fmt = "cortexm-image"
    magics: list = []
    named_leaf = True
    carvable = False
    isolate = False
    priority = 10

    def probe(self, f, offset, size):
        if offset != 0:
            return None
        info = vector_table(read_at(f, 0, 64), size)
        if info is None:
            return None
        return Match(self.name, 0, size, self.fmt, info)

    def extract(self, src, offset, length, ctx, match):
        raise NotThisFormat("a named leaf is never opened")


HANDLERS = [CortexMImage]
