"""The blind-decode hook: formats with no magic, tried on a blob nothing else explained.

A handler opts in with ``blind = True`` (read with ``getattr``, like ``zero_probe`` and ``appended``) and may set:

- ``blind_size``: (smallest, largest) input in bytes (default 64 .. 256 MiB);
- ``blind_entropy``: least Shannon entropy, in bits per byte, of the first 64 KiB (default 0: any);
- ``blind_suffixes``: file name endings that also let the handler try a file inside an extracted file system (without
  a name hint only firmware-level blobs are tried: the input, an archive member, what a decompressor decoded).

The hook only chooses what to try and when; the handler's ``probe`` must accept on a checksum, an exact length or a
validated inner format (``Handler`` docs in ``extract/handlers/eng3_blind.py``). Cost is bounded: files with a magic
or a leaf format never reach it, a uniform head (zero or 0xFF fill) is skipped, each handler is one probe charged to
the file's probe budget, and the handlers are tried strongest first.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ...model import Node
from ..base import LimitExceeded, Match
from ..entropy import byte_entropy

SAMPLE = 64 << 10
DEFAULT_SIZE = (64, 256 << 20)


def handlers(engine: Any) -> list[Any]:
    got = getattr(engine, "_blind_handlers", None)
    if got is None:
        got = sorted((h for h in engine._handlers if getattr(h, "blind", False)), key=lambda h: (-h.priority, h.name))
        engine._blind_handlers = got
    return got


def find(engine: Any, node: Node, path: Path, firmware: bool) -> Match | None:
    """The first blind handler whose probe accepts the whole blob at offset 0, else None."""
    cands = handlers(engine)
    if not cands:
        return None
    size = node.size
    name = node.path.rsplit("/", 1)[-1].lower()
    with open(path, "rb") as f:
        sample = f.read(SAMPLE)
        if len(set(sample[:64])) <= 1:
            return None  # fill: no stream starts like that
        ent = byte_entropy(sample)
        for h in cands:
            lo, hi = getattr(h, "blind_size", DEFAULT_SIZE)
            if not lo <= size <= hi:
                continue
            if not (firmware or name.endswith(tuple(getattr(h, "blind_suffixes", ())))):
                continue
            if len(sample) >= 4096 and ent < getattr(h, "blind_entropy", 0.0):
                continue
            try:
                m = engine._probe(h, f, 0, size)
            except LimitExceeded:
                return None
            if m is not None and m.offset == 0:
                m.info["blind"] = True
                return m
    return None
