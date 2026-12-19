"""Zstandard frames that need a dictionary, opened against a file beside the input (round 15).

Layout: RFC 8878 section 5 (frame header: Dictionary_ID field; section 5.1 dictionaries: a "formatted" dictionary starts
with the magic ``0xEC30A437`` and a 4-byte dictionary id, anything else is raw content that a frame written with
``zstd -D FILE --no-dictID`` carries no id for).

Two cases, both only for the lone input (the engine lists the plain files beside it):

* the frame names a dictionary id: the sibling formatted dictionary with that id is used; a frame that then decodes (the
  decoder checks the id and every block, and the content checksum when the frame has one) is opened;
* the frame names no id, has a content checksum and does not decode on its own (the round-1 probe cannot decode its first
  block): each sibling formatted dictionary, then each other sibling as a raw-content dictionary (nearest names first, a
  bounded number), is tried and the one whose output satisfies the frame's content checksum is the dictionary. When none
  does, the file is not claimed (it stays as it was: damaged or unreadable data).

A frame without a content checksum and without an id cannot be proved against any candidate, so it is not tried.
No handler of its own: ``cod_frames.Zstd`` calls :func:`resolve`.
"""

from __future__ import annotations

import io
import struct
from pathlib import Path
from typing import Callable

from ..base import Window
from .cod_stream import OUT_STEP

HANDLERS: list = []

DICT_MAGIC = 0xEC30A437
MAX_DICT = 64 << 20  # a dictionary file larger than this is not used
MAX_RAW_TRIES = 16  # sibling files tried as raw-content dictionaries per frame
MAX_FORMATTED = 64  # sibling files whose first bytes are looked at for the dictionary magic


def _head(p: Path) -> bytes:
    try:
        with open(p, "rb") as f:
            return f.read(8)
    except OSError:
        return b""


def _plain_file(p: Path) -> bool:
    try:
        return not p.is_symlink() and p.is_file() and 0 < p.stat().st_size <= MAX_DICT
    except OSError:
        return False


def candidates(src, names: list[str], dict_id: int, similarity: Callable) -> list[tuple[str, bytes, int]]:
    """(name, bytes, id) of the sibling files worth trying for a frame, best first: formatted dictionaries (the one with
    ``dict_id`` only when the frame names an id), then, for a frame without an id, other files as raw content."""
    base = Path(src).parent
    own = Path(src).name
    ordered = similarity([n for n in names if n != own], own)
    formatted: list[tuple[str, bytes, int]] = []
    raw: list[str] = []
    for n in ordered[:MAX_FORMATTED * 4]:
        p = base / n
        if not _plain_file(p):
            continue
        h = _head(p)
        if len(h) == 8 and struct.unpack_from("<I", h)[0] == DICT_MAGIC:
            did = struct.unpack_from("<I", h, 4)[0]
            if dict_id and did != dict_id:
                continue
            if len(formatted) < MAX_FORMATTED:
                formatted.append((n, p.read_bytes(), did))
        elif not dict_id and len(raw) < MAX_RAW_TRIES:
            raw.append(n)
    out = list(formatted)
    for n in raw:
        try:
            out.append((n, (base / n).read_bytes(), 0))
        except OSError:
            continue
    return out


def decode_to_file(f, fr, data: bytes, out: Path, limit: int, check: Callable, max_window: int) -> bool:
    """Decode frame ``fr`` with the dictionary bytes ``data`` into ``out``; True only when the decoder accepted the whole
    frame (its content checksum, when it has one, included)."""
    import zstandard

    try:
        zd = zstandard.ZstdCompressionDict(data, dict_type=zstandard.DICT_TYPE_AUTO)
        dec = zstandard.ZstdDecompressor(dict_data=zd, max_window_size=max_window)
        r = dec.stream_reader(io.BufferedReader(Window(f, fr.pos, fr.length), 1 << 18), read_across_frames=False)
        total = 0
        with open(out, "wb") as o:
            while True:
                check()
                b = r.read(OUT_STEP)
                if not b:
                    break
                total += len(b)
                if total > limit:
                    return False
                o.write(b)
    except zstandard.ZstdError:
        out.unlink(missing_ok=True)
        return False
    return True


def resolve(f, fr, src, names: list[str], out: Path, limit: int, check: Callable, max_window: int,
            similarity: Callable) -> str | None:
    """Name of the sibling file that decodes the frame (output left in ``out``), or None."""
    if not names or fr.length is None or (not fr.dict_id and not fr.checksum):
        return None
    for name, data, _did in candidates(src, names, fr.dict_id, similarity):
        if decode_to_file(f, fr, data, out, limit, check, max_window):
            return name
    out.unlink(missing_ok=True)
    return None
