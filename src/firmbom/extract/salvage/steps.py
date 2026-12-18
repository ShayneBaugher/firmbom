"""Transformed images: byte order, bit order, interleaved ROM halves and pairs, XOR keys.

For a blob that nothing explained, each transform is tried on a small sample first: a transform is worth the
whole-file pass only when the transformed sample holds the magic of a known format. The whole file is then
transformed into a temporary file and a handler's probe must validate a format at one of those places; only then is
the transformed copy added as a child (``@0x0.<kind>``) and the transform recorded in node meta. A rejected attempt
leaves nothing behind. Bounds: a sample of 40 KiB (a format whose magic lies deeper is not searched for in transformed data), at most MAX_VERIFY whole-file passes per file, a size cap.
"""

from __future__ import annotations

import io
import os
import re
import tempfile
from collections import deque
from pathlib import Path
from typing import Any

from ...model import Node
from .. import unmask
from ..base import LimitExceeded, Match
from . import streams, transform as tf
from .startonly import COMMON_STARTS

SAMPLE = 40 << 10
KEY_SAMPLE = 128 << 10  # where repeated blocks (padding) give an XOR key away
MAX_VERIFY = 6
CHEAP_SIZE = SAMPLE  # a file this small is transformed in one small write: its attempts do not count as passes
SPECULATIVE_FLOOR = 64 << 20  # output a header-less stream guess may produce: at least this,
SPECULATIVE_RATIO = 50  # or this many times the input it reads
STAGE_FLOOR = 16 << 20  # output of a header-less LZMA guess checked for a known format before it is decoded further:
STAGE_RATIO = 10  # at least this, or this many times the input it reads
MAX_BYTES = 1 << 30
MAX_START = 16 << 10  # a format found behind a header of at most this size
MAX_HITS_PER_MAGIC = 32
MIN_SIZE = 512
SMALL_CLOSED = 8 << 10  # a file this small (a time-zone table, a keymap) stopped by the decode cap is counted, not listed
TEXT_MAX = 8 << 10  # a whole file of printable text up to this size holds no stream and no transformed image


def _magic_table(engine: Any) -> dict[bytes, list[tuple[int, Any]]]:
    """{magic: [(offset of the magic within its format, handler)]} for magics of 2 bytes or more that are not one
    repeated byte value (a magic under 4 bytes counts only at the starts in COMMON_STARTS)."""
    tab = getattr(engine, "_salvage_magics", None)
    if tab is None:
        tab = {}
        for magic, moff, h in engine._magic_index:
            if len(magic) >= 2 and len(set(magic)) > 1:
                tab.setdefault(magic, []).append((moff, h))
        engine._salvage_magics = tab
    return tab


def hits(engine: Any, buf: bytes) -> dict[int, list[Any]]:
    """{start offset: handlers} for the known magics in ``buf``, at starts up to MAX_START (starts at even offsets
    only: the words of a 16-bit ROM)."""
    out: dict[int, list[Any]] = {}
    for magic, owners in _magic_table(engine).items():
        i = buf.find(magic)
        n = 0
        while i != -1 and n < MAX_HITS_PER_MAGIC:
            n += 1
            for moff, h in owners:
                s = i - moff
                if (0 <= s <= MAX_START and s % 2 == 0 and h not in out.get(s, ())
                        and (len(magic) >= 4 or s in COMMON_STARTS)):
                    out.setdefault(s, []).append(h)
            i = buf.find(magic, i + 1)
    return out

def text_only(data: bytes) -> bool:
    """True for a whole small file of printable ASCII and line breaks: no compressed stream or transformed image fits
    in it (a stream header carries zero bytes, a compressed or transformed body is not printable for 8 KiB)."""
    return 0 < len(data) <= TEXT_MAX and not data.translate(None, _TEXT)


_TEXT = bytes([9, 10, 13] + list(range(32, 127)))


def _validate(engine: Any, path: Path, size: int, found: dict[int, list[Any]]) -> Match | None:
    """The first match, earliest start first and strongest handler first, that a probe validates."""
    with open(path, "rb") as f:
        for s in sorted(found):
            for h in sorted(found[s], key=lambda h: -h.priority):
                m = engine._probe(h, f, s, size)
                if m is not None and m.offset == s:
                    return m
    return None


def _validate_bytes(engine: Any, data: bytes, found: dict[int, list[Any]]) -> Match | None:
    """``_validate`` for an image held in memory: a rejected attempt then writes no temporary file (each write costs a
    create, a close and a virus-scanner pass, and nearly every attempt on a small file is rejected)."""
    f = io.BytesIO(data)
    for s in sorted(found):
        for h in sorted(found[s], key=lambda h: -h.priority):
            m = engine._probe(h, f, s, len(data))
            if m is not None and m.offset == s:
                return m
    return None


def _accept(engine: Any, node: Node, tmp: Path, size: int, m: Match, tmeta: dict, depth: int, queue: deque,
            name: str, *, mate: Node | None = None) -> bool:
    try:
        sha, n = engine.store.put_region(tmp, 0, size, limit=min(engine.limits.max_file_bytes,
                                                                   engine.budget.room("scan")))
    except LimitExceeded as e:
        engine.tree.stats.limits_hit.append(f"{node.path}: transformed copy not kept: {e}")
        return False
    engine.total_bytes += n
    meta = dict(tmeta, validated={"format": m.fmt, "offset": m.offset})
    child = engine.tree.add(path=f"{node.path}/@0x0.{name}", kind="file", parent=node.id, size=n, sha256=sha,
                            root=None, meta={"carved_from": node.path, "offset": 0, "format_hint": name,
                                             "transform": meta})
    node.extracted = True
    node.meta["transform"] = meta
    if mate is not None:
        mate.extracted = True
        mate.meta["transform"] = dict(meta, role="mate of " + node.path)
    queue.append((child.id, depth + 1))
    return True


def _tmp(engine: Any) -> Path:
    d = engine.workdir / "tmp"
    try:
        fd, name = tempfile.mkstemp(dir=d, suffix=".tf")
    except FileNotFoundError:  # the directory is made once, not checked before every file
        d.mkdir(exist_ok=True)
        fd, name = tempfile.mkstemp(dir=d, suffix=".tf")
    os.close(fd)
    return Path(name)


def try_transforms(engine: Any, node: Node, path: Path, depth: int, queue: deque) -> bool:
    """Byte order, bit order, halves of one file interleaved, XOR keys. True when a child was added."""
    size = node.size
    if size < MIN_SIZE or size > MAX_BYTES:
        return False
    with open(path, "rb") as f:
        keysample = f.read(KEY_SAMPLE)
    if len(keysample) == size and text_only(keysample):
        return False
    head = keysample[:SAMPLE]
    if len(set(head)) <= 1:
        # one repeated byte (erased flash, zero fill): every key derived from a magic "decodes" it to that magic, and
        # each hit costs a full-size pass over the file; no header lies behind a uniform head
        return False
    cribs = [m for m, tab in _magic_table(engine).items() if len(m) >= 4 and any(o == 0 for o, _ in tab)]
    attempts: list[tuple[str, Any, Any]] = []  # (name, tmeta, head-of-transformed bytes or None)
    for t in tf.single_source():
        attempts.append((t.kind, t, t.apply(head, 0)))
    half = (size + 1) // 2  # the even lane first; an odd-length image has its extra byte on that lane
    src = [(path, 0, half), (path, half, size - half)]
    attempts.append(("deinterleave", src, tf.interleaved_head(src, SAMPLE)))
    for key in unmask.xor_candidates(keysample, cribs)[:24]:
        t = tf.xor_transform(key)
        attempts.append(("xor", t, t.apply(head, 0)))
    verified = 0
    cheap = size <= CHEAP_SIZE
    for kind, obj, sample in attempts:
        found = hits(engine, sample)
        if not found:
            continue
        if not cheap:  # a file no longer than the sample costs one small write per attempt: no pass budget
            if verified >= MAX_VERIFY:
                engine.tree.stats.limits_hit.append(
                    f"{node.path}: transform search stopped after {MAX_VERIFY} full passes")
                return False
            verified += 1
        m = None
        held = cheap and sample is not None and len(sample) == size  # the transformed image is the sample
        if held:
            m = _validate_bytes(engine, sample, found)
            if m is None:
                continue
        tmp = _tmp(engine)
        try:
            if kind == "deinterleave":
                tf.write_interleaved(obj, tmp)
                tmeta = {"kind": "deinterleave", "lanes": 2, "layout": "halves"}
                name = "deinterleave"
            else:
                tf.write(path, tmp, obj)
                tmeta = obj.meta()
                name = obj.kind.replace("+", "-")
            if not held:
                m = _validate(engine, tmp, size, found)
            if m is not None and _accept(engine, node, tmp, size, m, tmeta, depth, queue, name):
                return True
        finally:
            tmp.unlink(missing_ok=True)
    return False


# ------------------------------------------------------------------------------------------ ROM pairs
_PAIR = re.compile(r"^(?P<stem>.*?)(?P<sep>[_.\- ]?)(?P<tok>hi|lo|high|low|even|odd|u\d+)(?P<ext>\.[^.]*)?$", re.I)
_EVEN_FIRST = {"lo": 0, "low": 0, "even": 0, "hi": 1, "high": 1, "odd": 1}


def _split(name: str) -> tuple[str, str, str] | None:
    m = _PAIR.match(name)
    return (m.group("stem").lower(), (m.group("ext") or "").lower(), m.group("tok").lower()) if m else None


def _mate(engine: Any, node: Node) -> tuple[Node, str, str] | None:
    """A sibling file of the same size named as the other ROM chip of this one (hi/lo, high/low, even/odd, uN/uM)."""
    if node.parent is None:
        return None
    mine = _split(node.path.rsplit("/", 1)[-1])
    if mine is None:
        return None
    for sib in engine.tree.kids(node.parent):
        if sib.id == node.id or sib.kind != "file" or not sib.sha256 or abs(sib.size - node.size) > 1:
            continue
        other = _split(sib.path.rsplit("/", 1)[-1])
        if other is None or other[:2] != mine[:2]:
            continue
        a, b = mine[2], other[2]
        pair = {a, b}
        if pair in ({"hi", "lo"}, {"high", "low"}, {"even", "odd"}) or (a != b and a[0] == b[0] == "u"):
            return sib, a, b
    return None


def try_pair(engine: Any, node: Node, path: Path, depth: int, queue: deque) -> bool:
    """Two sibling files that are the even and odd bytes of one ROM image: interleaved, they hold a format."""
    done = engine._pairs_done
    if node.id in done or node.size < MIN_SIZE // 2 or node.size > MAX_BYTES // 2:
        return False
    found = _mate(engine, node)
    if found is None:
        return False
    mate, mine, other = found
    done.update((node.id, mate.id))
    mpath = engine.tree.blob_path(mate)
    even_first = _EVEN_FIRST.get(mine)
    orders = [(path, mpath), (mpath, path)] if even_first in (0, None) else [(mpath, path), (path, mpath)]
    sizes = {path: node.size, mpath: mate.size}
    for a, b in orders:
        if sizes[a] < sizes[b]:
            continue  # an odd-length image has its extra byte on the even lane
        src = [(a, 0, sizes[a]), (b, 0, sizes[b])]
        sample = tf.interleaved_head(src, SAMPLE)
        cand = hits(engine, sample)
        if not cand:
            continue
        total = sizes[a] + sizes[b]
        m = None
        held = len(sample) == total  # the interleaved image is the sample
        if held:
            m = _validate_bytes(engine, sample, cand)
            if m is None:
                continue
        tmp = _tmp(engine)
        try:
            tf.write_interleaved(src, tmp)
            if not held:
                m = _validate(engine, tmp, total, cand)
            if m is None:
                continue
            even_name = (node if a == path else mate).path.rsplit("/", 1)[-1]
            odd_name = (mate if a == path else node).path.rsplit("/", 1)[-1]
            tmeta = {"kind": "interleave", "lanes": 2, "even_lane": even_name, "odd_lane": odd_name}
            if _accept(engine, node, tmp, total, m, tmeta, depth, queue, "interleave", mate=mate):
                return True
        finally:
            tmp.unlink(missing_ok=True)
    return False


# --------------------------------------------------------------------------------------- raw streams
def _note_small_cap(engine: Any, node: Node) -> None:
    """One limits entry for all the small files whose stream search hit the decode cap (an image holds hundreds of
    closed tables that look like a stream header at many offsets): the count, and the first of them."""
    state = getattr(engine, "_small_cap", None)
    limits = engine.tree.stats.limits_hit
    if state is None or state[0] >= len(limits) or not limits[state[0]].startswith(state[2]):
        limits.append("")
        state = [len(limits) - 1, 0, f"{node.path}: "]
        engine._small_cap = state
    state[1] += 1
    limits[state[0]] = (f"{state[2]}stream search stopped after {streams.ATTEMPTS} decodes "
                        f"(on {state[1]} small file(s) of at most {SMALL_CLOSED} bytes; this is the first)")


def _decode_further(engine: Any, path: Path, o: int, flt: Any, tmp: Path, cap: int, deadline: Any, part: Any,
                    tried: list[dict], note: dict[str, Any]) -> Any:
    """The stream outgrew the stage (``part`` holds its first bytes): decode it to the end when those bytes hold a
    known format, otherwise leave it as an unconfirmed guess (None)."""
    inner = engine._identify_at(tmp, 0, part.written) or (engine.carve(tmp, part.written) or [None])[0]
    engine._carve_cut = None
    if inner is None:
        tried.append(dict(note, result="decoded, unconfirmed", output_bytes=part.written,
                          stopped_at=f"first {part.written} bytes of a longer stream held no known format"))
        return None
    return streams.decode_lzma(path, o, flt, tmp, cap, deadline)


def try_streams(engine: Any, node: Node, path: Path, depth: int, queue: deque,
                before: int | None = None) -> list[tuple[int, int]]:
    """Raw LZMA (5-byte header, no size), raw deflate, zlib or gzip without its header: a stream found by the cheap
    tests of ``streams`` is decoded and kept when an end marker, a checksum trailer or a validated inner format
    agrees. Returns the (start, end) range of the input it explained, or []. With ``before`` (the offset of the first
    format carving found) only a stream that starts earlier and runs past it counts: what carving found is then
    inside the compressed bytes (stored blocks, a chance zlib header), not a part of the file."""
    size = node.size
    if size < 64:
        return []
    with open(path, "rb") as f:
        buf = f.read(streams.HEADER_WINDOW + streams.PROBE_IN + 16)
    if len(buf) == size and text_only(buf):
        return []
    cands: list[tuple[str, int, Any]] = [("raw-lzma", o, flt) for o, flt in streams.lzma_candidates(buf, size)]
    cands += [("raw-deflate", o, None) for o in streams.deflate_candidates(buf, size)]
    if before is not None:
        cands = [c for c in cands if c[1] < before]
    # a candidate inside a run of one repeated byte (zero or 0xFF fill) is no stream header: a valid header is never
    # 64 identical bytes, and decoding fill from every such offset cost two minutes on a 6 MB file
    cands = [c for c in cands if len(set(buf[c[1]:c[1] + 64])) > 1 or c[1] + 64 > len(buf)]
    tried: list[dict] = []
    for n, (kind, o, flt) in enumerate(cands):
        if n >= streams.ATTEMPTS:
            if size <= SMALL_CLOSED:
                _note_small_cap(engine, node)
            else:
                engine.tree.stats.limits_hit.append(
                    f"{node.path}: stream search stopped after {streams.ATTEMPTS} decodes")
            break
        tmp = streams.tmpfile(engine.workdir)
        try:
            cap = min(engine.limits.max_file_bytes, engine.budget.room("scan"),
                      engine.budget.ratio_cap(size - o) or engine.limits.max_file_bytes,
                      max(SPECULATIVE_FLOOR, SPECULATIVE_RATIO * (size - o)))  # a header-less guess is not a trusted container
            deadline = streams.WorkClock(engine.limits, size - o)  # the work allowance, not the base wall clock
            note: dict[str, Any] = {"kind": kind, "offset": o}
            if kind == "raw-lzma":
                # a header-less LZMA guess that never errors runs to the cap whatever it is fed (a damaged container's
                # bytes gave 84 MB from 2 MB, and carving that cost 12 s): the first STAGE bytes are checked for a
                # known format, and only a stream that holds one is decoded further
                stage = max(STAGE_FLOOR, STAGE_RATIO * (size - o))
                staged = stage < cap
                dec = streams.decode_lzma(path, o, flt, tmp, stage if staged else cap, deadline, partial=staged)
                if dec is not None and dec.partial:
                    dec = _decode_further(engine, path, o, flt, tmp, cap, deadline, dec, tried, note)
            else:
                dec = streams.decode_deflate(path, o, tmp, cap, deadline)
            if dec is None:
                continue
            inner = engine._identify_at(tmp, 0, dec.written) or (engine.carve(tmp, dec.written) or [None])[0]
            engine._carve_cut = None
            how = dec.trailer or (f"{inner.fmt} inside" if inner is not None else None)
            if how is not None and before is not None and o + dec.used <= before:
                how = None  # ends before the carved format starts: unrelated
            if how is None:
                tried.append(dict(note, result="decoded, unconfirmed", output_bytes=dec.written))
                continue
            sha, got = engine.store.put_region(tmp, 0, dec.written, limit=min(engine.limits.max_file_bytes,
                                                                              engine.budget.room("scan")))
            engine.total_bytes += got
            meta = dict(note, header_bytes=o, input_bytes=dec.used, output_bytes=got, confirmed_by=how)
            child = engine.tree.add(path=f"{node.path}/@{o:#x}.{kind}", kind="file", parent=node.id, size=got,
                                    sha256=sha, root=None, meta={"carved_from": node.path, "offset": o,
                                                                 "format_hint": kind, "stream": meta})
            node.meta["stream"] = meta
            queue.append((child.id, depth + 1))
            return [(o, min(size, o + dec.used))]
        except LimitExceeded as e:
            engine.tree.stats.limits_hit.append(f"{node.path}: stream decode stopped: {e}")
            break
        finally:
            tmp.unlink(missing_ok=True)
    if tried:
        node.meta["stream_attempts"] = tried[:8]
    return []
