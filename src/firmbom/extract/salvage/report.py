"""The unknown-regions report: for each stretch of a file nothing explained, where it is, how big, what its bytes look
like, and up to three closest guesses with the reason each one failed. Descriptive only: nothing here opens a format.

A guess is a magic found in the region whose handler did not validate it (cut short, header fields that do not agree),
a stream that decoded but was not confirmed, or, for dense bytes, the plain statement that no header, stream or key
was found. A region is never left without a line saying what was tried.
"""

from __future__ import annotations

import struct
import zlib
from collections import Counter
from typing import Any

MAX_REGIONS = 32
MAX_GUESSES = 3
MAGIC_WINDOW = 64 << 10  # searched for magics from the start of each region
SAMPLE = 16 << 10
MIN_MAGIC = 4
HIGH = 7.2  # bits per byte: compressed or encrypted
TEXT = 0.92  # share of printable bytes


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    import math
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def sample_of(f: Any, offset: int, size: int) -> bytes:
    """Up to four 16 KiB windows spread over the region (its start, a third, two thirds, its end)."""
    if size <= 4 * SAMPLE:
        f.seek(offset)
        return f.read(size)
    out = b""
    for k in range(4):
        f.seek(offset + (size - SAMPLE) * k // 3)
        out += f.read(SAMPLE)
    return out


def describe(data: bytes) -> tuple[float, str]:
    """(entropy, what it looks like) of a sample."""
    if not data:
        return 0.0, "empty"
    h = _entropy(data)
    zeros = data.count(0) / len(data)
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13)) / len(data)
    if zeros > 0.9:
        return h, "mostly zeros"
    if printable >= TEXT:
        return h, "text"
    if h >= HIGH:
        return h, "compressed or encrypted"
    if h < 3.0:
        return h, "sparse or repetitive"
    return h, "structured binary"


def _declared(fmt: str, head: bytes) -> int | None:
    """The total size a header declares, for the formats that state it (None when it does not or cannot be read)."""
    try:
        if fmt == "squashfs" and len(head) >= 48:
            return struct.unpack_from("<Q" if head[:4] in (b"hsqs", b"shsq", b"hsqt", b"sqlz") else ">Q", head, 40)[0]
        if fmt == "cramfs" and len(head) >= 8:
            return struct.unpack_from("<I" if head[:4] == b"\x45\x3d\xcd\x28" else ">I", head, 4)[0]
        if fmt == "uimage" and len(head) >= 16:
            return struct.unpack_from(">I", head, 12)[0] + 64
        if fmt in ("dtb", "fdt-fit") and len(head) >= 8:
            return struct.unpack_from(">I", head, 4)[0]
    except struct.error:
        return None
    return None


def _why(fmt: str, head: bytes, available: int) -> str:
    declared = _declared(fmt, head)
    if declared is not None and declared > available:
        return (f"truncated or partial copy: the header declares {declared} bytes and {available} follow it; "
                "the handler needs the structures that lie in the missing part")
    if fmt == "uimage" and len(head) >= 64:
        hdr = bytearray(head[:64])
        want = struct.unpack_from(">I", hdr, 4)[0]
        hdr[4:8] = b"\x00\x00\x00\x00"
        if zlib.crc32(bytes(hdr)) != want:
            return "header CRC does not match: the header was edited or damaged"
    if declared is not None:
        return f"header declares {declared} bytes, but its other fields do not agree (block sizes, offsets or CRC)"
    return "the handler rejected it: fields after the magic do not describe a consistent image"


def _magic_guesses(engine: Any, f: Any, lo: int, hi: int) -> list[dict[str, Any]]:
    f.seek(lo)
    buf = f.read(min(hi - lo, MAGIC_WINDOW))
    found: dict[int, tuple[int, str]] = {}  # start in region -> (magic length, format)
    for magic, moff, h in engine._magic_index:
        if len(magic) < MIN_MAGIC:
            continue
        i = buf.find(magic)
        seen = 0
        while i != -1 and seen < 4:
            s = i - moff
            if s >= 0 and (s not in found or found[s][0] < len(magic)):
                found[s] = (len(magic), h.fmt or h.name)
            seen += 1
            i = buf.find(magic, i + 1)
    out: list[dict[str, Any]] = []
    for s, (_n, fmt) in sorted(found.items(), key=lambda kv: (-kv[1][0], kv[0]))[:MAX_GUESSES]:
        f.seek(lo + s)
        head = f.read(128)
        out.append({"format": fmt, "offset": lo + s, "evidence": f"{fmt} magic at +{s}",
                    "failed": _why(fmt, head, hi - lo - s)})
    return out


def build(engine: Any, node: Any, path: Any, gaps: list[tuple[int, int]],
          attempts: list[dict] | None = None) -> list[dict[str, Any]]:
    """One entry per unexplained region (the first MAX_REGIONS), recorded as node meta ``unknown_regions``."""
    out: list[dict[str, Any]] = []
    if len(gaps) > MAX_REGIONS:
        engine.tree.stats.limits_hit.append(
            f"{node.path}: unknown-region report lists the first {MAX_REGIONS} of {len(gaps)} regions")
    try:
        with open(path, "rb") as f:
            for lo, ln in gaps[:MAX_REGIONS]:
                entropy, kind = describe(sample_of(f, lo, ln))
                guesses = _magic_guesses(engine, f, lo, lo + ln)
                for a in (attempts or []):
                    if lo <= a.get("offset", -1) < lo + ln and len(guesses) < MAX_GUESSES:
                        guesses.append({"format": a.get("kind"), "offset": a["offset"],
                                        "evidence": f"{a.get('kind')} stream decoded to {a.get('output_bytes', '?')} bytes",
                                        "failed": "the output is not a known format and has no integrity trailer "
                                                  "(adler32 or crc32) to confirm it"})
                if not guesses:
                    guesses.append({"format": None, "offset": lo, "evidence": f"{kind} (entropy {entropy:.2f})",
                                    "failed": _nothing_found(kind)})
                out.append({"offset": lo, "size": ln, "entropy": round(entropy, 2), "looks_like": kind,
                            "guesses": guesses[:MAX_GUESSES]})
    except OSError:
        return []
    return out


def _nothing_found(kind: str) -> str:
    if kind == "compressed or encrypted":
        return ("no known magic, no raw LZMA or deflate stream, no byte swap or repeating XOR key made it readable: "
                "compressed with an unknown scheme, or encrypted")
    if kind == "text":
        return "printable bytes with no marker of a known script or configuration format"
    if kind == "mostly zeros":
        return "almost all zero bytes with no structure after them"
    return "no known magic or structure was found in it"

