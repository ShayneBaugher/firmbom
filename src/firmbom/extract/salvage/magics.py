"""Formats with a strong structure and an altered magic: squashfs, cramfs, JFFS2, uImage, UBI.

Vendors change the magic (squashfs "shsq", "qshs", custom 4-byte values; a JFFS2 or UBI header word; a uImage
constant) so that stock tools refuse the image. The rest of the structure stays, and it identifies the format by
itself: a squashfs 4 superblock (version 4.0, block size 2^n with a matching block_log, compression 1..6), the
"Compressed ROMFS" signature of cramfs, a uImage header whose header CRC holds, a JFFS2 node whose header CRC holds
once the standard magic is put back, a UBI erase-counter header whose CRC holds.

For each candidate found this way the standard magic (and the header CRCs it covers) is restored in an overlay of
the file, and the format's own handler must validate the restored image. Only then is a copy with the restored bytes
added as a child; node meta records every patched position (``magic_patched``). The original is never altered.
"""

from __future__ import annotations

import bisect
import re
import struct
import zlib
from typing import Any, BinaryIO

from ..base import LimitExceeded, Match
from ..registry import by_name
from . import startonly

WINDOW = 64 << 10
MAX_CANDIDATES = 8  # per format and region
MAX_PROBES = 48  # per call
MAX_PATCHES = 200_000
MAX_SKIP = 4096  # JFFS2: bytes of padding stepped over between two nodes
SQ_STD = {"<": b"hsqs", ">": b"sqsh"}
CRAMFS_LE, CRAMFS_BE = b"\x45\x3d\xcd\x28", b"\x28\xcd\x3d\x45"
UIMAGE_MAGIC = b"\x27\x05\x19\x56"
JFFS2_STD = {"<": b"\x85\x19", ">": b"\x19\x85"}
_UIMAGE_TAIL = re.compile(rb"(?=[\x01-\x18][\x01-\x1e][\x01-\x10][\x00-\x06])", re.S)  # os, arch, type, comp
_UBI_VERSION = re.compile(rb"(?=\x01\x00\x00\x00)")  # the version byte and padding after the 4-byte magic
JFFS2_TYPES = {0xE001, 0xE002, 0x2003, 0x2004, 0x2006}


class PatchedFile:
    """Read-only view of ``f`` with byte patches laid over it: {absolute offset: replacement bytes}."""

    def __init__(self, f: BinaryIO, patches: dict[int, bytes]):
        self.f = f
        self.patches = patches
        self.keys = sorted(patches)
        self.reach = max((len(v) for v in patches.values()), default=1)
        self.name = getattr(f, "name", None)

    def seek(self, pos: int, whence: int = 0) -> int:
        return self.f.seek(pos, whence)

    def tell(self) -> int:
        return self.f.tell()

    def read(self, n: int = -1) -> bytes:
        start = self.f.tell()
        data = self.f.read(n)
        if not data or not self.keys:
            return data
        out = bytearray(data)
        end = start + len(data)
        i = bisect.bisect_left(self.keys, start - self.reach + 1)
        while i < len(self.keys) and self.keys[i] < end:
            k = self.keys[i]
            for j, b in enumerate(self.patches[k]):
                if start <= k + j < end:
                    out[k + j - start] = b
            i += 1
        return bytes(out)


def _ubi_crc(b: bytes) -> int:
    return (~zlib.crc32(b)) & 0xFFFFFFFF


def _jffs2_crc(b: bytes) -> int:
    return (zlib.crc32(b, 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF


Cand = tuple[int, str, dict[int, bytes], dict[str, Any]]  # (start in region, handler, patches (relative), note)


def squashfs(buf: bytes) -> list[Cand]:
    out: list[Cand] = []
    for e, pat in (("<", b"\x04\x00\x00\x00"), (">", b"\x00\x04\x00\x00")):
        i = buf.find(pat, 28)
        while i != -1 and len(out) < MAX_CANDIDATES:
            s = i - 28
            sb = buf[s:s + 96]
            if len(sb) == 96 and sb[:4] != SQ_STD[e]:
                bsize, comp, blog = struct.unpack_from(e + "I", sb, 12)[0], *struct.unpack_from(e + "HH", sb, 20)
                if (4096 <= bsize <= 1 << 20 and bsize & (bsize - 1) == 0 and blog == bsize.bit_length() - 1
                        and 1 <= comp <= 6):
                    out.append((s, "squashfs", {s: SQ_STD[e]}, {"was": sb[:4].hex(), "now": SQ_STD[e].hex()}))
            i = buf.find(pat, i + 1)
    return out


def cramfs(buf: bytes) -> list[Cand]:
    out: list[Cand] = []
    i = buf.find(b"Compressed ROMFS", 16)
    while i != -1 and len(out) < MAX_CANDIDATES:
        s = i - 16
        if buf[s:s + 4] not in (CRAMFS_LE, CRAMFS_BE):
            for std in (CRAMFS_LE, CRAMFS_BE):
                out.append((s, "cramfs", {s: std}, {"was": buf[s:s + 4].hex(), "now": std.hex()}))
        i = buf.find(b"Compressed ROMFS", i + 1)
    return out


def uimage(buf: bytes) -> list[Cand]:
    """A 64-byte header whose CRC holds with the magic as found (a custom constant) or with the standard one."""
    out: list[Cand] = []
    for m in _UIMAGE_TAIL.finditer(buf, 0, WINDOW + 64):
        s = m.start() - 28
        if len(out) >= MAX_CANDIDATES:
            break
        if s < 0 or s % 4 or s + 64 > len(buf) or buf[s:s + 4] == UIMAGE_MAGIC:
            continue
        hdr = bytearray(buf[s:s + 64])
        hcrc = struct.unpack_from(">I", hdr, 4)[0]
        hdr[4:8] = b"\x00\x00\x00\x00"
        if zlib.crc32(bytes(hdr)) == hcrc:  # custom magic, CRC computed with it: the standard magic needs a new CRC
            fixed = bytearray(hdr)
            fixed[0:4] = UIMAGE_MAGIC
            fixed[4:8] = struct.pack(">I", zlib.crc32(bytes(fixed)))
            out.append((s, "uimage", {s: bytes(fixed[:8])}, {"was": bytes(hdr[:4]).hex(), "now": UIMAGE_MAGIC.hex(),
                                                              "header_crc": "recomputed"}))
            continue
        hdr[0:4] = UIMAGE_MAGIC
        if zlib.crc32(bytes(hdr)) == hcrc:  # only the magic was overwritten
            out.append((s, "uimage", {s: UIMAGE_MAGIC}, {"was": buf[s:s + 4].hex(), "now": UIMAGE_MAGIC.hex()}))
    return out


def jffs2(f: BinaryIO, lo: int, hi: int, buf: bytes) -> list[Cand]:
    """A node whose header CRC holds once the standard magic is put back; every node after it that does the same
    is patched too (the magic is overwritten in all of them)."""
    for e, pat in (("<", rb"[\x01\x02]\xe0|[\x03\x04\x06]\x20"), (">", rb"\xe0[\x01\x02]|\x20[\x03\x04\x06]")):
        for m in re.finditer(pat, buf[:WINDOW + 4]):
            s = m.start() - 2
            if s < 0 or s % 4 or buf[s:s + 2] == JFFS2_STD[e]:
                continue
            nodes, last_end = _jffs2_walk(f, lo, hi, s, e)
            if len(nodes) >= 4:
                patches = {s2: JFFS2_STD[e] for s2 in nodes}
                return [(s, "jffs2", patches, {"was": buf[s:s + 2].hex(), "now": JFFS2_STD[e].hex(),
                                              "nodes": len(nodes), "_end": last_end})]
    return []


def _jffs2_walk(f: BinaryIO, lo: int, hi: int, s: int, e: str) -> tuple[list[int], int]:
    """Region offsets of the nodes reached from ``s``: consecutive ones by their length, then (after padding or an
    erase block boundary) the next 4-aligned position whose header holds with the standard magic."""
    std = JFFS2_STD[e]
    nodes: list[int] = []
    last_end = s
    pos = s
    end = hi - lo
    while pos + 12 <= end and len(nodes) < MAX_PATCHES:
        f.seek(lo + pos)
        h = f.read(12)
        if len(h) < 12:
            break
        ntype, totlen, hcrc = struct.unpack_from(e + "HII", h, 2)
        if ntype in JFFS2_TYPES and 12 <= totlen <= 1 << 24 and _jffs2_crc(std + h[2:8]) == hcrc:
            nodes.append(pos)
            pos += (totlen + 3) & ~3
            last_end = pos
        elif not nodes:
            break  # the walk starts on a node: a chance byte pair is not followed
        else:
            pos += 4
            if pos - last_end > MAX_SKIP:  # padding or an erased tail between nodes is skipped, not searched
                break
    return nodes, min(last_end, end)


def ubi(f: BinaryIO, lo: int, hi: int, buf: bytes) -> list[Cand]:
    """An erase-counter header whose CRC holds once "UBI#" is put back, with erase blocks of some power-of-two size
    behind it that start with the same altered magic or the standard one. Every block's magics and CRCs are fixed."""
    for m in _UBI_VERSION.finditer(buf, 0, WINDOW + 8):
        s = m.start() - 4
        ec = buf[s:s + 64]
        if s < 0 or s % 4 or len(ec) < 64 or ec[:4] == b"UBI#":
            continue
        crc = struct.unpack_from(">I", ec, 60)[0]
        if _ubi_crc(b"UBI#" + ec[4:60]) != crc:
            continue
        vid_off, data_off = struct.unpack_from(">II", ec, 16)
        if not 64 <= vid_off < data_off <= 1 << 16:
            continue
        for peb in (1 << k for k in range(12, 23)):
            if s + peb + 64 > hi - lo:
                break
            nxt = _read(f, lo + s + peb, 64)
            if len(nxt) == 64 and nxt[4] == 1 and nxt[:4] in (ec[:4], b"UBI#") and _ubi_crc(b"UBI#" + nxt[4:60]) \
                    == struct.unpack_from(">I", nxt, 60)[0]:
                patches = _ubi_patches(f, lo, hi, s, peb, vid_off)
                if patches:
                    return [(s, "ubi", patches, {"was": ec[:4].hex(), "now": b"UBI#".hex(), "peb_size": peb,
                                                 "blocks": len(patches), "header_crc": "recomputed"})]
    return []


def _read(f: BinaryIO, pos: int, n: int) -> bytes:
    f.seek(pos)
    return f.read(n)


def _ubi_patches(f: BinaryIO, lo: int, hi: int, s: int, peb: int, vid_off: int) -> dict[int, bytes]:
    """{region offset: replacement bytes} for the headers of the blocks s, s+peb, ... whose CRC holds with the
    standard magic put back: the 64-byte erase-counter header and the 64-byte volume header of each block."""
    out: dict[int, bytes] = {}
    pos = s
    blocks = 0
    while pos + 64 <= hi - lo and blocks < MAX_PATCHES:
        ec = _read(f, lo + pos, 64)
        if len(ec) < 64:
            break
        if ec[4] == 1 and _ubi_crc(b"UBI#" + ec[4:60]) == struct.unpack_from(">I", ec, 60)[0]:
            blocks += 1
            if ec[:4] != b"UBI#":
                out[pos] = b"UBI#" + ec[4:64]
            vid = _read(f, lo + pos + vid_off, 64)
            if len(vid) == 64 and vid[4] == 1 and _ubi_crc(b"UBI!" + vid[4:60]) == struct.unpack_from(">I", vid, 60)[0]:
                if vid[:4] != b"UBI!":
                    out[pos + vid_off] = b"UBI!" + vid[4:64]
        elif ec != b"\xff" * 64:
            break
        pos += peb
    return out


def find(engine: Any, path: Any, size: int, matches: list[Match], start: int = 0) -> list[Match]:
    """Validated altered-magic matches in the regions no match explains."""
    regions = [(start, size)] + [r for r in startonly.regions_of(matches, size, start) if r[0] != start]
    found: list[Match] = []
    probes = 0
    capped = False
    with open(path, "rb") as f:
        for lo, hi in regions[:startonly.MAX_REGIONS]:
            f.seek(lo)
            buf = f.read(min(hi - lo, WINDOW + 4096))
            cands = squashfs(buf) + cramfs(buf) + uimage(buf) + jffs2(f, lo, hi, buf) + ubi(f, lo, hi, buf)
            valid: list[Match] = []
            for s, hname, patches, note in cands:
                if probes >= MAX_PROBES:
                    capped = True
                    break
                probes += 1
                abs_patches = {lo + k: v for k, v in patches.items()}
                try:
                    m = engine._probe(by_name(hname), PatchedFile(f, abs_patches), lo + s, hi)
                except LimitExceeded as e:
                    engine.tree.stats.limits_hit.append(f"{path.name}: altered-magic salvage stopped: {e}")
                    return found + startonly._select(valid, hi)
                if m is not None and m.offset == lo + s:
                    if m.length is None and "_end" in note:  # the nodes walked bound an open-ended image
                        m.length = lo + note.pop("_end") - m.offset
                    note.pop("_end", None)
                    m.info["salvage"] = {"method": "altered_magic", "region_offset": lo, "header_bytes": s,
                                         "magic_patched": {"format": hname, "patches": len(patches), **note}}
                    m.info["_patches"] = abs_patches
                    valid.append(m)
            found.extend(startonly._select(valid, hi))
    if capped:
        engine.tree.stats.limits_hit.append(f"{path.name}: altered-magic salvage capped ({probes} probes)")
    return found


def supersede(chosen: list[Match], altered: list[Match], size: int) -> list[Match]:
    """``chosen`` without the matches that start inside an altered-magic image of known length (the squashfs blocks
    that hold zlib streams: they belong to the image), then the two merged."""
    spans = [(m.offset, m.offset + m.length) for m in altered if m.length is not None]
    kept = [m for m in chosen if not any(a <= m.offset < b for a, b in spans)]
    return startonly.merge(kept, altered, size)


def materialize(engine: Any, path: Any, m: Match, end: int, limit: int) -> tuple[str, int]:
    """Store the region [m.offset, end) of the file with the patches of ``m`` applied; (sha256, size)."""
    with open(path, "rb") as f:
        view = PatchedFile(f, m.info["_patches"])
        view.seek(m.offset)
        return engine.store.put_stream(view, limit=limit, length=end - m.offset)
