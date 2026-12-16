"""RAR volume sets that are members of a container (an unpacked vendor release, a scanned directory, a zip of volumes).

A multi-volume RAR cannot be rebuilt by concatenation: every volume has its own headers, and a file that crosses a
volume boundary is two fragments with a header between them. ``handlers/rar.py`` follows volumes by file name when the
first volume is read from disk; the members of a container have no names on disk, so the volumes are never beside each
other and the first volume alone reads as "the next volume is missing".

``join_entries`` (the engine's member hook, ``Engine._sibling_entries``) finds the volumes among a directory's members
by name (``X.part1.rar`` ``X.part2.rar``, or ``X.rar`` ``X.r00`` ``X.r01`` ...; the naming rule is
``rar.volume_name``, the same as on disk), checks that each one carries a RAR signature, and follows the set the way
the handler does (the first volume's headers say whether another volume follows). The present volumes are written as
one member ``X.rarset``: a small envelope (``FBRARSET``, version, count, the length of each volume) followed by the
volumes byte for byte. The handler below reads that member: it parses every volume at its offset in the one file and
runs the ordinary RAR member logic on the set, so solid chains, split files, CRC and BLAKE2sp checks, and the reports
for encrypted or undecodable entries are the same as for volumes on disk. A set that stops early (a volume absent) is
joined as far as it goes and the RAR logic reports the entries that continue into the missing volume.

The envelope is firmbom's own and is not a file format anyone else writes; a hostile file that happens to carry it can
only point at offsets inside itself (lengths must add up to the file size exactly).
"""

from __future__ import annotations

import os
import re
import struct
import tempfile
from pathlib import Path
from typing import Callable

from ..base import Entry, ExtractContext, Handler, Match, NotThisFormat, read_at
from .rar import MAX_VOLUMES, SIG3, SIG5, Rar, parse_volume, volume_name

MAGIC = b"FBRARSET"
HEAD = 16  # magic, u32 version, u32 count
_NAME = re.compile(r"(?i)\.(?:rar|[r-z]\d\d)$")
_PART = re.compile(r"(?i)\.part(\d+)\.rar$")


def _first_volumes(names: dict[str, Entry]) -> list[str]:
    """Names that begin a set: no earlier volume by name, and a later one present."""
    out = []
    for n in sorted(names):
        if volume_name(n, -1, names.__contains__) is not None:
            continue
        m = _PART.search(n)
        if m and int(m.group(1)) != 1:
            continue  # a set that does not start at part 1: its volumes are reported by the handler, not joined
        if re.search(r"(?i)\.[r-z]\d\d$", n):
            continue  # a numbered continuation (.r00 ...) whose .rar is absent
        if volume_name(n, 1, names.__contains__) is not None:
            out.append(n)
    return out


def _set_name(first: str) -> str:
    m = _PART.search(first)
    return (first[:m.start()] if m else first[:-4]) + ".rarset"


def join_entries(entries: list[Entry], blob_path: Callable[[str], Path], store, max_bytes: int | None = None,
                 ) -> tuple[list[Entry], list[str]]:
    """One ``X.rarset`` member for every multi-volume RAR set among a container's ``entries``; the volumes stay."""
    by_dir: dict[str, dict[str, Entry]] = {}
    for e in entries:
        if e.kind == "file" and e.sha256 and _NAME.search(e.rel):
            d, _, base = e.rel.rpartition("/")
            by_dir.setdefault(d, {})[base] = e
    new: list[Entry] = []
    warns: list[str] = []
    taken = {e.rel for e in entries}
    for d in sorted(by_dir):
        files = by_dir[d]
        pre = f"{d}/" if d else ""
        for first in _first_volumes(files):
            chain = _chain(first, files, blob_path)
            if len(chain) < 2:
                continue
            rel = pre + _set_name(first)
            if rel in taken:
                continue
            total = sum(files[n].size or 0 for n in chain)
            if max_bytes is not None and total > max_bytes:
                warns.append(f"{rel}: volume set not joined: {total} bytes exceed the budget {max_bytes}")
                continue
            sha, size = _write(chain, files, blob_path, store)
            for n in chain:
                files[n].meta["set_member_of"] = rel
            new.append(Entry(rel, "file", sha256=sha, size=size,
                             meta={"joined_from": [pre + n for n in chain], "split_kind": "rar"}))
            taken.add(rel)
    return new, warns


def _chain(first: str, files: dict[str, Entry], blob_path: Callable[[str], Path]) -> list[str]:
    """The volumes of the set that begins at ``first``, in order, as far as the headers say another follows and the
    next one is present with a RAR signature."""
    chain = [first]
    cur = first
    while len(chain) < MAX_VOLUMES:
        try:
            with open(blob_path(files[cur].sha256), "rb") as f:
                size = os.fstat(f.fileno()).st_size
                v = parse_volume(f, Path(cur), 0, size)
        except (NotThisFormat, OSError, ValueError):
            break
        if not (v.more or (v.members and v.members[-1].split_after)):
            break
        nxt = volume_name(cur, 1, files.__contains__)
        if nxt is None:
            break
        try:
            with open(blob_path(files[nxt].sha256), "rb") as f:
                if read_at(f, 0, 8)[:7] != SIG3 and read_at(f, 0, 8) != SIG5:
                    break
        except OSError:
            break
        chain.append(nxt)
        cur = nxt
    return chain


def _write(chain: list[str], files: dict[str, Entry], blob_path, store) -> tuple[str, int]:
    paths = [blob_path(files[n].sha256) for n in chain]
    sizes = [p.stat().st_size for p in paths]
    fd, tmp = tempfile.mkstemp(dir=store.tmp)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(MAGIC + struct.pack("<II", 1, len(paths)) + b"".join(struct.pack("<Q", s) for s in sizes))
            for p in paths:
                with open(p, "rb") as f:
                    while True:
                        chunk = f.read(1 << 20)
                        if not chunk:
                            break
                        out.write(chunk)
        with open(tmp, "rb") as f:
            return store.put_stream(f)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _layout(f, size: int) -> list[tuple[int, int]]:
    """(offset, length) of each volume in an envelope; ``NotThisFormat`` unless the lengths add up to the file."""
    head = read_at(f, 0, HEAD)
    if len(head) < HEAD or head[:8] != MAGIC:
        raise NotThisFormat("not a RAR volume set")
    version, count = struct.unpack_from("<II", head, 8)
    if version != 1 or not 1 <= count <= MAX_VOLUMES:
        raise NotThisFormat("unknown envelope version or volume count")
    table = read_at(f, HEAD, 8 * count)
    if len(table) != 8 * count:
        raise NotThisFormat("volume table cut")
    lens = struct.unpack(f"<{count}Q", table)
    pos = HEAD + 8 * count
    if pos + sum(lens) != size:
        raise NotThisFormat("volume lengths do not add up to the file")
    out = []
    for ln in lens:
        if ln < 8 or read_at(f, pos, 8)[:7] != SIG3 and read_at(f, pos, 8) != SIG5:
            raise NotThisFormat("a volume has no RAR signature")
        out.append((pos, ln))
        pos += ln
    return out


class RarSet(Rar):
    """The members of a set of RAR volumes held in one envelope file (see the module notes)."""

    name = "rar-volume-set"
    fmt = "rar-volume-set"
    magics = [(0, MAGIC)]
    carvable = False
    priority = 70
    is_filesystem = True
    uses_source_name = False
    sibling_pattern = None

    def probe(self, f, offset, size):
        if offset != 0:
            return None
        try:
            vols = _layout(f, size)
        except NotThisFormat:
            return None
        return self.match(0, size, volumes=len(vols))

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        src = Path(src)
        with open(src, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            lay = _layout(f, size)
            vols = [parse_volume(f, src, base, base + ln) for base, ln in lay]
        ctx.meta["rar_version"] = vols[0].version
        if vols[0].header_encrypted:
            ctx.add_other("rar-encrypted-headers", "rar-encrypted")
            ctx.warn("RAR volume set with encrypted headers: listing and contents need the password (not extracted)")
            return
        if not vols[0].first:
            ctx.warn("the first volume of the set is a continuation volume: entries that began earlier are unread")
        self.extract_volumes(vols, ctx, src, -1)
        ctx.consumed = None


HANDLERS = [RarSet]
