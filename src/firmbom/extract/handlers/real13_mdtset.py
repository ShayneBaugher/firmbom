"""Qualcomm split images: ``<name>.mdt`` with its segments ``<name>.b00`` ... ``<name>.bNN`` joined into one ELF.

A split secure image (linux-firmware ``qcom/*/*.mdt``, ``/lib/firmware/<soc>/q6_fw.*`` of OpenWrt, any Android
``firmware`` partition) is one ELF whose program segments live in separate files: the ``.mdt`` holds the ELF header, the
program header table (segment 0) and the hash segment, back to back (the same bytes as ``.b00`` followed by `.b01`;
the hash segment's own file offset is far beyond), and every other segment *i* is the file
``.bNN`` with ``NN`` = *i* in two decimal digits (``drivers/soc/qcom/mdt_loader.c``, https://git.kernel.org: the loader
builds the file name from the program header index; segments with no file bytes have no file). Read for the layout only.

This is a member hook in the style of ``eng11_btrfsset.join_entries`` (the engine calls
``join_entries(entries, blob_path, store, max_bytes)`` on the members of each container): for every ``.mdt`` member
that is a Qualcomm ELF with a hash segment inside it, and whose segment files are all present in the same directory with
the sizes the program headers state, it writes one member ``<name>.mbn`` that is the ELF with every segment at its file
offset (gaps zero). The existing ``qcom-mbn-elf`` handler then opens it like a whole image and compares every segment
with the hash table. The parts stay where they are, marked ``set_member_of``. A set with a missing or differently sized
segment file is not joined and the reason is reported.
"""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path
from typing import Callable

from ..base import Entry, NotThisFormat, read_at
from .soc_qcom import HDR40, MAX_HASH_SEG, Mbn, find_hash_segment, read_elf

MAX_MDT = 1 << 20
MAX_JOINED = 1 << 30
MAX_SETS = 256
MAX_GAP_FLOOR = 64 << 20  # zero fill between segments: a set may leave this much, or MAX_GAP_RATIO times its data,
MAX_GAP_RATIO = 16
MAX_GAP_TOTAL = 256 << 20  # and all the sets of one container together this much
SEGMENT = re.compile(r"\.b(\d{2})$", re.I)


def _joined_layout(mdt: Path, size: int, files: dict[str, Entry], stem: str):
    """(pieces, joined size, reason it cannot be joined). A piece is (file offset, member or None, slice of the ``.mdt``);
    an empty list with no reason means "not a Qualcomm split image"."""
    with open(mdt, "rb") as f:
        try:
            _end, phdrs = read_elf(f, 0, size)
            hi = find_hash_segment(phdrs, 1 << 40)
            head = phdrs[0]
            if hi is None or hi == 0 or head["offset"] != 0 or head["filesz"] + phdrs[hi]["filesz"] != size:
                return [], 0, None  # the .mdt is not "ELF header segment, then hash segment"
            if phdrs[hi]["filesz"] > MAX_HASH_SEG or phdrs[hi]["filesz"] < HDR40:
                return [], 0, None
            Mbn(read_at(f, head["filesz"], phdrs[hi]["filesz"]))
        except (NotThisFormat, OSError, ValueError, KeyError, IndexError):
            return [], 0, None
    pieces: list[tuple[int, Entry | None, tuple[int, int]]] = [(0, None, (0, head["filesz"])),
                                                              (phdrs[hi]["offset"], None, (head["filesz"], phdrs[hi]["filesz"]))]
    for i, p in enumerate(phdrs):
        if i in (0, hi) or p["filesz"] == 0:
            continue
        if i > 99:
            return [], 0, "more than 100 program headers"
        member = files.get(f"{stem}.b{i:02d}")
        if member is None:
            return [], 0, f"segment file {stem}.b{i:02d} is missing"
        if (member.size or 0) != p["filesz"]:
            return [], 0, f"{stem}.b{i:02d} is {member.size} bytes, the program header says {p['filesz']}"
        pieces.append((p["offset"], member, (0, p["filesz"])))
    pieces.sort(key=lambda t: t[0])
    for (a, _x, (_s, la)), (b, _y, _z) in zip(pieces, pieces[1:]):
        if a + la > b:
            return [], 0, "segments overlap"
    last = pieces[-1]
    return pieces, last[0] + last[2][1], None


def join_entries(entries: list[Entry], blob_path: Callable[[str], Path], store, max_bytes: int | None = None,
                 ) -> tuple[list[Entry], list[str]]:
    """One ``<name>.mbn`` for every ``.mdt`` whose segment files are all present."""
    new: list[Entry] = []
    warns: list[str] = []
    by_dir: dict[str, dict[str, Entry]] = {}
    for e in entries:
        if e.kind == "file" and e.sha256 and (SEGMENT.search(e.rel) or e.rel.lower().endswith(".mdt")):
            by_dir.setdefault(e.rel.rpartition("/")[0], {})[e.rel.rpartition("/")[2].lower()] = e
    taken = {e.rel for e in entries}
    sets = gaps = 0
    for d in sorted(by_dir):
        files = by_dir[d]
        pre = f"{d}/" if d else ""
        for lname in sorted(files):
            e = files[lname]
            if not lname.endswith(".mdt") or not 64 <= (e.size or 0) <= MAX_MDT:
                continue
            if sets >= MAX_SETS:
                warns.append("more than 256 split images: the rest are not joined")
                return new, warns
            stem = e.rel.rpartition("/")[2][:-4]
            try:
                pieces, total, why = _joined_layout(blob_path(e.sha256), e.size, files, stem.lower())
            except OSError:
                continue
            if why:
                warns.append(f"{e.rel}: split image not joined: {why}")
                continue
            if not pieces:
                continue
            rel = f"{pre}{stem}.mbn"
            if rel in taken or total > MAX_JOINED or (max_bytes is not None and total > max_bytes):
                warns.append(f"{e.rel}: split image not joined ({'name taken' if rel in taken else f'{total} bytes over the budget'})")
                continue
            # the gaps between the segments are written as zeros and hashed: a program header can place a 100-byte
            # segment 1 GiB in, so the gap is bounded per set (relative to the data) and over the whole container
            data = sum(ln for _o, _m, (_s, ln) in pieces)
            gap = total - data
            if gap > max(MAX_GAP_FLOOR, MAX_GAP_RATIO * data) or gaps + gap > MAX_GAP_TOTAL:
                warns.append(f"{e.rel}: split image not joined (its segments leave {gap} bytes of gaps between them)")
                continue
            gaps += gap
            sets += 1
            sha, size = _write(blob_path(e.sha256), pieces, total, blob_path, store)
            e.meta["set_member_of"] = rel
            members = [m for _o, m, _s in pieces if m is not None]
            for m in members:
                m.meta["set_member_of"] = rel
            new.append(Entry(rel, "file", sha256=sha, size=size,
                             meta={"joined_from": [e.rel] + [m.rel for m in members], "split_kind": "qcom-mdt"}))
            taken.add(rel)
    return new, warns


def _write(mdt: Path, pieces, total: int, blob_path, store) -> tuple[str, int]:
    fd, tmp = tempfile.mkstemp(dir=store.tmp)
    try:
        with os.fdopen(fd, "wb") as out:
            for off, member, (start, length) in pieces:
                out.seek(off)
                with open(mdt if member is None else blob_path(member.sha256), "rb") as f:
                    f.seek(start)
                    while length > 0:
                        chunk = f.read(min(length, 1 << 20))
                        if not chunk:
                            raise OSError("short read")
                        out.write(chunk)
                        length -= len(chunk)
            out.truncate(total)
        with open(tmp, "rb") as f:
            return store.put_stream(f)
    finally:
        Path(tmp).unlink(missing_ok=True)


HANDLERS: list = []