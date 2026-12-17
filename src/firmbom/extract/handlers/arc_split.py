"""Split and multi-part archives: numbered parts joined back into the archive they were cut from.

Conventions read (the part files sit side by side in one directory):

* ``X.001 X.002 ...`` (7-Zip volumes, HJSplit, ``split -d -a 3``): the parts concatenated are ``X``.
* ``X.part-aa X.part-ab ...`` and ``X.<ext>.aa X.<ext>.ab ...`` (``split`` default suffixes): same.
* ``X.z01 X.z02 ... X.zip`` (Info-ZIP / PKWARE spanned zip): the parts are *disks*. Each central-directory entry names
  the disk its local header is on and the offset inside that disk, so the plain concatenation is not a zip. The
  central directory is rewritten with absolute offsets and disk numbers zero (APPNOTE.TXT 4.3.12, 4.3.16); the data
  bytes are untouched. Zip64 spanned sets are named and left closed (not verified).
* Old RAR volumes ``X.rar X.r00 ...`` and ``X.partNN.rar``: the RAR handler follows them itself; concatenating
  RAR volumes does not make a RAR, so nothing is joined here.

Joining is exact byte concatenation (or the central-directory rewrite above); the result is then opened by the
ordinary handler for its format, whose own checks (zip and 7z CRCs, gzip trailer) verify it. A set with a missing part
is never joined: it is reported.

Two ways in:

* ``ArcSplit`` (handler): the first part is read from disk under its real name, as ``firmbom scan x.7z.001`` does.
  The probe looks at the directory once to decide; the join itself uses the names the engine lists
  (``sibling_pattern``: plain files beside the input, no links, bounded), so a link in the directory is never read.
  It emits the joined archive as one member and the engine recurses into it.
* ``join_entries``: the engine's hook for a container whose members include parts (an unpacked vendor release, a
  scanned directory), where the files are blobs without their names on disk.

Sources: 7-Zip volume naming (7-zip.org help, "-v"), APPNOTE.TXT (PKWARE) sections 4.3.12 / 8.0 (spanning), coreutils
``split`` documentation.
"""

from __future__ import annotations

import os
import re
import shutil
import struct
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from ..base import Entry, ExtractContext, Handler, Match, NotThisFormat

MAX_PARTS = 100_000
MAX_DIR_SCAN = 200_000
MAX_CD_BYTES = 256 << 20

_NUM = re.compile(r"^(?P<stem>.+)\.(?P<n>\d{3,})$")
_ALPHA_PART = re.compile(r"^(?P<stem>.+)\.part[-_](?P<s>[a-z]{2,3})$")
_ALPHA_EXT = re.compile(r"^(?P<stem>.+\.(?:zip|7z|tar|gz|tgz|bz2|xz|zst|lz4|img|bin|iso|cpio|squashfs|ubi))\.(?P<s>[a-z]{2})$",
                        re.I)
# Two-digit parts (``X.gz.01 X.gz.02``, ``split -d -a 2``, some vendor tools) are taken only after a compressed-archive or
# image extension, so that ``libfoo.so.01`` or ``data.12`` are not read as part sets. A set starts at 00 or 01.
_NUM2 = re.compile(r"^(?P<stem>.+\.(?:gz|tgz|bz2|xz|zst|lz4|lzma|7z|tar|img|bin|iso|cpio|squashfs|ubi|rar|zip))\.(?P<n>\d{2})$",
                   re.I)
_ZIPPART = re.compile(r"^(?P<stem>.+)\.z(?P<n>\d{2,})$", re.I)
_ZIPLAST = re.compile(r"^(?P<stem>.+)\.zip$", re.I)


class JoinError(Exception):
    """The parts cannot be joined into a verifiable stream (the message says why)."""


@dataclass
class PartSet:
    joined: str  # name of the joined file
    kind: str  # numeric | alpha | zip
    parts: list[str] = field(default_factory=list)  # names in order
    problems: list[str] = field(default_factory=list)  # why the set is not joinable (gap, one part ...)

    @property
    def ok(self) -> bool:
        return not self.problems and len(self.parts) >= 2


def _alpha_index(s: str) -> int:
    n = 0
    for c in s:
        n = n * 26 + (ord(c) - 97)
    return n


def find_sets(names: Iterable[str]) -> list[PartSet]:
    """Part sets among the file names of one directory. Names are returned in directory-independent order
    (sorted by joined name), so the result does not depend on listing order."""
    nums: dict[tuple[str, str], dict[int, str]] = {}
    for name in sorted(names):
        for kind, rx in (("numeric", _NUM), ("numeric2", _NUM2), ("alpha", _ALPHA_PART), ("alpha", _ALPHA_EXT), ("zip", _ZIPPART)):
            m = rx.match(name)
            if not m:
                continue
            if kind in ("numeric", "numeric2"):
                idx = int(m["n"])
                if m["stem"].lower().endswith(".part") or _ZIPPART.match(m["stem"]):
                    continue
            elif kind == "alpha":
                idx = _alpha_index(m["s"])
            else:
                idx = int(m["n"])
            nums.setdefault((kind, m["stem"]), {})[idx] = name
            break
    sets: list[PartSet] = []
    lower = {n.lower(): n for n in names}
    for (kind, stem), parts in sorted(nums.items()):
        if kind == "zip":
            last = lower.get((stem + ".zip").lower())
            if last is None:
                continue
            first, joined = 1, stem + ".joined.zip"
        else:
            first = 1 if kind == "numeric" else 0
            if kind == "numeric2":
                first = 0 if 0 in parts else 1
            joined = stem
        order = sorted(parts)
        ps = PartSet(joined, "numeric" if kind == "numeric2" else kind)
        want = first
        for i in order:
            while want < i:
                ps.problems.append(f"missing part {want}")
                want += 1
                if len(ps.problems) > 8:
                    break
            if len(ps.problems) > 8:
                break
            ps.parts.append(parts[i])
            want = i + 1
        if order and order[0] != first:
            ps.problems.append(f"set does not start at part {first}")
        if kind == "zip":
            ps.parts.append(last)
        if len(ps.parts) < 2:
            continue
        sets.append(ps)
    return sets


# --------------------------------------------------------------------------------------------------- joining
def _copy(src: Path, out, length: int | None = None) -> None:
    with open(src, "rb") as f:
        if length is None:
            shutil.copyfileobj(f, out, 1 << 20)
        else:
            out.write(f.read(length))


def _zip_last_disk(path: Path, nparts: int, starts: list[int], skip: int) -> tuple[int, bytes, int]:
    """For the last disk of a spanned zip: (offset where its central directory begins, the rewritten central
    directory plus end record, entry count)."""
    size = path.stat().st_size
    with open(path, "rb") as f:
        tail_len = min(size, 65557)
        f.seek(size - tail_len)
        tail = f.read(tail_len)
        i = tail.rfind(b"PK\x05\x06")
        while i >= 0:
            if len(tail) - i >= 22 and i + 22 + struct.unpack_from("<H", tail, i + 20)[0] == len(tail):
                break
            i = tail.rfind(b"PK\x05\x06", 0, i)
        if i < 0:
            raise JoinError("the last part has no end-of-central-directory record")
        (_, disk, cd_disk, n_here, n_total, cd_size, cd_off, clen) = struct.unpack_from("<4sHHHHIIH", tail, i)
        comment = tail[i + 22:i + 22 + clen]
        if i >= 20 and tail[i - 20:i - 16] == b"PK\x06\x07":
            raise JoinError("zip64 spanned archive: named, not joined (not verified)")
        if 0xFFFF in (n_here, n_total, disk) or 0xFFFFFFFF in (cd_size, cd_off):
            raise JoinError("zip64 spanned archive: named, not joined (not verified)")
        if disk != nparts - 1 or cd_disk != disk:
            raise JoinError(f"end record says disk {disk} (central directory on disk {cd_disk}), "
                            f"but the set has {nparts} parts")
        if cd_size > MAX_CD_BYTES or cd_off + cd_size > size:
            raise JoinError("central directory outside the last part")
        f.seek(cd_off)
        cd = f.read(cd_size)
    if len(cd) != cd_size:
        raise JoinError("central directory truncated")
    out = bytearray()
    pos, n = 0, 0
    while pos < len(cd):
        if cd[pos:pos + 4] != b"PK\x01\x02" or pos + 46 > len(cd):
            raise JoinError("bad central-directory entry")
        nl, el, cl, dsk = struct.unpack_from("<HHHH", cd, pos + 28)
        lho = struct.unpack_from("<I", cd, pos + 42)[0]
        end = pos + 46 + nl + el + cl
        if end > len(cd):
            raise JoinError("central-directory entry past its end")
        if dsk == 0xFFFF or lho == 0xFFFFFFFF:
            raise JoinError("zip64 entry in a spanned archive: named, not joined (not verified)")
        if dsk >= nparts:
            raise JoinError(f"entry on disk {dsk} but the set has {nparts} parts")
        new = starts[dsk] + lho - skip
        if new >= 0xFFFFFFFF:
            raise JoinError("joined archive needs zip64 offsets: named, not joined (not verified)")
        ent = bytearray(cd[pos:end])
        struct.pack_into("<H", ent, 34, 0)
        struct.pack_into("<I", ent, 42, new)
        out += ent
        pos = end
        n += 1
    if n != n_total:
        raise JoinError(f"central directory holds {n} entries, end record says {n_total}")
    new_cd_off = starts[-1] + cd_off - skip
    if new_cd_off >= 0xFFFFFFFF:
        raise JoinError("joined archive needs zip64 offsets: named, not joined (not verified)")
    eocd = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, n, n, len(out), new_cd_off, len(comment)) + comment
    return cd_off, bytes(out) + eocd, n


def join_parts(kind: str, paths: list[Path], dest: Path, max_bytes: int | None = None) -> int:
    """Write the joined archive of ``paths`` (in order) to ``dest``; return its size."""
    sizes = [p.stat().st_size for p in paths]
    total = sum(sizes)
    if max_bytes is not None and total > max_bytes:
        raise JoinError(f"joined size {total} exceeds the budget {max_bytes}")
    starts = [0]
    for s in sizes[:-1]:
        starts.append(starts[-1] + s)
    with open(dest, "wb") as out:
        if kind == "zip":
            with open(paths[0], "rb") as f0:
                skip = 4 if f0.read(4) in (b"PK\x07\x08", b"PK00") else 0  # the spanning marker precedes the data
            cd_start, tailbytes, _ = _zip_last_disk(paths[-1], len(paths), starts, skip)
            for i, p in enumerate(paths[:-1]):
                with open(p, "rb") as f:
                    f.seek(skip if i == 0 else 0)
                    shutil.copyfileobj(f, out, 1 << 20)
            _copy(paths[-1], out, cd_start)
            out.write(tailbytes)
        else:
            for p in paths:
                _copy(p, out)
    return dest.stat().st_size


def _size_warnings(kind: str, paths: list[Path]) -> list[str]:
    if kind == "zip":
        return []
    sizes = [p.stat().st_size for p in paths]
    if len(set(sizes[:-1])) > 1:
        return ["parts differ in size: not a plain split set"]
    if sizes[-1] > sizes[0]:
        return ["the last part is larger than the first"]
    return []


# ----------------------------------------------------------------------------------------------- engine hook
def join_entries(entries: list[Entry], blob_path: Callable[[str], Path], store, max_bytes: int | None = None,
                 ) -> tuple[list[Entry], list[str]]:
    """Joined files for every complete part set among a container's ``entries``.

    ``blob_path(sha256)`` gives a stored member's file; ``store`` is the BlobStore that receives the joined file.
    Returns (new file entries named like the joined archive in the parts' directory, warnings). The parts stay."""
    by_dir: dict[str, dict[str, Entry]] = {}
    for e in entries:
        if e.kind == "file" and e.sha256:
            d, _, base = e.rel.rpartition("/")
            by_dir.setdefault(d, {})[base] = e
    new: list[Entry] = []
    warns: list[str] = []
    taken = {e.rel for e in entries}
    for d in sorted(by_dir):
        files = by_dir[d]
        for ps in find_sets(files):
            where = f"{d + '/' if d else ''}{ps.joined}"
            if not ps.ok:
                warns.append(f"{where}: part set not joined: {'; '.join(ps.problems) or 'one part'}")
                continue
            rel = f"{d}/{ps.joined}" if d else ps.joined
            if rel in taken:
                continue
            paths = [blob_path(files[n].sha256) for n in ps.parts]
            fd, tmp = tempfile.mkstemp(dir=store.tmp)
            os.close(fd)
            try:
                join_parts(ps.kind, paths, Path(tmp), max_bytes)
                with open(tmp, "rb") as f:
                    sha, size = store.put_stream(f)
            except JoinError as e:
                warns.append(f"{where}: part set not joined: {e}")
                continue
            finally:
                Path(tmp).unlink(missing_ok=True)
            new.append(Entry(rel, "file", sha256=sha, size=size,
                             meta={"joined_from": [f"{d + '/' if d else ''}{n}" for n in ps.parts],
                                   "split_kind": ps.kind}))
            taken.add(rel)
    return new, warns


# --------------------------------------------------------------------------------------------------- handler
def _first_part_name(name: str) -> bool:
    """Whether a file name is the first part of some convention (checked before the directory is listed)."""
    m = _NUM.match(name)
    if m and int(m["n"]) == 1:
        return True
    m = _NUM2.match(name)
    if m and int(m["n"]) in (0, 1):
        return True
    m = _ALPHA_PART.match(name) or _ALPHA_EXT.match(name)
    if m and _alpha_index(m["s"]) == 0:
        return True
    m = _ZIPPART.match(name)
    return bool(m and int(m["n"]) == 1)


def _first_part_set(path: Path, siblings: Iterable[str] | None = None) -> PartSet | None:
    """The part set ``path`` begins, when it is that set's first part and the set is complete on disk."""
    if not _first_part_name(path.name):
        return None
    if siblings is None:
        prefix = path.name[:1].lower()
        names = []
        try:
            with os.scandir(path.parent) as it:
                for i, e in enumerate(it):
                    if i > MAX_DIR_SCAN:
                        break
                    if e.name[:1].lower() == prefix:
                        names.append(e.name)
        except OSError:
            return None
    else:
        names = list(siblings)
    for ps in find_sets(names):
        if ps.parts and ps.parts[0] == path.name and ps.ok:
            return ps
    return None


def _sibling_pattern(name: str) -> str | None:
    """Names beside the first part of a set that can belong to it (the handler's ``sibling_pattern``)."""
    if not _first_part_name(name):
        return None
    m = _NUM.match(name)
    if m:
        return re.escape(m["stem"]) + r"\.\d{3,}"
    m = _NUM2.match(name)
    if m:
        return re.escape(m["stem"]) + r"\.\d{2}"
    m = _ALPHA_PART.match(name)
    if m:
        return re.escape(m["stem"]) + r"\.part[-_][a-z]{2,3}"
    m = _ALPHA_EXT.match(name)
    if m:
        return re.escape(m["stem"]) + r"\.[a-z]{2}"
    m = _ZIPPART.match(name)
    return re.escape(m["stem"]) + r"\.(?:z\d{2,}|zip)" if m else None


class ArcSplit(Handler):
    name = "arc_split"
    fmt = "split-archive"
    uses_source_name = True
    carvable = False
    priority = 75
    sibling_pattern = staticmethod(_sibling_pattern)
    magics = [(0, b"PK\x03\x04"), (0, b"PK\x07\x08"), (0, b"7z\xbc\xaf\x27\x1c"), (0, b"\x1f\x8b\x08"),
              (0, b"BZh"), (0, b"\xfd7zXZ\x00"), (0, b"\x28\xb5\x2f\xfd"), (257, b"ustar")]

    def probe(self, f, offset, size):
        if offset != 0:
            return None
        name = getattr(f, "name", None)
        if not isinstance(name, str) or not os.path.isabs(name):
            return None
        f.seek(0)
        head = f.read(262)
        if not any(head[o:o + len(g)] == g for o, g in self.magics):
            return None
        ps = _first_part_set(Path(name))
        if ps is None:
            return None
        return self.match(0, size, joined=ps.joined, kind=ps.kind, parts=len(ps.parts))

    def extract(self, src: Path, offset: int, length, ctx: ExtractContext, m: Match):
        src = Path(src)
        listed = m.info.get("siblings")  # the engine's list (plain files beside the input, never links), minus the input
        ps = _first_part_set(src, None if listed is None else [*(n for n in listed if isinstance(n, str)), src.name])
        if ps is None:
            raise NotThisFormat("not the first part of a complete part set")
        paths = [src.parent / n for n in ps.parts]
        tmp = ctx.tempdir() / "joined"
        room = ctx.budget.file_room()[0]
        try:
            join_parts(ps.kind, paths, tmp, room)
        except JoinError as e:
            ctx.add_other(ps.joined, "split-archive")
            ctx.warn(f"split archive {ps.joined}: {e}")
            ctx.meta["split_parts"] = list(ps.parts)
            return
        for w in _size_warnings(ps.kind, paths):
            ctx.warn(f"split archive {ps.joined}: {w}")
        ctx.meta["split_parts"] = list(ps.parts)
        ctx.add_file(ps.joined, tmp)
        ctx.consumed = None


HANDLERS = [ArcSplit]
