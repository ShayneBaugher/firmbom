"""Android sparse images that are cut into several files (fastboot ``sparsechunk.N``, Qualcomm package parts), joined.

``fastboot`` and the factory packages built for it split a partition image that is larger than the device's download
buffer into several sparse files (``simg2simg``; AOSP ``system/core/libsparse``). Each part is a complete sparse image of
the whole partition: the same block size and block count, a DONT_CARE chunk over the blocks the earlier parts hold,
then its own RAW/FILL chunks, then DONT_CARE to the end. ``and_sparse.py`` expands one part on its own. This module
expands the set: the data ranges of all parts are placed at their block numbers in one image, ``<name>.raw``.

What is checked before anything is joined (a set that fails a check is not joined, and says why):

* every part is a sparse image with the same block size and the same total block count;
* the parts are numbered without a gap (``X_sparsechunk.0 ... .N``, starting at 0 or 1);
* no two data ranges (RAW or FILL) of the set cover the same block;
* every RAW chunk lies inside its file;
* the filler between data ranges stays within the same bound ``and_sparse`` applies (64 x the RAW bytes or 256 MiB).

The result is the image ``simg2img`` writes when it reads the parts in order. CRC32 chunks of a part are not carried
over (they cover the part's own expansion, not the joined image).

Three ways in, all joining through :func:`join_parts`:

* ``SparseSet`` (handler): the input is ``X_sparsechunk.N``; the engine offers the names of the files beside it
  (``sibling_pattern``); the set is joined and the engine recurses into the image. When the set is not complete the part
  is expanded alone as before (``and_sparse``), with a warning that names what is missing.
* :func:`join_entries`: the engine's member hook (``Engine._sibling_entries``): a directory of a scanned tree, an
  archive or a package that holds the parts. Sets named by the parts' file names, and sets named by a Firehose
  ``rawprogram*.xml`` in the same directory (several ``sparse="true"`` programs of one label, in XML order).
* ``eng4_rawprogram`` (handler) uses :func:`join_parts` for the package a ``rawprogram`` file names.
"""

from __future__ import annotations

import contextlib
import os
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

from ..base import CHUNK, Entry, ExtractContext, Handler, LimitExceeded, Match, NotThisFormat, read_at
from .partitions import GenReader, budget, safe_name

MAGIC = 0xED26FF3A
RAW, FILL, DONT_CARE, CRC = 0xCAC1, 0xCAC2, 0xCAC3, 0xCAC4
MAX_CHUNKS = 1 << 20  # per part
MAX_PARTS = 4096
FILL_RATIO = 64
FILL_SLACK = 256 << 20
MAX_SETS = 256

_CHUNK_NAME = re.compile(r"^(?P<stem>.*sparsechunk)\.(?P<n>\d{1,6})$", re.I)


class JoinError(Exception):
    """The parts cannot be joined into one verifiable image (the message says why)."""


@dataclass
class Part:
    path: Path
    size: int
    blk: int
    blocks: int
    ranges: list[tuple[int, int, str, Any]] = field(default_factory=list)  # (start block, blocks, "raw"|"fill", pos | word)
    crc_chunks: int = 0


def parse_part(path: Path, tick: Callable[[], None] | None = None) -> Part:
    """The chunk table of one part: block size, block count, and where its RAW and FILL ranges are."""
    size = path.stat().st_size
    with open(path, "rb") as f:
        hdr = read_at(f, 0, 28)
        if len(hdr) < 28 or struct.unpack_from("<I", hdr, 0)[0] != MAGIC:
            raise JoinError(f"{path.name} is not an Android sparse image")
        major, _minor, fhs, chs, blk, blocks, chunks, _csum = struct.unpack_from("<HHHHIIII", hdr, 4)
        if major != 1 or fhs < 28 or chs < 12 or blk == 0 or blk % 4 or blk > (1 << 24) or blocks == 0:
            raise JoinError(f"{path.name}: sparse header not valid")
        if chunks == 0 or chunks > MAX_CHUNKS:
            raise JoinError(f"{path.name}: {chunks} chunks")
        part = Part(path, size, blk, blocks)
        pos, at = fhs, 0
        for _ in range(chunks):
            if tick is not None:
                tick()
            raw = read_at(f, pos, 12)
            if len(raw) < 12:
                raise JoinError(f"{path.name} is truncated in its chunk table")
            ctype, _res, csz, tsz = struct.unpack("<HHII", raw)
            if tsz < chs or pos + tsz > size or at + (0 if ctype == CRC else csz) > blocks:
                raise JoinError(f"{path.name}: chunk at {pos:#x} outside the file or the image")
            data = pos + chs
            if ctype == RAW:
                if csz == 0 or tsz - chs != csz * blk:
                    raise JoinError(f"{path.name}: RAW chunk at {pos:#x} has inconsistent size")
                part.ranges.append((at, csz, "raw", data))
            elif ctype == FILL:
                if csz == 0 or tsz != chs + 4:
                    raise JoinError(f"{path.name}: FILL chunk at {pos:#x} has inconsistent size")
                part.ranges.append((at, csz, "fill", read_at(f, data, 4)))
            elif ctype == DONT_CARE:
                if tsz != chs:
                    raise JoinError(f"{path.name}: DONT_CARE chunk at {pos:#x} has inconsistent size")
            elif ctype == CRC:
                part.crc_chunks += 1
                csz = 0
            else:
                raise JoinError(f"{path.name}: unknown chunk type {ctype:#x}")
            at += csz
            pos += tsz
    if not part.ranges:
        raise JoinError(f"{path.name} holds no data")
    return part


@dataclass
class Plan:
    blk: int
    blocks: int  # blocks written (the empty tail after the last data range is not)
    total_blocks: int  # blocks the parts' headers claim
    raw_bytes: int
    ranges: list[tuple[int, int, str, Any, int]]  # (start, blocks, kind, pos | word, part index)


def plan_join(parts: list[Part]) -> Plan:
    if len(parts) < 2:
        raise JoinError("a set has at least two parts")
    first = parts[0]
    for p in parts[1:]:
        if (p.blk, p.blocks) != (first.blk, first.blocks):
            raise JoinError(f"{p.path.name} has block size {p.blk} and {p.blocks} blocks, "
                            f"{first.path.name} has {first.blk} and {first.blocks}")
    ranges = sorted(((s, n, k, v, i) for i, p in enumerate(parts) for s, n, k, v in p.ranges),
                    key=lambda r: (r[0], r[1], r[4]))
    end = 0
    for s, n, _k, _v, i in ranges:
        if s < end:
            raise JoinError(f"{parts[i].path.name} has data at block {s}, which an earlier range of the set covers")
        end = s + n
    raw = sum(n for _s, n, k, _v, _i in ranges if k == "raw") * first.blk
    out = end * first.blk
    if out - raw > max(FILL_SLACK, FILL_RATIO * raw):
        raise JoinError(f"the joined image would hold {out - raw} bytes of filler around {raw} bytes of data")
    return Plan(first.blk, end, first.blocks, raw, ranges)


def iter_joined(plan: Plan, parts: list[Part], tick: Callable[[], None] | None = None) -> Iterator[bytes]:
    """The joined image, piece by piece. Opens each part once; closes them when the stream ends."""
    with contextlib.ExitStack() as stack:
        files = [stack.enter_context(open(p.path, "rb")) for p in parts]
        pos = 0
        zero = bytes(CHUNK)
        for start, n, kind, v, i in plan.ranges:
            gap = (start - pos) * plan.blk
            while gap > 0:
                piece = min(CHUNK, gap)
                yield zero[:piece]
                gap -= piece
            left = n * plan.blk
            if kind == "raw":
                f = files[i]
                f.seek(v)
                while left > 0:
                    if tick is not None:
                        tick()
                    buf = f.read(min(CHUNK, left))
                    if not buf:
                        raise JoinError(f"{parts[i].path.name} ended inside a RAW chunk")
                    yield buf
                    left -= len(buf)
            else:
                unit = v * (CHUNK // 4)
                while left > 0:
                    yield unit[:min(CHUNK, left)]
                    left -= min(CHUNK, left)
            pos = start + n


def join_parts(paths: list[Path], tick: Callable[[], None] | None = None) -> tuple[Plan, list[Part], Iterator[bytes]]:
    parts = [parse_part(p, tick) for p in paths]
    plan = plan_join(parts)
    return plan, parts, iter_joined(plan, parts, tick)


def describe(plan: Plan, parts: list[Part], names: list[str]) -> dict[str, Any]:
    return {"parts": names, "block_size": plan.blk, "blocks": plan.total_blocks, "blocks_written": plan.blocks,
            "data_ranges": len(plan.ranges), "raw_bytes": plan.raw_bytes,
            "crc_chunks_dropped": sum(p.crc_chunks for p in parts)}


# ------------------------------------------------------------------------------------------- naming
def chunk_sets(names: list[str]) -> dict[str, list[str]]:
    """Part names grouped by stem, each in numeric order (names not shaped ``X.sparsechunk.N`` are ignored)."""
    groups: dict[str, dict[int, str]] = {}
    for name in sorted(names):
        m = _CHUNK_NAME.match(name)
        if m:
            groups.setdefault(m["stem"], {})[int(m["n"])] = name
    return {stem: [parts[i] for i in sorted(parts)] for stem, parts in sorted(groups.items())}


def contiguous(names: list[str]) -> str | None:
    """Why a numbered set has a gap (None when it runs without one from 0 or 1)."""
    nums = sorted(int(_CHUNK_NAME.match(n)["n"]) for n in names)  # type: ignore[index]
    if nums[0] not in (0, 1):
        return f"the set starts at part {nums[0]}"
    for want, got in enumerate(nums, nums[0]):
        if want != got:
            return f"part {want} is missing"
    return None


def joined_name(stem: str) -> str:
    base = re.sub(r"[._-]*sparsechunk$", "", stem, flags=re.I)
    base = re.sub(r"\.img$", "", base, flags=re.I)
    return (safe_name(base, "sparsechunk") if base else "sparsechunk") + ".raw"


def _sibling_pattern(name: str) -> str | None:
    m = _CHUNK_NAME.match(name)
    return (re.escape(m["stem"]) + r"\.\d{1,6}") if m else None


# ------------------------------------------------------------------------------------------ handler
class SparseSet(Handler):
    name = "android-sparse-set"
    fmt = "android-sparse"
    uses_source_name = True
    magics = [(0, struct.pack("<I", MAGIC))]
    priority = 71  # above and_sparse (70), which this falls back to
    carvable = False
    sibling_pattern = staticmethod(_sibling_pattern)

    def probe(self, f, offset, size):
        if offset != 0 or not isinstance(getattr(f, "name", None), str):
            return None
        if not _CHUNK_NAME.match(os.path.basename(f.name)):
            return None
        hdr = read_at(f, 0, 12)
        if len(hdr) < 12 or struct.unpack_from("<I", hdr, 0)[0] != MAGIC:
            return None
        return self.match(0, None)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        from .and_sparse import AndroidSparse
        src = Path(src)
        names = [n for n in m.info.get("siblings", ()) if isinstance(n, str)]
        sm = _CHUNK_NAME.match(src.name)
        stem = sm["stem"] if sm else ""
        group = chunk_sets(names + [src.name]).get(stem, [])
        why = None
        if len(group) < 2:
            why = "no other part of the set is beside the file"
        else:
            why = contiguous(group)
        if why is None:
            try:
                plan, parts, gen = join_parts([src.parent / n for n in group], ctx.check)
                if plan.blocks * plan.blk > budget(ctx):
                    raise LimitExceeded(f"sparse set expands to {plan.blocks * plan.blk} bytes, beyond the output budget")
                ctx.meta["sparse_set"] = describe(plan, parts, group)
                ctx.add_file(joined_name(stem), GenReader(gen))
                return
            except JoinError as e:
                why = str(e)
        if len(group) >= 2:
            ctx.warn(f"sparse set {stem}: not joined: {why}; this part is expanded alone")
        else:
            ctx.meta["sparse_set_missing"] = why
        AndroidSparse().extract(src, offset, length, ctx, m)


# ------------------------------------------------------------------------------------- member hook
def is_sparse(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == struct.pack("<I", MAGIC)
    except OSError:
        return False


def _store_joined(store, plan: Plan, parts: list[Part], max_bytes: int | None) -> tuple[str, int]:
    out = plan.blocks * plan.blk
    if max_bytes is not None and out > max_bytes:
        raise JoinError(f"joined size {out} exceeds the budget {max_bytes}")
    return store.put_stream(GenReader(iter_joined(plan, parts)))


def join_entries(entries: list[Entry], blob_path: Callable[[str], Path], store, max_bytes: int | None = None,
                 ) -> tuple[list[Entry], list[str]]:
    """Joined images for the sparse part sets among a container's ``entries`` (named by ``sparsechunk.N``, or by the
    ``rawprogram*.xml`` of the same directory). Returns (new file entries beside the parts, warnings); the parts stay."""
    from . import eng4_rawprogram
    by_dir: dict[str, dict[str, Entry]] = {}
    hot: set[str] = set()  # directories with a name that can be part of a set (almost never any: this runs per container)
    for e in entries:
        if e.kind == "file" and e.sha256:
            d, _, base = e.rel.rpartition("/")
            by_dir.setdefault(d, {})[base] = e
            low = base.lower()
            if "sparsechunk" in low or low.startswith("rawprogram"):
                hot.add(d)
    if not hot:
        return [], []
    taken = {e.rel for e in entries}
    new: list[Entry] = []
    warns: list[str] = []
    sets = 0
    for d in sorted(hot):
        files = by_dir[d]
        pre = f"{d}/" if d else ""
        wanted: list[tuple[str, str, list[str]]] = []  # (joined file name, how it is named, part names)
        used: set[str] = set()
        for label, group in eng4_rawprogram.sparse_groups(files, blob_path):
            wanted.append((safe_name(label, "image") + ".raw", "rawprogram", group))
            used.update(group)
        for stem, group in chunk_sets(list(files)).items():
            if len(group) < 2:
                continue
            if used.intersection(group):
                continue
            why = contiguous(group)
            if why is not None:
                warns.append(f"{pre}{stem}: sparse set not joined: {why}")
                continue
            if len(group) >= 2 and all(is_sparse(blob_path(files[n].sha256)) for n in group):
                wanted.append((joined_name(stem), "name", group))
        for joined, how, group in wanted:
            rel = pre + joined
            if rel in taken:
                continue
            sets += 1
            if sets > MAX_SETS:
                warns.append("too many sparse part sets; the rest are not joined")
                return new, warns
            try:
                plan, parts, _ = join_parts([blob_path(files[n].sha256) for n in group])
                sha, size = _store_joined(store, plan, parts, max_bytes)
            except JoinError as ex:
                warns.append(f"{pre}{group[0]}: sparse set not joined: {ex}")
                continue
            info = describe(plan, parts, [pre + n for n in group])
            new.append(Entry(rel, "file", sha256=sha, size=size, meta={"joined_from": info["parts"], "split_kind": "sparse",
                                                                     "sparse_set": info, "named_by": how}))
            taken.add(rel)
    return new, warns


HANDLERS = [SparseSet]
