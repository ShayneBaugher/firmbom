"""EWF (E01 / S01) segment sets whose segments are members of another container (a zip, a tar, a disk image).

``disk_ewf.Ewf`` joins the later segments of a set only when they sit beside the first one on disk under their own
names. Inside a container the members are stored under their content hash, so the set is invisible to it. This module
is the container-level counterpart of ``arc_split.join_entries`` (same signature, same engine hook): for every
directory of the container's members it finds ``X.E01`` with ``X.E02`` ... following, stages the blobs under their
member names in a scratch directory, and runs the EWF reader on that set. The rebuilt raw image is returned as one
more member (``X.raw`` next to the segments, ``joined_from`` listing them); the segments stay.

The engine has to call ``join_entries`` next to the split-archive and OSTree joins (``Engine._sibling_entries``).
That call is not part of this change: this module is complete and tested on its own.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Callable

from ..base import Entry, ExtractContext, Limits, Match
from .disk_ewf import Ewf, _next_ext

MAX_SETS = 64


def _first_segments(files: dict[str, Entry]) -> list[str]:
    return sorted(n for n in files if len(Path(n).suffix) == 4 and Path(n).suffix[2:] == "01"
                  and Path(n).suffix[1].upper() in "ESL" and n.rsplit(".", 1)[0])


def _set_names(first: str, files: dict[str, Entry]) -> list[str]:
    names = [first]
    ext = Path(first).suffix
    stem = first[:-4]
    while len(names) < 2000:
        ext = _next_ext(ext)
        if ext is None or stem + ext not in files:
            break
        names.append(stem + ext)
    return names


def join_entries(entries: list[Entry], blob_path: Callable[[str], Path], store, max_bytes: int | None = None,
                 ) -> tuple[list[Entry], list[str]]:
    by_dir: dict[str, dict[str, Entry]] = {}
    for e in entries:
        if e.kind == "file" and e.sha256:
            d, _, base = e.rel.rpartition("/")
            by_dir.setdefault(d, {})[base] = e
    taken = {e.rel for e in entries}
    new: list[Entry] = []
    warns: list[str] = []
    sets = 0
    for d in sorted(by_dir):
        files = by_dir[d]
        for first in _first_segments(files):
            names = _set_names(first, files)
            if len(names) < 2:
                later = [n for n in files if n != first and n[:-4] == first[:-4] and n[-4:-2].upper() == first[-4:-2].upper()]
                if later:
                    warns.append(f"{d + '/' if d else ''}{first}: EWF set not joined: segment after "
                                 f"{names[-1]} is missing (found {sorted(later)})")
                continue  # a lone first segment is the ordinary EWF handler's
            sets += 1
            if sets > MAX_SETS:
                warns.append("too many EWF segment sets; the rest are not joined")
                return new, warns
            where = f"{d + '/' if d else ''}{first}"
            rel = f"{d}/{first[:-4]}.raw" if d else f"{first[:-4]}.raw"
            if rel in taken:
                continue
            try:
                got = _rebuild(names, files, blob_path, store, max_bytes)
            except Exception as ex:  # noqa: BLE001 - one set must not stop the others
                warns.append(f"{where}: EWF set not joined: {type(ex).__name__}: {ex}")
                continue
            if got is None:
                warns.append(f"{where}: EWF set not joined: the segments do not rebuild an image")
                continue
            entry, ctx_warnings = got
            new.append(Entry(rel, "file", sha256=entry.sha256, size=entry.size,
                             meta={"joined_from": [f"{d + '/' if d else ''}{n}" for n in names], "split_kind": "ewf"}))
            taken.add(rel)
            warns.extend(f"{where}: {w}" for w in ctx_warnings)
    return new, warns


def _rebuild(names, files, blob_path, store, max_bytes):
    stage = Path(tempfile.mkdtemp(dir=store.tmp))
    try:
        for n in names:
            src = blob_path(files[n].sha256)
            dst = stage / n
            try:
                os.link(src, dst)
            except OSError:
                shutil.copyfile(src, dst)
        limits = Limits()
        ctx = ExtractContext(store, limits, stage / "work", budget_bytes=max_bytes)
        (stage / "work").mkdir()
        h = Ewf()
        h.extract(stage / names[0], 0, None, ctx, Match("ewf", 0, None, "ewf", {}))
        raw = [e for e in ctx.entries.values() if e.kind == "file"]
        if len(raw) != 1:
            return None
        return raw[0], list(ctx.warnings)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
