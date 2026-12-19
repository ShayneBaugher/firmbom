"""Zstandard ``--patch-from`` frames among a container's members: opened against a sibling member.

A patch-from frame (``zstd --patch-from=REF FILE``, RFC 8878 frame, see ``codecs/zstd_patch.py``) can only be decoded
with the file it was made against. For an input scanned on its own, ``handlers/cod_frames.py`` looks at the files beside
it. Here the same is done for the members of an archive or file system: a member ``X.zst`` whose first frame needs
reference data is decoded against each other member of its directory (nearest names first, a bounded number), and the
one whose output satisfies the frame's content checksum is the reference. The decoded file is added as ``X`` (the patch
stays); nothing is added when no member proves to be the reference or the frame has no checksum.

``join_entries`` is the engine's member hook shape (``Engine._sibling_entries``): ``(entries, blob_path, store,
max_bytes) -> (new entries, warnings)``.
"""

from __future__ import annotations

import io
import os
import tempfile
from pathlib import Path
from typing import Callable

from ..base import Entry, Window, read_at
from ..codecs import CodecError, zstd_patch
from .cod_frames import (SKIP_HI, SKIP_LO, ZSTD_MAGIC, ZSTD_PATCH_MAX_FRAME, ZSTD_PATCH_TRIES, _by_similarity,
                         _first_real)

EXTS = (".zst", ".zstd", ".tzst")
MAX_PATCHES = 64  # patch frames looked at per container


def _first_frame(path: Path):
    """The first non-skippable frame of the file when it is a complete zstd frame that names no dictionary."""
    with open(path, "rb") as f:
        fr = _first_real(f, 0, os.path.getsize(path), ZSTD_MAGIC)
        if fr is None or fr.length is None or fr.dict_id or fr.length > ZSTD_PATCH_MAX_FRAME or not fr.checksum:
            return None
        return fr


def _reference_of(path: Path, fr, refs: list[tuple[str, Path]], out: Path, limit: int) -> str | None:
    """Name of the member whose bytes make the frame decode with a matching content checksum (output left in ``out``)."""
    with open(path, "rb") as f:
        if not zstd_patch.needs_reference(lambda: io.BufferedReader(Window(f, fr.pos, fr.length), 1 << 18),
                                          fr.window, fr.checksum):
            return None
        for name, ref in refs:
            try:
                data = ref.read_bytes()
            except OSError:
                continue
            try:
                with open(out, "wb") as o:
                    zstd_patch.decode_with_reference(
                        lambda: io.BufferedReader(Window(f, fr.pos, fr.length), 1 << 18), data,
                        max(fr.window, 1 << 10), o, lambda: None, limit)
                return name
            except CodecError:
                continue
    return None


def join_entries(entries: list[Entry], blob_path: Callable[[str], Path], store, max_bytes: int | None = None,
                 ) -> tuple[list[Entry], list[str]]:
    """One decoded member for every ``X.zst`` member that is a patch-from frame whose reference is a sibling member."""
    by_dir: dict[str, dict[str, Entry]] = {}
    for e in entries:
        if e.kind == "file" and e.sha256:
            d, _, base = e.rel.rpartition("/")
            by_dir.setdefault(d, {})[base] = e
    taken = {e.rel for e in entries}
    new: list[Entry] = []
    warns: list[str] = []
    tried = 0
    for d in sorted(by_dir):
        files = by_dir[d]
        pre = f"{d}/" if d else ""
        for base in sorted(files):
            e = files[base]
            if not base.lower().endswith(EXTS) or (e.size or 0) < 12 or tried >= MAX_PATCHES:
                continue
            path = blob_path(e.sha256)
            if read_at_head(path) != ZSTD_MAGIC.to_bytes(4, "little") and not _skippable(path):
                continue
            tried += 1
            fr = _first_frame(path)
            if fr is None:
                continue
            stem = base[:base.rfind(".")]
            rel = pre + (stem or base + ".out")
            if rel in taken:
                continue
            cands = [n for n in files if n != base and (files[n].size or 0) <= zstd_patch.MAX_WINDOW]
            refs = [(n, blob_path(files[n].sha256)) for n in _by_similarity(cands, base)[:ZSTD_PATCH_TRIES]]
            fd, name = tempfile.mkstemp(dir=store.tmp)
            os.close(fd)
            tmp = Path(name)
            try:
                got = _reference_of(path, fr, refs, tmp, max_bytes if max_bytes is not None else 1 << 40)
                if got is None:
                    continue
                with open(tmp, "rb") as f:
                    sha, size = store.put_stream(f)
            finally:
                tmp.unlink(missing_ok=True)
            files[got].meta["patch_reference_of"] = rel
            new.append(Entry(rel, "file", sha256=sha, size=size,
                             meta={"joined_from": [pre + base, pre + got], "zstd_patch_from": pre + got}))
            taken.add(rel)
    new.extend(_dictionary_members(by_dir, taken, blob_path, store, max_bytes))
    return new, warns


def _dictionary_members(by_dir, taken: set, blob_path, store, max_bytes) -> list[Entry]:
    """One decoded member for every ``X.zst`` member that is one complete frame needing a dictionary (a named id, or no id and
    no way to decode alone) whose dictionary is another member of its directory (cod15_zstddict)."""
    from .cod15_zstddict import resolve
    from .cod_frames import ZSTD_MAX_WINDOW, Zstd

    new: list[Entry] = []
    tried = 0
    for d in sorted(by_dir):
        files = by_dir[d]
        pre = f"{d}/" if d else ""
        for base in sorted(files):
            e = files[base]
            rel = pre + (base[:base.rfind(".")] or base + ".out")
            if not base.lower().endswith(EXTS) or (e.size or 0) < 12 or rel in taken or tried >= MAX_PATCHES:
                continue
            path = blob_path(e.sha256)
            if read_at_head(path) != ZSTD_MAGIC.to_bytes(4, "little"):
                continue
            tried += 1
            with open(path, "rb") as f:
                fr = _first_real(f, 0, os.path.getsize(path), ZSTD_MAGIC)
                if (fr is None or fr.length != os.path.getsize(path) or fr.length > ZSTD_PATCH_MAX_FRAME
                        or (not fr.dict_id and (not fr.checksum or Zstd()._ok_first(f, fr)))):
                    continue
                cands = [n for n in files if n != base]
                pairs = [(n, blob_path(files[n].sha256)) for n in _by_similarity(cands, base)]
                fd, name = tempfile.mkstemp(dir=store.tmp)
                os.close(fd)
                tmp = Path(name)
                try:
                    got = resolve(f, fr, pairs, tmp, max_bytes if max_bytes is not None else 1 << 40, lambda: None,
                                  ZSTD_MAX_WINDOW)
                    if got is None:
                        continue
                    with open(tmp, "rb") as g:
                        sha, size = store.put_stream(g)
                finally:
                    tmp.unlink(missing_ok=True)
            files[got].meta["zstd_dictionary_of"] = rel
            new.append(Entry(rel, "file", sha256=sha, size=size,
                             meta={"joined_from": [pre + base, pre + got], "zstd_dictionary": pre + got}))
            taken.add(rel)
    return new


def read_at_head(path: Path) -> bytes:
    try:
        with open(path, "rb") as f:
            return read_at(f, 0, 4)
    except OSError:
        return b""


def _skippable(path: Path) -> bool:
    h = read_at_head(path)
    return len(h) == 4 and SKIP_LO <= int.from_bytes(h, "little") <= SKIP_HI


HANDLERS: list = []  # no handler of its own: the member hook above, and cod_frames.Zstd for a lone input
