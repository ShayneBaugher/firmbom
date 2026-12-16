"""Incremental, content-keyed cache of the corpus seed index (replaces ``bench.fuzz.g_magic_index`` for fuzzall).

``bench.fuzz`` caches one index keyed by the signature of the whole set of handler magics, so adding or changing any
handler's magic rescans every tuning image (about 9 minutes for 2.8 GB). Here the cache is per image and per magic:

  * an image is identified by the SHA-256 of its bytes (remembered by path, size and mtime, so the hash itself is
    computed once);
  * for each image the cache records which magics were scanned and the first 32 offsets of each that occurs;
  * a run scans only the (image, magic) pairs it has not seen, so a new handler costs one pass for its own magics and
    a repeat run costs nothing but reading the JSON.

The file lives under the bench data root (``D:\\firmbom-bench\\fuzz``), never in the repository."""

from __future__ import annotations

import hashlib
import json
import mmap
import os
from pathlib import Path
from typing import Any

CACHE_NAME = "seed-index-v2.json"
MAX_POSITIONS = 32
VERSION = 2


def file_sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _load(cache: Path) -> dict[str, Any]:
    try:
        c = json.loads(cache.read_text(encoding="utf-8"))
        if c.get("version") == VERSION:
            return c
    except (OSError, ValueError):
        pass
    return {"version": VERSION, "files": {}, "scans": {}}


def _scan(path: Path, magics: list[bytes]) -> dict[str, list[int]]:
    out: dict[str, list[int]] = {}
    if path.stat().st_size == 0:
        return out
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        for mg in magics:
            pos: list[int] = []
            i = mm.find(mg)
            while i >= 0 and len(pos) < MAX_POSITIONS:
                pos.append(i)
                i = mm.find(mg, i + 1)
            if pos:
                out[mg.hex()] = pos
    return out


def build_index(cache: Path, images: list[tuple[str, Path]], magics: list[bytes]) -> dict[str, dict[str, list[int]]]:
    """item name -> {magic hex: first offsets}, scanning only what ``cache`` does not hold. Writes ``cache``."""
    c = _load(cache)
    dirty = False
    result: dict[str, dict[str, list[int]]] = {}
    for name, path in sorted(images):
        st = path.stat()
        key = str(path)
        rec = c["files"].get(key)
        if not rec or rec.get("size") != st.st_size or rec.get("mtime_ns") != st.st_mtime_ns:
            rec = {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "sha": file_sha(path)}
            c["files"][key] = rec
            dirty = True
        scan = c["scans"].setdefault(rec["sha"], {"done": [], "pos": {}})
        done = set(scan["done"])
        todo = [mg for mg in magics if mg.hex() not in done]
        if todo:
            found = _scan(path, todo)
            scan["pos"].update(found)
            scan["done"] = sorted(done | {mg.hex() for mg in todo})
            dirty = True
        result[name] = {mg.hex(): scan["pos"][mg.hex()] for mg in magics if mg.hex() in scan["pos"]}
    if dirty:
        cache.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(c, sort_keys=True), encoding="utf-8")
        os.replace(tmp, cache)
    return result


def g_magic_index(root: Path) -> dict[str, dict[str, list[int]]]:
    """Drop-in for ``bench.fuzz.g_magic_index``: every registered handler magic over corpus G's tuning images."""
    from bench import fuzz as F
    from firmbom.extract.registry import handlers

    magics = sorted({mg for h in handlers() for _, mg in h.magics})
    return build_index(Path(root) / CACHE_NAME, F._g_tuning_images(), magics)
