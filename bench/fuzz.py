"""Coverage-guided fuzzing of one firmbom extraction handler (plan U7).

    python -m bench fuzz HANDLER|all --seconds N --seed S [--out DIR] [--hang-seconds 10] [--mem-mib 1024]

A campaign fuzzes one handler in a child process. The parent watches the child's heartbeat and exit status:
a hang or a crash kills only the child, the offending input is quarantined, and the child is restarted with the
queue, the edge set and the findings kept on disk.

Inputs are the handler's bytes at offset 0. Seeds are regions cut from corpus G tuning items and from
tests/fixtures; each is re-validated with the handler's probe at offset 0 before it is used. Mutants are capped
at MAX_INPUT bytes. Carved (non-zero offset) matches are not fuzzed here: the handler sees a whole input.

Coverage: sys.monitoring BRANCH events, for the handler's own module and for src/firmbom/extract (the decompression
helpers ship there, and analyze/textscan.py is the one helper the handlers use from outside it). A location is
reported once and then returns DISABLE, so after warm-up coverage costs almost nothing and the queue grows only
when an input reaches a new location (AFL-style, no hit counts).

Oracles. A finding is one file per distinct (kind, exception type, innermost firmbom or in-scope frame):
  hang      one input runs longer than --hang-seconds; the child's faulthandler dump names the frame
  memory    tracemalloc peak above --mem-mib for one input, or a MemoryError escaping the handler
  budget    output bytes over the container cap, or more entries than max_entries_per_container, with no
            LimitExceeded raised (the Budget should have stopped it)
  path      an entry path that is absolute or contains NUL, a backslash or "..", or a symlink target that is
            absolute, drive-lettered or escapes the extraction root (checked for non-filesystem handlers; a
            filesystem root clamps "..")
  crash     the child process dies with a non-zero exit (a C-level fault); the faulthandler dump names the frame
  untyped   an exception other than NotThisFormat, LimitExceeded or a documented data error. UnicodeError is
            untyped even though it is a ValueError; a probe that raises is reported too, because the engine
            swallows probe exceptions as "not this format".

Layout under OUT/<handler>/: queue/ (inputs with new coverage, plus seeds), seeds/, findings/ (<kind>-<sha12>.bin
and .json), edges.txt, quarantine.txt, stats-<generation>.json, summary.json. Nothing here is committed.
"""

from __future__ import annotations

import faulthandler
import hashlib
import importlib
import json
import lzma
import multiprocessing as mp
import os
import posixpath
import random
import re
import shutil
import struct
import sys
import threading
import time
import traceback
import tracemalloc
import zlib
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any

from .common import REPO, data_root, load_split

SRC = REPO / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from firmbom.extract import base as _base  # noqa: E402  (src is on sys.path from here on)
import io  # noqa: E402

FIRM_DIR = SRC / "firmbom"
EXTRACT_DIR = FIRM_DIR / "extract"
TEXTSCAN = FIRM_DIR / "analyze" / "textscan.py"
FIXTURES = REPO / "tests" / "fixtures"

HANG_SECONDS = 10.0
GRACE_SECONDS = 1.0  # the parent kills a child whose heartbeat is older than hang + grace
MEM_BYTES = 1 << 30
MAX_INPUT = 2 << 20  # mutants and seeds are at most this long: hang limits apply to inputs of this size
SEED_MAX = 2 << 20
SEEDS_PER_HANDLER = 8
SCAN_MAX = 16 << 20  # corpus files larger than this are not scanned for seeds
FIXTURE_LIMIT = 3000
FLUSH_EVERY = 2.0
MAX_RESTARTS = 500
TRACE_RE = re.compile(r'File "([^"]+)", line (\d+)')
DRIVE_RE = re.compile(r"^[A-Za-z]:")

# Exceptions the handler may not raise on hostile input. UnicodeError is a ValueError, so it is listed here and
# checked before the documented data errors.
UNTYPED = (IndexError, KeyError, TypeError, AttributeError, struct.error, ZeroDivisionError, UnboundLocalError,
           AssertionError, OverflowError, RecursionError, UnicodeError)
DOCUMENTED = (ValueError, EOFError, zlib.error, lzma.LZMAError, OSError)  # OSError: bz2 and decompressor I/O


def fuzz_limits() -> Any:
    """Tight limits for in-process runs: 64 MiB output and 20k entries per container."""
    return _base.Limits(max_container_bytes=64 << 20, max_entries_per_container=20_000)


class NullStore(_base.BlobStore):
    """A blob store that hashes and counts what a handler writes but keeps none of it.

    The fuzzer exercises the handler, not the disk: the real store's writes and opens were most of the cost of an
    execution (a profile of gzip: about 60% of the time). Its own behaviour (the size limit, the LimitExceeded it
    raises) is kept; its tests cover the on-disk part."""

    def __init__(self) -> None:  # no directories: nothing is written
        self.root = None
        self.tmp = None

    def has(self, sha: str) -> bool:
        return False

    def put_stream(self, src, limit=None, length=None):
        # the digest is a crc32 stand-in: the fuzzer never looks a blob up, and sha256 was 10% of an execution
        crc = 0
        n = 0
        while True:
            want = _base.CHUNK if length is None else min(_base.CHUNK, length - n)
            if want <= 0:
                break
            buf = src.read(want)
            if not buf:
                break
            n += len(buf)
            if limit is not None and n > limit:
                raise _base.LimitExceeded(f"file larger than {limit} bytes")
            crc = zlib.crc32(buf, crc)
        return f"{crc:08x}{n:016x}", n

    def put_bytes(self, data: bytes):
        return self.put_stream(io.BytesIO(data))


DECOMPRESSOR_ROOTS = frozenset({"zlib", "lzma", "_lzma", "bz2", "_bz2", "zstandard", "zstd", "lz4", "lzallright",
                                "lzo"})  # the third-party codecs' own data errors (ZstdError, LZOError, ...)


def classify(exc: BaseException) -> str:
    """'expected' (a documented outcome), 'memory' or 'untyped'."""
    if isinstance(exc, (_base.NotThisFormat, _base.LimitExceeded)):
        return "expected"
    if isinstance(exc, MemoryError):
        return "memory"
    if isinstance(exc, UNTYPED):
        return "untyped"
    if isinstance(exc, DOCUMENTED):
        return "expected"
    if type(exc).__module__.split(".")[0] in DECOMPRESSOR_ROOTS:
        return "expected"  # a codec's data error: the decompressors are documented to raise these
    return "untyped"


# ---- set-input handlers ------------------------------------------------------------------------------------

# Handlers that match only a file with a set-like name and join the parts beside it (the engine's sibling hook).
# name of the fuzzed file -> {sibling name: fixture path under tests/fixtures}; the fuzzed file is part 0 / the XML.
SET_INPUT: dict[str, tuple[str, dict[str, str]]] = {
    "android-sparse-set": ("system.img_sparsechunk.0",
                           {f"system.img_sparsechunk.{i}": f"eng4/acme_sparsechunk.{i}" for i in (1, 2)}),
    "qcom-flash-set": ("rawprogram0.xml",
                       {f"system_{i + 1}.img": f"eng4/acme_sparsechunk.{i}" for i in range(3)}),
}


def current_file(out: Path, handler: str) -> Path:
    """The file holding the input being run: ``.current``, or the set-like name a set handler needs (with its
    sibling parts written beside it, from committed fixtures)."""
    spec = SET_INPUT.get(handler)
    if spec is None:
        return out / ".current"
    d = out / "set"
    d.mkdir(parents=True, exist_ok=True)
    for name, fx in spec[1].items():
        if not (d / name).exists():
            (d / name).write_bytes((FIXTURES / fx).read_bytes())
    return d / spec[0]


def sibling_names(handler: str) -> list[str]:
    spec = SET_INPUT.get(handler)
    return sorted(spec[1]) if spec else []


# ---- handlers, scope, frames -------------------------------------------------------------------------------

def resolve_handler(spec: str) -> Any:
    """A registry handler by name, or ``module:attr`` (a class or an instance) for self-test handlers."""
    if ":" in spec:
        mod, attr = spec.split(":", 1)
        obj = getattr(importlib.import_module(mod), attr)
        return obj() if isinstance(obj, type) else obj
    from firmbom.extract.registry import handlers

    for h in handlers():
        if h.name == spec:
            return h
    raise KeyError(f"no handler named {spec!r}")


def registry_names() -> list[str]:
    from firmbom.extract.registry import handlers

    return [h.name for h in handlers()]


def _norm(p: str) -> str:
    return os.path.normcase(os.path.abspath(p))


def _rel(fn: str) -> str:
    try:
        return os.path.relpath(os.path.abspath(fn), str(REPO)).replace("\\", "/")
    except ValueError:
        return fn.replace("\\", "/")


def coverage_scope(h: Any) -> tuple[frozenset, tuple]:
    """Files whose branch edges are recorded: the handler's module, the extract package and textscan."""
    mod = sys.modules.get(type(h).__module__)
    exact = {_norm(str(TEXTSCAN))}
    if getattr(mod, "__file__", None):
        exact.add(_norm(mod.__file__))
    return frozenset(exact), (_norm(str(EXTRACT_DIR)) + os.sep,)


def frame_scope(h: Any) -> tuple[frozenset, tuple]:
    exact, _ = coverage_scope(h)
    return exact, (_norm(str(FIRM_DIR)) + os.sep,)


def in_scope(fn: str, scope: tuple[frozenset, tuple]) -> bool:
    exact, prefixes = scope
    n = _norm(fn)
    return n in exact or n.startswith(prefixes)


def frame_key(tb: Any, scope: tuple[frozenset, tuple]) -> str:
    """'relpath:line' of the innermost frame in firmbom (or the handler's module), '' when there is none."""
    if tb is None:
        return ""
    for fr in reversed(traceback.extract_tb(tb)):
        if in_scope(fr.filename, scope):
            return f"{_rel(fr.filename)}:{fr.lineno}"
    return ""


def trace_key(text: str, scope: tuple[frozenset, tuple]) -> str:
    """The innermost in-scope frame of a faulthandler dump (the first 'File' line that is in scope)."""
    for m in TRACE_RE.finditer(text):
        if in_scope(m.group(1), scope):
            return f"{_rel(m.group(1))}:{m.group(2)}"
    return ""


# ---- mutation ----------------------------------------------------------------------------------------------

INTERESTING = (0x00, 0x01, 0x7F, 0x80, 0xFF)


def _boundaries(width: int, n: int) -> list[int]:
    mask = (1 << (8 * width)) - 1
    vals = {0, 1, 2, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
            0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0x1000, 0x10000,
            n - 1, n, n + 1, 2 * n}
    return sorted({v & mask for v in vals})


def _op_flip(rng, buf, pool):
    if buf:
        buf[rng.randrange(len(buf))] ^= 1 << rng.randrange(8)
    return buf


def _op_byte(rng, buf, pool):
    if buf:
        i = rng.randrange(len(buf))
        buf[i] = rng.choice(INTERESTING) if rng.random() < 0.7 else rng.randrange(256)
    return buf


def _op_int(rng, buf, pool):
    width = rng.choice((2, 4, 8))
    if len(buf) < width:
        buf.extend(bytes(width - len(buf)))
    i = rng.randrange(len(buf) - width + 1)
    value = rng.choice(_boundaries(width, len(buf)))
    buf[i:i + width] = value.to_bytes(width, "little" if rng.random() < 0.5 else "big")
    return buf


def _op_truncate(rng, buf, pool):
    if len(buf) > 1:
        del buf[rng.randrange(1, len(buf)):]
    return buf


def _op_extend(rng, buf, pool):
    n = rng.randrange(1, 4097)
    buf.extend(bytes(n) if rng.random() < 0.5 else rng.randbytes(n))
    return buf


def _op_dup(rng, buf, pool):
    if len(buf) >= 2:
        a = rng.randrange(len(buf))
        b = min(len(buf), a + 1 + rng.randrange(min(4096, len(buf))))
        at = rng.randrange(len(buf) + 1)
        buf[at:at] = bytes(buf[a:b])
    return buf


def _op_delete(rng, buf, pool):
    if len(buf) >= 2:
        a = rng.randrange(len(buf))
        del buf[a:min(len(buf), a + 1 + rng.randrange(min(4096, len(buf))))]
    return buf


def _op_splice(rng, buf, pool):
    if not pool:
        return buf
    other = rng.choice(pool)
    a = rng.randrange(len(buf) + 1)
    b = rng.randrange(len(other) + 1)
    return bytearray(bytes(buf[:a]) + other[b:])


def _op_insert(rng, buf, pool):
    at = rng.randrange(len(buf) + 1)
    buf[at:at] = rng.randbytes(1 + rng.randrange(16))
    return buf


OPS = (_op_flip, _op_byte, _op_int, _op_truncate, _op_extend, _op_dup, _op_delete, _op_splice, _op_insert)


def mutate(rng: random.Random, data: bytes, pool: list[bytes]) -> bytes:
    buf = bytearray(data)
    for _ in range(1 + rng.randrange(4)):
        buf = rng.choice(OPS)(rng, buf, pool)
        if len(buf) > MAX_INPUT:
            del buf[MAX_INPUT:]
    return bytes(buf)


# ---- seeds -------------------------------------------------------------------------------------------------

def _g_tuning_images() -> list[tuple[str, Path]]:
    """(item name, image path) for corpus G's tuning items. Held-out items are never opened."""
    items = data_root() / "corpora" / "G" / "items"
    split = load_split("G")["items"]
    out: list[tuple[str, Path]] = []
    if items.exists():
        for d in sorted(items.iterdir()):
            if split.get(d.name) != "tuning":
                continue
            img = next(d.glob("image.*"), None)
            if img is not None:
                out.append((d.name, img))
    return out


def g_magic_index(root: Path) -> dict[str, dict[str, list[int]]]:
    """item -> {magic hex: first 32 offsets} over corpus G's tuning images, for every handler magic.

    Most G images are far larger than a seed (filesystems of 20 to 170 MB), so seeds are cut from indexed offsets
    rather than found by reading whole images per handler. Built once (one mmap scan of the tuning images) and
    cached in ``root``; the cache is rebuilt when the set of magics changes."""
    from firmbom.extract.registry import handlers

    magics = sorted({mg for h in handlers() for _, mg in h.magics})
    sig = hashlib.sha256(b"\n".join(magics)).hexdigest()
    cache = root / "seed-index.json"
    if cache.exists():
        try:
            c = json.loads(cache.read_text(encoding="utf-8"))
            if c.get("magics") == sig:
                return c["items"]
        except (OSError, ValueError, KeyError):
            pass
    import mmap

    index: dict[str, dict[str, list[int]]] = {}
    for name, path in _g_tuning_images():
        per: dict[str, list[int]] = {}
        if path.stat().st_size == 0:
            index[name] = per
            continue
        with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            for mg in magics:
                pos: list[int] = []
                i = mm.find(mg)
                while i >= 0 and len(pos) < 32:
                    pos.append(i)
                    i = mm.find(mg, i + 1)
                if pos:
                    per[mg.hex()] = pos
        index[name] = per
    root.mkdir(parents=True, exist_ok=True)
    tmp = cache.with_suffix(".tmp")
    tmp.write_text(json.dumps({"magics": sig, "items": index}), encoding="utf-8")
    os.replace(tmp, cache)
    return index


def _seed_files():
    if FIXTURES.exists():
        for i, p in enumerate(sorted(FIXTURES.rglob("*"))):
            if i >= FIXTURE_LIMIT:
                break
            if p.is_file():
                yield p


def _starts(h: Any, data: bytes) -> list[int]:
    if not h.magics:
        return [0]
    starts: list[int] = []
    for moff, magic in h.magics:
        pos = 0
        for _ in range(8):
            i = data.find(magic, pos)
            if i < 0:
                break
            if i - moff >= 0:
                starts.append(i - moff)
            pos = i + 1
    return sorted(set(starts))


def _probes_at_zero(h: Any, region: bytes, check: Path) -> bool:
    if h.magics and not any(region[mo:mo + len(mg)] == mg for mo, mg in h.magics):
        return False
    check.write_bytes(region)
    with open(check, "rb") as f:
        try:
            m = h.probe(f, 0, len(region))
        except Exception:  # noqa: BLE001 - a seed the probe cannot judge is not a seed
            return False
    return m is not None and m.offset == 0 and (m.length is None or m.length > 0)


def select_seeds(h: Any, scratch: Path, limit: int = SEEDS_PER_HANDLER) -> list[bytes]:
    """Up to ``limit`` regions (smallest first) that the handler's probe accepts at offset 0.

    Candidates are offsets of the handler's magics in corpus G's tuning images (from the cached index) and in
    tests/fixtures. A region is at most SEED_MAX bytes: a filesystem larger than that gives a truncated seed, which
    the probe must still accept."""
    scratch.mkdir(parents=True, exist_ok=True)
    check = scratch / ".seedcheck.bin"
    found: dict[bytes, int] = {}
    own = getattr(h, "fuzz_seeds", ())
    for region in own:  # self-test handlers carry their own seeds
        if _probes_at_zero(h, region, check):
            found[region] = len(region)
    if own:
        # a self-test handler needs no corpus: rebuilding the G magic index (after any handler's magics change)
        # takes minutes and made the harness's own tests depend on the bench data root
        return sorted(found, key=lambda r: (len(r), r))[:limit]
    index = g_magic_index(data_root() / "fuzz")
    images = dict(_g_tuning_images())
    for name, per in sorted(index.items()):
        path = images.get(name)
        if path is None:
            continue
        starts = sorted({p - moff for moff, mg in h.magics for p in per.get(mg.hex(), [])
                         if p - moff >= 0} if h.magics else {0})
        for start in starts[:4]:
            try:
                with open(path, "rb") as f:
                    f.seek(start)
                    region = f.read(SEED_MAX)
            except OSError:
                continue
            if not region or region in found:
                continue
            if _probes_at_zero(h, region, check):
                found[region] = len(region)
    for path in _seed_files():
        try:
            size = path.stat().st_size
            if size == 0 or size > SCAN_MAX:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        for start in _starts(h, data)[:4]:
            region = data[start:start + SEED_MAX]
            if not region or region in found:
                continue
            if _probes_at_zero(h, region, check):
                found[region] = len(region)
    if not found:
        # no G item or fixture carries this format: the valid seed the H generator builds for it (a construction,
        # not a corpus item; the H held-out split is not read)
        try:
            from .corpora import _h_gen

            entry = _h_gen.python_seeds().get(h.name)
        except Exception:  # noqa: BLE001 - a generator problem leaves the handler without seeds, recorded in summary
            entry = None
        if entry is not None and entry[0] is not None and _probes_at_zero(h, entry[0], check):
            found[entry[0]] = len(entry[0])
    ordered = sorted(found, key=lambda r: (len(r), r))
    return ordered[:limit]


# ---- findings ----------------------------------------------------------------------------------------------

def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _key(f: dict[str, Any]) -> str:
    return "|".join((f["kind"], f.get("exc", ""), f.get("frame", "")))


def _load_seen(out: Path) -> set[str]:
    seen: set[str] = set()
    for p in (out / "findings").glob("*.json") if (out / "findings").exists() else []:
        try:
            seen.add(json.loads(p.read_text(encoding="utf-8"))["key"])
        except (OSError, ValueError, KeyError):
            continue
    return seen


def write_finding(out: Path, f: dict[str, Any], data: bytes, handler: str, seen: set[str]) -> bool:
    """Write a finding unless its key is already known. Returns True when a new file was written."""
    key = _key(f)
    if key in seen:
        return False
    seen.add(key)
    d = out / "findings"
    d.mkdir(parents=True, exist_ok=True)
    base = d / f"{f['kind']}-{_sha(data)[:12]}"
    Path(str(base) + ".bin").write_bytes(data)
    rec = {"kind": f["kind"], "key": key, "exception": f.get("exc", ""), "frame": f.get("frame", ""),
           "detail": f.get("detail", ""), "handler": handler, "bytes": len(data), "sha256": _sha(data),
           "traceback": (f.get("tb") or "")[-4000:]}
    Path(str(base) + ".json").write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return True


def path_problems(entries: Any, is_filesystem: bool):
    """(rule, rel) for each entry whose path or symlink target is unsafe."""
    for e in entries:
        rel = e.rel
        # no drive-letter rule for entry names: entries are logical POSIX paths whose content is stored by hash (no
        # entry name is ever created on disk), and "n:x" is a legal POSIX and FAT-mutant name, not an escape
        if rel.startswith("/") or "\x00" in rel or "\\" in rel or ".." in rel.split("/"):
            yield "entry-path", rel
        if e.kind != "symlink":
            continue
        target = e.target or ""
        if "\x00" in target:
            yield "symlink-target", rel
        if is_filesystem:
            continue  # the root of a filesystem is its own "..": a kernel clamps it, nothing escapes
        if target.startswith("/") or DRIVE_RE.match(target):
            yield "symlink-escape", rel
            continue
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(rel) or ".", target))
        if resolved == ".." or resolved.startswith("../"):
            yield "symlink-escape", rel


# ---- the child: one process, one handler --------------------------------------------------------------------

class Coverage:
    """sys.monitoring BRANCH coverage with novelty-only reporting (each location is disabled after its first hit)."""

    def __init__(self, scope: tuple[frozenset, tuple], edges: set[str]):
        self.scope = scope
        self.edges = edges
        self.new = 0
        self.tool: int | None = None

    def install(self) -> None:
        mon = sys.monitoring
        for tid in range(6):
            try:
                mon.use_tool_id(tid, "firmbom-fuzz")
            except ValueError:
                continue
            self.tool = tid
            break
        if self.tool is None:
            raise RuntimeError("no free sys.monitoring tool id")
        mon.register_callback(self.tool, mon.events.BRANCH, self._on_branch)
        mon.set_events(self.tool, mon.events.BRANCH)

    def _on_branch(self, code, src, dst):
        mon = sys.monitoring
        if not in_scope(code.co_filename, self.scope):
            return mon.DISABLE  # out of scope: never looked at again
        key = f"{_rel(code.co_filename)}|{code.co_qualname}|{code.co_firstlineno}|{src}|{dst}"
        if key not in self.edges:
            self.edges.add(key)
            self.new += 1
        return mon.DISABLE  # novelty only: this location never fires again

    def close(self) -> None:
        if self.tool is not None:
            mon = sys.monitoring
            mon.set_events(self.tool, mon.events.NO_EVENTS)
            mon.free_tool_id(self.tool)
            self.tool = None


class Fuzzer:
    def __init__(self, cfg: dict[str, Any], hb: Any):
        self.cfg = cfg
        self.hb = hb
        self.out = Path(cfg["out"])
        self.h = resolve_handler(cfg["handler"])
        self.deadline = cfg["deadline"]
        self.hang = cfg["hang"]
        self.mem = cfg["mem"]
        self.gen = cfg["generation"]
        self.rng = random.Random(f"{cfg['seed']}:{self.h.name}:{self.gen}")
        self.limits = fuzz_limits()
        # a hard cap on this process: an over-allocation raises MemoryError inside the handler, so the finding gets
        # the frame that asked for the memory (the tracemalloc peak check below remains as the fallback)
        from firmbom.extract.worker import cap_memory

        # twice the per-input limit: the tracemalloc peak check decides at the limit itself, and the cap only has to
        # stop an allocation that would exhaust the machine (a 1 GiB cap also tripped on the harness's own mutants)
        self.memory_capped = bool(cap_memory(2 * cfg["mem"]))
        self.fscope = frame_scope(self.h)
        self.queue_dir = self.out / "queue"
        self.queue_dir.mkdir(parents=True, exist_ok=True)
        self.scratch = self.out / ".scratch"
        shutil.rmtree(self.scratch, ignore_errors=True)
        self.scratch.mkdir(parents=True)
        self.current = current_file(self.out, self.h.name)
        # one handle for the input: each open costs milliseconds on Windows (on-access scanning), so the probe reuses
        # it, and only the handler's own open of its source path is left per execution
        self.cur_fh = open(self.current, "w+b")
        self.edges = set()
        ep = self.out / "edges.txt"
        if ep.exists():
            self.edges = set(ep.read_text(encoding="utf-8").split("\n")) - {""}
        self.cov = Coverage(coverage_scope(self.h), self.edges)
        self.seen = _load_seen(self.out)
        self.quarantine = set()
        qp = self.out / "quarantine.txt"
        if qp.exists():
            self.quarantine = set(qp.read_text(encoding="utf-8").split())
        self.corpus: list[bytes] = []
        for p in sorted(self.queue_dir.glob("*.bin")):
            self.corpus.append(p.read_bytes())
        seeds_dir = self.out / "seeds"
        self.pending: list[bytes] = []
        for p in sorted(seeds_dir.glob("*.bin")) if seeds_dir.exists() else []:
            data = p.read_bytes()
            if not (self.queue_dir / f"{_sha(data)[:16]}.bin").exists():
                self.pending.append(data)
        self.occ: Counter = Counter()
        self.stats: Counter = Counter()
        self.last_flush = 0.0
        self.trace_fp = open(self.out / ".trace", "wb")
        faulthandler.enable(file=self.trace_fp, all_threads=True)  # C-level faults: the dump names the frame
        self._exec_started = 0.0  # set while an input runs; the watchdog reads it
        self._dumped = True
        self._main_ident = threading.main_thread().ident
        threading.Thread(target=self._watchdog, daemon=True).start()
        tracemalloc.start(1)
        self.cov.install()
        (self.out / f".started-{self.gen}").write_text("", encoding="utf-8")

    def _watchdog(self) -> None:
        """Dump the stack of the running input (innermost frame first) once it passes 80% of the hang limit.

        A Python-level watchdog thread, started once: faulthandler's per-input timer costs milliseconds per input
        and this is free. A hang inside C code that holds the GIL is not seen here; the parent still kills it and
        records the hang without a frame."""
        while True:
            time.sleep(0.2)
            started = self._exec_started
            if started and not self._dumped and time.time() - started > self.hang * 0.8:
                self._dumped = True
                frame = sys._current_frames().get(self._main_ident)
                if frame is not None:
                    text = "".join(reversed(traceback.format_stack(frame)))
                    try:
                        os.write(self.trace_fp.fileno(), text.encode("utf-8", "replace"))
                    except OSError:
                        pass

    # -- the loop -------------------------------------------------------------------------------------------
    def run(self) -> None:
        while time.time() < self.deadline:
            seed_run = bool(self.pending)
            try:
                if seed_run:
                    data = self.pending.pop(0)
                else:
                    parent = self.rng.choice(self.corpus) if self.corpus else b""
                    data = mutate(self.rng, parent, self.corpus)
            except MemoryError:
                # the harness's own mutant (a splice of two large parents) did not fit: skip it, do not die
                self.stats["harness_memory_errors"] += 1
                continue
            if _sha(data) in self.quarantine:
                continue
            new, _found, matched = self.execute(data)
            self.stats["execs"] += 1
            if matched:
                self.stats["matched"] += 1
            if seed_run:
                self.stats["seeds_run"] += 1
            if seed_run or new:
                self._enqueue(data, new)
            if time.time() - self.last_flush >= FLUSH_EVERY:
                self.flush()

    def _enqueue(self, data: bytes, new: int) -> None:
        path = self.queue_dir / f"{_sha(data)[:16]}.bin"
        if not path.exists():
            path.write_bytes(data)
            self.corpus.append(data)
            if new:
                self.stats["new_inputs"] += 1

    def execute(self, data: bytes) -> tuple[int, list[dict[str, Any]], bool]:
        self.cur_fh.seek(0)  # the parent reads this file if the child hangs or dies
        self.cur_fh.write(data)
        self.cur_fh.truncate()
        self.cur_fh.flush()
        self.trace_fp.seek(0)  # reset the dump: faulthandler writes at the fd's position
        self.trace_fp.truncate()
        before = self.cov.new
        tracemalloc.reset_peak()
        now = time.time()
        self.hb.value = now
        self._dumped = False
        self._exec_started = now
        try:
            found, matched = self._run(data)
        finally:
            self._exec_started = 0.0
            self.hb.value = 0.0
        peak = tracemalloc.get_traced_memory()[1]
        if peak > self.mem:
            found.append({"kind": "memory", "exc": "", "frame": "",
                          "detail": f"tracemalloc peak {peak} bytes over {self.mem}"})
        for f in found:
            self.occ[f["kind"]] += 1
            write_finding(self.out, f, data, self.h.name, self.seen)
        return self.cov.new - before, found, matched

    # -- one input ------------------------------------------------------------------------------------------
    def _exc_finding(self, exc: BaseException, stage: str) -> list[dict[str, Any]]:
        kind = classify(exc)
        if kind == "expected":
            return []
        return [{"kind": kind, "exc": type(exc).__name__, "frame": frame_key(exc.__traceback__, self.fscope),
                 "detail": f"{stage}: {exc}"[:500], "tb": "".join(traceback.format_exception(exc))}]

    def _run(self, data: bytes) -> tuple[list[dict[str, Any]], bool]:
        h = self.h
        found: list[dict[str, Any]] = []
        if h.magics and not any(data[mo:mo + len(mg)] == mg for mo, mg in h.magics):
            return found, False
        f = self.cur_fh
        f.seek(0)
        try:
            m = h.probe(f, 0, len(data))
        except _base.LimitExceeded:
            return found, False
        except Exception as e:  # noqa: BLE001 - recorded here: the engine would hide it as "not this format"
            return self._exc_finding(e, "probe"), False
        if m is None or m.offset != 0 or (m.length is not None and m.length <= 0):
            return found, False
        if h.name in SET_INPUT:
            m.info["siblings"] = sibling_names(h.name)
        run = self.scratch / "run"
        shutil.rmtree(run, ignore_errors=True)
        (run / "work").mkdir(parents=True)
        ctx = _base.ExtractContext(NullStore(), self.limits, run / "work",
                                   deadline=time.monotonic() + self.limits.container_timeout_s,
                                   source_length=len(data))
        length = m.length if m.length is not None else m.info.get("region_len")
        try:
            h.extract(self.current, 0, length, ctx, m)
        except Exception as e:  # noqa: BLE001
            found += self._exc_finding(e, "extract")
        found += self._output_checks(ctx)
        ctx.cleanup()
        shutil.rmtree(run, ignore_errors=True)
        return found, True

    def _output_checks(self, ctx: Any) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        cap = ctx.budget.output_limit()[0]
        if ctx.bytes_written > cap:
            out.append({"kind": "budget", "exc": "output", "frame": "",
                        "detail": f"wrote {ctx.bytes_written} bytes, cap {cap}"})
        if len(ctx.entries) > self.limits.max_entries_per_container:
            out.append({"kind": "budget", "exc": "entries", "frame": "",
                        "detail": f"{len(ctx.entries)} entries, cap {self.limits.max_entries_per_container}"})
        for rule, rel in path_problems(ctx.entries.values(), self.h.is_filesystem):
            out.append({"kind": "path", "exc": rule, "frame": "", "detail": rel})
        return out

    # -- bookkeeping ----------------------------------------------------------------------------------------
    def flush(self) -> None:
        self.last_flush = time.time()
        rec = {"generation": self.gen, "execs": self.stats["execs"], "matched": self.stats["matched"],
               "new_inputs": self.stats["new_inputs"], "seeds_run": self.stats["seeds_run"],
               "occurrences": dict(self.occ), "edges": len(self.edges), "queue": len(self.corpus)}
        (self.out / f"stats-{self.gen}.json").write_text(json.dumps(rec, sort_keys=True), encoding="utf-8")
        (self.out / "edges.txt").write_text("\n".join(sorted(self.edges)), encoding="utf-8")

    def close(self) -> None:
        try:
            self.flush()
        finally:
            self.cur_fh.close()
            self.cov.close()
            tracemalloc.stop()
            faulthandler.disable()
            self.trace_fp.close()


def _child_main(cfg: dict[str, Any], hb: Any) -> None:
    fz = Fuzzer(cfg, hb)
    try:
        fz.run()
    finally:
        fz.close()


# ---- the parent: watch, restart, summarise -----------------------------------------------------------------

def _read_trace(out: Path) -> str:
    p = out / ".trace"
    return p.read_text(encoding="utf-8", errors="replace")[:20000] if p.exists() else ""


def _watch(p: Any, hb: Any, hang: float, out: Path, stop_when: tuple[str, ...]) -> str:
    """'exit' (the child ended by itself), 'hang' (killed: heartbeat stale), or 'stopped' (a wanted kind found)."""
    last_check = 0.0
    while True:
        p.join(0.25)
        if p.exitcode is not None:
            return "exit"
        v = hb.value
        if v and time.time() - v > hang + GRACE_SECONDS:
            p.kill()
            p.join(10)
            return "hang"
        if stop_when and time.time() - last_check > 0.5:
            last_check = time.time()
            if set(stop_when) <= _kinds(out):
                p.kill()
                p.join(10)
                return "stopped"


def _kinds(out: Path) -> set[str]:
    d = out / "findings"
    return {p.name.rsplit("-", 1)[0] for p in d.glob("*.json")} if d.exists() else set()


def campaign(spec: str, *, seconds: float, seed: int, out_root: Path, hang_seconds: float = HANG_SECONDS,
             mem_bytes: int = MEM_BYTES, stop_when: tuple[str, ...] = ()) -> dict[str, Any]:
    h = resolve_handler(spec)  # validated here, before any child is started
    out = Path(out_root) / h.name
    out.mkdir(parents=True, exist_ok=True)
    seeds = select_seeds(h, out)
    seeds_dir = out / "seeds"
    shutil.rmtree(seeds_dir, ignore_errors=True)
    seeds_dir.mkdir(parents=True)
    for i, s in enumerate(seeds):
        (seeds_dir / f"{i:03d}.bin").write_bytes(s)

    ctx = mp.get_context("spawn")
    hb = ctx.Value("d", 0.0)
    t0 = time.time()
    deadline = t0 + seconds
    gen = 0
    exits: list[dict[str, Any]] = []
    while True:
        cfg = {"handler": spec, "out": str(out), "seed": seed, "generation": gen, "deadline": deadline,
               "hang": hang_seconds, "mem": mem_bytes}
        hb.value = 0.0
        p = ctx.Process(target=_child_main, args=(cfg, hb), daemon=True)
        p.start()
        status = _watch(p, hb, hang_seconds, out, stop_when)
        if status == "stopped":
            break
        if status == "hang" or p.exitcode != 0:
            if status == "exit" and not (out / f".started-{gen}").exists():
                raise RuntimeError(f"fuzz child for {h.name} failed before its first input: {_read_trace(out)[:2000]}")
            cur = current_file(out, h.name)
            data = cur.read_bytes() if cur.exists() else b""
            trace = _read_trace(out)
            kind = "hang" if status == "hang" else "crash"
            detail = (f"input ran longer than {hang_seconds:g}s" if kind == "hang"
                      else f"child exit code {p.exitcode}")
            f = {"kind": kind, "exc": "", "frame": trace_key(trace, frame_scope(h)), "detail": detail, "tb": trace}
            seen = _load_seen(out)
            write_finding(out, f, data, h.name, seen)
            with open(out / "quarantine.txt", "a", encoding="utf-8") as q:
                q.write(_sha(data) + "\n")
            exits.append({"generation": gen, "status": kind, "exitcode": p.exitcode})
        elif p.exitcode == 0:
            break
        if time.time() >= deadline or gen >= MAX_RESTARTS:
            break
        gen += 1
    elapsed = time.time() - t0
    return _summarise(h, out, spec, seed, seconds, elapsed, exits, gen)


def _summarise(h: Any, out: Path, spec: str, seed: int, seconds: float, elapsed: float,
               exits: list[dict[str, Any]], last_gen: int) -> dict[str, Any]:
    execs = matched = new_inputs = 0
    occ: Counter = Counter()
    for p in out.glob("stats-*.json"):
        try:
            r = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        execs += r.get("execs", 0)
        matched += r.get("matched", 0)
        new_inputs += r.get("new_inputs", 0)
        occ.update(r.get("occurrences", {}))
    by_kind: Counter = Counter()
    fdir = out / "findings"
    for p in fdir.glob("*.json") if fdir.exists() else []:
        by_kind[p.name.rsplit("-", 1)[0]] += 1
    edges_path = out / "edges.txt"
    edges = len([x for x in edges_path.read_text(encoding="utf-8").split("\n") if x]) if edges_path.exists() else 0
    queue = len(list((out / "queue").glob("*.bin"))) if (out / "queue").exists() else 0
    seeds = len(list((out / "seeds").glob("*.bin"))) if (out / "seeds").exists() else 0
    summary = {"handler": h.name, "spec": spec, "seed": seed, "seconds_requested": seconds,
               "elapsed_s": round(elapsed, 1), "executions": execs,
               "execs_per_s": round(execs / elapsed, 1) if elapsed > 0 else 0.0, "matched": matched,
               "edges": edges, "queue_size": queue, "new_inputs": new_inputs, "seeds": seeds,
               "restarts": last_gen, "child_exits": exits, "findings_by_kind": dict(sorted(by_kind.items())),
               "occurrences_by_kind": dict(sorted(occ.items())), "out": str(out)}
    (out / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def run_cli(a: Any) -> int:
    """`python -m bench fuzz HANDLER|all ...`: one campaign per handler, sequentially."""
    names = registry_names() if a.handler == "all" else [a.handler]
    out_root = Path(a.out) if a.out else data_root() / "fuzz" / date.today().isoformat()
    out_root.mkdir(parents=True, exist_ok=True)
    results = []
    for name in names:
        s = campaign(name, seconds=a.seconds, seed=a.seed, out_root=out_root, hang_seconds=a.hang_seconds,
                     mem_bytes=a.mem_mib << 20)
        results.append(s)
        print(json.dumps(s, indent=1, sort_keys=True), flush=True)
    if len(results) > 1:
        (out_root / "summary-all.json").write_text(json.dumps(results, indent=1, sort_keys=True) + "\n",
                                                   encoding="utf-8")
    return 0
