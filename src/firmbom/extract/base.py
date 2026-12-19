"""Handler contract and the context handlers write their output through.

Handlers never touch the output filesystem directly. They call
``ctx.add_file`` / ``add_dir`` / ``add_symlink``; content goes into a
content-addressed blob store, so hostile or Windows-invalid names, case
collisions, ``..`` traversal and symlink tricks cannot escape or clobber
anything, and duplicate files are stored once.
"""

from __future__ import annotations

import hashlib
import io
import os
import posixpath
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterable

CHUNK = 1 << 20
SMALL_PAYLOAD = 16 << 10  # a stored file up to this size is handed to the engine in memory (identification reads no file)
SMALL_TOTAL = 16 << 20  # most of those one container keeps


class LimitExceeded(Exception):
    """Raised when an extraction exceeds a budget. ``budget`` names it (``ratio``, ``max_total_bytes``,
    ``max_probes_per_file``, ...) and ``limit`` is its value, so the scan can say which budget stopped it."""

    def __init__(self, message: str, *, budget: str = "", limit: int | float | None = None):
        super().__init__(message)
        self.budget = budget
        self.limit = limit


class NotThisFormat(Exception):
    """Raised by a handler when, on closer inspection, the data is not its format."""


@dataclass
class Limits:
    max_depth: int = 16
    max_total_bytes: int = 64 << 30  # all extracted content, whole scan
    max_container_bytes: int = 16 << 30  # one container's output
    max_file_bytes: int = 16 << 30  # one file (a disk image decompressed from .wic.xz is 8-16 GiB)
    max_entries_per_container: int = 2_000_000
    max_total_nodes: int = 5_000_000
    container_timeout_s: float = 1800.0
    max_carve_scan_bytes: int = 8 << 30
    max_carves_per_file: int = 512
    max_ratio: float = 2000.0  # a container's output may reach max(ratio_floor_bytes, max_ratio x its source length)
    ratio_floor_bytes: int = 64 << 20  # so small, legitimately very compressible inputs (zero-filled images) extract
    max_probes_per_file: int = 50_000  # magic probes spent identifying one file (carving); reaching it is recorded
    max_probe_seconds: float = 600.0  # wall time spent probing one file
    worker_memory_bytes: int = 1536 << 20  # memory one isolated handler process may commit (0: no cap)
    # A container's time allowance counts the work the extraction used (its CPU time plus the I/O it asked for, at the
    # nominal rate below), not the time it spent waiting for other programs or a slow disk. It starts at
    # container_timeout_s and grows with the container's source so that a large image gets what it needs
    # (source / container_min_rate_bytes_s). Wall-clock time is bounded separately: three times the allowance, and
    # never more than container_ceiling_s.
    container_min_rate_bytes_s: int = 1 << 20
    container_io_rate_bytes_s: int = 64 << 20
    container_ceiling_s: float = 21600.0
    oci_merged_view: bool = False  # docker/OCI image: also list the merged root file system (layers stay as they are)
    # --base: files, or directories of files, that may hold the base image of a delta payload (the handler still
    # accepts one only when its hash matches). Empty: the FIRMBOM_BASE environment variable is the fallback.
    base_paths: tuple[str, ...] = ()

    def allowance(self, source_length: int | None) -> tuple[float, float]:
        """(work seconds, wall seconds) one container may use, given the length of its source."""
        ceiling = max(self.container_ceiling_s, self.container_timeout_s)
        scaled = (source_length or 0) / max(1, self.container_min_rate_bytes_s)
        work = min(ceiling, max(self.container_timeout_s, scaled))
        return work, min(ceiling, work * 3)

    def wall_seconds(self, source_length: int | None) -> float:
        return self.allowance(source_length)[1]


try:  # optional: the I/O the process has done (without it only the bytes the container wrote count)
    import psutil as _psutil
except ImportError:  # pragma: no cover
    _psutil = None
_PROC: dict[int, Any] = {}


def _process_io_bytes() -> int | None:
    """Bytes this process has read and written so far, or None where the platform cannot say."""
    if _psutil is None:
        return None
    try:
        proc = _PROC.get(os.getpid())
        if proc is None:
            _PROC.clear()
            proc = _PROC[os.getpid()] = _psutil.Process()
        c = proc.io_counters()
        return int(c.read_bytes + c.write_bytes)
    except Exception:  # noqa: BLE001 - any failure to read the counters means "unknown"
        return None


class Budget:
    """Every resource limit, checked in one place.

    The scan owns one Budget (``Extractor.budget``): the bytes extracted across the scan, the node count, the
    nesting depth and the probes spent on the file being identified. Each container extraction has its own
    (``ExtractContext.budget``): the bytes it may output, capped by the container limit, by the bytes the scan
    has left (``output_room``) and by the ratio guard. Every comparison goes through ``check`` (raises
    ``LimitExceeded`` naming the budget and its value), ``within`` (the same test as a bool) or ``charge``
    (check, then count), so no limit is compared anywhere else.
    """

    def __init__(self, limits: Limits, *, output_room: int | None = None, source_length: int | None = None,
                 deadline: float | None = None):
        self.limits = limits
        self.output_room = limits.max_container_bytes if output_room is None else min(output_room,
                                                                                    limits.max_container_bytes)
        self.room_name = ("max_total_bytes" if output_room is not None and output_room < limits.max_container_bytes
                          else "max_container_bytes")
        self.source_length = source_length  # the compressed input the container is decoded from
        self.deadline = deadline  # monotonic time at which the container times out
        self.bytes_written = 0  # output of this container
        self.scan_bytes = 0  # extracted file bytes across the scan (scan budget only)
        self.probes = 0  # probes spent on the current file (scan budget only)
        self.probe_started = time.monotonic()
        # the work allowance (see Limits.allowance); work is measured from here
        self.work_limit_s = limits.allowance(source_length)[0]
        self._cpu0 = time.process_time()
        self._io0 = _process_io_bytes()
        self._work_read_at = 0.0  # monotonic time of the last measurement (reading the counters is a system call)

    def work_seconds(self) -> float:
        """Work this container has used so far: CPU seconds of the process plus the I/O it did at the nominal rate."""
        io = _process_io_bytes()
        moved = self.bytes_written if io is None or self._io0 is None else max(0, io - self._io0)
        return (time.process_time() - self._cpu0) + moved / max(1, self.limits.container_io_rate_bytes_s)

    def _check_time(self) -> None:
        now = time.monotonic()
        if self.deadline is None:
            return
        if now > self.deadline:
            raise LimitExceeded(
                f"container extraction stopped by the wall-clock ceiling (the {self.limits.container_ceiling_s:g} s "
                f"ceiling, or three times its work allowance of {self.work_limit_s:g} s)", budget="container_wall_s",
                limit=self.limits.container_ceiling_s)
        if now - self._work_read_at < 0.25:
            return
        self._work_read_at = now
        used = self.work_seconds()
        if used > self.work_limit_s:
            raise LimitExceeded(
                f"container extraction used its work allowance of {self.work_limit_s:g} s (CPU and I/O time it used: "
                f"{used:.0f} s; allowance = container_timeout_s {self.limits.container_timeout_s:g} s, grown to "
                f"{self.limits.container_min_rate_bytes_s >> 10} KiB/s of source up to {self.limits.container_ceiling_s:g} s)",
                budget="container_timeout_s", limit=self.work_limit_s)

    # -- the limits -------------------------------------------------------------------------------
    def ratio_cap(self, source_length: int | None) -> int | None:
        """Most a container fed ``source_length`` bytes may output: max(ratio_floor_bytes, max_ratio x source)."""
        if source_length is None:
            return None
        return max(self.limits.ratio_floor_bytes, int(source_length * self.limits.max_ratio))

    def output_limit(self) -> tuple[int, str]:
        """The total output this container may reach, and the budget that sets it."""
        caps = [(self.output_room, self.room_name)]
        ratio = self.ratio_cap(self.source_length)
        if ratio is not None:
            caps.append((ratio, "ratio"))
        return min(caps)

    def file_room(self) -> tuple[int, str, int]:
        """How many bytes one more stored file may hold, the budget that caps it, and that budget's value."""
        total, name = self.output_limit()
        left = max(0, total - self.bytes_written)
        if self.limits.max_file_bytes <= left:
            return self.limits.max_file_bytes, "max_file_bytes", self.limits.max_file_bytes
        return left, name, total

    def _limit(self, kind: str) -> tuple[int, str]:
        L = self.limits
        if kind == "output":
            return self.output_limit()
        table = {"scan": (L.max_total_bytes, "max_total_bytes"), "nodes": (L.max_total_nodes, "max_total_nodes"),
                 "entries": (L.max_entries_per_container, "max_entries_per_container"),
                 "depth": (L.max_depth, "max_depth"), "probes": (L.max_probes_per_file, "max_probes_per_file")}
        return table[kind]

    def _used(self, kind: str) -> int:
        return {"output": self.bytes_written, "scan": self.scan_bytes, "probes": self.probes}.get(kind, 0)

    @staticmethod
    def _message(name: str, limit: int, total: int | None) -> str:
        if name == "ratio":
            seen = f"{total} bytes" if total is not None else f"more than {limit} bytes"
            return f"output of {seen} exceeds the ratio guard of {limit} bytes (ratio budget)"
        if name == "max_file_bytes":
            return f"file larger than {limit} bytes (max_file_bytes)"
        if name in ("max_container_bytes", "max_total_bytes"):
            what = "the scan's remaining extraction budget" if name == "max_total_bytes" else "the container output"
            return f"{what} exhausted: output exceeds {name} of {limit} bytes"
        if name == "max_entries_per_container":
            return f"too many entries in one container (max_entries_per_container {limit})"
        return f"{name} of {limit} exceeded" + (f" (reached {total})" if total is not None else "")

    def overrun(self, name: str, limit: int, total: int | None = None) -> LimitExceeded:
        """The LimitExceeded for a budget that a write has just run into (``name`` as ``file_room`` names it)."""
        return LimitExceeded(self._message(name, limit, total), budget=name, limit=limit)

    # -- the checks -------------------------------------------------------------------------------
    def check(self, kind: str, amount: int = 0, *, used: int | None = None) -> None:
        """Raise LimitExceeded when ``amount`` more of ``kind`` would pass its limit.

        Kinds: ``output`` (this container's bytes), ``scan`` (extracted bytes, scan-wide), ``nodes``, ``depth``,
        ``entries`` (pass the current count as ``used``), ``probes`` (count and elapsed time), ``time`` (the
        container deadline)."""
        if kind == "time":
            self._check_time()
            return
        if kind == "probes":
            elapsed = time.monotonic() - self.probe_started
            if elapsed > self.limits.max_probe_seconds:
                raise LimitExceeded(f"probing one file took over {self.limits.max_probe_seconds:g}s "
                                    f"(max_probe_seconds)", budget="max_probe_seconds",
                                    limit=self.limits.max_probe_seconds)
        limit, name = self._limit(kind)
        total = (self._used(kind) if used is None else used) + amount
        if total > limit:
            raise LimitExceeded(self._message(name, limit, total), budget=name, limit=limit)

    def within(self, kind: str, amount: int = 0, *, used: int | None = None) -> bool:
        try:
            self.check(kind, amount, used=used)
        except LimitExceeded:
            return False
        return True

    def room(self, kind: str, *, used: int | None = None) -> int:
        """How much more of ``kind`` fits (0 when exhausted)."""
        limit, _ = self._limit(kind)
        return max(0, limit - (self._used(kind) if used is None else used))

    def charge(self, kind: str, amount: int = 1) -> None:
        """Check ``amount`` more of ``kind`` and count it."""
        self.check(kind, amount)
        if kind == "output":
            self.bytes_written += amount
        elif kind == "scan":
            self.scan_bytes += amount
        elif kind == "probes":
            self.probes += amount
        else:
            raise ValueError(f"cannot charge {kind!r}")

    def begin_probing(self) -> None:
        """A new file is about to be identified: its probe count and clock start again."""
        self.probes = 0
        self.probe_started = time.monotonic()


@dataclass
class Match:
    """A probe result: the format starts at ``offset`` and spans ``length`` bytes (None = unknown)."""

    handler: str
    offset: int
    length: int | None
    fmt: str
    info: dict[str, Any] = field(default_factory=dict)
    confidence: float = 1.0


@dataclass
class Entry:
    rel: str  # normalized, "/"-separated, no leading slash
    kind: str  # file | dir | symlink | other
    sha256: str | None = None
    size: int = 0
    mode: int | None = None
    target: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)


_VERIFIED: dict[str, dict[str, tuple[int, int]]] = {}


class BlobStore:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.tmp = self.root / "_tmp"
        self.tmp.mkdir(exist_ok=True)
        # the bytes of the payload the last put stored, when it was small: the caller may keep them so that the file
        # is identified without being opened again (see ExtractContext.small)
        self.last_small: bytes | None = None
        # blobs whose bytes this process wrote or checked in this directory (shared by every store object on the
        # same root: an isolated worker opens one per job, and its duplicates need not be read back again)
        # (with the blob's size and mtime when it was checked: a blob changed on disk since is checked again)
        self._verified: dict[str, tuple[int, int]] = _VERIFIED.setdefault(str(self.root.resolve()), {})

    def path(self, sha: str) -> Path:
        return self.root / sha[:2] / sha

    def has(self, sha: str) -> bool:
        return self.path(sha).exists()

    def _mark(self, dst: Path, sha: str) -> None:
        try:
            st = dst.stat()
            self._verified[sha] = (st.st_size, st.st_mtime_ns)
        except OSError:
            self._verified.pop(sha, None)

    def _trusted(self, dst: Path, sha: str) -> bool:
        seen = self._verified.get(sha)
        if seen is None:
            return False
        try:
            st = dst.stat()
        except OSError:
            return False
        return seen == (st.st_size, st.st_mtime_ns)

    def _blob_ok(self, dst: Path, sha: str, size: int) -> bool:
        """Whether an existing blob holds the bytes its name says. A blob this store wrote is trusted while its
        size and mtime are unchanged; one found on disk (a reused work directory) is hashed once before it stands in
        for new content."""
        if self._trusted(dst, sha):
            return True
        try:
            if dst.stat().st_size != size:
                return False
            h = hashlib.sha256()
            with open(dst, "rb") as f:
                while chunk := f.read(CHUNK):
                    h.update(chunk)
        except OSError:
            return False
        if h.hexdigest() != sha:
            return False
        self._mark(dst, sha)
        return True

    def _commit(self, tmp: Path, sha: str) -> None:
        dst = self.path(sha)
        if dst.exists():
            if self._blob_ok(dst, sha, tmp.stat().st_size):
                tmp.unlink(missing_ok=True)
                return
            try:
                os.replace(tmp, dst)  # a damaged or foreign blob under this name: the new bytes replace it
            except OSError:
                if not self._blob_ok(dst, sha, tmp.stat().st_size):  # (another process may have just fixed it)
                    raise
                tmp.unlink(missing_ok=True)
            self._mark(dst, sha)
            return
        dst.parent.mkdir(exist_ok=True)
        try:
            os.replace(tmp, dst)
            self._mark(dst, sha)
        except OSError:
            if dst.exists():
                tmp.unlink(missing_ok=True)
            else:
                raise

    def _put_small(self, data: bytes) -> tuple[str, int]:
        """A payload that fit in one chunk: hashed in memory; a blob this store already holds is not written again."""
        sha = hashlib.sha256(data).hexdigest()
        dst = self.path(sha)
        if len(data) <= SMALL_PAYLOAD:
            self.last_small = data
        if self._trusted(dst, sha):
            return sha, len(data)
        # A new blob is created under its own name in one step (no temporary file and rename: on a scanned disk each
        # costs milliseconds). A partial file left by a crash is harmless: a blob found on disk is hashed before it
        # stands in for new content (``_blob_ok``), and it is then replaced.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        try:
            try:
                fd = os.open(dst, flags)
            except FileNotFoundError:
                dst.parent.mkdir(exist_ok=True)
                fd = os.open(dst, flags)
        except FileExistsError:
            if self._blob_ok(dst, sha, len(data)):
                return sha, len(data)
            fd = -1
        if fd >= 0:
            try:
                with os.fdopen(fd, "wb") as out:
                    out.write(data)
            except BaseException:
                dst.unlink(missing_ok=True)
                raise
            self._mark(dst, sha)
            return sha, len(data)
        tmp_fd, name = tempfile.mkstemp(dir=self.tmp)  # a damaged or foreign blob under this name: replace it
        tmp = Path(name)
        try:
            with os.fdopen(tmp_fd, "wb") as out:
                out.write(data)
            self._commit(tmp, sha)
            return sha, len(data)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    def put_stream(self, src: BinaryIO, limit: int | None = None, length: int | None = None) -> tuple[str, int]:
        """Copy ``src`` (up to ``length`` bytes) into the store; raise LimitExceeded past ``limit``."""
        self.last_small = None
        want = CHUNK if length is None else min(CHUNK, length)
        first = src.read(want) if want > 0 else b""
        if len(first) < CHUNK:
            if length is not None and len(first) >= length:
                second = b""
            else:
                second = src.read(CHUNK if length is None else min(CHUNK, length - len(first)))
            if not second:
                if limit is not None and len(first) > limit:
                    raise LimitExceeded(f"file larger than {limit} bytes")
                return self._put_small(first)
            pending = [first, second]
        else:
            pending = [first] if first else []
        h = hashlib.sha256()
        n = 0
        fd, name = tempfile.mkstemp(dir=self.tmp)
        tmp = Path(name)
        try:
            with os.fdopen(fd, "wb") as out:
                while True:
                    if pending:
                        buf = pending.pop(0)
                    else:
                        want = CHUNK if length is None else min(CHUNK, length - n)
                        if want <= 0:
                            break
                        buf = src.read(want)
                    if not buf:
                        break
                    n += len(buf)
                    if limit is not None and n > limit:
                        raise LimitExceeded(f"file larger than {limit} bytes")
                    h.update(buf)
                    out.write(buf)
            sha = h.hexdigest()
            self._commit(tmp, sha)
            return sha, n
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    def put_bytes(self, data: bytes) -> tuple[str, int]:
        return self.put_stream(io.BytesIO(data))

    def put_region(self, path: Path, offset: int, length: int | None, limit: int | None = None) -> tuple[str, int]:
        with open(path, "rb") as f:
            f.seek(offset)
            return self.put_stream(f, limit=limit, length=length)


def norm_rel(rel: str | bytes) -> str:
    """Normalize an archive member name to a safe relative POSIX path ('' for the root)."""
    if isinstance(rel, bytes):
        rel = rel.decode("utf-8", "surrogateescape")
    rel = rel.replace("\\", "/").replace("\x00", "")
    parts: list[str] = []
    for p in rel.split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            if parts:
                parts.pop()
            continue
        parts.append(p)
    return "/".join(parts)


_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def _dir_reparse_point(path: str) -> bool:
    """A directory that is a Windows reparse point (a junction, a mount point) and not an ordinary symlink."""
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is not None and isjunction(path):
        return True
    try:
        attrs = getattr(os.lstat(path), "st_file_attributes", 0)
    except OSError:
        return False
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def _mtime(path: str) -> dict[str, int]:
    """The modification time of a file on disk (not following symlinks) as entry metadata."""
    try:
        return {"mtime": int(os.lstat(path).st_mtime)}
    except OSError:
        return {}


class ExtractContext:
    """Collects a container's entries. One context per container extraction."""

    def __init__(self, store: BlobStore, limits: Limits, workdir: Path, deadline: float | None = None,
                 budget_bytes: int | None = None, source_length: int | None = None):
        self.store = store
        self.limits = limits
        self.workdir = Path(workdir)
        self.entries: dict[str, Entry] = {}
        self.order: list[str] = []
        self.meta: dict[str, Any] = {}
        self.warnings: list[str] = []
        self.deadline = deadline
        # budget_bytes: what the scan has left for this container; source_length: the compressed input it decodes
        self.budget = Budget(limits, output_room=budget_bytes, source_length=source_length, deadline=deadline)
        self.small: dict[str, bytes] = {}  # content of the small files stored so far, by SHA-256 (see SMALL_PAYLOAD)
        self._small_bytes = 0
        self.consumed: int | None = None  # bytes of the source the format actually used
        self._tmpdirs: list[Path] = []
        self._next_suffix: dict[str, int] = {}

    @property
    def bytes_written(self) -> int:
        return self.budget.bytes_written

    @property
    def budget_bytes(self) -> int:
        """The most this container may output in total (the tightest of container, scan and ratio budgets)."""
        return self.budget.output_limit()[0]

    @property
    def source_length(self) -> int | None:
        return self.budget.source_length

    # -- limits -----------------------------------------------------------------
    def check(self) -> None:
        self.budget.check("time")
        self.budget.check("entries", used=len(self.entries))

    def _remaining(self) -> int:
        return self.budget.room("output")

    # -- entries ----------------------------------------------------------------
    def _unique(self, rel: str) -> str:
        if rel not in self.entries:
            return rel
        # the next free suffix per name is remembered: 20,000 members all named "a" must not cost 200 million
        # lookups (the search restarted at ~2 for every duplicate)
        i = self._next_suffix.get(rel, 2)
        while f"{rel}~{i}" in self.entries:
            i += 1
        self._next_suffix[rel] = i + 1
        return f"{rel}~{i}"

    def _missing_parents(self, rel: str) -> list[str]:
        parent = posixpath.dirname(rel)
        missing = []
        while parent and parent not in self.entries:
            missing.append(parent)
            parent = posixpath.dirname(parent)
        return missing

    def _ensure_parents(self, rel: str) -> None:
        for p in reversed(self._missing_parents(rel)):
            self.entries[p] = Entry(p, "dir")
            self.order.append(p)

    def _add(self, e: Entry, replace_dir: bool = False) -> str:
        self.check()
        if not e.rel:
            if e.kind == "dir":
                return ""
            e.rel = "_unnamed"
        existing = self.entries.get(e.rel)
        if existing is not None:
            if existing.kind == "dir" and e.kind == "dir":
                if e.mode is not None:
                    existing.mode = e.mode
                return e.rel
            if existing.kind == "dir" and not replace_dir:
                e.rel = self._unique(e.rel)
            else:
                e.rel = self._unique(e.rel)
        # reserve before mutating: the entry and every directory it implies must fit the entry limit
        self.budget.check("entries", len(self._missing_parents(e.rel)) + 1, used=len(self.entries))
        self._ensure_parents(e.rel)
        self.entries[e.rel] = e
        self.order.append(e.rel)
        return e.rel

    def add_dir(self, rel: str | bytes, mode: int | None = None) -> str:
        return self._add(Entry(norm_rel(rel), "dir", mode=mode))

    def add_symlink(self, rel: str | bytes, target: str | bytes, mode: int | None = None,
                    meta: dict[str, Any] | None = None) -> str:
        if isinstance(target, bytes):
            target = target.decode("utf-8", "surrogateescape")
        return self._add(Entry(norm_rel(rel), "symlink", target=target.replace("\x00", ""), mode=mode,
                               meta=dict(meta or {})))

    def add_other(self, rel: str | bytes, what: str, mode: int | None = None) -> str:
        return self._add(Entry(norm_rel(rel), "other", mode=mode, meta={"type": what}))

    def add_file(self, rel: str | bytes, data: bytes | BinaryIO | Path | None = None, *, mode: int | None = None,
                 length: int | None = None, meta: dict[str, Any] | None = None) -> str:
        """Add a regular file from bytes, a readable stream, or a path on disk."""
        self.check()
        room, name, ceiling = self.budget.file_room()
        if data is None:
            data = b""
        if isinstance(data, (bytes, bytearray, memoryview)):
            data = bytes(data)
            if len(data) > room:
                raise self.budget.overrun(name, ceiling, len(data))
            sha, n = self.store.put_bytes(data)
        elif isinstance(data, Path):
            with open(data, "rb") as f:
                sha, n = self._store_stream(f, room, name, ceiling, length)
        else:
            sha, n = self._store_stream(data, room, name, ceiling, length)
        self.budget.charge("output", n)
        held = getattr(self.store, "last_small", None)
        if held is not None and len(held) == n and n and sha not in self.small and self._small_bytes + n <= SMALL_TOTAL:
            self.small[sha] = held
            self._small_bytes += n
        return self._add(Entry(norm_rel(rel), "file", sha256=sha, size=n, mode=mode, meta=dict(meta or {})))

    def _store_stream(self, src: BinaryIO, room: int, name: str, ceiling: int,
                      length: int | None) -> tuple[str, int]:
        try:
            return self.store.put_stream(src, limit=room, length=length)
        except LimitExceeded:
            raise self.budget.overrun(name, ceiling) from None

    def warn(self, msg: str) -> None:
        if len(self.warnings) < 200:
            self.warnings.append(msg)

    def tempdir(self) -> Path:
        """A scratch directory the handler may use (removed after extraction)."""
        d = Path(tempfile.mkdtemp(dir=self.workdir))
        self._tmpdirs.append(d)
        return d

    def cleanup(self) -> None:
        for d in self._tmpdirs:
            shutil.rmtree(d, ignore_errors=True)
        self._tmpdirs.clear()

    def ingest_tree(self, root: Path, prefix: str = "", *, exclude: tuple[Path, ...] = ()) -> None:
        """Import a directory tree written by an external tool (symlinks preserved as entries)."""
        root = Path(root)
        excluded = {p.resolve() for p in exclude}
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False,
                                                   onerror=lambda exc: self.warn(str(exc))):
            dirnames[:] = sorted(d for d in dirnames if Path(dirpath, d) not in excluded)
            filenames = sorted(fn for fn in filenames if Path(dirpath, fn) not in excluded)
            rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
            rel_dir = "" if rel_dir == "." else rel_dir
            for d in list(dirnames):
                full = os.path.join(dirpath, d)
                rel = posixpath.join(prefix, rel_dir, d)
                if os.path.islink(full):
                    self.add_symlink(rel, os.readlink(full), meta=_mtime(full))
                    dirnames.remove(d)
                elif _dir_reparse_point(full):
                    # a Windows junction or other directory reparse point is never descended into: it can lead out
                    # of the tree. Recorded as a link where the target is readable, else as skipped
                    dirnames.remove(d)
                    try:
                        self.add_symlink(rel, os.readlink(full), meta=_mtime(full))
                    except (OSError, ValueError):
                        self.warn(f"{rel}: directory reparse point not followed")
                        self.add_other(rel, "reparse-point")
                else:
                    self.add_dir(rel)
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                rel = posixpath.join(prefix, rel_dir, fn)
                if os.path.islink(full):
                    self.add_symlink(rel, os.readlink(full), meta=_mtime(full))
                elif os.path.isfile(full):
                    try:
                        self.add_file(rel, Path(full), meta=_mtime(full))
                    except OSError as ex:
                        # a file the host will not open (permissions, an antivirus block) is recorded, not fatal
                        self.warn(f"{rel}: unreadable: {type(ex).__name__}: {ex.strerror or ex}")
                        self.add_other(rel, "unreadable")
                else:
                    self.add_other(rel, "special")


class Handler:
    """Base class for format handlers.

    Subclasses set ``name`` and ``magics`` (list of (offset_of_magic_within_format, bytes))
    and implement ``probe`` and ``extract``.
    """

    name: str = ""
    uses_source_name: bool = False
    fmt: str = ""  # format label for nodes; defaults to name
    magics: list[tuple[int, bytes]] = []
    tail_magics: list[tuple[int, bytes]] = []  # (distance from the end of the file, magic): trailer formats (UDIF)
    is_filesystem: bool = False  # children form a rooted tree (rel paths start at "/")
    # run in the isolated worker process (memory cap, crash and hang containment); a handler opts out only when
    # it does no parsing of its own that hostile input could drive (see IN_PROCESS_OK in the tests)
    isolate: bool = True
    carvable: bool = True  # may be found at a non-zero offset inside an unknown blob
    priority: int = 50  # higher wins when two matches start at the same offset
    # Optional hooks the engine reads with ``getattr`` (declared here so a handler's opt-in is documented in one place).
    zero_probe: bool = False  # no magic: tried at offset 0 of a file nothing identified (its probe checks a checksum)
    appended: bool = False  # tried for an executable's overlay (installers, self-extractors)
    # named-leaf hook (Engine._named_leaf): a raw image with no magic that is identified by its own layout (a Cortex-M
    # vector table). It is tried at offset 0 of a file no other handler identified, and it is never extracted: the node
    # gets ``meta["named_leaf"]`` (its format stays ``data``) and stays a leaf, so every detector that scans ``data`` leaves still sees it.
    named_leaf: bool = False
    # blind-decode hook (salvage/blind.py): offered a firmware-level file with no magic; the probe must accept only on an
    # exact length, a checksum, a size prefix or a parse that cannot be noise
    blind: bool = False
    blind_size: tuple[int, int] = (64, 256 << 20)  # smallest and largest input offered
    blind_entropy: float = 0.0  # least entropy (bits per byte) of the first 64 KiB
    blind_suffixes: tuple[str, ...] = ()  # file-name endings that let it try a file inside an extracted file system
    # sibling-file hook (Engine._siblings): a function of the input's file name returning a regular expression (full
    # match) for the names of files next to it that belong to the same set, or None. The engine lists the input's own
    # directory (never beyond it, no links, bounded) and passes the matching names in ``match.info["siblings"]``.
    sibling_pattern: Callable[[str], str | None] | None = None

    def probe(self, f: BinaryIO, offset: int, size: int) -> Match | None:  # pragma: no cover - interface
        raise NotImplementedError

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, match: Match) -> None:  # pragma: no cover
        raise NotImplementedError

    # helpers
    def match(self, offset: int, length: int | None, **info: Any) -> Match:
        return Match(self.name, offset, length, self.fmt or self.name, info)


def read_at(f: BinaryIO, offset: int, n: int) -> bytes:
    f.seek(offset)
    return f.read(n)


class Window(io.RawIOBase):
    """A read-only, seekable view of ``length`` bytes of ``f`` starting at ``offset``."""

    def __init__(self, f: BinaryIO, offset: int, length: int | None):
        f.seek(0, 2)
        end = f.tell()
        self.f = f
        self.start = offset
        self.end = end if length is None else min(end, offset + length)
        self.pos = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, pos: int, whence: int = 0) -> int:
        if whence == 0:
            self.pos = pos
        elif whence == 1:
            self.pos += pos
        else:
            self.pos = (self.end - self.start) + pos
        self.pos = max(0, self.pos)
        return self.pos

    def tell(self) -> int:
        return self.pos

    def readinto(self, b) -> int:  # type: ignore[override]
        avail = self.end - self.start - self.pos
        if avail <= 0:
            return 0
        n = min(len(b), avail)
        self.f.seek(self.start + self.pos)
        data = self.f.read(n)
        b[: len(data)] = data
        self.pos += len(data)
        return len(data)

    def size(self) -> int:
        return self.end - self.start


def iter_chunks(f: BinaryIO, size: int = CHUNK) -> Iterable[bytes]:
    while True:
        b = f.read(size)
        if not b:
            return
        yield b
