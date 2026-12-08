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
from typing import Any, BinaryIO, Iterable

CHUNK = 1 << 20


class LimitExceeded(Exception):
    """Raised when an extraction exceeds a size, count or time limit."""


class NotThisFormat(Exception):
    """Raised by a handler when, on closer inspection, the data is not its format."""


@dataclass
class Limits:
    max_depth: int = 16
    max_total_bytes: int = 64 << 30  # all extracted content, whole scan
    max_container_bytes: int = 16 << 30  # one container's output
    max_file_bytes: int = 8 << 30
    max_entries_per_container: int = 2_000_000
    max_total_nodes: int = 5_000_000
    container_timeout_s: float = 1800.0
    max_carve_scan_bytes: int = 8 << 30
    max_carves_per_file: int = 512
    max_ratio: float = 2000.0  # decompressed/compressed ratio guard (zip bombs)
    worker_memory_bytes: int = 1536 << 20  # memory one isolated handler process may commit (0: no cap)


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


class BlobStore:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.tmp = self.root / "_tmp"
        self.tmp.mkdir(exist_ok=True)

    def path(self, sha: str) -> Path:
        return self.root / sha[:2] / sha

    def has(self, sha: str) -> bool:
        return self.path(sha).exists()

    def _commit(self, tmp: Path, sha: str) -> None:
        dst = self.path(sha)
        if dst.exists():
            tmp.unlink(missing_ok=True)
            return
        dst.parent.mkdir(exist_ok=True)
        try:
            os.replace(tmp, dst)
        except OSError:
            if dst.exists():
                tmp.unlink(missing_ok=True)
            else:
                raise

    def put_stream(self, src: BinaryIO, limit: int | None = None, length: int | None = None) -> tuple[str, int]:
        """Copy ``src`` (up to ``length`` bytes) into the store; raise LimitExceeded past ``limit``."""
        h = hashlib.sha256()
        n = 0
        fd, name = tempfile.mkstemp(dir=self.tmp)
        tmp = Path(name)
        try:
            with os.fdopen(fd, "wb") as out:
                while True:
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


def _mtime(path: str) -> dict[str, int]:
    """The modification time of a file on disk (not following symlinks) as entry metadata."""
    try:
        return {"mtime": int(os.lstat(path).st_mtime)}
    except OSError:
        return {}


class ExtractContext:
    """Collects a container's entries. One context per container extraction."""

    def __init__(self, store: BlobStore, limits: Limits, workdir: Path, deadline: float | None = None,
                 budget_bytes: int | None = None):
        self.store = store
        self.limits = limits
        self.workdir = Path(workdir)
        self.entries: dict[str, Entry] = {}
        self.order: list[str] = []
        self.meta: dict[str, Any] = {}
        self.warnings: list[str] = []
        self.bytes_written = 0
        self.deadline = deadline
        self.budget_bytes = limits.max_container_bytes if budget_bytes is None else min(budget_bytes, limits.max_container_bytes)
        self.consumed: int | None = None  # bytes of the source the format actually used
        self._tmpdirs: list[Path] = []
        self._next_suffix: dict[str, int] = {}

    # -- limits -----------------------------------------------------------------
    def check(self) -> None:
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise LimitExceeded("container extraction timed out")
        if len(self.entries) > self.limits.max_entries_per_container:
            raise LimitExceeded("too many entries in one container")

    def _remaining(self) -> int:
        return max(0, self.budget_bytes - self.bytes_written)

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

    def _ensure_parents(self, rel: str) -> None:
        parent = posixpath.dirname(rel)
        missing = []
        while parent and parent not in self.entries:
            missing.append(parent)
            parent = posixpath.dirname(parent)
        for p in reversed(missing):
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
        limit = min(self.limits.max_file_bytes, self._remaining())
        if data is None:
            data = b""
        if isinstance(data, (bytes, bytearray, memoryview)):
            data = bytes(data)
            if len(data) > limit:
                raise LimitExceeded("container output budget exhausted")
            sha, n = self.store.put_bytes(data)
        elif isinstance(data, Path):
            with open(data, "rb") as f:
                sha, n = self.store.put_stream(f, limit=limit, length=length)
        else:
            sha, n = self.store.put_stream(data, limit=limit, length=length)
        self.bytes_written += n
        return self._add(Entry(norm_rel(rel), "file", sha256=sha, size=n, mode=mode, meta=dict(meta or {})))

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
    is_filesystem: bool = False  # children form a rooted tree (rel paths start at "/")
    # run in the isolated worker process (memory cap, crash and hang containment); a handler opts out only when
    # it does no parsing of its own that hostile input could drive (see IN_PROCESS_OK in the tests)
    isolate: bool = True
    carvable: bool = True  # may be found at a non-zero offset inside an unknown blob
    priority: int = 50  # higher wins when two matches start at the same offset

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
