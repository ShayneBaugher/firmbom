"""Read-only views over an extracted tree for detectors.

``FsRoot`` gives path-based access to one filesystem (squashfs, ext4, tar of a
rootfs, Android partition, ...), with symlink resolution confined to that
filesystem. ``ScanView`` is what every detector receives.
"""

from __future__ import annotations

import fnmatch
import posixpath
import threading
from functools import cached_property
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator

from ..extract.engine import Tree
from ..model import Node

SYSTEM_METADATA = (
    "/etc/os-release", "/usr/lib/os-release", "/usr/lib/opkg/status", "/var/lib/opkg/status",
    "/usr/share/opkg/status", "/var/lib/dpkg/status", "/lib/apk/db/installed", "/var/lib/apk/db/installed",
    "/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite",
)
ROOT_MARKERS = {"etc", "bin", "sbin", "usr", "lib", "lib64", "var", "system", "vendor", "proc", "dev", "sys",
                "app", "framework", "priv-app", "boot", "opt", "mnt", "tmp", "root", "home", "data"}


SMALL_FILE = 256 << 10  # files up to this size are read once and served from memory
SMALL_CACHE_BYTES = 96 << 20


class _SmallCache:
    """Whole contents of small blobs by SHA-256, bounded (oldest dropped first). Every detector, the overviews and
    the audit read the same few hundred thousand small files; a fresh open of each costs milliseconds on a
    scanned disk. Contents are identified by their hash, so what is returned never depends on cache state."""

    def __init__(self) -> None:
        self._data: dict[str, bytes] = {}
        self._bytes = 0
        self._lock = threading.Lock()

    def get(self, tree, node: Node) -> bytes | None:
        sha = node.sha256
        with self._lock:
            data = self._data.get(sha)
        if data is not None:
            return data
        try:
            with open(tree.blob_path(node), "rb") as f:
                data = f.read(SMALL_FILE + 1)
        except OSError:
            return None
        if len(data) > SMALL_FILE:
            return None
        with self._lock:
            if sha not in self._data:
                self._data[sha] = data
                self._bytes += len(data)
                while self._bytes > SMALL_CACHE_BYTES and self._data:
                    old = next(iter(self._data))
                    self._bytes -= len(self._data.pop(old))
        return data


def _small_cache(tree) -> _SmallCache:
    cache = getattr(tree, "_small_read_cache", None)
    if cache is None:
        cache = _SmallCache()
        try:
            tree._small_read_cache = cache
        except AttributeError:
            pass
    return cache


class FsRoot:
    def __init__(self, tree: Tree, container: Node, prefix: str = "", *, exclude: tuple[str, ...] = (),
                 index: dict[str, Node] | None = None):
        self.tree = tree
        self.container = container
        self.prefix = prefix.rstrip("/")  # e.g. "/rootfs" when a tar wraps the real root
        self._index: dict[str, Node] = {}
        if index is None:
            index = {n.rel: n for n in tree.under_root(container.id) if n.rel is not None}
        for rel, n in index.items():
            if self.prefix and not rel.startswith(self.prefix + "/"):
                continue
            if any(rel == path or rel.startswith(path + "/") for path in exclude):
                continue
            self._index.setdefault(rel[len(self.prefix):], n)

    @property
    def label(self) -> str:
        return self.container.path + (self.prefix or "")

    @property
    def fmt(self) -> str | None:
        return self.container.fmt

    def __repr__(self) -> str:
        return f"FsRoot({self.label})"

    def __contains__(self, path: str) -> bool:
        return self.get(path) is not None

    def paths(self) -> Iterable[str]:
        return self._index.keys()

    def nodes(self) -> Iterable[tuple[str, Node]]:
        return self._index.items()

    def lget(self, path: str) -> Node | None:
        """Look up without following a final symlink."""
        return self._index.get(_clean(path))

    def get(self, path: str, follow: bool = True) -> Node | None:
        path = _clean(path)
        for _ in range(40):
            node = self._resolve_dirs(path)
            if node is None:
                return None
            if node.kind != "symlink" or not follow:
                return node
            path = _clean(posixpath.join(posixpath.dirname(path), node.link_target or ""))
        return None

    def _resolve_dirs(self, path: str) -> Node | None:
        n = self._index.get(path)
        if n is not None:
            return n
        # resolve symlinked parent directories (e.g. /lib -> /usr/lib)
        parts = path.strip("/").split("/")
        cur = ""
        for i, p in enumerate(parts):
            cur = cur + "/" + p
            node = self._index.get(cur)
            if i == len(parts) - 1:
                # the final component is returned as it is: get() decides whether to follow it (follow=False
                # must see the link itself)
                return node
            hops = 0
            while node is not None and node.kind == "symlink" and hops < 40:
                cur = _clean(posixpath.join(posixpath.dirname(cur), node.link_target or ""))
                node = self._index.get(cur)
                hops += 1
            if node is None:
                return None
        return self._index.get(cur)

    def read(self, path: str, limit: int | None = 64 << 20) -> bytes | None:
        n = self.get(path)
        if n is None or n.kind != "file" or not n.sha256:
            return None
        if 0 < (n.size or 0) <= SMALL_FILE:
            data = _small_cache(self.tree).get(self.tree, n)
            if data is not None:
                return data[:limit] if limit else data
        with open(self.tree.blob_path(n), "rb") as f:
            return f.read(limit) if limit else f.read()

    def text(self, path: str, limit: int | None = 16 << 20) -> str | None:
        b = self.read(path, limit)
        return None if b is None else b.decode("utf-8", "replace")

    def listdir(self, path: str) -> list[str]:
        if _clean(path) == "/":
            return sorted({p[1:].split("/")[0] for p in self._index if len(p) > 1})
        d = self.get(path)
        if d is None:
            return []
        want = _clean(path)
        # use the resolved directory's own rel path
        if d.rel is not None:
            want = d.rel[len(self.prefix):] if self.prefix and d.rel.startswith(self.prefix) else d.rel
        want = want.rstrip("/")
        out = []
        for c in self.tree.kids(d.id):
            out.append(c.path.rsplit("/", 1)[-1])
        if not out:  # fall back on index scan (dir nodes created implicitly)
            pre = want + "/"
            out = sorted({p[len(pre):].split("/")[0] for p in self._index if p.startswith(pre)})
        return out

    def glob(self, pattern: str) -> list[tuple[str, Node]]:
        pattern = _clean(pattern)
        return [(p, n) for p, n in self._index.items() if fnmatch.fnmatchcase(p, pattern)]

    def files(self) -> Iterator[tuple[str, Node]]:
        for p, n in self._index.items():
            if n.kind == "file":
                yield p, n


def _clean(path: str) -> str:
    p = posixpath.normpath("/" + (path or "").lstrip("/"))
    return "/" if p in ("/", "//") else p.rstrip("/")


class ScanView:
    def __init__(self, tree: Tree):
        self.tree = tree
        self.nodes = tree.nodes

    def for_image(self, nodes: list[Node], roots: list[FsRoot]) -> ScanView:
        view = ScanView(self.tree)
        view.nodes = nodes
        view.fs_roots = roots
        return view

    def open(self, node: Node) -> BinaryIO:
        return open(self.tree.blob_path(node), "rb")

    def read(self, node: Node, n: int | None = None, offset: int = 0) -> bytes:
        sha = node.sha256
        size = node.size or 0
        if sha and 0 < size <= SMALL_FILE:
            data = _small_cache(self.tree).get(self.tree, node)
            if data is not None:
                return data[offset:] if n is None else data[offset:offset + n]
        with self.open(node) as f:
            f.seek(offset)
            return f.read(n) if n is not None else f.read()

    def blob_path(self, node: Node) -> Path:
        return self.tree.blob_path(node)

    def files(self) -> Iterator[Node]:
        for n in self.nodes:
            if n.kind == "file" and n.sha256:
                yield n

    def leaf_files(self) -> Iterator[Node]:
        """Files that were not unpacked further (the things that actually ship)."""
        for n in self.files():
            if not n.extracted and not n.meta.get("false_carve"):
                yield n

    def unique_leaf_files(self) -> dict[str, list[Node]]:
        out: dict[str, list[Node]] = {}
        for n in self.leaf_files():
            out.setdefault(n.sha256 or "", []).append(n)
        return out

    def display_path(self, node: Node) -> str:
        return node.path

    @cached_property
    def fs_roots(self) -> list[FsRoot]:
        roots: list[FsRoot] = []
        for c in self.tree.roots():
            base = FsRoot(self.tree, c)
            direct = _system_prefixes(base)
            prefixes = direct or [_effective_prefix(base)]
            for prefix in prefixes:
                nested = tuple(p for p in direct if p != prefix and p.startswith(prefix + "/"))
                roots.append(FsRoot(self.tree, c, prefix, exclude=nested, index=base._index)
                             if prefix or nested else base)
        return roots


def _system_prefixes(root: FsRoot) -> list[str]:
    prefixes = set()
    for path, node in root.nodes():
        if node.kind not in ("file", "symlink"):
            continue
        for suffix in SYSTEM_METADATA:
            if path.endswith(suffix):
                prefix = path[:-len(suffix)]
                # /usr/lib/os-release also matches inside a normal system root.
                entry = root.lget(prefix) if prefix else root.container
                if entry is not None and (not prefix or entry.kind == "dir"):
                    prefixes.add(prefix)
    return sorted(prefixes)


def _effective_prefix(root: FsRoot, max_depth: int = 3) -> str:
    """If a tree wraps the real filesystem in a directory (rootfs/, squashfs-root/), return that prefix."""
    # the names directly under each directory, built once (a wide tree scored per candidate cost a full index scan
    # each); a descendant's first component counts, as before, even when its directory has no entry of its own
    children: dict[str, set[str]] = {}
    for p in root.paths():
        parts = p.strip("/").split("/")
        for i in range(len(parts)):
            children.setdefault("/" + "/".join(parts[:i]) if i else "/", set()).add(parts[i])

    def score(prefix: str) -> int:
        key = "/" + prefix.strip("/") if prefix.strip("/") else "/"
        return len(children.get(key, set()) & ROOT_MARKERS)

    if score("/") >= 2:
        return ""
    frontier = [""]
    for _ in range(max_depth):
        nxt = []
        for pre in frontier:
            for child in root.listdir(pre or "/"):
                cand = f"{pre}/{child}"
                n = root.lget(cand)
                if n is None or n.kind != "dir":
                    continue
                if score(cand) >= 2:
                    return cand
                nxt.append(cand)
        frontier = nxt[:200]
    return ""
