"""Recursive, defensive unpacking of a firmware image into a virtual file tree.

Every file is identified; containers are extracted (in a child process for
third-party parsers), unknown blobs are carved for embedded formats, and every
failure is recorded instead of raised. Bytes that no handler explains are kept
as "gaps" so the analyzers can still scan them.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import re
import tempfile
import time
from collections import deque
from pathlib import Path
from typing import Any, Iterable

from ..model import Node, ScanStats
from . import external, unmask
from .base import BlobStore, Budget, Entry, ExtractContext, LimitExceeded, Limits, Match, NotThisFormat
from .identify import HEAD, leaf_format
from .pool import WorkerDied
from .registry import IMPORT_ERRORS, by_name, handlers
from .salvage.known import known_stream
from .salvage.runs import scan_spans
from .salvage import blind as salvage_blind, endrecord as salvage_endrecord, header as vendor_header, zeroprobe as salvage_zeroprobe, magics as salvage_magics, report as salvage_report, startonly, steps as salvage_steps, trailing as salvage_trailing

APPENDED_ARCHIVE_HOSTS = frozenset({"elf", "pe", "mz", "macho"})
# a file named as a kernel image (boot/kernel, vmlinuz, zImage-4.14, Image.gz) and the compressed streams a
# kernel boot wrapper carries its image in (xz, gzip, lzma with the kernel's default properties)
_KERNEL_FILE_NAME = re.compile(r"(?:^|/)(?:kernel|vmlinu[xz]|[zbu]?Image)(?:[.-][\w.-]*)?$")
_KERNEL_PAYLOAD_MAGICS = (b"\xfd7zXZ\x00", b"\x1f\x8b\x08\x00", b"\x5d\x00\x00\x80\x00")

log = logging.getLogger("firmbom.extract")

SMALL_KEEP = 128 << 20  # small file contents the engine holds for identification (oldest dropped first)
MIN_GAP = 256  # gaps smaller than this are not worth scanning separately
UNKNOWN_BLOB_MIN = 64 << 10  # a firmware-level blob of this size that nothing explains is recorded as unknown data
SALVAGE_MIN = 64  # smallest firmware-level blob the salvage steps look at (each step has its own floor)
SALVAGE_ELF_LIMIT = 1024  # ELF programs carved from one file system decoded from a damaged stream
MAX_SIBLING_DIR = 200_000  # directory entries looked at when a handler asks for the files beside the input
MAX_SIBLINGS = 4096  # names offered
SALVAGE_ELF_MIN = 4 << 10  # a shared library of a small project (libuci, libubox) is a few tens of KiB
# Formats that are leaves for structure but may hide whole payloads inside (kernels, firmware).
FS_TAIL_FORMATS = frozenset({"fat", "exfat", "ntfs", "ext2", "ext3", "ext4"})  # volumes that a partition rounds up
PARTITION_TABLES = frozenset({"mbr", "gpt"})  # handlers whose partitions can be windows onto one larger volume
WHOLE_TAIL = 512 << 10  # a volume ending this close to the end of the file covers it (GPT backup header, alignment)
CARVE_LEAVES ={None, "mz", "data", "vdex"}  # (vdex: the pre-optimised app's dex files sit inside it)


class Tree:
    def __init__(self, store: BlobStore):
        self.store = store
        self.nodes: list[Node] = []
        self.children: dict[int, list[int]] = {}
        self.external: dict[str, Path] = {}  # sha -> original path (input file not copied)
        self.stats = ScanStats()

    def add(self, **kw: Any) -> Node:
        n = Node(id=len(self.nodes), **kw)
        self.nodes.append(n)
        if n.parent is not None:
            self.children.setdefault(n.parent, []).append(n.id)
        return n

    def blob_path(self, node_or_sha: Node | str) -> Path:
        sha = node_or_sha if isinstance(node_or_sha, str) else node_or_sha.sha256
        assert sha
        if sha in self.external:
            return self.external[sha]
        return self.store.path(sha)

    def kids(self, node_id: int) -> list[Node]:
        return [self.nodes[i] for i in self.children.get(node_id, ())]

    def walk(self, node_id: int = 0) -> Iterable[Node]:
        stack = [node_id]
        while stack:
            nid = stack.pop()
            yield self.nodes[nid]
            stack.extend(reversed(self.children.get(nid, ())))

    def roots(self) -> list[Node]:
        """Nodes whose children form a filesystem tree."""
        return [n for n in self.nodes if n.meta.get("is_root")]

    def under_root(self, root_id: int) -> Iterable[Node]:
        for n in self.walk(root_id):
            if n.id != root_id and n.root == root_id:
                yield n

    def to_jsonable(self) -> list[dict[str, Any]]:
        out = []
        for n in self.nodes:
            d = {"id": n.id, "path": n.path, "kind": n.kind, "parent": n.parent, "size": n.size}
            for k in ("sha256", "fmt", "link_target", "mode", "root", "rel"):
                v = getattr(n, k)
                if v is not None:
                    d[k] = v
            if n.extracted:
                d["extracted"] = True
            if n.meta:
                d["meta"] = n.meta
            out.append(d)
        return out


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


class Extractor:
    def __init__(self, workdir: Path, limits: Limits | None = None, isolate: bool = True, *,
                 deep_extract: bool = False):
        # absolute: isolated workers run in another working directory and open job files by this path
        self.workdir = Path(workdir).resolve()
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.limits = limits or Limits()
        self.store = BlobStore(self.workdir / "blobs")
        self.tree = Tree(self.store)
        self.isolate = isolate
        self.budget = Budget(self.limits)  # the scan's budget: scan-wide bytes, nodes, depth, probes of one file
        self._carve_cut: str | None = None  # set by carve() when probing stopped early
        self._done_blobs: dict[tuple, tuple[list[Entry], dict, list[str], int | None]] = {}
        self._handlers = handlers()
        self._named_handlers = sorted((h for h in self._handlers if h.named_leaf), key=lambda h: (-h.priority, h.name))
        self._named: dict[int, Match] = {}  # node id -> the named-leaf match found while it was identified
        self._magic_index = self._build_magic_index()
        # the same magics grouped by (offset, length): one slice and one lookup per group instead of one comparison per
        # magic when a file is identified (there are hundreds of magics and a scan identifies every leaf)
        groups: dict[tuple[int, int], dict[bytes, list[int]]] = {}
        for i, (magic, moff, _h) in enumerate(self._magic_index):
            groups.setdefault((moff, len(magic)), {}).setdefault(magic, []).append(i)
        self._magic_groups = sorted(groups.items())
        # the head read to identify a file covers every handler's magic (UFS2 at 0x1055c, btrfs at 0x10040), capped at 1 MiB
        self._head_window = max(max(HEAD, 0x10000), min(1 << 20, max((o + len(m) for m, o, _ in self._magic_index), default=0)))
        self.external_tools, self.unavailable_tools = external.discover() if deep_extract else ({}, {})
        self._external_results: dict[tuple, tuple[Any, str | None]] = {}
        self._binwalk_candidates: dict[int, dict] = {}
        self._pool: Any = None  # the long-lived isolated handler process (pool.WorkerPool), started on demand
        self._salvage_idx: list[tuple[bytes, int, Any]] | None = None  # magics of the not-carvable handlers
        self._salvage_magics: dict[bytes, list[tuple[int, Any]]] | None = None  # magics of 4 bytes and more
        self._pairs_done: set[int] = set()  # nodes already tried as one chip of an interleaved ROM pair
        self._pe_facts: dict[str, dict | None] = {}  # sha256 of a UEFI module image -> its header facts
        # small stored files by SHA-256 (from ExtractContext.small): identified from memory, not by reopening them
        self._small: dict[str, bytes] = {}
        self._small_bytes = 0
        self._run_small: dict[str, bytes] = {}

    def _keep_small(self) -> None:
        for sha, data in self._run_small.items():
            if sha not in self._small:
                self._small[sha] = data
                self._small_bytes += len(data)
        self._run_small = {}
        while self._small_bytes > SMALL_KEEP and self._small:  # oldest first
            old = self._small.pop(next(iter(self._small)))
            self._small_bytes -= len(old)

    def close(self) -> None:
        """End the isolated handler process; scan() and scan_dir() do this when they return."""
        if self._pool is not None:
            self._pool.close()
            self._pool = None

    @property
    def total_bytes(self) -> int:
        """Extracted file bytes across the scan (the scan budget's count)."""
        return self.budget.scan_bytes

    @total_bytes.setter
    def total_bytes(self, value: int) -> None:
        self.budget.scan_bytes = value

    # ------------------------------------------------------------------ magics
    def _build_magic_index(self) -> list[tuple[bytes, int, Any]]:
        idx = []
        for h in self._handlers:
            for off, magic in h.magics:
                idx.append((magic, off, h))
        return idx

    def _probe(self, h: Any, f: Any, offset: int, size: int) -> Match | None:
        self.budget.charge("probes")  # LimitExceeded propagates: a probe budget is never read as "not this format"
        try:
            m = h.probe(f, offset, size)
        except Exception as e:  # noqa: BLE001 - a probe crash means "not this format"
            log.debug("probe %s at %#x failed: %s", h.name, offset, e)
            return None
        if m is not None and m.length is not None and m.length <= 0:
            return None
        return m

    def identify_at_zero(self, path: Path, size: int, f: Any = None) -> Match | None:
        return self._identify_at(path, 0, size, f)

    def _identify_at(self, path: Path, offset: int, end: int, f: Any = None) -> Match | None:
        """The best handler match at ``offset``. ``f`` is the file already open for reading (one open per file: an
        open costs milliseconds under a virus scanner, and a scan opens every one of its leaves)."""
        if f is None:
            with open(path, "rb") as own:
                return self._identify_open(own, offset, end)
        return self._identify_open(f, offset, end)

    def _identify_open(self, f: Any, offset: int, end: int) -> Match | None:
        best: Match | None = None
        best_prio = -1
        f.seek(offset)
        head = f.read(min(end - offset, self._head_window))
        hits: list[int] = []
        for (moff, n), table in self._magic_groups:
            found = table.get(head[moff:moff + n])
            if found:
                hits.extend(found)
        rivals: list[tuple[int, Match]] = []  # matches that are not a partition table, with their priority
        for i in sorted(hits):  # in index order, as the one-by-one comparison visited them
            h = self._magic_index[i][2]
            m = self._probe(h, f, offset, end)
            if m is None or m.offset != offset:
                continue
            if h.name not in PARTITION_TABLES:
                rivals.append((h.priority, m))
            if h.priority > best_prio:
                best, best_prio = m, h.priority
        if best is not None and best.handler in PARTITION_TABLES and offset == 0 and rivals:
            # a volume that covers the whole file (a hybrid ISO: the partition table is only a window onto it) is the
            # file; the table's partitions are parts of that volume
            covering = [(p, m) for p, m in rivals if m.length is not None and end - m.length <= WHOLE_TAIL]
            if covering:
                covering.sort(key=lambda pm: -pm[0])  # stable: the first of equal priority stays first
                table = best.handler
                best = covering[0][1]
                best.info["whole"] = True
                best.info["hybrid_table"] = table  # the partition table the volume displaced
        if offset == 0:  # trailer formats (UDIF .dmg): the magic sits near the end, the start may look like anything
            for h in self._handlers:
                for back, magic in h.tail_magics:
                    if end >= back:
                        if end <= len(head):  # the whole file was read: no seek and read for each tail magic
                            tail = head[end - back:end - back + len(magic)]
                        else:
                            f.seek(end - back)
                            tail = f.read(len(magic))
                        if tail == magic:
                            m = self._probe(h, f, offset, end)
                            if m is not None and m.offset == offset and h.priority > best_prio:
                                best, best_prio = m, h.priority
        if best is None and offset == 0:  # formats with no magic (v7 tar): their probe checks a checksum instead
            for h in self._handlers:
                if h.zero_probe:
                    m = self._probe(h, f, offset, end)
                    if m is not None and m.offset == offset:
                        return m
        return best

    def carve(self, path: Path, size: int, start: int = 0) -> list[Match]:
        """Find embedded formats at any offset from ``start``. Returns non-overlapping matches sorted by offset."""
        cands: dict[int, list[Any]] = {}
        first = start
        scan_len = min(size, self.limits.max_carve_scan_bytes)
        if scan_len < size:
            self.tree.stats.limits_hit.append(
                f"carve scan covers the first {scan_len} of {size} bytes of {path.name}")
        overlap = 64
        window = 16 << 20
        carvable = [(m, o, h) for (m, o, h) in self._magic_index if h.carvable]
        uniform_magic = any(len(set(m)) == 1 for m, _, _ in carvable)  # (none today: then runs can be skipped)
        self._carve_cut = None
        if not carvable:
            return []
        with open(path, "rb") as f:
            pos = first
            while pos < scan_len:
                f.seek(pos)
                buf = f.read(min(window + overlap, scan_len - pos + overlap))
                if not buf:
                    break
                spans = scan_spans(buf, uniform_magic)  # [(0, len(buf))] unless the window holds long runs of one repeated byte
                for magic, moff, h in carvable:
                    pre = getattr(h, "carve_prefilter", None)
                    for lo, hi in spans:
                        i = buf.find(magic, lo, hi)
                        while i != -1:
                            if i < window or pos + window >= scan_len:
                                start = pos + i - moff
                                # a handler's own cheap header test, applied where the whole header is in the window: a hit
                                # that cannot pass it would be a probe (and a probe budget unit) spent for nothing
                                rejected = (pre is not None and i - moff >= 0 and i - moff + 64 <= len(buf)
                                            and not pre(buf[i - moff:i - moff + 64]))
                                if first <= start < size and not rejected:
                                    cands.setdefault(start, [])
                                    if h not in cands[start]:
                                        cands[start].append(h)
                            i = buf.find(magic, i + 1, hi)
                            if len(cands) > 200_000:  # checked per hit: a dense short magic fills a window by itself
                                self._carve_cut = "carve candidates over 200000 (magic candidates per file)"
                                break
                        if self._carve_cut:
                            break
                    if self._carve_cut:
                        break
                if self._carve_cut:
                    break
                pos += window
            matches: list[Match] = []
            for start in sorted(cands):
                best = None
                try:
                    for h in sorted(cands[start], key=lambda h: -h.priority):
                        m = self._probe(h, f, start, size)
                        if m is not None:
                            best = m
                            break
                except LimitExceeded as e:
                    # the probe budget is spent: keep what was found so far, and say the carve was cut short
                    self._carve_cut = str(e)
                    break
                if best is not None:
                    matches.append(best)
            # Greedy non-overlapping selection, earliest first, known lengths respected.
            chosen: list[Match] = []
            cursor = first
            ordered = sorted(matches, key=lambda m: (m.offset, -by_name(m.handler).priority))
            measures = 0
            for idx, m in enumerate(ordered):
                if m.offset < cursor:
                    continue
                if m.length is None and idx + 1 < len(ordered) and measures < 32:
                    # A stream of unknown length followed by other magics: decode it once to find where
                    # it really ends, so magics inside the compressed bytes cannot cut it short.
                    meas = getattr(by_name(m.handler), "measure", None)
                    if meas is not None:
                        measures += 1
                        n = meas(f, m.offset, size)
                        if n:
                            m.length = n
                chosen.append(m)
                if m.length is not None:
                    cursor = m.offset + m.length
                else:
                    cursor = m.offset + 1
                if len(chosen) >= self.limits.max_carves_per_file:
                    self.tree.stats.limits_hit.append(f"carve limit on {path.name}")
                    break
        # Unknown-length matches end where the next chosen match starts.
        for i, m in enumerate(chosen):
            if m.length is None:
                nxt = chosen[i + 1].offset if i + 1 < len(chosen) else size
                m.info["region_end"] = nxt
        return chosen

    # -------------------------------------------------------------- extraction
    @staticmethod
    def _source_length(src: Path, m: Match) -> int:
        """The compressed input a container is decoded from: its length, or the rest of the file."""
        if m.length is not None:
            return m.length
        if "region_len" in m.info:
            return int(m.info["region_len"])
        return max(1, src.stat().st_size - m.offset)

    def _run_handler(self, h: Any, src: Path, m: Match, budget: int) -> tuple[list[Entry], dict[str, Any], list[str], int | None]:
        deadline = time.monotonic() + self.limits.wall_seconds(self._source_length(src, m))
        if self.isolate and h.isolate:
            return self._run_isolated(h, src, m, budget)
        ctx = ExtractContext(self.store, self.limits, self.workdir / "tmp", deadline=deadline, budget_bytes=budget,
                             source_length=self._source_length(src, m))
        (self.workdir / "tmp").mkdir(exist_ok=True)
        err: str | None = None
        weak = False  # the handler said "this is not my format" (as opposed to failing on what it accepted)
        try:
            h.extract(src, m.offset, m.length if m.length is not None else m.info.get("region_len"), ctx, m)
        except LimitExceeded as e:
            ctx.warn(f"limit: {e}")
            self.tree.stats.limits_hit.append(f"{h.name}: {e}")
        except NotThisFormat as e:
            err = f"not {h.name}: {e}"
            weak = True
        except RecursionError:
            err = "recursion limit"
        except MemoryError:
            err = "out of memory"
        except Exception as e:  # noqa: BLE001
            err = f"{type(e).__name__}: {e}"
        finally:
            ctx.cleanup()
        self._run_small = ctx.small
        if err:
            ctx.warn(err)
            if not ctx.entries:
                raise ExtractionFailed(err, weak=weak)
        return [ctx.entries[r] for r in ctx.order], ctx.meta, ctx.warnings, ctx.consumed

    def _run_isolated(self, h: Any, src: Path, m: Match, budget: int) -> tuple[list[Entry], dict[str, Any], list[str], int | None]:
        job = {"handler": h.name, "src": str(src), "offset": m.offset, "length": m.length,
               "info": m.info, "fmt": m.fmt, "store": str(self.store.root), "workdir": str(self.workdir / "tmp"),
               "limits": self.limits.__dict__, "budget": budget, "source_length": self._source_length(src, m)}
        if self._pool is None:
            from .pool import WorkerPool
            self._pool = WorkerPool(self.workdir / "jobs", self.limits.worker_memory_bytes)
        try:
            data = self._pool.run(job, self.limits.wall_seconds(job["source_length"]) + 30)
        except WorkerDied as e:
            if e.timed_out:
                wall = self.limits.wall_seconds(job["source_length"])
                raise ExtractionFailed(f"{h.name}: the worker did not answer within the wall-clock ceiling of "
                                       f"{wall:.0f} s (three times its work allowance, at most "
                                       f"{self.limits.container_ceiling_s:g} s)", limited=True) from None
            raise ExtractionFailed(f"{h.name}: {e}") from None
        entries = [Entry(**e) for e in data["entries"]]
        self._run_small = {sha: bytes.fromhex(h) for sha, h in (data.get("small") or {}).items()}
        if data.get("limit"):
            self.tree.stats.limits_hit.append(f"{h.name}: {data['limit']}")
        if data.get("error") and not entries:
            raise ExtractionFailed(data["error"], weak=str(data["error"]).startswith(f"not {h.name}"))
        warnings = data.get("warnings", [])
        if data.get("limit"):
            warnings.append(f"limit: {data['limit']}")
        if data.get("error"):
            warnings.append(data["error"])
        return entries, data.get("meta", {}), warnings, data.get("consumed")

    # ------------------------------------------------------------------- scan
    def scan(self, input_path: Path) -> Tree:
        t0 = time.monotonic()
        input_path = Path(input_path).resolve()
        size = input_path.stat().st_size
        sha = _sha256_file(input_path)
        self.tree.external[sha] = input_path
        root = self.tree.add(path=input_path.name, kind="file", parent=None, size=size, sha256=sha)
        self.tree.stats.input_bytes = size
        if input_path.is_dir():
            raise ValueError("input must be a file; use scan_dir for directories")
        queue: deque[tuple[int, int]] = deque([(root.id, 0)])
        try:
            self._drain(queue)
        finally:
            self.close()
        self._finish(t0)
        return self.tree

    def scan_dir(self, input_dir: Path, *, exclude: tuple[Path, ...] = ()) -> Tree:
        """Scan an already-extracted root filesystem directory."""
        t0 = time.monotonic()
        input_dir = Path(input_dir).resolve()
        root = self.tree.add(path=input_dir.name, kind="dir", parent=None, meta={"is_root": True})
        root.root = root.id
        root.rel = "/"
        ctx = ExtractContext(self.store, self.limits, self.workdir, budget_bytes=self.limits.max_total_bytes)
        try:
            ctx.ingest_tree(input_dir, exclude=(*exclude, self.workdir))
        except LimitExceeded as exc:
            self.tree.stats.limits_hit.append(f"{root.path}: {exc}")
            root.meta["partial"] = str(exc)
        for warning in ctx.warnings:
            self.tree.stats.errors.append({"where": root.path, "error": warning})
        manifest = [
            (e.rel, e.kind, e.sha256, e.target, e.mode)
            for e in sorted(ctx.entries.values(), key=lambda e: e.rel)
        ]
        root.sha256 = hashlib.sha256(json.dumps(manifest, ensure_ascii=True).encode("ascii")).hexdigest()
        queue: deque[tuple[int, int]] = deque()
        self._attach(root, [ctx.entries[r] for r in ctx.order], True, queue, -1)
        self.tree.stats.input_bytes = self.total_bytes = ctx.bytes_written
        try:
            self._drain(queue)
        finally:
            self.close()
        self._finish(t0)
        return self.tree

    def _finish(self, t0: float) -> None:
        st = self.tree.stats
        st.nodes = len(self.tree.nodes)
        st.files = sum(1 for n in self.tree.nodes if n.kind == "file")
        st.unique_blobs = len({n.sha256 for n in self.tree.nodes if n.sha256})
        st.seconds = round(time.monotonic() - t0, 2)
        for name, err in IMPORT_ERRORS.items():
            st.errors.append({"where": f"handler module {name}", "error": err})

    def _drain(self, queue: deque[tuple[int, int]]) -> None:
        while queue:
            nid, depth = queue.popleft()
            node = self.tree.nodes[nid]
            self.budget.begin_probing()
            try:
                self._process(node, depth, queue)
            except LimitExceeded as e:
                self._record_limit(node, e)
            except Exception as e:  # noqa: BLE001 - never let one file kill the scan
                log.exception("processing %s failed", node.path)
                self.tree.stats.errors.append({"where": node.path, "error": f"{type(e).__name__}: {e}"})
            if not self.budget.within("nodes", used=len(self.tree.nodes)):
                self.tree.stats.limits_hit.append(f"max_total_nodes {self.limits.max_total_nodes} reached")
                for pending, _ in queue:
                    self.tree.nodes[pending].meta["unprocessed"] = "maximum scan node count reached"
                break
        for nid, hit in self._binwalk_candidates.items():
            node = self.tree.nodes[nid]
            hit["status"] = "recovered" if node.extracted else "unverified"
            parent = self.tree.nodes[node.parent]
            if node.extracted:
                parent.extracted = True
            else:
                self._merge_gap(parent, node.meta["offset"], node.size)
        if self.external_tools:
            for node in self.tree.nodes:
                if not node.meta.get("false_carve") or not node.meta.get("deep_extraction") or node.parent is None:
                    continue
                if not node.extracted:
                    # The failed native carve already returned the entire range to its parent.
                    node.meta.pop("gaps", None)
                    node.meta.pop("gap_bytes", None)
                    continue
                node.meta.pop("false_carve")
                self._subtract_gap(self.tree.nodes[node.parent], node.meta["offset"], node.size)

    def _record_limit(self, node: Node, exc: LimitExceeded) -> None:
        """A budget stopped the work on one node: it is recorded, and the node is marked partial."""
        self.tree.stats.limits_hit.append(f"{node.path}: {exc}")
        node.meta.setdefault("partial", str(exc)[:300])

    def _named_leaf(self, f: Any, size: int) -> Match | None:
        """The named-leaf handler (``Handler.named_leaf``) whose layout the file at offset 0 has, strongest first."""
        for h in self._named_handlers:
            try:
                m = h.probe(f, 0, size)  # not charged to the probe budget: one cheap read of the head, at offset 0 only
            except Exception as e:  # noqa: BLE001 - a probe crash means "not this format"
                log.debug("named-leaf probe %s failed: %s", h.name, e)
                continue
            if m is not None and m.offset == 0:
                return m
        return None

    def _process(self, node: Node, depth: int, queue: deque[tuple[int, int]]) -> None:
        self._process_node(node, depth, queue)
        named = self._named.pop(node.id, None)
        if named is not None and (not node.extracted or "carved" in node.meta) and node.fmt in (None, "data") \
                and "named_leaf" not in node.meta:
            # the file keeps being a leaf and keeps the format `data` (many detectors select leaves by that format); the
            # name is carried in the meta only
            node.meta["named_leaf"] = {"handler": named.handler, "format": named.fmt, **_jsonable(named.info)}

    def _process_node(self, node: Node, depth: int, queue: deque[tuple[int, int]]) -> None:
        if node.kind != "file" or not node.sha256 or node.size == 0:
            return
        path = self.tree.blob_path(node)
        f = None
        try:
            held = self._small.get(node.sha256)
            if held is not None and len(held) == node.size:
                f = io.BytesIO(held)  # stored a moment ago and held in memory: no open
            else:
                f = open(path, "rb")
            head = f.read(HEAD)
        except OSError as e:
            if f is not None:
                f.close()
            # the stored copy cannot be read back: an antivirus that quarantines or blocks a security tool
            # (aircrack-ng, masscan) as it is written, or a file removed under the scan. The file still ships in
            # the image: keep it, marked, so the SBOM lists it instead of losing it
            node.fmt = "unreadable"
            node.meta["unreadable"] = f"{type(e).__name__}: {e}"[:300]
            self.tree.stats.errors.append({"where": node.path, "error": "content unreadable (blocked by an "
                                           f"antivirus or removed during the scan): {type(e).__name__}: {e}"[:500]})
            return
        try:
            m0 = self.identify_at_zero(path, node.size, f)  # the same open file: one open per leaf
            if m0 is None and self._named_handlers:
                named = self._named_leaf(f, node.size)
                if named is not None:
                    self._named[node.id] = named
        finally:
            f.close()
        if node.id in self._binwalk_candidates:
            if m0 is not None and self.budget.within("depth", used=depth + 1) and self.budget.within("scan", 1):
                if self._extract_into(node, m0, path, depth, queue):
                    self._deep_extract(node, path, depth, queue)
            return
        lf = leaf_format(head, node.size)
        if m0 is not None:
            node.fmt = m0.fmt
        elif lf:
            node.fmt = lf
        if m0 is not None and node.meta.get("set_member_of"):
            # one volume of a set a member hook joined (RAR volumes): the joined member is opened once, with all its
            # volumes; this one is named, and not opened on its own (that would report the other volumes as missing)
            node.meta["opened_through"] = node.meta["set_member_of"]
            return
        if not self.budget.within("depth", used=depth + 1):
            if m0 is not None:
                self.tree.stats.limits_hit.append(f"max_depth {self.limits.max_depth} reached at {node.path}")
                self._unextracted(node, m0.fmt, "maximum nesting depth reached")
            return
        if not self.budget.within("scan", 1):
            if m0 is not None:
                self._unextracted(node, m0.fmt, f"max_total_bytes {self.limits.max_total_bytes} exhausted")
            return

        # a format at 0 that stops a little short of the file is the whole file: a partition is rounded up to the next
        # alignment, so a file system ends some KiB before it (a 1.2 GB FAT seed partition 16 KiB longer than its
        # volume). The tail is a recorded gap; carving 1.2 GB for it spent the whole probe budget
        near_whole = (m0 is not None and m0.length is not None and m0.fmt in FS_TAIL_FORMATS
                      and node.size - m0.length <= min(1 << 20, node.size >> 8))
        # a volume at offset 0 followed by a large tail (a Chrome OS root partition: an ext2 file system, then its
        # dm-verity hash tree): the volume is opened in place and only the tail is carved. Carving from byte 0 would
        # search the whole volume for magics and spend the probe budget before the tail was looked at
        volume_head = (m0 is not None and m0.length is not None and m0.fmt in FS_TAIL_FORMATS
                       and node.size - m0.length > 4096 and not near_whole)
        if m0 is not None and (m0.length is None or m0.length >= node.size - 4096 or m0.info.get("whole") or near_whole
                               or volume_head):
            ok = self._extract_into(node, m0, path, depth, queue)
            if ok:
                if m0.length is not None and node.size - m0.length >= MIN_GAP:
                    self._record_gaps(node, [(m0.length, node.size - m0.length)])
                consumed = node.meta.get("consumed")
                if (isinstance(consumed, int) and 0 < consumed and node.size - consumed >= MIN_GAP
                        and any(o + ln > consumed for o, ln in node.meta.get("gaps", []))):
                    # the stream ended before the file did and what follows is not padding: carve it
                    self._carve_children(node, path, depth, queue, start=consumed)
                elif volume_head:
                    self._carve_children(node, path, depth, queue, start=m0.length)
                self._salvage_damaged_fs(node, path, depth, queue)
                self._deep_extract(node, path, depth, queue)
                return
            if node.meta.get("whole_stream"):
                return  # a known whole-file stream that a limit stopped: carving its compressed bytes finds nothing
        # a kernel ELF is carved for its payload (below): the appended-archive hosts (a bare-metal ELF's flash
        # image among them) would leave a RouterOS loader's xz-compressed kernel and initramfs unread
        kernel_elf = m0 is None and lf == "elf" and self._is_kernel_elf(path, node.path)
        if (m0 is None and lf in APPENDED_ARCHIVE_HOSTS and not kernel_elf
                and self._appended_archive(node, path, depth, queue)):
            return
        if m0 is None and lf in salvage_trailing.EXTENTS and not kernel_elf \
                and salvage_trailing.carve(self, node, path, lf, head, depth, queue):
            return  # a container behind an executable that states its own length
        if m0 is None and lf is None and "carved_from" not in node.meta and node.size >= 32:
            # a stream with no magic (Brotli, a bare LZ4 block): a handler that opted in decodes it and accepts only on an
            # exact length, a checksum or a size prefix (salvage/blind.py)
            mb = salvage_blind.find(self, node, path, self._firmware_level(node))
            if mb is not None and self._extract_into(node, mb, path, depth, queue):
                self._deep_extract(node, path, depth, queue)
                return
        if m0 is None and lf == "script":
            # a script with a binary payload appended (a self-extracting installer, ASUSTOR's firmware image): the
            # payload is carved; the script part stays as the gap before it
            with open(path, "rb") as f:
                start = unmask.script_payload_start(f, node.size)
            if start is not None:
                node.meta["script_payload"] = start
                self._carve_children(node, path, depth, queue, start=start)
                return
        if m0 is not None and m0.length is not None and m0.length < node.size - 4096:
            pass  # a format at 0 followed by more data: treat as a raw flash dump and carve
        elif (lf not in CARVE_LEAVES and not (kernel_elf or (m0 is not None and lf == "elf"
                                                             and self._is_kernel_elf(path, node.path)))
              and not (lf == "ar" and m0 is None)):  # an "!<arch>" string whose first header is no ar header: carve
            if m0 is not None:
                self._deep_extract(node, path, depth, queue)
            return
        self._carve_children(node, path, depth, queue)
        self._deep_extract(node, path, depth, queue, opaque=True)

    def _firmware_level(self, node: Node) -> bool:
        """True when the blob is not inside an extracted file system: the input file, an archive's member (a vendor
        update zip's image), or what a compression layer decoded from those. A blob inside a file system tree
        (a squashfs rootfs, a scanned directory) is an ordinary file of that tree and is not claimed here."""
        anc = node.parent
        while anc is not None:
            n = self.tree.nodes[anc]
            # an archive (a vendor update zip or tar) holds firmware-level members, unless it is the archive of a
            # root file system
            if n.meta.get("is_root") and (n.fmt not in ("zip", "tar") or n.meta.get("system_layout")):
                return False
            anc = n.parent
        return True

    def _appended_archive(self, node: Node, path: Path, depth: int, queue: deque[tuple[int, int]]) -> bool:
        """An archive appended to an executable (PyInstaller one-file apps): its members become children,
        while the executable itself stays a leaf (it is the application's own binary)."""
        m = None
        # PyInstaller first, then the handlers that declare ``appended`` (installer and self-extractor formats
        # that sit in the executable's overlay, an IOS loader ELF's zip of the real image, a UPX-packed
        # executable), strongest first
        hosts = [h for h in self._handlers if h.name == "pyinstaller" or h.appended]
        for h in sorted(hosts, key=lambda h: (h.name != "pyinstaller", -h.priority)):
            try:
                with open(path, "rb") as f:
                    m = h.probe(f, 0, node.size)
            except Exception:  # noqa: BLE001 - a malformed tail must not stop the executable's own processing
                log.debug("appended-archive probe failed for %s", node.path, exc_info=True)
                m = None
            if m is not None:
                break
        if m is None:
            return False
        fmt = node.fmt
        if not self._extract_into(node, m, path, depth, queue):
            node.fmt = fmt
            return False
        node.extracted = False
        node.fmt = fmt
        node.meta["appended_archive"] = m.fmt
        return True

    @staticmethod
    def _head(path: Path) -> bytes:
        with open(path, "rb") as f:
            return f.read(HEAD)

    def _is_kernel_elf(self, path: Path, name: str = "") -> bool:
        """A kernel ELF (its payload is carved: initramfs, built-in firmware). Either it states the Linux banner,
        or it is a boot wrapper named as a kernel whose image is compressed inside it (RouterOS 7's boot/kernel:
        a loader stub with the xz-compressed kernel and initramfs, no plain banner)."""
        try:
            if path.stat().st_size < (1 << 20):
                return False
            with open(path, "rb") as f:
                data = f.read(64 << 20)
            if b"Linux version " in data:
                return True
            return bool(_KERNEL_FILE_NAME.search(name)) and any(m in data for m in _KERNEL_PAYLOAD_MAGICS)
        except OSError:
            return False

    def _carve_children(self, node: Node, path: Path, depth: int, queue: deque[tuple[int, int]],
                        start: int = 0, given: list[Match] | None = None) -> None:
        """Carve the file from ``start``: 0 for an unknown blob, or the end of what the container at offset 0
        consumed (a compressed kernel followed by the root filesystem, in one vendor partition). ``given``: the members
        are already known (``salvage/trailing.py``), nothing is searched."""
        matches = given if given is not None else self.carve(path, node.size, start)
        if self._carve_cut is not None:
            self.tree.stats.limits_hit.append(f"{node.path}: carve stopped early: {self._carve_cut}")
            node.meta.setdefault("partial", self._carve_cut[:300])
            self._carve_cut = None
        # A match covering the whole file at 0 was already tried above; skip it.
        matches = [m for m in matches if not (m.offset == 0 and (m.length or node.size) >= node.size - 4096)]
        if given is None and self._salvageable(node):
            # formats found only at the start of a file, behind an unknown header or in a gap between matches
            extra = startonly.find(self, path, node.size, matches, start)
            if extra:
                matches = startonly.merge(matches, extra, node.size)
            altered = salvage_magics.find(self, path, node.size, matches, start)
            if altered:
                matches = salvage_magics.supersede(matches, altered, node.size)
            # an archive whose end record names a start behind the header (a zip behind a vendor header), and a format with
            # no magic (a v7 tar) behind it: found by the end record or the format's own checksum, never by guess
            tail = salvage_endrecord.find(self, path, node.size, matches, start)
            if tail:
                matches = salvage_magics.supersede(matches, tail, node.size)
            blind_tar = salvage_zeroprobe.find(self, path, node.size, matches, start)
            if blind_tar:
                matches = startonly.merge(matches, blind_tar, node.size)
        if start == 0 and matches and node.fmt in FS_TAIL_FORMATS and node.meta.get("unextracted"):
            # the handler already took the whole file (an empty exFAT volume has nothing to list): a second match of its
            # own format inside it is a copy of its own structure (the backup boot region at 0x1800), not another volume
            matches = [m for m in matches if not (m.offset > 0 and m.fmt == node.fmt)]
            if not matches:
                return
        if matches and start == 0 and node.fmt in (None, "data") and self._salvageable(node):
            if matches[0].offset > 0:
                covered = salvage_steps.try_streams(self, node, path, depth, queue, before=matches[0].offset)
                if covered:  # the formats carving found are inside this compressed stream
                    node.extracted = True
                    self._record_gaps(node, _gaps(covered, node.size))
                    return
            self._describe_header(node, path, matches[0])
        if not matches:
            if start == 0 and (node.fmt is None or node.fmt in ("data", "mz")):
                node.fmt = node.fmt or "data"
            # A firmware-level blob (the top-level input, or a member of an archive such as a vendor update zip)
            # that no format and no carved magic explains is recorded as unknown data: its bytes are the
            # unexplained region, so the scan cannot call the result complete without saying so.
            # (a tail carve, ``start`` > 0, leaves the tail's gap as recorded: the container explains the rest)
            if start == 0 and self._salvage_steps(node, path, depth, queue):
                return
            if (start == 0 and node.size >= UNKNOWN_BLOB_MIN and "carved_from" not in node.meta and node.kind == "file"
                    and self._firmware_level(node)):
                node.meta["unknown_blob"] = True
                self._record_gaps(node, [(0, node.size)])
            elif start == 0 and node.size >= SALVAGE_MIN and "unknown_regions" not in node.meta:
                self._unknown_regions(node, [(0, node.size)])  # too small to be a blob: still not left silent
            return
        covered: list[tuple[int, int]] = []
        for m in matches:
            end = m.offset + m.length if m.length is not None else m.info.get("region_end", node.size)
            end = min(end, node.size)
            if end <= m.offset:
                continue
            try:
                lim = min(self.limits.max_file_bytes, self.budget.room("scan"))
                if "_patches" in m.info:  # an altered magic put back: the copy differs from the file at those bytes
                    sha, n = salvage_magics.materialize(self, path, m, end, lim)
                else:
                    sha, n = self.store.put_region(path, m.offset, end - m.offset, limit=lim)
            except LimitExceeded:
                reason = f"carved region at {m.offset:#x} exceeds the extraction budget"
                self.tree.stats.limits_hit.append(f"{node.path}: {reason}")
                node.meta["partial"] = reason
                continue
            self.total_bytes += n
            cmeta: dict[str, Any] = {"carved_from": node.path, "offset": m.offset, "format_hint": m.fmt}
            if "salvage" in m.info:
                cmeta["salvage"] = m.info["salvage"]
            child = self.tree.add(path=f"{node.path}/@{m.offset:#x}.{m.fmt}", kind="file", parent=node.id,
                                  size=n, sha256=sha, root=None, meta=cmeta)
            covered.append((m.offset, end))
            queue.append((child.id, depth + 1))
        node.extracted = node.extracted or bool(covered)
        node.meta["carved"] = len(covered)
        self._record_gaps(node, _gaps(covered + ([(0, start)] if start else []), node.size))

    def _salvage_steps(self, node: Node, path: Path, depth: int, queue: deque[tuple[int, int]]) -> bool:
        """Steps for a blob nothing explained: ELF programs inside a wrapper and a body XORed with a long key
        (the original unmasking), a ROM pair of sibling files, transforms found by their validated format, then streams
        with no usable header (raw LZMA, raw deflate).
        True when children were added."""
        firmware = self._salvageable(node)
        if firmware and node.size >= UNKNOWN_BLOB_MIN and self._unmasked_children(node, path, depth, queue):
            return True
        if node.fmt not in (None, "data"):
            return False
        if salvage_steps.try_pair(self, node, path, depth, queue):
            return True
        if not firmware:
            return False
        if salvage_steps.try_transforms(self, node, path, depth, queue):
            return True
        covered = salvage_steps.try_streams(self, node, path, depth, queue)
        if covered:
            node.extracted = True
            self._record_gaps(node, _gaps(covered, node.size))
        return bool(covered)

    def _describe_header(self, node: Node, path: Path, m: Match) -> None:
        """An unknown header in front of the first validated payload: its size, length field, checksum and strings
        are recorded in node meta (descriptive only)."""
        end = m.offset + m.length if m.length is not None else int(m.info.get("region_end", node.size))
        try:
            with open(path, "rb") as f:
                info = vendor_header.describe(f, node.size, m.offset, end - m.offset, m.fmt)
        except OSError:
            return
        if info:
            node.meta["vendor_header"] = info

    def _salvageable(self, node: Node) -> bool:
        """A file whose bytes the salvage steps may try: firmware-level data (not a file of an extracted file
        system, not a region carved from another file) of a size a header and a format can fit in."""
        return (node.kind == "file" and node.size >= SALVAGE_MIN and "carved_from" not in node.meta
                and self._firmware_level(node))

    def _salvage_damaged_fs(self, node: Node, path: Path, depth: int, queue: deque[tuple[int, int]]) -> None:
        """A file system decoded from a damaged stream (a compressed rootfs whose check failed: its blocks are
        shifted in places, so directory blocks past a damaged point do not parse and their files are never
        listed): the ELF programs in its bytes are carved as well, so the libraries behind broken directories
        are still analysed. A carved copy identical to a file the reader did list is not added twice."""
        if not node.meta.get("is_root") or not self._from_damaged_stream(node):
            return
        listed = {n.sha256 for n in self.tree.under_root(node.id) if n.kind == "file" and n.sha256}
        with open(path, "rb") as f:
            elves = unmask.embedded_elves(f, node.size, node.size, limit=SALVAGE_ELF_LIMIT, min_len=SALVAGE_ELF_MIN)
        added = 0
        for off, n in elves:
            try:
                sha, got = self.store.put_region(path, off, n,
                                                 limit=min(self.limits.max_file_bytes, self.budget.room("scan")))
            except LimitExceeded:
                break
            if sha in listed or not self.budget.within("nodes", 1, used=len(self.tree.nodes)):
                continue
            listed.add(sha)
            self.total_bytes += got
            # a file of that file system (the same root), so it is placed and merged with the rest of its tree;
            # its name is its offset, as no directory entry names it
            child = self.tree.add(path=f"{node.path}/@{off:#x}.elf", kind="file", parent=node.id, size=got,
                                  sha256=sha, root=node.id, rel=f"/@{off:#x}.elf",
                                  meta={"carved_from": node.path, "offset": off, "format_hint": "elf",
                                        "salvaged": True})
            queue.append((child.id, depth + 1))
            added += 1
        if added:
            node.meta["salvaged_elves"] = added
            node.meta.setdefault("warnings", []).append(
                f"file system decoded from a damaged stream: {added} ELF program(s) its directories do not list "
                "were carved from its bytes (their paths are unknown)")

    def _from_damaged_stream(self, node: Node) -> bool:
        """The node, or the compression layer it was decoded from, reported a failed integrity check."""
        for n in (node, self.tree.nodes[node.parent] if node.parent is not None else None):
            if n is not None and any(str(w).startswith("damaged stream") for w in n.meta.get("warnings", [])):
                return True
        return False

    def _unmasked_children(self, node: Node, path: Path, depth: int, queue: deque[tuple[int, int]]) -> bool:
        """A firmware-level blob in which no magic was found: ELF programs inside a vendor wrapper become
        children; failing that, a body XORed with a repeating key is decoded into one child, but only when the
        decoded bytes hold a format that carving finds. True when children were added."""
        with open(path, "rb") as f:
            elves = unmask.embedded_elves(f, node.size, self.limits.max_carve_scan_bytes)
        covered: list[tuple[int, int]] = []
        for off, n in elves:
            try:
                sha, got = self.store.put_region(path, off, n,
                                                 limit=min(self.limits.max_file_bytes, self.budget.room("scan")))
            except LimitExceeded:
                continue
            self.total_bytes += got
            child = self.tree.add(path=f"{node.path}/@{off:#x}.elf", kind="file", parent=node.id, size=got,
                                  sha256=sha, root=None, meta={"carved_from": node.path, "offset": off,
                                                               "format_hint": "elf"})
            covered.append((off, off + got))
            queue.append((child.id, depth + 1))
        if covered:
            node.extracted = True
            node.meta["carved"] = len(covered)
            self._record_gaps(node, _gaps(covered, node.size))
            return True
        with open(path, "rb") as f:
            sample = f.read(unmask.XOR_SAMPLE)
        keys = unmask.xor_keys(sample)
        if not keys:
            return False
        tmpdir = self.workdir / "tmp"
        tmpdir.mkdir(exist_ok=True)
        fd, name = tempfile.mkstemp(dir=tmpdir, suffix=".xor")
        os.close(fd)
        probe = Path(name)
        try:
            for key in keys:
                probe.write_bytes(unmask.xor_bytes(sample, key, 0))
                found = self.carve(probe, len(sample))
                self._carve_cut = None
                if not found:
                    continue
                try:
                    with open(path, "rb") as f:
                        sha, got = self.store.put_stream(io.BufferedReader(unmask.XorReader(f, key), 1 << 20),
                                                         limit=min(self.limits.max_file_bytes,
                                                                   self.budget.room("scan")))
                except LimitExceeded:
                    return False
                self.total_bytes += got
                child = self.tree.add(path=f"{node.path}/@0x0.xor", kind="file", parent=node.id, size=got,
                                      sha256=sha, root=None, meta={"carved_from": node.path, "offset": 0,
                                                                   "format_hint": "xor", "xor_key": key.hex()})
                queue.append((child.id, depth + 1))
                node.extracted = True
                node.meta["xor_key"] = key.hex()
                return True
        finally:
            probe.unlink(missing_ok=True)
        return False

    def _deep_extract(self, node: Node, path: Path, depth: int, queue: deque[tuple[int, int]],
                      *, opaque: bool = False) -> None:
        if (not self.external_tools or not self.budget.within("scan", 1)
                or not self.budget.within("nodes", 1, used=len(self.tree.nodes)) or node.meta.get("partial")
                or any(w.startswith("limit:") for w in node.meta.get("warnings", []))):
            return
        regions = list(node.meta.get("gaps", ()))
        if not node.extracted and (opaque or node.meta.get("unextracted")):
            regions = [(0, node.size)]
        if not regions:
            return
        ancestor = node
        while ancestor.parent is not None:
            ancestor = self.tree.nodes[ancestor.parent]
            if ancestor.sha256 == node.sha256:
                return
        remaining = []
        recovered_any = False
        for offset, size in regions[:self.limits.max_carves_per_file]:
            if size < MIN_GAP and not node.meta.get("unextracted"):
                remaining.append((offset, size))
                continue
            covered = []
            if "unblob" in self.external_tools:
                results, report = self._external_pass("unblob", node, path, offset, size)
                for recovery in results:
                    if not self.budget.within("nodes", len(recovery.entries) + 1, used=len(self.tree.nodes)):
                        report["reason"] = "maximum scan node count reached"
                        report["status"] = "limited"
                        break
                    start, end = offset + recovery.start, offset + recovery.end
                    group = self.tree.add(path=f"{node.path}/@{start:#x}.unblob.{recovery.format}", kind="dir",
                                          parent=node.id, size=0, fmt=recovery.format, extracted=True,
                                          meta={"deep_tool": "unblob", "offset": start, "source_length": end - start})
                    self.tree.stats.extracted_containers += 1
                    self._attach(group, recovery.entries, True, queue, depth)
                    covered.append((recovery.start, recovery.end))
                if covered:
                    node.extracted = True
                    recovered_any = True
                    report["recovered"] = len(covered)
                    if report["status"] == "complete":
                        report["status"] = "recovered"
            for start, length in _gaps(sorted(covered), size):
                start += offset
                if "binwalk" in self.external_tools and length >= MIN_GAP:
                    remaining.extend(self._binwalk_region(node, path, start, length, depth, queue))
                else:
                    remaining.append((start, length))
        remaining.extend(regions[self.limits.max_carves_per_file:])
        node.meta.pop("gaps", None)
        node.meta.pop("gap_bytes", None)
        # Binwalk candidates are provisional until the native parser opens them.
        self._record_gaps(node, remaining)
        if recovered_any and not remaining and node.meta.pop("unextracted", None) is not None:
            self.tree.stats.unextracted_containers[:] = [
                failure for failure in self.tree.stats.unextracted_containers if failure["path"] != node.path
            ]

    def _external_pass(self, name: str, node: Node, path: Path, offset: int, size: int) -> tuple[list, dict]:
        tool = self.external_tools[name]
        report = {"tool": name, "version": tool.version, "offset": offset, "size": size, "status": "complete"}
        node.meta.setdefault("deep_extraction", []).append(report)
        key = (name, node.sha256, offset, size)
        budget = min(self.limits.max_container_bytes, self.budget.room("scan"))
        try:
            if budget <= 0 or size > min(self.limits.max_carve_scan_bytes, self.limits.max_file_bytes):
                raise LimitExceeded("region exceeds the remaining extraction limits", budget="max_total_bytes")
            if key in self._external_results:
                results, reason = self._external_results[key]
                report["reused"] = True
            else:
                deadline = time.monotonic() + self.limits.wall_seconds(size)
                with tempfile.TemporaryDirectory(prefix="deep-", dir=self.workdir) as tmp:
                    source = Path(tmp) / "input.bin"
                    digest = external.stage(path, source, offset, size, deadline)
                    # the ratio guard applies to the region's output like to any container's
                    ctx = ExtractContext(self.store, self.limits, Path(tmp), deadline, budget, source_length=size)
                    if name == "unblob":
                        results, reason = external.unblob(tool, source, size, digest, ctx, deadline)
                        self.total_bytes += sum(e.size for recovery in results for e in recovery.entries)
                    else:
                        results, reason = external.binwalk(tool, source, ctx, deadline), None
                self._external_results[key] = results, reason
            if reason:
                report.update(status="partial" if results else "failed", reason=reason)
            elif not results:
                report["status"] = "no results"
            return results, report
        except (OSError, ValueError, LimitExceeded) as exc:
            report.update(status="limited" if isinstance(exc, LimitExceeded) else "failed", reason=str(exc)[:300])
            if isinstance(exc, LimitExceeded):
                self.tree.stats.limits_hit.append(f"{node.path}: {name}: {exc}")
            return [], report

    def _binwalk_region(self, node: Node, path: Path, start: int, size: int, depth: int,
                        queue: deque[tuple[int, int]]) -> list[tuple[int, int]]:
        hits, report = self._external_pass("binwalk", node, path, start, size)
        candidates = []
        covered = []
        visited = set()
        for hit in hits[:self.limits.max_carves_per_file]:
            offset = hit.get("offset")
            if type(offset) is not int or not 0 <= offset < size or offset in visited:
                continue
            visited.add(offset)
            absolute = start + offset
            observation = {"offset": absolute, "signature": str(hit.get("name", ""))[:100], "status": "unverified"}
            candidates.append(observation)
            if hit.get("extraction_declined") is True:
                continue
            match = self._identify_at(path, absolute, start + size)
            if match is None:
                continue
            length = match.length if match.length is not None else hit.get("size")
            if (type(length) is not int or not 0 < length <= size - offset
                    or (absolute == 0 and (length == node.size or node.meta.get("unextracted")))
                    or any(lo < offset + length and offset < hi for lo, hi in covered)
                    or not self.budget.within("depth", used=depth + 2)
                    or not self.budget.within("nodes", 1, used=len(self.tree.nodes))):
                continue
            try:
                sha, n = self.store.put_region(path, absolute, length,
                                               limit=min(self.limits.max_file_bytes, self.budget.room("scan")))
            except LimitExceeded as exc:
                self.tree.stats.limits_hit.append(f"{node.path}: Binwalk: {exc}")
                break
            self.total_bytes += n
            child = self.tree.add(path=f"{node.path}/@{absolute:#x}.{match.fmt}", kind="file", parent=node.id,
                                  size=n, sha256=sha, meta={"carved_from": node.path, "offset": absolute,
                                                          "deep_tool": "binwalk", "source_length": n})
            self._binwalk_candidates[child.id] = observation
            covered.append((offset, offset + n))
            queue.append((child.id, depth + 1))
        if candidates:
            report["observations"] = candidates
        return [(start + offset, length) for offset, length in _gaps(sorted(covered), size)]

    def _merge_gap(self, node: Node, offset: int, length: int) -> None:
        merged: list[list[int]] = []
        for off, size in sorted([*map(tuple, node.meta.get("gaps", [])), (offset, length)]):
            if merged and off <= merged[-1][0] + merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], off + size - merged[-1][0])
            else:
                merged.append([off, size])
        node.meta["gaps"] = merged[:4096]
        node.meta["gap_bytes"] = sum(size for _, size in merged)
        self._gap_entropy(node, [tuple(g) for g in merged])

    def _gap_entropy(self, node: Node, gaps: list[tuple[int, int]]) -> None:
        """Unexplained bytes that look encrypted or compressed with an unknown scheme: no component can be found
        inside them, and the report should say so rather than imply they were checked."""
        hi = _high_entropy_bytes(self.tree.blob_path(node), gaps) if node.sha256 and gaps else 0
        if hi:
            node.meta["gap_high_entropy_bytes"] = hi
        else:
            node.meta.pop("gap_high_entropy_bytes", None)

    def _subtract_gap(self, node: Node, start: int, length: int) -> None:
        gaps = []
        for offset, size in node.meta.pop("gaps", []):
            lo, hi = max(0, start - offset), min(size, start + length - offset)
            if lo < hi:
                gaps.extend((offset + gap, n) for gap, n in _gaps([(lo, hi)], size))
            else:
                gaps.append((offset, size))
        node.meta.pop("gap_bytes", None)
        self._record_gaps(node, gaps)

    def _record_gaps(self, node: Node, gaps: list[tuple[int, int]]) -> None:
        avb = _avb_image_size(self.tree.blob_path(node), node.size or 0) if gaps and node.sha256 else None
        if avb is not None:
            # an Android verified-boot partition: after the image come its hash tree, FEC data and vbmeta,
            # described by the AVB footer; that tail is not unexplained content
            node.meta["avb_original_image_size"] = avb
            gaps = [(o, min(ln, avb - o)) for o, ln in gaps if o < avb]
        gaps = [(o, ln) for o, ln in gaps if ln >= MIN_GAP]
        # flash padding (a region of one repeated byte value, 0xFF or 0x00 as a rule) is explained: only the
        # rest counts as unexplained, and a gap that is padding throughout is not recorded
        fill = 0
        kept: list[tuple[int, int]] = []
        unexplained = 0
        for o, ln in gaps:
            f = self._fill_bytes(node, o, ln)
            fill += f
            if f < ln:
                kept.append((o, ln))
                unexplained += ln - f
        if fill:
            node.meta["fill_bytes"] = fill
        if kept:
            node.meta["gaps"] = kept[:4096]
            node.meta["gap_bytes"] = unexplained
            self._gap_entropy(node, kept)
            self._unknown_regions(node, kept)

    def _unknown_regions(self, node: Node, regions: list[tuple[int, int]]) -> None:
        """Where the bytes nothing explained are, what they look like, and the closest guesses with why each failed
        (firmware-level files; descriptive only)."""
        if (node.kind != "file" or not node.sha256 or "false_carve" in node.meta
                or not self._firmware_level(node)):
            return
        info = salvage_report.build(self, node, self.tree.blob_path(node), regions, node.meta.get("stream_attempts"))
        if info:
            node.meta["unknown_regions"] = info

    FILL_CHUNK = 4096

    def _fill_bytes(self, node: Node, offset: int, length: int) -> int:
        """Bytes of the region that lie in aligned 4 KiB chunks made of one repeated byte value (padding).
        Bounded by the carve-scan budget; an unreadable blob counts as no padding."""
        if not node.sha256 or length <= 0:
            return 0
        try:
            path = self.tree.blob_path(node)
            total = 0
            limit = min(length, self.limits.max_carve_scan_bytes)
            with open(path, "rb") as f:
                f.seek(offset)
                done = 0
                while done < limit:
                    chunk = f.read(min(self.FILL_CHUNK, limit - done))
                    if not chunk:
                        break
                    done += len(chunk)
                    if chunk.count(chunk[:1]) == len(chunk):
                        total += len(chunk)
            return total
        except OSError:
            return 0

    def _unextracted(self, node: Node, fmt: str, why: str) -> None:
        node.meta["unextracted"] = why
        self.tree.stats.unextracted_containers.append({"path": node.path, "format": fmt, "reason": why})

    def _extract_into(self, node: Node, m: Match, path: Path, depth: int, queue: deque[tuple[int, int]]) -> bool:
        h = by_name(m.handler)
        src_name = node.path.rsplit("/", 1)[-1]
        # Some handlers derive names from the input filename.
        cache_key = (node.sha256, m.handler, m.offset, m.length, src_name if h.uses_source_name else None)
        cached = self._done_blobs.get(cache_key)
        if cached is not None:
            entries, meta, warnings, consumed = cached
            node.meta["reused_extraction"] = True
        else:
            budget = min(self.limits.max_container_bytes, self.budget.room("scan"))
            if m.length is None and "region_len" not in m.info:
                m.info["region_len"] = node.size - m.offset
            m.info.setdefault("src_name", src_name)
            if node.parent is None and h.sibling_pattern is not None:
                m.info["siblings"] = self._siblings(path, src_name, h.sibling_pattern)
            try:
                entries, meta, warnings, consumed = self._run_handler(h, path, m, budget)
            except ExtractionFailed as e:
                msg = str(e)
                if e.limited and self.external_tools:
                    node.meta["warnings"] = [f"limit: {msg}"[:300]]
                if node.meta.get("carved_from"):
                    # Carving found a magic that does not decode: data, not a broken container. (A genuine
                    # container found at offset 0 that fails is still reported as an error below.)
                    # A magic found by carving that turned out not to be the format: plain data.
                    # Fold it back: the bytes become an unexplained region of the parent again.
                    node.fmt = leaf_format(self._head(path), node.size) or "data"
                    node.meta["false_carve"] = msg[:200]
                    self.tree.stats.carve_rejects += 1
                    if not e.weak and node.size >= 4096 and len(self.tree.stats.carve_failures) < 500:
                        # the handler accepted the header and then failed (corrupt data, timeout, crashed worker,
                        # missing tool): content may be hidden here, so it is reported, not silently dropped
                        self.tree.stats.carve_failures.append(
                            {"path": node.path, "format": m.fmt, "size": node.size, "reason": msg[:300]})
                    parent = self.tree.nodes[node.parent] if node.parent is not None else None
                    if parent is not None and isinstance(node.meta.get("offset"), int):
                        self._merge_gap(parent, node.meta["offset"], node.size)
                    return False
                self.tree.stats.errors.append({"where": node.path, "handler": h.name, "error": msg[:500]})
                self._unextracted(node, m.fmt, str(e)[:300])
                return False
            empty_volume = h.is_filesystem and meta.get("empty_volume") is True and not warnings
            if not entries and warnings:
                if warnings:
                    node.meta["warnings"] = warnings[:20]
                stopped = next((w for w in warnings if w.startswith("limit:")), None)
                known = known_stream(path, node.size) if stopped and m.offset == 0 else None
                if known is not None:
                    # a whole-file stream that a limit stopped: its framing says what it holds, and what is inside
                    # compressed bytes is not found by carving them (that costs minutes and finds chance magics)
                    unc = known["uncompressed"]
                    what = (f"decodes to {unc} bytes" if unc else "decodes to an unstated size")
                    self._unextracted(node, m.fmt, f"{m.fmt} stream of {node.size} bytes ({known['streams']} "
                                      f"stream(s), {what}) not decoded: {stopped[6:].strip()}"[:300])
                    node.meta["whole_stream"] = known
                    return False
                self._unextracted(node, m.fmt, "handler produced no entries")
                return False
            if not entries and h.is_filesystem and not empty_volume:
                # a file system the reader accepted but could not list: an empty tree would otherwise read as a
                # complete extraction (the reason class of an unread layout is unknown format)
                self._unextracted(node, m.fmt, f"unknown format: {m.fmt} image accepted, but no file could be read")
                return False
            # a container that holds nothing by its own layout (a vbmeta image with no signing key): opened, empty
            opened_empty = meta.get("opened_empty") is True and not warnings
            if not entries and not warnings and not empty_volume and not opened_empty:
                # an empty result is never silent: a cut or damaged archive that lists nothing reads like an empty one
                warnings = [f"{m.fmt} container yielded no members"]
            if not any(w.startswith("limit:") for w in warnings):
                self._done_blobs[cache_key] = (entries, meta, warnings, consumed)
            self.total_bytes += sum(e.size for e in entries if e.kind == "file")
            self._keep_small()
        if consumed and node.size - consumed >= MIN_GAP:
            self._record_gaps(node, [(consumed, node.size - consumed)])
            node.meta["consumed"] = consumed
        node.extracted = True
        node.fmt = m.fmt
        if meta:
            node.meta.setdefault("format_info", {}).update(_jsonable(meta))
        if m.info.get("hybrid_table"):  # a volume that displaced a partition table (see _identify_open)
            node.meta.setdefault("format_info", {})["hybrid_table"] = m.info["hybrid_table"]
        if warnings:
            node.meta["warnings"] = warnings[:20]
        self.tree.stats.extracted_containers += 1
        self._attach(node, entries, h.is_filesystem or bool(meta.get("is_filesystem")), queue, depth)
        return True

    @staticmethod
    def _siblings(path: Path, name: str, pattern_of: Any) -> list[str]:
        """Names of the files beside the scanned input that belong to its set, as the handler's ``sibling_pattern``
        describes them. Only the input's own directory is listed (that directory is the scan root: nothing above or
        below it), only plain files (a link or reparse point could lead out of it), at most MAX_SIBLINGS names, sorted.
        The names, not paths, go to the handler; it joins them to the input's directory itself."""
        try:
            pattern = pattern_of(name)
            rx = re.compile(pattern, re.I) if pattern else None
        except re.error:
            rx = None
        if rx is None:
            return []
        found: list[str] = []
        try:
            with os.scandir(path.parent) as it:
                for i, e in enumerate(it):
                    if i >= MAX_SIBLING_DIR:
                        break
                    if e.name == name or not rx.fullmatch(e.name):
                        continue
                    try:
                        if e.is_symlink() or not e.is_file(follow_symlinks=False):
                            continue
                        if getattr(e.stat(follow_symlinks=False), "st_file_attributes", 0) & 0x400:
                            continue
                    except OSError:
                        continue
                    found.append(e.name)
        except OSError:
            return []
        return sorted(found)[:MAX_SIBLINGS]

    def _attach(self, node: Node, entries: list[Entry], is_fs: bool, queue: deque[tuple[int, int]], depth: int) -> None:
        entries = entries + self._sibling_entries(node, entries)
        self._module_facts(entries)
        if is_fs:
            # The node keeps its own membership (node.root/rel) in any outer filesystem;
            # its children form a new tree rooted at it.
            node.meta["is_root"] = True
            if node.fmt in ("zip", "tar") and _system_layout(entries):
                # an archive of a root file system (etc/ beside usr/, bin/, lib/ or sbin/): its members are the
                # ordinary files of that tree, not firmware-level blobs (see _firmware_level)
                node.meta["system_layout"] = True
            root_id, base_rel = node.id, "/"
        else:
            root_id, base_rel = None, None
        by_rel: dict[str, int] = {"": node.id}
        # the scan-wide node limit holds at attachment: a batch is cut at the room left (entries are in order, a
        # directory before its contents), and the cut is recorded as a limit and on the node as partial
        room = self.budget.room("nodes", used=len(self.tree.nodes))
        if len(entries) > room:
            msg = f"max_total_nodes {self.limits.max_total_nodes} reached: {len(entries) - room} entries not attached"
            self.tree.stats.limits_hit.append(f"{node.path}: {msg}")
            node.meta["partial"] = msg
            entries = entries[:room]
        for e in entries:
            parent_rel = e.rel.rsplit("/", 1)[0] if "/" in e.rel else ""
            parent_id = by_rel.get(parent_rel, node.id)
            child = self.tree.add(
                path=f"{node.path}/{e.rel}", kind=e.kind, parent=parent_id, size=e.size, sha256=e.sha256,
                link_target=e.target, mode=e.mode, root=root_id,
                rel=("/" + e.rel) if base_rel is not None else None, meta=dict(e.meta),
            )
            by_rel[e.rel] = child.id
            if e.kind == "file":
                queue.append((child.id, depth + 1))


    def _module_facts(self, entries: list[Entry]) -> None:
        """What the PE or TE image of each UEFI module states about itself (machine, subsystem, module type, debug
        path), as ``meta["pe_module"]`` of the member (handlers/eng5_pefacts.py). Bounded header reads; one result per
        distinct image."""
        from .handlers import eng5_pefacts
        for e in entries:
            if e.kind != "file" or not e.sha256 or "uefi_guid" not in e.meta or not e.rel.endswith((".efi", ".te")):
                continue
            if e.sha256 not in self._pe_facts:
                self._pe_facts[e.sha256] = eng5_pefacts.module_facts(self.tree.blob_path(e.sha256))
            facts = self._pe_facts[e.sha256]
            if facts:
                e.meta["pe_module"] = dict(facts)

    def _sibling_entries(self, node: Node, entries: list[Entry]) -> list[Entry]:
        """Members only the set of a container's members explains: numbered parts of a split archive joined into
        one (arc_split), an OSTree repository's commits checked out (arc_ostree), EWF segments, sparse parts and RAR
        volumes gathered into one member. A failure leaves the members as they are and is recorded on the node."""
        from .handlers import (arc_ostree, arc_split, cod11_zstdpatch, eng4_sparseset, eng5_rarset, eng11_btrfsset, fs3_ewf_set,
                               fs6_lvmset, real13_mdtset)
        extra: list[Entry] = []
        for name, fn in (("split archive", arc_split.join_entries), ("ostree", arc_ostree.checkout_entries),
                         ("ewf set", fs3_ewf_set.join_entries), ("sparse set", eng4_sparseset.join_entries),
                         ("rar volume set", eng5_rarset.join_entries),
                         ("lvm2 volume group", fs6_lvmset.join_entries),
                         ("btrfs device set", eng11_btrfsset.join_entries),
                         ("zstd patch-from", cod11_zstdpatch.join_entries),
                         ("qcom mdt set", real13_mdtset.join_entries)):
            try:
                new, warnings = fn(entries, self.tree.blob_path, self.store, self.limits.max_container_bytes)
            except LimitExceeded:
                raise
            except Exception as e:  # noqa: BLE001 - a set reader must not break the scan
                log.debug("%s join failed for %s", name, node.path, exc_info=True)
                node.meta.setdefault("warnings", []).append(f"{name}: {type(e).__name__}: {e}")
                continue
            extra.extend(new)
            if warnings:
                node.meta.setdefault("warnings", []).extend(f"{name}: {w}" for w in warnings)
        return extra


HIGH_ENTROPY_BITS = 7.2  # per byte: LZ-family streams (lz4, lzo) sit near 7.4, xz and encrypted data above 7.9;
# machine code stays near 6, text and tables lower


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    import math
    from collections import Counter
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def _high_entropy_bytes(path: Path, gaps: list[tuple[int, int]], sample: int = 1 << 16, max_gaps: int = 256) -> int:
    """Total length of the gaps (4 KiB and longer) whose sampled bytes look encrypted or compressed."""
    total = 0
    try:
        with open(path, "rb") as f:
            for off, ln in gaps[:max_gaps]:
                if ln < 4096:
                    continue
                # up to 16 windows spread over the gap (a big gap mixes code, tables and packed data); the gap
                # counts for the share of windows that look encrypted or compressed
                n = max(1, min(16, ln // sample))
                step = max(sample, ln // n)
                hi = taken = 0
                for k in range(n):
                    pos = off + min(k * step, max(0, ln - sample))
                    f.seek(pos)
                    chunk = f.read(min(sample, ln))
                    taken += 1
                    hi += shannon_entropy(chunk) >= HIGH_ENTROPY_BITS
                total += ln * hi // taken
    except OSError:
        return 0
    return total


_LAYOUT_BESIDE_ETC = frozenset({"usr", "bin", "lib", "sbin"})


def _system_layout(entries: list[Entry]) -> bool:
    """True when the entries are a root file system: an etc directory beside usr, bin, lib or sbin, at the top or
    under one wrapping directory (a tar of "rootfs/...")."""
    tops: dict[str, set[str]] = {}
    for e in entries:
        parts = e.rel.strip("/").removeprefix("./").split("/")
        if parts and parts[0]:
            tops.setdefault("", set()).add(parts[0])
        if len(parts) > 1:
            tops.setdefault(parts[0], set()).add(parts[1])
    return any("etc" in names and names & _LAYOUT_BESIDE_ETC for names in tops.values())


class ExtractionFailed(Exception):
    def __init__(self, message: str = "", *, limited: bool = False, weak: bool = False):
        super().__init__(message)
        self.limited = limited
        self.weak = weak  # True: the handler rejected the data as not its format (a false carve)


def _avb_image_size(path: Path, size: int) -> int | None:
    """original_image_size from an AVB footer ("AVBf" in the last 64 bytes), when plausible."""
    if size < 4096 + 64:
        return None
    try:
        with open(path, "rb") as f:
            f.seek(size - 64)
            foot = f.read(64)
    except OSError:
        return None
    if foot[:4] != b"AVBf":
        return None
    orig = int.from_bytes(foot[12:20], "big")
    return orig if 0 < orig < size else None


def _gaps(covered: list[tuple[int, int]], size: int) -> list[tuple[int, int]]:
    out = []
    cur = 0
    for s, e in sorted(covered):
        if s > cur:
            out.append((cur, s - cur))
        cur = max(cur, e)
    if cur < size:
        out.append((cur, size - cur))
    return out


def _jsonable(obj: Any) -> Any:
    try:
        json.dumps(obj)
        return obj
    except TypeError:
        if isinstance(obj, dict):
            return {str(k): _jsonable(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [_jsonable(v) for v in obj]
        if isinstance(obj, bytes):
            return obj.hex()[:256]
        return str(obj)
