"""Recursive, defensive unpacking of a firmware image into a virtual file tree.

Every file is identified; containers are extracted (in a child process for
third-party parsers), unknown blobs are carved for embedded formats, and every
failure is recorded instead of raised. Bytes that no handler explains are kept
as "gaps" so the analyzers can still scan them.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess
import sys
import time
from collections import deque
from pathlib import Path
from typing import Any, Iterable

from ..model import Node, ScanStats
from .base import BlobStore, Entry, ExtractContext, LimitExceeded, Limits, Match, NotThisFormat
from .identify import HEAD, leaf_format
from .registry import IMPORT_ERRORS, by_name, handlers

APPENDED_ARCHIVE_HOSTS = frozenset({"elf", "pe", "mz", "macho"})

log = logging.getLogger("firmbom.extract")

MIN_GAP = 256  # gaps smaller than this are not worth scanning separately
# Formats that are leaves for structure but may hide whole payloads inside (kernels, firmware).
CARVE_LEAVES = {None, "mz", "data", "vdex"}  # (vdex: the pre-optimised app's dex files sit inside it)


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
    def __init__(self, workdir: Path, limits: Limits | None = None, isolate: bool = True):
        # absolute: isolated workers run in another working directory and open job files by this path
        self.workdir = Path(workdir).resolve()
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.limits = limits or Limits()
        self.store = BlobStore(self.workdir / "blobs")
        self.tree = Tree(self.store)
        self.isolate = isolate
        self.total_bytes = 0
        self._done_blobs: dict[str, list[tuple[str, Entry]]] = {}  # sha -> extraction (dedupe A/B copies)
        self._handlers = handlers()
        self._magic_index = self._build_magic_index()

    # ------------------------------------------------------------------ magics
    def _build_magic_index(self) -> list[tuple[bytes, int, Any]]:
        idx = []
        for h in self._handlers:
            for off, magic in h.magics:
                idx.append((magic, off, h))
        return idx

    def _probe(self, h: Any, f: Any, offset: int, size: int) -> Match | None:
        try:
            m = h.probe(f, offset, size)
        except Exception as e:  # noqa: BLE001 - a probe crash means "not this format"
            log.debug("probe %s at %#x failed: %s", h.name, offset, e)
            return None
        if m is not None and m.length is not None and m.length <= 0:
            return None
        return m

    def identify_at_zero(self, path: Path, size: int) -> Match | None:
        best: Match | None = None
        best_prio = -1
        with open(path, "rb") as f:
            head = f.read(max(HEAD, 0x10000))
            for magic, moff, h in self._magic_index:
                if head[moff:moff + len(magic)] != magic:
                    continue
                m = self._probe(h, f, 0, size)
                if m is None or m.offset != 0:
                    continue
                if h.priority > best_prio:
                    best, best_prio = m, h.priority
        return best

    def carve(self, path: Path, size: int) -> list[Match]:
        """Find embedded formats at any offset. Returns non-overlapping matches sorted by offset."""
        cands: dict[int, list[Any]] = {}
        scan_len = min(size, self.limits.max_carve_scan_bytes)
        if scan_len < size:
            self.tree.stats.limits_hit.append(
                f"carve scan covers the first {scan_len} of {size} bytes of {path.name}")
        overlap = 64
        window = 16 << 20
        carvable = [(m, o, h) for (m, o, h) in self._magic_index if h.carvable]
        if not carvable:
            return []
        with open(path, "rb") as f:
            pos = 0
            while pos < scan_len:
                f.seek(pos)
                buf = f.read(min(window + overlap, scan_len - pos + overlap))
                if not buf:
                    break
                for magic, moff, h in carvable:
                    i = buf.find(magic)
                    while i != -1:
                        if i < window or pos + window >= scan_len:
                            start = pos + i - moff
                            if 0 <= start < size:
                                cands.setdefault(start, [])
                                if h not in cands[start]:
                                    cands[start].append(h)
                        i = buf.find(magic, i + 1)
                    if len(cands) > 200_000:
                        if "carve candidate limit" not in " ".join(self.tree.stats.limits_hit[-3:]):
                            self.tree.stats.limits_hit.append(f"carve candidate limit (200000) reached in {path.name}")
                        break
                pos += window
            matches: list[Match] = []
            probes = 0
            for start in sorted(cands):
                best = None
                for h in sorted(cands[start], key=lambda h: -h.priority):
                    probes += 1
                    m = self._probe(h, f, start, size)
                    if m is not None:
                        best = m
                        break
                if best is not None:
                    matches.append(best)
                if probes > 50_000:
                    self.tree.stats.limits_hit.append(f"carve probe limit (50000) reached in {path.name}")
                    break
            # Greedy non-overlapping selection, earliest first, known lengths respected.
            chosen: list[Match] = []
            cursor = 0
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
    def _run_handler(self, h: Any, src: Path, m: Match, budget: int) -> tuple[list[Entry], dict[str, Any], list[str], int | None]:
        deadline = time.monotonic() + self.limits.container_timeout_s
        if self.isolate and h.isolate:
            return self._run_isolated(h, src, m, budget)
        ctx = ExtractContext(self.store, self.limits, self.workdir / "tmp", deadline=deadline, budget_bytes=budget)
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
        if err:
            ctx.warn(err)
            if not ctx.entries:
                raise ExtractionFailed(err, weak=weak)
        return [ctx.entries[r] for r in ctx.order], ctx.meta, ctx.warnings, ctx.consumed

    def _run_isolated(self, h: Any, src: Path, m: Match, budget: int) -> tuple[list[Entry], dict[str, Any], list[str], int | None]:
        jobdir = self.workdir / "jobs"
        jobdir.mkdir(exist_ok=True)
        job = jobdir / f"job-{os.getpid()}-{time.monotonic_ns()}.json"
        res = job.with_suffix(".result.json")
        job.write_text(json.dumps({
            "handler": h.name, "src": str(src), "offset": m.offset, "length": m.length,
            "info": m.info, "fmt": m.fmt, "store": str(self.store.root), "workdir": str(self.workdir / "tmp"),
            "limits": self.limits.__dict__, "budget": budget, "result": str(res),
        }))
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join([str(Path(__file__).resolve().parents[2])] + [p for p in [env.get("PYTHONPATH")] if p])
        try:
            proc = subprocess.run([sys.executable, "-m", "firmbom.extract.worker", str(job)],
                                  capture_output=True, timeout=self.limits.container_timeout_s + 30, env=env,
                                  cwd=str(self.workdir))
        except subprocess.TimeoutExpired:
            self._read_partial(res)
            raise ExtractionFailed(f"{h.name}: timed out after {self.limits.container_timeout_s:.0f}s")
        finally:
            job.unlink(missing_ok=True)
        if not res.exists():
            tail = (proc.stderr or b"")[-600:].decode("utf-8", "replace")
            raise ExtractionFailed(f"{h.name}: worker exited {proc.returncode}: {tail.strip()}")
        data = json.loads(res.read_text())
        res.unlink(missing_ok=True)
        entries = [Entry(**e) for e in data["entries"]]
        if data.get("limit"):
            self.tree.stats.limits_hit.append(f"{h.name}: {data['limit']}")
        if data.get("error") and not entries:
            raise ExtractionFailed(data["error"], weak=str(data["error"]).startswith(f"not {h.name}"))
        warnings = data.get("warnings", [])
        if data.get("error"):
            warnings.append(data["error"])
        return entries, data.get("meta", {}), warnings, data.get("consumed")

    def _read_partial(self, res: Path) -> None:
        res.unlink(missing_ok=True)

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
        self._drain(queue)
        self._finish(t0)
        return self.tree

    def scan_dir(self, input_dir: Path) -> Tree:
        """Scan an already-extracted root filesystem directory."""
        t0 = time.monotonic()
        input_dir = Path(input_dir).resolve()
        root = self.tree.add(path=input_dir.name, kind="dir", parent=None, meta={"is_root": True})
        root.root = root.id
        root.rel = "/"
        ctx = ExtractContext(self.store, self.limits, self.workdir)
        ctx.ingest_tree(input_dir)
        queue: deque[tuple[int, int]] = deque()
        self._attach(root, [ctx.entries[r] for r in ctx.order], True, queue, 0)
        self.tree.stats.input_bytes = sum(e.size for e in ctx.entries.values())
        self._drain(queue)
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
            try:
                self._process(node, depth, queue)
            except Exception as e:  # noqa: BLE001 - never let one file kill the scan
                log.exception("processing %s failed", node.path)
                self.tree.stats.errors.append({"where": node.path, "error": f"{type(e).__name__}: {e}"})
            if len(self.tree.nodes) > self.limits.max_total_nodes:
                self.tree.stats.limits_hit.append("max_total_nodes")
                break

    def _process(self, node: Node, depth: int, queue: deque[tuple[int, int]]) -> None:
        if node.kind != "file" or not node.sha256 or node.size == 0:
            return
        path = self.tree.blob_path(node)
        try:
            with open(path, "rb") as f:
                head = f.read(HEAD)
        except OSError as e:
            # the stored copy cannot be read back: an antivirus that quarantines or blocks a security tool
            # (aircrack-ng, masscan) as it is written, or a file removed under the scan. The file still ships in
            # the image: keep it, marked, so the SBOM lists it instead of losing it
            node.fmt = "unreadable"
            node.meta["unreadable"] = f"{type(e).__name__}: {e}"[:300]
            self.tree.stats.errors.append({"where": node.path, "error": "content unreadable (blocked by an "
                                           f"antivirus or removed during the scan): {type(e).__name__}: {e}"[:500]})
            return
        m0 = self.identify_at_zero(path, node.size)
        lf = leaf_format(head)
        if m0 is not None:
            node.fmt = m0.fmt
        elif lf:
            node.fmt = lf
        if depth >= self.limits.max_depth:
            if m0 is not None:
                self.tree.stats.limits_hit.append(f"max_depth at {node.path}")
                self._unextracted(node, m0.fmt, "maximum nesting depth reached")
            return
        if self.total_bytes > self.limits.max_total_bytes:
            if m0 is not None:
                self._unextracted(node, m0.fmt, "total extraction budget exhausted")
            return

        if m0 is not None and (m0.length is None or m0.length >= node.size - 4096 or m0.info.get("whole")):
            ok = self._extract_into(node, m0, path, depth, queue)
            if ok:
                if m0.length is not None and node.size - m0.length >= MIN_GAP:
                    self._record_gaps(node, [(m0.length, node.size - m0.length)])
                self._carve_tail(node, path, depth, queue, m0)
                return
        if m0 is None and lf in APPENDED_ARCHIVE_HOSTS and self._appended_archive(node, path, depth, queue):
            return
        if m0 is not None and m0.length is not None and m0.length < node.size - 4096:
            pass  # a format at 0 followed by more data: treat as a raw flash dump and carve
        elif lf not in CARVE_LEAVES and not (lf == "elf" and self._is_kernel_elf(path)):
            return
        self._carve_children(node, path, depth, queue)

    def _appended_archive(self, node: Node, path: Path, depth: int, queue: deque[tuple[int, int]]) -> bool:
        """An archive appended to an executable (PyInstaller one-file apps): its members become children,
        while the executable itself stays a leaf (it is the application's own binary)."""
        try:
            h = by_name("pyinstaller")
        except KeyError:
            return False
        try:
            with open(path, "rb") as f:
                m = h.probe(f, 0, node.size)
        except Exception:  # noqa: BLE001 - a malformed tail must not stop the executable's own processing
            log.debug("appended-archive probe failed for %s", node.path, exc_info=True)
            return False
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

    def _is_kernel_elf(self, path: Path) -> bool:
        try:
            if path.stat().st_size < (1 << 20):
                return False
            with open(path, "rb") as f:
                data = f.read(64 << 20)
            return b"Linux version " in data
        except OSError:
            return False

    def _carve_tail(self, node: Node, path: Path, depth: int, queue: deque[tuple[int, int]], m0: Match) -> None:
        """What follows a compressed stream inside the same file: a vendor image often holds a compressed kernel and
        then, back to back, its root filesystem (D-Link and SEAMA firmware: an LZMA kernel, then a squashfs). The
        stream's own bytes end where the decoder stopped; formats found after that point become children."""
        h = by_name(m0.handler)
        start = node.meta.get("gaps", [[None]])[0][0] if node.meta.get("gaps") else None
        if h.is_filesystem or not isinstance(start, int) or node.size - start < 4096 or depth >= self.limits.max_depth:
            return
        matches = [m for m in self.carve(path, node.size) if m.offset >= start]
        covered: list[tuple[int, int]] = [(0, start)]
        added = 0
        for m in matches:
            end = min(m.offset + m.length if m.length is not None else m.info.get("region_end", node.size), node.size)
            if end <= m.offset:
                continue
            try:
                sha, n = self.store.put_region(path, m.offset, end - m.offset, limit=self.limits.max_file_bytes)
            except LimitExceeded:
                self.tree.stats.limits_hit.append(f"carved region too large in {node.path}")
                continue
            child = self.tree.add(path=f"{node.path}/@{m.offset:#x}.{m.fmt}", kind="file", parent=node.id,
                                  size=n, sha256=sha, root=None,
                                  meta={"carved_from": node.path, "offset": m.offset, "format_hint": m.fmt})
            covered.append((m.offset, end))
            queue.append((child.id, depth + 1))
            added += 1
        if added:
            node.meta["carved_after_stream"] = added
            self._record_gaps(node, _gaps(covered, node.size))

    def _carve_children(self, node: Node, path: Path, depth: int, queue: deque[tuple[int, int]]) -> None:
        matches = self.carve(path, node.size)
        # A match covering the whole file at 0 was already tried above; skip it.
        matches = [m for m in matches if not (m.offset == 0 and (m.length or node.size) >= node.size - 4096)]
        if not matches:
            if node.fmt is None or node.fmt in ("data", "mz"):
                node.fmt = node.fmt or "data"
            return
        covered: list[tuple[int, int]] = []
        for m in matches:
            end = m.offset + m.length if m.length is not None else m.info.get("region_end", node.size)
            end = min(end, node.size)
            if end <= m.offset:
                continue
            try:
                sha, n = self.store.put_region(path, m.offset, end - m.offset, limit=self.limits.max_file_bytes)
            except LimitExceeded:
                self.tree.stats.limits_hit.append(f"carved region too large in {node.path}")
                continue
            child = self.tree.add(path=f"{node.path}/@{m.offset:#x}.{m.fmt}", kind="file", parent=node.id,
                                  size=n, sha256=sha, root=None,
                                  meta={"carved_from": node.path, "offset": m.offset, "format_hint": m.fmt})
            covered.append((m.offset, end))
            queue.append((child.id, depth + 1))
        node.extracted = bool(covered)
        node.meta["carved"] = len(covered)
        self._record_gaps(node, _gaps(covered, node.size))

    def _record_gaps(self, node: Node, gaps: list[tuple[int, int]]) -> None:
        avb = _avb_image_size(self.tree.blob_path(node), node.size or 0) if gaps and node.sha256 else None
        if avb is not None:
            # an Android verified-boot partition: after the image come its hash tree, FEC data and vbmeta,
            # described by the AVB footer; that tail is not unexplained content
            node.meta["avb_original_image_size"] = avb
            gaps = [(o, min(ln, avb - o)) for o, ln in gaps if o < avb]
        gaps = [(o, ln) for o, ln in gaps if ln >= MIN_GAP]
        if gaps:
            node.meta["gaps"] = gaps[:4096]
            node.meta["gap_bytes"] = sum(ln for _, ln in gaps)
            if node.sha256:
                # unexplained bytes that look encrypted or compressed with an unknown scheme: no component can
                # be found inside them, and the report should say so rather than imply they were checked
                hi = _high_entropy_bytes(self.tree.blob_path(node), gaps)
                if hi:
                    node.meta["gap_high_entropy_bytes"] = hi

    def _unextracted(self, node: Node, fmt: str, why: str) -> None:
        node.meta["unextracted"] = why
        self.tree.stats.unextracted_containers.append({"path": node.path, "format": fmt, "reason": why})

    def _extract_into(self, node: Node, m: Match, path: Path, depth: int, queue: deque[tuple[int, int]]) -> bool:
        h = by_name(m.handler)
        cached = self._done_blobs.get(node.sha256 or "")
        if cached is not None:
            entries, meta = cached  # type: ignore[misc]
            warnings: list[str] = []
        else:
            budget = max(0, min(self.limits.max_container_bytes, self.limits.max_total_bytes - self.total_bytes))
            if m.length is None and "region_len" not in m.info:
                m.info["region_len"] = node.size - m.offset
            m.info.setdefault("src_name", node.path.rsplit("/", 1)[-1])
            try:
                entries, meta, warnings, consumed = self._run_handler(h, path, m, budget)
            except ExtractionFailed as e:
                msg = str(e)
                if node.meta.get("carved_from"):
                    # Carving found a magic that does not decode: data, not a broken container. (A genuine
                    # container found at offset 0 that fails is still reported as an error below.)
                    # A magic found by carving that turned out not to be the format: plain data.
                    # Fold it back: the bytes become an unexplained region of the parent again.
                    node.fmt = leaf_format(self._head(path)) or "data"
                    node.meta["false_carve"] = msg[:200]
                    self.tree.stats.carve_rejects += 1
                    if not e.weak and node.size >= 4096 and len(self.tree.stats.carve_failures) < 500:
                        # the handler accepted the header and then failed (corrupt data, timeout, crashed worker,
                        # missing tool): content may be hidden here, so it is reported, not silently dropped
                        self.tree.stats.carve_failures.append(
                            {"path": node.path, "format": m.fmt, "size": node.size, "reason": msg[:300]})
                    parent = self.tree.nodes[node.parent] if node.parent is not None else None
                    if parent is not None and isinstance(node.meta.get("offset"), int):
                        gaps = [tuple(g) for g in parent.meta.get("gaps", [])] + [(node.meta["offset"], node.size)]
                        gaps.sort()
                        merged: list[list[int]] = []
                        for o, ln in gaps:
                            if merged and o <= merged[-1][0] + merged[-1][1]:
                                merged[-1][1] = max(merged[-1][1], o + ln - merged[-1][0])
                            else:
                                merged.append([o, ln])
                        parent.meta["gaps"] = merged[:4096]
                        parent.meta["gap_bytes"] = sum(ln for _, ln in merged)
                        if parent.sha256:  # the folded-back region changes what is packed data and what is not
                            hi = _high_entropy_bytes(self.tree.blob_path(parent), [tuple(g) for g in merged])
                            if hi:
                                parent.meta["gap_high_entropy_bytes"] = hi
                            else:
                                parent.meta.pop("gap_high_entropy_bytes", None)
                    return False
                self.tree.stats.errors.append({"where": node.path, "handler": h.name, "error": msg[:500]})
                self._unextracted(node, m.fmt, str(e)[:300])
                return False
            if not entries:
                if warnings:
                    node.meta["warnings"] = warnings[:20]
                self._unextracted(node, m.fmt, "handler produced no entries")
                return False
            self._done_blobs[node.sha256 or ""] = (entries, meta)  # type: ignore[assignment]
            self.total_bytes += sum(e.size for e in entries if e.kind == "file")
            if consumed and node.size - consumed >= MIN_GAP:
                self._record_gaps(node, [(consumed, node.size - consumed)])
        node.extracted = True
        node.fmt = m.fmt
        if meta:
            node.meta.setdefault("format_info", {}).update(_jsonable(meta))
        if warnings:
            node.meta["warnings"] = warnings[:20]
        self.tree.stats.extracted_containers += 1
        self._attach(node, entries, h.is_filesystem or bool(meta.get("is_filesystem")), queue, depth)
        return True

    def _attach(self, node: Node, entries: list[Entry], is_fs: bool, queue: deque[tuple[int, int]], depth: int) -> None:
        if is_fs:
            # The node keeps its own membership (node.root/rel) in any outer filesystem;
            # its children form a new tree rooted at it.
            node.meta["is_root"] = True
            root_id, base_rel = node.id, "/"
        else:
            root_id, base_rel = None, None
        by_rel: dict[str, int] = {"": node.id}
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


class ExtractionFailed(Exception):
    def __init__(self, msg: str = "", weak: bool = False):
        super().__init__(msg)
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
