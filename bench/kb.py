"""Knowledge-base measurement (docs/KNOWLEDGE_BASE_PLAN.md, Phase 0), independent of firmbom's code.

A knowledge base built from the same distributions a corpus is drawn from turns part of the corpus into a lookup
test. So a run with packs (``FIRMBOM_BENCH_KB``) is scored twice over:

* **exact-known** packages: at least one of the package's ELF files has its SHA-256 or its GNU build ID in a pack.
  For them the scan only has to look the file up; they are reported in their own column.
* the **rest**: what the headline measures, detection the pack cannot simply answer.

Packs are read with ``sqlite3`` (the ``firmbom-kb/2`` tables ``files`` and ``build_ids``: binary keys) and JSON
databases with ``json``; build IDs are read from the item's own image (the corpus tar), not from the scan.

Metrics (with packs): ``<C>.kb_exact_known_share`` (counted packages that are exact-known), ``<C>.name_version_recall
_not_exact`` (recall over the rest), ``<C>.wrong_rate_not_exact``, ``KB.exact_share`` (ELF files of the truth whose
owner component names its identity by known-file hash or build ID), ``KB.fingerprint_share`` and
``KB.fingerprint_wrong`` (owners identified by feature fingerprints, and the share of those that name another
package), ``KB.lookup_ms_per_file`` (the scan's pack lookup time per leaf file).
"""

from __future__ import annotations

import json
import re
import sqlite3
import tarfile
from pathlib import Path
from typing import Any, Iterable

from . import common

EXACT_BASES = ("known-file hash", "build-id (debuginfod)")
_NOTE_LE = re.compile(rb"\x04\x00\x00\x00([\x08-\x40])\x00\x00\x00\x03\x00\x00\x00GNU\x00", re.S)
_NOTE_BE = re.compile(rb"\x00\x00\x00\x04\x00\x00\x00([\x08-\x40])\x00\x00\x00\x03GNU\x00", re.S)


def build_id(head: bytes) -> str | None:
    """The GNU build ID from an ELF file's first bytes (the note sits in the first loadable segment)."""
    if not head.startswith(b"\x7fELF"):
        return None
    m = (_NOTE_BE if head[5:6] == b"\x02" else _NOTE_LE).search(head)
    if not m:
        return None
    n = m.group(1)[0]
    return head[m.end():m.end() + n].hex() if m.end() + n <= len(head) else None


def elf_build_ids(tar_path: Path, paths: Iterable[str], cache: Path | None = None) -> dict[str, str]:
    """Rootfs path -> build ID for the given ELF paths, read from the image tar (cached as JSON)."""
    if cache is not None and cache.exists():
        return json.loads(cache.read_text(encoding="utf-8"))
    want = {"/" + p.lstrip("/") for p in paths}
    out: dict[str, str] = {}
    with tarfile.open(tar_path, "r|*") as tf:
        for m in tf:
            if not m.isfile():
                continue
            p = "/" + m.name.lstrip("./").lstrip("/")
            if p not in want:
                continue
            f = tf.extractfile(m)
            b = build_id(f.read(1 << 20)) if f else None
            if b:
                out[p] = b
    if cache is not None:
        cache.write_text(json.dumps(out, sort_keys=True), encoding="utf-8")
    return out


class KnownKeys:
    """Which file hashes and build IDs the bench's knowledge base holds."""

    def __init__(self, packs: list[Path]):
        self.dbs = []
        self.json_files: set[str] = set()
        self.json_bids: set[str] = set()
        for p in packs:
            with open(p, "rb") as f:
                sqlite = f.read(16) == b"SQLite format 3\x00"
            if sqlite:
                self.dbs.append(sqlite3.connect(Path(p).resolve().as_uri() + "?mode=ro&immutable=1", uri=True))
            else:
                doc = json.loads(Path(p).read_text(encoding="utf-8"))
                self.json_files |= set(doc.get("files") or {})
                self.json_bids |= set(doc.get("build_ids") or {})

    def _known(self, table: str, keys: set[str], json_keys: set[str]) -> set[str]:
        found = keys & json_keys
        rest = sorted(keys - found)
        for con in self.dbs:
            for i in range(0, len(rest), 500):
                chunk = []
                for k in rest[i:i + 500]:
                    try:
                        chunk.append(bytes.fromhex(k))
                    except ValueError:
                        pass
                if chunk:
                    q = f"SELECT k FROM {table} WHERE k IN ({','.join('?' * len(chunk))})"
                    found |= {bytes(r[0]).hex() for r in con.execute(q, chunk)}
        return found

    def known_hashes(self, shas: Iterable[str]) -> set[str]:
        return self._known("files", {s for s in shas if s}, self.json_files)

    def known_build_ids(self, bids: Iterable[str]) -> set[str]:
        return self._known("build_ids", {b for b in bids if b}, self.json_bids)


def file_hashes(run: Path) -> dict[str, str]:
    """Rootfs path -> SHA-256 of each regular file, from the scan's tree.jsonl."""
    out: dict[str, str] = {}
    with open(run / "tree.jsonl", encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            if rec.get("kind") == "file" and rec.get("rel") is not None and rec.get("sha256"):
                out["/" + rec["rel"].lstrip("/")] = rec["sha256"]
    return out


def exact_known_packages(packages: list[dict[str, Any]], run: Path, tar_path: Path,
                         keys: KnownKeys) -> set[str]:
    """Names of the counted packages with at least one ELF file the knowledge base holds by hash or build ID."""
    elf = {p["name"]: ["/" + f.lstrip("/") for f in p.get("elf_files") or []] for p in packages}
    hashes = file_hashes(run)
    all_paths = {f for fs in elf.values() for f in fs}
    known_sha = keys.known_hashes(hashes[f] for f in all_paths if f in hashes)
    bids = elf_build_ids(tar_path, all_paths, cache=run / "kb-build-ids.json")
    known_bid = keys.known_build_ids(bids.values())
    return {name for name, fs in elf.items()
            if any(hashes.get(f) in known_sha or bids.get(f) in known_bid for f in fs)}


def identity_bases(run: Path) -> dict[str, str]:
    """bom_ref -> the identity basis the scan gives the component (``firmbom:identity_basis``, or the method of
    its first evidence)."""
    scan = json.loads((run / "scan.json").read_text(encoding="utf-8"))
    out = {}
    for c in scan.get("components", []):
        ref = c.get("bom_ref") or c.get("purl")
        if not ref:
            continue
        props = c.get("properties") or {}
        if isinstance(props, list):
            props = {p.get("name"): p.get("value") for p in props if isinstance(p, dict)}
        basis = props.get("firmbom:identity_basis")
        if not basis:
            ev = c.get("evidence") or []
            basis = (ev[0].get("method") if ev and isinstance(ev[0], dict) else "") or ""
        out[ref] = basis
    return out


def lookup_ms_per_file(run: Path) -> float | None:
    scan = json.loads((run / "scan.json").read_text(encoding="utf-8"))
    t = (scan.get("timings") or {}).get("known_packs")
    leaves = sum(1 for _ in open(run / "tree.jsonl", encoding="utf-8"))
    return 1000.0 * t / leaves if isinstance(t, (int, float)) and leaves else None


def split_metrics(prefix: str, rows: list[dict[str, Any]], exact: set[tuple[str, str]]) -> dict[str, float]:
    """Recall and wrong rate over the packages that are not exact-known, and the exact-known share.
    ``rows``: per counted package {item, package, class}; ``exact``: {(item, package)}."""
    rest = [r for r in rows if (r["item"], r["package"]) not in exact]
    n = len(rows)
    ok = sum(1 for r in rest if r["class"] == "ok")
    wrong = sum(1 for r in rest if r["class"] in ("wrong_version", "misnamed"))
    return {f"{prefix}.kb_exact_known_share": (n - len(rest)) / n if n else 0.0,
            f"{prefix}.name_version_recall_not_exact": ok / len(rest) if rest else 0.0,
            f"{prefix}.wrong_rate_not_exact": wrong / len(rest) if rest else 0.0}


def owner_metrics(rows: list[dict[str, Any]]) -> dict[str, float]:
    """KB.exact_share, KB.fingerprint_share and KB.fingerprint_wrong over counted ELF files.
    ``rows``: per ELF file {basis, right} (basis: the owner's identity basis, or None when unowned)."""
    n = len(rows)
    exact = sum(1 for r in rows if r["basis"] in EXACT_BASES)
    fp = [r for r in rows if r["basis"] and "fingerprint" in r["basis"]]
    return {"KB.exact_share": exact / n if n else 0.0,
            "KB.fingerprint_share": len(fp) / n if n else 0.0,
            "KB.fingerprint_wrong": sum(1 for r in fp if not r["right"]) / len(fp) if fp else 0.0}


def active() -> bool:
    return bool(common.kb_packs())
