"""Golden-output check for behaviour-neutral changes (rule C1 of docs/RULES.md).

Scans a fixed set of inputs with two versions of firmbom and compares the documents byte for byte:
``sbom.cdx.json``, ``sbom.spdx.json``, ``scan.json`` and ``tree.jsonl``.

    python tools/refactor_check.py --base origin/main                 # base commit vs this worktree's src
    python tools/refactor_check.py --base origin/main --set full      # the closed-source bench images too
    python tools/refactor_check.py --base A --head B                  # two commits

Results are cached per commit under ``--cache`` (default ``D:\\firmbom-bench\\golden``), so a base is scanned
once; the worktree's src is copied and cached by its content. Exit status 0: identical; 1: a document differs; 2: a scan
failed. A commit whose message starts with ``refactor:`` must pass this check against its parent.

Inputs: every image fixture listed in ``QUICK`` (small, in the repository) and, for ``--set full``, the
closed-source bench images (``bench/closed-source/corpus.json``, found under ``FIRMBOM_CLOSED_CORPUS``,
default ``D:\\firmbom-work\\closed-corpus``).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ("sbom.cdx.json", "sbom.spdx.json", "scan.json", "tree.jsonl")

# small fixtures that exercise extraction, package databases, signatures and composition
QUICK = [
    "tests/fixtures/fs_a/squashfs-gzip.sqsh",
]
QUICK_GLOBS = ["tests/fixtures/**/*.sqsh", "tests/fixtures/**/*.cpio*", "tests/fixtures/**/*.ubi",
               "tests/fixtures/**/*.img", "tests/fixtures/**/*.bin", "tests/fixtures/**/*.ext4",
               "tests/fixtures/**/*.tar*", "tests/fixtures/**/*.jffs2", "tests/fixtures/**/*.erofs"]
QUICK_MAX = 40
QUICK_CLOSED = ["esp-at-c3", "nordic-s140", "zstack-cc2652p", "rpi-bootcode", "dlink-dcs932l"]


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True).stdout.strip()


def quick_inputs() -> list[tuple[str, Path]]:
    seen: dict[str, Path] = {}
    for rel in QUICK:
        p = ROOT / rel
        if p.is_file():
            seen[rel] = p
    for pat in QUICK_GLOBS:
        for p in sorted(ROOT.glob(pat)):
            if p.is_file() and p.stat().st_size >= 512:
                seen.setdefault(p.relative_to(ROOT).as_posix(), p)
    items = sorted(seen.items())[:QUICK_MAX]
    return [("fx-" + hashlib.sha1(rel.encode()).hexdigest()[:10] + "-" + Path(rel).name, p) for rel, p in items]


def closed_inputs(names: list[str] | None) -> list[tuple[str, Path]]:
    corpus_dir = Path(os.environ.get("FIRMBOM_CLOSED_CORPUS", r"D:\firmbom-work\closed-corpus"))
    meta = ROOT / "bench" / "closed-source" / "corpus.json"
    if not meta.exists() or not corpus_dir.exists():
        return []
    out = []
    for img in json.loads(meta.read_text(encoding="utf-8"))["images"]:
        if names is not None and img["name"] not in names:
            continue
        dl, unpack = corpus_dir / "dl" / img["name"], corpus_dir / "unpack" / img["name"]
        target = unpack / "pkg" / img["scan"] if img.get("scan") else None
        if target is None or not target.exists():
            target = dl / img["scan"] if img.get("scan") else next(iter(sorted(dl.iterdir())), None)
        if target is not None and not target.exists() and img.get("scan"):
            hits = sorted(dl.rglob(Path(img["scan"]).name))
            target = hits[0] if hits else None
        if target is not None and target.exists():
            out.append(("cs-" + img["name"], target))
    return out


def materialize(rev: str, cache: Path) -> tuple[str, Path]:
    """(label, src dir) for a commit (extracted once) or the worktree ('worktree'). The worktree's src is copied
    first, keyed by its content, so editing the checkout while the scans run cannot change what they import, and
    an unchanged worktree is not scanned twice."""
    if rev == "worktree":
        h = hashlib.sha256()
        files = sorted(p for p in (ROOT / "src").rglob("*") if p.is_file() and "__pycache__" not in p.parts)
        for p in files:
            h.update(p.relative_to(ROOT).as_posix().encode() + b"\0" + p.read_bytes() + b"\0")
        label = "wt-" + h.hexdigest()[:16]
        dst = cache / "src" / label
        if not (dst / "firmbom" / "__init__.py").exists():
            tmp = dst.with_name(label + ".tmp")
            shutil.rmtree(tmp, ignore_errors=True)
            for p in files:
                q = tmp / p.relative_to(ROOT / "src")
                q.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(p, q)
            shutil.rmtree(dst, ignore_errors=True)
            tmp.rename(dst)
        return label, dst
    sha = git("rev-parse", rev)
    dst = cache / "src" / sha
    if not (dst / "firmbom" / "__init__.py").exists():
        data = subprocess.run(["git", "-C", str(ROOT), "archive", "--format=tar", sha, "src"], check=True,
                              capture_output=True).stdout
        tmp = dst.with_name(sha + ".tmp")
        shutil.rmtree(tmp, ignore_errors=True)
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            tf.extractall(tmp, filter="data")
        shutil.rmtree(dst, ignore_errors=True)
        (tmp / "src").rename(dst)
        shutil.rmtree(tmp, ignore_errors=True)
    return sha, dst


def scan_one(src: Path, item: str, target: Path, outroot: Path, py: str) -> tuple[str, int]:
    out = outroot / item
    if (out / "sbom.cdx.json").exists() and (out / ".done").exists():
        return item, 0
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    work = outroot.parent / "work" / outroot.name / item
    shutil.rmtree(work, ignore_errors=True)
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from firmbom.cli import main; "
            "sys.exit(main(sys.argv[2:]))")
    with open(out / "scan.log", "w", encoding="utf-8") as log:
        r = subprocess.run([py, "-I", "-c", code, str(src), "scan", str(target), "-o", str(out),
                            "--workdir", str(work)], stdout=log, stderr=subprocess.STDOUT,
                           creationflags=getattr(subprocess, "IDLE_PRIORITY_CLASS", 0))
    shutil.rmtree(work, ignore_errors=True)
    if (out / "sbom.cdx.json").exists():
        (out / ".done").write_text(str(r.returncode))
        return item, 0
    return item, r.returncode or 99


def run(rev: str, items: list[tuple[str, Path]], cache: Path, jobs: int) -> tuple[str, Path, list[str]]:
    label, src = materialize(rev, cache)
    outroot = cache / "runs" / label
    outroot.mkdir(parents=True, exist_ok=True)
    failed = []
    with ThreadPoolExecutor(jobs) as ex:
        for item, rc in ex.map(lambda it: scan_one(src, it[0], it[1], outroot, sys.executable), items):
            if rc:
                failed.append(item)
    return label, outroot, failed


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", default="HEAD~1")
    ap.add_argument("--head", default="worktree", help="a commit, or 'worktree' (this checkout's src)")
    ap.add_argument("--set", choices=["quick", "full", "fixtures"], default="quick")
    ap.add_argument("--cache", type=Path, default=Path(os.environ.get("FIRMBOM_GOLDEN", r"D:\firmbom-bench\golden")))
    ap.add_argument("-j", "--jobs", type=int, default=3)
    a = ap.parse_args(argv)
    items = quick_inputs()
    if a.set == "quick":
        items += closed_inputs(QUICK_CLOSED)
    elif a.set == "full":
        items += closed_inputs(None)
    print(f"{len(items)} inputs", flush=True)
    b_label, b_out, b_fail = run(a.base, items, a.cache, a.jobs)
    h_label, h_out, h_fail = run(a.head, items, a.cache, a.jobs)
    status = 0
    for item, _ in items:
        if item in b_fail or item in h_fail:
            print(f"FAIL-SCAN {item} (base {'failed' if item in b_fail else 'ok'}, "
                  f"head {'failed' if item in h_fail else 'ok'})")
            if (item in b_fail) != (item in h_fail):
                status = max(status, 2)
            continue
        for doc in DOCS:
            pb, ph = b_out / item / doc, h_out / item / doc
            if not pb.exists() and not ph.exists():
                continue
            if not pb.exists() or not ph.exists() or pb.read_bytes() != ph.read_bytes():
                print(f"DIFF {item} {doc}")
                status = max(status, 1)
    print(f"base {b_label[:12]} vs head {h_label[:12]}: {'IDENTICAL' if status == 0 else 'DIFFERENT'}")
    return status


if __name__ == "__main__":
    sys.exit(main())
