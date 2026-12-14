"""Shared helpers for the benchmark harness: data locations, frozen splits, manifests, running scanners.

Benchmark data (images, scan outputs) never lives in the repository. It lives under ``FIRMBOM_BENCH``
(default ``D:\\firmbom-bench`` on Windows, ``~/firmbom-bench`` elsewhere). The repository keeps only the
scripts, the frozen split files and the item manifests (hashes), so every corpus can be rebuilt and checked.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterable

REPO = Path(__file__).resolve().parent.parent
BENCH_SRC = Path(__file__).resolve().parent
SPLITS = BENCH_SRC / "splits"
MANIFESTS = BENCH_SRC / "manifests"
LEDGER = BENCH_SRC / "ledger.jsonl"


def data_root() -> Path:
    env = os.environ.get("FIRMBOM_BENCH")
    if env:
        return Path(env)
    if os.name == "nt":
        return Path(r"D:\firmbom-bench")
    return Path.home() / "firmbom-bench"


def corpus_dir(corpus: str) -> Path:
    p = data_root() / "corpora" / corpus
    p.mkdir(parents=True, exist_ok=True)
    return p


# ---- knowledge-base runs ---------------------------------------------------------------------------------
# FIRMBOM_BENCH_KB names known-file packs (.kb) or databases (os.pathsep-separated). A run with them scans with
# --known-files and is filed under "<commit>+kb-<id>", so results with and without the knowledge base are kept
# apart and both can be reported (docs/KNOWLEDGE_BASE_PLAN.md, Phase 0).

def kb_packs() -> list[Path]:
    env = os.environ.get("FIRMBOM_BENCH_KB", "")
    return [Path(p) for p in env.split(os.pathsep) if p.strip()]


def fp_pack() -> Path | None:
    """FIRMBOM_BENCH_FP: a fingerprint pack used instead of the bundled one (scan --fingerprint-pack); the run is
    filed under "+fp-<id>" (Phase 3c: the matcher is tuned at each pack size on the tuning split)."""
    env = os.environ.get("FIRMBOM_BENCH_FP", "").strip()
    return Path(env) if env else None


def kb_tag() -> str | None:
    packs = kb_packs()
    tags = []
    if packs:
        h = hashlib.sha256()
        for p in packs:
            h.update(p.name.encode() + b"\0" + sha256_file(p).encode() + b"\n")
        tags.append("kb-" + h.hexdigest()[:10])
    fp = fp_pack()
    if fp is not None:
        tags.append("fp-" + sha256_file(fp)[:10])
    th = os.environ.get("FIRMBOM_FP_THRESHOLDS", "").strip()
    if th:  # matcher thresholds tried on the tuning split (fingerprints.TUNABLE)
        norm = json.dumps(json.loads(th), sort_keys=True)
        tags.append("th-" + hashlib.sha256(norm.encode()).hexdigest()[:8])
    return "+".join(tags) or None


def with_kb(commit: str) -> str:
    """The label a run is filed under: the commit, plus the knowledge base when one is in use."""
    tag = kb_tag()
    tagged = any(f"+{k}-" in commit for k in ("kb", "fp", "th"))
    return f"{commit}+{tag}" if tag and not tagged else commit


def runs_dir(corpus: str, tool: str, commit: str) -> Path:
    p = data_root() / "runs" / corpus / tool / commit
    p.mkdir(parents=True, exist_ok=True)
    return p


def sha256_file(path: Path, bufsize: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(bufsize)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


# ---- frozen splits ---------------------------------------------------------------------------------------

def _split_file(corpus: str) -> Path:
    return SPLITS / f"{corpus}.json"


def load_split(corpus: str) -> dict[str, Any]:
    p = _split_file(corpus)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {"corpus": corpus, "salt": hashlib.sha256(f"firmbom-bench:{corpus}".encode()).hexdigest()[:16],
            "heldout_share": 0.5, "items": {}}


def assign(corpus: str, item_ids: Iterable[str]) -> dict[str, str]:
    """Assign items to 'tuning' or 'heldout'. An assignment, once written, never changes; new items are placed
    by a salted hash, so the split cannot be steered by choosing which items to add."""
    s = load_split(corpus)
    items: dict[str, str] = s["items"]
    changed = False
    for i in sorted(set(item_ids)):
        if i in items:
            continue
        if any(i.startswith(p) for p in s.get("tuning_prefixes", ())):
            # a family whose held-out member was burned (see the split's "burned" notes and the ledger)
            items[i] = "tuning"
            changed = True
            continue
        h = int(hashlib.sha256(f"{s['salt']}:{i}".encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
        items[i] = "heldout" if h < s["heldout_share"] else "tuning"
        changed = True
    if changed:
        SPLITS.mkdir(parents=True, exist_ok=True)
        _split_file(corpus).write_text(json.dumps(s, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return items


def split_of(corpus: str, item: str) -> str | None:
    return load_split(corpus)["items"].get(item)


# ---- manifests ---------------------------------------------------------------------------------------------

def load_manifest(corpus: str) -> dict[str, Any]:
    p = MANIFESTS / f"{corpus}.json"
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {"corpus": corpus, "items": {}}


def save_manifest(corpus: str, m: dict[str, Any]) -> None:
    MANIFESTS.mkdir(parents=True, exist_ok=True)
    m["items"] = dict(sorted(m["items"].items()))
    (MANIFESTS / f"{corpus}.json").write_text(json.dumps(m, indent=1, sort_keys=True) + "\n", encoding="utf-8",
                                                newline="\n")


def verify_manifest(corpus: str) -> list[str]:
    """Problems: items whose files are missing or whose hashes differ from the manifest."""
    m = load_manifest(corpus)
    root = corpus_dir(corpus)
    bad = []
    for item, rec in m["items"].items():
        for rel, digest in rec.get("files", {}).items():
            p = root / rel
            if not p.exists():
                bad.append(f"{item}: {rel} missing")
            elif sha256_file(p) != digest:
                bad.append(f"{item}: {rel} hash differs")
    return bad


# ---- running tools -----------------------------------------------------------------------------------------

def git_commit() -> str:
    try:
        out = subprocess.run(["git", "-C", str(REPO), "rev-parse", "--short=10", "HEAD"], capture_output=True,
                             text=True, timeout=30)
        dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain", "--", "src"], capture_output=True,
                               text=True, timeout=30).stdout.strip()
        return out.stdout.strip() + ("-dirty" if dirty else "")
    except (OSError, subprocess.SubprocessError):
        return "unknown"


PACK_DIR_ENV = "FIRMBOM_BENCH_PACK_DIR"


def pack_args() -> tuple[list[str], str]:
    """The pack-store arguments for a bench scan: the store named by FIRMBOM_BENCH_PACK_DIR (its packs load as they
    would for a user), or --no-packs when it is unset, which keeps the runs to the packs they name. Returns the
    arguments and the label the run records ("no packs", or the store directory)."""
    d = os.environ.get(PACK_DIR_ENV, "").strip()
    if d:
        return ["--pack-dir", d], d
    return ["--no-packs"], "no packs"


PACKS_MODE_ENV = "FIRMBOM_BENCH_PACKS"


def item_distribution(truth: dict[str, Any]) -> tuple[str, str] | None:
    """The distribution release an item was built from, (namespace, version), from its truth's container image
    reference (``debian:12`` -> ("debian", "12"), ``ubuntu:24.04`` -> ("ubuntu", "24.04")); None when it names none."""
    ref = str(truth.get("image") or "")
    if ":" not in ref:
        return None
    name, tag = ref.rsplit(":", 1)
    return name.rsplit("/", 1)[-1].lower(), tag.lower()


def _same_release(pack_dist: dict[str, Any] | None, dist: tuple[str, str]) -> bool:
    if not pack_dist:
        return False
    ns, ver = dist
    pv = str(pack_dist.get("version") or "").lower()
    return str(pack_dist.get("namespace") or "").lower() == ns and bool(pv) and (ver == pv or ver.startswith(pv + "."))


def loo_store(store: Path, truth_path: Path, dest: Path) -> tuple[Path, list[str]]:
    """Leave-release-out (W9.1): a copy of ``store`` at ``dest`` without the packs of the item's own distribution
    release, so a pack is credited only for what it adds beyond the image it was built from. Packs are hard-linked
    (copied when the store is on another drive). Returns the store and the names left out."""
    from firmbom.knowledge import packs as fp
    truth = json.loads(Path(truth_path).read_text(encoding="utf-8"))
    dist = item_distribution(truth)
    if dist is None:
        raise ValueError(f"{truth_path}: names no distribution image, so leave-release-out cannot apply")
    entries = fp.read_index(store)
    keep = [e for e in entries if not _same_release(e.get("distribution"), dist)]
    left_out = sorted(e["name"] for e in entries if e not in keep)
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    for e in keep:
        try:
            os.link(store / e["name"], dest / e["name"])
        except OSError:
            shutil.copyfile(store / e["name"], dest / e["name"])
    fp.write_index(dest, keep)
    return dest, left_out


def run_firmbom(image: Path, out: Path, args: list[str] | None = None, timeout: int | None = None,
                truth: Path | None = None) -> dict[str, Any]:
    """Scan one image with the firmbom in this repository; returns exit code and wall time. The time limit is
    ``FIRMBOM_BENCH_TIMEOUT`` seconds (default 7200): on a loaded shared machine a scan can wait far longer.
    ``FIRMBOM_BENCH_PACKS=loo`` with a pack store scans with the store minus the item's own release (``loo_store``;
    the truth is ``truth``, else ``truth.json`` beside the image)."""
    if timeout is None:
        timeout = int(os.environ.get("FIRMBOM_BENCH_TIMEOUT", "7200"))
    out.mkdir(parents=True, exist_ok=True)
    packs, packs_label = pack_args()
    if os.environ.get(PACKS_MODE_ENV, "").strip() == "loo" and packs[0] == "--pack-dir":
        store, left_out = loo_store(Path(packs[1]), truth or Path(image).parent / "truth.json",
                                    data_root() / "tmp" / f"loo-store-{out.parent.name}-{out.name}")
        packs, packs_label = ["--pack-dir", str(store)], f"{packs_label} leave-release-out without {left_out}"
    cmd = [sys.executable, "-c", "from firmbom.cli import main; raise SystemExit(main())", "scan", str(image),
           "-o", str(out), "-f", "json", "cyclonedx", "spdx", "tree"] + list(args or []) + packs
    if kb_packs():
        cmd += ["--known-files", *[str(p) for p in kb_packs()], "--timings"]
    if fp_pack() is not None:
        cmd += ["--fingerprint-pack", str(fp_pack())]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO / "src") + os.pathsep + env.get("PYTHONPATH", "")
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
        code, err = p.returncode, p.stderr[-4000:]
    except subprocess.TimeoutExpired:
        code, err = -9, "timeout"
    rec = {"exit": code, "seconds": round(time.time() - t0, 1), "stderr_tail": err, "packs": packs_label}
    (out / "run.json").write_text(json.dumps(rec, indent=1), encoding="utf-8")
    return rec


def append_ledger(entry: dict[str, Any]) -> None:
    entry = {"at": time.strftime("%Y-%m-%dT%H:%M:%S"), **entry}
    with open(LEDGER, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
