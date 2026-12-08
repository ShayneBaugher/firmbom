"""Corpus C: static and stripped programs linking known library releases.

Plan definition: 60 libraries x 3-5 releases x 4 architectures x 3 optimisation levels, linked statically into
stripped test programs; truth comes from construction. Stage 1 (this file as delivered) builds the libraries listed
in ``_c_recipes.STAGE1``: 10 libraries x 3 releases x 4 architectures x 3 optimisation levels = 360 items.

Build: ``python -m bench build C [--limit N]`` (N = number of libraries from the stage list, in order).
Downloads go to ``<data root>/corpora/C/src/<lib>/<version>/`` (SHA-256 and URL recorded in the manifest under
``sources``). The builder image (bench/docker/C) runs bench/corpora/_c_build.py, which reads the recipes from
_c_recipes.py. Each item: ``items/<id>/prog`` (stripped static binary) and ``items/<id>/truth.json``.
Nothing here comes from firmbom.
"""

from __future__ import annotations

import json
import subprocess
import urllib.request
from pathlib import Path

from bench import common
from bench.corpora import _c_recipes as R

CORPUS = "C"
DOCKER_TAG = "firmbom-bench-c:1"
BENCH = Path(__file__).resolve().parent.parent  # bench/


def _root() -> Path:
    return common.corpus_dir(CORPUS)


def _download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "firmbom-bench"})
    with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
        while True:
            b = r.read(1 << 20)
            if not b:
                break
            f.write(b)
    tmp.replace(dest)


def fetch_sources(libs: list[str], m: dict) -> dict:
    """Download every release of the given libraries (once); record URL, file name and SHA-256."""
    meta = m.setdefault("sources", {})
    for lib in libs:
        for ver, url in R.LIBS[lib]["versions"].items():
            key = f"{lib}-{ver}"
            fname = url.rsplit("/", 1)[-1]
            if fname.endswith(".tar.gz") and "archive/refs/tags" in url:
                fname = f"{lib}-{ver}.tar.gz"
            dest = _root() / "src" / lib / ver / fname
            if not dest.exists() or dest.stat().st_size == 0:
                _download(url, dest)
            meta[key] = {"url": url, "file": f"{lib}/{ver}/{fname}", "sha256": common.sha256_file(dest),
                         "bytes": dest.stat().st_size}
    return meta


def _docker(args: list[str]) -> str:
    p = subprocess.run(["docker", *args], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"docker {args[0]} failed: {p.stderr[-2000:]}")
    return p.stdout


def _builder_digest() -> dict:
    image_id = _docker(["image", "inspect", DOCKER_TAG, "--format", "{{.Id}}"]).strip()
    return {"image": DOCKER_TAG, "image_id": image_id,
            "dockerfile_sha256": common.sha256_file(BENCH / "docker" / CORPUS / "Dockerfile"),
            "builder_sha256": common.sha256_file(BENCH / "corpora" / "_c_build.py"),
            "recipes_sha256": common.sha256_file(BENCH / "corpora" / "_c_recipes.py")}


def build(limit: int | None = None, jobs: int = 4, libs: list[str] | None = None) -> None:
    """Build the stage-1 libraries (the first ``limit`` of them, or the named ``libs``). Items already in the
    manifest are kept; the run adds or refreshes only its own libraries."""
    libs = libs or ((R.STAGE1 + R.STAGE2)[:limit] if limit else R.STAGE1 + R.STAGE2)
    root = _root()
    m = common.load_manifest(CORPUS)
    meta = fetch_sources(libs, m)
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src" / "sources.json").write_text(json.dumps(meta, indent=1, sort_keys=True), encoding="utf-8")

    _docker(["build", "-t", DOCKER_TAG, str(BENCH / "docker" / CORPUS)])
    cmd = ["docker", "run", "--rm",
           "-v", f"{root.as_posix()}:/out",
           "-v", f"{(root / 'src').as_posix()}:/cache:ro",
           "-v", f"{(BENCH / 'corpora').as_posix()}:/src:ro",
           DOCKER_TAG, "python3", "/src/_c_build.py", "--out", "/out", "--cache", "/cache",
           "--libs", *libs, "--jobs", str(jobs), "--skip-existing"]
    p = subprocess.run(cmd, capture_output=True, text=True)
    print(p.stdout[-6000:])
    if p.returncode != 0:
        raise RuntimeError(f"builder failed: {p.stderr[-3000:]}")

    report = json.loads((root / "build_report.json").read_text(encoding="utf-8"))
    m["builder"] = _builder_digest()
    m["build_failed_items"] = report["failed"]
    ids = []
    for item in report["built"]:
        d = root / "items" / item
        prog, truth = d / "prog", d / "truth.json"
        if not prog.exists() or not truth.exists():
            continue
        ids.append(item)
        m["items"][item] = {
            "library": json.loads(truth.read_text(encoding="utf-8"))["library"],
            "files": {f"items/{item}/prog": common.sha256_file(prog),
                      f"items/{item}/truth.json": common.sha256_file(truth)},
        }
    m["items"] = dict(sorted(m["items"].items()))
    common.save_manifest(CORPUS, m)
    assigned = common.assign(CORPUS, list(m["items"]))
    counts = {s: sum(1 for v in assigned.values() if v == s) for s in ("tuning", "heldout")}
    print(f"C: {len(ids)} items built this run, {len(m['items'])} in manifest, split {counts}, "
          f"failed {len(report['failed'])}")


def items() -> list[tuple[str, Path, Path]]:
    """[(item_id, binary_path, truth_path)] for every built item."""
    m = common.load_manifest(CORPUS)
    out = []
    for item in sorted(m["items"]):
        d = _root() / "items" / item
        prog, truth = d / "prog", d / "truth.json"
        if prog.exists() and truth.exists():
            out.append((item, prog, truth))
    return out

