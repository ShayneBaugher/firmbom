"""Corpus G: unpacking completeness. Filesystem and archive images built by reference tools from seeded input trees.

Build: ``python -m bench build G [--limit SEEDS]``. The Debian builder image (bench/docker/G/Dockerfile) runs
bench/corpora/_g_build.py, which generates each input tree and packs it with the packers of _g_packers.py. The
generator and packers are mounted from bench/corpora. Truth (the input tree: regular files with SHA-256, symlinks,
directories) is written by the builder next to each image as ``truth.json``. Nothing here comes from firmbom.

Formats that cannot be produced are listed in ``SKIPPED`` with a one-line reason; builders that fail at run time
are recorded in the manifest under ``skipped_formats`` from the builder's ``build_report.json``.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from bench import common
from bench.corpora._g_packers import REGISTRY

CORPUS = "G"
DOCKER_TAG = "firmbom-bench-g:2"
BENCH = Path(__file__).resolve().parent.parent  # bench/
FORMATS = sorted(REGISTRY)
SEEDS = [1, 2, 3]

# formats that cannot be built in this environment, with the reason
SKIPPED: dict[str, str] = {
    "sqsh3-gzip": "SquashFS 3.x tools (squashfs-tools 3.4) are not packaged in trixie; not fetched from upstream",
    "sqsh2-gzip": "SquashFS 2.x tools (squashfs-tools 2.2) are not packaged in trixie; not fetched from upstream",
    "sqsh4-be": "no big-endian SquashFS 4 writer in the Debian packages (squashfs-tools and -ng write little endian)",
    "cramfs-le": "mkcramfs is not packaged in trixie or bookworm; upstream cramfs-tools (GitHub) is unreachable from the builder",
    "cramfs-be": "mkcramfs is not packaged in trixie or bookworm; upstream cramfs-tools (GitHub) is unreachable from the builder",
    "yaffs2": "mkyaffs2 / yaffs2utils are not packaged in trixie (only unyaffs, a reader); no YAFFS2 writer available",
    "fat12": "FAT12 cannot hold the input tree (about 31 MiB) within the format's cluster limits; not built",
}


def _docker(args: list[str]) -> str:
    p = subprocess.run(["docker", *args], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"docker {args[0]} failed: {p.stderr[-2000:]}")
    return p.stdout


def _builder_digest() -> dict:
    image_id = _docker(["image", "inspect", DOCKER_TAG, "--format", "{{.Id}}"]).strip()
    base = _docker(["image", "inspect", "debian:trixie-slim", "--format", "{{index .RepoDigests 0}}"]).strip()
    dockerfile = BENCH / "docker" / CORPUS / "Dockerfile"
    return {"image": DOCKER_TAG, "image_id": image_id, "base": base,
            "dockerfile_sha256": common.sha256_file(dockerfile),
            "orchestrator_sha256": common.sha256_file(BENCH / "corpora" / "_g_build.py"),
            "packers_sha256": common.sha256_file(BENCH / "corpora" / "_g_packers.py"),
            "generator_sha256": common.sha256_file(BENCH / "corpora" / "_g_container.py")}


def build(limit: int | None = None) -> None:
    seeds = SEEDS[:limit] if limit else SEEDS
    root = common.corpus_dir(CORPUS)
    _docker(["build", "-t", DOCKER_TAG, str(BENCH / "docker" / CORPUS)])
    cmd = ["docker", "run", "--rm", "-v", f"{root.as_posix()}:/out", "-v", f"{(BENCH / 'corpora').as_posix()}:/src:ro",
           DOCKER_TAG, "python3", "/src/_g_build.py", "--out", "/out",
           "--seeds", *map(str, seeds), "--formats", *FORMATS]
    p = subprocess.run(cmd, capture_output=True, text=True)
    print(p.stdout[-4000:])
    if p.returncode != 0:
        raise RuntimeError(f"builder failed: {p.stderr[-3000:]}")

    report = json.loads((root / "build_report.json").read_text(encoding="utf-8"))
    m = common.load_manifest(CORPUS)
    m["builder"] = _builder_digest()
    m["skipped_formats"] = {**SKIPPED, **{k.rsplit("-s", 1)[0]: v for k, v in report["failed"].items()}}
    m["build_failed_items"] = report["failed"]
    ids = []
    for d in sorted((root / "items").glob("*")):
        truth = d / "truth.json"
        image = next(d.glob("image.*"), None)
        if not truth.exists() or image is None:
            continue
        ids.append(d.name)
        m["items"][d.name] = {
            "format": json.loads(truth.read_text(encoding="utf-8"))["format"],
            "files": {
                f"items/{d.name}/{image.name}": common.sha256_file(image),
                f"items/{d.name}/truth.json": common.sha256_file(truth),
            },
        }
    common.save_manifest(CORPUS, m)
    assigned = common.assign(CORPUS, ids)
    counts = {s: sum(1 for v in assigned.values() if v == s) for s in ("tuning", "heldout")}
    print(f"G: {len(ids)} items, split {counts}, failed {len(report['failed'])}")


def items() -> list[tuple[str, Path, Path]]:
    """[(item_id, image_path, truth_path)] for every built item."""
    out = []
    for d in sorted((common.corpus_dir(CORPUS) / "items").glob("*")):
        image = next(d.glob("image.*"), None)
        truth = d / "truth.json"
        if image is not None and truth.exists():
            out.append((d.name, image, truth))
    return out
