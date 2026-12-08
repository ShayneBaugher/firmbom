"""Corpus L: planted secrets and credentials, with look-alikes.

Each item is a root filesystem tar of 10 to 30 files, half of them carrying planted secrets (roles ``planted``)
and half look-alikes that must not produce findings (role ``lookalike``). The files are generated inside the
``firmbom-bench-l-gen`` image (``bench/docker/L``): real key material from openssl, ssh-keygen, dropbearkey,
puttygen, gpg and keytool; tokens and passwords built to their documented formats (GitHub tokens carry their CRC32
checksum). Nothing here is a credential for anything.

Truth: ``items/<id>/truth.json`` lists every file with its role, format id and expected findings. A finding is
``{"kind", "leak_b64"}``; ``leak_b64`` is the planted value's bytes for the leak check (None when there is no value).

Build: ``python -m bench build L``. The generator is run with Docker; keys are regenerated on each full build, so
the manifest records what was stored.
"""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import tarfile
from pathlib import Path

from ..common import REPO, assign, corpus_dir, data_root, load_manifest, save_manifest, sha256_file

CORPUS = "L"
GEN_IMAGE = "firmbom-bench-l-gen:1"
GEN_SEED = 20261208
ITEMS = 50


def _image_id() -> str:
    out = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", GEN_IMAGE],
                         capture_output=True, text=True, check=True)
    return out.stdout.strip()


def _generate(gen_dir: Path) -> None:
    gen_dir.mkdir(parents=True, exist_ok=True)
    gen_mount = REPO / "bench" / "docker" / "L"
    cmd = ["docker", "run", "--rm", "-v", f"{gen_dir}:/work", "-v", f"{gen_mount}:/gen:ro", GEN_IMAGE,
           "python3", "/gen/gen_secrets.py", "/work", str(ITEMS), str(GEN_SEED)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=7200)
    (gen_dir / "generator.log").write_text(p.stdout + "\n--stderr--\n" + p.stderr, encoding="utf-8")
    if p.returncode != 0:
        raise RuntimeError(f"generator failed: {p.stderr[-2000:]}")


def _pack(tree: Path, out_tar: Path) -> None:
    files = sorted(p for p in tree.rglob("*") if p.is_file())
    dirs = sorted({p.parent for p in files} - {tree})
    with tarfile.open(out_tar, "w", format=tarfile.GNU_FORMAT) as t:
        seen: set[str] = set()
        for d in dirs:
            rel = d.relative_to(tree).as_posix()
            parts = rel.split("/")
            for i in range(1, len(parts) + 1):
                sub = "/".join(parts[:i])
                if sub in seen:
                    continue
                seen.add(sub)
                ti = tarfile.TarInfo(sub)
                ti.type, ti.mode, ti.mtime, ti.uid, ti.gid = tarfile.DIRTYPE, 0o755, 0, 0, 0
                ti.uname = ti.gname = "root"
                t.addfile(ti)
        for f in files:
            rel = f.relative_to(tree).as_posix()
            data = f.read_bytes()
            ti = tarfile.TarInfo(rel)
            ti.size, ti.mode, ti.mtime, ti.uid, ti.gid = len(data), _mode(rel), 0, 0, 0
            ti.uname = ti.gname = "root"
            t.addfile(ti, io.BytesIO(data))


def _mode(rel: str) -> int:
    private = "/.ssh/" in "/" + rel or rel.endswith((".key", ".pem", ".der", ".p12", ".jks", ".jceks", ".ppk",
                                                       ".gpg", ".p12"))
    return 0o600 if private else 0o644


def build(limit: int | None = None) -> None:
    root = corpus_dir(CORPUS)
    gen_dir = data_root() / "tmp" / "L-gen"
    shutil.rmtree(gen_dir, ignore_errors=True)  # the generator skips items it finds, so always start clean
    _generate(gen_dir)
    items_root = root / "items"
    shutil.rmtree(items_root, ignore_errors=True)
    items_root.mkdir(parents=True)
    m = load_manifest(CORPUS)
    m["items"] = {}
    m["generator"] = {"image": GEN_IMAGE, "image_id": _image_id(), "seed": GEN_SEED,
                      "dockerfile": "bench/docker/L/Dockerfile", "script": "bench/docker/L/gen_secrets.py",
                      "note": "key material is regenerated on each full build"}
    built: list[str] = []
    src_dirs = sorted(p for p in gen_dir.iterdir() if p.is_dir() and (p / "truth.json").exists())
    for n, src in enumerate(src_dirs, 1):
        if limit and n > limit:
            break
        item = src.name
        dst = items_root / item
        dst.mkdir()
        _pack(src / "tree", dst / "rootfs.tar")
        truth = json.loads((src / "truth.json").read_text(encoding="utf-8"))
        truth["kind"] = "planted_secrets"
        (dst / "truth.json").write_text(json.dumps(truth, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        m["items"][item] = {"kind": "planted_secrets", "files": {
            f"items/{item}/rootfs.tar": sha256_file(dst / "rootfs.tar"),
            f"items/{item}/truth.json": sha256_file(dst / "truth.json")}}
        built.append(item)
    save_manifest(CORPUS, m)
    assign(CORPUS, built)
    shutil.rmtree(gen_dir, ignore_errors=True)


def items() -> list[tuple[str, Path, Path]]:
    root = corpus_dir(CORPUS) / "items"
    out = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()) if root.exists() else []:
        if (d / "rootfs.tar").exists() and (d / "truth.json").exists():
            out.append((d.name, d / "rootfs.tar", d / "truth.json"))
    return out

