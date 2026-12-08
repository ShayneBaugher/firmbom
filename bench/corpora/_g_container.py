"""Corpus G builder. Runs inside the Debian builder container (see bench/docker/G/Dockerfile).

For every seed it generates a deterministic input tree (seeded random, fixed mtimes), writes the truth for that
tree and packs the same tree into each requested format.

Output layout (under --out):
    items/<id>/image.<ext>
    items/<id>/truth.json

Truth lists regular files (path, size, SHA-256), symlinks (path, target) and directories, relative to the tree
root. Hard links are regular files at both names. The truth rule for each format is recorded in truth.json.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import random
import shutil
import subprocess
import tarfile
from pathlib import Path

FIXED_MTIME = 1700000000
FIXED_UUID = "6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f"
HASH_SEED = "8c2b1f7e-3d4a-4b5c-9d6e-1f2a3b4c5d6e"
ALL_KINDS = "regular files, symlinks and directories of the input tree; hard links are regular files at both names"


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_path(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], env: dict | None = None) -> None:
    e = dict(os.environ)
    e["SOURCE_DATE_EPOCH"] = str(FIXED_MTIME)
    if env:
        e.update(env)
    subprocess.run(cmd, check=True, env=e)


# ---- input trees -------------------------------------------------------------------------------------------------

DIR_NAMES = ["bin", "etc", "lib", "usr", "var", "opt", "srv", "data", "d with spaces", "ünï dir", "日本", "deep"]
ELF_PATTERNS = [
    ("/usr/bin/tar", "usr/bin/tar"),
    ("/usr/bin/gzip", "usr/bin/gzip"),
    ("/usr/bin/cat", "usr/bin/cat"),
    ("/bin/cat", "usr/bin/cat-alt"),
    ("/lib/*-linux-gnu/libc.so.6", "usr/lib/libc.so.6"),
    ("/lib/*-linux-gnu/libm.so.6", "usr/lib/libm.so.6"),
    ("/lib/*-linux-gnu/libz.so.1*", "usr/lib/libz.so.1"),
]


def _file_name(i: int) -> str:
    k = i % 4
    if k == 0:
        return f"file{i:03d}.bin"
    if k == 1:
        return f"name with spaces {i:03d}.txt"
    if k == 2:
        return f"ünïcödé-日本-{i:03d}.dat"
    return f"long_{'x' * 150}_{i:03d}.dat"


def _content(rnd: random.Random, kind: str, n: int) -> bytes:
    if n == 0:
        return b""
    if kind == "random":
        return rnd.randbytes(n)
    if kind == "text":
        return (b"firmbom corpus G compressible line\n" * (n // 36 + 1))[:n]
    # sparse: long zero runs with a few random 4 KiB islands
    buf = bytearray(n)
    for _ in range(max(1, n // (4096 * 20))):
        off = rnd.randrange(0, max(1, n - 4096))
        buf[off:off + 4096] = rnd.randbytes(min(4096, n - off))
    return bytes(buf)


def gen_tree(root: Path, seed: int) -> None:
    rnd = random.Random(seed)
    root.mkdir(parents=True)
    dirs = [""]
    for i in range(14):
        parent = rnd.choice(dirs)
        depth = 0 if not parent else parent.count("/") + 1
        if depth >= 4:
            continue
        name = rnd.choice(DIR_NAMES) + ("" if rnd.random() < 0.5 else str(i))
        d = f"{parent}/{name}" if parent else name
        if d not in dirs:
            dirs.append(d)
            (root / d).mkdir(parents=True, exist_ok=True)
    (root / "empty_dir").mkdir()
    (root / "hardlinks").mkdir()
    (root / "links").mkdir()

    files: list[Path] = []
    sizes = [0, 1, 2, 511, 4096, 4097, 65536, 131072, 300_000, 1_048_576]
    for i in range(72):
        d = rnd.choice(dirs)
        n = rnd.choice(sizes) if rnd.random() < 0.5 else rnd.randint(1, 300_000)
        kind = rnd.choice(["random", "text", "sparse"])
        p = root / (f"{d}/" if d else "") / _file_name(i)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(_content(rnd, kind, n))
        files.append(p)
    for name, kind in [("big_text.log", "text"), ("big_random.bin", "random"), ("big_sparse.img", "sparse")]:
        p = root / "data" / name
        p.parent.mkdir(exist_ok=True)
        p.write_bytes(_content(rnd, kind, 4 * 1024 * 1024))
        files.append(p)

    # ELF programs and libraries copied from this Debian container
    for pattern, dest in ELF_PATTERNS:
        hits = sorted(glob.glob(pattern))
        src = os.path.realpath(hits[0]) if hits else None
        if src and os.path.isfile(src):
            out = root / dest
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, out)
            out.chmod(0o755)
            files.append(out)

    # hard links to regular non-empty files
    regular = [f for f in files if f.stat().st_size > 0 and f.is_file()]
    for k, src in enumerate(rnd.sample(regular, 3)):
        os.link(src, root / "hardlinks" / f"alias_{k}_{src.name[:20]}")

    # symlinks: relative, absolute, directory, dangling
    for k, src in enumerate(rnd.sample(regular, 3)):
        link = root / "links" / f"rel_{k}"
        os.symlink(os.path.relpath(src, link.parent), link)
    os.symlink("/usr/bin/tar", root / "links" / "abs_tar")
    os.symlink("/nonexistent/abs target", root / "links" / "abs_dangling with space")
    os.symlink("../nowhere/none", root / "links" / "dangling_rel")
    if dirs[1:]:
        os.symlink(os.path.relpath(root / dirs[1], root / "links"), root / "links" / "dirlink")

    # fixed mtimes so that rebuilds are byte-identical
    for dp, dns, fns in os.walk(root):
        for n in dns + fns:
            os.utime(os.path.join(dp, n), (FIXED_MTIME, FIXED_MTIME), follow_symlinks=False)
    os.utime(root, (FIXED_MTIME, FIXED_MTIME))


def snapshot(root: Path) -> dict:
    files, links, dirs = [], [], []
    for dp, dns, fns in os.walk(root):
        for n in dns:
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, root)
            if os.path.islink(p):
                links.append({"path": rel, "target": os.readlink(p)})
            else:
                dirs.append(rel)
        for n in fns:
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, root)
            if os.path.islink(p):
                links.append({"path": rel, "target": os.readlink(p)})
            else:
                files.append({"path": rel, "size": os.path.getsize(p), "sha256": sha256_path(Path(p))})
    key = lambda x: x["path"]  # noqa: E731
    return {"files": sorted(files, key=key), "symlinks": sorted(links, key=key), "directories": sorted(dirs)}


def tree_bytes(root: Path) -> int:
    total = 0
    for dp, _, fns in os.walk(root):
        for n in fns:
            p = os.path.join(dp, n)
            if not os.path.islink(p):
                total += os.path.getsize(p)
    return total


# ---- packers ------------------------------------------------------------------------------------------------------

def pack_sqsh4_gzip(tree: Path, out: Path) -> None:
    run(["mksquashfs", str(tree), str(out), "-comp", "gzip", "-b", "131072", "-all-root", "-noappend",
         "-no-progress", "-quiet"])


def pack_ext4_4k(tree: Path, out: Path) -> None:
    size_k = tree_bytes(tree) // 1024 * 2 + 65536
    with open(out, "wb") as f:
        f.truncate(size_k * 1024)
    run(["mke2fs", "-q", "-F", "-t", "ext4", "-b", "4096", "-O", "extent,has_journal",
         "-U", FIXED_UUID, "-E", f"root_owner=0:0,hash_seed={HASH_SEED}", "-d", str(tree), str(out),
         f"{size_k}K"])


def pack_tar(tree: Path, out: Path, fmt: int) -> None:
    entries = []
    for dp, dns, fns in os.walk(tree):
        for n in dns + fns:
            entries.append(os.path.relpath(os.path.join(dp, n), tree))
    with tarfile.open(out, "w", format=fmt) as tf:
        for rel in sorted(entries):
            tf.add(os.path.join(tree, rel), arcname=rel, recursive=False)


FORMATS = {
    "sqsh4-gzip": ("sqsh", pack_sqsh4_gzip, "squashfs 4.x gzip, 128 KiB blocks, little endian"),
    "ext4-4k": ("ext4", pack_ext4_4k, "ext4, 4 KiB blocks, extents, journal, raw image"),
    "tar-gnu": ("tar", lambda t, o: pack_tar(t, o, tarfile.GNU_FORMAT), "tar, GNU format"),
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--seeds", nargs="+", type=int, required=True)
    ap.add_argument("--formats", nargs="+", required=True, choices=sorted(FORMATS))
    a = ap.parse_args()
    out_root = Path(a.out)
    work = Path("/work")
    work.mkdir(exist_ok=True)
    for seed in a.seeds:
        tree = work / f"tree-s{seed}"
        if tree.exists():
            shutil.rmtree(tree)
        gen_tree(tree, seed)
        truth_base = snapshot(tree)
        for fmt in a.formats:
            ext, packer, desc = FORMATS[fmt]
            item = f"{fmt}-s{seed}"
            d = out_root / "items" / item
            if d.exists():
                shutil.rmtree(d)
            d.mkdir(parents=True)
            image = d / f"image.{ext}"
            packer(tree, image)
            truth = {"item": item, "format": fmt, "format_description": desc, "seed": seed,
                     "rule": ALL_KINDS + "; lost+found created by mke2fs is not in truth",
                     "image_sha256": sha256_path(image), **truth_base}
            (d / "truth.json").write_text(json.dumps(truth, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
                                          encoding="utf-8")
            print(item, image.stat().st_size, len(truth_base["files"]), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
