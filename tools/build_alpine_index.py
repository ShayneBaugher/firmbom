#!/usr/bin/env python3
"""Build the Alpine distribution file-list pack (``firmbom-alpine-index/1``).

For every Alpine release branch, repository and architecture in scope, the pack maps the install path of every ELF
file in the branch's packages to the packages that install it, each with the SHA-256 of that file's content. A scan
(``firmbom.analyze.alpine_index``) assigns a file of an image whose ``/etc/alpine-release`` names the branch to the
listed package only when the image's file has the listed content: a stable branch keeps only the newest build of
each package, so a path alone does not say which build an older image holds.

Inputs are the public repositories on dl-cdn.alpinelinux.org: each ``APKINDEX.tar.gz`` and every ``.apk`` it lists
(apk-tools 2 packages: concatenated gzip members holding the signature, the control tar and the data tar). Each
package's ``.PKGINFO`` must name the package and version the index lists, or the package is skipped and counted.
Packages in another format (apk-tools 3 ``ADB``) are counted and skipped.

Reproducibility: the output depends only on the bytes of the inputs. Packages and paths are sorted, JSON is
canonical (sorted keys, no whitespace), and ``pack_sha256`` is the SHA-256 of that canonical form of ``packs`` and
``index_files``.

Usage, from the repository root:
    python tools/build_alpine_index.py --branches v3.20 v3.22 --arches x86_64 aarch64 --repos main \\
        --cache D:\\firmbom-work\\packs\\alpine\\cache --out D:\\firmbom-work\\packs\\alpine\\out\\alpine.json.xz

Politeness: at most four requests in flight, a generic User-Agent, growing pauses on failure, and a run of
``MAX_CONSECUTIVE_FAILURES`` failed fetches stops the build with nothing written (re-running resumes from the
cache). Package payloads are read and discarded; only each package's ELF list is cached (under ``elf/``).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import lzma
import re
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

FORMAT = "firmbom-alpine-index/1"
HOST = "https://dl-cdn.alpinelinux.org/alpine"
ELF_MAGIC = b"\x7fELF"
HASH_HEX = 32  # 128 bits of the file's SHA-256: enough to tell builds apart, half the pack size
MAX_JOBS = 4
MAX_CONSECUTIVE_FAILURES = 25
USER_AGENT = "firmbom-kb-builder"
BRANCH = re.compile(r"^v\d+\.\d+$")


class FetchStopped(RuntimeError):
    pass


class Fetcher:
    def __init__(self, timeout: int = 120, retries: int = 3):
        self.timeout, self.retries = timeout, retries
        self.failures = 0
        self.lock = threading.Lock()

    def get(self, url: str) -> bytes:
        last = ""
        for attempt in range(self.retries):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    data = r.read()
                with self.lock:
                    self.failures = 0
                return data
            except urllib.error.HTTPError as e:
                last = f"HTTP {e.code}"
                if e.code == 404:
                    break
            except Exception as e:  # noqa: BLE001
                last = f"{type(e).__name__}: {e}"
            time.sleep(2 * (attempt + 1))
        with self.lock:
            self.failures += 1
            if self.failures >= MAX_CONSECUTIVE_FAILURES:
                raise FetchStopped(f"{self.failures} consecutive failures, last {url}: {last}")
        raise OSError(f"{url}: {last}")


def parse_apkindex(data: bytes) -> tuple[list[dict[str, str]], bytes]:
    """The package records of an APKINDEX.tar.gz, and the raw APKINDEX text (hashed into the pack)."""
    raw = gzip.decompress(data)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:", ignore_zeros=True) as tf:
        for m in tf:
            if m.name == "APKINDEX":
                text = tf.extractfile(m).read()
                break
        else:
            raise ValueError("no APKINDEX member")
    recs, cur = [], {}
    for line in text.decode("utf-8", "replace").splitlines():
        if not line.strip():
            if cur.get("P"):
                recs.append(cur)
            cur = {}
        elif len(line) > 2 and line[1] == ":":
            cur.setdefault(line[0], line[2:])
    if cur.get("P"):
        recs.append(cur)
    return recs, text


def apk_elf_files(data: bytes) -> tuple[dict[str, str], list[tuple[str, str]]]:
    """(.PKGINFO fields, [(install path, sha256 hex)]) of an apk-tools 2 package's ELF files."""
    if not data.startswith(b"\x1f\x8b"):
        raise ValueError("not an apk-tools 2 package (no gzip stream)")
    raw = gzip.decompress(data)  # the members are concatenated: one tar stream after another
    info: dict[str, str] = {}
    out: list[tuple[str, str]] = []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:", ignore_zeros=True) as tf:
        for m in tf:
            if m.name == ".PKGINFO":
                for line in tf.extractfile(m).read().decode("utf-8", "replace").splitlines():
                    k, sep, v = line.partition(" = ")
                    if sep and k.strip() not in info:
                        info[k.strip()] = v.strip()
                continue
            if not m.isfile() or m.name.startswith(".") and "/" not in m.name:
                continue
            f = tf.extractfile(m)
            if f is None:
                continue
            body = f.read()
            if body[:4] == ELF_MAGIC:
                out.append(("/" + m.name.lstrip("./"), hashlib.sha256(body).hexdigest()[:HASH_HEX]))
    return info, sorted(out)


def canonical(doc: Any) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class Builder:
    def __init__(self, cache: Path, jobs: int = MAX_JOBS):
        self.cache = cache
        self.fetch = Fetcher()
        self.jobs = jobs
        self.packs: dict[str, Any] = {}
        self.index_files: list[dict[str, str]] = []
        self.stats: dict[str, int] = {"packages": 0, "skipped_format": 0, "skipped_mismatch": 0, "failed": 0}

    def _elf_list(self, branch: str, repo: str, arch: str, rec: dict[str, str]) -> list[tuple[str, str]] | None:
        name, ver = rec["P"], rec["V"]
        cached = self.cache / "elf" / branch / repo / arch / f"{name}-{ver}.json"
        if cached.exists():
            got = json.loads(cached.read_text(encoding="utf-8"))
            return None if got is None else [tuple(x) for x in got]
        try:
            data = self.fetch.get(f"{HOST}/{branch}/{repo}/{arch}/{name}-{ver}.apk")
        except FetchStopped:
            raise
        except OSError:
            self.stats["failed"] += 1
            return None  # not cached: a re-run asks again
        try:
            info, files = apk_elf_files(data)
        except (ValueError, OSError, EOFError, tarfile.TarError, gzip.BadGzipFile) as e:
            self.stats["skipped_format"] += 1
            print(f"  skip {name}-{ver}: {e}", file=sys.stderr)
            files, info = None, None
        if info is not None and (info.get("pkgname") != name or info.get("pkgver") != ver):
            self.stats["skipped_mismatch"] += 1
            print(f"  skip {name}-{ver}: .PKGINFO says {info.get('pkgname')}-{info.get('pkgver')}", file=sys.stderr)
            files = None
        cached.parent.mkdir(parents=True, exist_ok=True)
        cached.write_text(json.dumps(files), encoding="utf-8")
        return files

    def build(self, branch: str, repos: list[str], arch: str) -> None:
        key = f"{branch}|{arch}"
        packages: list[list[str]] = []
        files: dict[str, list[list]] = {}
        for repo in repos:
            url = f"{HOST}/{branch}/{repo}/{arch}/APKINDEX.tar.gz"
            try:
                data = self.fetch.get(url)
            except OSError as e:
                print(f"{key} {repo}: no index ({e})", file=sys.stderr)
                continue
            recs, text = parse_apkindex(data)
            self.index_files.append({"url": f"{branch}/{repo}/{arch}/APKINDEX", "sha256": hashlib.sha256(text).hexdigest()})
            recs = sorted(recs, key=lambda r: (r["P"], r.get("V", "")))
            print(f"{key} {repo}: {len(recs)} packages", file=sys.stderr, flush=True)
            done = [0]

            def one(rec):
                got = self._elf_list(branch, repo, arch, rec)
                done[0] += 1
                if done[0] % 500 == 0:
                    print(f"  {key} {repo}: {done[0]}/{len(recs)}", file=sys.stderr, flush=True)
                return rec, got

            with ThreadPoolExecutor(self.jobs) as ex:
                for rec, got in ex.map(one, recs):
                    self.stats["packages"] += 1
                    if not got:
                        continue
                    idx = len(packages)
                    packages.append([rec["P"], rec["V"], rec.get("o") or rec["P"], repo])
                    for path, digest in got:
                        files.setdefault(path, []).append([idx, digest])
        self.packs[key] = {"packages": packages, "files": {p: files[p] for p in sorted(files)}}

    def document(self) -> dict[str, Any]:
        index_files = sorted(self.index_files, key=lambda x: x["url"])
        sha = hashlib.sha256(canonical({"packs": self.packs, "index_files": index_files})).hexdigest()
        return {"format": FORMAT, "packs": self.packs, "index_files": index_files, "pack_sha256": sha}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--branches", nargs="+", required=True, help="release branches (v3.22)")
    ap.add_argument("--arches", nargs="+", default=["x86_64"])
    ap.add_argument("--repos", nargs="+", default=["main"])
    ap.add_argument("--cache", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--jobs", type=int, default=MAX_JOBS)
    a = ap.parse_args(argv)
    for b in a.branches:
        if not BRANCH.match(b):
            ap.error(f"not a release branch: {b}")
    bld = Builder(a.cache, min(a.jobs, MAX_JOBS))
    try:
        for b in a.branches:
            for arch in a.arches:
                bld.build(b, a.repos, arch)
    except FetchStopped as e:
        print(f"stopped: {e}; nothing written (re-run resumes from the cache)", file=sys.stderr)
        return 2
    doc = bld.document()
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with lzma.open(a.out, "wb", preset=9) as f:
        f.write(canonical(doc))
    print(json.dumps({"out": str(a.out), "pack_sha256": doc["pack_sha256"], **bld.stats,
                      "keys": {k: {"packages": len(v["packages"]), "files": len(v["files"])}
                               for k, v in doc["packs"].items()}}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
