#!/usr/bin/env python3
"""Build the SDK component map pack (``firmbom-sdk-map/1``) from the SDK's own public release archives.

Families and their public sources (GitHub tags, no credentials, generic User-Agent):
  * ESP-IDF (espressif/esp-idf): the plain source tarball of each release (``archive/refs/tags/<tag>.tar.gz``)
    gives the components (``components/<name>/``) and their features. The release zip is read only for the
    vendored third-party libraries (its submodules are checked out there; the tarball has none).
  * Zephyr (zephyrproject-rtos/zephyr): the plain source tarball gives the kernel and subsystem components and the
    module manifest (``west.yml``, whose tag revisions give the modules' versions).

Per release, a component's features are the strings that survive into a linked image and are unique to that
component within the release: log tags (``TAG = "..."``, ``LOG_MODULE_REGISTER``), C string literals (format
strings and messages), exported function names, and the compiled source path of a component's file. A feature
that two components of the same release share is dropped (computed, never hand-listed).

Nothing is extracted to disk: each archive is read member by member, streamed to the cache, indexed, and deleted.
Each release writes one canonical JSON file (its index, its source URLs and SHA-256 digests); ``--pack`` merges
those into the pack. Re-running resumes: a release whose index file exists is not downloaded again.

Reproducibility: the pack depends only on the bytes of the archives. Keys, lists and JSON are sorted and canonical;
``pack_sha256`` is the SHA-256 of the canonical form of ``releases`` and ``sources``. The same archives give the
same pack hash.

Usage (from the repository root):
    python tools/build_sdk_maps.py --stage 1 --cache D:\\firmbom-work\\packs\\sdk\\cache \\
        --out D:\\firmbom-work\\packs\\sdk\\out --pack D:\\firmbom-work\\packs\\sdk\\out\\firmbom-sdk-map-stage1.json.xz
``--stage 1``: the newest point release of each minor series (ESP-IDF 4.4 and up; Zephyr 2.7 and up).
``--stage 2``: every point release of those series.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import lzma
import re
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
import warnings
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Iterable

FORMAT = "firmbom-sdk-map/1"
USER_AGENT = "firmbom-kb-builder"
MAX_JOBS = 4  # politeness: at most four parallel downloads
TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")

FAMILIES: dict[str, dict[str, Any]] = {
    "esp-idf": {"org": "espressif", "repo": "esp-idf", "min_series": (4, 4), "zip": True},
    "zephyr": {"org": "zephyrproject-rtos", "repo": "zephyr", "min_series": (2, 7), "zip": False},
}

FEATURE_MIN = 6  # shortest string kept as a literal feature
FEATURE_MAX = 120
LOG_TAG_RE = re.compile(r'\bTAG\s*=\s*"([A-Za-z0-9_.:\- ]{2,40})"')
LOG_DEFINE_RE = re.compile(r'#\s*define\s+(?:LOG_TAG|TAG)\s+"([A-Za-z0-9_.:\- ]{2,40})"')
ZEPHYR_LOG_RE = re.compile(r"\bLOG_MODULE_(?:REGISTER|DECLARE)\(\s*([A-Za-z_]\w*)")
STRING_RE = re.compile(r'"((?:[^"\\\n]|\\.){%d,%d})"' % (FEATURE_MIN, FEATURE_MAX))
FUNC_HEAD_RE = re.compile(r"^([A-Za-z_][\w \t\*]*?[ \t\*])?([A-Za-z_]\w{4,})\s*\(")
SOURCE_SUFFIXES = (".c", ".cpp", ".S")
VERSION_STRING_RE = re.compile(r'#\s*define\s+(\w+_VERSION\w*|\w+_VERSION_STRING)\s+"v?(\d+\.\d+(?:\.\d+)?)[^"]*"')
VERSION_PART_RE = re.compile(r"#\s*define\s+(\w+?)_VERSION_(MAJOR|MINOR|PATCH)\s+(\d+)")


class Stop(RuntimeError):
    """Raised when the source host keeps failing: the build stops and the release is retried on the next run."""


# --- tags and selection ----------------------------------------------------------------------------------------


def parse_tags(ls_remote_text: str) -> list[str]:
    """Release tags ('v<X>.<Y>.<Z>' only: release candidates and other names are not enumerated), oldest first."""
    names = set()
    for line in ls_remote_text.splitlines():
        parts = line.split()
        if len(parts) != 2 or not parts[1].startswith("refs/tags/"):
            continue
        name = parts[1][len("refs/tags/"):]
        if name.endswith("^{}"):
            continue
        if TAG_RE.match(name):
            names.add(name)
    return sorted(names, key=_key)


def _key(tag: str) -> tuple[int, int, int]:
    m = TAG_RE.match(tag)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def select_releases(tags: Iterable[str], min_series: tuple[int, int], stage: int) -> list[str]:
    """Stage 1: the newest point release of each minor series at or above ``min_series``. Stage 2: every point
    release of those series."""
    by_series: dict[tuple[int, int], list[str]] = {}
    for t in tags:
        major, minor, _ = _key(t)
        if (major, minor) >= min_series:
            by_series.setdefault((major, minor), []).append(t)
    out: list[str] = []
    for series in sorted(by_series):
        rels = sorted(by_series[series], key=_key)
        out.extend(rels if stage == 2 else rels[-1:])
    return out


def list_tags(family: str, cache: Path) -> list[str]:
    """Tags of the family's repository, through ``git ls-remote`` (no API quota). Cached as text under the cache."""
    spec = FAMILIES[family]
    url = f"https://github.com/{spec['org']}/{spec['repo']}"
    cache_file = cache / "tags" / f"{family}.ls-remote.txt"
    if not cache_file.is_file():
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        res = subprocess.run(["git", "ls-remote", "--tags", url], capture_output=True, text=True, timeout=600)
        if res.returncode != 0:
            raise RuntimeError(f"git ls-remote {url} failed: {res.stderr.strip()[:300]}")
        cache_file.write_text(res.stdout, encoding="utf-8")
    return parse_tags(cache_file.read_text(encoding="utf-8"))


# --- download ---------------------------------------------------------------------------------------------------


def source_url(family: str, tag: str, kind: str) -> str:
    spec = FAMILIES[family]
    base = f"https://github.com/{spec['org']}/{spec['repo']}"
    if kind == "tarball":
        return f"{base}/archive/refs/tags/{tag}.tar.gz"
    if kind == "zip":
        # the release zip, which the release page offers with submodules checked out
        return f"{base}/releases/download/{tag}/{spec['repo']}-{tag}.zip"
    raise ValueError(kind)


def fetch(url: str, dest: Path, timeout: int = 900) -> dict[str, Any]:
    """Stream ``url`` to ``dest`` (through a .part file); returns {url, sha256, bytes}. An existing file is reused
    and hashed again, so the manifest always carries the digest of the bytes that were indexed."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.is_file():
        tmp = dest.with_name(dest.name + ".part")
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp, open(tmp, "wb") as out:  # noqa: S310 - fixed hosts
            while True:
                block = resp.read(1 << 20)
                if not block:
                    break
                out.write(block)
        tmp.replace(dest)
    h = hashlib.sha256()
    with open(dest, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return {"url": url, "sha256": h.hexdigest(), "bytes": dest.stat().st_size}


# --- feature extraction -----------------------------------------------------------------------------------------


def component_of(family: str, rel: str) -> str | None:
    """The SDK component a source path (relative to the release root) belongs to, or None."""
    segs = rel.split("/")
    if family == "esp-idf":
        if len(segs) >= 3 and segs[0] == "components":
            return segs[1]
        return None
    if family == "zephyr":
        if segs[0] == "kernel":
            return "kernel"
        if segs[0] in ("subsys", "lib", "drivers", "arch", "soc") and len(segs) >= 3:
            return f"{segs[0]}/{segs[1]}"
        return None
    raise ValueError(family)


def _unescape(lit: str) -> str | None:
    try:
        with warnings.catch_warnings():  # C escapes the Python codec does not know (\e, \?) are not errors here
            warnings.simplefilter("ignore", DeprecationWarning)
            return lit.encode("latin-1").decode("unicode_escape")
    except (UnicodeError, ValueError):
        return None


def features_of(text: str, rel: str) -> set[tuple[str, str]]:
    """(kind, value) features of one source file. Values are exact NUL-terminated strings of a linked image."""
    out: set[tuple[str, str]] = set()
    for m in LOG_TAG_RE.finditer(text):
        out.add(("log-tag", m.group(1)))
    for m in LOG_DEFINE_RE.finditer(text):
        out.add(("log-tag", m.group(1)))
    for m in ZEPHYR_LOG_RE.finditer(text):
        out.add(("log-tag", m.group(1)))
    for m in STRING_RE.finditer(text):
        val = _unescape(m.group(1))
        if val and val.isascii() and any(ch.isalnum() for ch in val) and val.isprintable():
            out.add(("string", val))
    for line in text.splitlines():
        if not line or line[0] in " \t#/*{}" or line.startswith(("static", "typedef", "extern", "return")):
            continue
        if "(" not in line or line.rstrip().endswith(";"):
            continue
        m = FUNC_HEAD_RE.match(line)
        if m and m.group(2) not in ("if", "for", "while", "switch", "return", "sizeof"):
            out.add(("symbol", m.group(2)))
    out.add(("source-path", rel))
    return out


def _strip_top(name: str) -> str | None:
    """'<top>/a/b' -> 'a/b' (the archive's single top directory); None for the top itself."""
    parts = name.split("/", 1)
    return parts[1] if len(parts) == 2 and parts[1] else None


def index_tarball(path: Path, family: str) -> tuple[dict[str, set[tuple[str, str]]], dict[str, Any]]:
    """Per component, the features its own sources carry (before the uniqueness filter), plus the manifest facts
    (Zephyr's west.yml)."""
    per_comp: dict[str, set[tuple[str, str]]] = {}
    west = None
    with tarfile.open(path, mode="r:gz") as tf:
        for m in tf:
            if not m.isreg():
                continue
            rel = _strip_top(m.name)
            if rel is None:
                continue
            if family == "zephyr" and rel == "west.yml":
                west = tf.extractfile(m).read().decode("utf-8", "replace")
                continue
            if not rel.endswith(SOURCE_SUFFIXES):
                continue
            comp = component_of(family, rel)
            if comp is None:
                continue
            f = tf.extractfile(m)
            if f is None:
                continue
            text = f.read().decode("utf-8", "replace")
            per_comp.setdefault(comp, set()).update(features_of(text, rel))
    manifest: dict[str, Any] = {}
    if west is not None:
        manifest = {"west_yml_modules": parse_west(west)}
    return per_comp, manifest


def parse_west(text: str) -> dict[str, dict[str, str]]:
    """Module name -> {path, revision} from a west.yml manifest (tag revisions only are versions)."""
    out: dict[str, dict[str, str]] = {}
    cur: dict[str, str] | None = None
    for line in text.splitlines():
        m = re.match(r"^\s*-\s+name:\s*(\S+)", line)
        if m:
            cur = {"name": m.group(1).strip("'\"")}
            out[cur["name"]] = cur
            continue
        if cur is None:
            continue
        for key in ("revision", "path"):
            m = re.match(r"^\s+%s:\s*(\S+)" % key, line)
            if m:
                cur[key] = m.group(1).strip("'\"")
    return {k: {kk: vv for kk, vv in v.items() if kk != "name"} for k, v in out.items()}


def uniqueness(per_comp: dict[str, set[tuple[str, str]]]) -> dict[str, list[list[str]]]:
    """Keep the features that exactly one component of the release carries."""
    owners: dict[tuple[str, str], set[str]] = {}
    for comp, feats in per_comp.items():
        for f in feats:
            owners.setdefault(f, set()).add(comp)
    out: dict[str, list[list[str]]] = {}
    for comp in sorted(per_comp):
        keep = sorted(f for f in per_comp[comp] if owners[f] == {comp})
        if keep:
            out[comp] = [[k, v] for k, v in keep]
    return out


# --- vendored libraries (ESP-IDF release zip, submodules included) ------------------------------------------------


def vendored_from_zip(path: Path, release: str) -> dict[str, dict[str, str]]:
    """Version of each vendored third-party library: a version macro in its own headers whose name carries the
    library's name (MBEDTLS_VERSION_STRING in components/mbedtls/...). The release's own version is not a vendored
    version and is skipped."""
    # component -> version -> [hits, first source file, macro]
    found: dict[str, dict[str, list[Any]]] = {}

    def hit(comp: str, ver: str, rel: str, macro: str) -> None:
        slot = found.setdefault(comp, {}).setdefault(ver, [0, rel, macro])
        slot[0] += 1

    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            parts = info.filename.split("/", 1)
            if len(parts) != 2 or not info.filename.endswith(".h"):
                continue
            rel = parts[1]
            comp = component_of("esp-idf", rel)
            if comp is None:
                continue
            text = zf.read(info).decode("utf-8", "replace")
            prefix = comp.upper().replace("-", "").replace("_", "")
            for m in VERSION_STRING_RE.finditer(text):
                macro, ver = m.group(1), m.group(2)
                macro_prefix = macro.split("_VERSION", 1)[0].upper().replace("-", "").replace("_", "")
                if macro_prefix != prefix or ver == release:
                    continue
                hit(comp, ver, rel, macro)
            by_prefix: dict[str, dict[str, str]] = {}
            for m in VERSION_PART_RE.finditer(text):
                if m.group(1).upper().replace("-", "").replace("_", "") != prefix:
                    continue
                by_prefix.setdefault(m.group(1), {})[m.group(2)] = m.group(3)
            for pre, got in by_prefix.items():
                if {"MAJOR", "MINOR", "PATCH"} <= set(got):
                    ver = f"{got['MAJOR']}.{got['MINOR']}.{got['PATCH']}"
                    if ver != release:
                        hit(comp, ver, rel, f"{pre}_VERSION_*")
    out: dict[str, dict[str, str]] = {}
    for comp in sorted(found):
        # the version the library's headers name most often; ties go to the lower version string
        ver = sorted(found[comp], key=lambda v: (-found[comp][v][0], v))[0]
        _, rel, macro = found[comp][ver]
        out[comp] = {"version": ver, "source_file": rel, "macro": macro, "from": "release zip"}
    return out


# --- release index ----------------------------------------------------------------------------------------------


def index_release(family: str, tag: str, cache: Path, out: Path, keep: bool = True) -> dict[str, Any]:
    """Download, index and (unless ``keep``) delete the archives of one release; writes its index file."""
    version = tag[1:]
    dest = out / "releases" / f"{family}-{version}.json"
    if dest.is_file():
        return json.loads(dest.read_text(encoding="utf-8"))
    tarball = cache / "src" / f"{family}-{tag}.tar.gz"
    src = fetch(source_url(family, tag, "tarball"), tarball)
    try:
        per_comp, manifest = index_tarball(tarball, family)
        sources = [{"kind": "source-tarball", **src}]
        vendored: dict[str, Any] = {}
        if FAMILIES[family]["zip"]:
            zpath = cache / "zip" / f"{family}-{tag}.zip"
            zsrc = fetch(source_url(family, tag, "zip"), zpath)
            sources.append({"kind": "release-zip", **zsrc})
            vendored = vendored_from_zip(zpath, version)
            if not keep:
                zpath.unlink(missing_ok=True)
    finally:
        if not keep:
            tarball.unlink(missing_ok=True)
    comps = uniqueness(per_comp)
    doc = {"family": family, "release": version, "tag": tag, "sources": sources,
           "components": comps, "vendored": vendored, "manifest": manifest}
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    tmp.write_text(json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True), encoding="utf-8")
    tmp.replace(dest)
    print(f"{time.strftime('%H:%M:%S')} {family} {version}: components={len(comps)} "
          f"features={sum(len(v) for v in comps.values())} vendored={len(vendored)}", file=sys.stderr, flush=True)
    return doc


# --- pack -------------------------------------------------------------------------------------------------------


def canonical(doc: Any) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def build_pack(out: Path, dest: Path, exclude_terms: Path | None = None) -> dict[str, Any]:
    """Merge the per-release index files into one pack (.json.xz) and write its build manifest.

    ``exclude_terms``: a text file, one term per line. A feature whose value contains a term (case-insensitive) is
    left out of the pack, for words the publisher keeps out of what it ships. The manifest records how many
    features that dropped and the hash of the term list; the terms themselves are not recorded."""
    releases: dict[str, Any] = {}
    sources: list[dict[str, Any]] = []
    dropped_non_ascii = 0
    dropped_excluded = 0
    terms: list[str] = []
    terms_sha = None
    if exclude_terms is not None:
        raw = exclude_terms.read_bytes()
        terms_sha = hashlib.sha256(raw).hexdigest()
        terms = sorted({t.strip().lower() for t in raw.decode("utf-8").splitlines() if t.strip()})
    for p in sorted((out / "releases").glob("*.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        key = f"{doc['family']}/{doc['release']}"
        releases[key] = {k: doc[k] for k in ("family", "release", "tag", "components", "vendored", "manifest")}
        # a feature must be matchable as ASCII bytes of the image; non-ASCII values are dropped (uniqueness is
        # unchanged: it was computed over every value)
        comps: dict[str, list[list[str]]] = {}
        for comp, feats in releases[key]["components"].items():
            keep = [f for f in feats if f[1].isascii() and f[1]]
            dropped_non_ascii += len(feats) - len(keep)
            if terms:
                kept = [f for f in keep if not any(t in f[1].lower() for t in terms)]
                dropped_excluded += len(keep) - len(kept)
                keep = kept
            if keep:
                comps[comp] = keep
        releases[key]["components"] = comps
        releases[key]["sources"] = [{"kind": s["kind"], "url": s["url"], "sha256": s["sha256"], "bytes": s["bytes"]}
                                    for s in doc["sources"]]
        sources.extend({"url": s["url"], "sha256": s["sha256"], "bytes": s["bytes"]} for s in doc["sources"])
    releases = {k: releases[k] for k in sorted(releases)}
    sources = sorted(sources, key=lambda s: s["url"])
    pack_sha = hashlib.sha256(canonical({"releases": releases, "sources": sources})).hexdigest()
    pack = {"format": FORMAT, "releases": releases, "sources": sources, "pack_sha256": pack_sha}
    dest.parent.mkdir(parents=True, exist_ok=True)
    blob = lzma.compress(canonical(pack), format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME)
    dest.write_bytes(blob)
    manifest = {"pack": str(dest), "bytes_xz": len(blob), "pack_sha256": pack_sha, "releases": sorted(releases),
                "dropped_non_ascii_features": dropped_non_ascii,
                "dropped_excluded_features": dropped_excluded, "exclude_terms_sha256": terms_sha}
    dest.with_suffix("").with_suffix(".build.json").write_text(json.dumps(manifest, indent=1, sort_keys=True),
                                                               encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build the SDK component map pack (firmbom-sdk-map/1).")
    ap.add_argument("--stage", type=int, choices=(1, 2), default=1)
    ap.add_argument("--families", nargs="+", default=list(FAMILIES), choices=list(FAMILIES))
    ap.add_argument("--releases", nargs="+", metavar="FAMILY:X.Y.Z", help="only these releases")
    ap.add_argument("--cache", type=Path, required=True, help="downloads (deleted after indexing unless --keep)")
    ap.add_argument("--out", type=Path, required=True, help="per-release indexes and the pack")
    ap.add_argument("--pack", type=Path, help="write the merged pack here (.json.xz)")
    ap.add_argument("--keep", action="store_true", help="keep the downloaded archives")
    ap.add_argument("--jobs", type=int, default=MAX_JOBS)
    ap.add_argument("--pack-only", action="store_true", help="merge the existing release indexes, no download")
    ap.add_argument("--exclude-terms", type=Path, metavar="FILE",
                    help="leave out of the pack every feature whose value contains a term of this file (one per line)")
    args = ap.parse_args(argv)
    if args.pack_only:
        m = build_pack(args.out, args.pack or args.out / "firmbom-sdk-map.json.xz", args.exclude_terms)
        print(json.dumps(m, sort_keys=True))
        return 0
    todo: list[tuple[str, str]] = []
    for fam in args.families:
        tags = list_tags(fam, args.cache)
        for tag in select_releases(tags, FAMILIES[fam]["min_series"], args.stage):
            todo.append((fam, tag))
    if args.releases:
        want = set(args.releases)
        todo = [(f, t) for f, t in todo if f"{f}:{t[1:]}" in want]
    jobs = max(1, min(args.jobs, MAX_JOBS))
    failed: list[str] = []
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futs = {pool.submit(index_release, f, t, args.cache, args.out, args.keep): (f, t) for f, t in todo}
        for fut, (f, t) in futs.items():
            try:
                fut.result()
            except Exception as exc:  # noqa: BLE001 - recorded; the other releases go on
                failed.append(f"{f}:{t[1:]}: {type(exc).__name__}: {exc}")
    if args.pack:
        m = build_pack(args.out, args.pack, args.exclude_terms)
        print(json.dumps(m, sort_keys=True))
    if failed:
        print("failed:\n  " + "\n  ".join(failed), file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
