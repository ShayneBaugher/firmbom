"""Build src/firmbom/data/cpe_map.json.xz: package/recipe name -> NVD CPE vendor:product.

Reviewed public mappings, merged per name (deterministic output, sorted keys):

  debian-security-tracker   salsa.debian.org security-tracker-team/security-tracker, data/CPE/list
                            "source-package;cpe:/a:vendor:product" lines (keyed by Debian source package).
                            Only application ("a") CPEs; OS ("o") and hardware ("h") entries are kept out,
                            the kernel is attributed by its own code.
  yocto-openembedded-core   openembedded/openembedded-core, CVE_PRODUCT in recipes (.bb), keyed by recipe name
                            (the file name before _<version>.bb). A CVE_PRODUCT token without a vendor
                            ("ed" alone, Yocto's default: the recipe name with any vendor) is not reviewed and
                            is not added. Yocto .inc files are skipped: they name no recipe.
  yocto-meta-openembedded   the same for openembedded/meta-openembedded.

Every source is pinned to a commit and its file's sha256 is checked before it is read. Per name, the sources
that agree on a vendor:product are listed; a name whose sources disagree (or whose one source gives two
products) is recorded under "conflicts" with all candidates and is not used by the lookup. Alpine and Gentoo
have no machine-readable curated CPE mapping at a pinned revision, so they are not used.

The hand-reviewed src/firmbom/data/cpe_products.json (with its null entries) overrides this map at lookup time.

Usage (network needed only when the cache is empty):
    python tools/build_cpe_map.py --cache D:\\firmbom-bench\\tmp\\v4\\cpe-map-src
    python tools/build_cpe_map.py --cache D:\\firmbom-bench\\tmp\\v4\\cpe-map-src --check
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import io
import json
import lzma
import re
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "src" / "firmbom" / "data" / "cpe_map.json.xz"

SOURCES = {
    "debian-security-tracker": {
        "git": "https://salsa.debian.org/security-tracker-team/security-tracker.git",
        "commit": "84f300783ee136394f699cd6a944546ce412da7d",
        "path": "data/CPE/list",
        "sha256": "2e9aec5e753325694eabd6455753b5a121283db55ffdb652574e0f8ac6d97aab",
    },
    "yocto-openembedded-core": {
        "url": "https://codeload.github.com/openembedded/openembedded-core/tar.gz/"
               "6964d42bb14e3a097d6071e4a6eae4ab7be88e75",
        "commit": "6964d42bb14e3a097d6071e4a6eae4ab7be88e75",
        "sha256": "8c40ee547868d2dd6666007794200b4aad37078e9e530b88e00bdecd6dc9dd54",
    },
    "yocto-meta-openembedded": {
        "url": "https://codeload.github.com/openembedded/meta-openembedded/tar.gz/"
               "5b384f451619c842d8028debc4e1fad432bfa746",
        "commit": "5b384f451619c842d8028debc4e1fad432bfa746",
        "sha256": "63f589669cb4705d03181973acf2afa283c5732cb3e1376bfe3cb574d6fc5fa0",
    },
}

_NAME = re.compile(r"^[a-z0-9][a-z0-9_.+-]*$")
_CVE_PRODUCT = re.compile(r'^CVE_PRODUCT(?::append|:prepend)?\s*(?:\?\?=|\?=|\+=|=\+|:=|=)\s*"([^"]*)"', re.M)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check(name: str, data: bytes) -> bytes:
    got = _sha256(data)
    want = SOURCES[name]["sha256"]
    if got != want:
        raise SystemExit(f"{name}: sha256 {got} does not match the pinned {want}")
    return data


def _fetch_tarball(name: str, cache: Path) -> bytes:
    path = cache / f"{name}.tar.gz"
    if path.exists():
        data = path.read_bytes()
        if _sha256(data) == SOURCES[name]["sha256"]:
            return data
    req = urllib.request.Request(SOURCES[name]["url"], headers={"User-Agent": "firmbom-cpe-map-builder"})
    with urllib.request.urlopen(req, timeout=300) as r:
        data = r.read()
    _check(name, data)
    cache.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return data


def _fetch_debian(cache: Path) -> bytes:
    """data/CPE/list at the pinned commit, read from a shallow git clone of the tracker (the web view sits
    behind a proof-of-work challenge that a script cannot pass)."""
    src = SOURCES["debian-security-tracker"]
    repo = cache / "security-tracker.git-cache"
    if not (repo / "HEAD").exists():
        repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q", "--bare", str(repo)], check=True)
    have = subprocess.run(["git", "-C", str(repo), "cat-file", "-e", src["commit"] + "^{commit}"],
                          capture_output=True).returncode == 0
    if not have:
        subprocess.run(["git", "-C", str(repo), "fetch", "-q", "--depth", "1", src["git"], src["commit"]],
                       check=True)
    blob = subprocess.run(["git", "-C", str(repo), "cat-file", "blob", f"{src['commit']}:{src['path']}"],
                          capture_output=True, check=True).stdout
    return _check("debian-security-tracker", blob)


def _recipe_name(filename: str) -> str:
    """"sudo_1.9.17p2.bb" -> "sudo"; "packagegroup-core.bb" -> itself (the same rule as compose._recipe_of)."""
    stem = filename[:-3]
    name, sep, ver = stem.rpartition("_")
    if sep and (ver[:1].isdigit() or ver[:1] == "$" or ver in ("git", "svn", "hg")):
        return name
    return stem


def _product(token: str) -> tuple[str, str] | None:
    """"vendor:product" -> (vendor, product) when both are plain lower-case CPE names, else None."""
    vendor, sep, product = token.lower().partition(":")
    if not sep or ":" in product or not _NAME.match(vendor) or not _NAME.match(product):
        return None
    return vendor, product


def parse_debian(text: str, stats: collections.Counter) -> list[tuple[str, str, str]]:
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = [f.strip() for f in line.split(";")]
        key = fields[0].lower()
        cpes = [f for f in fields[1:] if f.startswith("cpe:")]
        if not cpes:
            stats["debian-lines-without-cpe"] += 1
            continue
        for cpe in cpes:
            parts = cpe.split(":")  # "cpe:/a:vendor:product[:version...]"
            if len(parts) < 4 or parts[1] != "/a":
                stats["debian-non-application-cpe"] += 1
                continue
            p = _product(f"{parts[2]}:{parts[3]}")
            if p is None or not _NAME.match(key):
                stats["debian-unusable-cpe"] += 1
                continue
            rows.append((key, f"{p[0]}:{p[1]}", "debian-security-tracker"))
    return rows


def parse_yocto(tar_bytes: bytes, source: str, stats: collections.Counter) -> list[tuple[str, str, str]]:
    rows = []
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
        for m in tar.getmembers():
            if not m.isfile() or not m.name.endswith(".bb"):
                continue
            stats["yocto-recipes"] += 1
            text = tar.extractfile(m).read().decode("utf-8", "replace")
            key = _recipe_name(m.name.rsplit("/", 1)[-1]).lower()
            if not _NAME.match(key):
                stats["yocto-unusable-recipe-name"] += 1
                continue
            for value in _CVE_PRODUCT.findall(text):
                for tok in value.split():
                    if ":" not in tok:
                        stats["yocto-tokens-without-vendor"] += 1  # not reviewed: no vendor
                        continue
                    p = _product(tok)
                    if p is None:
                        stats["yocto-unusable-token"] += 1
                        continue
                    rows.append((key, f"{p[0]}:{p[1]}", source))
    return rows


def build(cache: Path) -> dict:
    stats: collections.Counter = collections.Counter()
    rows = parse_debian(_fetch_debian(cache).decode("utf-8"), stats)
    for name in ("yocto-openembedded-core", "yocto-meta-openembedded"):
        rows += parse_yocto(_fetch_tarball(name, cache), name, stats)

    cands: dict[str, dict[str, set[str]]] = collections.defaultdict(lambda: collections.defaultdict(set))
    for key, cpe, src in rows:
        cands[key][cpe].add(src)

    products, conflicts = {}, {}
    for key in sorted(cands):
        if len(cands[key]) == 1:
            (cpe, srcs), = cands[key].items()
            products[key] = {"cpe": cpe, "sources": sorted(srcs)}
        else:
            conflicts[key] = [{"cpe": c, "sources": sorted(cands[key][c])} for c in sorted(cands[key])]
    stats["rows"] = len(rows)
    stats["names"] = len(products)
    stats["conflicts"] = len(conflicts)

    return {
        "_comment": "Generated by tools/build_cpe_map.py from the pinned sources below; do not edit. "
                    "products: name -> CPE vendor:product (unambiguous names only); conflicts: names whose "
                    "sources disagree (not used by the lookup).",
        "sources": {k: {kk: vv for kk, vv in v.items() if kk != "url"} for k, v in sorted(SOURCES.items())},
        "products": products,
        "conflicts": conflicts,
        "stats": dict(sorted(stats.items())),
    }


def encode(doc: dict) -> bytes:
    text = json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=True) + "\n"
    return lzma.compress(text.encode("ascii"), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=9)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--cache", type=Path, required=True, help="download and git cache directory")
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument("--check", action="store_true", help="fail if --out differs from a fresh build")
    args = ap.parse_args(argv)
    data = encode(build(args.cache))
    if args.check:
        if not args.out.exists() or args.out.read_bytes() != data:
            print(f"{args.out} is not the output of the pinned sources", file=sys.stderr)
            return 1
        print("up to date")
        return 0
    args.out.write_bytes(data)
    print(f"wrote {args.out} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
