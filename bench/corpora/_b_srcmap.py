"""Corpus B: binary package -> source directory map, from the OpenWrt source trees of each release.

For each release the source trees are the GitHub tarballs of the release tag of openwrt/openwrt (the core tree:
package/, toolchain/, target/) and of the feed commits pinned in that tag's feeds.conf.default (packages, luci,
routing, telephony; git.openwrt.org paths map to the openwrt/<name> GitHub repositories; the pinned commit is
the tarball ref, so the content is exact). Each tarball's sha256 is recorded.

Within those trees every Makefile and *.mk under package/ and toolchain/ is read:
  define Package/NAME          binary package NAME (the status name) in the directory of the file
  define KernelPackage/NAME    kernel module binary package kmod-NAME in the directory of the file
  PKG_NAME:=...               the upstream project name of that Makefile's package directory
Kernel modules defined in package/kernel/linux/modules/*.mk therefore map to package/kernel/linux (in-tree).

A binary name defined more than once keeps its first definition in this order: core, packages, luci, routing,
telephony. The number of such collisions is recorded.

Output: <corpus root>/srcs/<release>/source-map.json (the tarballs are kept next to it).
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import tarfile
import urllib.request
from pathlib import Path
from typing import Any

UA = "firmbom-bench/1.0 (benchmark corpus builder)"
RAW = "https://raw.githubusercontent.com/openwrt/openwrt/{tag}/feeds.conf.default"
CODELOAD = "https://codeload.github.com/{owner}/{repo}/tar.gz/{ref}"
CORE = ("openwrt", "openwrt")
FEED_REPO = {"packages": "packages", "luci": "luci", "routing": "routing", "telephony": "telephony"}
FEED_ORDER = ["packages", "luci", "routing", "telephony"]
TAGS = {"19.07.10": "v19.07.10", "21.02.7": "v21.02.7", "22.03.7": "v22.03.7", "23.05.5": "v23.05.5",
        "24.10.8": "v24.10.8"}

DEF_PKG = re.compile(r"^define Package/([A-Za-z0-9_.+-]+)\s*$", re.M)
DEF_KMOD = re.compile(r"^define KernelPackage/([A-Za-z0-9_.+-]+)\s*$", re.M)
PKG_NAME = re.compile(r"^PKG_NAME\s*:?=\s*([A-Za-z0-9_.+-]+)\s*$", re.M)


def _get(url: str, timeout: int = 600) -> bytes:
    import time
    last: Exception | None = None
    for i in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=timeout) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001 - retried, then reported
            last = e
            time.sleep(5 * (i + 1))
    raise RuntimeError(f"GET {url} failed: {last}")


def _download(url: str, dest: Path) -> str:
    """Download once (cached); returns the sha256 of the file."""
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        tmp.write_bytes(_get(url))
        tmp.replace(dest)
    h = hashlib.sha256()
    with open(dest, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def feed_refs(tag: str) -> list[dict[str, str]]:
    """The feeds of a release tag that are used: name, owner, repo, ref (the pinned commit)."""
    text = _get(RAW.format(tag=tag)).decode("utf-8", "replace")
    out = []
    for line in text.splitlines():
        m = re.match(r"^src-git(?:-full)?\s+(\S+)\s+(\S+)\s*$", line.strip())
        if not m:
            continue
        name, url = m.group(1), m.group(2)
        if name not in FEED_REPO or "^" not in url:
            continue
        ref = url.split("^", 1)[1]
        out.append({"name": name, "owner": "openwrt", "repo": FEED_REPO[name], "ref": ref,
                    "git_url": url})
    return out


def index_tree(tar_path: Path, repo_name: str, packages: dict[str, dict[str, Any]], collisions: list[str]) -> int:
    """Index the Makefiles and .mk files of one source tarball into ``packages`` (first definition wins)."""
    n = 0
    with tarfile.open(tar_path, "r:gz") as t:
        for m in t:
            if not m.isreg():
                continue
            parts = m.name.split("/", 1)
            if len(parts) != 2:
                continue
            rel = parts[1]
            # core: package/ and toolchain/; feeds keep their categories (net/, utils/, libs/...) at the root
            in_scope = rel.startswith(("package/", "toolchain/")) if repo_name == "core" else True
            if not (in_scope and (rel.endswith(".mk") or posixpath.basename(rel) == "Makefile")):
                continue
            text = t.extractfile(m).read().decode("utf-8", "replace")
            n += 1
            d = posixpath.dirname(rel)
            pkg_name_m = PKG_NAME.search(text)
            upstream = pkg_name_m.group(1) if pkg_name_m else ""
            names = [("", x) for x in DEF_PKG.findall(text)] + [("kmod-", x) for x in DEF_KMOD.findall(text)]
            for prefix, nm in names:
                if "$" in nm:
                    continue
                binary = prefix + nm
                rec = {"repo": repo_name, "dir": d, "file": rel, "pkg_name": upstream}
                if binary in packages:
                    if packages[binary]["dir"] != d:
                        collisions.append(binary)
                    continue
                packages[binary] = rec
    return n


_PKG_SOURCE = re.compile(r"^\s*PKG_SOURCE(?:_URL|_PROTO)?\s*[:?+]?=", re.M)
_INCLUDE = re.compile(r"^\s*-?include\s+(\S+)", re.M)


def makefile_source_is_local(text: str) -> bool:
    """True when a package Makefile builds from source kept in the OpenWrt tree itself: it assigns no
    PKG_SOURCE, PKG_SOURCE_URL or PKG_SOURCE_PROTO, and every file it includes is one of the build system's own
    (``$(TOPDIR)/...``, ``$(INCLUDE_DIR)/...``), so no included file can name a download either. Such a package
    has no upstream release; its version is OpenWrt's own (a PKG_RELEASE number, or a PKG_VERSION chosen in
    the tree)."""
    if _PKG_SOURCE.search(text):
        return False
    for inc in _INCLUDE.findall(text):
        if not inc.startswith(("$(TOPDIR)/", "$(INCLUDE_DIR)/")):
            return False
    return True


_LOCAL_CACHE: dict[str, dict[str, bool]] = {}


def local_source_dirs(rel: str, root: Path) -> dict[str, bool]:
    """``"<repo>:<dir>" -> makefile_source_is_local`` for every package Makefile of a release's source trees
    (the tarballs that ``build_release`` downloaded; read only, cached per process). Empty when the trees are
    not on disk."""
    if rel in _LOCAL_CACHE:
        return _LOCAL_CACHE[rel]
    out: dict[str, bool] = {}
    mp = root / "srcs" / rel / "source-map.json"
    if mp.exists():
        doc = json.loads(mp.read_text(encoding="utf-8"))
        for tr in doc.get("trees", []):
            repo_tail = tr["repo"].split("/", 1)[-1]
            fname = (f"openwrt-{doc['tag']}.tar.gz" if tr["name"] == "core"
                     else f"{repo_tail}-{tr['ref']}.tar.gz")
            tar_path = root / "srcs" / rel / fname
            if not tar_path.exists():
                continue
            with tarfile.open(tar_path, "r:gz") as t:
                for m in t:
                    if not (m.isreg() and posixpath.basename(m.name) == "Makefile"):
                        continue
                    parts = m.name.split("/", 1)
                    if len(parts) != 2:
                        continue
                    text = t.extractfile(m).read().decode("utf-8", "replace")
                    out[f"{tr['name']}:{posixpath.dirname(parts[1])}"] = makefile_source_is_local(text)
    _LOCAL_CACHE[rel] = out
    return out


def build_release(rel: str, root: Path) -> dict[str, Any]:
    """Source map for one release (downloads the trees on first use, reuses them afterwards)."""
    tag = TAGS[rel]
    out_dir = root / "srcs" / rel
    out_dir.mkdir(parents=True, exist_ok=True)
    mp = out_dir / "source-map.json"
    if mp.exists():
        return json.loads(mp.read_text(encoding="utf-8"))

    trees: list[dict[str, Any]] = []
    core_url = CODELOAD.format(owner=CORE[0], repo=CORE[1], ref=f"refs/tags/{tag}")
    core_file = out_dir / f"openwrt-{tag}.tar.gz"
    trees.append({"name": "core", "repo": "openwrt/openwrt", "ref": f"refs/tags/{tag}", "url": core_url,
                  "sha256": _download(core_url, core_file), "file": core_file})
    for f in feed_refs(tag):
        url = CODELOAD.format(owner=f["owner"], repo=f["repo"], ref=f["ref"])
        fpath = out_dir / f"{f['repo']}-{f['ref']}.tar.gz"
        trees.append({"name": f["name"], "repo": f"{f['owner']}/{f['repo']}", "ref": f["ref"], "url": url,
                      "sha256": _download(url, fpath), "file": fpath})

    packages: dict[str, dict[str, Any]] = {}
    collisions: list[str] = []
    indexed = {}
    for tr in trees:  # core first, then feeds in declaration order
        indexed[tr["name"]] = index_tree(tr["file"], tr["name"], packages, collisions)

    doc = {
        "release": rel, "tag": tag, "packages": packages,
        "collisions": sorted(set(collisions)), "collision_count": len(collisions),
        "trees": [{k: v for k, v in tr.items() if k != "file"} | {"makefiles_indexed": indexed[tr["name"]]}
                  for tr in trees],
    }
    mp.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return doc
