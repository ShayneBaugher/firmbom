#!/usr/bin/env python3
"""Pin the program packages of open-source projects for YARA rule generation (tools/kb_yara_rules.py).

    python tools/kb_program_sources.py -o programs.json [--suite bookworm] [--limit 400] [--max-releases 6]

The fingerprint sources (tools/build_fingerprints.py) hold each project's library packages only, so programs
(dnsmasq, busybox, iproute2, openssh, tcpdump, ...) have no strings to make rules from. This lists, for the same
seed lists tools/gen_fp_projects.py ranks projects by (the signature database, the OpenWrt package index, the CPE
map), the Debian source packages that build programs, and pins up to ``--max-releases`` releases each (spread over
the source's history on snapshot.debian.org) with the amd64 program packages of each release, role ``bin``.

Program packages of a source: its binary packages in the suite outside the library, development, documentation,
debug, data and language-binding sections and names; at most ``MAX_PACKAGES``, the one named like the source first.
The output has the shape of the fingerprint sources (``{"projects": {name: [release, ...]}}``), so
``kb_yara_rules.py extract`` reads it as it is; a project's name is the signature's name when the signature database
has one, else the source's.
"""

from __future__ import annotations

import argparse
import json
import lzma
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "src"))

import build_fingerprints as bf  # noqa: E402
import gen_fp_projects as gp  # noqa: E402

MAX_PACKAGES = 3
_NOT_PROGRAM_SECTION = {"libs", "libdevel", "doc", "debug", "oldlibs", "fonts", "localization", "python", "perl",
                        "ruby", "java", "javascript", "php", "golang", "rust", "haskell", "ocaml", "lisp", "tex",
                        "metapackages", "introspection", "cli-mono", "zope", "gnu-r", "kernel", "translations"}
_NOT_PROGRAM_NAME = re.compile(r"^lib|-(dev|dbg|dbgsym|doc|docs|data|common|examples|tests?|l10n|i18n|locales?|"
                               r"dkms|source|src|el|udeb)$|^(python3?|ruby|lua|php|golang|node|r-cran|haskell|ghc|"
                               r"ocaml|perl|elpa)[\d.-]")


def program_packages(binaries: list[tuple[str, str]], src: str) -> list[str]:
    progs = [p for p, s in binaries if s not in _NOT_PROGRAM_SECTION and not _NOT_PROGRAM_NAME.search(p)]
    progs.sort(key=lambda p: (p != src, not p.startswith(src), len(p), p))
    return progs[:MAX_PACKAGES]


def pick(sources_text: str, packages_text: str, seed_names: dict[str, set[str]], sigs: dict[str, dict],
         limit: int | None) -> list[dict]:
    srcs = {d["Package"] for d in gp.stanzas(sources_text) if "Package" in d}
    bins: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for d in gp.stanzas(packages_text):  # architecture-dependent packages only: "all" ones hold no compiled code
        if d.get("Package") and d.get("Architecture") != "all":
            bins[(d.get("Source") or d["Package"]).split(" ", 1)[0]].append(
                (d["Package"], d.get("Section", "").rsplit("/", 1)[-1]))
    by_norm: dict[str, str] = {}
    for s in sorted(srcs):
        by_norm.setdefault(gp._norm(s), s)
    for s in sorted(srcs, key=bf.version_key, reverse=True):  # gnupg2 before gnupg1, lua5.4 before lua5.1
        by_norm.setdefault(gp._norm(re.sub(r"[\d.]+$", "", s)), s)
    src_of_bin = {p: s for s, ps in bins.items() for p, _sec in ps}  # hostapd -> wpa
    picked: dict[str, dict] = {}
    for name, lists in seed_names.items():
        src = name if name in srcs else (by_norm.get(gp._norm(name)) or src_of_bin.get(name))
        if not src:
            continue
        progs = program_packages(bins.get(src, []), src)
        if not progs:
            continue
        e = picked.setdefault(src, {"src": src, "seeds": set(), "names": set(), "packages": progs})
        e["seeds"] |= lists
        e["names"].add(name)
    out = []
    for src, e in picked.items():
        sig = next((sigs[n] for n in sorted(e["names"]) if n in sigs), None)
        out.append({"name": sig["name"] if sig else src, "src": src, "packages": e["packages"],
                    "seeds": sorted(e["seeds"])})
    out.sort(key=lambda p: (-len(p["seeds"]), "signatures" not in p["seeds"], p["name"]))
    seen, uniq = set(), []
    for p in out:
        if p["name"] not in seen:
            seen.add(p["name"])
            uniq.append(p)
    return uniq[:limit] if limit else uniq


def _get_json(path: str) -> dict:
    """bf._get_json, also retrying connections the server drops (http.client errors are not URLErrors)."""
    import http.client
    import time
    last: Exception | None = None
    for attempt in range(4):
        try:
            return bf._get_json(path)
        except (http.client.HTTPException, ConnectionError, OSError) as e:
            last = e
            time.sleep(5 + 10 * attempt)
    raise RuntimeError(f"{path}: {last}")


def resolve(proj: dict, max_releases: int) -> list[dict]:
    """Up to ``max_releases`` releases of the source (evenly over its history) with their amd64 program debs."""
    try:
        versions = _get_json(f"/mr/package/{proj['src']}/")["result"]
    except RuntimeError:
        return []
    upstream: dict[str, str] = {}
    for entry in versions:  # newest first
        upstream.setdefault(bf.upstream_of(entry["version"]), entry["version"])
    keys = sorted(upstream, key=bf.version_key)
    if len(keys) > max_releases:
        step = (len(keys) - 1) / (max_releases - 1)
        keys = sorted({keys[round(i * step)] for i in range(max_releases)}, key=bf.version_key)
    pats = [re.compile(re.sub(r"\d+", r"\\d+", re.escape(p)) + r"(t64)?") for p in proj["packages"]]
    releases = []
    for up in keys:
        dver = upstream[up]
        try:
            groups = _get_json(f"/mr/package/{proj['src']}/{dver}/allfiles")["result"]["binaries"]
        except RuntimeError:
            continue
        debs = []
        for g in groups:
            if not any(p.fullmatch(g.get("name", "")) for p in pats):
                continue
            for f in g.get("files", []):
                if f.get("architecture") != bf.ARCH:
                    continue
                try:
                    info = _get_json(f"/mr/file/{f['hash']}/info")["result"]
                except RuntimeError:
                    continue
                if info:
                    debs.append({"role": "bin", "name": info[0]["name"], "sha1": f["hash"],
                                 "size": info[0].get("size"), "url": f"{bf.SNAP}/file/{f['hash']}", "sha256": None})
                break
        if debs:
            releases.append({"upstream": up, "source": proj["src"], "source_version": dver,
                             "debs": sorted(debs, key=lambda d: d["name"])})
    return releases


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", "--output", type=Path, required=True)
    ap.add_argument("--suite", default="bookworm")
    ap.add_argument("--mirror", default=gp.MIRROR)
    ap.add_argument("--cache", type=Path, default=Path("D:/firmbom-work/fp/cache"))
    ap.add_argument("--limit", type=int)
    ap.add_argument("--max-releases", type=int, default=6)
    ap.add_argument("--list-only", action="store_true", help="write the picked projects without resolving")
    a = ap.parse_args(argv)
    sources = lzma.decompress(gp._fetch(f"{a.mirror}/dists/{a.suite}/main/source/Sources.xz", a.cache)).decode(
        "utf-8", "replace")
    packages = lzma.decompress(gp._fetch(f"{a.mirror}/dists/{a.suite}/main/binary-{bf.ARCH}/Packages.xz",
                                         a.cache)).decode("utf-8", "replace")
    sigs: dict[str, dict] = {}
    for s in [e for _p in sorted((gp.DATA / "signatures").glob("*.json")) for e in json.loads(_p.read_text(encoding="utf-8"))]:
        sigs.setdefault(s["name"], s)
        sigs.setdefault(s["id"], s)
    projects = pick(sources, packages, gp.seeds([]), sigs, a.limit)
    doc = json.loads(a.output.read_text(encoding="utf-8")) if a.output.exists() else {"projects": {}}
    doc["format"] = "firmbom-kb-programs/1"
    doc["picked"] = projects
    if not a.list_only:
        for i, p in enumerate(projects, 1):
            if p["name"] in doc["projects"]:
                continue  # resumable
            rels = resolve(p, a.max_releases)
            if rels:  # nothing found (or the lookups failed): left out, so a rerun tries again
                doc["projects"][p["name"]] = rels
            print(f"[{i}/{len(projects)}] {p['name']} ({p['src']}): {len(rels)} releases", flush=True)
            if i % 10 == 0:
                a.output.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    a.output.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{a.output}: {len(projects)} projects picked, {len(doc['projects'])} resolved")
    return 0


if __name__ == "__main__":
    sys.exit(main())
