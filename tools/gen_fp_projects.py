"""Generate the fingerprint project list from Debian's source-to-binary mapping (Phase 3a of
docs/KNOWLEDGE_BASE_PLAN.md).

    python tools/gen_fp_projects.py -o D:\\firmbom-work\\fp\\projects.json [--suite bookworm] [--limit 250]

One Debian source package is one project. Its runtime library packages (section ``libs``) and development packages
(section ``libdevel``, ``-dev``) are read from the suite's Packages index, not written by hand, and turned into the
name patterns ``tools/build_fingerprints.py`` resolves against snapshot.debian.org (a trailing number becomes
``\\d+``, so ``libssl3`` also matches ``libssl1.1`` and ``libssl3t64`` of other releases).

Which sources: those named by a seed list, ranked by how many seed lists name them:
  - the signature database's projects (``src/firmbom/data/signatures/``)
  - the OpenWrt package index's source packages (``openwrt_index.json.xz``)
  - the CPE map's products (Debian security tracker and Yocto recipes, ``cpe_map.json.xz``)
  - optional ``--seed FILE`` lists (one name per line: a Buildroot ``package/`` listing, for example)
  - optional ``--rdeps-top N``: the N sources whose library packages most other Debian sources depend on

A source with no library package is left out (the fingerprint builder reads ``.so`` and ``.a`` members only;
programs are the signature database's work). Sources ``tools/build_fingerprints.py`` already defines by hand are
left out too: the hand-written table stays the override for the cases generation gets wrong.

Name, CPE, licence and supplier come from the signature entry of the same name when there is one, else the CPE map;
a project without a CPE is still listed, with an empty CPE.
"""

from __future__ import annotations

import argparse
import json
import lzma
import re
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "src" / "firmbom" / "data"
MIRROR = "https://deb.debian.org/debian"

# library packages that carry no code of the project's own (data, documentation, debug symbols, language bindings)
_NOT_CODE = re.compile(r".*-(dbg|dbgsym|doc|docs|common|data|bin|utils|tools|perl|java|jni|cil|ocaml|tcl|ruby|"
                       r"plugins?|modules?|locales?|l10n|i18n|examples|tests?)$|^(python|ruby|lua|php|golang|node|"
                       r"r-cran|haskell|ghc|ocaml|perl)[\d.-]")


def _fetch(url: str, cache: Path) -> bytes:
    dest = cache / re.sub(r"[^A-Za-z0-9._-]", "_", url.split("://", 1)[-1])
    if dest.exists():
        return dest.read_bytes()
    last: Exception | None = None
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=300) as r:
                blob = r.read()
            cache.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(blob)
            return blob
        except (urllib.error.URLError, TimeoutError) as e:
            last = e
            time.sleep(3 + 5 * attempt)
    raise RuntimeError(f"{url}: {last}")


def stanzas(text: str):
    """Paragraphs of a Debian control-format file as dicts (continuation lines joined)."""
    for block in text.split("\n\n"):
        d: dict[str, str] = {}
        key = None
        for line in block.splitlines():
            if line[:1] in (" ", "\t") and key:
                d[key] += "\n" + line.strip()
            elif ":" in line:
                key, v = line.split(":", 1)
                d[key] = v.strip()
        if d:
            yield d


def binaries_by_source(packages_text: str) -> dict[str, list[tuple[str, str]]]:
    """source package -> [(binary package, section)] of one Packages index."""
    out: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for d in stanzas(packages_text):
        pkg = d.get("Package")
        if not pkg:
            continue
        src = (d.get("Source") or pkg).split(" ", 1)[0]
        section = d.get("Section", "").rsplit("/", 1)[-1]
        out[src].append((pkg, section))
    return out


def name_pattern(names: list[str]) -> str | None:
    """One regex for a role's binary package names, release-independent: digits become ``\\d+``, an optional
    ``t64`` (Debian's 64-bit time_t transition) is allowed."""
    pats = sorted({re.sub(r"\d+", r"\\d+", re.escape(re.sub(r"t64$", "", n))) for n in names})
    if not pats:
        return None
    return "(" + "|".join(pats) + ")(t64)?" if len(pats) > 1 else pats[0] + "(t64)?"


def roles(binaries: list[tuple[str, str]]) -> tuple[list[str], list[str]]:
    so = sorted(p for p, s in binaries if s == "libs" and p.startswith("lib") and not p.endswith("-dev")
                and not _NOT_CODE.match(p))
    dev = sorted(p for p, s in binaries if s == "libdevel" and p.endswith("-dev") and not _NOT_CODE.match(p[:-4]))
    return so, dev


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def seeds(extra: list[Path]) -> dict[str, set[str]]:
    """name -> the seed lists naming it."""
    out: dict[str, set[str]] = defaultdict(set)
    for s in [e for _p in sorted((DATA / "signatures").glob("*.json")) for e in json.loads(_p.read_text(encoding="utf-8"))]:
        if s.get("origin", "oss") != "proprietary":
            out[s["name"]].add("signatures")
            out[s["id"]].add("signatures")
    ow = json.loads(lzma.decompress((DATA / "openwrt_index.json.xz").read_bytes()))
    for pack in ow["packs"].values():
        for row in pack.get("packages", []):
            if len(row) >= 3 and row[2]:
                out[row[2]].add("openwrt")
    cm = json.loads(lzma.decompress((DATA / "cpe_map.json.xz").read_bytes()))
    for name, e in cm["products"].items():
        for src in e.get("sources", []):
            out[name].add("yocto" if src.startswith("yocto") else "debian-cpe")
    for f in extra:
        for line in f.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                out[line].add(f.stem)
    return out


def most_depended(packages_text: str, top: int) -> dict[str, set[str]]:
    """The ``top`` source packages whose library packages most other source packages depend on (Depends and
    Pre-Depends of the suite's Packages index), as an extra seed list ``debian-rdeps``."""
    src_of: dict[str, str] = {}
    deps: list[tuple[str, str]] = []
    for d in stanzas(packages_text):
        pkg = d.get("Package")
        if not pkg:
            continue
        src = (d.get("Source") or pkg).split(" ", 1)[0]
        src_of[pkg] = src
        for field in ("Depends", "Pre-Depends"):
            for alt in (d.get(field) or "").split(","):
                for dep in alt.split("|"):
                    name = dep.strip().split(" ", 1)[0].split(":", 1)[0]
                    if name:
                        deps.append((src, name))
    users: dict[str, set[str]] = defaultdict(set)
    for src, dep in deps:
        dsrc = src_of.get(dep)
        if dsrc and dsrc != src and dep.startswith("lib"):
            users[dsrc].add(src)
    ranked = sorted(users, key=lambda s: (-len(users[s]), s))[:top]
    return {s: {"debian-rdeps"} for s in ranked}


def generate(sources_text: str, packages_text: str, seed_names: dict[str, set[str]], hand: set[str],
             sigs: dict[str, dict], cpes: dict[str, str], limit: int | None = None) -> list[dict]:
    srcs = {d["Package"]: d for d in stanzas(sources_text) if "Package" in d}
    bins = binaries_by_source(packages_text)
    by_norm: dict[str, str] = {}
    for s in srcs:
        by_norm.setdefault(_norm(s), s)
        by_norm.setdefault(_norm(re.sub(r"^lib", "", s)), s)
        by_norm.setdefault(_norm(re.sub(r"[\d.]+$", "", s)), s)  # libpng1.6, lua5.4, glib2.0
    picked: dict[str, dict] = {}
    for name, lists in seed_names.items():
        src = srcs.get(name) and name or by_norm.get(_norm(name)) or by_norm.get(_norm("lib" + name))
        if not src or src in hand:
            continue
        so, dev = roles(bins.get(src, []))
        if not so:
            continue
        e = picked.setdefault(src, {"src": src, "seeds": set(), "names": set(), "so": so, "dev": dev})
        e["seeds"] |= lists
        e["names"].add(name)
    out = []
    for src, e in picked.items():
        sig = next((sigs[n] for n in sorted(e["names"]) if n in sigs), None)
        name = sig["name"] if sig else (src if src in e["names"] else sorted(e["names"], key=len)[0])
        cpe = (sig or {}).get("cpe") or cpes.get(name) or cpes.get(src) or ""
        out.append({"name": name, "src": [src], "so": name_pattern(e["so"]), "dev": name_pattern(e["dev"]),
                    "cpe": cpe.split(":", 1) if ":" in cpe else None,
                    "license": (sig or {}).get("license") or "", "supplier": (sig or {}).get("supplier") or "",
                    "seeds": sorted(e["seeds"]), "generated": True})
    # most seed lists first, then the signature database's projects, then by name: a cut at --limit keeps the
    # projects firmware is most likely to carry
    out.sort(key=lambda p: (-len(p["seeds"]), "signatures" not in p["seeds"], p["name"]))
    seen: set[str] = set()
    uniq = []
    for p in out:
        if p["name"] in seen or p["name"] in hand:
            continue
        seen.add(p["name"])
        uniq.append(p)
    return uniq[:limit] if limit else uniq


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", "--output", type=Path, required=True)
    ap.add_argument("--suite", default="bookworm")
    ap.add_argument("--arch", default="amd64")
    ap.add_argument("--mirror", default=MIRROR)
    ap.add_argument("--cache", type=Path, default=Path("D:/firmbom-work/fp/cache"))
    ap.add_argument("--seed", type=Path, nargs="*", default=[])
    ap.add_argument("--limit", type=int)
    ap.add_argument("--rdeps-top", type=int, default=0,
                    help="also seed the N library sources most other Debian sources depend on")
    a = ap.parse_args(argv)
    sources = lzma.decompress(_fetch(f"{a.mirror}/dists/{a.suite}/main/source/Sources.xz", a.cache)).decode("utf-8", "replace")
    packages = lzma.decompress(_fetch(f"{a.mirror}/dists/{a.suite}/main/binary-{a.arch}/Packages.xz",
                                      a.cache)).decode("utf-8", "replace")
    sys.path.insert(0, str(ROOT / "tools"))
    import build_fingerprints as bf  # noqa: PLC0415
    hand = {s for p in bf.PROJECTS for s in p["src"]} | {p["name"] for p in bf.PROJECTS}
    sigs = {}
    for s in [e for _p in sorted((DATA / "signatures").glob("*.json")) for e in json.loads(_p.read_text(encoding="utf-8"))]:
        sigs.setdefault(s["name"], s)
        sigs.setdefault(s["id"], s)
    cm = json.loads(lzma.decompress((DATA / "cpe_map.json.xz").read_bytes()))
    cpes = {k: v["cpe"] for k, v in cm["products"].items()}
    seed_names = seeds(a.seed)
    if a.rdeps_top:
        for name, lists in most_depended(packages, a.rdeps_top).items():
            seed_names[name] = seed_names.get(name, set()) | lists
    projects = generate(sources, packages, seed_names, hand, sigs, cpes, a.limit)
    doc = {"format": "firmbom-fp-projects/1", "generator": "tools/gen_fp_projects.py", "suite": a.suite,
           "arch": a.arch, "projects": projects}
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    counts = defaultdict(int)
    for p in projects:
        for s in p["seeds"]:
            counts[s] += 1
    print(f"{a.output}: {len(projects)} projects; by seed list {dict(sorted(counts.items()))}; "
          f"{sum(1 for p in projects if p['cpe'])} with a CPE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
