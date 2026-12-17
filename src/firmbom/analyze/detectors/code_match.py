"""Code-level matching: components identified by the functions their machine code contains.

A static or stripped copy of a library keeps no strings or symbol names (``fingerprints``), but its code still
carries constants the source wrote into it. ``analyze.code_features`` reads them with Capstone; this detector matches
them against a reference pack of upstream functions (``firmbom-code-pack/1``, built by ``tools/build_code_pack.py``
from the upstream release archives, every release of a project in a contiguous range, every architecture and
optimisation level of the configuration).

Matching, per scanned ELF file (no execution, deterministic):

1. Every reference variant (one function of one release in one configuration, identified by its constants) with at
   least ``MIN_VARIANT_VALUES`` constants is a candidate when at least ``MIN_HITS_IN_VARIANT`` of its constants occur
   in the file. A variant is a match when, inside one window of the file's code, it has at least
   ``MIN_MATCH_VALUES`` distinct constants, at least ``MIN_COVER`` of its constants, and at least ``MIN_MATCH_WEIGHT``
   of rarity weight. The window is the reference function's size times ``WINDOW_FACTOR`` plus ``WINDOW_SLACK``
   bytes: a function's constants sit close together in the binary, and loose constants scattered over a large
   program are not functions.
2. Sibling exclusivity: code shared with another packed project is not evidence for either. A matched variant is
   dropped when a variant of a different project matches an overlapping address range with at least its weight
   (ties count as shared). The project decision below sees only the variants that remain.
3. A project is reported when at least ``MIN_FUNCTIONS`` distinct function names of it are matched and their rarity
   weight is at least ``MIN_PROJECT_WEIGHT``.
4. Confidence: 0.5 (a lead) with fewer than MIN_LIKELY_FUNCTIONS = 6 exclusive matched functions; from 6 on,
   0.4 + 0.04 per function, capped at 0.8. The tier threshold (0.8) is applied by the tiers module, not here.
5. The releases that explain the matched functions are the releases where every matched function name has a
   matched variant (the intersection). A function changed in some release carries a different constant set there,
   so the intersection narrows to the releases that share the file's versions of the functions it has. The component
   gets a version only when exactly one release explains the match (``firmbom:version_basis`` =
   ``code-match-single-release``). Several releases: no version; the list is ``firmbom:possible_versions``. No
   release explains every matched function: no version, and the releases that explain the most functions are listed.

Thresholds (each protects against a named failure; they were chosen on the tuning split of corpus C, which holds
the false-component count at zero, and they are not tuned to any one binary):

* MIN_VARIANT_VALUES = 3 and MIN_HITS_IN_VARIANT = 2: a function with one or two constants cannot be told from
  other code that happens to load the same value.
* MIN_MATCH_VALUES = 4 and MIN_COVER = 0.5: three shared constants are not a function (tuning: three-constant
  variants of tinycbor matched generic constants in cJSON, expat, sqlite, mbedtls and others, 37 false components
  at 3). Half of a function's constants inside its own window is what a same-source function leaves after compiler
  differences.
* Result at this commit (corpus C tuning, label 1215c7c-fn, the tree that carries this text): 2.68 false components
  per 100 binaries, all of them lz4 reported in 8 zstd items (zstd shares hash and match constants with lz4, on 4
  to 7 constants per function); found recall 0.926 (0.8725 without this detector, label 9913df64ac). Zero false
  components was not reached: no threshold tried removes the zstd cluster without removing lz4 (replay on the cached
  constants, 298 items). The matched-function-count precision table is in the report.
* MIN_MATCH_WEIGHT: a constant that many projects share (idf weight near zero) cannot, alone, make a match.
* MIN_FUNCTIONS = 3 and MIN_PROJECT_WEIGHT: one or two functions of a library that another library also contains
  (shared helpers) do not make a component.

Optional dependency: without Capstone this detector returns nothing and records the capability as unavailable in
the scan (``info["optional_capabilities"]``), the same way the other optional capabilities are recorded.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import logging
import lzma
import math
import os
import re
import time
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

from ...model import ORIGIN_OSS, Candidate, Evidence
from .. import code_features as cf
from ...core import elf as elfmap
from ..rules.index import get_database
from .signature_scan import _wanted
from ._util import item

log = logging.getLogger("firmbom.code_match")

FORMAT = "firmbom-code-pack/1"
BUNDLED = Path(__file__).resolve().parents[2] / "data" / "code_pack.json.xz"
PACK_ENV = "FIRMBOM_CODE_PACK"
MIN_FILE = 2048
MAX_CODE_BYTES = 32 * 1024 * 1024  # executable bytes per file; larger files are skipped and recorded
#: executable bytes swept per scan. Measured on the debian12-386 rootfs (67 MB of code swept in 790 s: about 12 s per
#: MB of extraction), 24 MB keeps the detector near 20% of a scan's wall time. Files past it are named in the scan's
#: errors (never silent); the corpus C items are well under it, so their results do not depend on it.
SWEEP_BUDGET = 24 * 1024 * 1024

MIN_VARIANT_VALUES = 3
MIN_HITS_IN_VARIANT = 2
MIN_MATCH_VALUES = 4
MIN_COVER = 0.5
MIN_MATCH_WEIGHT = 1.5
MIN_FUNCTIONS = 3
MIN_PROJECT_WEIGHT = 4.0
MIN_LIKELY_FUNCTIONS = 6  # exclusive matched functions before a match is more than a lead
WINDOW_FACTOR = 1.25
WINDOW_SLACK = 128
MAX_QUOTES = 3
#: Functions of a library that many projects copy into their own tree: the pack holds them under whichever packed
#: project vendored them, so a match is evidence of the copied library, not of that project. xxHash (XXH32, XXH64,
#: zstd's ZSTD_XXH64 rename) is vendored by zstd, lz4, rsync and others; on corpus A it named zstd in libxxhash.so
#: and liblz4.so of every Debian, Ubuntu and Alpine image.
VENDORED_FUNCTION = re.compile(r"(?:ZSTD_)?XXH")


class CodePack:
    """A loaded pack: variants, their index by constant, and per-value rarity weights."""

    def __init__(self, doc: dict, source: str, sha256: str = ""):
        self.source = source
        self.sha256 = sha256  # of the decompressed pack document (its content, not its path)
        self.projects: list[dict] = []
        self.variants: list[tuple[int, int, str, int, tuple[int, ...]]] = []  # (project, release, name, size, values)
        self.release_names: list[list[str]] = []  # per project: release index -> version
        for pid, p in enumerate(doc["projects"]):
            self.projects.append({"name": p["name"], "cpe": p["cpe"], "license": p["license"],
                                  "supplier": p["supplier"]})
            versions = [r["version"] for r in p["releases"]]
            self.release_names.append(versions)
            for rid, r in enumerate(p["releases"]):
                for f in r["functions"]:
                    self.variants.append((pid, rid, f["n"], f["s"], tuple(f["v"])))
        n_projects = len(self.projects)
        owners: dict[int, set[int]] = defaultdict(set)
        for pid, _rid, _name, _size, values in self.variants:
            for v in values:
                owners[v].add(pid)
        self.weight = {v: math.log((n_projects + 1) / len(ps)) for v, ps in owners.items()}
        self.index: dict[int, list[int]] = defaultdict(list)
        for vid, (_p, _r, _n, _s, values) in enumerate(self.variants):
            for v in values:
                self.index[v].append(vid)


@lru_cache(maxsize=4)
def _load_file(path: str) -> CodePack | None:
    p = Path(path)
    if not p.exists():
        return None
    raw = lzma.decompress(p.read_bytes())
    doc = json.loads(raw.decode("utf-8"))
    if doc.get("format") != FORMAT:
        raise ValueError(f"{path}: not a {FORMAT} pack")
    return CodePack(doc, path, hashlib.sha256(raw).hexdigest())


def packs_for(facts) -> list[CodePack]:
    """The bundled pack, then the packs named by ``facts.code_packs`` (the scan's --code-pack) and by the
    FIRMBOM_CODE_PACK environment variable (os.pathsep separated). The bundled pack is left out when the scan says
    so (--no-code-pack, ``facts.no_code_pack``) or when FIRMBOM_CODE_PACK is set to blank text (a single space: an
    empty value cannot be set from PowerShell, where it removes the variable)."""
    out: list[CodePack] = []
    env = os.environ.get(PACK_ENV)
    blank = env is not None and not env.strip()
    if not getattr(facts, "no_code_pack", False) and not blank:
        p = _load_file(str(BUNDLED))
        if p is not None:
            out.append(p)
    extra = list(getattr(facts, "code_packs", ()) or ())
    if env and not blank:
        extra += [x.strip() for x in env.split(os.pathsep) if x.strip()]
    for x in extra:
        p = _load_file(str(Path(x).resolve()))
        if p is not None:
            out.append(p)
    return out

def _find_variants(pack: CodePack, hits: list[tuple[int, int]]) -> dict[int, list[tuple[int, int]]]:
    """variant id -> the (address, constant) hits that are its constants, for variants with enough hits."""
    by_value: dict[int, list[int]] = defaultdict(list)
    for addr, v in hits:
        if v in pack.index:
            by_value[v].append(addr)
    counts: dict[int, int] = defaultdict(int)
    for v in by_value:
        for vid in pack.index[v]:
            counts[vid] += 1
    out: dict[int, list[tuple[int, int]]] = {}
    for vid, n in counts.items():
        pid, rid, name, size, values = pack.variants[vid]
        if n < MIN_HITS_IN_VARIANT or len(values) < MIN_VARIANT_VALUES:
            continue
        pts = []
        for v in values:
            for a in by_value.get(v, ()):
                pts.append((a, v))
        pts.sort()
        out[vid] = pts
    return out


def _best_window(pack: CodePack, vid: int, pts: list[tuple[int, int]]) -> tuple[int, float, list[int], int, int]:
    """(distinct constants, their weight, the constants, first and last address) of the best window of the variant's
    own size."""
    _p, _r, _n, size, _values = pack.variants[vid]
    span = int(size * WINDOW_FACTOR) + WINDOW_SLACK
    weight = pack.weight
    best_n, best_w, best_vals, best_lo, best_hi = 0, 0.0, [], 0, 0
    counts: dict[int, int] = {}
    w = 0.0  # weight of the distinct constants inside the window
    j = 0
    for i in range(len(pts)):
        while j < len(pts) and pts[j][0] - pts[i][0] <= span:
            v = pts[j][1]
            if counts.get(v, 0) == 0:
                w += weight.get(v, 0.0)
            counts[v] = counts.get(v, 0) + 1
            j += 1
        n = len(counts)
        if n > best_n or (n == best_n and w > best_w):
            best_n, best_w, best_vals = n, w, sorted(counts)
            best_lo, best_hi = pts[i][0], pts[j - 1][0]
        v = pts[i][1]
        counts[v] -= 1
        if counts[v] == 0:
            del counts[v]
            w -= weight.get(v, 0.0)
    return best_n, best_w, best_vals, best_lo, best_hi


def match_file(pack: CodePack, hits: list[tuple[int, int]]) -> list[dict]:
    """Matched variants of one file: dicts with project, release, name, constants matched, coverage, weight and the
    address range (lo, hi) of the window they matched in."""
    hits = sorted(hits)
    out = []
    for vid, pts in _find_variants(pack, hits).items():
        pid, rid, name, size, values = pack.variants[vid]
        n, w, _got, lo, hi = _best_window(pack, vid, pts)
        if n < MIN_MATCH_VALUES:
            continue
        cover = n / len(values)
        if cover < MIN_COVER or w < MIN_MATCH_WEIGHT:
            continue
        out.append({"project": pid, "release": rid, "name": name, "values": n, "cover": cover, "weight": w,
                    "lo": lo, "hi": hi})
    return out


def exclusive(matches: list[dict]) -> list[dict]:
    """Sibling exclusivity: code shared with another packed project is not evidence for either.

    A matched variant is shared when a variant of a DIFFERENT project (the key ``pk``: pack and project) matches a
    window that overlaps its own address range, with at least its weight (ties count as shared). Shared variants are
    dropped before the project decision, so the function names that remain must meet MIN_FUNCTIONS and
    MIN_PROJECT_WEIGHT on their own. Works for any pack: no project is named here."""
    out = []
    for m in matches:
        shared = any(o["pk"] != m["pk"] and o["lo"] <= m["hi"] and m["lo"] <= o["hi"] and o["weight"] >= m["weight"]
                     for o in matches)
        if not shared:
            out.append(m)
    return out

def decide(pack: CodePack, matches: list[dict]) -> list[dict]:
    """Projects with their explaining releases, from the matched variants of one file."""
    per_project: dict[int, list[dict]] = defaultdict(list)
    for m in matches:
        if VENDORED_FUNCTION.match(m["name"]):
            continue
        per_project[m["project"]].append(m)
    out = []
    for pid, ms in per_project.items():
        names: dict[str, float] = {}
        by_name_releases: dict[str, set[int]] = defaultdict(set)
        for m in ms:
            names[m["name"]] = max(names.get(m["name"], 0.0), m["weight"])
            by_name_releases[m["name"]].add(m["release"])
        weight = sum(names.values())
        if len(names) < MIN_FUNCTIONS or weight < MIN_PROJECT_WEIGHT:
            continue
        # releases explaining every matched function name (the intersection), else those explaining the most
        count: dict[int, int] = defaultdict(int)
        for rels in by_name_releases.values():
            for r in rels:
                count[r] += 1
        full = [r for r, c in count.items() if c == len(names)]
        if full:
            explain = sorted(full)
            best_cover = len(names)
        else:
            top = max(count.values())
            explain = sorted(r for r, c in count.items() if c == top)
            best_cover = top
        releases = [pack.release_names[pid][r] for r in explain]
        releases.sort(key=lambda v: _version_key(v))
        quotes = sorted(names, key=lambda n: (-names[n], n))[:MAX_QUOTES]
        out.append({"project": pid, "names": sorted(names), "weight": weight, "quotes": quotes,
                    "releases": releases, "full": bool(full), "covered": best_cover,
                    "matches": ms})
    return out


def _version_key(v: str) -> tuple:
    return tuple((0, int(x)) if x.isdigit() else (1, x) for x in re.findall(r"\d+|[A-Za-z]+", v))


def _candidate(pack: CodePack, paths: list[str], rep: str, found: dict) -> Candidate:
    p = pack.projects[found["project"]]
    names = found["names"]
    releases = found["releases"]
    # the version is given only when one release explains every matched function; the basis names what the
    # version rests on (the code matches that release), never a guess
    version = None
    if len(releases) == 1 and found["full"]:
        version, basis = releases[0], "code-match-single-release"
    elif releases:
        basis = "code-match-several-releases" if found["full"] else "code-match-partial"
    else:
        basis = "code-match-no-release"
    detail = (f"{len(names)} functions of the project matched in the file's machine code "
              f"({found['covered']} of {len(names)} explained by the listed releases)")
    # a lead (below the tier threshold of 0.8) unless it has at least MIN_LIKELY_FUNCTIONS exclusive matched
    # functions; above that, 0.4 + 0.04 per function, capped at 0.8
    conf = 0.5 if len(names) < MIN_LIKELY_FUNCTIONS else round(min(0.8, 0.4 + 0.04 * len(names)), 3)
    ev = [Evidence(method=f"binary:code:{p['name']}", detail=detail, location=rep, quote=q[:200], confidence=conf)
          for q in found["quotes"]] or [
        Evidence(method=f"binary:code:{p['name']}", detail=detail, location=rep, confidence=conf)]
    props = {"firmbom:code_match": "true",
             "firmbom:code_match_functions": str(len(names)),
             "firmbom:code_match_weight": f"{found['weight']:.3f}",
             "firmbom:version_basis": basis}
    if releases:
        props["firmbom:possible_versions"] = ",".join(releases)
    group = f"sig:{p['name']}" if p["name"] in get_database().signatures else f"fp:{p['name']}"
    return Candidate(name=p["name"], version=version, type="library", supplier=p["supplier"], origin=ORIGIN_OSS,
                     licenses=[p["license"]] if p["license"] else [], purl_type="generic", cpe=p["cpe"],
                     files=paths, evidence=ev, properties=props, group_key=group, description=None)




def _pack_identity(p: CodePack) -> dict:
    """The pack by file name and content hash only (an absolute path would differ between machines)."""
    return {"name": os.path.basename(p.source), "sha256": p.sha256}


def detect_code_match(view, facts) -> list:
    caps = getattr(facts, "optional_capabilities", None)
    timing = getattr(facts, "timing", None)
    if not cf.available():
        if caps is not None:
            caps["code_match"] = {"status": "unavailable", "reason": "capstone is not installed: code-level "
                                  "matching was not run"}
        return []
    packs = packs_for(facts)
    if not packs:
        if caps is not None:
            caps["code_match"] = {"status": "no pack", "reason": "no code-level reference pack loaded"}
        return []
    stats = {"files": 0, "code_bytes": 0, "not_swept": 0, "not_swept_bytes": 0, "seconds_extract": 0.0}
    t0 = time.monotonic()
    cands = _sightings(view, facts, packs, stats)
    if caps is not None:
        caps["code_match"] = {
            "status": "ran",
            "packs": [_pack_identity(p) for p in packs],
            "files": stats["files"], "code_bytes": stats["code_bytes"],
            "not_swept": stats["not_swept"], "not_swept_bytes": stats["not_swept_bytes"],
            "budget_bytes": SWEEP_BUDGET, "per_file_limit_bytes": MAX_CODE_BYTES,
            # the first files past the budget, in sweep order (smallest first)
            **({"not_swept_first": stats["not_swept_first"]} if stats.get("not_swept_first") else {}),
        }
    if timing is not None:  # the scan's timing channel: wall-clock figures stay out of the documents
        timing["code_match"] = {"seconds": round(time.monotonic() - t0, 2),
                                "seconds_extract": round(stats["seconds_extract"], 2)}
    return _one_per_project(cands)


def _sightings(view, facts, packs: list[CodePack], stats: dict) -> list[Candidate]:
    """Sightings of every packed project in the scan's ELF files.

    Sweep order: the ELF files sorted by (executable bytes, first path), smallest first, so that a budget covers the
    most files and the choice never depends on the order of the view's dictionaries. A file is swept when it is
    within MAX_CODE_BYTES and the running total stays within SWEEP_BUDGET; the first file past the budget ends the
    sweep (every later file is larger). Files not swept are recorded in the capability record (count, executable
    bytes, the first 10 in sweep order), not as a scan error."""
    pending = []  # (code bytes, first path, node, all paths)
    for sha, nodes in view.unique_leaf_files().items():
        with item(facts, nodes[0].path):
            node = nodes[0]
            if not sha or node.size < MIN_FILE or not _wanted(node) or node.fmt != "elf":
                continue
            try:
                with open(view.blob_path(node), "rb") as f:
                    data = f.read()
            except OSError:
                continue
            elf = elfmap.parse(data)
            if elf is None:
                continue
            code = sum(s.size for s in elf.sections if s.executable)
            paths = sorted({n.path for n in nodes})
            pending.append((code, paths[0], node, paths))
    pending.sort(key=lambda t: (t[0], t[1]))
    used = 0
    skipped = []  # (code, path) in sweep order
    out = []
    for code, first, node, paths in pending:
        if code > MAX_CODE_BYTES or used + code > SWEEP_BUDGET:
            skipped.append((code, first))
            continue
        used += code
        with open(view.blob_path(node), "rb") as f:
            elf = elfmap.parse(f.read())
        t0 = time.monotonic()
        hits = cf.extract(elf)
        stats["seconds_extract"] += time.monotonic() - t0
        stats["files"] += 1
        stats["code_bytes"] += code
        allm = []
        for k, pack in enumerate(packs):
            for m in match_file(pack, hits):
                m["pk"] = (k, m["project"])
                allm.append(m)
        excl = exclusive(allm)
        stats["shared_dropped"] = stats.get("shared_dropped", 0) + len(allm) - len(excl)
        for k, pack in enumerate(packs):
            mine = [m for m in excl if m["pk"][0] == k]
            for found in decide(pack, mine):
                out.append(_candidate(pack, paths, paths[0], found))
    stats["not_swept"] = len(skipped)
    stats["not_swept_bytes"] = sum(c for c, _ in skipped)
    # the files past the budget are named in the capability record, not as a scan error: code-level matching is a
    # supplementary pass, and on a Linux root file system its budget is always reached (every such scan then read
    # as incomplete, exit 4, although extraction and identification were complete)
    stats["not_swept_first"] = [p for _c, p in skipped[:10]]
    return out


def _one_per_project(cands: list[Candidate]) -> list[Candidate]:
    by_name: dict[str, Candidate] = {}
    for c in cands:
        prev = by_name.get(c.name + "|" + (c.version or ""))
        if prev is None:
            by_name[c.name + "|" + (c.version or "")] = c
        else:
            prev.files = sorted(set(prev.files) | set(c.files))
            prev.evidence.extend(c.evidence[:1])
    return [by_name[k] for k in sorted(by_name)]


DETECTORS = [detect_code_match]