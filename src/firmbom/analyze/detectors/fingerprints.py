"""Feature fingerprints: components identified by the string literals and symbol names a binary shares with a pack
of open-source releases (``data/fingerprints.json.xz``, built by ``tools/build_fingerprints.py`` from Debian packages).

A static or renamed copy keeps its strings and its exported or defined symbol names, so it is matched without
disassembly. Features are hashed (``feature_hash``) so the pack and the scanner agree byte for byte; a feature
weighs ``idf = ln((N + 1) / df)`` where ``df`` is the number of pack projects that carry it. Projects with generic
features are not in the pack (a feature in more than MAX_PROJECTS_PER_FEATURE projects is dropped at build time).

Per project the core features (present in nearly all its releases) give the score:

    score = idf weight of the binary's core features / idf weight of the project's core features

A project is reported only when the score reaches MIN_SCORE, the matched idf weight reaches MIN_WEIGHT, and the score
beats the runner-up project's by MIN_MARGIN. The releases whose feature set explains the binary's features (a release
is out when the binary has a feature it lacks, weighted penalty) are listed in ``firmbom:possible_versions``; the
component carries no version from the features alone (see ``_candidate``: the pack's release set is one
distribution's, and backports make a release look newer), only from a whole-string version literal that is a
release of the identified project (``_version_from_literals``).
"""

from __future__ import annotations

import hashlib
import json
import logging
import lzma
import math
import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from ...cpe_rewrites import rewrite as rewrite_cpe
from ...model import ORIGIN_OSS, Candidate, Evidence
from ..signatures import get_database
from .signature_scan import _wanted

log = logging.getLogger("firmbom.fingerprints")

PACK_FILE = Path(__file__).resolve().parents[2] / "data" / "fingerprints.json.xz"

MIN_STRING = 6
MAX_STRING = 200
# A static copy links only the object files its program uses, so the evidence is compared with the whole release
# (coverage), not with the core: a project is reported when the binary's matched weight is at least MIN_SCORE of
# its best release's weight and at least MIN_MARGIN above the runner-up's coverage.
MIN_SCORE = 0.05
MIN_WEIGHT = 8.0
MIN_MARGIN = 0.02
MIN_FEATURES = 18  # 20 before the pack grew: a small static copy's matched count falls as more projects share its strings
PENALTY_TOLERANCE = 0.5
MIN_FILE = 2048
# Plain word phrases ("Not Found", "Transfer-Encoding", "keep-alive") are protocol and interface vocabulary that
# many programs share; a pack of a few dozen projects sees each in one or two of them and so over-weighs it (an
# HTTP client's reason phrases matched an HTTP server library). A project is a candidate only when at least
# MIN_DISTINCT_WEIGHT of its matched weight comes from other features: symbol names, format strings, messages
# with punctuation or digits.
MIN_DISTINCT_WEIGHT = 8.0
# Sibling families (W2): a feature the pack carries for one project only is the project's own evidence; a feature
# shared by two or more pack projects (the SSH protocol strings of OpenSSH and libssh2, a TLS library's strings in a
# client that bundles it) names a family, not a member. A claim needs MIN_UNIQUE_FEATURES features of its own, else
# it is a lead (tiers.py: binary:fingerprint-shared). Among candidates a project with its own features is preferred
# to one whose whole match is shared, so a family's shared strings cannot hide the member that owns them.
MIN_UNIQUE_FEATURES = 3
# A project reached by less than WEAK_COVERAGE of its largest release is reported only on at least
# WEAK_UNIQUE_FEATURES features of its own: closed-source vendor firmware (bench/closed-source) held libmicrohttpd at
# coverage 0.06 on 3-4 features in four unrelated programs (reason phrases and "Authorization").
WEAK_COVERAGE = 0.10
WEAK_UNIQUE_FEATURES = 10
_PLAIN_PHRASE = re.compile(r"[A-Za-z]+(?:[ \-][A-Za-z]+)*")
MAX_QUOTES = 3

_BUILD_PATH = re.compile(r"(?:^|[\s'\"(=:,\[])(?:/home/|/tmp/|/var/tmp/|/build/|/usr/src/|/root/|/opt/build/)|[A-Za-z]:\\")
_DISTRO = re.compile(r"\b(?:debian|ubuntu|fedora|alpine|gentoo|openwrt)\b", re.I)
_COMPILER = re.compile(r"GCC: \(|clang version|GNU C\d*|GNU AS|-fstack-protector|__DATE__|__TIME__")
_CLOCK = re.compile(r"\b\d{1,2}:\d{2}:\d{2}\b")
_NON_TEXT = re.compile(r"[\x00-\x08\x0e-\x1f\x7f]")


def normalize_string(text: str) -> str | None:
    """A string literal as a fingerprint feature, or None when it is build-specific (build host paths, compiler
    banners, distribution names, clock times) or too short to identify anything. The build script and the scanner
    both use it."""
    t = text.strip()
    if len(t) < MIN_STRING:
        return None
    t = t[:MAX_STRING]
    if sum(c.isalpha() for c in t) < 4 or _NON_TEXT.search(t):
        return None
    if _BUILD_PATH.search(t) or _DISTRO.search(t) or _COMPILER.search(t) or _CLOCK.search(t):
        return None
    return t


def feature_hash(kind: str, text: str) -> int:
    """64-bit feature key: kind "s" for a string literal, "y" for a symbol name."""
    digest = hashlib.blake2b(f"{kind}\0{text}".encode("utf-8", "surrogateescape"), digest_size=8).digest()
    return int.from_bytes(digest, "big")


@dataclass
class _Release:
    version: str
    dist: frozenset  # the release's features that are not core
    miss: frozenset  # core features the release does not carry


@dataclass
class _Project:
    name: str
    cpe: str
    license: str
    supplier: str
    core: frozenset
    core_weight: float
    max_weight: float  # idf weight of the project's largest release
    raw_releases: list  # the pack's release records; the sets are built on first use (matched projects only)
    _rels: list | None = field(default=None, repr=False)

    @property
    def releases(self) -> list[_Release]:
        if self._rels is None:
            self._rels = [_Release(r["version"], frozenset(r["dist"]), frozenset(r["miss"]))
                          for r in self.raw_releases]
        return self._rels


class Pack:
    def __init__(self, projects: list[_Project], index: dict[int, tuple[float, tuple[int, ...]]]):
        self.projects = projects
        self.index = index


@lru_cache(maxsize=1)
def _pack() -> Pack | None:
    return load_pack(PACK_FILE) if PACK_FILE.exists() else None


def load_pack(path: Path) -> Pack:
    """The pack file (xz-compressed JSON, format of tools/build_fingerprints.py) as matcher tables."""
    doc = json.loads(lzma.decompress(path.read_bytes()).decode("utf-8"))
    raw = doc["projects"]
    n = len(raw)
    owners: dict[int, list[int]] = defaultdict(list)  # feature -> the projects carrying it (document frequency)
    for pid, p in enumerate(raw):
        u = set(p["core"])
        for r in p["releases"]:
            u.update(r["dist"])
        for f in u:
            owners[f].append(pid)
    idf = {f: math.log((n + 1) / len(pids)) for f, pids in owners.items()}
    projects: list[_Project] = []
    weight = idf.__getitem__
    for pid, p in enumerate(raw):
        core = frozenset(p["core"])
        # the pack's lists are sorted (the build sorts them): summing in list order is the sorted sum, without sorting
        core_w = sum(map(weight, p["core"]))
        max_w = max((core_w - sum(map(weight, r["miss"])) + sum(map(weight, r["dist"])) for r in p["releases"]),
                    default=0.0)
        projects.append(_Project(p["name"], rewrite_cpe(p["cpe"]), p["license"], p["supplier"], core, core_w, max_w,
                                 p["releases"]))
    index = {f: (idf[f], tuple(pids)) for f, pids in owners.items()}  # tuple of owners: the same as before
    return Pack(projects, index)


def _version_key(v: str) -> tuple:
    return tuple((0, int(x)) if x.isdigit() else (1, x) for x in re.findall(r"\d+|[A-Za-z]+", v))


def _minor(v: str) -> str:
    parts = re.findall(r"\d+|[A-Za-z]+", v)
    return ".".join(parts[:2]) if len(parts) >= 2 else v


def _features(view, facts, node, index: dict | None = None) -> dict[int, str]:
    """feature key -> text for one blob: normalised string literals and the defined symbols of an ELF.

    With ``index`` (the pack's feature keys) only features the pack knows are kept, and the normaliser's filters
    are skipped: the pack was built with the same normaliser, so a string they reject has no key in the pack and
    a string whose key is in the pack passed them. Hashing first is several times cheaper than the regex filters."""
    feats: dict[int, str] = {}
    for _off, text in facts.strings(node):
        if index is None:
            n = normalize_string(text)
            if n is not None:
                feats.setdefault(feature_hash("s", n), n)
            continue
        t = text.strip()
        if len(t) < MIN_STRING:
            continue
        t = t[:MAX_STRING]
        h = feature_hash("s", t)
        if h in index:
            feats.setdefault(h, t)
    if node.fmt == "elf":
        ef = facts.elf(node) or {}
        for name in ef.get("defined_symbols") or []:
            h = feature_hash("y", name)
            if index is None or h in index:
                feats.setdefault(h, name)
    return feats


def _identify(pack: Pack, feats: dict[int, str]) -> tuple[_Project, float, float, float, list[_Release], list[int], int] | None:
    """(project, coverage, margin, matched weight, candidate releases, matched features, unique features) of the best
    project, or None. The unique count is the matched features that no other pack project carries (W2)."""
    hits: dict[int, list[int]] = defaultdict(list)
    for f in sorted(feats):
        e = pack.index.get(f)
        if e is not None:
            for pid in e[1]:
                hits[pid].append(f)
    if not hits:
        return None
    scored = []
    for pid, fs in hits.items():
        p = pack.projects[pid]
        total = sum(pack.index[f][0] for f in sorted(fs))
        distinct = sum(pack.index[f][0] for f in sorted(fs) if not _PLAIN_PHRASE.fullmatch(feats.get(f, "")))
        if distinct < MIN_DISTINCT_WEIGHT:
            continue
        unique = sum(1 for f in fs if len(pack.index[f][1]) == 1)
        score = total / p.max_weight if p.max_weight > 0 else 0.0
        scored.append((score, total, pid, unique))
    if not scored:
        return None
    # a project with features of its own first; then coverage, weight, name. The runner-up is the next in this
    # order: when one project alone has features of its own and a shared-only project covers more, the margin is
    # negative and nothing is claimed. A few features of its own are not enough to name a project against a sibling
    # the sample covers better.
    scored.sort(key=lambda t: (-(t[3] >= MIN_UNIQUE_FEATURES), -t[0], -t[1], pack.projects[t[2]].name))
    best_score, best_total, best, best_unique = scored[0]
    runner = scored[1][0] if len(scored) > 1 else 0.0
    margin = best_score - runner
    if best_score < MIN_SCORE or best_total < MIN_WEIGHT or margin < MIN_MARGIN:
        return None
    p = pack.projects[best]
    matched = sorted(hits[best])
    if len(matched) < MIN_FEATURES:
        return None
    # version: releases whose feature set does not lack what the binary has
    matched_core = [f for f in matched if f in p.core]
    matched_other = [f for f in matched if f not in p.core]
    pens = []
    for r in p.releases:
        pen = sum(pack.index[f][0] for f in matched_core if f in r.miss)
        pen += sum(pack.index[f][0] for f in matched_other if f not in r.dist)
        pens.append(pen)
    lowest = min(pens)
    survivors = [i for i, pen in enumerate(pens) if pen <= lowest + PENALTY_TOLERANCE]
    versions = sorted((p.releases[i].version for i in survivors), key=_version_key)
    return p, best_score, margin, best_total, versions, matched, best_unique


_BARE_VERSION = re.compile(r"^v?(\d+(?:\.\d+){1,3})(?:\s+\(?\d{4}-\d{2}-\d{2}\)?)?$")


def bare_versions(strings) -> dict[str, str]:
    """Version numbers that stand alone as a whole string literal (``"1.19.1"``, ``"10.42 2022-12-11"``): what a
    library's version function returns. {version: the literal}."""
    out: dict[str, str] = {}
    for _off, text in strings:
        t = text.strip()
        if len(t) <= 32:
            m = _BARE_VERSION.match(t)
            if m:
                out.setdefault(m.group(1), t)
    return out


def named_releases(name: str, strings) -> set[str]:
    """Three-part releases a string states right after the project's name ("libssh2_1.6.0", "libssh2 1.6.0",
    "libssh2/1.6.0"; a two-part number after the name is often a feature level, "acme 1.1 extension")."""
    rx = re.compile(r"(?<![A-Za-z0-9])" + re.escape(name) + r"[ _/-]v?(\d+\.\d+\.\d+(?:\.\d+)?)(?![\d.])", re.I)
    return {m.group(1) for _off, text in strings if name.lower() in text.lower() for m in rx.finditer(text)}


def _line_key(v: str) -> tuple[str, ...] | None:
    """(major, minor) of a numeric dotted release ("5.2.12" -> ("5", "2")), None for anything else."""
    m = re.fullmatch(r"(\d+)\.(\d+)(?:\.\d+){0,2}", v)
    return (m.group(1), m.group(2)) if m else None


def _near_survivors(line: tuple[str, ...], lines: set, versions: list[str]) -> bool:
    """True when no release line the pack knows lies strictly between ``line`` and the nearest line of the releases
    the features allow. A literal on a distant line is another project's number that happens to fall on one of this
    project's lines: zlib's ZLIB_VERSION "1.2.13", which deflateInit() compiles into every caller, beside libssh2
    whose features allow only 1.10.0 (the pack's 1.4 to 1.9 lines lie between)."""
    surv = {_line_key(v) for v in versions} - {None}
    if not surv:
        return True
    key = lambda ln: tuple(int(x) for x in ln)  # noqa: E731
    ordered = sorted(lines | surv | {line}, key=key)
    pos = ordered.index(line)
    return any(abs(ordered.index(s) - pos) <= 1 for s in surv)


def _version_from_literals(p: _Project, versions: list[str], bare: dict[str, str] | None) -> tuple[str | None, str]:
    """The release a whole-string version literal states for the identified project ``p``, and how it was read:

    1. the literal is one of the releases the features allow (two agreeing readings);
    2. the literal is a release of the project the pack knows, whether or not its features survived (the pack's
       release feature sets are one distribution's builds, so the true release is often not a survivor: c-ares
       1.22.0 read as {1.23.0}); the literal names it, the features only name the project;
    3. the literal is a three-part release X.Y.Z on a major.minor line the pack has for the project, the line's
       patch releases the pack lacks (xz 5.2.12 beside the pack's 5.2.5): the project ships its version string
       as that literal, and a different project's literal would have to fall on this project's own line.

    Each step answers only when exactly one distinct literal qualifies (several are different libraries' or
    protocols' numbers, so the reading abstains), and a later step runs only when the earlier ones found none.
    A literal past the project's newest pack release is not taken by step 3 (an unrelated number, or a release the
    pack cannot vouch for)."""
    lits = set(bare or {})
    if not lits:
        return None, ""
    stated = sorted((v for v in lits if v in versions), key=_version_key)
    if len(stated) == 1:
        return stated[0], "fingerprint-and-version-string"
    if stated:
        return None, ""
    rels = {r.version for r in p.releases}
    lines = {_line_key(r) for r in rels} - {None}
    # (no distance check here: an unoptimised build's features can survive far from its release, nghttp2 1.58.0
    # at -O0; a literal that is another project's release is dropped in compose, where both sightings meet)
    known = sorted(lits & rels, key=_version_key)
    if len(known) == 1:
        return known[0], "fingerprint-project-and-version-string"
    if known:
        return None, ""
    newest = max(rels, key=_version_key) if rels else None
    on_line = sorted((v for v in lits if v.count(".") == 2 and _line_key(v) in lines
                      and newest is not None and _version_key(v) <= _version_key(newest)
                      and _near_survivors(_line_key(v), lines, versions)), key=_version_key)
    if len(on_line) == 1:
        return on_line[0], "fingerprint-project-line-and-version-string"
    return None, ""


def _candidate(pack: Pack, node_paths: list[str], rep: str, feats: dict[int, str], found,
               bare: dict[str, str] | None = None, strings=None) -> Candidate:
    p, score, margin, total, versions, matched, unique = found
    # The feature sets name the project well, but not its release: the pack holds only the releases one
    # distribution shipped (a release it lacks is matched to a neighbour: Alpine's openssl 3.3.7 read as 3.6.2), and
    # vendor security backports add a later release's strings and symbols (Debian's expat 2.5.0 read as 2.8). A
    # release claimed too new hides vulnerabilities, so the candidates are kept as a property and the component's
    # version is left to version-string evidence: a whole-string version literal in the binary (what the library's
    # version function returns) that is a release of the identified project (see _version_from_literals).
    version, basis = _version_from_literals(p, versions, bare)
    named = named_releases(p.name, strings or ())
    if version is not None and named and version not in named:
        # the binary names its release beside the project's name ("SSH-2.0-libssh2_1.6.0"): a bare literal giving
        # another release is another library's number (zlib's ZLIB_VERSION "1.2.8" compiled into libssh2)
        version, basis = None, ""
    if version is not None:
        pass
    elif len(versions) == 1:
        basis = "fingerprint-single-candidate"
    elif len({_minor(v) for v in versions}) == 1:
        basis = "fingerprint-one-minor-line"
    else:
        basis = "fingerprint-ambiguous"
    core_matched = sum(1 for f in matched if f in p.core)
    quotes = [feats[f] for f in matched[:MAX_QUOTES] if f in feats]
    conf = round(min(0.85, 0.45 + 0.4 * score), 3)
    detail = (f"{len(matched)} of the project's features occur in the binary, {core_matched} of them core features "
              f"(coverage {score:.2f} of its largest release, margin {margin:.2f} over the runner-up)")
    # the "binary" prefix: the identity is read from the file's own strings and symbols (CycloneDX technique)
    ev = [Evidence(method=f"binary:fingerprint:{p.name}", detail=detail, location=f"{rep}",
                   quote=q[:200], confidence=conf) for q in quotes] or [
        Evidence(method=f"binary:fingerprint:{p.name}", detail=detail, location=rep, confidence=conf)]
    if version is not None:
        why = {"fingerprint-and-version-string": "is one of the releases the features allow",
               "fingerprint-project-and-version-string": f"is a release of {p.name}",
               "fingerprint-project-line-and-version-string": f"is on a release line of {p.name}"}[basis]
        ev.append(Evidence(method=f"binary:fingerprint:{p.name}",
                           detail=f"version literal {version} {why}",
                           location=rep, quote=(bare or {})[version][:200], confidence=conf))
    props = {"firmbom:fingerprint": "true",
             "firmbom:fingerprint_score": f"{score:.3f}",
             "firmbom:fingerprint_margin": f"{margin:.3f}",
             "firmbom:fingerprint_matched": str(len(matched)),
             "firmbom:fingerprint_unique": str(unique),
             "firmbom:version_basis": basis}
    if unique < MIN_UNIQUE_FEATURES:
        props["firmbom:fingerprint_shared"] = "true"  # a sibling family's strings only: a lead (tiers.py)
    if versions:
        props["firmbom:possible_versions"] = ",".join(versions)
    # a project the signature database knows merges with its signature sightings (compose keys by group and
    # version); the signature may be keyed by another spelling of the name (libjpeg_turbo for libjpeg-turbo)
    sigs = get_database().signatures
    sid = p.name if p.name in sigs else next((k for k, s in sorted(sigs.items()) if s.name == p.name), None)
    group = f"sig:{sid}" if sid else f"fp:{p.name}"
    return Candidate(name=p.name, version=version, type="library", supplier=p.supplier, origin=ORIGIN_OSS,
                     licenses=[p.license] if p.license else [], purl_type="generic", cpe=p.cpe,
                     files=node_paths, evidence=ev, properties=props, group_key=group, description=None)


def _head(view, node) -> bytes:
    try:
        with open(view.blob_path(node), "rb") as f:
            return f.read(8192)
    except OSError:
        return b""


def _sightings(view, facts, pack: Pack, keep: frozenset[str] | None = None) -> list[tuple[Candidate, float]]:
    """(sighting, coverage) for every binary of the view (``keep``: only the files at these paths)."""
    entries: list[tuple[Candidate, float]] = []
    for sha, nodes in view.unique_leaf_files().items():
        if keep is not None:
            nodes = [n for n in nodes if n.path in keep]
            if not nodes:
                continue
        node = nodes[0]
        if not sha or node.size < MIN_FILE or not _wanted(node):
            continue
        if node.fmt not in (None, "elf", "pe", "mz", "macho", "macho-fat"):
            continue
        if node.fmt is None and b"\0" not in _head(view, node):
            continue  # raw blobs are binary only: a text file's words are not a component's identity
        feats = _features(view, facts, node, pack.index)
        if len(feats) < MIN_FEATURES:
            continue
        found = _identify(pack, feats)
        if found is None:
            continue
        bare = bare_versions(facts.strings(node))
        if found[1] < WEAK_COVERAGE and found[6] < WEAK_UNIQUE_FEATURES and not any(v in found[4] for v in bare):
            # a resemblance of a few strings in a large project is no embedded copy of it (unless the binary also
            # states one of the releases the features allow: zlib 1.2.8 in a kernel module)
            continue
        paths = sorted({n.path for n in nodes})
        entries.append((_candidate(pack, paths, paths[0], feats, found, bare, facts.strings(node)), found[1]))
    return entries


def detect_fingerprints(view, facts) -> list[Candidate]:
    pack = _pack()
    if pack is None:
        return []
    return _one_per_project(_sightings(view, facts, pack))


def reidentify(view, facts, paths: Iterable[str], name: str) -> list[Candidate]:
    """The fingerprint sightings of project ``name`` that the files at ``paths`` alone give: what the detector says
    of the evidence that remains once other files have been taken away from a component (compose's recount)."""
    pack = _pack()
    if pack is None:
        return []
    keep = frozenset(paths)
    return [c for c in _one_per_project(_sightings(view, facts, pack, keep)) if c.name == name]


def _one_per_project(entries: list[tuple[Candidate, float]]) -> list[Candidate]:
    """One sighting per project and stated release. A version here rests on two agreeing readings (features and a
    version literal), so copies stating different releases are separate sightings: an image can carry an old
    static copy beside the current library. Copies with no stated release are one sighting of their own: another
    program's stated release is not theirs (ASUS's dcd states protobuf-c 1.0.2, the unrelated booster agent's
    static copy states none)."""
    by_name: dict[str, list[tuple[Candidate, float]]] = {}
    for cand, score in entries:
        by_name.setdefault(cand.name, []).append((cand, score))
    out: list[Candidate] = []
    for name in sorted(by_name):
        lst = sorted(by_name[name], key=lambda t: (t[0].version is not None, t[1], t[0].files[0]), reverse=True)
        heads: dict[str | None, Candidate] = {}
        files: dict[str | None, set[str]] = {}
        for cand, _score in lst:
            key = cand.version
            if key not in heads:
                heads[key], files[key] = cand, set(cand.files)
                continue
            files[key] |= set(cand.files)
            heads[key].evidence.extend(cand.evidence[:1])
        for key, head in heads.items():
            head.files = sorted(files[key])
            out.append(head)
    return out


DETECTORS = [detect_fingerprints]
