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
from ..rules.index import get_database
from .signature_scan import _wanted
from ._util import item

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
# A project with no unique and no core feature in a file is not named below this coverage, not even as a lead
SHARED_ONLY_COVERAGE = 0.25
# a runner-up is a rival of the best project only when this share of its matched weight is matched by the best too
RIVAL_OVERLAP = 0.5
# projects named in one file at most (a static program: its own code, the libraries it was built from, its C library)
MAX_PER_FILE = 4
_PLAIN_PHRASE = re.compile(r"[A-Za-z]+(?:[ \-][A-Za-z]+)*")
MAX_QUOTES = 3
# Re-tuning a larger pack (docs/KNOWLEDGE_BASE_PLAN.md, 3c): FIRMBOM_FP_THRESHOLDS, a JSON object, overrides the
# thresholds above for one run, e.g. {"MIN_SCORE": 0.04, "MIN_MARGIN": 0.03}. The bench files such runs apart.
TUNABLE = ("MIN_SCORE", "MIN_WEIGHT", "MIN_MARGIN", "MIN_FEATURES", "PENALTY_TOLERANCE", "MIN_DISTINCT_WEIGHT",
           "MIN_UNIQUE_FEATURES", "RIVAL_OVERLAP")


def _apply_threshold_overrides() -> dict[str, float]:
    import os
    raw = os.environ.get("FIRMBOM_FP_THRESHOLDS", "").strip()
    if not raw:
        return {}
    given = json.loads(raw)
    unknown = sorted(set(given) - set(TUNABLE))
    if unknown:
        raise ValueError(f"FIRMBOM_FP_THRESHOLDS: unknown thresholds {unknown} (known: {', '.join(TUNABLE)})")
    for k, v in given.items():
        globals()[k] = type(globals()[k])(v)
    return given


THRESHOLD_OVERRIDES = _apply_threshold_overrides()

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
    # features seen only in the project's source (string literals and function names of the release tarballs):
    # a source string need not be compiled in, so finding one adds weight and missing one costs nothing
    src: frozenset = frozenset()
    family: str = ""  # forks and bundled copies of one code base (openssl, libressl, boringssl): "" for none
    # the release list is upstream's own (release index or tags), not one distribution's subset: a single surviving
    # release can then be named (as the lowest tier of version evidence)
    complete: bool = False

    @property
    def releases(self) -> list[_Release]:
        if self._rels is None:
            self._rels = [_Release(r["version"], frozenset(r["dist"]), frozenset(r["miss"]))
                          for r in self.raw_releases]
        return self._rels


class Pack:
    """A pack held in memory (the bundled JSON pack). The matcher asks any pack two things: ``lookup`` (the idf and
    owning projects of the features it knows, among the given keys) and ``project`` (a project by id)."""

    def __init__(self, projects: list[_Project], index: dict[int, tuple[float, tuple[int, ...]]]):
        self.projects = projects
        self.index = index

    def lookup(self, keys: Iterable[int]) -> dict[int, tuple[float, tuple[int, ...]]]:
        index = self.index
        return {k: index[k] for k in keys if k in index}

    def project(self, pid: int) -> _Project:
        return self.projects[pid]


DB_FORMAT = "firmbom-fp/2"
MEMORY_MAX = 512 << 20  # a database pack up to this size is read into memory when opened
_I64 = 1 << 63


def _to_sql(f: int) -> int:
    """A 64-bit feature key as SQLite's signed INTEGER."""
    return f - (1 << 64) if f >= _I64 else f


def _from_sql(v: int) -> int:
    return v + (1 << 64) if v < 0 else v


def _pack_ints(values: Iterable[int], code: str) -> bytes:
    import array
    return array.array(code, values).tobytes()


def _unpack_ints(blob: bytes, code: str) -> list[int]:
    import array
    a = array.array(code)
    a.frombytes(blob or b"")
    return a.tolist()


class DbPack:
    """A pack on disk (``firmbom-fp/2``, SQLite): the feature index is queried per binary, never loaded whole, so a
    pack of thousands of projects costs a scan what its binaries' features cost. Tables: ``meta``, ``projects``
    (id, name, cpe, license, supplier, core weight, max weight), ``feats`` (feature key -> owning project ids;
    idf from their count), ``core`` (project -> core feature keys), ``rels`` (project, order, version, origin,
    distinguishing and missed core keys). Feature keys are stored as signed 64-bit integers; arrays as packed
    machine integers (``q`` keys, ``I`` project ids, little-endian as written on the build host)."""

    def __init__(self, path: Path, in_memory: bool | None = None):
        import sqlite3
        self.path = Path(path)
        self.con = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True,
                                   check_same_thread=False)
        if in_memory is None:
            in_memory = self.path.stat().st_size <= MEMORY_MAX
        if in_memory:
            # one sequential read instead of a random page read per feature: on a loaded machine whose file cache
            # is evicted, a scan of a full image spent hours waiting on the disk for a 155 MB pack
            mem = sqlite3.connect(":memory:", check_same_thread=False)
            if hasattr(mem, "deserialize"):  # Python 3.11+: the file in one read (the backup API reads page by page)
                self.con.close()
                mem.deserialize(self.path.read_bytes())
            else:
                self.con.backup(mem)
                self.con.close()
            self.con = mem
        meta = dict(self.con.execute("SELECT key, value FROM meta"))
        if meta.get("format") != DB_FORMAT:
            raise ValueError(f"{path}: not a {DB_FORMAT} fingerprint pack")
        self.meta = meta
        self.n = int(meta["projects"])
        self._projects: dict[int, _Project] = {}

    @property
    def projects(self) -> list[_Project]:
        return [self.project(i) for i in range(self.n)]

    def lookup(self, keys: Iterable[int]) -> dict[int, tuple[float, tuple[int, ...]]]:
        out: dict[int, tuple[float, tuple[int, ...]]] = {}
        ks = sorted({_to_sql(k) for k in keys})
        for i in range(0, len(ks), 500):
            chunk = ks[i:i + 500]
            q = f"SELECT f, owners FROM feats WHERE f IN ({','.join('?' * len(chunk))})"
            for f, owners in self.con.execute(q, chunk):
                pids = tuple(_unpack_ints(owners, "I"))
                out[_from_sql(f)] = (math.log((self.n + 1) / len(pids)), pids)
        return out

    def project(self, pid: int) -> _Project:
        p = self._projects.get(pid)
        if p is None:
            name, cpe, lic, sup, core_w, max_w, family, complete = self.con.execute(
                "SELECT name, cpe, license, supplier, core_weight, max_weight, family, complete FROM projects "
                "WHERE id=?", (pid,)).fetchone()
            core_blob, src_blob = self.con.execute("SELECT feats, src FROM core WHERE project=?",
                                                   (pid,)).fetchone() or (b"", b"")
            rels = [{"version": v, "origin": o, "dist": [_from_sql(x) for x in _unpack_ints(d, "q")],
                     "miss": [_from_sql(x) for x in _unpack_ints(m, "q")]}
                    for v, o, d, m in self.con.execute(
                        "SELECT version, origin, dist, miss FROM rels WHERE project=? ORDER BY ord", (pid,))]
            p = _Project(name, cpe or "", lic or "", sup or "",
                         frozenset(_from_sql(x) for x in _unpack_ints(core_blob, "q")), core_w, max_w, rels,
                         src=frozenset(_from_sql(x) for x in _unpack_ints(src_blob, "q")), family=family or "",
                         complete=bool(complete))
            self._projects[pid] = p
        return p


def _owners(raw: list[dict]) -> dict[int, list[int]]:
    """feature -> ids of the pack projects that carry it (core, any release, or source only)."""
    owners: dict[int, list[int]] = defaultdict(list)
    for pid, p in enumerate(raw):
        u = set(p["core"])
        for r in p["releases"]:
            u.update(r["dist"])
        u.update(p.get("src") or ())
        for f in u:
            owners[f].append(pid)
    return owners


def write_db_pack(doc: dict, out: Path, notes: dict[str, str] | None = None) -> dict[str, int]:
    """Write a pack document (the JSON pack's layout: ``projects`` with core and releases) as a ``firmbom-fp/2``
    database. Weights are computed exactly as ``load_pack`` computes them, so both forms match the same way."""
    import sqlite3
    out = Path(out)
    out.unlink(missing_ok=True)
    raw = doc["projects"]
    n = len(raw)
    owners = _owners(raw)
    idf = {f: math.log((n + 1) / len(pids)) for f, pids in owners.items()}
    con = sqlite3.connect(str(out))
    con.execute("PRAGMA journal_mode=OFF")
    con.executescript(
        "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "CREATE TABLE projects(id INTEGER PRIMARY KEY, name TEXT NOT NULL, cpe TEXT, license TEXT, supplier TEXT,"
        " core_weight REAL NOT NULL, max_weight REAL NOT NULL, family TEXT, complete INTEGER NOT NULL DEFAULT 0);"
        "CREATE TABLE feats(f INTEGER PRIMARY KEY, owners BLOB NOT NULL) WITHOUT ROWID;"
        "CREATE TABLE core(project INTEGER PRIMARY KEY, feats BLOB NOT NULL, src BLOB);"
        "CREATE TABLE rels(project INTEGER NOT NULL, ord INTEGER NOT NULL, version TEXT NOT NULL, origin TEXT,"
        " dist BLOB NOT NULL, miss BLOB NOT NULL, PRIMARY KEY(project, ord)) WITHOUT ROWID;")
    weight = idf.__getitem__
    for pid, p in enumerate(raw):
        core_w = sum(map(weight, p["core"]))
        max_w = max((core_w - sum(map(weight, r["miss"])) + sum(map(weight, r["dist"])) for r in p["releases"]),
                    default=0.0)
        con.execute("INSERT INTO projects VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (pid, p["name"], p.get("cpe"), p.get("license"), p.get("supplier"), core_w, max_w,
                     p.get("family") or None, int(bool(p.get("complete")))))
        con.execute("INSERT INTO core VALUES (?, ?, ?)", (pid, _pack_ints((_to_sql(f) for f in p["core"]), "q"),
                                                         _pack_ints((_to_sql(f) for f in p.get("src") or ()), "q")))
        for i, r in enumerate(p["releases"]):
            con.execute("INSERT INTO rels VALUES (?, ?, ?, ?, ?, ?)",
                        (pid, i, r["version"], r.get("origin"), _pack_ints((_to_sql(f) for f in r["dist"]), "q"),
                         _pack_ints((_to_sql(f) for f in r["miss"]), "q")))
    con.executemany("INSERT INTO feats VALUES (?, ?)",
                    ((_to_sql(f), _pack_ints(pids, "I")) for f, pids in sorted(owners.items())))
    meta = {"format": DB_FORMAT, "projects": str(n), "features": str(len(owners)),
            "generator": str(doc.get("generator", "")), **{f"note:{k}": v for k, v in (notes or {}).items()}}
    con.executemany("INSERT INTO meta VALUES (?, ?)", sorted(meta.items()))
    con.commit()
    con.execute("VACUUM")
    con.close()
    return {"projects": n, "features": len(owners)}


# An extra pack chosen at run time (scan --fingerprint-pack, or FIRMBOM_FP_PACK): used instead of the bundled one.
_OVERRIDE: list[Path] = []


def use_pack(path: Path | None) -> None:
    """Use this pack (a ``firmbom-fp/2`` database or a JSON pack) instead of the bundled one; None restores it."""
    _OVERRIDE[:] = [Path(path)] if path else []
    _pack.cache_clear()


def open_pack(path: Path):
    path = Path(path)
    with open(path, "rb") as f:
        head = f.read(16)
    return DbPack(path) if head == b"SQLite format 3\x00" else load_pack(path)


@lru_cache(maxsize=1)
def _pack() -> Pack | DbPack | None:
    import os
    chosen = _OVERRIDE[0] if _OVERRIDE else (Path(os.environ["FIRMBOM_FP_PACK"])
                                            if os.environ.get("FIRMBOM_FP_PACK") else None)
    if chosen is not None:
        return open_pack(chosen)
    return load_pack(PACK_FILE) if PACK_FILE.exists() else None


def load_pack(path: Path) -> Pack:
    """The pack file (xz-compressed JSON, format of tools/build_fingerprints.py) as matcher tables."""
    doc = json.loads(lzma.decompress(path.read_bytes()).decode("utf-8"))
    raw = doc["projects"]
    n = len(raw)
    owners = _owners(raw)  # feature -> the projects carrying it (document frequency)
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
                                 p["releases"], src=frozenset(p.get("src") or ()), family=p.get("family") or "",
                                 complete=bool(p.get("complete"))))
    index = {f: (idf[f], tuple(pids)) for f, pids in owners.items()}  # tuple of owners: the same as before
    return Pack(projects, index)


def _version_key(v: str) -> tuple:
    return tuple((0, int(x)) if x.isdigit() else (1, x) for x in re.findall(r"\d+|[A-Za-z]+", v))


def _minor(v: str) -> str:
    parts = re.findall(r"\d+|[A-Za-z]+", v)
    return ".".join(parts[:2]) if len(parts) >= 2 else v


def _features(view, facts, node, index=None) -> dict[int, str]:
    """feature key -> text for one blob: normalised string literals and the defined symbols of an ELF.

    With ``index`` (a pack, or a mapping of its feature keys) only features the pack knows are kept, and the
    normaliser's filters are skipped: the pack was built with the same normaliser, so a string they reject has no
    key in the pack and a string whose key is in the pack passed them. Hashing first is several times cheaper than
    the regex filters. A pack is asked once, for all of the blob's keys."""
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
        feats.setdefault(feature_hash("s", t), t)
    if node.fmt == "elf":
        ef = facts.elf(node) or {}
        for name in ef.get("defined_symbols") or []:
            feats.setdefault(feature_hash("y", name), name)
    if index is None:
        return feats
    known = index.lookup(feats) if hasattr(index, "lookup") else {k: index[k] for k in feats if k in index}
    return {k: feats[k] for k in feats if k in known}


def _identify(pack, feats: dict[int, str],
              known: dict[int, tuple[float, tuple[int, ...]]] | None = None,
              exclude: frozenset[int] = frozenset(), why: dict | None = None,
              ) -> tuple[_Project, float, float, float, list[_Release], list[int], int] | None:
    """(project, coverage, margin, matched weight, candidate releases, matched features, unique features) of the best
    project, or None. The unique count is the matched features that no other pack project carries (W2).
    ``known``: the pack's entries for these features (asked of the pack when not given). ``exclude``: project ids
    left out. ``why``: when the best project is not named, receives its id and its rivals' ids."""
    if known is None:
        known = pack.lookup(feats)
    hits: dict[int, list[int]] = defaultdict(list)
    for f in sorted(feats):
        e = known.get(f)
        if e is not None:
            for pid in e[1]:
                if pid not in exclude:
                    hits[pid].append(f)
    if not hits:
        return None
    scored = []
    for pid, fs in hits.items():
        p = pack.project(pid)
        total = sum(known[f][0] for f in sorted(fs))
        distinct = sum(known[f][0] for f in sorted(fs) if not _PLAIN_PHRASE.fullmatch(feats.get(f, "")))
        if distinct < MIN_DISTINCT_WEIGHT:
            continue
        unique = sum(1 for f in fs if len(known[f][1]) == 1)
        score = total / p.max_weight if p.max_weight > 0 else 0.0
        scored.append((score, total, pid, unique))
    if not scored:
        return None
    # a project with features of its own first; then coverage, weight, name. The runner-up is the next in this
    # order: when one project alone has features of its own and a shared-only project covers more, the margin is
    # negative and nothing is claimed. A few features of its own are not enough to name a project against a sibling
    # the sample covers better.
    scored.sort(key=lambda t: (-(t[3] >= MIN_UNIQUE_FEATURES), -t[0], -t[1], pack.project(t[2]).name))
    best_score, best_total, best, best_unique = scored[0]
    # A rival shares most of what it matched with the best. A project whose matched features are mostly its own is
    # another component of the same file (a statically linked program carries its C library beside the library it
    # was built from), so it does not narrow the margin; _identify_all names it in a later round.
    # A runner-up with too few matched features to be named itself (two strings of a small library, whose coverage
    # of its tiny feature set is high) is no rival either.
    best_set = set(hits[best])
    runner = 0.0
    rivals = []
    for s, _total, pid, _unique in scored[1:]:
        mine = hits[pid]
        weight = sum(known[f][0] for f in mine)
        shared = sum(known[f][0] for f in mine if f in best_set)
        if weight > 0 and shared / weight >= RIVAL_OVERLAP and len(mine) >= MIN_FEATURES:
            if not rivals:
                runner = s
            rivals.append(pid)
    if why is not None:
        why.update(best=best, rivals=rivals)
    margin = best_score - runner
    if best_score < MIN_SCORE or best_total < MIN_WEIGHT or margin < MIN_MARGIN:
        return None
    p = pack.project(best)
    matched = sorted(hits[best])
    if len(matched) < MIN_FEATURES:
        return None
    # version: releases whose feature set does not lack what the binary has
    matched_core = [f for f in matched if f in p.core]
    # nothing of the project's own (every feature is in another project too, none is one all its releases have) and
    # only a small part of it: another project's copy of the same data (RE2's Unicode tables beside libidn2's)
    if best_unique == 0 and not matched_core and best_score < SHARED_ONLY_COVERAGE:
        return None
    # a source-only feature says nothing about the release (no release's binary was seen to carry it)
    matched_other = [f for f in matched if f not in p.core and f not in p.src]
    pens = []
    for r in p.releases:
        pen = sum(known[f][0] for f in matched_core if f in r.miss)
        pen += sum(known[f][0] for f in matched_other if f not in r.dist)
        pens.append(pen)
    lowest = min(pens)
    survivors = [i for i, pen in enumerate(pens) if pen <= lowest + PENALTY_TOLERANCE]
    versions = sorted((p.releases[i].version for i in survivors), key=_version_key)
    return p, best_score, margin, best_total, versions, matched, best_unique


def _identify_all(pack, feats: dict[int, str]) -> list[tuple]:
    """Every project one file carries, best first: after a project is named, the features it matched are set aside
    and the rest is identified again (a statically linked program holds several components). A best project that
    cannot be named (glibc against klibc, which shares its C library symbols) is left out with its rivals, so that it
    does not hide another component of the same file (zstd beside them)."""
    known = pack.lookup(feats)
    out: list[tuple] = []
    rest = dict(feats)
    excluded: set[int] = set()
    for _round in range(2 * MAX_PER_FILE):
        if len(out) >= MAX_PER_FILE or len(rest) < MIN_FEATURES:
            break
        why: dict = {}
        found = _identify(pack, rest, known, frozenset(excluded), why)
        if found is None:
            if "best" not in why:
                break
            excluded.add(why["best"])
            excluded.update(why["rivals"])
            continue
        out.append(found)
        for f in found[5]:
            rest.pop(f, None)
    return out


_BARE_VERSION = re.compile(r"^v?(\d+(?:\.\d+){1,3})(?:-stable)?(?:\s+\(?\d{4}-\d{2}-\d{2}\)?)?$")


def bare_versions(strings) -> dict[str, str]:
    """Version numbers that stand alone as a whole string literal (``"1.19.1"``, ``"10.42 2022-12-11"``): what a
    library's version function returns. {version: the literal}. A stable-series mark names the release itself
    (libevent's event_get_version() "2.1.10-stable" is release 2.1.10). A literal stored beside the message that
    compares a release with it ("Checking for libtasn1 failed: %s < %s", then "3.4.8") is an argument of that
    check, not the release of the code around it."""
    out: dict[str, str] = {}
    items = list(strings)
    for i, (off, text) in enumerate(items):
        t = text.strip()
        if len(t) <= 32:
            m = _BARE_VERSION.match(t)
            if m and not _beside_comparison(items, i):
                out.setdefault(m.group(1), t)
    return out


_VERSION_COMPARISON = re.compile(r"%s\s*<=?\s*%s|(?i:version mismatch)")


def _beside_comparison(items: list, i: int) -> bool:
    """Whether the string next to ``items[i]`` (nothing but padding between) compares two releases."""
    off, text = items[i]
    for j in (i - 1, i + 1):
        if 0 <= j < len(items):
            o, t = items[j]
            gap = off - (o + len(t)) if j < i else o - (off + len(text))
            if 0 <= gap <= 8 and _VERSION_COMPARISON.search(t):
                return True
    return False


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


def _literal_near(p: _Project, version: str, versions: list[str], basis: str) -> bool:
    """The release a literal stated (``_version_from_literals``) agrees with the features: one of the releases they
    allow, or a release whose major.minor line has no pack line between it and theirs."""
    if basis == "fingerprint-and-version-string":
        return True
    line = _line_key(version)
    if line is None:
        return False
    lines = {_line_key(r.version) for r in p.releases} - {None}
    return _near_survivors(line, lines, versions)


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
    if version is not None and _literal_near(p, version, versions, basis):
        # the literal is a release the features allow or lies on a line next to theirs: a reading that agrees with
        # the features (compose keeps a weak resemblance that has one: a static xz 5.2.10 states "5.2.10" beside
        # features of xz's 5.2 builds), unlike zlib's "1.2.8" beside libssh2 features that allow only 1.10.0
        props["firmbom:fingerprint_literal_near"] = "true"
    if p.family:
        props["firmbom:fingerprint_family"] = p.family
    if version is None and len(versions) == 1 and p.complete and not bare:
        # one release of upstream's own list explains the features and its neighbours do not. This is the lowest tier
        # of version evidence: compose uses it only for a component that ends with no version from anything else
        # (a version string, a package database, a file name, a hash), and a version literal in the binary that is
        # not this release (``bare``) withholds it.
        props["firmbom:fingerprint_version"] = versions[0]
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
        with item(facts, nodes[0].path):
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
            feats = _features(view, facts, node, pack)
            if len(feats) < MIN_FEATURES:
                continue
            founds = _identify_all(pack, feats)
            if not founds:
                continue
            bare = bare_versions(facts.strings(node))
            paths = sorted({n.path for n in nodes})
            for found in founds:
                if found[1] < WEAK_COVERAGE and found[6] < WEAK_UNIQUE_FEATURES and not any(v in found[4] for v in bare):
                    # a resemblance of a few strings in a large project is no embedded copy of it (unless the binary
                    # also states one of the releases the features allow: zlib 1.2.8 in a kernel module)
                    continue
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
