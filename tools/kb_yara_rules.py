#!/usr/bin/env python3
"""Generate YARA rules from the fingerprint sources (knowledge base -> rule database).

    python tools/kb_yara_rules.py extract --sources SOURCES.json --cache DEBS --work DIR [--workers N]
    python tools/kb_yara_rules.py build   --sources SOURCES.json --work DIR --pack FP.fp -o rules.yar

``extract`` reads every release's packages (the same .deb files ``tools/build_fingerprints.py`` builds the
fingerprint pack from) and keeps the read-only data strings of each shared object and static library, per project
and release, in ``DIR/raw/<project>.json.xz``. A rerun skips projects already extracted.

``build`` writes one rule per project:

* strings: those that occur in this project and in at most ``MAX_DF`` - 1 other projects of the sources (bundled
  copies; the rarest first), at least 10 characters with
  at least 4 letters, in at least half of the project's releases (``MIN_SHARE``); the most widespread first, at
  most ``MAX_STRINGS``. Only data strings are used, never symbol names: a program that links a library carries the
  library's symbol names as imports, but not its data strings.
* name anchors: up to ``MAX_NAMED`` of those unique strings that carry the project's own name, spelled as the project
  or as one of its binary packages ("libbluetooth3" -> "bluetooth"). Code a project vendors (an HTTP parser inside
  a client library) has strings unique among the known projects too, but never the host's name, so a project
  without a name anchor gets no rule (listed in the report as ``no_name_anchor``).
* condition: ``N of`` the other strings, N = max(``MIN_MATCH``, a quarter of them), and any name anchor.
* version: a banner that holds each release's own upstream version (the same text around it in at least two
  releases, and in at least half of them) becomes the rule's version regex and a version string.
* self-check: every release of the project must satisfy the rule; a project that fails, or has fewer than
  ``MIN_STRINGS`` usable strings, gets no rule (listed in the report). Another project whose release satisfies the
  rule holds the project's own named strings, so it bundles a copy: the report lists it under ``bundled_in``.
* a name spelling that occurs as a word in the strings of more than ``COMMON_TOKEN_SHARE`` of the projects ("file")
  is not an anchor.

Rules carry meta name, cpe, license from the fingerprint pack's project table, and ``generator`` /
``origin = "open-source"``. The output depends only on the inputs (sorted everywhere).
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import lzma
import math
import re
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

MIN_LEN = 10
MIN_LETTERS = 4
MAX_LEN = 120
MIN_SHARE = 0.5
MIN_STRINGS = 6
MAX_STRINGS = 24
MIN_MATCH = 3
SELF_SHARE = 0.75  # a rule must match at least this share of its project's releases
MAX_DF = 3  # a rule string occurs in at most this many projects (bundled copies)
NAMELESS_MIN_STRINGS = 12  # a project no string names needs this many strings unique to it ...
NAMELESS_MIN_MATCH = 6  # ... and a match of at least this many (or half of them)
COMMON_TOKEN_SHARE = 0.10  # a name spelling found as a word in more projects than this names nothing
_WORD = re.compile(r"[a-z0-9][a-z0-9_+.-]*")
_SUBWORD = re.compile(r"[-_.]")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_VERSIONISH = re.compile(r"\d+\.\d+")
_LETTER = re.compile(r"[A-Za-z]")
# strings that say nothing of a project: format strings made mostly of conversions, paths of the build machine
_FORMATTY = re.compile(r"%[-+ #0]*\d*(?:\.\d+)?[a-zA-Z]")
_BUILD_PATH = re.compile(r"^/(?:build|tmp|home|usr/src|usr/include)/|/build/|\.\./")


MAX_PROGRAM = 64 << 20


def _deb_elf_files(deb: bytes):
    """(member, bytes) of every ELF file in a .deb's data archive (programs and shared objects)."""
    import io
    import tarfile

    import build_fingerprints as bf
    for name, body in bf.ar_members(deb):
        if not name.startswith("data.tar"):
            continue
        if name.endswith(".zst"):
            import zstandard
            tf = tarfile.open(fileobj=zstandard.ZstdDecompressor().stream_reader(io.BytesIO(body)), mode="r|")
        else:
            tf = tarfile.open(fileobj=io.BytesIO(body), mode="r:*")
        with tf:
            for m in tf:
                if m.isreg() and 64 <= m.size <= MAX_PROGRAM:
                    f = tf.extractfile(m)
                    if f is not None:
                        data = f.read()
                        if data[:4] == bf.ELF_MAGIC:
                            yield m.name, data
        return


def _ipk_elf_files(ipk: bytes):
    """(member, bytes) of every ELF file in an OpenWrt .ipk: a gzip tar (or an ar archive) holding data.tar.gz."""
    import io
    import tarfile

    import build_fingerprints as bf
    if ipk[:8] == b"!<arch>\n":
        outer = list(bf.ar_members(ipk))
    else:
        outer = []
        with tarfile.open(fileobj=io.BytesIO(ipk), mode="r:*") as tf:
            for m in tf:
                f = tf.extractfile(m) if m.isreg() else None
                if f is not None:
                    outer.append((m.name.lstrip("./"), f.read()))
    for name, body in outer:
        if not name.startswith("data.tar"):
            continue
        with tarfile.open(fileobj=io.BytesIO(body), mode="r:*") as tf:
            for m in tf:
                if m.isreg() and 64 <= m.size <= MAX_PROGRAM:
                    f = tf.extractfile(m)
                    if f is not None:
                        data = f.read()
                        if data[:4] == bf.ELF_MAGIC:
                            yield m.name, data
        return


def _stripped_strings(data: bytes) -> set[str]:
    """Strings of an ELF file without section headers (OpenWrt's sstrip): every printable run of the file except
    the dynamic string table, whose import and library names every program that links the library also carries."""
    import struct

    import build_fingerprints as bf
    if data[:4] != bf.ELF_MAGIC or len(data) < 52:
        return set()
    is64, end = data[4] == 2, "<" if data[5] == 1 else ">"
    try:
        if is64:
            phoff, = struct.unpack_from(end + "Q", data, 0x20)
            phentsize, phnum = struct.unpack_from(end + "HH", data, 0x36)
        else:
            phoff, = struct.unpack_from(end + "I", data, 0x1C)
            phentsize, phnum = struct.unpack_from(end + "HH", data, 0x2A)
        loads, dyn = [], None
        for i in range(phnum):
            o = phoff + i * phentsize
            if is64:
                typ, _fl, off, vaddr, _pa, filesz = struct.unpack_from(end + "IIQQQQ", data, o)
            else:
                typ, off, vaddr, _pa, filesz = struct.unpack_from(end + "IIIII", data, o)
            if typ == 1:
                loads.append((vaddr, off, filesz))
            elif typ == 2:
                dyn = (off, filesz)
        skip = (0, 0)
        if dyn:
            fmt, size = (end + "qQ", 16) if is64 else (end + "iI", 8)
            tags: dict[int, int] = {}
            for k in range(dyn[1] // size):
                tag, val = struct.unpack_from(fmt, data, dyn[0] + k * size)
                if tag == 0:
                    break
                tags.setdefault(tag, val)
            addr, strsz = tags.get(5), tags.get(10, 0)  # DT_STRTAB, DT_STRSZ
            for vaddr, off, filesz in loads:
                if addr is not None and vaddr <= addr < vaddr + filesz:
                    start = off + addr - vaddr
                    skip = (start, start + strsz)
    except struct.error:
        return set()
    out: set[str] = set()
    for m in bf._PRINTABLE.finditer(data):
        if not (skip[0] <= m.start() < skip[1]):
            out.add(m.group(0).decode("latin-1"))
    return out


def _object_strings(obj: bytes) -> set[str]:
    import build_fingerprints as bf
    strs, _syms = bf.elf_features(obj)
    if not strs:
        import struct
        is64 = obj[4:5] == b"\x02"
        end = "<" if obj[5:6] == b"\x01" else ">"
        try:
            shnum, = struct.unpack_from(end + "H", obj, 0x3C if is64 else 0x30)
        except struct.error:
            shnum = 1
        if shnum == 0:
            strs = _stripped_strings(obj)
    return strs


class MissingInput(Exception):
    """A pinned package could not be fetched or does not match its pin."""


def _pinned_bytes(path: Path, d: dict) -> bytes | None:
    """The file's bytes when they match every pin the sources record (size, sha1, sha256), else None."""
    import hashlib  # noqa: PLC0415
    body = path.read_bytes()
    if d.get("size") and len(body) != d["size"]:
        return None
    if d.get("sha1") and hashlib.sha1(body).hexdigest() != d["sha1"]:  # noqa: S324 - the archive's own pin
        return None
    if d.get("sha256") and hashlib.sha256(body).hexdigest() != d["sha256"]:
        return None
    return body


def _release_strings(cache: Path, rel: dict) -> list[str]:
    return _release_row(cache, rel)[0]


def _release_row(cache: Path, rel: dict) -> tuple[list[str], list[list[int]]]:
    """The strings of a release's packages, and per ELF object the indexes (into those strings) of the strings it
    holds: rules are matched one file at a time, so the self-check must hold within one object. Every package must
    be present and match its pins: a release with a missing or altered input raises MissingInput rather than
    yielding a partial row that would be cached."""
    import build_fingerprints as bf
    out: set[str] = set()
    per_obj: list[set[str]] = []
    for d in rel["debs"]:
        path = cache / d["name"]
        body = _pinned_bytes(path, d) if path.exists() else None
        if body is None and d.get("url"):
            try:
                bf._download(d["url"], path)
                body = _pinned_bytes(path, d)
            except Exception as e:  # noqa: BLE001 - reported with the release that needed it
                raise MissingInput(f"{d['name']}: {e}") from e
        if body is None:
            raise MissingInput(f"{d['name']}: missing or does not match its pins")
        if d["role"] == "ipk":
            members = _ipk_elf_files(body)
        elif d["role"] == "bin":
            members = _deb_elf_files(body)
        else:
            members = bf._deb_data_tar(body)
        for member, data in members:
            if d["role"] == "so" and member.endswith(".a"):
                continue
            if d["role"] == "a" and not member.endswith(".a"):
                continue
            objs = [b for _n, b in bf.ar_members(data) if b[:4] == bf.ELF_MAGIC] if data[:8] == b"!<arch>\n" else [data]
            # the unit a rule meets at run time: one shared object or program; a static archive's objects are
            # linked together into one binary, so the archive is one unit
            unit: set[str] = set()
            for obj in objs:
                unit |= {s for s in _object_strings(obj) if len(s) <= MAX_LEN}
            if unit:
                out |= unit
                per_obj.append(unit)
    strings = sorted(out)
    pos = {s: i for i, s in enumerate(strings)}
    return strings, sorted(sorted(pos[s] for s in u) for u in per_obj)


EXTRACTOR_VERSION = 3  # part of the cache key (3: per-object string indexes): a changed extractor does not reuse rows of the old one


def _inputs_key(releases: list) -> str:
    """A digest of everything a project's rows are made from: the extractor version and every pinned input."""
    import hashlib  # noqa: PLC0415
    pins = [[r.get("upstream"), r.get("source_version"),
             [[d.get("name"), d.get("role"), d.get("size"), d.get("sha1"), d.get("sha256")] for d in r["debs"]]]
            for r in releases]
    return hashlib.sha256(json.dumps([EXTRACTOR_VERSION, pins], sort_keys=True).encode()).hexdigest()[:16]


def _extract_one(args) -> str:
    name, releases, cache, work = args
    key = _inputs_key(releases)
    dest = work / "raw" / f"{re.sub(r'[^A-Za-z0-9._+-]', '_', name)}.{key}.json.xz"
    if dest.exists():
        return f"{name}: cached"
    rows, missing = [], []
    for rel in releases:
        version = rel.get("upstream") or rel.get("source_version") or ""
        try:
            strings, objects = _release_row(cache, rel)
            rows.append({"version": version, "strings": strings, "objects": objects})
        except MissingInput as e:
            missing.append(f"{version}: {e}")  # the release is left out and said so; nothing partial is cached
    if missing:
        return f"{name}: NOT cached, {len(missing)} release(s) with missing inputs: " + "; ".join(missing[:3])
    tmp = dest.with_suffix(".tmp")
    with lzma.open(tmp, "wt", encoding="utf-8") as f:
        json.dump({"project": name, "inputs": key, "releases": rows}, f, sort_keys=True)
    tmp.replace(dest)
    return f"{name}: {len(rows)} releases"


def extract(sources: Path, cache: Path, work: Path, workers: int) -> int:
    projects = json.loads(sources.read_text(encoding="utf-8"))["projects"]
    (work / "raw").mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)
    jobs = [(n, projects[n], cache, work) for n in sorted(projects)]
    with cf.ProcessPoolExecutor(max_workers=workers) as ex:
        for i, msg in enumerate(ex.map(_extract_one, jobs), 1):
            print(f"[{i}/{len(jobs)}] {msg}", flush=True)
    return 0


_VERSION_NUMBER = re.compile(r"\d+(?:\.\d+)+")
_NOT_PLAIN = re.compile(r"[_0-9]|[a-z][A-Z]|[-/=:\\\[\]<>{}()@#$*+~|]")
MAX_GENERIC_WORDS = 4


def cites_release(s: str) -> bool:
    """The string quotes a release number as another release of the project ("requires OpenVPN 1.5 or higher",
    "deprecated since 3.1", "GnuTLS version 3.6.0 or later is required"): evidence of nothing, and read as the
    project's own release by a version pattern it would mislead (analyze.rules.yara.cites_other_release)."""
    from firmbom.analyze.rules.yara import cites_other_release
    return any(cites_other_release(s, m.start(), m.end()) for m in _VERSION_NUMBER.finditer(s))


def generic_message(s: str, tokens: set[str]) -> bool:
    """A few plain words that name nothing of the project ("Header is corrupt", "Cannot open temp file",
    "Invalid regular expression"): any program of the same family prints them. A string with an identifier (an
    underscore, a digit, camelCase), a path or option, or one of the project's name spellings is not generic."""
    words = s.split()
    if len(words) > MAX_GENERIC_WORDS or _NOT_PLAIN.search(_FORMATTY.sub("", s)):
        return False
    low = s.lower()
    return not any(t in low for t in tokens)


def _usable(s: str) -> bool:
    if len(s) < MIN_LEN or len(_LETTER.findall(s)) < MIN_LETTERS:
        return False
    if cites_release(s):
        return False
    if _BUILD_PATH.search(s):
        return False
    if _IDENT.fullmatch(s) and any(c.islower() for c in s):
        # a bare C identifier ("assuan_pipe_connect", from __func__ in a log call) is also the import name in
        # every program that links the library
        return False
    if len(_FORMATTY.findall(s)) * 4 > len(s.split()) + 1:  # mostly conversions: "%s: %s (%d)"
        return False
    return True


# name parts too common to anchor a project ("duo_unix": "unix" says nothing)
_GENERIC_TOKENS = frozenset({"unix", "linux", "tools", "utils", "util", "common", "core", "python", "perl", "ruby",
                             "server", "client", "data", "base", "plugin", "plugins", "devel", "library", "light",
                             "mini", "simple", "extra", "extras", "open", "free", "libs", "gnome", "kde"})
MAX_NAMED = 6


def name_tokens(name: str) -> set[str]:
    """Lower-case spellings of a project's name that its own strings carry ("libfoo" -> "libfoo", "foo")."""
    n = name.lower()
    out = {n, n.replace("-", "_"), n.replace("_", "-"), n.replace("-", " "), n.replace("_", " ")}
    if n.startswith("lib") and len(n) > 6:
        out.add(n[3:])
    out |= {t for t in re.split(r"[-_.+ ]", n) if len(t) >= 4 and t not in _GENERIC_TOKENS}
    return {t for t in out if len(t) >= 4}


def package_tokens(packages) -> set[str]:
    """Name spellings from a project's binary package names ("libbluetooth3" -> "libbluetooth", "bluetooth")."""
    out: set[str] = set()
    for p in packages:
        stem = re.sub(r"-(?:dev|bin|utils|tools|common|data|doc|dbg)$", "", p.lower())
        stem = re.sub(r"(?:t64)?$", "", stem)
        stem = re.sub(r"[-.\d]+$", "", stem)
        if not re.fullmatch(r"[a-z][a-z0-9+-]*", stem or "-"):
            continue
        out |= {stem, stem.replace("-", "_")}
        if stem.startswith("lib") and len(stem) > 3:
            out |= {stem[3:], stem[3:].replace("-", "_")}
    return {t for t in out if len(t) >= 4 and t not in _GENERIC_TOKENS}


def yara_made(db) -> set[str]:
    """Signature ids that YARA rule files define (rules with a name), as opposed to data/signatures/."""
    return {ri.sig for ri in db.yara.info.values() if ri.entry} if db.yara is not None else set()


def signature_index(db) -> dict[str, str]:
    """Normalised project spelling -> firmbom signature id, through signature ids, names and the alias table
    (data/aliases.json, "procps-ng": ["procps", ...]). Spellings that would name two signatures are left out."""
    from firmbom.compose.compose import ALIASES, _base
    by: dict[str, set[str]] = {}
    made = yara_made(db)
    for sid, sig in db.signatures.items():
        if sid in made:
            continue
        for k in {_base(sid), _base(sig.name or "")}:
            if k:
                by.setdefault(k, set()).add(sid)
    for canon, alts in ALIASES.items():
        sids = by.get(_base(canon), set())
        if len(sids) == 1:
            for a in alts:
                by.setdefault(a, set()).update(sids)
    return {k: (next(iter(v)) if len(v) == 1 else AMBIGUOUS) for k, v in by.items()}


AMBIGUOUS = "\0ambiguous"


def _cover(cands: list[str], rsets: list[set[str]], limit: int, per_release: int = 1) -> list[str]:
    """Greedy pick (in ``cands`` order on ties) so that each release holds ``per_release`` of the picked strings,
    then fill up to ``limit`` in order."""
    picked: list[str] = []
    need = [per_release] * len(rsets)
    pool = list(cands)
    while pool and len(picked) < limit and any(need):
        best = max(pool, key=lambda s: sum(1 for i, rs in enumerate(rsets) if need[i] and s in rs))
        if not any(need[i] and best in rs for i, rs in enumerate(rsets)):
            break
        picked.append(best)
        pool.remove(best)
        for i, rs in enumerate(rsets):
            if need[i] and best in rs:
                need[i] -= 1
    picked += [s for s in pool if s not in picked][:limit - len(picked)]
    return picked


def _named(s: str, tokens: set[str]) -> bool:
    low = s.lower()
    return any(re.search(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z])", low) for t in tokens)


def _yara_text(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _template(rels: list[dict]) -> tuple[str, str] | None:
    """(prefix, suffix) around each release's own version that at least two and half of the releases share."""
    counts: dict[tuple[str, str], set[str]] = {}
    for r in rels:
        v = r["version"]
        if not v or not _VERSIONISH.match(v):
            continue
        for s in r["strings"]:
            i = s.find(v)
            if i < 0:
                continue
            j = i + len(v)
            if (i > 0 and s[i - 1].isdigit()) or (j < len(s) and (s[j].isdigit() or s[j] == ".")):
                continue  # "1.2.3" inside "11.2.3" or "1.2.3.4"
            pre, suf = s[max(0, i - 24):i], s[j:j + 8]
            if len(_LETTER.findall(pre)) < 3:
                continue
            counts.setdefault((pre, suf), set()).add(v)
    best = sorted(((len(vs), -len(pre), pre, suf) for (pre, suf), vs in counts.items()
                   if len(vs) >= 2 and len(vs) * 2 >= len(rels)), reverse=True)
    if not best:
        return None
    _n, _l, pre, suf = best[0]
    return pre, suf


def _object_sets(rel: dict) -> list[set[str]] | None:
    """The string set of each binary of a release row, or None for a row extracted without them."""
    if "objects" not in rel:
        return None
    strings = rel["strings"]
    return [{strings[i] for i in obj} for obj in rel["objects"]]


def _raw_files(work) -> list[Path]:
    """One extraction per project in a work directory: the newest one (older files carry other inputs' keys, or
    no key at all from before keys were kept)."""
    best: dict[str, Path] = {}
    for p in sorted((Path(work) / "raw").glob("*.json.xz")):
        stem = p.name[:-len(".json.xz")]
        project = re.sub(r"\.[0-9a-f]{16}$", "", stem)
        cur = best.get(project)
        if cur is None or (p.stat().st_mtime, p.name) > (cur.stat().st_mtime, cur.name):
            best[project] = p
    return [best[k] for k in sorted(best)]


def load_raws(works) -> dict[str, list[dict]]:
    """Projects' releases from one or more work directories; a project in several (its libraries in one, its
    programs in another) gets each release's strings merged by version."""
    merged: dict[str, dict[str, set[str]]] = {}
    for work in works:
        for p in _raw_files(work):
            with lzma.open(p, "rt", encoding="utf-8") as f:
                d = json.load(f)
            per = merged.setdefault(d["project"], {})
            for r in d["releases"]:
                per.setdefault(r["version"], set()).update(r["strings"])
    return {name: [{"version": v, "strings": sorted(s)} for v, s in sorted(per.items())]
            for name, per in merged.items()}


def load_units(works, origin: dict | None = None) -> dict[str, tuple[str, list[dict]]]:
    """Rule units: each project's releases per work directory, keyed by the rule's identifier suffix. A project's
    libraries and its programs (two work directories) are packaged in different releases, so each gets its own
    rule (``kb_xz``, ``kb_xz_bin2``) under the same identity, instead of one history that alternates."""
    units: dict[str, tuple[str, list[dict]]] = {}
    for i, work in enumerate(works):
        for p in _raw_files(work):
            with lzma.open(p, "rt", encoding="utf-8") as f:
                d = json.load(f)
            key = d["project"] if d["project"] not in units else f"{d['project']}@{i + 1}"
            units[key] = (d["project"], d["releases"])
            if origin is not None:
                origin[key] = i  # index of the work directory the unit came from
    return units


def build(sources, work, pack: Path, out: Path, exclude: str | None = None, program_work=()) -> int:
    """``work``: library work directories; ``program_work``: program work directories (kb_program_sources.py).

    A static program carries copies of the libraries it links (busybox-static holds glibc's strings), so a
    library's strings are counted unique among the libraries only, and a program's rule never uses a string another
    project's library has."""
    drop = re.compile(exclude, re.I) if exclude else None
    works = list(work) if isinstance(work, (list, tuple)) else [work]
    prog_works = list(program_work)
    srcs = sources if isinstance(sources, (list, tuple)) else [sources]
    origin: dict[str, int] = {}
    units = load_units(works + prog_works, origin)
    prog_units = {u for u, i in origin.items() if i >= len(works)}
    raws = {}  # project -> every release of every unit (name screens are per project)
    lib_strs: dict[str, set[str]] = {}
    prog_strs: dict[str, set[str]] = {}
    for unit, (name, rels) in units.items():
        raws.setdefault(name, []).extend(rels)
        bucket = prog_strs if unit in prog_units else lib_strs
        acc = bucket.setdefault(name, set())
        for r in rels:
            acc.update(r["strings"])
    df_lib: dict[str, int] = {}
    for strs in lib_strs.values():
        for s in strs:
            df_lib[s] = df_lib.get(s, 0) + 1
    df_prog: dict[str, int] = {}
    for strs in prog_strs.values():
        for s in strs:
            df_prog[s] = df_prog.get(s, 0) + 1

    def dfv(unit: str, name: str, s: str) -> int:
        """How many projects a candidate string of this unit counts as occurring in (MAX_DF + 1: never usable)."""
        if unit not in prog_units:
            return df_lib.get(s, 0)
        other_libs = df_lib.get(s, 0) - (1 if s in lib_strs.get(name, ()) else 0)
        return MAX_DF + 1 if other_libs else df_prog.get(s, 0)
    sources_p: dict[str, list] = {}
    for s in srcs:
        if Path(s).exists():
            for name, rels in json.loads(Path(s).read_text(encoding="utf-8"))["projects"].items():
                sources_p.setdefault(name, []).extend(rels)
    meta = {}
    con = sqlite3.connect(Path(pack).resolve().as_uri() + "?mode=ro", uri=True)
    for name, cpe, lic, supplier in con.execute("SELECT name, cpe, license, supplier FROM projects"):
        meta[name] = {"cpe": cpe, "license": lic, "supplier": supplier}
    con.close()
    per_proj: dict[str, set[str]] = {name: lib_strs.get(name, set()) | prog_strs.get(name, set()) for name in raws}
    from firmbom.analyze.rules.index import load_database
    from firmbom.compose.compose import _base
    db = load_database(None, "")
    sig_ids = set(db.signatures) - yara_made(db)  # never extend an identity a (bundled, earlier) rule file made
    sig_index = signature_index(db)
    # name spellings per project; a spelling that is a common word in other projects' strings ("file") names nothing
    tokens_of = {name: name_tokens(name) | package_tokens(d["name"].split("_")[0] for r in sources_p.get(name, [])
                                                          for d in r.get("debs", []))
                 for name in raws}
    wanted = {t for ts in tokens_of.values() for t in ts}
    tok_df: dict[str, int] = {}
    for name in raws:
        words: set[str] = set()
        for s in per_proj[name]:
            for w in _WORD.findall(s.lower()):
                words.add(w)
                words.update(_SUBWORD.split(w))
        for t in words & wanted:
            tok_df[t] = tok_df.get(t, 0) + 1
    common = max(5, math.ceil(COMMON_TOKEN_SHARE * len(raws)))
    rules, report = [], {"rules": 0, "few_strings": [], "self_check": [], "no_releases": [], "no_name_anchor": [],
                         "bundled_in": {}, "partial": {}, "ambiguous_identity": [], "nameless": [],
                         "self_check_unit": {}}
    chosen: dict[str, tuple[list[str], int, list[str]]] = {}
    for unit in sorted(units):
        name = units[unit][0]
        rels = [r for r in units[unit][1] if r["strings"]]
        if not rels:
            report["no_releases"].append(unit)
            continue
        cnt: dict[str, int] = {}
        for r in rels:
            for s in set(r["strings"]):
                cnt[s] = cnt.get(s, 0) + 1
        df = {s: dfv(unit, name, s) for s in cnt}
        cands = [s for s, c in cnt.items() if df[s] <= MAX_DF and c >= max(1, math.ceil(MIN_SHARE * len(rels)))
                 and _usable(s) and not (drop and drop.search(s)) and not generic_message(s, tokens_of[name])]
        cands.sort(key=lambda s: (df[s], -cnt[s], -len(s), s))
        # name anchors: rare strings that carry the project's own name. Code a project vendors (an HTTP parser
        # inside a client) has rare strings too, but never the host's name
        tokens = {t for t in tokens_of[name] if tok_df.get(t, 0) - 1 < common}
        rsets = [set(r["strings"]) for r in rels]
        named = _cover([s for s in cands if _named(s, tokens)], rsets, MAX_NAMED)
        floor = MIN_MATCH
        if named:
            picked = _cover([s for s in cands if s not in named], rsets, MAX_STRINGS, per_release=MIN_MATCH)
            want = max(MIN_MATCH, len(picked) // 4)
            if len(picked) < MIN_STRINGS:
                report["few_strings"].append(unit)
                continue
        else:
            # no string names the project: only strings no other known project has, and many of them at once
            picked = _cover([s for s in cands if df[s] == 1], rsets, MAX_STRINGS, per_release=NAMELESS_MIN_MATCH)
            floor = NAMELESS_MIN_MATCH
            want = max(NAMELESS_MIN_MATCH, len(picked) // 2)
            if len(picked) < NAMELESS_MIN_STRINGS:
                report["no_name_anchor"].append(unit)
                continue
        sp, sn = set(picked), set(named)
        # self-check: n = what SELF_SHARE of the releases hold (never below the floor); the rule must then match
        # at least SELF_SHARE of the releases (old or reworked releases may fall out; the report lists them).
        # A rule is matched one file at a time, so a release holds it only when one binary of it does: a name
        # anchor in one binary and the other strings in another match neither. Rows extracted before objects were
        # recorded are checked on the release's union, and the report says so
        units_of = [_object_sets(r) for r in rels]
        if any(u is None for u in units_of):
            report["self_check_unit"][unit] = "release (objects not recorded: re-extract)"
            units_of = [[rs] for rs in rsets]
        have = sorted((max((len(sp & o) for o in us if not sn or sn & o), default=0) for us in units_of),
                      reverse=True)
        n = min(want, have[max(0, math.ceil(SELF_SHARE * len(rsets)) - 1)])
        hit = [any(len(sp & o) >= n and (not sn or bool(sn & o)) for o in us) for us in units_of]
        if n < floor or sum(hit) < SELF_SHARE * len(rsets):
            report["self_check"].append(unit)
            continue
        missed = [r["version"] for r, h in zip(rels, hit) if not h]
        if missed:
            report["partial"][unit] = missed
        chosen[unit] = (picked, n, named)
    # cross-check: another project's release that satisfies the whole rule (strings and a name anchor) carries this
    # project's own named strings, so it bundles a copy; the rule stays and the report lists where
    # index: rule string -> the (unit, release) pairs holding it, so each rule looks only at releases that have its
    # strings instead of every release of every project
    wanted_strs = {s for picked, _n, named in chosen.values() for s in (*picked, *named)}
    where: dict[str, list[tuple[str, int]]] = {}
    for u, (_name, rels) in units.items():
        for j, r in enumerate(rels):
            for s in wanted_strs.intersection(r["strings"]):
                where.setdefault(s, []).append((u, j))
    for unit, (picked, n, named) in sorted(chosen.items()):
        name = units[unit][0]
        hits: dict[tuple[str, int], int] = {}
        for s in picked:
            for uj in where.get(s, ()):
                hits[uj] = hits.get(uj, 0) + 1
        anchored = {uj for s in named for uj in where.get(s, ())}
        matched = {u for uj, c in hits.items() if c >= n and (not named or uj in anchored)
                   for u in (uj[0],) if units[u][0] != name}
        lib_clash = sorted({units[u][0] for u in matched if u not in prog_units})
        clash = sorted({units[u][0] for u in matched})
        if lib_clash and not named:  # nothing names the project, so another library matching is unexplained; a
            report["self_check"].append(unit)  # program matching holds a static copy (busybox-static: glibc)
            continue
        if clash:
            report["bundled_in"][unit] = clash
        if not named:
            report["nameless"].append(unit)
        rels = [r for r in units[unit][1] if r["strings"]]
        tpl = _template(rels)
        m = meta.get(name, {})
        suffix = "" if "@" not in unit else "_bin" + unit.rsplit("@", 1)[1]
        ident = "kb_" + re.sub(r"[^A-Za-z0-9_]", "_", name) + suffix
        lines = [f"rule {ident} {{", "  meta:"]
        known = name if name in sig_ids else sig_index.get(_base(name))
        if known == AMBIGUOUS:  # the name spells two firmbom projects (procps: legacy or procps-ng): a third
            report["ambiguous_identity"].append(unit)  # identity would duplicate one of them
            continue
        if known:  # firmbom already knows the project: the rule's hits are that signature's
            lines += [f'    extends = "{_yara_text(known)}"', '    generator = "tools/kb_yara_rules.py"']
        else:
            lines += [f'    name = "{_yara_text(name)}"',
                      f'    license = "{_yara_text(m.get("license") or "NOASSERTION")}"', '    origin = "open-source"',
                      '    generator = "tools/kb_yara_rules.py"', f'    id = "kb:{_yara_text(name)}"']
            if m.get("cpe"):
                lines.append(f'    cpe = "{_yara_text(m["cpe"])}"')
        vstr = None
        if tpl:
            pre, suf = tpl
            lines.append(f'    version = "{_yara_text(re.escape(pre))}(?P<version>\\\\d+(?:\\\\.\\\\d+)+[a-z]?)'
                         f'{_yara_text(re.escape(suf[:1])) if suf[:1] and not suf[:1].isalnum() else ""}"')
            lines.append('    version_strings = "v"')  # only $v0 carries the release, never a $s/$n message
            vstr = pre
        lines.append("  strings:")
        for i, s in enumerate(picked):
            lines.append(f'    $s{i} = "{_yara_text(s)}" ascii')
        for i, s in enumerate(named):
            lines.append(f'    $n{i} = "{_yara_text(s)}" ascii')
        if vstr:
            lines.append(f'    $v0 = "{_yara_text(vstr)}" ascii')
        cond = f"{n} of ($s*)" + (" and any of ($n*)" if named else "") + (" and #v0 >= 0" if vstr else "")
        lines += ["  condition:", f"    {cond}", "}", ""]
        rules.append("\n".join(lines))
    report["rules"] = len(rules)
    head = ("// Generated by tools/kb_yara_rules.py from the fingerprint sources: one rule per project, strings\n"
            "// unique to the project among the sources' projects. Do not edit; regenerate.\n\n")
    out.write_text(head + "\n".join(rules), encoding="utf-8", newline="\n")
    import yara
    yara.compile(filepath=str(out))  # the whole file must compile
    rep = out.with_suffix(".report.json")
    rep.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{out}: {len(rules)} rules; {len(report['few_strings'])} projects with too few unique strings, "
          f"{len(report['self_check'])} failing the self-check, {len(report['no_releases'])} without strings")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("extract")
    e.add_argument("--sources", type=Path, required=True)
    e.add_argument("--cache", type=Path, required=True)
    e.add_argument("--work", type=Path, required=True)
    e.add_argument("--workers", type=int, default=2)
    b = sub.add_parser("build")
    b.add_argument("--sources", type=Path, nargs="+", required=True)
    b.add_argument("--work", type=Path, nargs="+", required=True, help="library work directories")
    b.add_argument("--program-work", type=Path, nargs="*", default=[],
                   help="program work directories (each project's programs get their own rule)")
    b.add_argument("--pack", type=Path, required=True)
    b.add_argument("-o", "--output", type=Path, required=True)
    b.add_argument("--exclude", help="regex (case-insensitive): strings it finds are never rule strings")
    a = ap.parse_args(argv)
    if a.cmd == "extract":
        return extract(a.sources, a.cache, a.work, a.workers)
    return build(a.sources, a.work, a.pack, a.output, a.exclude, a.program_work)


if __name__ == "__main__":
    raise SystemExit(main())
