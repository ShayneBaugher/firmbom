"""YARA rules as a signature source.

A rule file is ordinary YARA. A rule identifies a component when it matches a file; its ``meta`` says which:

* ``name`` (required): the component name. ``id``: the signature id (default ``yara:<rule identifier>``).
* ``extends``: the id of a signature of ``data/signatures/``: the rule's matches are that signature's hits, so a
  rule can widen an existing signature (its CPE, members and compose rules apply unchanged) without restating it.
* ``license`` (default ``NOASSERTION``), ``origin`` (``open-source``, ``proprietary`` or ``unknown``; default
  ``unknown``), ``cpe``, ``purl_type``, ``supplier``, ``type`` (default ``library``), ``title``.
* ``version``: a Python regex searched in the printable string around each matched YARA string (its ``version``
  group, else group 1, is the release). Without it the rule names the component without a version.
  ``version_strings``: a prefix of string identifiers (``"v"``: ``$v``, ``$v0``, ``$v_banner``) that are the
  version carriers: the version regex is then searched only around matches of those strings. A rule's other
  strings merely identify the component (they may quote another release: "requires OpenVPN 1.5 or higher") and
  never state its release. Without ``version_strings`` every matched string of the rule is searched.
* ``requires_version`` (true/false): the rule reports nothing when no matched string states a release.

The rule's own condition decides whether the file holds the component, so every YARA feature (several strings,
counts, ``pe``/``elf`` modules, offsets) is available. Hits are ordered by offset, so the result depends only on
the file's bytes and the rules.

Rule files come from the bundled ``data/rules`` directory, the pack store (kind ``yara``) and ``--yara-rules``
(environment ``FIRMBOM_YARA_RULES``: files or directories, separated by ``os.pathsep``).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from ...core.yara_files import SUFFIXES, rule_files  # noqa: F401  (moved; bound here for callers)

ENV = "FIRMBOM_YARA_RULES"
BUNDLED = Path(__file__).resolve().parents[2] / "data" / "rules"
MAX_TEXT = 200  # characters of the printable string kept around a match (as signatures.MAX_TEXT)
_PRINTABLE = re.compile(rb"[\x20-\x7e\t]")


class RuleError(Exception):
    """A rule file that cannot be compiled, or a rule whose meta is unusable. The message names both."""


def available() -> bool:
    try:
        import yara  # noqa: F401
    except ImportError:
        return False
    return True


@dataclass(frozen=True)
class RuleInfo:
    identifier: str
    sig: str                   # the signature id its matches are hits of
    entry: dict[str, Any] | None  # a signature entry to register (None when the rule extends an existing one)
    version: tuple[re.Pattern, ...] | None  # meta version, version_1, ...: tried in order
    requires_version: bool
    source: str                # the rule file (name only: no machine path in any output)
    carriers: str | None = None  # meta version_strings: identifier prefix of the strings that carry the version


import contextvars

# the rule files of the scan running in this context, with their digests: (paths joined by os.pathsep, digests).
# Per scan (not a process-wide environment variable, which concurrent scans would share), and the compiled
# database is cached by the digests, so rules replaced in place are compiled again, never run stale
_SCAN_RULES: contextvars.ContextVar[tuple[str, str] | None] = contextvars.ContextVar("firmbom_yara_rules",
                                                                                     default=None)


def set_scan_rules(paths: list[Path], digests: list[str]) -> contextvars.Token:
    return _SCAN_RULES.set((os.pathsep.join(str(p) for p in paths), ",".join(digests)))


def reset_scan_rules(token: contextvars.Token) -> None:
    _SCAN_RULES.reset(token)


def scan_rules() -> tuple[str, str] | None:
    return _SCAN_RULES.get()


MATCH_TIMEOUT_S = 120  # one file (or region) against one rule file
MAX_INSTANCES = 256  # matches of one string examined for a version and its text


class MatchTimeout(Exception):
    """The rules did not finish on one input within MATCH_TIMEOUT_S."""


@dataclass
class RuleSet:
    rules: list[Any]           # compiled yara.Rules, one per rule file
    info: dict[str, RuleInfo] = field(default_factory=dict)  # "<file index>:<identifier>" -> info
    files: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)  # the rule files that compiled (a failing one is left out)
    _combined: Any = field(default=None, repr=False, compare=False)  # all of ``rules`` in one set (built on first use)

    def entries(self) -> list[dict[str, Any]]:
        """Signature entries the rules define (sorted by id; one per id)."""
        out: dict[str, dict[str, Any]] = {}
        for ri in self.info.values():
            if ri.entry is not None:
                out.setdefault(ri.sig, ri.entry)
        return [out[k] for k in sorted(out)]

    def _matches(self, data: bytes) -> list:
        """(file index, match) of every rule that matches ``data``, in the order of the rule files and, within a
        file, the order YARA reports them. One pass of one compiled set over the data (each rule file is a
        namespace of it) instead of one pass per rule file: the matches are the same, a pass is the cost of the
        data's size, and a scan of a firmware image made one per file per rule file. Without the combined set (it
        does not compile, or a rule file times out) each file is matched on its own."""
        import yara
        if self._combined is None:
            try:
                self._combined = yara.compile(filepaths={f"n{i}": p for i, p in enumerate(self.paths)}) \
                    if len(self.paths) == len(self.rules) else False
            except yara.Error:
                self._combined = False
        if self._combined:
            try:
                got = [(int(m.namespace[1:]), m) for m in self._combined.match(data=data, timeout=MATCH_TIMEOUT_S)]
                got.sort(key=lambda t: t[0])  # (stable: YARA's own order within a file)
                return got
            except yara.TimeoutError:
                pass  # which file is slow is told by matching them one by one (and raising for it)
        matches = []
        for i, rules in enumerate(self.rules):
            try:
                matches += [(i, m) for m in rules.match(data=data, timeout=MATCH_TIMEOUT_S)]
            except yara.TimeoutError as exc:
                raise MatchTimeout(f"YARA rules {self.files[i] if i < len(self.files) else i} took over "
                                   f"{MATCH_TIMEOUT_S} s") from exc
        return matches

    def match_data(self, data: bytes) -> list[tuple[str, str | None, int, str]]:
        """(signature id, version, offset, text) for every match, ordered by offset then signature id. Raises
        MatchTimeout when the rules take longer than MATCH_TIMEOUT_S on the data (the caller records it)."""
        found: list[tuple[str, str | None, int, str]] = []
        matches = self._matches(data)
        for idx, m in matches:
            ri = self.info.get(f"{idx}:{m.rule}")
            if ri is None:
                continue
            per_rule = []
            for s in m.strings:
                for inst in s.instances[:MAX_INSTANCES]:  # bounded work per string: the first ones decide
                    text = _around(data, inst.offset, inst.matched_length)
                    version = None
                    carrier = ri.carriers is None or s.identifier.lstrip("$").startswith(ri.carriers)
                    for vp in (ri.version or ()) if carrier else ():
                        for vm in vp.finditer(text):
                            gd = vm.groupdict()
                            grp = "version" if "version" in gd else (1 if vm.groups() else 0)
                            version = vm.group(grp) if grp else None
                            if version and cites_other_release(text, vm.start(grp), vm.end(grp)):
                                version = None  # "requires OpenVPN 1.5 or higher": another release, not this one
                                continue
                            if version:
                                break
                        if version:
                            break
                    per_rule.append((inst.offset, version, text))
            per_rule.sort(key=lambda t: (t[0], t[1] or "", t[2]))
            if ri.requires_version and not any(v for _, v, _ in per_rule):
                continue
            versioned = [t for t in per_rule if t[1]]
            if versioned:
                found += [(ri.sig, v, off, text) for off, v, text in versioned]
            elif per_rule:
                off, _, text = per_rule[0]
                found.append((ri.sig, None, off, text))
            else:  # a condition without strings (a module test): the file as a whole
                found.append((ri.sig, None, 0, f"yara rule {m.rule}"))
        found.sort(key=lambda t: (t[2], t[0], t[1] or ""))
        return found


# Words that make a release number a statement about some other release of the component (a message of a program
# that quotes the release it needs at its peer, a compatibility note, a changelog line), never its own.
_CITES_BEFORE = re.compile(
    r"(?:requires?|required|needs?|needed|since|before|prior\s+to|older\s+than|newer\s+than|later\s+than|"
    r"compatible\s+with|compatibility\s+with|incompatible\s+with|upgrade\s+to|downgrade\s+to|introduced\s+in|"
    r"added\s+in|deprecated\s+(?:in|since)|removed\s+in|changed\s+in|supported\s+(?:by|in|since)|at\s+least|"
    r"minimum|>=|<=)\W*(?:[\w+.-]+\W+){0,2}$", re.I)
_CITES_AFTER = re.compile(r"\W{0,2}(?:or|and)\s+(?:higher|later|newer|above|greater|up|older|lower|earlier|below)\b"
                          r"|\+(?![\w.])|\s*\(or\s+(?:higher|later|newer)"
                          r"|\s+(?:requires?|required|introduced|deprecated|obsolete|supports?|no\s+longer|is\s+(?:deprecated|obsolete|required|not))\b", re.I)


# a change one of the project's releases made ("was dropped in syslog-ng 3.13", "starting with syslog-ng 3.22",
# "support ... was removed in 2.0"): the release the message tells about, not the one that prints it
_CHANGELOG_BEFORE = re.compile(
    r"(?:\b(?:dropp?ed|removed|deprecated|introduced|added|changed|renamed|obsoleted?|unsupported|discontinued)\b"
    r"[^.;:!?]{0,60}?\b(?:in|since)\s+|\b(?:starting\s+(?:with|from|in)|as\s+of)\s+)"
    r"(?:version\s+)?(?:[A-Za-z][\w+-]*\s+){0,2}v?$", re.I)
# a comment line saying something about a release ("# barebox v2014.11.0) is booted"): prose of a script or a
# default environment, not a banner (a generated file's "# written by isc-dhcp-4.4.1" says nothing more)
_STATEMENT_AFTER = re.compile(r"\)?\s+(?:is|are|was|were|has|have|can|cannot|will|would|should|does|did|needs?|may|"
                              r"must)\b", re.I)


def release_in_passing(text: str, start: int, end: int) -> bool:
    """The release at ``text[start:end]`` is mentioned in passing: in a note of what some release changed, or in a
    comment line that makes a statement about it."""
    if _CHANGELOG_BEFORE.search(text[max(0, start - 100):start]):
        return True
    line = text.lstrip()
    return line.startswith("#") and not line.startswith("#!") and bool(_STATEMENT_AFTER.match(text, end))


def cites_other_release(text: str, start: int, end: int) -> bool:
    """The release number at ``text[start:end]`` is one the text only cites ("requires OpenVPN 1.5 or higher",
    "since 2.1", "compatible with 3.0"): the words just before or after it say so."""
    return bool(_CITES_BEFORE.search(text[max(0, start - 40):start]) or _CITES_AFTER.match(text, end)
                or release_in_passing(text, start, end))


def _around(data: bytes, offset: int, length: int) -> str:
    """The run of printable bytes holding a match (at most MAX_TEXT characters around it)."""
    lo = offset
    while lo > 0 and offset - lo < MAX_TEXT and _PRINTABLE.match(data, lo - 1):
        lo -= 1
    hi = offset + length
    while hi < len(data) and hi - lo < MAX_TEXT and _PRINTABLE.match(data, hi):
        hi += 1
    return data[lo:hi].decode("latin-1")


def configured_paths() -> list[Path]:
    """The bundled rules, then the files and directories ``FIRMBOM_YARA_RULES`` names."""
    extra = [x for x in os.environ.get(ENV, "").split(os.pathsep) if x.strip()]
    return rule_files([BUNDLED, *extra])


_ORIGINS = ("open-source", "proprietary", "unknown")


def _meta_bool(v: Any) -> bool:
    return v is True or (isinstance(v, str) and v.strip().lower() in ("true", "yes", "1")) or v == 1



def check_pack_file(path: Path) -> None:
    """A YARA pack compiles against the signature ids (``packs.read_pack``'s ``yara_check``): ValueError when it
    does not. Without the yara module nothing is checked."""
    if not available():
        return
    from .index import load_database
    try:
        compile_files([path], base_ids(load_database(None, "")))
    except RuleError as exc:
        raise ValueError(str(exc)) from exc

def base_ids(db) -> set[str]:
    """The ids of a database's own signatures (data/signatures/), without those its rule files defined: a rule file
    is checked against these, so a newer copy of a rule set (a store pack) may reuse the bundled set's ids."""
    made = {ri.sig for ri in db.yara.info.values() if ri.entry} if db.yara is not None else set()
    return set(db.signatures) - made


def compile_files(files: list[Path], known_ids: Iterable[str] = (), problems: list | None = None) -> RuleSet | None:
    """Compile the rule files (one YARA namespace per file, so identifiers may repeat across files).

    Without ``problems`` any bad file or rule raises RuleError (``firmbom yara check``). With it, a file that does
    not compile or a rule with bad meta is recorded there and left out, and the other rules still run."""
    if not files:
        return None
    import yara
    known = set(known_ids)
    compiled, names = [], []
    for f in files:
        try:
            compiled.append(yara.compile(filepath=str(f)))
            names.append(f)
        except yara.Error as exc:
            err = RuleError(f"{f.name}: YARA rules do not compile: {exc}")
            if problems is None:
                raise err from exc
            problems.append({"id": None, "error": str(err)})
    if not compiled:
        return None
    rs = RuleSet(rules=compiled, files=[f.name for f in names], paths=[str(f) for f in names])
    defined: dict[str, list[str]] = {}  # signature id -> the keys of the rules (of one file) that define it
    for i, (f, rules) in enumerate(zip(names, compiled)):
        for r in rules:
            key = f"{i}:{r.identifier}"
            try:
                _register(rs, known, key, r, f.name)
            except RuleError as exc:
                if problems is None:
                    raise
                problems.append({"id": None, "error": str(exc)})
                continue
            ri = rs.info.get(key)
            if ri is not None and ri.entry is not None:
                # a later file that defines the same id replaces the earlier file's rules for it (a store pack's
                # newer copy of the bundled rule set); within one file several rules may define one id (a
                # project's library rule and its program rule)
                prev = defined.get(ri.sig, [])
                if prev and prev[0].split(":", 1)[0] != str(i):
                    for old in prev:
                        del rs.info[old]
                    prev = []
                defined[ri.sig] = prev + [key]
    return rs


# Python regex constructs YARA's regex dialect lacks: lookaround, inline flags, backreferences, named references
_UNTRANSLATABLE = re.compile(r"\(\?[=!<]|\(\?[aiLmsux-]+[:)]|\\[1-9]|\(\?P=|\\[AZz]|\[\^?\]|\\[pP]\{|\{,\d")


def to_yara_regex(py: str) -> str | None:
    """A Python pattern in YARA's regex dialect, or None when it uses something YARA does not have. Named and
    non-capturing groups become plain groups; ``/`` is escaped. The translation never widens what matches except
    that YARA scans bytes, not one extracted string at a time."""
    if _UNTRANSLATABLE.search(py):
        return None
    out = re.sub(r"\(\?P<\w+>", "(", py)
    out = out.replace("(?:", "(")
    if "(?" in out:
        return None
    out = re.sub(r"(?<!\\)/", r"\\/", out)
    # YARA requires a quantifier's bounds to be at most 32767 and has no possessive or lazy-after-brace forms
    if re.search(r"\{\d{6,}", out) or re.search(r"[*+?}]\+", out):
        return None
    return out


def _yara_str(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def export_signatures(db) -> tuple[str, dict[str, int]]:
    """YARA rules for the signatures whose version patterns translate (one rule per signature, its patterns as
    regex strings, any of them). Each rule ``extends`` its signature, so loading the file back into firmbom feeds
    the same signature; other YARA tools see the name, CPE and licence in the meta. Returns (text, counts)."""
    import yara
    rules, counts = [], {"signatures": 0, "exported": 0, "untranslatable": 0, "no_patterns": 0}
    for sid, sig in sorted(db.signatures.items()):
        if sid.startswith("yara:"):
            continue
        counts["signatures"] += 1
        if not sig.patterns:
            counts["no_patterns"] += 1
            continue
        strs = []
        for p in sig.patterns:
            y = to_yara_regex(p.pattern)
            if y is None:
                strs = []
                break
            strs.append(y)
        ident = "fb_" + re.sub(r"[^A-Za-z0-9_]", "_", sid)
        text = None
        if strs:
            meta = [f'extends = "{_yara_str(sid)}"', f'name = "{_yara_str(sig.name)}"',
                    f'license = "{_yara_str(sig.license)}"', f'origin = "{sig.origin}"']
            if sig.cpe:
                meta.append(f'cpe = "{_yara_str(sig.cpe)}"')
            for i, p in enumerate(sig.patterns):
                meta.append(f'version{"" if i == 0 else f"_{i}"} = "{_yara_str(p.pattern)}"')
            if sig.requires_version:
                meta.append('requires_version = "true"')
            body = "\n".join(f"    $p{i} = /{y}/" for i, y in enumerate(strs))
            text = (f"rule {ident} {{\n  meta:\n" + "\n".join(f"    {m}" for m in meta)
                    + f"\n  strings:\n{body}\n  condition:\n    any of them\n}}\n")
            try:
                yara.compile(source=text)
            except yara.Error:
                text = None
        if text is None:
            counts["untranslatable"] += 1
            continue
        counts["exported"] += 1
        rules.append(text)
    head = ("// firmbom signatures exported as YARA rules (firmbom yara export). Each rule extends the firmbom\n"
            "// signature of the same id; meta.version is the Python pattern that extracts the release.\n\n")
    return head + "\n".join(rules), counts


def _register(rs: "RuleSet", known: set[str], key: str, r: Any, fname: str) -> None:
    """Record what one compiled rule identifies (nothing for a helper rule without ``name`` or ``extends``)."""
    meta = dict(r.meta)
    where = f"{fname}: rule {r.identifier}"
    vkeys = sorted((k for k in meta if re.fullmatch(r"version(?:_\d+)?", k) and meta[k]),
                   key=lambda k: int(k[8:] or 0) if k != "version" else -1)
    pats = []
    for k in vkeys:
        try:
            pats.append(re.compile(str(meta[k])))
        except re.error as exc:
            raise RuleError(f"{where}: {k} regex: {exc}") from exc
    vpat = tuple(pats) or None
    needs = _meta_bool(meta.get("requires_version"))
    carriers = str(meta["version_strings"]).lstrip("$") if meta.get("version_strings") else None
    ext = meta.get("extends")
    if ext:
        if str(ext) not in known:
            raise RuleError(f"{where}: extends unknown signature {ext!r}")
        rs.info[key] = RuleInfo(r.identifier, str(ext), None, vpat, needs, fname, carriers)
        return
    if not meta.get("name"):
        return  # a helper rule (used by other rules' conditions): names no component
    origin = str(meta.get("origin") or "unknown")
    if origin not in _ORIGINS:
        raise RuleError(f"{where}: origin {origin!r} not one of {_ORIGINS}")
    sid = str(meta.get("id") or f"yara:{r.identifier}")
    if sid in known:
        raise RuleError(f"{where}: id {sid!r} is a signature of signatures.json (use extends)")
    entry = {"id": sid, "name": str(meta["name"]), "license": str(meta.get("license") or "NOASSERTION"),
             "origin": origin, "yara": True}
    for k in ("cpe", "purl_type", "supplier", "type", "title", "category"):
        if meta.get(k):
            entry[k] = str(meta[k])
    rs.info[key] = RuleInfo(r.identifier, sid, entry, vpat, needs, fname, carriers)
