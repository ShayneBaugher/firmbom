"""YARA rules as a signature source.

A rule file is ordinary YARA. A rule identifies a component when it matches a file; its ``meta`` says which:

* ``name`` (required): the component name. ``id``: the signature id (default ``yara:<rule identifier>``).
* ``extends``: the id of a signature of ``signatures.json``: the rule's matches are that signature's hits, so a
  rule can widen an existing signature (its CPE, members and compose rules apply unchanged) without restating it.
* ``license`` (default ``NOASSERTION``), ``origin`` (``open-source``, ``proprietary`` or ``unknown``; default
  ``unknown``), ``cpe``, ``purl_type``, ``supplier``, ``type`` (default ``library``), ``title``.
* ``version``: a Python regex searched in the printable string around each matched YARA string (its ``version``
  group, else group 1, is the release). Without it the rule names the component without a version.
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

ENV = "FIRMBOM_YARA_RULES"
BUNDLED = Path(__file__).resolve().parent.parent / "data" / "rules"
SUFFIXES = (".yar", ".yara")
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
    version: re.Pattern | None
    requires_version: bool
    source: str                # the rule file (name only: no machine path in any output)


@dataclass
class RuleSet:
    rules: list[Any]           # compiled yara.Rules, one per rule file
    info: dict[str, RuleInfo] = field(default_factory=dict)  # "<file index>:<identifier>" -> info
    files: list[str] = field(default_factory=list)

    def entries(self) -> list[dict[str, Any]]:
        """Signature entries the rules define (sorted by id; one per id)."""
        out: dict[str, dict[str, Any]] = {}
        for ri in self.info.values():
            if ri.entry is not None:
                out.setdefault(ri.sig, ri.entry)
        return [out[k] for k in sorted(out)]

    def match_data(self, data: bytes) -> list[tuple[str, str | None, int, str]]:
        """(signature id, version, offset, text) for every match, ordered by offset then signature id."""
        found: list[tuple[str, str | None, int, str]] = []
        for idx, m in ((i, m) for i, rules in enumerate(self.rules) for m in rules.match(data=data)):
            ri = self.info.get(f"{idx}:{m.rule}")
            if ri is None:
                continue
            per_rule = []
            for s in m.strings:
                for inst in s.instances:
                    text = _around(data, inst.offset, inst.matched_length)
                    version = None
                    if ri.version is not None:
                        vm = ri.version.search(text)
                        if vm:
                            version = vm.groupdict().get("version") or (vm.group(1) if vm.groups() else None)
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


def _around(data: bytes, offset: int, length: int) -> str:
    """The run of printable bytes holding a match (at most MAX_TEXT characters around it)."""
    lo = offset
    while lo > 0 and offset - lo < MAX_TEXT and _PRINTABLE.match(data, lo - 1):
        lo -= 1
    hi = offset + length
    while hi < len(data) and hi - lo < MAX_TEXT and _PRINTABLE.match(data, hi):
        hi += 1
    return data[lo:hi].decode("latin-1")


def rule_files(paths: Iterable[str | Path]) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            out += sorted(q for q in p.iterdir() if q.suffix.lower() in SUFFIXES and q.is_file())
        elif p.is_file():
            out.append(p)
    seen: set[str] = set()
    uniq = []
    for p in out:
        key = str(p.resolve()).lower()
        if key not in seen:
            seen.add(key)
            uniq.append(p)
    return uniq


def configured_paths() -> list[Path]:
    """The bundled rules, then the files and directories ``FIRMBOM_YARA_RULES`` names."""
    extra = [x for x in os.environ.get(ENV, "").split(os.pathsep) if x.strip()]
    return rule_files([BUNDLED, *extra])


_ORIGINS = ("open-source", "proprietary", "unknown")


def _meta_bool(v: Any) -> bool:
    return v is True or (isinstance(v, str) and v.strip().lower() in ("true", "yes", "1")) or v == 1


def compile_files(files: list[Path], known_ids: Iterable[str] = ()) -> RuleSet | None:
    """Compile the rule files (one YARA namespace per file, so identifiers may repeat across files)."""
    if not files:
        return None
    import yara
    known = set(known_ids)
    compiled = []
    for f in files:
        try:
            compiled.append(yara.compile(filepath=str(f)))
        except yara.Error as exc:
            raise RuleError(f"{f.name}: YARA rules do not compile: {exc}") from exc
    rs = RuleSet(rules=compiled, files=[f.name for f in files])
    for i, (f, rules) in enumerate(zip(files, compiled)):
        for r in rules:
            _register(rs, known, f"{i}:{r.identifier}", r, f.name)
    return rs


def _register(rs: "RuleSet", known: set[str], key: str, r: Any, fname: str) -> None:
    """Record what one compiled rule identifies (nothing for a helper rule without ``name`` or ``extends``)."""
    meta = dict(r.meta)
    where = f"{fname}: rule {r.identifier}"
    vpat = None
    if meta.get("version"):
        try:
            vpat = re.compile(str(meta["version"]))
        except re.error as exc:
            raise RuleError(f"{where}: version regex: {exc}") from exc
    needs = _meta_bool(meta.get("requires_version"))
    ext = meta.get("extends")
    if ext:
        if str(ext) not in known:
            raise RuleError(f"{where}: extends unknown signature {ext!r}")
        rs.info[key] = RuleInfo(r.identifier, str(ext), None, vpat, needs, fname)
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
    rs.info[key] = RuleInfo(r.identifier, sid, entry, vpat, needs, fname)
