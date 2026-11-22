"""Signature database: loads ``data/signatures.json`` and scans extracted strings.

Each entry has regex ``patterns`` that are searched in single strings. A pattern
may contain a named group ``version``. ``anchors`` are plain substrings: a string
is only tried against an entry when it contains one of them (entries without
anchors are tried on every string). ``file_hints`` are basename substrings used by
detectors to raise confidence. ``requires_version`` drops hits without a version.
"""

from __future__ import annotations

import json
import logging
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Iterable

log = logging.getLogger("firmbom.signatures")

DATA_FILE = Path(__file__).resolve().parent.parent / "data" / "signatures.json"
ORIGINS = ("open-source", "proprietary", "unknown")
MAX_TEXT = 200


@dataclass(frozen=True)
class Hit:
    sig: str
    version: str | None
    offset: int
    text: str


@dataclass
class Signature:
    id: str
    name: str
    supplier: str | None
    cpe: str | None
    purl_type: str | None
    license: str
    type: str
    category: str | None
    origin: str
    patterns: list[re.Pattern] = field(repr=False)
    anchors: list[str]
    file_hints: list[str]
    requires_version: bool
    markers: list[str] = field(default_factory=list)
    markers_min: int = 2


def _str_list(value, key: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise ValueError(f"{key} must be a list of strings")
    return [x for x in value if x]


def _build(entry: dict, problems: list[dict]) -> Signature:
    if not isinstance(entry, dict):
        raise ValueError("entry is not an object")
    for key in ("id", "name", "license", "origin", "patterns"):
        if key not in entry:
            raise ValueError(f"missing {key}")
    sid = entry["id"]
    if not isinstance(sid, str) or not sid:
        raise ValueError("id must be a non-empty string")
    origin = entry["origin"]
    if origin not in ORIGINS:
        raise ValueError(f"origin {origin!r} not one of {ORIGINS}")
    raw_patterns = _str_list(entry["patterns"], "patterns")
    compiled: list[re.Pattern] = []
    for p in raw_patterns:
        try:
            compiled.append(re.compile(p))
        except re.error as exc:
            problems.append({"id": sid, "pattern": p, "error": str(exc)})
    if not compiled:
        raise ValueError("no valid patterns")
    return Signature(
        id=sid,
        name=str(entry["name"]),
        supplier=entry.get("supplier"),
        cpe=entry.get("cpe") or None,
        purl_type=entry.get("purl_type") or None,
        license=str(entry["license"]),
        type=str(entry.get("type") or "library"),
        category=entry.get("category"),
        origin=origin,
        patterns=compiled,
        anchors=_str_list(entry.get("anchors"), "anchors"),
        file_hints=[h.lower() for h in _str_list(entry.get("file_hints"), "file_hints")],
        requires_version=bool(entry.get("requires_version", False)),
        markers=_str_list(entry.get("markers"), "markers"),
        markers_min=max(2, int(entry.get("markers_min", 2))),
    )


def _version(m: re.Match) -> str | None:
    if "version" in m.re.groupindex:
        return m.group("version") or None
    return None


class Database:
    """Compiled signatures plus the anchor index used to preselect strings."""

    def __init__(self, entries: Iterable[dict]):
        self.signatures: dict[str, Signature] = {}
        # problems: invalid entries and invalid regexes, recorded instead of raised
        self.problems: list[dict] = []
        for entry in entries:
            try:
                sig = _build(entry, self.problems)
            except (ValueError, TypeError) as exc:
                ident = entry.get("id") if isinstance(entry, dict) else None
                self.problems.append({"id": ident, "error": str(exc)})
                continue
            if sig.id in self.signatures:
                self.problems.append({"id": sig.id, "error": "duplicate id"})
                continue
            self.signatures[sig.id] = sig
        owners: dict[str, list[str]] = {}
        unanchored: list[str] = []
        for sig in self.signatures.values():
            if not sig.anchors:
                unanchored.append(sig.id)
            for anchor in sig.anchors:
                owners.setdefault(anchor, []).append(sig.id)
        self._unanchored = tuple(sorted(unanchored))
        # The regex reports the longest anchor starting at each position; shorter
        # anchors that are prefixes of it are added through this map.
        self._anchor_ids: dict[str, tuple[str, ...]] = {
            a: tuple(sorted({sid for b, sids in owners.items() if a.startswith(b) for sid in sids}))
            for a in owners
        }
        self._anchor_re: re.Pattern | None = None
        if owners:
            self._anchor_re = re.compile(_trie_regex(owners))
            self._anchor_la = re.compile("(?=(" + _trie_regex(owners) + "))")
        # Presence markers: distinctive identifiers (function names, error texts) of a component.
        # Enough distinct markers in one blob report the component without a version.
        self._marker_ids: dict[str, list[str]] = {}
        for sig in self.signatures.values():
            for mk in sig.markers:
                self._marker_ids.setdefault(mk, []).append(sig.id)
        self._marker_re: re.Pattern | None = None
        if self._marker_ids:
            self._marker_re = re.compile(_trie_regex(self._marker_ids))
        self._aho = None
        try:  # Aho-Corasick (C) when available: one pass for anchors and markers
            import ahocorasick

            aho = ahocorasick.Automaton()
            for w in set(owners) | set(self._marker_ids):
                aho.add_word(w, w)
            if len(aho):
                aho.make_automaton()
                self._aho = aho
        except ImportError:
            pass

    def __len__(self) -> int:
        return len(self.signatures)

    def scan(self, strings: Iterable[tuple[int, str]]) -> list[Hit]:
        hits: list[Hit] = []
        seen_markers: dict[str, dict[str, int]] = {}
        marker_re = self._marker_re
        marker_ids = self._marker_ids
        anchor_re = self._anchor_re
        anchor_ids = self._anchor_ids
        signatures = self.signatures
        unanchored = self._unanchored
        items = [(o, t) for o, t in strings if t]
        if not items:
            return hits
        # One regex pass over all strings joined by NUL (strings never contain NUL) is far
        # cheaper than a regex call per string; matches are mapped back by position.
        joined = "\x00".join(t for _, t in items)
        starts: list[int] = []
        pos = 0
        for _, t in items:
            starts.append(pos)
            pos += len(t) + 1
        cand_at: dict[int, set[str]] = {}
        if self._aho is not None:
            for end, word in self._aho.iter(joined):
                i = bisect_right(starts, end - len(word) + 1) - 1
                if word in anchor_ids:
                    cand_at.setdefault(i, set()).update(anchor_ids[word])
                if word in marker_ids and _bounded(joined, end - len(word) + 1, end + 1, word):
                    for sid in marker_ids[word]:
                        seen_markers.setdefault(sid, {}).setdefault(word, items[i][0])
            anchor_re = marker_re = None
        if anchor_re is not None:
            for m in self._anchor_la.finditer(joined):  # lookahead: every start position, overlaps kept
                i = bisect_right(starts, m.start()) - 1
                cand_at.setdefault(i, set()).update(anchor_ids[m.group(1)])
        if marker_re is not None:
            for mm in marker_re.finditer(joined):
                if not _bounded(joined, mm.start(), mm.end(), mm.group(0)):
                    continue
                i = bisect_right(starts, mm.start()) - 1
                for sid in marker_ids.get(mm.group(0), ()):
                    seen_markers.setdefault(sid, {}).setdefault(mm.group(0), items[i][0])
        indices: Iterable[int] = range(len(items)) if unanchored else sorted(cand_at)
        for i in indices:
            offset, text = items[i]
            cand: Iterable[str] | None = cand_at.get(i)
            if unanchored:
                cand = unanchored if cand is None else {*cand, *unanchored}
            if not cand:
                continue
            for sid in cand:
                sig = signatures[sid]
                for pat in sig.patterns:
                    m = pat.search(text)
                    if m is None:
                        continue
                    version = _version(m)
                    if sig.requires_version and version is None:
                        continue
                    hits.append(Hit(sid, version, offset, m.group(0)[:MAX_TEXT]))
                    break
        found = {h.sig for h in hits}
        for sid, mk in seen_markers.items():
            sig = signatures[sid]
            if sid in found or len(mk) < sig.markers_min:
                continue
            first = min(mk.values())
            hits.append(Hit(sid, None, first, ("markers: " + ", ".join(sorted(mk)))[:MAX_TEXT]))
        return hits


def _trie_regex(words: Iterable[str]) -> str:
    """Regex matching the longest of ``words`` at a position, built as a prefix trie.

    A trie keeps the per-position cost near the length of the shared prefix instead
    of the number of words, which matters when scanning millions of strings.
    """
    root: dict = {}
    for word in words:
        node = root
        for ch in word:
            node = node.setdefault(ch, {})
        node[""] = {}

    def render(node: dict) -> str:
        ends = "" in node
        children = sorted(ch for ch in node if ch != "")
        if not children:
            return ""
        alts = "|".join(re.escape(ch) + render(node[ch]) for ch in children)
        return "(?:" + alts + ")" + ("?" if ends else "")

    return render(root)


@lru_cache(maxsize=None)
def load_database(path: str | None = None) -> Database:
    """Load and compile a signature file (default: the packaged data pack)."""
    src = Path(path) if path else DATA_FILE
    try:
        data = json.loads(src.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"cannot load signature data {src}: {exc}") from exc
    if not isinstance(data, list):
        raise RuntimeError(f"signature data {src} must be a JSON list")
    db = Database(data)
    for problem in db.problems:
        log.warning("signature problem: %s", problem)
    return db


def get_database() -> Database:
    return load_database(None)


def _bounded(text: str, start: int, end: int, word: str) -> bool:
    """A marker counts only where an identifier starts: "f_open" inside "nf_open" is not FatFs. On the right
    only a letter breaks it, so "esp_timer" still matches "esp_timer_create" and "IDLE" matches "IDLE0"."""
    if word[:1].isalnum() and start > 0 and (text[start - 1].isalnum() or text[start - 1] == "_"):
        return False
    if word[-1:].isalpha() and end < len(text) and text[end].isalpha():
        return False
    return True


def scan_strings(strings: list[tuple[int, str]]) -> list[Hit]:
    """Run every signature over ``(offset, text)`` pairs and return the hits."""
    return get_database().scan(strings)
