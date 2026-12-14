"""The sightings a scan handed to the labeler: the detection engine's output, as a file (``firmbom-candidates/1``).

``firmbom scan --dump-candidates FILE`` writes them in the order the labeler received them (that order matters:
owners are placed first, analyst identities last). Comparing two dumps tells a detection change from a labeling
change: when the candidates are the same and the SBOMs differ, the difference is in composition.

    {"format": "firmbom-candidates/1", "firmbom_version": "...", "input": {"name": ..., "sha256": ...},
     "candidates": [{"name": ..., "version": ..., "files": [...], "evidence": [...], ...}, ...]}

``read_candidates`` turns a dump back into ``Candidate`` objects; ``diff_candidates`` compares two (firmbom dev
diff-candidates), and ``firmbom dev compose`` labels a saved dump again.
"""

from __future__ import annotations

import json
from dataclasses import asdict, fields
from pathlib import Path
from typing import Any, Iterable

from .. import __version__
from ..model import Candidate, Evidence

FORMAT = "firmbom-candidates/1"
_EVIDENCE_FIELDS = {f.name for f in fields(Evidence)}
_CANDIDATE_FIELDS = {f.name for f in fields(Candidate)}


def candidate_dict(c: Candidate) -> dict[str, Any]:
    return asdict(c)


def write_candidates(path: Path, candidates: Iterable[Candidate], input_name: str | None = None,
                     input_sha256: str | None = None) -> Path:
    doc = {"format": FORMAT, "firmbom_version": __version__,
           "input": {"name": input_name, "sha256": input_sha256},
           "candidates": [candidate_dict(c) for c in candidates]}
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=1, default=str) + "\n", encoding="utf-8", newline="\n")
    return path


def read_candidates(path: Path) -> list[Candidate]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise ValueError(f"{path}: not a {FORMAT} file")
    out = []
    for raw in doc.get("candidates") or []:
        unknown = set(raw) - _CANDIDATE_FIELDS
        if unknown:
            raise ValueError(f"{path}: candidate {raw.get('name')!r} has unknown fields {sorted(unknown)}")
        kw = dict(raw)
        kw["evidence"] = [Evidence(**{k: v for k, v in e.items() if k in _EVIDENCE_FIELDS})
                          for e in raw.get("evidence") or []]
        out.append(Candidate(**kw))
    return out


def diff_candidates(old: list[Candidate], new: list[Candidate]) -> dict[str, list]:
    """The (name, version) sightings only one side has, and those on both sides whose file count changed."""
    def by_key(cs: list[Candidate]) -> dict[tuple[str, str | None], set[str]]:
        out: dict[tuple[str, str | None], set[str]] = {}
        for c in cs:
            out.setdefault((c.name, c.version), set()).update(c.files)
        return out

    a, b = by_key(old), by_key(new)
    key = lambda k: (k[0], k[1] or "")  # noqa: E731
    return {"removed": [list(k) for k in sorted(set(a) - set(b), key=key)],
            "added": [list(k) for k in sorted(set(b) - set(a), key=key)],
            "files_changed": [[k[0], k[1], len(a[k]), len(b[k])] for k in sorted(set(a) & set(b), key=key)
                              if a[k] != b[k]]}
