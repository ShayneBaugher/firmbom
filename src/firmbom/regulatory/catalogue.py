"""Control catalogues: the reviewed data files under ``firmbom/data/regulatory``, one per framework.

Each file holds the framework's identity (name, version, source), a review status, and its controls. A control
names the clause it comes from, a paraphrase of the requirement, and how firmbom can judge it:

- ``scan``: the rules named in the control decide it (the control is about something the scan sees);
- ``partial``: the rules see part of the control; when they all pass the control still needs manual evidence;
- ``manual``: no rule can see the control; it always needs manual evidence.

``validate`` checks a file against that shape and against the rule registry, so a catalogue that names an
unknown rule, or claims automatic judgement with no rule, fails the tests.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "regulatory"
JUDGEMENTS = ("scan", "partial", "manual")
_TOP = {"framework", "title", "version", "catalogue_version", "source", "source_version", "source_url",
        "review_status", "controls"}
_CONTROL = {"id", "clause", "title", "requirement", "judgement", "rules", "manual_evidence", "verified",
            "verified_against"}
REVIEW_STATUSES = ("verified-public-text", "partially-verified", "unverified")
_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]*$")


def validate(doc: Any, known_rules: set[str], origin: str = "catalogue") -> list[str]:
    """The list of problems with one catalogue document; an empty list means it is valid."""
    errs: list[str] = []
    if not isinstance(doc, dict):
        return [f"{origin}: not a JSON object"]
    missing = _TOP - set(doc)
    extra = set(doc) - _TOP
    if missing:
        errs.append(f"{origin}: missing keys {sorted(missing)}")
    if extra:
        errs.append(f"{origin}: unknown keys {sorted(extra)}")
    fw = doc.get("framework")
    if not isinstance(fw, str) or not _SLUG.match(fw):
        errs.append(f"{origin}: framework must be a lower-case slug, got {fw!r}")
    for k in ("title", "version", "catalogue_version", "review_status"):
        if not isinstance(doc.get(k), str) or not doc.get(k, "").strip():
            errs.append(f"{origin}: {k} must be a non-empty string")
    src = doc.get("source")
    if not isinstance(src, dict) or not isinstance(src.get("title"), str) \
            or not str(src.get("url", "")).startswith("https://"):
        errs.append(f"{origin}: source needs a title and an https url")
    if not isinstance(doc.get("source_version"), str) or not doc.get("source_version", "").strip():
        errs.append(f"{origin}: source_version must be a non-empty string")
    if not str(doc.get("source_url", "")).startswith("https://"):
        errs.append(f"{origin}: source_url must be an https url")
    if doc.get("review_status") not in REVIEW_STATUSES:
        errs.append(f"{origin}: review_status must be one of {REVIEW_STATUSES}")
    controls = doc.get("controls")
    if not isinstance(controls, list) or not controls:
        return errs + [f"{origin}: controls must be a non-empty list"]
    seen: set[str] = set()
    for i, c in enumerate(controls):
        where = f"{origin} control {i}"
        if not isinstance(c, dict):
            errs.append(f"{where}: not an object")
            continue
        cid = c.get("id")
        where = f"{origin} {cid or i}"
        if set(c) != _CONTROL:
            errs.append(f"{where}: keys must be exactly {sorted(_CONTROL)}")
        if not isinstance(cid, str) or not cid:
            errs.append(f"{where}: id missing")
        elif cid in seen:
            errs.append(f"{where}: duplicate id")
        seen.add(str(cid))
        for k in ("clause", "title", "requirement", "manual_evidence"):
            if not isinstance(c.get(k), str) or not c.get(k, "").strip():
                errs.append(f"{where}: {k} must be a non-empty string")
        if not isinstance(c.get("verified"), bool):
            errs.append(f"{where}: verified must be true or false")
        if not isinstance(c.get("verified_against"), str) or not c.get("verified_against", "").strip():
            errs.append(f"{where}: verified_against must say what was checked")
        if len(str(c.get("requirement", ""))) > 400:
            errs.append(f"{where}: requirement longer than 400 characters (paraphrase, keep it short)")
        j = c.get("judgement")
        rules = c.get("rules")
        if j not in JUDGEMENTS:
            errs.append(f"{where}: judgement must be one of {JUDGEMENTS}")
        if not isinstance(rules, list) or not all(isinstance(r, str) for r in rules):
            errs.append(f"{where}: rules must be a list of rule ids")
            continue
        unknown = sorted(set(rules) - known_rules)
        if unknown:
            errs.append(f"{where}: unknown rules {unknown}")
        if j == "manual" and rules:
            errs.append(f"{where}: a manual control names no rules")
        if j in ("scan", "partial") and not rules:
            errs.append(f"{where}: judgement {j!r} needs at least one rule")
    return errs


def load_all(data_dir: Path = DATA_DIR) -> dict[str, dict]:
    """Every catalogue in the data directory, keyed by framework id, validated. Raises on a bad file."""
    from .evidence import RULES

    out: dict[str, dict] = {}
    for p in sorted(Path(data_dir).glob("*.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        errs = validate(doc, set(RULES), origin=p.name)
        if errs:
            raise ValueError("; ".join(errs))
        if doc["framework"] in out:
            raise ValueError(f"{p.name}: framework {doc['framework']!r} is defined twice")
        out[doc["framework"]] = doc
    return dict(sorted(out.items()))
