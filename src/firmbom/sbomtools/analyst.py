"""Analyst-confirmed identities: a file's identity as an analyst who knows the file states it.

On proprietary firmware no public data names a vendor's own binaries. An analyst who knows what a file is
records it once, by the file's SHA-256 (the UI keeps these records; this module reads them). A scan given the
document (``scan --analyst-identities FILE``) reports every file whose hash has an entry under that identity,
with ``firmbom:identity_basis = analyst-confirmed``. The entry outranks every detector and database for that
file: the file is taken from the candidates that named it, and the identity it replaces is recorded in
``firmbom:identity_replaced``. Files of one identity (same type, namespace, name and version) form one component.

The document is JSON (``firmbom-analyst-identities/1``)::

    {"format": "firmbom-analyst-identities/1",
     "entries": [{"sha256": "<64 lower-case hex>", "name": "...", "version": "...",
                  "purl_type": "generic", "namespace": "...", "supplier": "...", "cpe": "vendor:product",
                  "licence": "...", "origin": "proprietary|open-source|unknown",
                  "confirmed_by": "...", "confirmed_at": "2026-12-09T10:00:00Z", "note": "..."}]}

Only ``sha256``, ``name``, ``version``, ``confirmed_by``, ``confirmed_at`` and ``note`` are required. Anything
else is refused (an unknown key too). A hash that appears twice is refused: two identities for one file are
the analysts' disagreement, and the scan must not pick one. Revoked entries are not in the document; the UI
writes only the active ones.

The scan records ``analyst_identities_sha256``: the SHA-256 of the canonical JSON (sorted by hash, sorted keys,
no spaces) of the entries it was given, so the same entries give the same digest and the same output.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from ..model import ORIGIN_OSS, ORIGIN_PROPRIETARY, ORIGIN_UNKNOWN, Candidate, Evidence

FORMAT = "firmbom-analyst-identities/1"
BASIS = "analyst-confirmed"
REQUIRED = ("sha256", "name", "version", "confirmed_by", "confirmed_at", "note")
OPTIONAL = ("purl_type", "namespace", "supplier", "cpe", "licence", "origin")
ORIGINS = (ORIGIN_OSS, ORIGIN_PROPRIETARY, ORIGIN_UNKNOWN)
MAX_ENTRIES = 100_000
_SHA = re.compile(r"[0-9a-f]{64}")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~:-]{0,63}")
_PURL_TYPE = re.compile(r"[a-z][a-z0-9.+-]{0,31}")
_CPE = re.compile(r"[a-z0-9_.-]{1,100}:[a-z0-9_.-]{1,100}")
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _text(where: str, value: Any, limit: int, *, required: bool = True) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{where}: must be a string")
    if (required and not value) or len(value) > limit or _CONTROL.search(value):
        raise ValueError(f"{where}: must be 1 to {limit} printable characters" if required
                         else f"{where}: at most {limit} printable characters")
    if value != value.strip():
        raise ValueError(f"{where}: no leading or trailing spaces")
    return value


def _entry(where: str, raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError(f"{where}: an entry must be an object")
    unknown = sorted(set(raw) - set(REQUIRED) - set(OPTIONAL))
    if unknown:
        raise ValueError(f"{where}: unknown key(s) {', '.join(unknown)}")
    missing = [k for k in REQUIRED if k not in raw]
    if missing:
        raise ValueError(f"{where}: missing {', '.join(missing)}")
    sha = raw["sha256"]
    if not isinstance(sha, str) or not _SHA.fullmatch(sha):
        raise ValueError(f"{where}: sha256 must be 64 lower-case hexadecimal characters")
    version = raw["version"]
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise ValueError(f"{where}: version must start with a letter or digit and use only letters, digits and . _ + ~ : -"
                         " (at most 64 characters)")
    out: dict[str, Any] = {
        "sha256": sha,
        "name": _text(f"{where}: name", raw["name"], 200),
        "version": version,
        "confirmed_by": _text(f"{where}: confirmed_by", raw["confirmed_by"], 120),
        "confirmed_at": raw["confirmed_at"],
        "note": _text(f"{where}: note", raw["note"], 1000),
    }
    if not isinstance(out["confirmed_at"], str) or not _TIME.fullmatch(out["confirmed_at"]):
        raise ValueError(f"{where}: confirmed_at must be a UTC time such as 2026-12-09T10:00:00Z")
    try:
        datetime.strptime(out["confirmed_at"], "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(f"{where}: confirmed_at is not a real date and time") from exc
    purl_type = raw.get("purl_type", "generic")
    if not isinstance(purl_type, str) or not _PURL_TYPE.fullmatch(purl_type):
        raise ValueError(f"{where}: purl_type must be a lower-case package type such as generic")
    out["purl_type"] = purl_type
    if "namespace" in raw:
        out["namespace"] = _text(f"{where}: namespace", raw["namespace"], 100)
    if "supplier" in raw:
        out["supplier"] = _text(f"{where}: supplier", raw["supplier"], 200)
    if "licence" in raw:
        out["licence"] = _text(f"{where}: licence", raw["licence"], 200)
    if "cpe" in raw:
        cpe = raw["cpe"]
        if not isinstance(cpe, str) or not _CPE.fullmatch(cpe):
            raise ValueError(f"{where}: cpe must be vendor:product in lower case (for example acme:render)")
        out["cpe"] = cpe
    origin = raw.get("origin", ORIGIN_UNKNOWN)
    if origin not in ORIGINS:
        raise ValueError(f"{where}: origin must be one of {', '.join(ORIGINS)}")
    out["origin"] = origin
    return out


def validate(doc: Any, where: str = "analyst identities") -> dict[str, Any]:
    """The checked document: its entries in hash order. ValueError with the reason when it is not one."""
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise ValueError(f"{where}: not a {FORMAT} document")
    unknown = sorted(set(doc) - {"format", "entries"})
    if unknown:
        raise ValueError(f"{where}: unknown key(s) {', '.join(unknown)}")
    raw = doc.get("entries")
    if not isinstance(raw, list):
        raise ValueError(f"{where}: entries must be a list")
    if len(raw) > MAX_ENTRIES:
        raise ValueError(f"{where}: more than {MAX_ENTRIES} entries")
    entries = [_entry(f"{where}: entry {i + 1}", r) for i, r in enumerate(raw)]
    seen: dict[str, int] = {}
    for i, e in enumerate(entries):
        if e["sha256"] in seen:
            raise ValueError(f"{where}: entry {i + 1} gives a second identity for the file {e['sha256'][:16]} "
                             f"(entry {seen[e['sha256']] + 1}); keep one")
        seen[e["sha256"]] = i
    return {"format": FORMAT, "entries": sorted(entries, key=lambda e: e["sha256"])}


def load(path: Path) -> dict[str, Any]:
    """Read and check an analyst identities document. OSError or ValueError (with the reason) otherwise."""
    path = Path(path)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not JSON ({exc.msg} at line {exc.lineno})") from exc
    return validate(doc, str(path))


def digest(doc: dict[str, Any]) -> str:
    """SHA-256 of the canonical form of the entries (the same entries, in any order, give the same digest)."""
    entries = sorted(doc["entries"], key=lambda e: e["sha256"])
    text = json.dumps(entries, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def apply(cands: list[Candidate], leaf_files: Iterable[Any], doc: dict[str, Any]) -> tuple[list[Candidate], dict[str, Any]]:
    """The candidates with the analyst-confirmed files taken out of them, plus one candidate per confirmed identity.

    ``leaf_files`` are the scan's file nodes (``path`` and ``sha256``). Returns the new candidate list and the
    scan-level facts (counts and the digest) for the scan record."""
    by_sha = {e["sha256"]: e for e in doc["entries"]}
    paths: dict[str, list[str]] = {}
    for node in leaf_files:
        if node.sha256 in by_sha:
            paths.setdefault(node.sha256, []).append(node.path)
    info = {"analyst_identities_sha256": digest(doc), "analyst_identities_loaded": len(doc["entries"]),
            "analyst_identities_applied": len(paths)}
    if not paths:
        return cands, info
    owned = {p for ps in paths.values() for p in ps}
    replaced: dict[str, list[str]] = {}
    out: list[Candidate] = []
    for c in cands:
        lost = [f for f in c.files if f in owned]
        if not lost:
            out.append(c)
            continue
        how = c.evidence[0].method if c.evidence else c.origin
        label = f"{c.name} {c.version or 'version unknown'} ({how})"
        for f in lost:
            replaced.setdefault(f, []).append(label)
        kept = [f for f in c.files if f not in owned]
        if kept:
            out.append(replace(c, files=kept))
    groups: dict[tuple, list[tuple[str, str]]] = {}
    for sha, ps in paths.items():
        e = by_sha[sha]
        key = (e["purl_type"], e.get("namespace", ""), e["name"], e["version"])
        groups.setdefault(key, []).extend((sha, p) for p in ps)
    for key in sorted(groups):
        members = sorted(groups[key], key=lambda m: (m[1], m[0]))
        # the group's facts come from its earliest confirmation (then the smallest hash): deterministic
        first = min((by_sha[sha] for sha, _ in members), key=lambda e: (e["confirmed_at"], e["sha256"]))
        files = sorted({p for _, p in members})
        props = {"firmbom:identity_basis": BASIS,
                 "firmbom:analyst_confirmed_by": first["confirmed_by"],
                 "firmbom:analyst_confirmed_at": first["confirmed_at"],
                 "firmbom:analyst_note": first["note"],
                 "firmbom:analyst_entries": str(len({sha for sha, _ in members}))}
        names = sorted({label for f in files for label in replaced.get(f, [])})
        if names:
            props["firmbom:identity_replaced"] = "; ".join(names)
        out.append(Candidate(
            name=first["name"], version=first["version"], type="library", origin=first["origin"],
            supplier=first.get("supplier"), licenses=[first["licence"]] if first.get("licence") else [],
            purl_type=first["purl_type"], namespace=first.get("namespace") or None, cpe=first.get("cpe"),
            files=files, owns_files=True,
            group_key=f"analyst:{key[0]}:{key[1]}:{key[2]}@{key[3]}",
            evidence=[Evidence("analyst-confirmed", "identity confirmed by an analyst for this file hash", p,
                               f"sha256:{sha}", 1.0) for sha, p in members[:5]],
            properties=props))
    return out, info
