"""Format-neutral VEX statements, shared by the OpenVEX, CSAF 2.0 and CycloneDX VEX writers and readers.

Every document (firmbom's findings, an OpenVEX, CSAF or CycloneDX file) is turned into one list of entries, one per
vulnerability and product, and written back from that list. A statement therefore means the same thing in each
format, and write -> read -> write gives the same bytes.

An entry::

    {"vulnerability": "CVE-...", "aliases": [...], "description": str|None, "cvss": {...}|None,
     "product": {"id", "purl", "name", "version", "cpe", "hashes"}, "status": ..., "justification": ...,
     "impact": str|None, "action": str|None, "fixed": str|None, "timestamp": str|None, "last_updated": str|None}

- status: not_affected, affected, fixed or under_investigation (the OpenVEX and CSAF product statuses);
- justification: one of the five OpenVEX / CSAF flag labels, or None (the reason then sits in ``impact``).

Status of a finding with no triage decision (the same in OpenVEX, CSAF and CycloneDX):
- a version established for the component, inside the advisory's range: affected, with the update text
  ("Update to <fixed>", or "No fixed version is known; assess exposure");
- no version established (candidate versions from fingerprints, or none): under_investigation, with the reason
  as the impact text (unversioned_reason). Its range is not evidence of impact, so nothing is claimed about it.
- input-listed decisions (a triage statement) keep their own status.

Rules that keep a wrong "not affected" from being written:
- not_affected needs a justification or an impact text, otherwise the entry is under_investigation;
- when a product has several findings, a live one (affected or under investigation) wins over a suppressed one.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re
import uuid
from typing import Any

from . import __version__
from .output.docid import NAMESPACE

STATUSES = ("not_affected", "affected", "fixed", "under_investigation")
JUSTIFICATIONS = ("component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
                  "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist")
_STATUS_RANK = {"affected": 0, "under_investigation": 1, "fixed": 2, "not_affected": 3}

# CycloneDX / firmbom justification -> OpenVEX and CSAF label. None: no label exists, so the reason goes to the
# impact text ("requires_environment: ...").
CDX_TO_JUSTIFICATION = {
    "code_not_present": "vulnerable_code_not_present",
    "code_not_reachable": "vulnerable_code_not_in_execute_path",
    "protected_at_perimeter": "vulnerable_code_cannot_be_controlled_by_adversary",
    "protected_by_mitigating_control": "inline_mitigations_already_exist",
    "protected_by_compiler": "inline_mitigations_already_exist",
    "protected_at_runtime": "inline_mitigations_already_exist",
    "requires_configuration": None,
    "requires_dependency": None,
    "requires_environment": None,
}
# the reverse, for the triage decisions a VEX statement hands to the matcher
JUSTIFICATION_TO_CDX = {
    "component_not_present": "code_not_present",
    "vulnerable_code_not_present": "code_not_present",
    "vulnerable_code_not_in_execute_path": "code_not_reachable",
    "vulnerable_code_cannot_be_controlled_by_adversary": "protected_at_perimeter",
    "inline_mitigations_already_exist": "protected_by_mitigating_control",
}

_HASH_NAMES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
               "sha3256": "SHA3-256", "sha3512": "SHA3-512"}
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_IRI_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


# ---- small helpers -----------------------------------------------------------------------------------------------
def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def iso_time(epoch: int) -> str:
    return _dt.datetime.fromtimestamp(epoch, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_cve(vid: str) -> bool:
    return bool(_CVE.match(vid or ""))


def hash_alg_name(key: Any) -> str | None:
    return _HASH_NAMES.get(re.sub(r"[^a-z0-9]", "", str(key).lower()))


_OPENVEX_HASH_KEYS = {"MD5": "md5", "SHA-1": "sha1", "SHA-256": "sha-256", "SHA-384": "sha-384",
                      "SHA-512": "sha-512", "SHA3-256": "sha3-256", "SHA3-512": "sha3-512"}


def hash_alg_key(name: str) -> str:
    """The OpenVEX key of a hash algorithm (its schema's list: md5, sha1, sha-256, ...)."""
    return _OPENVEX_HASH_KEYS.get(name, name.lower())


def norm_hashes(h: Any) -> dict[str, str]:
    """Hashes as {CycloneDX algorithm name: lower-case hex}; a dict or CycloneDX's list of {alg, content}."""
    items = h.items() if isinstance(h, dict) else [(x.get("alg"), x.get("content")) for x in (h or [])
                                                    if isinstance(x, dict)]
    out = {}
    for k, v in items:
        name = hash_alg_name(k)
        if name and isinstance(v, str) and re.fullmatch(r"[0-9a-fA-F]+", v):
            out[name] = v.lower()
    return dict(sorted(out.items()))


def purl_version(purl: str | None) -> str | None:
    if not purl:
        return None
    from urllib.parse import unquote
    m = re.match(r"^pkg:[^/]+/([^?#]*)", purl)
    if not m or "@" not in m.group(1):
        return None
    return unquote(m.group(1).rsplit("@", 1)[1]) or None


def bare_purl(purl: str | None) -> str | None:
    """The package URL without its version: the identity a statement's version is checked against."""
    if not purl:
        return None
    m = re.match(r"^(pkg:[^/]+/[^?#]*?)(?:@[^/?#]*)?((?:\?[^#]*)?(?:#.*)?)$", purl)
    return (m.group(1) + m.group(2)) if m else purl


def entry_key(e: dict[str, Any]) -> tuple[str, str]:
    return (e["vulnerability"], e["product"]["id"])


NO_FIX_TEXT = "No fixed version is known; assess exposure"
BOUNDED_RANGE_ACTION = "Verify a release outside the affected range before updating"


def range_end_text(version: str) -> str:
    return f"First version outside the affected range is {version}"


def unversioned_reason(f: dict[str, Any]) -> str:
    """Why a finding has no stated version: the candidate releases its fingerprint allows, or none."""
    cands = [c for c in f.get("candidate_versions") or [] if c]
    if cands:
        return f"matched on candidate versions {', '.join(cands)}; release not determined"
    return "no version established for this component; release not determined"


def effective_action(e: dict[str, Any]) -> str | None:
    """The action text a document carries. An affected product with no recorded action says to update to the
    fixed version, or that no fixed version is known."""
    if e["status"] == "not_affected":
        return None
    if e["status"] == "affected":
        if e.get("action"):
            return e["action"]
        if e.get("fixed"):
            if e.get("fix_basis") == "range_end":
                return range_end_text(e["fixed"])
            return f"Update to {e['fixed']}"
        return BOUNDED_RANGE_ACTION if e.get("has_upper_bound") else NO_FIX_TEXT
    return e.get("action") or None


def content_of(e: dict[str, Any]) -> list[Any]:
    """What a revision compares: the decision itself, not its timestamps or the document around it."""
    return [e["status"], e.get("justification"), e.get("impact"), effective_action(e)]


def finalize(e: dict[str, Any]) -> dict[str, Any]:
    """Keeps only the fields that hold for the entry's status. A not_affected without a reason is downgraded.
    The impact text is the reason for not_affected and for under_investigation."""
    st = e["status"]
    if st == "not_affected" and not (e.get("justification") or e.get("impact")):
        st = "under_investigation"
    e["status"] = st
    if st != "not_affected":
        e["justification"] = None
    if st == "not_affected":
        e["action"] = None
        e["fixed"] = None
    if st not in ("not_affected", "under_investigation"):
        e["impact"] = None
    if st == "under_investigation":
        e["fixed"] = None
        e["action"] = None
    if not e.get("fixed"):
        e.pop("fix_basis", None)
    if st != "affected":
        e.pop("has_upper_bound", None)
    return e


# ---- entries from firmbom's findings -----------------------------------------------------------------------------
def _cvss_of(f: dict[str, Any]) -> dict[str, Any] | None:
    vec, score = f.get("vector"), f.get("score")
    if not vec or score is None:
        return None
    for prefix, version in (("CVSS:3.1", "3.1"), ("CVSS:3.0", "3.0"), ("CVSS:4.0", "4.0")):
        if vec.startswith(prefix):
            return {"version": version, "vector": vec, "score": float(score)}
    return None


def product_of(ref: str, components: dict[str, dict], f: dict[str, Any]) -> dict[str, Any]:
    c = components.get(ref) or {}
    purl = c.get("purl") or (ref if str(ref).startswith("pkg:") else None)
    version = c.get("version") or purl_version(purl) or f.get("version") or None
    cpe = c.get("cpe") if str(c.get("cpe") or "").startswith("cpe:2.3:") else None
    return {"id": purl or ref, "purl": purl, "name": c.get("name") or f.get("name"), "version": version,
            "cpe": cpe, "hashes": norm_hashes(c.get("hashes"))}


def _neutral_just(cdx: str | None, detail: str | None) -> tuple[str | None, str | None]:
    if not cdx:
        return None, detail
    if CDX_TO_JUSTIFICATION.get(cdx):
        return CDX_TO_JUSTIFICATION[cdx], detail
    return None, cdx + (f": {detail}" if detail else "")


def _from_analysis(an: dict[str, Any]) -> tuple[str, str | None, str | None, str | None]:
    """(status, justification, impact, action) of one triage decision (CycloneDX analysis states)."""
    state = an.get("state")
    detail = an.get("detail") or None
    if state == "not_affected":
        just, impact = _neutral_just(an.get("justification"), detail)
        return "not_affected", just, impact, None
    if state == "false_positive":
        return "not_affected", None, detail or "Recorded as a false positive.", None
    if state in ("resolved", "resolved_with_pedigree"):
        return "fixed", None, None, detail
    if state == "exploitable":
        return "affected", None, None, detail
    return "under_investigation", None, detail, None  # in_triage: the detail is the reason


def entries_from_findings(findings: list[dict[str, Any]], components: dict[str, dict]) -> list[dict[str, Any]]:
    """One entry per vulnerability and product. Where a product has several findings, a live one decides."""
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for f in findings:
        an = f.get("analysis") or {}
        if an.get("state"):
            status, just, impact, action = _from_analysis(an)
        elif f.get("version"):  # version established, inside the advisory's range
            status, just, impact, action = "affected", None, None, None
        else:  # no version established: under investigation, the reason says why
            status, just, impact, action = "under_investigation", None, unversioned_reason(f), None
        for ref in f.get("affects") or [f["component"]]:
            cand = finalize({
                "vulnerability": f["id"],
                "aliases": sorted(set(f.get("advisories") or []) - {f["id"]}),
                "description": f.get("description") or None,
                "cvss": _cvss_of(f),
                "product": product_of(ref, components, f),
                "status": status, "justification": just, "impact": impact, "action": action,
                "fixed": f.get("fixed") or f.get("range_end"),
                "fix_basis": f.get("fix_basis") or ("range_end" if f.get("range_end") else None),
                "has_upper_bound": f.get("has_upper_bound", False), "timestamp": None, "last_updated": None,
            })
            groups.setdefault(entry_key(cand), []).append(cand)
    out = []
    for cands in groups.values():
        live = [c for c in cands if c["status"] in ("affected", "under_investigation")]
        pool = live or cands
        out.append(min(pool, key=lambda c: (_STATUS_RANK[c["status"]], canonical_json(c))))
    return sorted(out, key=entry_key)


# ---- entries from a CycloneDX VEX --------------------------------------------------------------------------------
def entries_from_cdx(doc: dict[str, Any]) -> list[dict[str, Any]]:
    comps: dict[str, dict] = {}

    def walk(cs):
        for c in cs or []:
            if c.get("bom-ref"):
                comps[c["bom-ref"]] = c
            walk(c.get("components"))
    walk(doc.get("components"))
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for v in doc.get("vulnerabilities") or []:
        an = v.get("analysis") or {}
        if not v.get("id") or not an.get("state"):
            continue
        status, just, impact, action = _from_analysis(an)
        for aff in v.get("affects") or []:
            ref = aff.get("ref")
            if not ref:
                continue
            c = comps.get(ref, {})
            purl = c.get("purl")
            versions = [x["version"] for x in aff.get("versions") or [] if x.get("version")] or [c.get("version")]
            for ver in versions:
                cand = finalize({
                    "vulnerability": v["id"], "aliases": [], "description": None, "cvss": None,
                    "product": {"id": purl or ref, "purl": purl, "name": c.get("name"),
                                "version": ver or purl_version(purl), "cpe": None, "hashes": norm_hashes(
                                    c.get("hashes"))},
                    "status": status, "justification": just, "impact": impact, "action": action,
                    "fixed": None, "timestamp": None, "last_updated": None,
                })
                # duplicates of one (vulnerability, product): a live statement wins over a suppressing one, as in
                # entries_from_findings; the canonical form only breaks ties within one status
                prev = out.get(entry_key(cand))
                rank = lambda e: (_STATUS_RANK.get(e["status"], 9), canonical_json(e))  # noqa: E731
                if prev is None or rank(cand) < rank(prev):
                    out[entry_key(cand)] = cand
    return sorted(out.values(), key=entry_key)


# ---- revisions ---------------------------------------------------------------------------------------------------
def tracking_id(seed: str) -> str:
    return "FIRMBOM-VEX-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16].upper()


def stamp(entries: list[dict[str, Any]], previous: list[dict[str, Any]] | None, now: str,
          fallback: str | None = None) -> dict[str, int]:
    """Timestamps of each entry: a statement that did not change keeps its own; a new or changed one gets ``now``."""
    prev = {entry_key(p): p for p in previous or []}
    counts = {"added": 0, "removed": 0, "changed": 0}
    seen = set()
    for e in entries:
        k = entry_key(e)
        seen.add(k)
        p = prev.get(k)
        if p is None:
            counts["added"] += 1
            e["timestamp"] = e["last_updated"] = now
        elif content_of(p) == content_of(e):
            e["timestamp"] = p.get("timestamp") or fallback or now
            e["last_updated"] = p.get("last_updated") or p.get("timestamp") or fallback or now
        else:
            counts["changed"] += 1
            e["timestamp"] = e["last_updated"] = now
    counts["removed"] = sum(1 for k in prev if k not in seen)
    return counts


def revise(entries: list[dict[str, Any]], previous: list[dict[str, Any]] | None, prev_meta: dict[str, Any] | None,
           now: str, seed: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The document's identity and version. The version rises only when a statement was added, removed or changed,
    and the revision history records each such version with a summary of the change."""
    if prev_meta is None:
        stamp(entries, None, now)
        meta = {"seed": seed, "timestamp": now, "last_updated": now, "version": 1, "tracking_id": tracking_id(seed),
                "revisions": [{"number": 1, "date": now, "summary": "Initial release."}]}
        return entries, meta
    counts = stamp(entries, previous, now, prev_meta.get("timestamp"))
    changed = any(counts.values())
    version = (prev_meta.get("version") or 1) + (1 if changed else 0)
    revisions = [dict(r) for r in prev_meta.get("revisions") or []]
    if not revisions:
        revisions = [{"number": prev_meta.get("version") or 1, "date": prev_meta.get("timestamp") or now,
                      "summary": "Earlier revision."}]
    if changed:
        revisions.append({"number": version, "date": now, "summary":
                          f"{counts['added']} statement(s) added, {counts['removed']} removed, "
                          f"{counts['changed']} changed."})
    meta = {"seed": seed, "timestamp": prev_meta.get("timestamp") or now,
            "last_updated": now if changed else (prev_meta.get("last_updated") or now),
            "version": version, "tracking_id": prev_meta.get("tracking_id") or tracking_id(seed),
            "revisions": revisions}
    return entries, meta


# ---- documents ---------------------------------------------------------------------------------------------------
def detect(doc: Any) -> str | None:
    if not isinstance(doc, dict):
        return None
    if str(doc.get("@context", "")).startswith("https://openvex.dev/ns/"):
        return "openvex"
    if (doc.get("document") or {}).get("category") == "csaf_vex":
        return "csaf"
    if doc.get("bomFormat") == "CycloneDX":
        return "cdx"
    return None


def read_document(doc: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Entries and document metadata of an OpenVEX, CSAF or CycloneDX document (parsed JSON)."""
    fmt = detect(doc)
    if fmt == "openvex":
        from .output.openvex import from_openvex
        return from_openvex(doc)
    if fmt == "csaf":
        from .output.csaf import from_csaf
        return from_csaf(doc)
    if fmt == "cdx":
        version = doc.get("version") if isinstance(doc.get("version"), int) else 1
        return entries_from_cdx(doc), {"seed": None, "timestamp": None, "last_updated": None, "version": version,
                                       "revisions": None, "tracking_id": None}
    raise ValueError("not an OpenVEX, CSAF 2.0 or CycloneDX VEX document")


def write_document(fmt: str, entries: list[dict[str, Any]], meta: dict[str, Any]) -> str:
    if fmt == "openvex":
        from .output.openvex import to_openvex
        doc = to_openvex(entries, meta)
    elif fmt == "csaf":
        from .output.csaf import to_csaf
        doc = to_csaf(entries, meta)
    else:
        raise ValueError(f"unknown VEX format {fmt}")
    return json.dumps(doc, indent=1, ensure_ascii=False) + "\n"


def document_id_openvex(body: dict[str, Any]) -> str:
    """OpenVEX @id: a UUIDv5 of the tool version and the document's content (its statements name the products,
    so the input is in it). Never random, and the same when a document is read back and written again."""
    digest = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
    return "urn:uuid:" + str(uuid.uuid5(NAMESPACE, f"openvex|{__version__}|{digest}"))


def is_iri(text: str) -> bool:
    return bool(_IRI_SCHEME.match(text))


def analysis_of(e: dict[str, Any], source: str) -> dict[str, Any]:
    """The triage decision an entry hands to the matcher (CycloneDX analysis vocabulary)."""
    st = e["status"]
    just = JUSTIFICATION_TO_CDX.get(e.get("justification") or "")
    if st == "not_affected":
        an = {"state": "not_affected", "detail": e.get("impact")}
    elif st == "fixed":
        an = {"state": "resolved", "detail": effective_action(e)}
    elif st == "affected":
        an = {"state": "exploitable", "detail": effective_action(e)}
    else:
        an = {"state": "in_triage", "detail": e.get("impact")}
    if just:
        an["justification"] = just
    an = {k: v for k, v in an.items() if v}
    an["source"] = source
    return an


def rules_from_entries(entries: list[dict[str, Any]], source: str) -> list[dict[str, Any]]:
    """Matcher rules (see vulns/vex.py): a statement is keyed by its product's package URL, and carries the version
    and hashes it was made for, so it applies only to that version and those hashes."""
    rules = []
    for e in entries:
        p = e["product"]
        if not p.get("purl"):
            rules.append({"id": e["vulnerability"], "source": source, "skip_reason":
                          "the statement names no package URL, so it cannot be matched to a component"})
            continue
        rules.append({"id": e["vulnerability"], "source": source, "by_purl": True, "strict": True,
                      "targets": {bare_purl(p["purl"]): (p["purl"], p.get("version") or None,
                                                         p.get("hashes") or None)},
                      "analysis": analysis_of(e, source)})
    return rules
