"""OpenVEX 0.2.0 documents (https://openvex.dev/ns/v0.2.0): writer and reader over the neutral entries of vex_io.

One statement per vulnerability and product. A product is identified by its package URL; without one, the
product's identifier is written as an IRI (a URN derived from it when it has no scheme), so the reader gets it back.
"""

from __future__ import annotations

import hashlib
from typing import Any

from .. import __version__
from ..vex_io import (STATUSES, document_id_openvex, effective_action, entry_key, finalize, hash_alg_key,
                      hash_alg_name, is_iri, purl_version)

CONTEXT = "https://openvex.dev/ns/v0.2.0"


def _iri(text: str) -> str:
    if is_iri(text):
        return text
    return "urn:firmbom:product:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def to_openvex(entries: list[dict[str, Any]], meta: dict[str, Any]) -> dict[str, Any]:
    stmts = []
    for e in sorted(entries, key=entry_key):
        p = e["product"]
        comp: dict[str, Any] = {}
        if p.get("purl"):
            comp["identifiers"] = {"purl": p["purl"]}
        else:
            comp["@id"] = _iri(p["id"])
        if p.get("hashes"):
            comp["hashes"] = {hash_alg_key(k): v for k, v in sorted(p["hashes"].items())}
        vuln: dict[str, Any] = {"name": e["vulnerability"]}
        if e.get("description"):
            vuln["description"] = e["description"]
        if e.get("aliases"):
            vuln["aliases"] = list(e["aliases"])
        st: dict[str, Any] = {"vulnerability": vuln}
        if e.get("timestamp"):
            st["timestamp"] = e["timestamp"]
        if e.get("last_updated"):
            st["last_updated"] = e["last_updated"]
        st["products"] = [comp]
        st["status"] = e["status"]
        if e.get("justification"):
            st["justification"] = e["justification"]
        if e.get("impact"):  # the reason: impact_statement for not_affected, status_notes for under_investigation
            st["impact_statement" if e["status"] == "not_affected" else "status_notes"] = e["impact"]
        act = effective_action(e)
        if act:
            st["action_statement"] = act
        stmts.append(st)
    body: dict[str, Any] = {"@context": CONTEXT, "author": "firmbom", "role": "Tool"}
    if meta.get("timestamp"):
        body["timestamp"] = meta["timestamp"]
    if meta.get("last_updated"):
        body["last_updated"] = meta["last_updated"]
    body["version"] = meta.get("version") or 1
    body["tooling"] = f"firmbom {__version__}"
    body["statements"] = stmts
    doc = {"@context": CONTEXT, "@id": document_id_openvex(body)}
    doc.update({k: v for k, v in body.items() if k != "@context"})
    return doc


def from_openvex(doc: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not str(doc.get("@context", "")).startswith("https://openvex.dev/ns/"):
        raise ValueError("not an OpenVEX document")
    entries = []
    for st in doc.get("statements") or []:
        vuln = st.get("vulnerability") or {}
        vid = vuln.get("name")
        if not vid:
            raise ValueError("OpenVEX statement without a vulnerability name")
        status = st.get("status")
        if status not in STATUSES:
            raise ValueError(f"OpenVEX status {status!r} is not one of {', '.join(STATUSES)}")
        for comp in st.get("products") or []:
            purl = (comp.get("identifiers") or {}).get("purl")
            pid = purl or comp.get("@id")
            if not pid:
                raise ValueError("OpenVEX product without an identifier")
            hashes = {}
            for k, v in (comp.get("hashes") or {}).items():
                name = hash_alg_name(k)
                if name and isinstance(v, str):
                    hashes[name] = v.lower()
            entries.append(finalize({
                "vulnerability": vid,
                "aliases": sorted(set(vuln.get("aliases") or []) - {vid}),
                "description": vuln.get("description") or None,
                "cvss": None,
                "product": {"id": pid, "purl": purl or None, "name": None,
                            "version": purl_version(purl), "cpe": None, "hashes": dict(sorted(hashes.items()))},
                "status": status,
                "justification": st.get("justification"),
                "impact": st.get("impact_statement") or st.get("status_notes"),
                "action": st.get("action_statement"),
                "fixed": None,
                "timestamp": st.get("timestamp"),
                "last_updated": st.get("last_updated") or st.get("timestamp"),
            }))
    meta = {"seed": None, "timestamp": doc.get("timestamp"),
            "last_updated": doc.get("last_updated") or doc.get("timestamp"),
            "version": doc.get("version") if isinstance(doc.get("version"), int) else 1,
            "tracking_id": None, "revisions": None}
    return sorted(entries, key=entry_key), meta
