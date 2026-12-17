"""AUTOSAR XML (ARXML) implementation descriptions shipped with ECU software.

Every AUTOSAR Classic basic-software module and application software component is delivered with an
``…-IMPLEMENTATION`` element naming the implementation, its software version, the AUTOSAR release it implements
and the vendor (AUTOSAR vendor id):

    <BSW-IMPLEMENTATION><SHORT-NAME>CanIf_Impl</SHORT-NAME> ... <PROGRAMMING-LANGUAGE>C</PROGRAMMING-LANGUAGE>
      <SW-VERSION>6.4.0</SW-VERSION> <VENDOR-ID>30</VENDOR-ID> <AR-RELEASE-VERSION>4.3.1</AR-RELEASE-VERSION>
      <VENDOR-API-INFIX>...</VENDOR-API-INFIX> ...

Each implementation becomes a component (version = SW-VERSION) with the release, vendor id and the ARXML
file as evidence: the module inventory with versions that a symbol table alone cannot give.
"""

from __future__ import annotations

import re

from ...model import ORIGIN_PROPRIETARY, Candidate, Evidence
from ._util import item

ARXML_NAME = re.compile(r"(?i)\.arxml$")
MAX_ARXML = 64 << 20
MAX_IMPLS = 5000
_OPEN = re.compile(r"<(BSW|SWC)-IMPLEMENTATION\b[^>]{0,2000}>")
_TAG = {k: re.compile(rf"<{k}\b[^<>]{{0,500}}>\s*([^<]{{1,200}}?)\s*</{k}>") for k in (
    "SHORT-NAME", "SW-VERSION", "VENDOR-ID", "AR-RELEASE-VERSION", "VENDOR-API-INFIX", "PROGRAMMING-LANGUAGE")}
_MODULE_REF = re.compile(r"<BEHAVIOR-REF\b[^<>]{0,500}>([^<]{1,300})</BEHAVIOR-REF>")


def implementations(text: str) -> list[dict[str, str]]:
    """Implementation records, in file order. Linear: each opening tag is closed by the next closing tag of its
    kind (implementations do not nest), found with str.find from a cursor that only moves forward."""
    out = []
    pos = 0
    close_at: dict[str, int] = {}
    while True:
        m = _OPEN.search(text, pos)
        if not m:
            break
        kind = m.group(1)
        end_tag = f"</{kind}-IMPLEMENTATION>"
        c = close_at.get(kind, -2)
        if c == -1:
            pos = m.end()  # no closing tag of this kind remains: later opening tags of it cannot close either
            continue
        if c < m.end():
            c = text.find(end_tag, m.end())
            close_at[kind] = c
            if c < 0:
                pos = m.end()
                continue
        body = text[m.end():c]
        pos = c + len(end_tag)
        rec = {"kind": kind.lower()}
        for k, rx in _TAG.items():
            t = rx.search(body)  # the first occurrence: the implementation's own SHORT-NAME comes first
            if t:
                rec[k.lower()] = t.group(1).strip()
        b = _MODULE_REF.search(body)
        if b:
            rec["behavior"] = b.group(1).strip().rsplit("/", 1)[-1]
        if rec.get("short-name"):
            out.append(rec)
        if len(out) >= MAX_IMPLS:
            break
    return out


def detect_arxml(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    unique: dict[str, list] = {}
    for n in view.files():  # a description the ARXML reader opened is no leaf, and is still the file that ships
        if (not n.extracted and not n.meta.get("false_carve")) or n.fmt == "arxml":
            unique.setdefault(n.sha256 or "", []).append(n)
    for sha, nodes in sorted(unique.items()):
        with item(facts, nodes[0].path):
            node = nodes[0]
            if not any(ARXML_NAME.search(n.path) for n in nodes) or not 0 < (node.size or 0) <= MAX_ARXML:
                continue
            text = view.read(node, MAX_ARXML).decode("utf-8", "replace")
            if "-IMPLEMENTATION" not in text:
                continue
            for rec in implementations(text):
                name = rec["short-name"]
                props = {"firmbom:autosar_implementation": rec["kind"].upper()}
                for k in ("ar-release-version", "vendor-id", "vendor-api-infix", "programming-language", "behavior"):
                    if rec.get(k):
                        props[f"firmbom:autosar_{k.replace('-', '_')}"] = rec[k]
                out.append(Candidate(
                    name=name, version=rec.get("sw-version") or None, type="library" if rec["kind"] == "bsw"
                    else "application", origin=ORIGIN_PROPRIETARY, purl_type="generic", files=[], owns_files=False,
                    group_key=f"arxml:{rec['kind']}:{name}", properties=props,
                    evidence=[Evidence("arxml:implementation", f"AUTOSAR {rec['kind'].upper()} implementation description",
                                       node.path, "; ".join(f"{k}={rec[k]}" for k in ("short-name", "sw-version",
                                                                                       "ar-release-version", "vendor-id")
                                                             if rec.get(k))[:200], 0.8)]))
    return out


DETECTORS = [detect_arxml]
