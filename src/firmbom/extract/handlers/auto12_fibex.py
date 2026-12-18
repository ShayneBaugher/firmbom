"""ASAM FIBEX (``fx:FIBEX``, MCD-2 NET, XML): the bus-description exchange format of CAN, LIN, FlexRay and Ethernet tools,
and of AUTOSAR DLT (the "non-verbose" message texts and application/context descriptions). Listed, nothing is decoded.

Layout: the public FIBEX schema element names (``fibex.xsd``; namespace ``http://www.asam.net/xml/fbx``, ``VERSION``
attribute on the root), as used by the open ``canmatrix`` exporter and the COVESA ``dlt-viewer`` non-verbose example. The
XML is read with the standard library after refusing any DOCTYPE / entity declaration.

Output: ``ecus.txt`` (ECU, controllers, DLT software version), ``dlt_contexts.txt`` (ECU, application id, context id,
descriptions: the DLT application/context table), ``frames.txt`` (frame, byte length, type, identifier from the frame
triggerings, signals reached through its PDUs), ``pdus.txt`` (PDU, byte length, type, description: for DLT non-verbose
the description is the message text) and ``signals.txt`` (signal, bit length from its coding). A document with no frame,
PDU or ECU is opened empty.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from ..base import Handler, NotThisFormat, read_at
from ..xmlsafe import parse_bounded

MAX_TEXT = 256 << 20
MAX_ROWS = 300_000
MAX_NAMES = 64  # signal names kept per frame
MAX_VISITS = 1_000_000  # PDUs followed in all, over every frame's multiplexer graph


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _kids(el, name: str):
    return [c for c in el if _local(c.tag) == name]


def _text(el, name: str) -> str:
    for c in el:
        if _local(c.tag) == name:
            return " ".join((c.text or "").split())
    return ""


def _one_line(s: str | None) -> str:
    return " ".join((s or "").split())[:300]


def _iter_tag(root, name: str):
    return (e for e in root.iter() if _local(e.tag) == name)


class Fibex(Handler):
    name = "fibex"
    magics = [(0, b"<?xml"), (0, b"\xef\xbb\xbf<?xml"), (0, b"<fx:FIBEX"), (0, b"<FIBEX"), (0, b"<!--")]
    carvable = False
    priority = 37

    def probe(self, f, offset, size):
        head = read_at(f, offset, 16384)
        if re.search(rb"<(?:\w+:)?FIBEX[\s>]", head) is None or b"asam.net/xml/fbx" not in head:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(offset)
            raw = f.read(MAX_TEXT if length is None else min(length, MAX_TEXT))
        if re.search(rb"<!(DOCTYPE|ENTITY)", raw[:65536], re.I):
            raise NotThisFormat("FIBEX with a DTD / entity declaration is refused")
        root = parse_bounded(raw, check=ctx.check)
        if _local(root.tag) != "FIBEX":
            raise NotThisFormat("root is not FIBEX")
        ctx.check()
        by_id: dict[tuple[str, str], ET.Element] = {}  # (element name, ID): a few tools reuse an ID across element kinds
        for el in root.iter():
            i = el.get("ID")
            if i and len(by_id) < 2_000_000:
                by_id.setdefault((_local(el.tag), i), el)
        # frame id -> identifiers of the triggerings that carry it
        idents: dict[str, list[str]] = {}
        for ft in _iter_tag(root, "FRAME-TRIGGERING"):
            ref = next((r.get("ID-REF") for r in _kids(ft, "FRAME-REF")), None)
            val = next((_text(i, "IDENTIFIER-VALUE") for i in _kids(ft, "IDENTIFIER")), "")
            if ref and val:
                idents.setdefault(ref, []).append(val)
        ctx.check()

        def sig_names(pdu) -> list[str]:
            """Signal names of a PDU, following a multiplexer's static and switched parts (each PDU once)."""
            out: list[str] = []
            todo, seen = [pdu], set()
            if id(pdu) in memo:
                return memo[id(pdu)]
            while todo and len(seen) < 4096 and len(out) < MAX_NAMES:
                cur = todo.pop()
                if id(cur) in seen:
                    continue
                seen.add(id(cur))
                visits[0] += 1
                if visits[0] > MAX_VISITS:
                    if visits[0] == MAX_VISITS + 1:
                        ctx.warn(f"fibex: more than {MAX_VISITS} multiplexer steps; later frames list no signal names")
                    break
                if not visits[0] % 4096:
                    ctx.check()
                for si in _iter_tag(cur, "SIGNAL-INSTANCE"):
                    ref = next((r.get("ID-REF") for r in _kids(si, "SIGNAL-REF")), None)
                    sig = by_id.get(("SIGNAL", ref or ""))
                    out.append(_text(sig, "SHORT-NAME") if sig is not None else (ref or ""))
                for sw in _iter_tag(cur, "SWITCH"):
                    if _text(sw, "SHORT-NAME"):
                        out.append(_text(sw, "SHORT-NAME"))
                for r in _iter_tag(cur, "PDU-REF"):
                    sub = by_id.get(("PDU", r.get("ID-REF") or ""))
                    if sub is not None and sub is not cur:
                        todo.append(sub)
            if visits[0] <= MAX_VISITS:  # a result cut by the visit budget is not a complete one: not remembered
                memo[id(pdu)] = out
            return out

        memo: dict[int, list[str]] = {}
        visits = [0]
        frames, pdus, signals, ecus, ctxs = [], [], [], [], []
        for fr in _iter_tag(root, "FRAME"):
            if len(frames) >= MAX_ROWS:
                break
            names: list[str] = []
            for pi in _iter_tag(fr, "PDU-INSTANCE"):
                ref = next((r.get("ID-REF") for r in _kids(pi, "PDU-REF")), None)
                if ("PDU", ref or "") in by_id:
                    names += sig_names(by_id[("PDU", ref or "")])
            frames.append("\t".join((fr.get("ID", ""), _text(fr, "SHORT-NAME"), _text(fr, "BYTE-LENGTH"), _text(fr, "FRAME-TYPE")
                                     or _text(fr, "PDU-TYPE"), ",".join(idents.get(fr.get("ID", ""), [])),
                                     ",".join(names[:64]))))
        ctx.check()
        for p in _iter_tag(root, "PDU"):
            if len(pdus) >= MAX_ROWS:
                break
            pdus.append("\t".join((p.get("ID", ""), _text(p, "SHORT-NAME"), _text(p, "BYTE-LENGTH"), _text(p, "PDU-TYPE"),
                                   str(len(list(_iter_tag(p, "SIGNAL-INSTANCE")))), _one_line(next(
                                       (c.text for c in p if _local(c.tag) == "DESC"), "")))))
        for s in _iter_tag(root, "SIGNAL"):
            if len(signals) >= MAX_ROWS:
                break
            coding = by_id.get(("CODING", next((r.get("ID-REF") for r in _kids(s, "CODING-REF")), "") or ""))
            bits = next((_text(c, "BIT-LENGTH") for c in _iter_tag(coding, "CODED-TYPE")), "") if coding is not None else ""
            signals.append("\t".join((s.get("ID", ""), _text(s, "SHORT-NAME"), bits)))
        for ecu in _iter_tag(root, "ECU"):
            if len(ecus) >= 4096:
                break
            sw = next((_one_line(e.text) for e in ecu.iter() if _local(e.tag) == "SW_VERSION"), "")
            ecus.append("\t".join((ecu.get("ID", ""), _text(ecu, "SHORT-NAME"), ",".join(_text(c, "SHORT-NAME") for c in _iter_tag(ecu, "CONTROLLER")), sw)))
            for app in (e for e in ecu.iter() if _local(e.tag) == "APPLICATION"):
                aid = next((_one_line(e.text) for e in app if _local(e.tag) == "APPLICATION_ID"), "")
                adesc = next((_one_line(e.text) for e in app if _local(e.tag) == "APPLICATION_DESCRIPTION"), "")
                for cx in (e for e in app.iter() if _local(e.tag) == "CONTEXT"):
                    if len(ctxs) < MAX_ROWS:
                        ctxs.append("\t".join((_text(ecu, "SHORT-NAME"), aid, _one_line(next((e.text for e in cx if _local(e.tag) == "CONTEXT_ID"), "")),
                                               adesc, _one_line(next((e.text for e in cx if _local(e.tag) == "CONTEXT_DESCRIPTION"), "")))))
        meta = ctx.meta
        if root.get("VERSION"):
            meta["fibex_version"] = root.get("VERSION")
        proj = next(_iter_tag(root, "PROJECT"), None)
        if proj is not None and _text(proj, "SHORT-NAME"):
            meta["fibex_project"] = _text(proj, "SHORT-NAME")
        clusters = [f"{_text(c, 'SHORT-NAME')} {_text(c, 'SPEED')} {_text(c, 'PROTOCOL')}".strip() for c in _iter_tag(root, "CLUSTER")]
        if clusters:
            meta["fibex_clusters"] = clusters[:64]
        meta.update(fibex_frames=len(frames), fibex_pdus=len(pdus), fibex_signals=len(signals), fibex_ecus=len(ecus),
                    fibex_dlt_contexts=len(ctxs))
        if not (frames or pdus or ecus or signals):
            meta["opened_empty"] = True
        for name, rows in (("ecus.txt", ecus), ("dlt_contexts.txt", ctxs), ("frames.txt", frames), ("pdus.txt", pdus),
                           ("signals.txt", signals)):
            if rows:
                ctx.add_file(name, ("\n".join(rows) + "\n").encode("utf-8", "replace"))


HANDLERS = [Fibex]
