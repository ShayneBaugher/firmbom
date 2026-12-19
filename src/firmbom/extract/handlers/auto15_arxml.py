"""CAN communication matrix of an AUTOSAR system description (ARXML): ``CAN-CLUSTER`` -> ``CAN-FRAME-TRIGGERING`` ->
``FRAME`` -> ``PDU`` -> ``I-SIGNAL-TO-I-PDU-MAPPING`` -> ``I-SIGNAL``.

Layout: the public AUTOSAR XML schema element names (R3.x ``AUTOSAR_3-2-3``/R4.x ``AUTOSAR_00050``) as read by the open
``cantools`` ARXML loader (read for the element names and the reference chain only; this is a separate implementation).

Output (next to ``components.txt``):

* ``can_frames.txt``: ``cluster<TAB>frame<TAB>id<TAB>standard|extended<TAB>length<TAB>pdu<TAB>signals``
* ``can_signals.txt``: ``frame<TAB>signal<TAB>start<TAB>length<TAB>little_endian|big_endian`` (start bit as written in the
  mapping; the byte order is the mapping's ``PACKING-BYTE-ORDER``, little endian when absent).

Signal values (scaling, units, signedness), senders, multiplexed and container PDUs are not decoded: a frame whose PDU holds no
direct signal mapping is listed with zero signals. The file is parsed through ``parse_bounded`` (depth and element limits);
a document larger than ``MAX_DOM`` is not parsed for the matrix (a warning says so) and a DOCTYPE or entity declaration makes
it skipped.
"""

from __future__ import annotations

import re
from xml.etree.ElementTree import Element

from ..base import ExtractContext, NotThisFormat
from ..xmlsafe import parse_bounded

MAX_DOM = 48 << 20
MAX_ROWS = 300_000
_NUM = re.compile(r"\s*(0[xX][0-9A-Fa-f]+|0[bB][01]+|0[0-7]+|[1-9]\d*|0)\s*\Z")


def _tag(el: Element) -> str:
    t = el.tag
    return t.rsplit("}", 1)[-1] if isinstance(t, str) else ""


def _kids(el: Element, name: str):
    return [c for c in el if _tag(c) == name]


def _kid(el: Element, name: str) -> Element | None:
    for c in el:
        if _tag(c) == name:
            return c
    return None


def _text(el: Element | None) -> str:
    return (el.text or "").strip() if el is not None else ""


def _num(el: Element | None) -> int | None:
    m = _NUM.match(el.text or "") if el is not None else None
    if m is None:
        return None
    s = m.group(1).lower()
    if s.startswith("0x"):
        return int(s, 16)
    if s.startswith("0b"):
        return int(s, 2)
    return int(s, 8) if len(s) > 1 and s[0] == "0" else int(s)  # AUTOSAR integers: a leading 0 is octal


MAX_INDEX = 1_500_000


def _index(root: Element, ctx: ExtractContext) -> dict[str, Element]:
    """``/pkg/sub/name`` -> element for every element that has a ``SHORT-NAME`` (a path counts only the named ancestors, as
    AUTOSAR references do, so the PDU triggerings inside a cluster are reachable too)."""
    out: dict[str, Element] = {}
    todo = [(root, "")]
    n = 0
    while todo:
        el, path = todo.pop()
        n += 1
        if not n & 4095:
            ctx.check()
        name = ""
        for c in el:
            if _tag(c) == "SHORT-NAME":
                name = (c.text or "").strip()
                break
        if name:
            path = f"{path}/{name}"
            if len(out) < MAX_INDEX:
                out.setdefault(path, el)
        for c in el:
            if len(c):
                todo.append((c, path))
    return out

def _ref(parent: Element | None, names: tuple[str, ...], idx: dict[str, Element]) -> Element | None:
    if parent is None:
        return None
    for n in names:
        r = _kid(parent, n)
        if r is not None and r.text:
            return idx.get(r.text.strip())
    return None


def _triggerings(cluster: Element):
    """The ``CAN-FRAME-TRIGGERING`` elements of a cluster (R4 variants/conditional or R3 plain physical channels)."""
    found = []
    for el in cluster.iter():
        if _tag(el) == "CAN-FRAME-TRIGGERING":
            found.append(el)
    return found


def _mappings(pdu: Element) -> list[Element]:
    out: list[Element] = []
    for holder in ("I-SIGNAL-TO-PDU-MAPPINGS", "SIGNAL-TO-PDU-MAPPINGS", "I-SIGNAL-TO-I-PDU-MAPPINGS"):
        for h in _kids(pdu, holder):
            out.extend(_kids(h, "I-SIGNAL-TO-I-PDU-MAPPING"))
    return out


def _signal_rows(mp: Element, idx: dict[str, Element]) -> tuple[str, str, str, str, str] | None:
    sig = _ref(mp, ("I-SIGNAL-REF", "SIGNAL-REF"), idx)
    if sig is None or _tag(sig) not in ("I-SIGNAL", "SIGNAL", "SYSTEM-SIGNAL"):
        return None  # absent, or a signal group
    system = _ref(sig, ("SYSTEM-SIGNAL-REF",), idx)
    if system is not None and _tag(system) != "SYSTEM-SIGNAL":
        return None  # an I-SIGNAL that stands for a signal group
    name = _text(_kid(sig, "SHORT-NAME"))
    slen = _num(_kid(sig, "LENGTH"))
    if slen is None and system is not None:
        slen = _num(_kid(system, "LENGTH"))
    start = _num(_kid(mp, "START-POSITION"))
    order = "big_endian" if _text(_kid(mp, "PACKING-BYTE-ORDER")) == "MOST-SIGNIFICANT-BYTE-FIRST" else "little_endian"
    sysname = _text(_kid(system, "SHORT-NAME")) if system is not None else ""
    return name, "" if start is None else str(start), "" if slen is None else str(slen), order, sysname


MAX_PDU_DEPTH = 8


def _signals(pdu: Element, frame: str, idx: dict[str, Element], selector: list[int], depth: int,
             ctx: ExtractContext) -> list[tuple[str, str, str, str, str]]:
    """The signals a PDU carries: its own mappings, a secured PDU's payload, a multiplexed PDU's selector and its static
    and dynamic parts (to ``MAX_PDU_DEPTH`` levels; container PDUs are not expanded)."""
    ctx.check()
    out: list[tuple[str, str, str, str, str]] = []
    if depth > MAX_PDU_DEPTH:
        return out
    tag = _tag(pdu)
    if tag == "SECURED-I-PDU":
        inner = _ref(pdu, ("PAYLOAD-REF",), idx)  # a PDU triggering of the cluster, or the PDU itself
        if inner is not None and _tag(inner) == "PDU-TRIGGERING":
            inner = _ref(inner, ("I-PDU-REF", "PDU-REF"), idx)
        return _signals(inner, frame, idx, selector, depth + 1, ctx) if inner is not None else out
    for mp in _mappings(pdu):
        row = _signal_rows(mp, idx)
        if row is not None:
            out.append(row)
    if tag == "MULTIPLEXED-I-PDU":
        start, length = _num(_kid(pdu, "SELECTOR-FIELD-START-POSITION")), _num(_kid(pdu, "SELECTOR-FIELD-LENGTH"))
        big = _text(_kid(pdu, "SELECTOR-FIELD-BYTE-ORDER")) == "MOST-SIGNIFICANT-BYTE-FIRST"
        out.append((f"{frame}_selector{selector[0]}", "" if start is None else str(start),
                    "" if length is None else str(length), "big_endian" if big else "little_endian", ""))
        selector[0] += 1
        for part in _kids(pdu, "DYNAMIC-PARTS") + _kids(pdu, "DYNAMIC-PART"):
            for alt in part.iter():
                if _tag(alt) != "DYNAMIC-PART-ALTERNATIVE":
                    continue
                inner = _ref(alt, ("I-PDU-REF",), idx)
                if inner is not None and inner is not pdu:
                    # the selector is mapped into every alternative; it is listed once, as the selector
                    out.extend(r for r in _signals(inner, frame, idx, selector, depth + 1, ctx) if r[1] != ("" if start is None else str(start)))
        for part in _kids(pdu, "STATIC-PARTS") + _kids(pdu, "STATIC-PART"):
            for ref in part.iter():
                inner = idx.get((ref.text or "").strip()) if _tag(ref) == "I-PDU-REF" else None
                if inner is not None and inner is not pdu:
                    out.extend(_signals(inner, frame, idx, selector, depth + 1, ctx))
    return out



def can_matrix(raw: bytes, ctx: ExtractContext) -> dict[str, int]:
    """Add ``can_frames.txt`` / ``can_signals.txt`` for the CAN clusters in ``raw``; the counts are returned."""
    if len(raw) > MAX_DOM:
        ctx.warn(f"arxml: document larger than {MAX_DOM >> 20} MiB: the CAN matrix is not read")
        return {}
    if b"<!DOCTYPE" in raw[:8192] or b"<!ENTITY" in raw[:65536]:
        return {}
    try:
        root = parse_bounded(raw, check=ctx.check)
    except NotThisFormat as ex:
        ctx.warn(f"arxml: CAN matrix not read ({ex})")
        return {}
    clusters = [el for el in root.iter() if _tag(el) == "CAN-CLUSTER"]
    if not clusters:
        return {}
    idx = _index(root, ctx)
    frames: list[str] = []
    sigs: list[str] = []
    for cluster in clusters:
        cname = _text(_kid(cluster, "SHORT-NAME"))
        for ft in _triggerings(cluster):
            ctx.check()
            frame = _ref(ft, ("FRAME-REF",), idx)
            if frame is None:
                continue
            fname = _text(_kid(frame, "SHORT-NAME"))
            ident = _num(_kid(ft, "IDENTIFIER"))
            ext = _text(_kid(ft, "CAN-ADDRESSING-MODE")) == "EXTENDED"
            length = _num(_kid(frame, "FRAME-LENGTH"))
            pdu = None
            for maps in _kids(frame, "PDU-TO-FRAME-MAPPINGS"):
                for pm in _kids(maps, "PDU-TO-FRAME-MAPPING"):
                    pdu = pdu or _ref(pm, ("PDU-REF", "I-PDU-REF"), idx)
            rows = 0
            if pdu is not None:
                for s in _signals(pdu, fname, idx, [1], 0, ctx):
                    if len(sigs) < MAX_ROWS:
                        sigs.append("\t".join((fname, *s)))
                        rows += 1
            if len(frames) < MAX_ROWS:
                frames.append("\t".join((cname, fname, "" if ident is None else f"{ident:#x}",
                                         "extended" if ext else "standard", "" if length is None else str(length),
                                         _text(_kid(pdu, "SHORT-NAME")) if pdu is not None else "", str(rows))))
    counts: dict[str, int] = {}
    if frames:
        counts["can_frames"] = len(frames)
        counts["can_signals"] = len(sigs)
        ctx.add_file("can_frames.txt", ("\n".join(frames) + "\n").encode("utf-8", "replace"))
        if sigs:
            ctx.add_file("can_signals.txt", ("\n".join(sigs) + "\n").encode("utf-8", "replace"))
    return counts
