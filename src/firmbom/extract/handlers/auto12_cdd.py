"""CANdela diagnostic descriptions (``.cdd``: ``CANDELA`` root, ``ECUDOC`` / ``ECU`` / ``VAR`` / ``DIAGCLASS`` / ``DIAGINST``).
Listed, nothing is decoded.

No public schema exists (the DTD ``candela.dtd`` is not distributed with the files). The element names read here are those
visible in public sample files and read by the open ``cantools`` CDD loader (``cantools/database/diagnostics/formats/cdd.py``,
read for the element names only): ``CANDELA`` (``dtdvers``), ``ECUDOC`` (``doctype``, ``languages``), ``ECU`` / ``VAR``
(variants, each with a ``QUAL`` qualifier and a ``NAME``), ``DIAGCLASS`` and ``DIAGINST`` (diagnostic instances: the
services and data identifiers of a variant). What the instances mean is not interpreted: the qualifier names are listed so a
diagnostic description can be tied to a firmware and a tester flash package.

Output: ``variants.txt`` (ECU id, variant id, variant qualifier, variant name), ``diag.txt`` (variant qualifier, class
qualifier, instance qualifier, instance name) and element counts in the format info. A DOCTYPE that only names an external DTD
is accepted (it is never fetched); an internal subset or an entity declaration is refused.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from ..base import Handler, NotThisFormat, read_at

MAX_TEXT = 512 << 20
MAX_ROWS = 300_000
_COUNTED = ("ECU", "VAR", "DIAGCLASS", "DIAGINST", "SERVICE", "PROTOCOLSERVICE", "DATAOBJ", "DATATYPES", "DID", "TEXTTBL")


def _name(el) -> str:
    """The first language variant of the element's NAME child (the text of its first ``TUV``)."""
    for c in el:
        if c.tag == "NAME":
            for t in c:
                if t.tag == "TUV":
                    return " ".join((t.text or "").split())[:200]
            return " ".join((c.text or "").split())[:200]
    return ""


def _qual(el) -> str:
    for c in el:
        if c.tag == "QUAL":
            return " ".join((c.text or "").split())[:200]
    return ""


class Cdd(Handler):
    name = "cdd"
    magics = [(0, b"<?xml"), (0, b"\xef\xbb\xbf<?xml"), (0, b"<CANDELA")]
    carvable = False
    priority = 36

    def probe(self, f, offset, size):
        head = read_at(f, offset, 8192)
        if re.search(rb"<CANDELA[\s>]", head) is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(offset)
            raw = f.read(MAX_TEXT if length is None else min(length, MAX_TEXT))
        if re.search(rb"<!ENTITY|<!DOCTYPE[^>]*\[", raw[:65536], re.I):
            raise NotThisFormat("CDD with an entity declaration or an internal DTD subset is refused")
        try:
            root = ET.fromstring(raw)
        except (ET.ParseError, ValueError) as ex:
            raise NotThisFormat(f"not well-formed XML: {ex}") from ex
        if root.tag != "CANDELA":
            raise NotThisFormat("root is not CANDELA")
        ctx.check()
        counts = {k: 0 for k in _COUNTED}
        for el in root.iter():
            if el.tag in counts:
                counts[el.tag] += 1
        variants: list[str] = []
        diag: list[str] = []
        doc = root.find("ECUDOC")
        for ecu in (doc.findall("ECU") if doc is not None else []):
            ctx.check()
            for var in ecu.findall("VAR"):
                vq = _qual(var)
                if len(variants) < MAX_ROWS:
                    variants.append("\t".join((ecu.get("id", ""), var.get("id", ""), vq, _name(var))))
                for cls in var.iter("DIAGCLASS"):
                    for inst in cls.findall("DIAGINST"):
                        if len(diag) < MAX_ROWS:
                            diag.append("\t".join((vq, _qual(cls), _qual(inst), _name(inst))))
        meta = ctx.meta
        meta["cdd_dtd_version"] = root.get("dtdvers", "")
        if doc is not None:
            for k in ("doctype", "languages"):
                if doc.get(k):
                    meta[f"cdd_{k}"] = doc.get(k)
        meta.update({f"cdd_{k.lower()}": v for k, v in counts.items() if v})
        meta["cdd_variants"] = len(variants)
        meta["cdd_diag_instances"] = len(diag)
        if not variants:
            meta["opened_empty"] = True
        if variants:
            ctx.add_file("variants.txt", ("\n".join(variants) + "\n").encode("utf-8", "replace"))
        if diag:
            ctx.add_file("diag.txt", ("\n".join(diag) + "\n").encode("utf-8", "replace"))


HANDLERS = [Cdd]
