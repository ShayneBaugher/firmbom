"""PDX packages and the other ODX document kinds (ODX-D, -C, -CS, -V, -E, -M, -FD).

PDX: a zip file with a catalogue ``index.xml`` (root ``CATALOG``: ``ABLOCKS`` of ``ABLOCK`` with ``FILES`` of ``FILE``,
each carrying a ``MIME-TYPE`` such as ``application/x-asam.odx.odx-d``). Layout of the catalogue: ASAM MCD-2 D (ODX)
2.2 package format; checked against the catalogue written by the open-source ``odxtools`` (MIT,
https://github.com/mercedes-benz/odxtools, ``examples/somersault.pdx``, a public sample whose ``index.xml`` is the
reference here).

The members are the zip's own (``Zip`` extracts them); on top of that the handler

* checks the catalogue against the archive: files the catalogue lists but the archive lacks (``pdx_missing_files``, a
  warning), files the archive holds that the catalogue does not list (``pdx_unlisted_files``), and counts by MIME type
  (``pdx_file_kinds``);
* resolves the external ``DATAFILE`` of every ODX-F flash data against the members (its own folder first, then the
  package root, then a unique file name) and writes what the flash description says about that file onto the member
  (``odx_flashdata``, ``odx_datablock``, ``load_address``, ``odx_segment_check``, ``odx_closed``); a file the
  description marks encrypted or compressed is named closed, a ``LATEBOUND-DATAFILE`` that is absent is expected and
  not a warning, any other missing file is a warning (``pdx_unresolved_datafiles``).

ODX documents other than ODX-F (a lone ``.odx-d``, or the same inside a PDX) are *listed*: the document category, its
short name and revision and the named layers or items it declares (``layers.txt``: kind, short name, ID), plus counts.
The content (services, parameters, units) stays in the XML: the file itself is the member the diagnostic detectors read.
"""

from __future__ import annotations

import posixpath
import re
import zipfile
from typing import Any

from ...core.textscan import blocks
from ..base import Handler, NotThisFormat, Window, norm_rel, read_at
from .archives import Zip
from .odx import (MAX_ODX, _ID, _LN, _REV, _SN, _first, closed_reason, parse_flash, pieces)

TAIL = 1 << 20
MAX_LISTED = 5000
_CATALOG_BLOCK = re.compile(r"<ABLOCK(?=[\s>])[^<>]{0,500}>")
_FILE = re.compile(r"<FILE(?=[\s>])([^<>]{0,500})>\s*([^<]{1,500}?)\s*</FILE>")
_MIME = re.compile(r'\bMIME-TYPE="([^"]{1,120})"')
_FILES_OPEN = re.compile(r"<FILES(?=[\s>])[^<>]{0,100}>")

# category element -> (document extension, the items it declares, listed in layers.txt)
CATEGORIES: dict[str, tuple[str, tuple[str, ...]]] = {
    "DIAG-LAYER-CONTAINER": ("odx-d", ("PROTOCOL", "FUNCTIONAL-GROUP", "BASE-VARIANT", "ECU-VARIANT", "ECU-SHARED-DATA")),
    "COMPARAM-SPEC": ("odx-c", ("PROT-STACK",)),
    "COMPARAM-SUBSET": ("odx-cs", ("COMPARAM", "COMPLEX-COMPARAM")),
    "VEHICLE-INFO-SPEC": ("odx-v", ("VEHICLE-INFORMATION",)),
    "ECU-CONFIG": ("odx-e", ("CONFIG-DATA",)),
    "MULTIPLE-ECU-JOB-SPEC": ("odx-m", ("MULTIPLE-ECU-JOB",)),
    "FUNCTION-DICTIONARY": ("odx-fd", ("FUNCTION-NODE", "FUNCTION-NODE-GROUP")),
}
_ITEM_OPEN = {k: re.compile(rf"<{k}(?=[\s>])[^<>]{{0,1000}}>") for _e, kinds in CATEGORIES.values() for k in kinds}
_CATEGORY = re.compile(r"<(" + "|".join(CATEGORIES) + r")(?=[\s>])([^<>]{0,1000})>")
_SERVICE = re.compile(r"<DIAG-SERVICE(?=[\s>])[^<>]{0,500}>")
_DTC = re.compile(r"<DTC(?=[\s>])[^<>]{0,500}>")
_DTC_DOP = re.compile(r"<DTC-DOP(?=[\s>])[^<>]{0,500}>")
_LEVEL = re.compile(r"<LEVEL>\s*(\d{1,10})\s*</LEVEL>")
_TEXT = re.compile(r"<TEXT(?:\s[^<>]{0,200})?>\s*([^<]{0,300}?)\s*</TEXT>")
_SEMANTIC = re.compile(r'\bSEMANTIC="([^"]{1,100})"')
_TROUBLE = re.compile(r"<TROUBLE-CODE>\s*([^<]{1,40}?)\s*</TROUBLE-CODE>")
_DISPLAY = re.compile(r"<DISPLAY-TROUBLE-CODE>\s*([^<]{1,40}?)\s*</DISPLAY-TROUBLE-CODE>")
_JOB = re.compile(r"<SINGLE-ECU-JOB(?=[\s>])")
_REQUEST = re.compile(r"<REQUEST(?=[\s>])[^<>]{0,500}>")
_POSRESP = re.compile(r"<POS-RESPONSE(?=[\s>])[^<>]{0,500}>")
_PARAM = re.compile(r"<PARAM(?=[\s>])([^<>]{0,500})>")
_CODED = re.compile(r"<CODED-VALUE>\s*([^<]{1,40}?)\s*</CODED-VALUE>")
_BYTEPOS = re.compile(r"<BYTE-POSITION>\s*(\d{1,6})\s*</BYTE-POSITION>")
_BITLEN = re.compile(r"<BIT-LENGTH>\s*(\d{1,4})\s*</BIT-LENGTH>")
_REQ_REF = re.compile(r'<REQUEST-REF(?=[\s/>])[^<>]{0,300}?\bID-REF="([^"]{1,300})"')
_POS_REF = re.compile(r'<POS-RESPONSE-REF(?=[\s/>])[^<>]{0,300}?\bID-REF="([^"]{1,300})"')
_MODEL = re.compile(r'<ODX\b[^<>]{0,300}\bMODEL-VERSION="([^"]{1,20})"')


def _dtc_rows(layer: str, body: str, room: int) -> list[str]:
    """``dtcs.txt`` rows of one layer: layer, short name, trouble code, display code, then the DTC-DOP that declares it
    (``DTC-DOP`` short name), its coded bit length, the level, ``temporary`` (``IS-TEMPORARY``) and the text."""
    rows: list[str] = []
    spans: list[tuple[int, int]] = []
    dops = [(dm.start(), end, db, _first(_SN, db) or "") for dm, db, end in blocks(body, _DTC_DOP, "</DTC-DOP>")]
    spans = [(s, e) for s, e, _b, _n in dops]
    scopes = [(b, n, b.find("<DTCS")) for _s, _e, b, n in dops] + [(body, "", -1)]
    for k, (text, dop, dtcs_at) in enumerate(scopes):
        bits = ""
        if k < len(dops):
            head = text[:dtcs_at] if dtcs_at >= 0 else text
            bits = _first(_BITLEN, head) or ""
        for dm, db, _de in blocks(text, _DTC, "</DTC>"):
            if len(rows) >= room:
                return rows
            if k == len(dops) and any(s <= dm.start() < e for s, e in spans):
                continue  # already listed with its DTC-DOP
            opener = dm.group(0)
            temp = re.search(r'\bIS-TEMPORARY="(true|1)"', opener)
            rows.append("\t".join((layer, _first(_SN, db) or "", _first(_TROUBLE, db) or "", _first(_DISPLAY, db) or "", dop,
                                   bits, _first(_LEVEL, db) or "", "temporary" if temp else "", _first(_TEXT, db) or "")))
    return rows


def _message_prefixes(body: str, opener: re.Pattern, closer: str) -> dict[str, str]:
    """{id: hex} of the constant bytes each request / positive response starts with: ``CODED-CONST`` parameters in byte
    order from byte 0 while they follow each other (a variable or reserved parameter ends the prefix)."""
    out: dict[str, str] = {}
    for om, mb, _e in blocks(body, opener, closer):
        ident = _first(_ID, om.group(0))
        if not ident or len(out) >= MAX_LISTED:
            continue
        consts: dict[int, bytes] = {}
        for pm, pb, _pe in blocks(mb, _PARAM, "</PARAM>"):
            if "CODED-CONST" not in pm.group(1):
                continue
            pos, val, bits = _BYTEPOS.search(pb), _CODED.search(pb), _BITLEN.search(pb)
            if not (pos and val and bits) or int(bits.group(1)) % 8 or not 8 <= int(bits.group(1)) <= 64:
                continue
            try:
                v = int(val.group(1), 0)
                consts[int(pos.group(1))] = v.to_bytes(int(bits.group(1)) // 8, "big")
            except (ValueError, OverflowError):
                continue
        at, prefix = 0, b""
        while at in consts:
            prefix += consts[at]
            at += len(consts[at])
        out[ident] = prefix.hex()
    return out


# ----------------------------------------------------------------------------------------------------- catalogue

def parse_catalog(text: str) -> dict[str, Any] | None:
    """{"short", "files": [{"name", "mime", "ablock"}]} of a PDX ``index.xml``, None when it is not a CATALOG."""
    if "<CATALOG" not in text[:4096]:
        return None
    files: list[dict[str, str]] = []
    for _m, body, _e in blocks(text, _CATALOG_BLOCK, "</ABLOCK>"):
        ablock = _first(_SN, body)
        for fm in _FILE.finditer(body):
            mime = _MIME.search(fm.group(1))
            files.append({"name": fm.group(2), "mime": mime.group(1) if mime else "", "ablock": ablock or ""})
            if len(files) >= MAX_LISTED:
                break
    return {"short": _first(_SN, text[:8192]), "files": files}


def _kind(mime: str, name: str) -> str:
    m = re.search(r"odx\.([a-z-]+)$", mime.lower())
    if m:
        return m.group(1)
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return ext if ext.startswith("odx-") else (mime.rsplit("/", 1)[-1] or "other")


def _find(entries: dict[str, Any], base_dir: str, name: str) -> str | None:
    """The member a package-relative file name refers to: its own folder first, the package root, then a unique name."""
    want = norm_rel(name)
    for cand in (norm_rel(posixpath.join(base_dir, want)), want):
        if cand in entries and entries[cand].kind == "file" and entries[cand].sha256:
            return cand
    low = {r.lower(): r for r, e in entries.items() if e.kind == "file" and e.sha256}
    for cand in (norm_rel(posixpath.join(base_dir, want)).lower(), want.lower()):
        if cand in low:
            return low[cand]
    tail = posixpath.basename(want).lower()
    same = [r for r in low.values() if posixpath.basename(r).lower() == tail]
    return same[0] if len(same) == 1 else None


class Pdx(Handler):
    """A PDX package: a zip whose catalogue ``index.xml`` lists ODX documents and the files they use."""

    name = "pdx"
    magics = [(0, b"PK\x03\x04")]
    is_filesystem = True
    carvable = False
    priority = 62  # above the plain zip: the same members, plus the catalogue and flash data checks

    def probe(self, f, offset, size):
        if offset != 0 or size < 128:
            return None
        if b"index.xml" not in read_at(f, max(0, size - TAIL), TAIL):  # the central directory lists every name
            return None
        try:
            zf = zipfile.ZipFile(Window(f, 0, None))
            info = next((i for i in zf.infolist() if i.filename.lower() == "index.xml" and i.file_size <= 4 << 20),
                        None)
            if info is None:
                return None
            with zf.open(info) as m:
                head = m.read(4096)
        except Exception:  # noqa: BLE001 - not a readable zip, or a member it cannot decode: not a PDX
            return None
        if b"<CATALOG" not in head:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        Zip().extract(src, offset, length, ctx, m)
        ctx.meta["archive_kind"] = "pdx"
        entries = ctx.entries
        cat_rel = next((r for r, e in entries.items() if e.kind == "file" and e.sha256 and r.lower() == "index.xml"), None)
        if cat_rel is None:
            raise NotThisFormat("no readable catalogue")
        cat = parse_catalog(self._text(ctx, cat_rel, 4 << 20))
        if cat is None:
            ctx.warn("pdx: index.xml is not a CATALOG; the package is read as a plain zip")
            return
        if cat["short"]:
            ctx.meta["pdx_catalog"] = cat["short"]
        self._check_catalog(ctx, cat, cat_rel)
        for rel in sorted(entries):
            ctx.check()
            if entries[rel].kind == "file" and entries[rel].sha256 and rel.lower().endswith(".odx-f"):
                self._resolve_flash(ctx, rel)

    @staticmethod
    def _text(ctx, rel: str, limit: int) -> str:
        with open(ctx.store.path(ctx.entries[rel].sha256), "rb") as f:
            return f.read(limit).decode("utf-8", "replace")

    @staticmethod
    def _check_catalog(ctx, cat: dict, cat_rel: str) -> None:
        entries = ctx.entries
        listed: set[str] = set()
        kinds: dict[str, int] = {}
        missing: list[str] = []
        for fl in cat["files"]:
            kinds[_kind(fl["mime"], fl["name"])] = kinds.get(_kind(fl["mime"], fl["name"]), 0) + 1
            rel = _find(entries, "", fl["name"])
            if rel is None:
                missing.append(fl["name"])
            else:
                listed.add(rel)
                entries[rel].meta["pdx_kind"] = _kind(fl["mime"], fl["name"])
        if kinds:
            ctx.meta["pdx_file_kinds"] = dict(sorted(kinds.items()))
        if missing:
            ctx.meta["pdx_missing_files"] = missing[:100]
            ctx.warn(f"pdx: {len(missing)} file(s) the catalogue lists are not in the package (first: {missing[0]})")
        unlisted = sorted(r for r, e in entries.items() if e.kind == "file" and r not in listed and r != cat_rel)
        if unlisted:
            ctx.meta["pdx_unlisted_files"] = unlisted[:100]

    def _resolve_flash(self, ctx, rel: str) -> None:
        info = parse_flash(self._text(ctx, rel, MAX_ODX))
        if info is None:
            return
        base = posixpath.dirname(rel)
        unresolved: list[str] = []
        resolved = 0
        for mem in info["ecu_mems"]:
            by_fd: dict[str, list[dict]] = {}
            for db in mem["datablocks"].values():
                by_fd.setdefault(db.get("flashdata"), []).append(db)
            for fid, fd in mem["flashdatas"].items():
                if fd["intern"] or not fd["datafile"]:
                    continue
                target = _find(ctx.entries, base, fd["datafile"])
                if target is None:
                    if not fd["late"]:
                        unresolved.append(fd["datafile"])
                    continue
                resolved += 1
                self._annotate(ctx, ctx.entries[target], fd, by_fd.get(fid, []))
        if resolved:
            ctx.meta["pdx_resolved_datafiles"] = ctx.meta.get("pdx_resolved_datafiles", 0) + resolved
        if unresolved:
            ctx.meta.setdefault("pdx_unresolved_datafiles", []).extend(sorted(set(unresolved))[:100])
            ctx.warn(f"pdx: {rel}: flash data file(s) not in the package: {', '.join(sorted(set(unresolved))[:5])}")

    @staticmethod
    def _annotate(ctx, entry, fd: dict, dbs: list[dict]) -> None:
        meta = entry.meta
        meta.update(odx_flashdata=fd["short"], odx_data_format=fd["format"] or "unknown")
        if dbs:
            meta["odx_datablock"] = ",".join(db["short"] for db in dbs)
        if any(db["signed"] for db in dbs):
            meta["odx_signed"] = "true"
        closed = next((c for c in map(closed_reason, [fd.get("encrypt_compress")] +
                                      [s["method"] for db in dbs for s in db["segments"]]) if c), None)
        if closed:
            meta["odx_closed"] = closed
            ctx.warn(f"pdx: {entry.rel}: {closed}; its bytes are not code")
            return
        if fd["format"] != "BINARY":
            return
        parts, why = pieces(dbs, entry.size)
        if why:
            meta["odx_segment_check"] = "unverified"
            ctx.warn(f"pdx: {entry.rel}: {why}")
        elif parts:
            meta.update(parts[0][4])
            meta["load_address"] = f"0x{parts[0][0]:08x}"
            meta.pop("odx_payload_offset", None)
            if len(parts) > 1:
                meta["odx_segments"] = ",".join(f"0x{a:08x}+{n}" for a, n, *_ in parts)


# ------------------------------------------------------------------------------------------ other ODX documents

class OdxDocument(Handler):
    """An ODX document that is not a flash description: named and listed."""

    name = "odx-doc"
    magics = [(0, b"<?xml"), (0, b"\xef\xbb\xbf<?xml"), (0, b"<ODX")]
    carvable = False
    priority = 38

    def probe(self, f, offset, size):
        head = read_at(f, offset, 16384)
        i = head.find(b"<ODX")
        if i < 0:
            return None
        m = _CATEGORY.search(head.decode("utf-8", "replace"), i)
        if m is None:
            return None
        return self.match(offset, None, category=m.group(1))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(offset)
            raw = f.read(MAX_ODX if length is None else min(length, MAX_ODX))
        text = raw.decode("utf-8", "replace")
        cm = _CATEGORY.search(text, max(0, text.find("<ODX")))
        if cm is None:
            raise NotThisFormat("no ODX category element")
        category = cm.group(1)
        ext, kinds = CATEGORIES[category]
        if "</ODX>" not in text[-512:]:
            ctx.warn("odx: the document does not end with </ODX> (truncated or damaged); what follows is what was readable")
        close = re.compile(rf"</{category}>")
        body = next((b for _m, b, _e in blocks(text, re.compile(rf"<{category}(?=[\s>])[^<>]{{0,1000}}>"), close)),
                    text[cm.end():])
        short = _first(_SN, body)
        meta = ctx.meta
        meta.update(odx_category=category, odx_document=ext)
        for k, v in (("odx_short_name", short), ("odx_long_name", _first(_LN, body)),
                     ("odx_revision", _first(_REV, body)), ("odx_model_version", _first(_MODEL, text[:2048]))):
            if v:
                meta[k] = v
        lines: list[str] = []
        counts: dict[str, int] = {}
        for kind in kinds:
            for im, ib, _e in blocks(body, _ITEM_OPEN[kind], f"</{kind}>"):
                counts[kind] = counts.get(kind, 0) + 1
                if len(lines) < MAX_LISTED:
                    lines.append("\t".join((kind, _first(_SN, ib) or "", _first(_ID, im.group(0)) or "")))
        if counts:
            meta["odx_items"] = counts
        if category == "DIAG-LAYER-CONTAINER":
            meta["odx_diag_services"] = len(_SERVICE.findall(body))
            meta["odx_ecu_jobs"] = len(_JOB.findall(body))
        ctx.add_file("layers.txt", ("\n".join(lines) + "\n").encode("utf-8") if lines else b"",
                     meta={"odx_document": ext})
        if category == "DIAG-LAYER-CONTAINER":
            self._services_and_dtcs(ctx, body, kinds)

    @staticmethod
    def _services_and_dtcs(ctx, body: str, kinds: tuple[str, ...]) -> None:
        """``services.txt`` (layer, service, semantic, request prefix, positive response prefixes) and ``dtcs.txt`` (layer,
        short name, trouble code, display code). The prefixes are the constant bytes a message starts with (service id,
        sub-function or identifier), in hex."""
        services: list[str] = []
        dtcs: list[str] = []
        requests = _message_prefixes(body, _REQUEST, "</REQUEST>")
        responses = _message_prefixes(body, _POSRESP, "</POS-RESPONSE>")
        for kind in kinds:
            for _m, layer_body, _e in blocks(body, _ITEM_OPEN[kind], f"</{kind}>"):
                ctx.check()
                layer = _first(_SN, layer_body) or ""
                for sm, sb, _se in blocks(layer_body, _SERVICE, "</DIAG-SERVICE>"):
                    if len(services) < MAX_LISTED:
                        req = _REQ_REF.search(sb)
                        pos = [responses.get(r, "") for r in _POS_REF.findall(sb)]
                        services.append("\t".join((layer, _first(_SN, sb) or "", _first(_SEMANTIC, sm.group(0)) or "",
                                                   requests.get(req.group(1), "") if req else "", "|".join(p for p in pos if p))))
                dtcs.extend(_dtc_rows(layer, layer_body, MAX_LISTED - len(dtcs)))
        if services:
            ctx.add_file("services.txt", ("\n".join(services) + "\n").encode("utf-8"))
        if dtcs:
            ctx.meta["odx_dtcs"] = len(dtcs)
            ctx.add_file("dtcs.txt", ("\n".join(dtcs) + "\n").encode("utf-8"))


HANDLERS = [Pdx, OdxDocument]
