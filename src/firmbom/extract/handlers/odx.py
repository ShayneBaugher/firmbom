"""ASAM ODX-F flash descriptions (``.odx-f``, also inside ``.pdx`` packages, which are zip files).

An ODX-F file describes the flashware of an ECU: ``ECU-MEM`` → ``SESSIONS`` (what a tester flashes together,
with the identifications it expects) → ``DATABLOCKS`` (code/data blocks with ``SEGMENTS`` start addresses and
``OWN-IDENTS``) → ``FLASHDATAS``. Internal flash data carry the payload in the XML (``<DATA>``) in the format
``DATAFORMAT SELECTION`` names: ``INTEL-HEX``, ``MOTOROLA-S`` (record text) or ``BINARY`` (hex digits);
external flash data name a file of the package (``<DATAFILE>``).

The handler emits each internal payload as a file (``<FLASHDATA short name>.hex|.s19|.bin``) so that it is
unpacked and analysed like any image; :func:`parse_flash` is the shared parser the ODX detector uses for the
session/datablock identity. Parsing is linear tag scanning (no XML parser on untrusted input).
"""

from __future__ import annotations

import re

from ...core.textscan import blocks
from ..base import Handler, NotThisFormat, read_at
from ..flashimage import Segment, emit_images

MAX_ODX = 256 << 20
_SN = re.compile(r"<SHORT-NAME>\s*([^<]{1,200}?)\s*</SHORT-NAME>")
_LN = re.compile(r"<LONG-NAME>\s*([^<]{1,500}?)\s*</LONG-NAME>")
_ID = re.compile(r'\bID="([^"]{1,200})"')
_IDREF = re.compile(r'\bID-REF="([^"]{1,200})"')
_TYPE_ATTR = re.compile(r'\b(?:xsi:)?type="([^"]{1,80})"', re.I)
_DB_TYPE = re.compile(r'\bTYPE="([^"]{1,40})"')
_FORMAT = re.compile(r'<DATAFORMAT\b[^<>]{0,200}\bSELECTION="([^"]{1,40})"')
_ENC = re.compile(r"<ENCRYPT-COMPRESS-METHOD\b[^<>]{0,200}>\s*([^<]{0,64}?)\s*</ENCRYPT-COMPRESS-METHOD>")
_DATAFILE = re.compile(r"<DATAFILE\b[^<>]{0,200}>\s*([^<]{1,300}?)\s*</DATAFILE>")
_START = re.compile(r"<SOURCE-START-ADDRESS>\s*([0-9A-Fa-f]{1,16})\s*</SOURCE-START-ADDRESS>")
_REV = re.compile(r"<REVISION-LABEL>\s*([^<]{1,100}?)\s*</REVISION-LABEL>")
_VALUE = re.compile(r"<IDENT-VALUE\b[^<>]{0,200}>\s*([^<]{0,200}?)\s*</IDENT-VALUE>")
# the lookahead keeps <FLASHDATA from matching <FLASHDATA-REF, <ECU-MEM from <ECU-MEM-CONNECTOR, <SESSION from <SESSION-DESC
_OPEN = {k: re.compile(rf"<{k}(?=[\s/>])[^<>]{{0,1000}}>") for k in (
    "FLASH", "ECU-MEM", "SESSION", "DATABLOCK", "FLASHDATA", "OWN-IDENT", "EXPECTED-IDENT", "DATA", "SEGMENT")}
_EXT = {"INTEL-HEX": "hex", "MOTOROLA-S": "s19", "BINARY": "bin"}
_SAFE = re.compile(r"[^A-Za-z0-9_.-]+")


def _first(rx: re.Pattern, text: str) -> str | None:
    m = rx.search(text)
    return m.group(1).strip() if m else None


def _idents(body: str, tag: str) -> list[tuple[str, str]]:
    out = []
    for _m, b, _e in blocks(body, _OPEN[tag], f"</{tag}>"):
        name, value = _first(_SN, b), _first(_VALUE, b)
        if name and value:
            out.append((name, value))
    return out


def file_name(short: str, fmt: str | None) -> str:
    return f"{_SAFE.sub('_', short)[:120] or 'flashdata'}.{_EXT.get((fmt or '').upper(), 'dat')}"


def parse_flash(text: str) -> dict | None:
    """{"flash", "revision", "ecu_mems": [{"name", "sessions": [...], "datablocks": {...}, "flashdatas": {...}}]}"""
    if "<FLASH" not in text or "<ODX" not in text[:65536]:
        return None
    out: dict = {"ecu_mems": []}
    for _m, flash, _e in blocks(text, _OPEN["FLASH"], "</FLASH>"):
        out["flash"] = _first(_SN, flash)
        out["revision"] = _first(_REV, flash)
        for _m2, mem, _e2 in blocks(flash, _OPEN["ECU-MEM"], "</ECU-MEM>"):
            rec: dict = {"name": _first(_SN, mem), "sessions": [], "datablocks": {}, "flashdatas": {}}
            for k, (m3, fd, _e3) in enumerate(blocks(mem, _OPEN["FLASHDATA"], "</FLASHDATA>")):
                fid = _first(_ID, m3.group(0)) or _first(_SN, fd) or f"#flashdata{k}"
                kind = (_first(_TYPE_ATTR, m3.group(0)) or "").upper()
                data = next((b for _m4, b, _e4 in blocks(fd, _OPEN["DATA"], "</DATA>")), None)
                rec["flashdatas"][fid] = {
                    "short": _first(_SN, fd) or fid, "format": (_first(_FORMAT, fd) or "").upper() or None,
                    "encrypt_compress": _first(_ENC, fd), "datafile": _first(_DATAFILE, fd),
                    "intern": data is not None and "EXTERN" not in kind, "data": data}
            for k, (m3, db, _e3) in enumerate(blocks(mem, _OPEN["DATABLOCK"], "</DATABLOCK>")):
                did = _first(_ID, m3.group(0)) or _first(_SN, db) or f"#datablock{k}"
                fd_ref = None
                r = re.search(r"<FLASHDATA-REF\b[^<>]{0,300}>", db)
                if r:
                    fd_ref = _first(_IDREF, r.group(0))
                starts = [m.group(1) for m in _START.finditer(db)][:64]
                rec["datablocks"][did] = {
                    "short": _first(_SN, db) or did, "type": _first(_DB_TYPE, m3.group(0)),
                    "flashdata": fd_ref, "start": starts[0] if starts else None,
                    "own_idents": _idents(db, "OWN-IDENT")}
            for _m3, ses, _e3 in blocks(mem, _OPEN["SESSION"], "</SESSION>"):
                refs = [m.group(1) for m in re.finditer(r"<DATABLOCK-REF\b[^<>]{0,300}\bID-REF=\"([^\"]{1,200})\"", ses)]
                rec["sessions"].append({"short": _first(_SN, ses), "long": _first(_LN, ses), "datablocks": refs,
                                        "expected_idents": _idents(ses, "EXPECTED-IDENT")})
            out["ecu_mems"].append(rec)
    return out if out["ecu_mems"] else None


def _hex(text: str | None) -> int | None:
    try:
        return int(text, 16) if text else None
    except ValueError:
        return None


def closed_reason(method: str | None) -> str | None:
    """ENCRYPT-COMPRESS-METHOD is a byte in the ISO 14229 dataFormatIdentifier layout: high nibble compression,
    low nibble encryption. A non-zero value names data that is not emitted as code."""
    v = _hex(re.sub(r"[\s_]", "", method or "").removeprefix("0x"))
    if not v or v > 0xFF:
        return None
    if v & 0xF:
        return f"encrypted (method {v & 0xF}): the key and method are not public"
    return f"compressed (method {v >> 4}): no public description of the method"


def decode(fd: dict) -> bytes | None:
    data = fd.get("data")
    if data is None:
        return None
    if fd.get("format") == "BINARY":
        digits = re.sub(r"\s+", "", data)
        try:
            return bytes.fromhex(digits)
        except ValueError:
            return None
    return re.sub(r"[ \t]+", "", data.strip()).encode("ascii", "replace") + b"\n"


class OdxFlash(Handler):
    name = "odx-f"
    magics = [(0, b"<?xml"), (0, b"\xef\xbb\xbf<?xml"), (0, b"<ODX")]
    carvable = False
    priority = 40

    def probe(self, f, offset, size):
        head = read_at(f, offset, 65536)
        if b"<ODX" not in head or b"<FLASH" not in head:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(offset)
            raw = f.read(MAX_ODX if length is None else min(length, MAX_ODX))
        info = parse_flash(raw.decode("utf-8", "replace"))
        if info is None:
            raise NotThisFormat("no ODX-F FLASH")
        ctx.meta.update({k: v for k, v in (("odx_flash", info.get("flash")), ("odx_revision", info.get("revision")))
                         if v})
        seen: set[str] = set()
        for mem in info["ecu_mems"]:
            starts = {db["flashdata"]: db["start"] for db in mem["datablocks"].values() if db.get("flashdata")}
            placed: list[tuple[Segment, str, dict]] = []  # binary payloads with a start address: joined by address
            for fid, fd in sorted(mem["flashdatas"].items()):
                payload = decode(fd) if fd["intern"] else None
                if not payload:
                    continue
                name = file_name(fd["short"], fd["format"])
                if name in seen:
                    continue
                seen.add(name)
                meta = {"odx_flashdata": fd["short"], "odx_data_format": fd["format"] or "unknown"}
                if fd.get("encrypt_compress") and fd["encrypt_compress"].strip("0 "):
                    meta["odx_encrypt_compress"] = fd["encrypt_compress"]
                closed = closed_reason(fd.get("encrypt_compress"))
                if closed:
                    # ISO 14229 dataFormatIdentifier: the stored bytes are not code, so no file is emitted for them
                    ctx.add_other(f"{name}.{closed.split()[0]}", closed.split()[0])
                    ctx.warn(f"odx: {fd['short']}: {closed}; not extracted")
                    continue
                start = _hex(starts.get(fid)) if fd["format"] == "BINARY" else None
                if start is not None:
                    meta["load_address"] = f"0x{start:08x}"
                    placed.append((Segment(start, len(payload), data=payload), name, meta))
                    continue
                ctx.add_file(name, payload, meta=meta)
            self._emit_placed(ctx, placed)

    @staticmethod
    def _emit_placed(ctx, placed: list[tuple[Segment, str, dict]]) -> None:
        """Binary payloads of one memory that touch each other become one ``image_<start>-<end>.bin``; the others keep
        their own file."""
        info = {id(s): (n, m) for s, n, m in placed}

        def name(g, members):
            return info[id(members[0])][0] if len(members) == 1 else f"image_{g.start:08x}-{g.end:08x}.bin"

        def meta(g, members):
            if len(members) == 1:
                return info[id(members[0])][1]
            return {"odx_flashdata": ",".join(info[id(s)][1]["odx_flashdata"] for s in members),
                    "odx_data_format": "BINARY", "load_address": f"0x{g.start:08x}"}

        emit_images(ctx, [s for s, _n, _m in placed], namer=name, meta=meta)


HANDLERS = [OdxFlash]
