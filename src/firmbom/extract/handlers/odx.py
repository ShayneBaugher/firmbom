"""ASAM ODX-F flash descriptions (``.odx-f``, also inside ``.pdx`` packages, which are zip files).

An ODX-F file describes the flashware of an ECU: ``ECU-MEM`` -> ``SESSIONS`` (what a tester flashes together, with the
identifications it expects, checksums and security data) -> ``DATABLOCKS`` (code/data blocks with ``SEGMENTS``, a
``TARGET-ADDR-OFFSET`` and ``OWN-IDENTS``) -> ``FLASHDATAS``. Internal flash data carry the payload in the XML
(``<DATA>``) in the format ``DATAFORMAT SELECTION`` names: ``INTEL-HEX``, ``MOTOROLA-S`` (record text) or ``BINARY``
(hex digits); external flash data name a file of the package (``<DATAFILE>``).

Layout: ASAM MCD-2 D (ODX) 2.2 / ISO 22901-1; the element names, the decimal sizes and the hexadecimal addresses were
checked against the writer and reader of the open-source ``odxtools`` (MIT, https://github.com/mercedes-benz/odxtools:
``templates/flash.odx-f.xml.jinja2``, ``segment.py``, ``datablock.py``, ``tests/test_flash.py``).

Placement of BINARY payloads: a segment's ``SOURCE-START-ADDRESS`` plus the datablock's ``TARGET-ADDR-OFFSET`` is its
address in the ECU. One segment: the payload sits there (its size, ``UNCOMPRESSED-SIZE`` or start..``SOURCE-END-ADDRESS``,
is compared with the payload and a disagreement is reported). Several segments: the payload is cut into the segments
only when every size is known and their sum is exactly the payload length; otherwise the payload stays whole, with a
warning, because a cut that cannot be checked would put wrong bytes at wrong addresses. Pieces that touch are joined by
address (``flashimage``). ``ENCRYPT-COMPRESS-METHOD`` on the flash data or on a segment is read as the ISO 14229
dataFormatIdentifier byte; any non-zero value is named, not emitted as code (a multi-byte value is not that byte and is
treated the same way).

The handler emits each internal payload as a file (``<FLASHDATA short name>.hex|.s19|.bin``) so that it is unpacked and
analysed like any image; :func:`parse_flash` is the shared parser the ODX detector uses for the session/datablock
identity. Parsing is linear tag scanning (no XML parser on untrusted input).
"""

from __future__ import annotations

import re
from typing import Any

from ...core.textscan import blocks
from ..base import Handler, NotThisFormat, read_at
from ..flashimage import Segment, emit_images

MAX_ODX = 256 << 20
MAX_SEGMENTS = 4096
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
_END = re.compile(r"<SOURCE-END-ADDRESS>\s*([0-9A-Fa-f]{1,16})\s*</SOURCE-END-ADDRESS>")
_UNC = re.compile(r"<UNCOMPRESSED-SIZE>\s*([0-9]{1,12})\s*</UNCOMPRESSED-SIZE>")
_CMP = re.compile(r"<COMPRESSED-SIZE>\s*([0-9]{1,12})\s*</COMPRESSED-SIZE>")
_TARGET = re.compile(r"<(POSITIVE|NEGATIVE)-OFFSET>\s*([0-9A-Fa-f]{1,16})\s*</(?:POSITIVE|NEGATIVE)-OFFSET>")
_LOGICAL = re.compile(r"<LOGICAL-BLOCK-INDEX>\s*([0-9A-Fa-f]{1,8})\s*</LOGICAL-BLOCK-INDEX>")
_REV = re.compile(r"<REVISION-LABEL>\s*([^<]{1,100}?)\s*</REVISION-LABEL>")
_VALUE = re.compile(r"<IDENT-VALUE\b[^<>]{0,200}>\s*([^<]{0,200}?)\s*</IDENT-VALUE>")
_ALG = re.compile(r"<CHECKSUM-ALG>\s*([^<]{1,100}?)\s*</CHECKSUM-ALG>")
_LATE = re.compile(r'<DATAFILE\b[^<>]{0,200}LATEBOUND-DATAFILE="(?:true|1)"')
_RESULT = re.compile(r"<CHECKSUM-RESULT\b[^<>]{0,100}>\s*([^<]{1,200}?)\s*</CHECKSUM-RESULT>")
# the lookahead keeps <FLASHDATA from matching <FLASHDATA-REF, <ECU-MEM from <ECU-MEM-CONNECTOR, <SESSION from <SESSION-DESC
_OPEN = {k: re.compile(rf"<{k}(?=[\s/>])[^<>]{{0,1000}}>") for k in (
    "FLASH", "ECU-MEM", "SESSION", "DATABLOCK", "FLASHDATA", "OWN-IDENT", "EXPECTED-IDENT", "DATA", "SEGMENT",
    "CHECKSUM")}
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


def _hex(text: str | None) -> int | None:
    try:
        return int(text, 16) if text else None
    except ValueError:
        return None


def _dec(text: str | None) -> int | None:
    return int(text) if text and text.isdigit() else None


def _segments(db: str) -> list[dict[str, Any]]:
    """The datablock's SEGMENTs: start, end (inclusive), sizes and a method of their own."""
    out = []
    for _m, b, _e in blocks(db, _OPEN["SEGMENT"], "</SEGMENT>"):
        start, end = _hex(_first(_START, b)), _hex(_first(_END, b))
        unc = _dec(_first(_UNC, b))
        size = unc if unc is not None else (end - start + 1 if start is not None and end is not None and end >= start
                                            else None)
        out.append({"short": _first(_SN, b), "start": start, "end": end, "size": size,
                    "compressed": _dec(_first(_CMP, b)), "method": _first(_ENC, b)})
        if len(out) >= MAX_SEGMENTS:
            break
    return out


def _target_offset(db: str) -> int:
    """TARGET-ADDR-OFFSET: positive or negative, added to a segment's source address to get the ECU address."""
    m = _TARGET.search(db)
    if not m:
        return 0
    v = int(m.group(2), 16)
    return -v if m.group(1) == "NEGATIVE" else v


def _checksums(ses: str) -> list[dict[str, str]]:
    out = []
    for _m, b, _e in blocks(ses, _OPEN["CHECKSUM"], "</CHECKSUM>"):
        out.append({k: v for k, v in (("name", _first(_SN, b)), ("alg", _first(_ALG, b)),
                                      ("result", _first(_RESULT, b)), ("start", _first(_START, b))) if v})
        if len(out) >= 64:
            break
    return out


def _flashdata(mem: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for k, (m3, fd, _e3) in enumerate(blocks(mem, _OPEN["FLASHDATA"], "</FLASHDATA>")):
        fid = _first(_ID, m3.group(0)) or _first(_SN, fd) or f"#flashdata{k}"
        kind = (_first(_TYPE_ATTR, m3.group(0)) or "").upper()
        data = next((b for _m4, b, _e4 in blocks(fd, _OPEN["DATA"], "</DATA>")), None)
        out[fid] = {"short": _first(_SN, fd) or fid, "format": (_first(_FORMAT, fd) or "").upper() or None,
                    "encrypt_compress": _first(_ENC, fd), "datafile": _first(_DATAFILE, fd),
                    "late": bool(_LATE.search(fd)),
                    "intern": data is not None and "EXTERN" not in kind, "data": data}
    return out


def _datablocks(mem: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for k, (m3, db, _e3) in enumerate(blocks(mem, _OPEN["DATABLOCK"], "</DATABLOCK>")):
        did = _first(_ID, m3.group(0)) or _first(_SN, db) or f"#datablock{k}"
        r = re.search(r"<FLASHDATA-REF\b[^<>]{0,300}>", db)
        starts = [m.group(1) for m in _START.finditer(db)][:64]
        out[did] = {"short": _first(_SN, db) or did, "type": _first(_DB_TYPE, m3.group(0)),
                    "flashdata": _first(_IDREF, r.group(0)) if r else None, "start": starts[0] if starts else None,
                    "own_idents": _idents(db, "OWN-IDENT"), "segments": _segments(db),
                    "target_offset": _target_offset(db), "logical_block": _first(_LOGICAL, db),
                    "signed": "<FW-SIGNATURE" in db}
    return out


def parse_flash(text: str) -> dict | None:
    """{"flash", "revision", "ecu_mems": [{"name", "sessions": [...], "datablocks": {...}, "flashdatas": {...}}]}"""
    if "<FLASH" not in text or "<ODX" not in text[:65536]:
        return None
    out: dict = {"ecu_mems": []}
    for _m, flash, _e in blocks(text, _OPEN["FLASH"], "</FLASH>"):
        out["flash"] = _first(_SN, flash)
        out["revision"] = _first(_REV, flash)
        for _m2, mem, _e2 in blocks(flash, _OPEN["ECU-MEM"], "</ECU-MEM>"):
            rec: dict = {"name": _first(_SN, mem), "sessions": [], "datablocks": _datablocks(mem),
                         "flashdatas": _flashdata(mem)}
            for _m3, ses, _e3 in blocks(mem, _OPEN["SESSION"], "</SESSION>"):
                refs = [m.group(1) for m in re.finditer(r"<DATABLOCK-REF\b[^<>]{0,300}\bID-REF=\"([^\"]{1,200})\"", ses)]
                rec["sessions"].append({"short": _first(_SN, ses), "long": _first(_LN, ses), "datablocks": refs,
                                        "expected_idents": _idents(ses, "EXPECTED-IDENT"),
                                        "checksums": _checksums(ses)})
            out["ecu_mems"].append(rec)
    return out if out["ecu_mems"] else None


def closed_reason(method: str | None) -> str | None:
    """ENCRYPT-COMPRESS-METHOD is a byte in the ISO 14229 dataFormatIdentifier layout: high nibble compression,
    low nibble encryption. A non-zero value names data that is not emitted as code; so does a longer non-zero value,
    which is not that byte and has no public description."""
    raw = re.sub(r"[\s_]", "", method or "").removeprefix("0x")
    v = _hex(raw)
    if not v:
        return None
    if v > 0xFF:
        return f"encrypted or compressed (method 0x{raw}): no public description of this method value"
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


def pieces(dbs: list[dict], size: int) -> tuple[list[tuple[int, int, str | None, int, dict]], str | None]:
    """(address, length, segment name, payload offset, meta) pieces of a BINARY payload of ``size`` bytes, or
    ([], why) when the payload cannot be tied to addresses. One segment places the whole payload; several cut it
    only when their sizes add up exactly."""
    segs = [(db, s) for db in dbs for s in db["segments"] if s["start"] is not None]
    if not segs:
        return [], None
    meta = {"odx_datablock": ",".join(sorted({db["short"] for db, _s in segs}))}
    if len(segs) == 1:
        db, s = segs[0]
        addr = s["start"] + db["target_offset"]
        if addr < 0:
            return [], "target offset puts the segment below address 0"
        if s["size"] is not None:
            meta["odx_segment_check"] = "verified" if s["size"] == size else \
                f"size mismatch (segment {s['size']}, data {size})"
        return [(addr, size, s["short"], 0, meta)], None
    if any(s["size"] is None for _d, s in segs) or sum(s["size"] for _d, s in segs) != size:
        return [], f"{len(segs)} segments whose sizes do not add up to the {size}-byte payload"
    out, pos = [], 0
    for db, s in segs:
        addr = s["start"] + db["target_offset"]
        if addr < 0:
            return [], "target offset puts a segment below address 0"
        out.append((addr, s["size"], s["short"], pos, dict(meta, odx_segment_check="verified")))
        pos += s["size"]
    return out, None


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
        sessions = []
        for mem in info["ecu_mems"]:
            for s in mem["sessions"]:
                rec: dict[str, Any] = {"session": s["short"], "datablocks": [
                    mem["datablocks"][d]["short"] for d in s["datablocks"] if d in mem["datablocks"]][:64]}
                if s["checksums"]:
                    rec["checksums"] = s["checksums"]
                sessions.append(rec)
        if sessions:
            ctx.meta["odx_sessions"] = sessions[:64]
        external = {fd["datafile"] for mem in info["ecu_mems"] for fd in mem["flashdatas"].values()
                    if not fd["intern"] and fd["datafile"]}
        if external:
            ctx.meta["odx_external_datafiles"] = sorted(external)[:256]
        signed = sum(1 for mem in info["ecu_mems"] for db in mem["datablocks"].values() if db["signed"])
        if signed:
            ctx.meta["odx_signed_datablocks"] = signed
        for mem in info["ecu_mems"]:
            self._mem(ctx, mem)

    def _mem(self, ctx, mem: dict) -> None:
        by_fd: dict[str, list[dict]] = {}
        for db in mem["datablocks"].values():
            by_fd.setdefault(db.get("flashdata"), []).append(db)
        placed: list[tuple[Segment, str, dict]] = []  # binary payloads with addresses: joined by address
        for fid, fd in sorted(mem["flashdatas"].items()):
            dbs = by_fd.get(fid, [])
            if not fd["intern"]:
                if fd["datafile"]:
                    ctx.add_other(f"{file_name(fd['short'], fd['format'])}.external", "odx-datafile")
                continue
            payload = decode(fd)
            if payload is None and fd["data"] and fd["data"].strip():
                ctx.warn(f"odx: {fd['short']}: the data are not valid {fd['format'] or 'flash'} digits; not extracted")
            if not payload:
                continue
            name = file_name(fd["short"], fd["format"])
            meta = {"odx_flashdata": fd["short"], "odx_data_format": fd["format"] or "unknown"}
            if dbs:
                meta["odx_datablock"] = ",".join(db["short"] for db in dbs)
            if any(db["signed"] for db in dbs):
                meta["odx_signed"] = "true"
            if fd.get("encrypt_compress") and fd["encrypt_compress"].strip("0 "):
                meta["odx_encrypt_compress"] = fd["encrypt_compress"]
            methods = [fd.get("encrypt_compress")] + [s["method"] for db in dbs for s in db["segments"]]
            closed = next((c for c in map(closed_reason, methods) if c), None)
            if closed:
                # ISO 14229 dataFormatIdentifier: the stored bytes are not code, so no file is emitted for them
                ctx.add_other(f"{name}.{closed.split()[0]}", closed.split()[0])
                ctx.warn(f"odx: {fd['short']}: {closed}; not extracted")
                continue
            parts, why = pieces(dbs, len(payload)) if fd["format"] == "BINARY" else ([], None)
            if why:
                ctx.warn(f"odx: {fd['short']}: {why}; kept whole, not placed at an address")
                meta["odx_segment_check"] = "unverified"
            if not parts:
                ctx.add_file(name, payload, meta=meta)
                continue
            stem = name.rsplit(".", 1)[0]
            for k, (addr, size, seg_short, offs, pmeta) in enumerate(parts):
                pname = name if len(parts) == 1 else f"{stem}_{_SAFE.sub('_', seg_short or f'seg{k}')[:60]}.bin"
                placed.append((Segment(addr, size, data=payload[offs:offs + size]), pname,
                               dict(meta, **pmeta, load_address=f"0x{addr:08x}")))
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
            return {"odx_flashdata": ",".join(sorted({info[id(s)][1]["odx_flashdata"] for s in members})),
                    "odx_data_format": "BINARY", "load_address": f"0x{g.start:08x}"}

        emit_images(ctx, [s for s, _n, _m in placed], namer=name, meta=meta)


HANDLERS = [OdxFlash]
