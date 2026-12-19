"""Calibration and software-description containers: ASAM A2L, AUTOSAR ARXML, ASAM MDF 4 (attachments), DCM.

* **A2L** (ASAP2 / ASAM MCD-2 MC, text): ``ASAP2_VERSION`` and ``/begin PROJECT`` / ``/begin MODULE`` blocks. Listed:
  project, modules, ECU identity fields (``VERSION``, ``EPROM_IDENTIFIER``, ``CUSTOMER_NO``, ``ECU``, ``CPU_TYPE``) and
  every ``CHARACTERISTIC`` / ``MEASUREMENT`` / ``AXIS_PTS`` with its ECU address in ``symbols.txt``, so a hex or S-record
  file and its description can be matched by address. Layout: the ASAP2 1.7 keyword set as used by the open-source readers
  ``a2lparser``/``pya2l``/``asammdf`` (public, no paywalled text read).
* **ARXML** (AUTOSAR XML, ``<AUTOSAR>`` root): the software components (``*-SW-COMPONENT-TYPE``), basic-software modules
  (``BSW-MODULE-DESCRIPTION``) and implementations (``SWC-IMPLEMENTATION``, ``BSW-IMPLEMENTATION`` with ``SW-VERSION``,
  ``VENDOR-ID``, ``AR-RELEASE-VERSION``) with their package path, listed in ``components.txt``.
  Layout: AUTOSAR XML schema, element names of the public AUTOSAR_00050 (R4.x) schema.
* **MDF 4** (ASAM MDF, ``MDF     `` + ``4.xx``): named (version, producing program, finalised or not) and its
  **attachments** (``##AT`` blocks reached from the ``##HD`` header, often an A2L or DBC) are extracted: the stored bytes
  are inflated when the block says ``compressed`` and accepted only when the block's own ``original_size`` (and the MD5
  when the block flags one) agrees. The measurement data blocks are not read. Layout: ASAM MDF 4.1 block definitions as
  implemented by the open-source ``asammdf`` (LGPL, read for the layout only).
* **DCM** (``KONSERVIERUNG_FORMAT`` calibration data text): version and the names of the parameters in ``parameters.txt``.

Text containers are read up to a cap (``MAX_TEXT``); a listing cut short is reported.
"""

from __future__ import annotations

import hashlib
import re
import struct
import zlib

from ...core.textscan import strip_c_comments
from ..base import Handler, NotThisFormat, Window, read_at
from .auto13_mdf4 import describe
from .auto15_arxml import MAX_DOM, can_matrix

MAX_TEXT = 128 << 20
MAX_LIST = 200_000
MAX_GROUPS = 20_000
HEAD = 65536


def _read_text(src, offset, length, ctx) -> str:
    with open(src, "rb") as f:
        f.seek(offset)
        raw = f.read(MAX_TEXT if length is None else min(length, MAX_TEXT))
        more = bool(f.read(1)) if length is None else (length > MAX_TEXT)
    if more:
        ctx.warn(f"text larger than {MAX_TEXT >> 20} MiB: only the first part is listed")
    return raw.decode("utf-8", "replace")


# ------------------------------------------------------------------------------------------------------- A2L

_A2L_BEGIN = re.compile(r"/begin\s+(PROJECT|MODULE|CHARACTERISTIC|MEASUREMENT|AXIS_PTS|COMPU_METHOD|RECORD_LAYOUT|"
                        r"INSTANCE|GROUP|FUNCTION|MOD_PAR|MOD_COMMON)\s+([A-Za-z_][\w.\[\]]{0,200})?")
_A2L_NAME = re.compile(r'\s*([A-Za-z_][\w.\[\]]{0,200})\s+"([^"]{0,300})"')
_A2L_ADDR = re.compile(r"\bECU_ADDRESS\s+(0[xX][0-9A-Fa-f]{1,16}|\d{1,12})")
_A2L_TYPE = re.compile(r'"\s*(VALUE|CURVE|MAP|CUBOID|CUBE_4|CUBE_5|VAL_BLK|ASCII)\s+(0[xX][0-9A-Fa-f]{1,16}|\d{1,12})')
_A2L_FIELD = {k: re.compile(rf'\b{k}\s+"([^"]{{0,200}})"') for k in
              ("VERSION", "EPROM_IDENTIFIER", "CUSTOMER_NO", "ECU", "CPU_TYPE", "SUPPLIER", "CUSTOMER", "USER")}


class A2l(Handler):
    name = "a2l"
    magics = [(0, b"ASAP2_VERSION"), (0, b"/*"), (0, b"/begin"), (0, b"\xef\xbb\xbf"), (0, b"\n"), (0, b"\r"),
              (0, b" "), (0, b"//"), (0, b"@")]
    carvable = False
    priority = 35

    def probe(self, f, offset, size):
        head = read_at(f, offset, HEAD).decode("latin-1")
        if "/begin" not in head or not re.search(r"/begin\s+PROJECT\s", head):
            return None
        if not re.search(r"/begin\s+MODULE\s", head) and "ASAP2_VERSION" not in head:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        text = strip_c_comments(_read_text(src, offset, length, ctx))
        pm = re.search(r"/begin\s+PROJECT\s+([A-Za-z_][\w.]{0,200})", text)
        if pm is None:
            raise NotThisFormat("no PROJECT block")
        meta = ctx.meta
        meta["a2l_project"] = pm.group(1)
        av = re.search(r"ASAP2_VERSION\s+(\d+)\s+(\d+)", text)
        if av:
            meta["a2l_asap2_version"] = f"{av.group(1)}.{av.group(2)}"
        mods = [mm.group(1) for mm in re.finditer(r"/begin\s+MODULE\s+([A-Za-z_][\w.]{0,200})", text)]
        if mods:
            meta["a2l_modules"] = mods[:64]
        for k, rx in _A2L_FIELD.items():
            v = rx.search(text)
            if v and v.group(1).strip():
                meta[f"a2l_{k.lower()}"] = v.group(1).strip()
        counts: dict[str, int] = {}
        rows: list[str] = []
        for bm in _A2L_BEGIN.finditer(text):
            kind = bm.group(1)
            counts[kind] = counts.get(kind, 0) + 1
            if kind in ("CHARACTERISTIC", "MEASUREMENT", "AXIS_PTS", "INSTANCE") and len(rows) < MAX_LIST:
                ctx.check()
                seg = text[bm.end():bm.end() + 1500]
                end = seg.find("/end " + kind)
                seg = seg if end < 0 else seg[:end]
                name = bm.group(2) or ""
                if kind == "CHARACTERISTIC":
                    tm = _A2L_TYPE.search(seg)
                    addr = tm.group(2) if tm else ""
                    typ = tm.group(1) if tm else ""
                else:
                    am = _A2L_ADDR.search(seg)
                    addr, typ = (am.group(1) if am else ""), ""
                rows.append("\t".join((kind, name, typ, addr)))
        meta["a2l_items"] = counts
        if len(rows) >= MAX_LIST:
            ctx.warn(f"a2l: symbol list cut at {MAX_LIST} entries")
        ctx.add_file("symbols.txt", ("\n".join(rows) + "\n").encode("utf-8", "replace") if rows else b"")


# ----------------------------------------------------------------------------------------------------- ARXML

_AR_OPEN = re.compile(
    r"<(/?)(AR-PACKAGE|APPLICATION-SW-COMPONENT-TYPE|COMPOSITION-SW-COMPONENT-TYPE|SERVICE-SW-COMPONENT-TYPE|"
    r"SENSOR-ACTUATOR-SW-COMPONENT-TYPE|ECU-ABSTRACTION-SW-COMPONENT-TYPE|COMPLEX-DEVICE-DRIVER-SW-COMPONENT-TYPE|"
    r"NV-BLOCK-SW-COMPONENT-TYPE|PARAMETER-SW-COMPONENT-TYPE|SERVICE-PROXY-SW-COMPONENT-TYPE|"
    r"BSW-MODULE-DESCRIPTION|BSW-IMPLEMENTATION|SWC-IMPLEMENTATION|"
    # AUTOSAR Adaptive manifests and SOME/IP deployments (element names as in the public AP schema and the open
    # Adaptive-AUTOSAR sample manifests)
    r"ADAPTIVE-APPLICATION-SW-COMPONENT-TYPE|SERVICE-INTERFACE|SOMEIP-SERVICE-INTERFACE-DEPLOYMENT|"
    r"PROVIDED-SOMEIP-SERVICE-INSTANCE|REQUIRED-SOMEIP-SERVICE-INSTANCE|PROCESS|EXECUTABLE|MACHINE|"
    r"STARTUP-CONFIG-SET|FUNCTION-GROUP|ETHERNET-COMMUNICATION-CONNECTOR|ETHERNET-PHYSICAL-CHANNEL|NETWORK-ENDPOINT|"
    r"AP-APPLICATION-ENDPOINT|DIAGNOSTIC-EVENT-INTERFACE|DIAGNOSTIC-MONITOR-INTERFACE|SUPERVISION-CHECKPOINT)"
    r"(?=[\s>])[^<>]{0,300}>(?:\s*<SHORT-NAME>([^<]{1,200})</SHORT-NAME>)?")
_AR_VALUES = ("SERVICE-INTERFACE-ID", "SERVICE-INSTANCE-ID", "MAJOR-VERSION", "MINOR-VERSION", "PORT-NUMBER",
              "IPV-4-ADDRESS", "IPV-6-ADDRESS", "DTC-NUMBER", "EVENT-MULTICAST-UDP-PORT", "CHECKPOINT-ID")
_AR_NAMELESS = {"PROVIDED-SOMEIP-SERVICE-INSTANCE", "REQUIRED-SOMEIP-SERVICE-INSTANCE"}  # the schema gives them no SHORT-NAME
_AR_VALUE_KINDS = _AR_NAMELESS | {"SOMEIP-SERVICE-INTERFACE-DEPLOYMENT", "NETWORK-ENDPOINT", "AP-APPLICATION-ENDPOINT",
                                  "DIAGNOSTIC-EVENT-INTERFACE", "SERVICE-INTERFACE", "SUPERVISION-CHECKPOINT"}
_AR_VALUE_RX = re.compile(r"<(" + "|".join(_AR_VALUES) + r")>\s*([^<]{1,100}?)\s*</\1>")
_AR_TAG = {k: re.compile(rf"<{k}>\s*([^<]{{1,100}})\s*</{k}>") for k in ("SW-VERSION", "VENDOR-ID", "AR-RELEASE-VERSION")}
_AR_SCHEMA = re.compile(r'(?:schemaLocation="[^"]*?|xmlns="http://autosar\.org/schema/)(r4\.0|AUTOSAR_[0-9A-Za-z_-]+\.xsd)')


MAX_ROW_BYTES = 64 << 20  # text of the listing: a file that nests packages 40,000 deep must not make rows of 80 KB each
MAX_PKG_DEPTH = 64


def _pkg_path(packages: list[str]) -> str:
    """``/a/b/`` for the open packages; past MAX_PKG_DEPTH the middle is replaced by ``...``."""
    if len(packages) <= MAX_PKG_DEPTH:
        return "/" + "/".join(packages) + "/"
    half = MAX_PKG_DEPTH // 2
    return "/" + "/".join(packages[:half]) + f"/...({len(packages) - MAX_PKG_DEPTH})/" + "/".join(packages[-half:]) + "/"


_AR_TOKEN = re.compile(r"<(/?)([A-Z][A-Z0-9-]*)(?=[\s>/])[^<>]*?(/?)>")
_AR_SHORT = re.compile(r"\s*<SHORT-NAME>([^<]{1,200})</SHORT-NAME>")


def _arxml_definitions(text: str, ctx) -> tuple[dict[str, int], list[str]]:
    """The elements that sit directly in an ``<ELEMENTS>`` list of an ``AR-PACKAGE`` (data types, constants, port
    interfaces, systems, ECU instances, ...) as ``kind<TAB>/package/name``, with their counts per kind."""
    stack: list[str] = []
    open_tags: dict[str, int] = {}  # tag -> how many times it is on the stack (a membership test per closing tag)
    packages: list[str] = []
    counts: dict[str, int] = {}
    rows: list[str] = []
    room = MAX_ROW_BYTES
    for n, tm in enumerate(_AR_TOKEN.finditer(text)):
        if not n & 4095:
            ctx.check()
        closing, tag, selfclosed = tm.group(1), tm.group(2), tm.group(3)
        if closing:
            if open_tags.get(tag):
                while stack:
                    top = stack.pop()
                    open_tags[top] -= 1
                    if top == tag:
                        break
            if tag == "AR-PACKAGE" and packages:
                packages.pop()
            continue
        if selfclosed:
            continue
        sm = _AR_SHORT.match(text, tm.end())
        if tag == "AR-PACKAGE":
            packages.append(sm.group(1).strip() if sm else "")
        elif sm and len(stack) >= 2 and stack[-1] == "ELEMENTS" and stack[-2] == "AR-PACKAGE" and len(rows) < MAX_LIST:
            row = "\t".join((tag, _pkg_path(packages) + sm.group(1).strip()))
            room -= len(row) + 1
            if room < 0:
                ctx.warn(f"arxml: package list cut at {MAX_ROW_BYTES >> 20} MiB of text")
                break
            counts[tag] = counts.get(tag, 0) + 1
            rows.append(row)
        stack.append(tag)
        open_tags[tag] = open_tags.get(tag, 0) + 1
    return counts, rows


class Arxml(Handler):
    name = "arxml"
    magics = [(0, b"<?xml"), (0, b"\xef\xbb\xbf<?xml"), (0, b"<AUTOSAR")]
    carvable = False
    priority = 36

    def probe(self, f, offset, size):
        head = read_at(f, offset, 8192)
        return self.match(offset, None) if re.search(rb"<AUTOSAR[\s>]", head) else None

    def extract(self, src, offset, length, ctx, m):
        text = _read_text(src, offset, length, ctx)
        if not re.search(r"<AUTOSAR[\s>]", text[:16384]):
            raise NotThisFormat("no AUTOSAR root")
        sm = _AR_SCHEMA.search(text[:4096])
        if sm:
            ctx.meta["arxml_schema"] = sm.group(1)
        path: list[str] = []
        rows: list[str] = []
        counts: dict[str, int] = {}
        room = MAX_ROW_BYTES
        for om in _AR_OPEN.finditer(text):
            ctx.check()
            closing, kind, name = om.group(1), om.group(2), om.group(3)
            if kind == "AR-PACKAGE":
                if closing:
                    if path:
                        path.pop()
                else:
                    path.append((name or "").strip())
                continue
            if closing or len(rows) >= MAX_LIST or (name is None and kind not in _AR_NAMELESS):
                continue
            name = name if name is not None else "(unnamed)"
            counts[kind] = counts.get(kind, 0) + 1
            extra = ""
            if kind in ("SWC-IMPLEMENTATION", "BSW-IMPLEMENTATION"):
                end = text.find("</" + kind + ">", om.end())
                body = text[om.end():end if end > 0 else om.end() + 4000][:20000]
                vals = {k.lower().replace("-", "_"): (rx.search(body).group(1).strip() if rx.search(body) else "")
                        for k, rx in _AR_TAG.items()}
                extra = "\t".join(f"{k}={v}" for k, v in vals.items() if v)
            elif kind in _AR_VALUE_KINDS:
                end = text.find("</" + kind + ">", om.end())
                body = text[om.end():end if end > 0 else om.end() + 4000][:20000]
                found: dict[str, str] = {}
                for vm in _AR_VALUE_RX.finditer(body):
                    found.setdefault(vm.group(1).lower().replace("-", "_"), vm.group(2))
                extra = "\t".join(f"{k}={v}" for k, v in found.items())
            row = "\t".join((kind, _pkg_path(path) + name.strip(), extra)).rstrip("\t")
            room -= len(row) + 1
            if room < 0:
                ctx.warn(f"arxml: component list cut at {MAX_ROW_BYTES >> 20} MiB of text")
                break
            rows.append(row)
        if not counts:
            # a definitions-only file (data types, constants, port interfaces, system and ECU descriptions): it is
            # still AUTOSAR XML with a root and packages, so list what its packages hold
            counts, rows = _arxml_definitions(text, ctx)
            if not counts:
                if "</AUTOSAR>" not in text[-4096:]:
                    raise NotThisFormat("no software components, modules or package elements in this ARXML")
                # a complete document with no element in any package (a skeleton): opened, nothing to list
                ctx.meta["arxml_empty"] = True
                ctx.meta["opened_empty"] = True
                return
            ctx.meta["arxml_definitions_only"] = True
        ctx.meta["arxml_items"] = counts
        ctx.add_file("components.txt", ("\n".join(rows) + "\n").encode("utf-8", "replace"))
        if "CAN-CLUSTER" in text:
            with open(src, "rb") as fh:
                fh.seek(offset)
                raw = fh.read(MAX_DOM + 1 if length is None else min(length, MAX_DOM + 1))
            ctx.meta.update({f"arxml_{k}": v for k, v in can_matrix(raw, ctx).items()})


# --------------------------------------------------------------------------------------------------------- MDF 4

class Mdf4(Handler):
    name = "mdf4"
    magics = [(0, b"MDF     4.")]
    carvable = False
    priority = 45

    def probe(self, f, offset, size):
        head = read_at(f, offset, 128)
        if len(head) < 112 or head[:8] != b"MDF     " or not head[8:11].startswith(b"4.") or head[64:68] != b"##HD":
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as raw:
            f = Window(raw, offset, length)
            head = read_at(f, 0, 64)
            size = f.size()
            ctx.meta.update(mdf_version=head[8:16].decode("latin-1").strip(),
                            mdf_program=head[16:24].decode("latin-1").strip("\0 "),
                            mdf_version_number=struct.unpack_from("<H", head, 28)[0])
            flags = struct.unpack_from("<H", head, 60)[0]
            ctx.meta["mdf_finalized"] = "yes" if flags == 0 else f"no (unfinalised flags 0x{flags:04x})"
            if flags:
                ctx.warn(f"mdf4: file is not finalised (flags 0x{flags:04x}); block lengths may be stale")
            hd = read_at(f, 64, 24 + 8 * 6)
            if len(hd) < 72 or struct.unpack_from("<Q", hd, 16)[0] < 6:
                raise NotThisFormat("short header block")
            at, seen, n = struct.unpack_from("<Q", hd, 24 + 8 * 3)[0], set(), 0
            while at and at not in seen and at + 24 <= size and n < 4096:
                ctx.check()
                seen.add(at)
                at, ok = self._attachment(f, at, size, ctx, n)
                n += 1 if ok else 0
            ctx.meta["mdf_attachments"] = n
            self._channels(f, struct.unpack_from("<Q", hd, 24)[0], size, ctx)
            describe(f, size, ctx, flags)
            ctx.add_other("measurement-data.mdf4", "mdf4-data")  # the channel data are not read; the file is named

    @staticmethod
    def _block(f, pos: int, size: int, ident: bytes, min_links: int):
        """(links, data offset) of the block at ``pos`` when it is an ``ident`` block that fits, else None."""
        if not pos or pos % 8 or pos + 24 > size:
            return None
        h = read_at(f, pos, 24)
        if len(h) < 24 or h[:4] != ident:
            return None
        blen, nlinks = struct.unpack_from("<QQ", h, 8)
        if nlinks < min_links or nlinks > 64 or blen < 24 + 8 * nlinks or pos + blen > size:
            return None
        links = struct.unpack("<%dQ" % nlinks, read_at(f, pos + 24, 8 * nlinks))
        return links, pos + 24 + 8 * nlinks

    def _channels(self, f, dg_first: int, size: int, ctx) -> None:
        """Channel groups and channels (``##DG`` -> ``##CG`` -> ``##CN``) with names, units and sizes, in ``channels.txt``."""
        rows: list[str] = []
        groups = chans = 0
        seen: set[int] = set()
        dg = dg_first
        while dg and dg not in seen and len(seen) < MAX_GROUPS:
            ctx.check()
            seen.add(dg)
            blk = self._block(f, dg, size, b"##DG", 4)
            if blk is None:
                ctx.warn(f"mdf4: data group at {dg} is damaged; the list stops")
                break
            cg = blk[0][1]
            cgseen: set[int] = set()
            while cg and cg not in cgseen and len(cgseen) < MAX_GROUPS:
                cgseen.add(cg)
                g = self._block(f, cg, size, b"##CG", 6)
                if g is None:
                    ctx.warn(f"mdf4: channel group at {cg} is damaged; the list stops")
                    break
                groups += 1
                cycles = struct.unpack("<Q", read_at(f, g[1] + 8, 8).ljust(8, b"\0"))[0]
                rows.append(f"group\t{self._text(f, g[0][2], size)}\t{cycles} records")
                cn, cnseen = g[0][1], set()
                while cn and cn not in cnseen and chans < MAX_LIST:
                    ctx.check()
                    cnseen.add(cn)
                    c = self._block(f, cn, size, b"##CN", 8)
                    if c is None:
                        ctx.warn(f"mdf4: channel at {cn} is damaged; the list stops")
                        break
                    d = read_at(f, c[1], 12).ljust(12, b"\0")
                    ctype, _sync, dtype = d[0], d[1], d[2]
                    bits = struct.unpack_from("<I", d, 8)[0]
                    rows.append(f"channel\t{self._text(f, c[0][2], size)}\t{self._text(f, c[0][6], size)}\t"
                                f"type={ctype} datatype={dtype} bits={bits}")
                    chans += 1
                    cn = c[0][0]
                cg = g[0][0]
            dg = blk[0][0]
        ctx.meta["mdf_groups"], ctx.meta["mdf_channels"] = groups, chans
        if rows:
            ctx.add_file("channels.txt", ("\n".join(rows) + "\n").encode("utf-8", "replace"))

    @staticmethod
    def _text(f, pos: int, size: int) -> str:
        if not pos or pos + 24 > size:
            return ""
        h = read_at(f, pos, 24)
        if h[:4] not in (b"##TX", b"##MD"):
            return ""
        ln = struct.unpack_from("<Q", h, 8)[0]
        body = read_at(f, pos + 24, min(max(ln - 24, 0), 4096))
        txt = body.split(b"\0")[0].decode("utf-8", "replace")
        if h[:4] == b"##MD":  # XML: keep the text content only
            txt = re.sub(r"<[^>]*>", "", txt)
        return " ".join(txt.split())

    def _attachment(self, f, pos: int, size: int, ctx, index: int) -> tuple[int, bool]:
        h = read_at(f, pos, 24 + 8 * 4 + 40)
        if len(h) < 24 + 32 + 40 or h[:4] != b"##AT":
            ctx.warn(f"mdf4: attachment block at {pos} is not an ##AT block; the chain stops")
            return 0, False
        blen, links = struct.unpack_from("<QQ", h, 8)
        if links < 4 or blen < 24 + 8 * links + 40 or pos + blen > size:
            ctx.warn(f"mdf4: attachment block at {pos} is damaged; the chain stops")
            return 0, False
        nxt, name_p, mime_p, _cm = struct.unpack_from("<4Q", h, 24)
        d = 24 + 8 * links
        data = read_at(f, pos + d, 40)
        aflags, _creator = struct.unpack_from("<HH", data, 0)
        md5 = data[8:24]
        orig, emb = struct.unpack_from("<QQ", data, 24)
        name = self._text(f, name_p, size).replace("\\", "/").rsplit("/", 1)[-1] or f"attachment_{index}"
        mime = self._text(f, mime_p, size)
        meta = {"mdf_mime": mime} if mime else {}
        if not aflags & 1:
            ctx.add_other(f"{name}.external", "mdf-external-attachment")
            ctx.meta.setdefault("mdf_external_attachments", []).append(name)
            return nxt, True
        if emb > blen - d - 40 or emb > ctx.budget_bytes:
            ctx.warn(f"mdf4: attachment {name} declares {emb} bytes beyond its block; not extracted")
            return nxt, True
        stored = read_at(f, pos + d + 40, emb)
        if aflags & 2:
            try:
                dec = zlib.decompressobj()
                payload = dec.decompress(stored, min(orig, ctx.budget_bytes) + 1)
            except zlib.error as ex:
                ctx.warn(f"mdf4: attachment {name}: bad zlib data ({ex}); not extracted")
                return nxt, True
        else:
            payload = stored
        if len(payload) != orig:
            ctx.warn(f"mdf4: attachment {name}: size {len(payload)} != original_size {orig}; not extracted")
            return nxt, True
        if aflags & 4:
            ok = hashlib.md5(payload).digest() == md5
            meta["mdf_md5"] = "verified" if ok else "mismatch"
            if not ok:
                ctx.warn(f"mdf4: attachment {name}: MD5 mismatch; not extracted")
                return nxt, True
        ctx.add_file(name, payload, meta=meta)
        return nxt, True


# ----------------------------------------------------------------------------------------------------------- DCM

class Dcm(Handler):
    name = "dcm"
    magics = [(0, b"KONSERVIERUNG_FORMAT"), (0, b"*"), (0, b"\xef\xbb\xbf")]
    carvable = False
    priority = 34

    def probe(self, f, offset, size):
        head = read_at(f, offset, 8192)
        return self.match(offset, None) if re.search(rb"(?m)^\s*KONSERVIERUNG_FORMAT\s+\d", head) else None

    _KINDS = ("FESTWERT", "FESTWERTEBLOCK", "KENNLINIE", "FESTKENNLINIE", "GRUPPENKENNLINIE", "KENNFELD",
              "FESTKENNFELD", "GRUPPENKENNFELD", "STUETZSTELLENVERTEILUNG", "TEXTSTRING")

    def extract(self, src, offset, length, ctx, m):
        text = _read_text(src, offset, length, ctx)
        v = re.search(r"(?m)^\s*KONSERVIERUNG_FORMAT\s+([\d.]+)", text)
        if v is None:
            raise NotThisFormat("no KONSERVIERUNG_FORMAT line")
        ctx.meta["dcm_format"] = v.group(1)
        rx = re.compile(r"(?m)^\s*(" + "|".join(self._KINDS) + r")\s+(\S{1,200})")
        counts: dict[str, int] = {}
        rows = []
        for pm in rx.finditer(text):
            counts[pm.group(1)] = counts.get(pm.group(1), 0) + 1
            if len(rows) < MAX_LIST:
                rows.append(f"{pm.group(1)}\t{pm.group(2)}")
        if not rows:
            raise NotThisFormat("no DCM parameters")
        ctx.meta["dcm_items"] = counts
        ctx.add_file("parameters.txt", ("\n".join(rows) + "\n").encode("utf-8", "replace"))


HANDLERS = [A2l, Arxml, Mdf4, Dcm]
