"""CAN network databases: Vector-style DBC (text) and Kayak KCD (XML). Listed, nothing is executed or decoded.

* **DBC**: no vendor specification is public, but the text grammar is stable and implemented by open-source readers
  (``cantools``' ``dbc.py`` grammar, ``canmatrix``; read for the keyword set only). Read here: ``VERSION "..."``, ``BU_:``
  (nodes), ``BO_ <id> <name>: <dlc> <sender>`` (messages; ids with bit 31 set are 29-bit) and
  `` SG_ <name> [M|m<n>] : <start>|<len>@<order><sign> (<factor>,<offset>) [<min>|<max>] "<unit>" <receivers>``.
  ``messages.txt`` and ``signals.txt`` list them; the CAN id is how a database is tied to a trace or a firmware table.
  Value tables, attributes and comments are not read.
* **KCD** (Kayak, <https://github.com/julietkilo/kcd>, the project's XML schema): ``NetworkDefinition`` / ``Bus`` /
  ``Message`` (``id``, ``name``, ``length``, ``format``) / ``Signal`` (``name``, ``offset``, ``length``, ``endianess``).
  The XML is read with the standard library after refusing any DOCTYPE / entity declaration.
* **CDD** (CANdelaStudio): listed since round 12 by ``auto12_cdd.py`` (no public schema; element names from public samples).
"""

from __future__ import annotations

import re

from ..base import Handler, NotThisFormat, read_at
from ..xmlsafe import parse_bounded
from .auto15_ldf import describe as ldf_describe

MAX_TEXT = 128 << 20
MAX_ROWS = 500_000
HEAD = 65536

_BO = re.compile(r"(?m)^[ \t]*BO_[ \t]+(\d{1,10})[ \t]+([A-Za-z_]\w{0,127})[ \t]*:[ \t]*(\d{1,4})[ \t]+([A-Za-z_]\w{0,127})")
_SG = re.compile(r"(?m)^[ \t]*SG_[ \t]+([A-Za-z_]\w{0,127})[ \t]*(M|m\d{1,5}M?)?[ \t]*:[ \t]*(\d{1,4})\|(\d{1,4})@([01])([+-])"
                 r"[ \t]*\(([^,()\s]{1,40}),([^,()\s]{1,40})\)[ \t]*\[([^|\]\s]{1,40})\|([^\]\s]{1,40})\][ \t]*"
                 r"\"([^\"\r\n]{0,64})\"[ \t]*([^\r\n]{0,400})")
_HEAD_KEYS = re.compile(r'(?m)^[ \t]*(?:VERSION[ \t]+"|NS_[ \t]*:|BU_[ \t]*:|BS_[ \t]*:)')
_BU = re.compile(r"(?m)^[ \t]*BU_[ \t]*:([^\r\n]{0,20000})")
_NS = re.compile(r"(?m)^[ \t]*NS_[ \t]*:")
_BS = re.compile(r"(?m)^[ \t]*BS_[ \t]*:")
# names longer than 32 characters are stored short, with the full name in a "System...LongSymbol" attribute
_LONG_SG = re.compile(r'(?m)^[ \t]*BA_[ \t]+"SystemSignalLongSymbol"[ \t]+SG_[ \t]+(\d{1,10})[ \t]+(\w+)[ \t]+"([^"\r\n]{1,256})"')
_LONG_BO = re.compile(r'(?m)^[ \t]*BA_[ \t]+"SystemMessageLongSymbol"[ \t]+BO_[ \t]+(\d{1,10})[ \t]+"([^"\r\n]{1,256})"')
_LONG_BU = re.compile(r'(?m)^[ \t]*BA_[ \t]+"SystemNodeLongSymbol"[ \t]+BU_[ \t]+(\w+)[ \t]+"([^"\r\n]{1,256})"')
_VER = re.compile(r'(?m)^[ \t]*VERSION[ \t]+"([^"\r\n]{0,200})"')


def _text(src, offset, length, ctx) -> str:
    with open(src, "rb") as f:
        f.seek(offset)
        raw = f.read(MAX_TEXT if length is None else min(length, MAX_TEXT))
        more = bool(f.read(1)) if length is None else length > MAX_TEXT
    if more:
        ctx.warn(f"database larger than {MAX_TEXT >> 20} MiB: only the first part is listed")
    try:  # UTF-8 when it decodes as such, otherwise Windows-1252 (the DBC default; a few bytes it leaves undefined map to U+FFFD)
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


class Dbc(Handler):
    name = "dbc"
    magics = [(0, b"VERSION"), (0, b"NS_"), (0, b"BU_"), (0, b"BO_"), (0, b"BS_"), (0, b"//"), (0, b"\xef\xbb\xbf"),
              (0, b"\n"), (0, b"\r\n"), (0, b" ")]
    carvable = False
    priority = 34

    def probe(self, f, offset, size):
        head = read_at(f, offset, HEAD)
        if b"\x00" in head[:4096]:
            return None
        text = head.decode("latin-1")
        if _HEAD_KEYS.search(text) is None:
            return None
        if _BO.search(text) is None and not (_NS.search(text) and _BS.search(text)):  # a database without messages has both
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        text = _text(src, offset, length, ctx)
        msgs, rows = [], []
        starts = [(mm.start(), mm) for mm in _BO.finditer(text)]
        if not starts and not (_NS.search(text) and _BS.search(text)):
            raise NotThisFormat("no BO_ message definitions")
        long_bo = {int(a): b for a, b in _LONG_BO.findall(text)}
        long_bu = dict(_LONG_BU.findall(text))
        long_sg = {(int(a), b): c for a, b, c in _LONG_SG.findall(text)}
        ext = 0
        for i, (pos, mm) in enumerate(starts[:MAX_ROWS]):
            ctx.check()
            raw_id = int(mm.group(1))
            is_ext = bool(raw_id & 0x80000000)
            ext += is_ext
            can_id = raw_id & 0x1FFFFFFF if is_ext else raw_id
            name = long_bo.get(raw_id, mm.group(2))
            sender = long_bu.get(mm.group(4), mm.group(4))
            msgs.append(f"{can_id:#x}\t{'ext' if is_ext else 'std'}\t{name}\tdlc={mm.group(3)}\tsender={sender}")
            stop = starts[i + 1][0] if i + 1 < len(starts) else len(text)
            for sm in _SG.finditer(text, mm.end(), stop):
                if len(rows) >= MAX_ROWS:
                    break
                mux = sm.group(2) or ""
                rows.append("\t".join((name, long_sg.get((raw_id, sm.group(1)), sm.group(1)), mux, f"{sm.group(3)}|{sm.group(4)}",
                                       "intel" if sm.group(5) == "1" else "motorola",
                                       "signed" if sm.group(6) == "-" else "unsigned",
                                       f"({sm.group(7)},{sm.group(8)})", f"[{sm.group(9)}|{sm.group(10)}]", sm.group(11),
                                       sm.group(12).strip())))
        meta = ctx.meta
        v = _VER.search(text)
        if v and v.group(1):
            meta["dbc_version"] = v.group(1)
        nodes = []
        for bm in _BU.finditer(text):
            nodes += bm.group(1).split()
        if nodes:
            meta["dbc_nodes"] = [long_bu.get(n, n) for n in nodes[:256]]
        if not starts:
            meta["opened_empty"] = True
        meta.update(dbc_messages=len(msgs), dbc_signals=len(rows), dbc_extended_ids=ext)
        if len(starts) > MAX_ROWS or len(rows) >= MAX_ROWS:
            ctx.warn(f"dbc: lists cut at {MAX_ROWS} rows")
        if msgs:
            ctx.add_file("messages.txt", ("\n".join(msgs) + "\n").encode("utf-8", "replace"))
        ctx.add_file("signals.txt", ("\n".join(rows) + "\n").encode("utf-8", "replace") if rows else b"")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _walk(root):
    """(element, name of the innermost enclosing Message or None) in document order, without recursion. A signal is
    listed once, under its innermost message (a file that nests messages must not cost a walk of the subtree per
    message)."""
    stack = [(root, None)]
    while stack:
        el, owner = stack.pop()
        yield el, owner
        inner = el.get("name", "") if _local(el.tag) == "Message" else owner
        stack.extend((c, inner) for c in reversed(el))


class Kcd(Handler):
    name = "kcd"
    magics = [(0, b"<?xml"), (0, b"\xef\xbb\xbf<?xml"), (0, b"<NetworkDefinition")]
    carvable = False
    priority = 36

    def probe(self, f, offset, size):
        head = read_at(f, offset, 8192)
        if re.search(rb"<NetworkDefinition[\s>]", head) is None or b"kayak" not in head.lower():
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(offset)
            raw = f.read(MAX_TEXT if length is None else min(length, MAX_TEXT))
        if re.search(rb"<!(DOCTYPE|ENTITY)", raw[:65536], re.I):
            raise NotThisFormat("KCD with a DTD / entity declaration is refused")
        root = parse_bounded(raw, check=ctx.check)
        if _local(root.tag) != "NetworkDefinition":
            raise NotThisFormat("root is not NetworkDefinition")
        msgs, sigs, buses, nodes = [], [], [], []
        for el, owner in _walk(root):
            ctx.check()
            tag = _local(el.tag)
            if tag == "Document":
                for k in ("name", "version"):
                    if el.get(k):
                        ctx.meta[f"kcd_document_{k}"] = el.get(k)
            elif tag == "Node" and el.get("name") and len(nodes) < 4096:
                nodes.append(el.get("name"))
            elif tag == "Bus":
                buses.append(f"{el.get('name', '')} {el.get('baudrate', '')}".strip())
            elif tag == "Message" and len(msgs) < MAX_ROWS:
                producers = [r.get("id", "") for prod in el if _local(prod.tag) == "Producer"
                             for r in prod if _local(r.tag) == "NodeRef"]
                msgs.append("\t".join((el.get("id", ""), el.get("format", "standard"), el.get("name", ""),
                                       f"length={el.get('length', '')}", "producers=" + ",".join(producers))))
            elif tag in ("Signal", "Multiplex") and owner is not None and len(sigs) < MAX_ROWS:
                unit = next((v.get("unit", "") for v in el if _local(v.tag) == "Value"), "")
                sigs.append("\t".join((owner, el.get("name", ""), f"{el.get('offset', '0')}|{el.get('length', '1')}",
                                       el.get("endianess", "little"), unit)))
        if not msgs:
            # a well-formed NetworkDefinition with no message (a skeleton, or nodes and buses only): opened, empty
            ctx.meta.update(kcd_messages=0, kcd_signals=0, opened_empty=True)
            if buses:
                ctx.meta["kcd_buses"] = buses[:64]
            if nodes:
                ctx.meta["kcd_nodes"] = nodes[:64]
            return
        ctx.meta.update(kcd_messages=len(msgs), kcd_signals=len(sigs))
        if buses:
            ctx.meta["kcd_buses"] = buses[:64]
        if nodes:
            ctx.meta["kcd_nodes"] = nodes[:256]
        ctx.add_file("messages.txt", ("\n".join(msgs) + "\n").encode("utf-8", "replace"))
        ctx.add_file("signals.txt", ("\n".join(sigs) + "\n").encode("utf-8", "replace") if sigs else b"")


_LDF_SECTION = re.compile(r"\b(Nodes|Signals|Frames|Node_attributes)\s*\{")
_LDF_HEAD = re.compile(r"\A\s*LIN_description_file\s*;")


def _ldf_strip(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def _ldf_block(text: str, start: int) -> str:
    """Text between the brace at ``start - 1`` and its match (``start`` is the index after the opening brace)."""
    depth, i = 1, start
    while i < len(text) and depth:
        depth += (text[i] == "{") - (text[i] == "}")
        i += 1
    return text[start:i - 1]


class Ldf(Handler):
    """LIN description file (LIN 2.x specification, ISO 17987-2): ``LIN_description_file;`` then ``Nodes``, ``Signals``,
    ``Frames`` and ``Node_attributes`` sections. Listed: protocol version, speed, master and slaves, signals (width,
    publisher, subscribers), frames (id, publisher, length, packed signals with bit offsets) and the node attributes
    (configured NAD, product id). Schedule tables, diagnostic and encoding sections are not read."""

    name = "ldf"
    magics = [(0, b"LIN_description_file"), (0, b"\xef\xbb\xbf"), (0, b"/*"), (0, b"//"), (0, b"\n"), (0, b" ")]
    carvable = False
    priority = 34

    def probe(self, f, offset, size):
        head = read_at(f, offset, HEAD)
        if b"\x00" in head[:4096]:
            return None
        text = _ldf_strip(head.decode("latin-1").lstrip("\xef\xbb\xbf"))
        if _LDF_HEAD.match(text) is None or "LIN_protocol_version" not in text:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        text = _ldf_strip(_text(src, offset, length, ctx).lstrip("﻿"))
        if _LDF_HEAD.match(text) is None:
            raise NotThisFormat("no LIN_description_file header")
        meta = ctx.meta
        for key, rx in (("ldf_protocol", r'LIN_protocol_version\s*=\s*"([^"]{1,16})"'),
                        ("ldf_language", r'LIN_language_version\s*=\s*"([^"]{1,16})"'),
                        ("ldf_speed", r"LIN_speed\s*=\s*([0-9.]+\s*\w+)\s*;")):
            mm = re.search(rx, text)
            if mm:
                meta[key] = mm.group(1)
        sections = {mm.group(1): _ldf_block(text, mm.end()) for mm in _LDF_SECTION.finditer(text)}
        nodes = sections.get("Nodes", "")
        master = re.search(r"Master\s*:\s*([A-Za-z_]\w*)", nodes)
        slaves = re.search(r"Slaves\s*:\s*([^;]{1,2000});", nodes)
        if master:
            meta["ldf_master"] = master.group(1)
        if slaves:
            meta["ldf_slaves"] = [s.strip() for s in slaves.group(1).split(",") if s.strip()][:256]
        sigs = []
        for sm in re.finditer(r"([A-Za-z_]\w*)\s*:\s*(\d{1,3})\s*,\s*(\{[^{}]{0,200}\}|[^,;{]{1,64}),\s*([A-Za-z_]\w*)((?:\s*,\s*[A-Za-z_]\w*)*)\s*;",
                              sections.get("Signals", "")):
            ctx.check()
            subs = ",".join(s.strip() for s in sm.group(5).split(",") if s.strip())
            sigs.append("\t".join((sm.group(1), f"{sm.group(2)} bits", f"init={sm.group(3).strip()}",
                                   f"publisher={sm.group(4)}", f"subscribers={subs}")))
            if len(sigs) >= MAX_ROWS:
                break
        frames = []
        for fm in re.finditer(r"([A-Za-z_]\w*)\s*:\s*(0[xX][0-9A-Fa-f]{1,4}|\d{1,3})\s*,\s*([A-Za-z_]\w*)\s*(?:,\s*(\d{1,2}))?"
                              r"\s*\{([^{}]{0,8000})\}", sections.get("Frames", "")):
            ctx.check()
            packed = ",".join(f"{a}@{b}" for a, b in re.findall(r"([A-Za-z_]\w*)\s*,\s*(\d{1,3})\s*;", fm.group(5)))
            fid = int(fm.group(2), 0)
            # LIN 1.3 / 2.0 descriptions may leave the size out: it then follows from the identifier range
            length = fm.group(4) or str(2 if fid < 32 else 4 if fid < 48 else 8)
            frames.append("\t".join((fm.group(1), f"id={fid:#x}", f"publisher={fm.group(3)}",
                                     f"length={length}" + ("" if fm.group(4) else " (by id range)"), packed)))
            if len(frames) >= MAX_ROWS:
                break
        attrs = []
        for am in re.finditer(r"([A-Za-z_]\w*)\s*\{([^{}]{0,4000})\}", sections.get("Node_attributes", "")):
            nad = re.search(r"configured_NAD\s*=\s*(0[xX][0-9A-Fa-f]+|\d+)", am.group(2))
            pid = re.search(r"product_id\s*=\s*([^;]{1,60});", am.group(2))
            attrs.append("\t".join((am.group(1), f"configured_NAD={nad.group(1) if nad else ''}",
                                    f"product_id={' '.join(pid.group(1).split()) if pid else ''}")))
        if not sigs and not frames and not sections:
            raise NotThisFormat("no LDF sections")
        meta.update(ldf_signals=len(sigs), ldf_frames=len(frames))
        ctx.add_file("frames.txt", ("\n".join(frames) + "\n").encode("utf-8", "replace") if frames else b"")
        ctx.add_file("signals.txt", ("\n".join(sigs) + "\n").encode("utf-8", "replace") if sigs else b"")
        if attrs:
            ctx.add_file("node_attributes.txt", ("\n".join(attrs) + "\n").encode("utf-8", "replace"))
        meta.update({f"ldf_{k}": v for k, v in ldf_describe(text, ctx).items()})


HANDLERS = [Dbc, Kcd, Ldf]
