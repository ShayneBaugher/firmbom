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
* **CDD** (CANdelaStudio): no public schema and no confirmed magic, so it is not recognised (see docs/lanes/auto3.md).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from ..base import Handler, NotThisFormat, read_at

MAX_TEXT = 128 << 20
MAX_ROWS = 500_000
HEAD = 65536

_BO = re.compile(r"(?m)^[ \t]*BO_[ \t]+(\d{1,10})[ \t]+([A-Za-z_]\w{0,127})[ \t]*:[ \t]*(\d{1,4})[ \t]+([A-Za-z_]\w{0,127})")
_SG = re.compile(r"(?m)^[ \t]*SG_[ \t]+([A-Za-z_]\w{0,127})[ \t]*(M|m\d{1,5}M?)?[ \t]*:[ \t]*(\d{1,4})\|(\d{1,4})@([01])([+-])"
                 r"[ \t]*\(([^,()\s]{1,40}),([^,()\s]{1,40})\)[ \t]*\[([^|\]\s]{1,40})\|([^\]\s]{1,40})\][ \t]*"
                 r"\"([^\"\r\n]{0,64})\"[ \t]*([^\r\n]{0,400})")
_HEAD_KEYS = re.compile(r'(?m)^[ \t]*(?:VERSION[ \t]+"|NS_[ \t]*:|BU_[ \t]*:|BS_[ \t]*:)')
_BU = re.compile(r"(?m)^[ \t]*BU_[ \t]*:([^\r\n]{0,20000})")
_VER = re.compile(r'(?m)^[ \t]*VERSION[ \t]+"([^"\r\n]{0,200})"')


def _text(src, offset, length, ctx) -> str:
    with open(src, "rb") as f:
        f.seek(offset)
        raw = f.read(MAX_TEXT if length is None else min(length, MAX_TEXT))
        more = bool(f.read(1)) if length is None else length > MAX_TEXT
    if more:
        ctx.warn(f"database larger than {MAX_TEXT >> 20} MiB: only the first part is listed")
    return raw.decode("utf-8", "replace") if raw[:3] == b"\xef\xbb\xbf" or b"\xff" not in raw[:4096] else raw.decode("latin-1")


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
        if _BO.search(text) is None or _HEAD_KEYS.search(text) is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        text = _text(src, offset, length, ctx)
        msgs, rows = [], []
        starts = [(mm.start(), mm) for mm in _BO.finditer(text)]
        if not starts:
            raise NotThisFormat("no BO_ message definitions")
        ext = 0
        for i, (pos, mm) in enumerate(starts[:MAX_ROWS]):
            ctx.check()
            raw_id = int(mm.group(1))
            is_ext = bool(raw_id & 0x80000000)
            ext += is_ext
            can_id = raw_id & 0x1FFFFFFF if is_ext else raw_id
            name = mm.group(2)
            msgs.append(f"{can_id:#x}\t{'ext' if is_ext else 'std'}\t{name}\tdlc={mm.group(3)}\tsender={mm.group(4)}")
            stop = starts[i + 1][0] if i + 1 < len(starts) else len(text)
            for sm in _SG.finditer(text, mm.end(), stop):
                if len(rows) >= MAX_ROWS:
                    break
                mux = sm.group(2) or ""
                rows.append("\t".join((name, sm.group(1), mux, f"{sm.group(3)}|{sm.group(4)}",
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
            meta["dbc_nodes"] = nodes[:256]
        meta.update(dbc_messages=len(msgs), dbc_signals=len(rows), dbc_extended_ids=ext)
        if len(starts) > MAX_ROWS or len(rows) >= MAX_ROWS:
            ctx.warn(f"dbc: lists cut at {MAX_ROWS} rows")
        ctx.add_file("messages.txt", ("\n".join(msgs) + "\n").encode("utf-8", "replace"))
        ctx.add_file("signals.txt", ("\n".join(rows) + "\n").encode("utf-8", "replace") if rows else b"")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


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
        try:
            root = ET.fromstring(raw)
        except (ET.ParseError, ValueError) as ex:
            raise NotThisFormat(f"not well-formed XML: {ex}") from ex
        if _local(root.tag) != "NetworkDefinition":
            raise NotThisFormat("root is not NetworkDefinition")
        msgs, sigs, buses, nodes = [], [], [], []
        for el in root.iter():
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
                for s in el.iter():
                    if _local(s.tag) in ("Signal", "Multiplex") and len(sigs) < MAX_ROWS:
                        unit = next((v.get("unit", "") for v in s if _local(v.tag) == "Value"), "")
                        sigs.append("\t".join((el.get("name", ""), s.get("name", ""),
                                               f"{s.get('offset', '0')}|{s.get('length', '1')}",
                                               s.get("endianess", "little"), unit)))
        if not msgs:
            raise NotThisFormat("no Message elements")
        ctx.meta.update(kcd_messages=len(msgs), kcd_signals=len(sigs))
        if buses:
            ctx.meta["kcd_buses"] = buses[:64]
        if nodes:
            ctx.meta["kcd_nodes"] = nodes[:256]
        ctx.add_file("messages.txt", ("\n".join(msgs) + "\n").encode("utf-8", "replace"))
        ctx.add_file("signals.txt", ("\n".join(sigs) + "\n").encode("utf-8", "replace") if sigs else b"")


HANDLERS = [Dbc, Kcd]
