"""PEAK Symbol files (``.sym``, the PCAN-Symbol-Editor CAN database text format). Listed, nothing is executed or decoded.

Layout: the format PEAK's Symbol Editor writes (``FormatVersion=5.0`` / ``6.0``), as read by the open ``cantools``
(``cantools/database/can/formats/sym.py``, read for the keyword set only) and ``canmatrix``. A file is a header
(``FormatVersion=``, ``Title=``) and sections ``{ENUMS}``, ``{SIGNALS}``, ``{SEND}``, ``{RECEIVE}``, ``{SENDRECEIVE}``.
A message is ``[Name]`` followed by ``ID=<hex>h`` (or a range ``a-b``), ``Len=`` (5.0: ``DLC=``), ``Type=`` (Extended,
FDStandard, FDExtended), ``CycleTime=``, an optional ``Mux=`` and its signals: ``Sig=<name> <start>`` (6.0, the signal's
type is defined in ``{SIGNALS}``) or ``Var=<name> <type> <start>,<bits>`` (5.0 and 6.0). A multiplexed message is written
as several ``[Name]`` blocks (one per multiplexer value); each block is listed.

Output: ``messages.txt`` (one row per block: section, name, id, type, length, cycle time, multiplexer), ``signals.txt``
(message, signal, definition) and ``enums.txt``. Value conversions beyond the definition text are not interpreted.
"""

from __future__ import annotations

import re

from ..base import Handler, NotThisFormat, read_at

MAX_TEXT = 64 << 20
MAX_ROWS = 300_000
_HEAD = re.compile(r"(?mi)^\s*FormatVersion\s*=\s*([0-9]+\.[0-9]+)")
_SECTION = re.compile(r"^\{(ENUMS|SIGNALS|SEND|RECEIVE|SENDRECEIVE|[A-Z]{3,20})\}\s*(?://.*)?$")
_MSG = re.compile(r'^\[(?:"([^"]{1,200})"|([^\]"]{1,200}))\]\s*(?://.*)?$')
_KV = re.compile(r"^([A-Za-z]{2,16})\s*=\s*(.*?)\s*(?://.*)?$")


def _strip_comment(s: str) -> str:
    in_q = False
    for i, ch in enumerate(s):
        if ch == '"':
            in_q = not in_q
        elif ch == "/" and not in_q and s[i + 1:i + 2] == "/":
            return s[:i].rstrip()
    return s.rstrip()


class Sym(Handler):
    name = "peak-sym"
    magics = [(0, b"FormatVersion"), (0, b"\xef\xbb\xbfFormatVersion"), (0, b"//"), (0, b"\n"), (0, b"\r\n"), (0, b" ")]
    carvable = False
    priority = 40

    def probe(self, f, offset, size):
        head = read_at(f, offset, 65536)
        if b"\0" in head[:4096]:
            return None
        text = head.decode("latin-1").lstrip("﻿")
        first = next((ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("//")), "")
        mm = _HEAD.match(first)
        if mm is None or mm.group(1) not in ("5.0", "6.0"):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(offset)
            raw = f.read(MAX_TEXT if length is None else min(length, MAX_TEXT))
        text = raw.decode("utf-8", "replace") if raw[:3] == b"\xef\xbb\xbf" or b"\xff" not in raw[:4096] else raw.decode("latin-1")
        text = text.lstrip("﻿")
        version = title = None
        section = ""
        msgs: list[dict[str, str]] = []
        sigs: list[tuple[str, str]] = []
        enums: list[str] = []
        cur: dict[str, str] | None = None
        sig_defs = 0
        pending_enum = ""
        for i, ln in enumerate(text.splitlines()):
            if i & 4095 == 0:
                ctx.check()
            s = _strip_comment(ln.strip())
            if not s:
                continue
            if pending_enum:  # a multi-line Enum= continues until its closing parenthesis
                pending_enum += " " + s
                if ")" in s:
                    enums.append(pending_enum)
                    pending_enum = ""
                continue
            sm = _SECTION.match(s)
            if sm:
                section, cur = sm.group(1), None
                continue
            mm = _MSG.match(s)
            if mm:
                cur = {"name": mm.group(1) or mm.group(2), "id": "", "type": "Standard", "len": "", "cycle": "", "mux": "",
                       "section": section}
                if len(msgs) < MAX_ROWS:
                    msgs.append(cur)
                continue
            kv = _KV.match(s)
            if kv is None:
                continue
            key, val = kv.group(1), kv.group(2)
            low = key.lower()
            if low == "formatversion":
                version = val.split()[0] if val else None
            elif low == "title":
                title = val.strip('"')
            elif low == "enum":
                if ")" in val:
                    enums.append(val)
                else:
                    pending_enum = val
            elif low == "sig" and section == "SIGNALS":
                sig_defs += 1
                if len(sigs) < MAX_ROWS:
                    sigs.append(("", val))
            elif cur is not None:
                if low == "id":
                    cur["id"] = val
                elif low == "type":
                    cur["type"] = val
                elif low in ("len", "dlc"):
                    cur["len"] = val
                elif low == "cycletime":
                    cur["cycle"] = val.split()[0] if val else ""
                elif low == "mux":
                    cur["mux"] = val
                elif low in ("sig", "var") and len(sigs) < MAX_ROWS:
                    sigs.append((cur["name"], val))
        if len(msgs) >= MAX_ROWS or len(sigs) >= MAX_ROWS:
            ctx.warn(f"peak-sym: lists cut at {MAX_ROWS} rows")
        meta = ctx.meta
        if version:
            meta["sym_format_version"] = version
        if title:
            meta["sym_title"] = title
        names = {d["name"] for d in msgs}
        meta.update(sym_messages=len(names), sym_message_blocks=len(msgs), sym_signals=len(sigs), sym_signal_definitions=sig_defs,
                    sym_enums=len(enums))
        if not msgs and not sigs and not sig_defs:
            meta["opened_empty"] = True
        rows = ["section\tname\tid\ttype\tlength\tcycle_ms\tmux"]
        for d in msgs:
            rows.append("\t".join((d["section"], d["name"], d["id"], d["type"], d["len"], d["cycle"], d["mux"])))
        ctx.add_file("messages.txt", ("\n".join(rows) + "\n").encode("utf-8", "replace"))
        srows = ["message\tsignal"]
        for mname, val in sigs:
            srows.append(f"{mname}\t{val}")
        ctx.add_file("signals.txt", ("\n".join(srows) + "\n").encode("utf-8", "replace"))
        if enums:
            ctx.add_file("enums.txt", ("\n".join(enums) + "\n").encode("utf-8", "replace"))


HANDLERS = [Sym]
