"""AUTOSAR DLT log files (Diagnostic Log and Trace, ``.dlt``): the stored-message file format.

Layout: the AUTOSAR DLT protocol specification (PRS_Dlt, the standard header / extended header / verbose argument
layout) as implemented by COVESA ``dlt-daemon`` (``dlt_common.h``, read for the layout only). A file is a sequence of
messages, each: a 16-byte storage header (``DLT\\x01``, seconds, microseconds, ECU id), the standard header (``htyp``,
``mcnt``, big-endian ``len``, then optional ECU id, session id, timestamp as ``htyp`` says), an optional extended header
(message info, argument count, application id, context id) and the payload. A verbose payload is a list of typed
arguments; string, integer and boolean arguments are read, anything else ends the message's text.

Output: ``apps.txt`` (ECU, application id, context id, message count), ``log.txt`` (the readable verbose text, one line
per message, capped) and the counts and time span in the format info. Non-verbose payloads (message ids resolved by a
separate FIBEX file) are counted, not read. A damaged message ends the walk with a warning.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

STORAGE = 16
MAX_MSG = 65535
MAX_LOG_LINES = 200_000
MAX_LOG_BYTES = 64 << 20
_LEVEL = {1: "fatal", 2: "error", 3: "warn", 4: "info", 5: "debug", 6: "verbose"}
_TYPE = {1: "log", 2: "trace", 3: "net", 4: "control"}


def _ascii(b: bytes) -> str:
    return b.split(b"\0")[0].decode("latin-1")


def parse_header(buf: bytes, pos: int):
    """(next position, fields) of the message at ``pos`` or None when it does not parse."""
    if buf[pos:pos + 4] != b"DLT\x01" or pos + STORAGE + 4 > len(buf):
        return None
    sec, usec = struct.unpack_from("<Ii", buf, pos + 4)
    ecu = _ascii(buf[pos + 12:pos + 16])
    s = pos + STORAGE
    htyp, _mcnt, length = struct.unpack_from(">BBH", buf, s)
    ueh, msbf, weid, wsid, wtms = htyp & 1, (htyp >> 1) & 1, (htyp >> 2) & 1, (htyp >> 3) & 1, (htyp >> 4) & 1
    fixed = 4 + 4 * weid + 4 * wsid + 4 * wtms + 10 * ueh
    if length < fixed or s + length > len(buf) or (htyp >> 5) not in (1, 2) or usec < 0 or usec >= 1_000_000:
        return None
    p = s + 4
    if weid:
        ecu = _ascii(buf[p:p + 4])
        p += 4
    if wsid:
        p += 4
    ts = None
    if wtms:
        ts = struct.unpack_from(">I", buf, p)[0]
        p += 4
    fields = {"sec": sec, "ecu": ecu, "msbf": msbf, "ts": ts, "apid": "", "ctid": "", "verbose": False, "mtype": 0,
              "subtype": 0, "noar": 0}
    if ueh:
        msin, noar = buf[p], buf[p + 1]
        fields.update(apid=_ascii(buf[p + 2:p + 6]), ctid=_ascii(buf[p + 6:p + 10]), verbose=bool(msin & 1),
                      mtype=(msin >> 1) & 7, subtype=msin >> 4, noar=noar)
        p += 10
    fields["payload"] = buf[p:s + length]
    return s + length, fields


def verbose_text(payload: bytes, noar: int, big: bool) -> str:
    """The string / integer / boolean arguments of a verbose payload, joined by spaces (reading stops at any other type)."""
    e = ">" if big else "<"
    out: list[str] = []
    p = 0
    for _ in range(min(noar, 64)):
        if p + 4 > len(payload):
            break
        (info,) = struct.unpack_from(e + "I", payload, p)
        p += 4
        tyle = info & 0xF
        if info & 0x200:  # STRG
            if p + 2 > len(payload):
                break
            (n,) = struct.unpack_from(e + "H", payload, p)
            p += 2
            out.append(payload[p:p + n].split(b"\0")[0].decode("utf-8", "replace"))
            p += n
        elif info & 0x40 or info & 0x80:  # UINT / SINT
            size = {1: 1, 2: 2, 3: 4, 4: 8}.get(tyle)
            if size is None or p + size > len(payload):
                break
            out.append(str(int.from_bytes(payload[p:p + size], "big" if big else "little", signed=bool(info & 0x80))))
            p += size
        elif info & 0x10:  # BOOL
            if p + 1 > len(payload):
                break
            out.append("true" if payload[p] else "false")
            p += 1
        else:
            break
    return " ".join(out)


class Dlt(Handler):
    name = "dlt"
    magics = [(0, b"DLT\x01")]
    carvable = False
    priority = 45

    def probe(self, f, offset, size):
        head = read_at(f, offset, 4096)
        pos, seen = 0, 0
        while seen < 3:
            got = parse_header(head, pos)
            if got is None:
                break
            pos, seen = got[0], seen + 1
            if pos >= len(head):
                break
        return self.match(offset, None) if seen else None

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(offset)
            buf = f.read(ctx.budget_bytes if length is None else min(length, ctx.budget_bytes))
        pos, count = 0, 0
        apps: dict[tuple[str, str, str], int] = {}
        ecus: set[str] = set()
        first = last = None
        log: list[str] = []
        logged = 0
        kinds: dict[str, int] = {}
        while pos < len(buf):
            ctx.check()
            got = parse_header(buf, pos)
            if got is None:
                if buf[pos:].strip(b"\0"):
                    ctx.warn(f"dlt: message at offset {pos} does not parse; the walk stops")
                break
            nxt, fl = got
            count += 1
            ecus.add(fl["ecu"])
            apps[(fl["ecu"], fl["apid"], fl["ctid"])] = apps.get((fl["ecu"], fl["apid"], fl["ctid"]), 0) + 1
            first = fl["sec"] if first is None else min(first, fl["sec"])
            last = fl["sec"] if last is None else max(last, fl["sec"])
            kind = _TYPE.get(fl["mtype"] + 1, "other")
            kinds[kind] = kinds.get(kind, 0) + 1
            if fl["verbose"] and fl["mtype"] == 0 and len(log) < MAX_LOG_LINES and logged < MAX_LOG_BYTES:
                text = verbose_text(fl["payload"], fl["noar"], bool(fl["msbf"]))
                if text:
                    line = f"{fl['sec']}\t{fl['ecu']}\t{fl['apid']}\t{fl['ctid']}\t{_LEVEL.get(fl['subtype'], fl['subtype'])}\t" \
                           + text.replace("\n", " ").replace("\t", " ")
                    log.append(line)
                    logged += len(line)
            pos = nxt
        if count == 0:
            raise NotThisFormat("no DLT messages")
        ctx.consumed = pos
        ctx.meta.update(dlt_messages=count, dlt_ecus=sorted(ecus)[:64], dlt_apps=len({k[1] for k in apps if k[1]}),
                        dlt_kinds=kinds, dlt_first_time=first, dlt_last_time=last)
        ctx.add_file("apps.txt", ("\n".join(f"{e}\t{a}\t{c}\t{n}" for (e, a, c), n in sorted(apps.items())) + "\n").encode())
        if log:
            ctx.add_file("log.txt", ("\n".join(log) + "\n").encode("utf-8", "replace"))


HANDLERS = [Dlt]
