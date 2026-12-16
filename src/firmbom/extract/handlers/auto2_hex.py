"""Text flash files read tolerantly: Intel HEX (``.hex .ihx .a43``), Motorola S-record (``.s19 .s28 .s37 .srec .mot``)
and TI-TXT (``.txt`` of MSP430/C2000 tool chains).

Layouts (public):

* Intel, "Hexadecimal Object File Format Specification" rev. A (1988), as reproduced by Wikipedia
  <https://en.wikipedia.org/wiki/Intel_HEX> and the SRecord manual page ``srec_intel(5)``.
* Motorola S-record, SRecord ``srec_motorola(5)`` <https://www.mankier.com/5/srec_motorola>.
* TI-TXT, TI "MSP430 Flash Memory Characteristics" / ``srec_ti_txt(5)`` <https://www.mankier.com/5/srec_ti_txt>.

``boot.py`` already reads clean files and stops at the first bad line. Real files are not always clean, so this
handler (higher priority) reads what is there and reports what is not:

* line endings of any kind (LF, CRLF, CR alone, a mix), a byte-order mark or UTF-16 text (a file written by a Windows
  shell redirect), upper or lower case, whitespace and a DOS ``0x1A`` at the end, leading comment or banner lines;
* a record whose checksum or length is wrong is *dropped and counted* (``flash_bad_records``, a warning), never
  decoded; the scan goes on with the next line, so one damaged line does not hide the rest of the file;
* a missing end record is reported (``flash_end_record: absent``); data after an end record (two files joined) is read
  and reported, the Intel segment/linear base starting again at zero;
* Intel segment addressing (type 2, ``base = value << 4``) wraps inside its 64 KiB segment; an address that passes the
  width of its record type (S1 16 bit, S2 24 bit, S3 32 bit, Intel linear 32 bit) wraps modulo that width; both are
  reported (``flash_address_wraps``);
* overlapping ranges are reported by ``flashimage.emit_images`` (the later record wins);
* S5/S6 record counts are compared with the number of data records read (``srec_count_check``).

Output and metadata are those of ``boot.py`` (``seg_<start>.bin``, ``start`` / ``start_address`` / ``header``).
"""

from __future__ import annotations

import codecs
import re
from typing import Any, Callable, Iterator

from ..base import ExtractContext, Handler, LimitExceeded, Match, NotThisFormat, read_at
from ..flashimage import Segment, emit_images

MAX_LINE = 2048
MAX_RECORDS = 4_000_000
HEAD = 64 << 10
_HEXRUN = re.compile(r"[0-9A-Fa-f]+\Z")
_HEXWORD = re.compile(r"[0-9A-Fa-f]{2}\Z")
_SPLIT = re.compile(r"[\r\n]")
_STRIP = " \t\x00\x1a\x0b\x0c﻿"
_SREC_ADDR = {0: 2, 1: 2, 2: 3, 3: 4, 5: 2, 6: 3, 7: 4, 8: 3, 9: 2}
_SREC_BITS = {1: 16, 2: 24, 3: 32}


# ------------------------------------------------------------------------------------------------------- lines

def _decoder(head: bytes):
    """(incremental decoder, bytes to skip) for the text encoding the file starts with."""
    if head.startswith(b"\xef\xbb\xbf"):
        return codecs.getincrementaldecoder("utf-8")("replace"), 3
    if head.startswith(b"\xff\xfe"):
        return codecs.getincrementaldecoder("utf-16-le")("replace"), 2
    if head.startswith(b"\xfe\xff"):
        return codecs.getincrementaldecoder("utf-16-be")("replace"), 2
    sample = head[:64]
    if len(sample) >= 8 and sample[1::2] == bytes(len(sample[1::2])) and any(sample[0::2]):
        return codecs.getincrementaldecoder("utf-16-le")("replace"), 0
    if len(sample) >= 8 and sample[0::2] == bytes(len(sample[0::2])) and any(sample[1::2]):
        return codecs.getincrementaldecoder("utf-16-be")("replace"), 0
    return codecs.getincrementaldecoder("latin-1")(), 0


class Lines:
    """Non-blank text lines of ``[offset, end)``, split on CR, LF or CRLF. ``consumed`` is how far the scan has read."""

    def __init__(self, f, offset: int, end: int, ctx: ExtractContext | None):
        self.f, self.offset, self.end, self.ctx = f, offset, end, ctx
        self.consumed = 0
        self.overlong = 0  # lines longer than MAX_LINE (not text records): dropped

    def __iter__(self) -> Iterator[tuple[int, str]]:
        f = self.f
        f.seek(self.offset)
        dec, skip = _decoder(f.read(64))
        f.seek(self.offset + skip)
        pos = self.offset + skip
        carry = ""
        lineno = 0
        while pos < self.end:
            if self.ctx is not None:
                self.ctx.check()
            raw = f.read(min(1 << 20, self.end - pos))
            if not raw:
                break
            pos += len(raw)
            self.consumed = pos - self.offset
            parts = _SPLIT.split(carry + dec.decode(raw))
            carry = parts.pop()
            if len(carry) > MAX_LINE:
                carry = ""
                self.overlong += 1
            for p in parts:
                lineno += 1
                t = p.strip(_STRIP)
                if t:
                    if len(t) > MAX_LINE:
                        self.overlong += 1
                        continue
                    yield lineno, t
        t = (carry + dec.decode(b"", final=True)).strip(_STRIP)
        if t and len(t) <= MAX_LINE:
            yield lineno + 1, t


# ----------------------------------------------------------------------------------------------------- parsers
# A parser returns (kind, address, data), None for text that is not a record of the format (a comment, a banner) and
# "bad" for a line that claims to be a record and fails its length or checksum.

def parse_ihex(t: str):
    if t[0] != ":":
        return None
    body = t[1:]
    if len(body) < 10 or len(body) % 2 or not _HEXRUN.match(body):
        return "bad"
    raw = bytes.fromhex(body)
    if raw[0] + 5 != len(raw) or sum(raw) & 0xFF or raw[3] > 5:
        return "bad"
    return raw[3], (raw[1] << 8) | raw[2], raw[4:4 + raw[0]]


def parse_srec(t: str):
    if len(t) < 2 or t[0] not in "Ss" or not t[1].isdigit():
        return None
    kind = int(t[1])
    if kind not in _SREC_ADDR:
        return "bad" if kind == 4 else None
    body = t[2:]
    if len(body) < 2 or len(body) % 2 or not _HEXRUN.match(body):
        return "bad"
    raw = bytes.fromhex(body)
    n = _SREC_ADDR[kind]
    if len(raw) < 2 + n or raw[0] != len(raw) - 1 or (~sum(raw[:-1])) & 0xFF != raw[-1]:
        return "bad"
    return kind, int.from_bytes(raw[1:1 + n], "big"), raw[1 + n:-1]


def parse_titxt(t: str):
    if t[0] == "@":
        a = t[1:].strip()
        return ("addr", int(a, 16), b"") if 1 <= len(a) <= 16 and _HEXRUN.match(a) else "bad"
    if t in ("q", "Q"):
        return "end", 0, b""
    words = t.split()
    if 1 <= len(words) <= 256 and all(_HEXWORD.match(w) for w in words):
        return "data", 0, bytes.fromhex("".join(words))
    return None


PARSERS: dict[str, Callable[[str], Any]] = {"intel-hex": parse_ihex, "srec": parse_srec, "ti-txt": parse_titxt}


def _style_of(lines: list[str]) -> tuple[str, int] | None:
    """(style, valid records) when the leading lines are one of the three formats, else None."""
    for style, parser in PARSERS.items():
        good = bad = junk = lead = 0
        data = seen_addr = False
        for t in lines:
            rec = parser(t)
            if rec is None:
                junk += 1
                if good == 0:
                    lead += 1
                    if lead > 8:
                        break
            elif rec == "bad":
                bad += 1
            else:
                good += 1
                seen_addr = seen_addr or (style == "ti-txt" and rec[0] == "addr")
                if (style == "intel-hex" and rec[0] == 0 and rec[2]) or (style == "srec" and rec[0] in (1, 2, 3)) \
                        or (style == "ti-txt" and rec[0] == "data" and seen_addr):
                    data = True
        if data and good >= 2 and 2 * good >= bad + junk:
            return style, good
    return None


# ------------------------------------------------------------------------------------------------------- sink

class _Sink:
    """Collects records into contiguous runs (adjacent records join), so a million-line file stays a few segments."""

    def __init__(self, ctx: ExtractContext):
        self.ctx = ctx
        self.segs: list[Segment] = []
        self.addr = 0
        self.buf = bytearray()
        self.total = 0
        self.wraps = 0

    def put(self, addr: int, data: bytes, width: int) -> None:
        """Store ``data`` at ``addr``; the address space is ``2**width`` bytes and a record passing its end wraps."""
        if not data:
            return
        space = 1 << width
        addr %= space
        if addr + len(data) > space:
            first = space - addr
            self.wraps += 1
            self.put(addr, data[:first], width)
            self.put(0, data[first:], width)
            return
        self.total += len(data)
        self.ctx.budget.check("output", self.total)
        if self.buf and addr == self.addr + len(self.buf):
            self.buf += data
            return
        self.flush()
        self.addr, self.buf = addr, bytearray(data)

    def flush(self) -> None:
        if self.buf:
            self.segs.append(Segment(self.addr, len(self.buf), data=bytes(self.buf)))
            if len(self.segs) > MAX_RECORDS:
                raise LimitExceeded("too many flash segments")
            self.buf = bytearray()


class _Stats:
    def __init__(self) -> None:
        self.records = self.bad = self.junk = self.eof = self.after_eof = 0
        self.first_bad = ""


# ------------------------------------------------------------------------------------------------- the formats

def _scan_ihex(lines: Lines, sink: _Sink, st: _Stats, meta: dict[str, Any]) -> None:
    base, seg_mode, ended = 0, False, False
    starts: dict[str, str] = {}
    for no, t in lines:
        rec = parse_ihex(t)
        if rec is None:
            st.junk += 1
            continue
        if rec == "bad":
            st.bad += 1
            st.first_bad = st.first_bad or f"line {no}"
            continue
        rtype, addr, data = rec
        if rtype != 1 and ended:
            st.after_eof += 1
            ended = False
        st.records += 1
        if rtype == 0:
            if seg_mode:  # 8086 segment addressing: the offset wraps inside its 64 KiB segment
                end = addr + len(data)
                if end > 0x10000:
                    cut = 0x10000 - addr
                    sink.wraps += 1
                    sink.put(base + addr, data[:cut], 32)
                    sink.put(base, data[cut:], 32)
                else:
                    sink.put(base + addr, data, 32)
            else:
                sink.put(base + addr, data, 32)
        elif rtype == 1:
            st.eof += 1
            ended, base, seg_mode = True, 0, False
        elif rtype in (2, 4) and len(data) == 2:
            base = int.from_bytes(data, "big") << (4 if rtype == 2 else 16)
            seg_mode = rtype == 2
        elif rtype in (2, 4):
            st.bad += 1
            st.first_bad = st.first_bad or f"line {no}"
        elif rtype == 3:
            starts["cs_ip"] = data.hex()
        elif rtype == 5:
            starts["eip"] = data.hex()
    if starts:
        meta["start"] = starts
    meta["format"] = "intel-hex"


def _scan_srec(lines: Lines, sink: _Sink, st: _Stats, meta: dict[str, Any]) -> None:
    counted = 0
    widths: set[int] = set()
    ended = False
    check = ""
    for no, t in lines:
        rec = parse_srec(t)
        if rec is None:
            st.junk += 1
            continue
        if rec == "bad":
            st.bad += 1
            st.first_bad = st.first_bad or f"line {no}"
            continue
        kind, addr, data = rec
        if kind in (1, 2, 3) and ended:
            st.after_eof += 1
            ended = False
        st.records += 1
        if kind == 0:
            meta["header"] = data.decode("latin-1").replace("\x00", "")
        elif kind in _SREC_BITS:
            widths.add(_SREC_BITS[kind])
            sink.put(addr, data, _SREC_BITS[kind])
            counted += 1
        elif kind in (5, 6):
            check = (f"verified ({addr} records)" if addr == counted else
                     f"mismatch (record says {addr}, read {counted})")
        else:  # 7, 8, 9: start address, ends the file
            meta["start_address"] = f"{addr:#x}"
            ended, counted = True, 0
            st.eof += 1
    if widths:
        meta["address_bits"] = sorted(widths)
    if check:
        meta["srec_count_check"] = check
    meta["format"] = "srec"


def _scan_titxt(lines: Lines, sink: _Sink, st: _Stats, meta: dict[str, Any]) -> None:
    addr: int | None = None
    ended = False
    for no, t in lines:
        rec = parse_titxt(t)
        if rec is None or rec == "bad":
            st.bad += rec == "bad"
            st.junk += rec is None
            st.first_bad = st.first_bad or f"line {no}"
            continue
        kind, value, data = rec
        if kind == "end":
            st.eof += 1
            ended = True
        elif kind == "addr":
            addr = value
        elif addr is None:  # data before any @address: no place to put it
            st.bad += 1
            st.first_bad = st.first_bad or f"line {no}"
        else:
            if ended:
                st.after_eof += 1
                ended = False
            st.records += 1
            sink.put(addr, data, 64)
            addr += len(data)
    meta["format"] = "ti-txt"


_SCANNERS = {"intel-hex": _scan_ihex, "srec": _scan_srec, "ti-txt": _scan_titxt}
_END_NAME = {"intel-hex": "end-of-file record", "srec": "termination record", "ti-txt": "'q' line"}


class TolerantHex(Handler):
    name = "auto2-hex"
    # the three formats' own first bytes, plus what a real file may begin with: a byte-order mark (UTF-8, UTF-16),
    # a line break, blanks, or a comment/banner line
    magics = [(0, m) for m in (b":", b"S0", b"S1", b"S2", b"S3", b"s0", b"s1", b"s2", b"s3", b"@",b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff", b"\r",
                               b"\n", b" ", b"\t", b";", b"#", b"//", b"$", b"*", b"!")]
    carvable = False
    priority = 55

    def probe(self, f, offset, size):
        head = read_at(f, offset, HEAD)
        if len(head) < 12:
            return None
        dec, skip = _decoder(head)
        lines = []
        for p in _SPLIT.split(dec.decode(head[skip:])):
            t = p.strip(_STRIP)
            if t and len(t) <= MAX_LINE:
                lines.append(t)
            if len(lines) >= 64:
                break
        found = _style_of(lines)
        if found is None:
            return None
        return Match(self.name, offset, None, found[0], {"style": found[0]})

    def extract(self, src, offset, length, ctx, m):
        style = m.info.get("style") or m.fmt
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            lines = Lines(f, offset, end, ctx)
            sink, st, meta = _Sink(ctx), _Stats(), {}
            _SCANNERS[style](lines, sink, st, meta)
            sink.flush()
        if not sink.segs:
            raise NotThisFormat(f"no {style} data records")
        notes = []
        if st.bad:
            notes.append(f"{st.bad} record(s) with a bad length or checksum dropped (first at {st.first_bad})")
            meta["flash_bad_records"] = st.bad
        if st.junk:
            meta["flash_skipped_lines"] = st.junk
        if st.eof == 0:
            meta["flash_end_record"] = "absent"
            notes.append(f"no {_END_NAME[style]}: the file may be cut short")
        if st.after_eof:
            meta["flash_records_after_end"] = st.after_eof
            notes.append(f"data after the {_END_NAME[style]} (several files joined?) was read as well")
        if sink.wraps:
            meta["flash_address_wraps"] = sink.wraps
            notes.append(f"{sink.wraps} record(s) wrap past the end of their address space")
        for n in notes:
            ctx.warn(f"{style}: {n}")
        ctx.meta.update(meta)
        emit_images(ctx, sink.segs, namer=lambda g, _m: f"seg_{g.start:08x}.bin")
        ctx.consumed = lines.consumed


HANDLERS = [TolerantHex]
