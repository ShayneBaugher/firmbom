"""Tektronix hex: Standard Tekhex ('/' records) and Extended Tekhex ('%' records), text flash programming files.

Layouts (public; checked against the examples in the SRecord manual pages):

* SRecord ``srec_tektronix(5)`` and ``srec_tektronix_extended(5)``, https://www.mankier.com/5/srec_tektronix and
  https://www.mankier.com/5/srec_tektronix_extended
* Texas Instruments object-format description, https://downloads.ti.com/docs/esd/SPNU118/extended-tektronix-object-format-tektronix-option-stdz0794050.html
* Wikipedia, https://en.wikipedia.org/wiki/Tektronix_hex_format

Standard: ``/`` AAAA CC SS data SS2. AAAA 16-bit address, CC data byte count, SS the 8-bit sum of the six nibbles of
AAAA and CC, SS2 the sum of the data nibbles (mod 256). A line with CC = 00 ends the file (AAAA = start address) and
has no data checksum.

Extended: ``%`` LL T CC N ADDR data. LL = characters after the ``%``, T = block type (6 data, 8 termination, 3
symbol), CC = sum of every nibble of the line except the ``%`` and CC itself (mod 256), N = number of address digits
(1-16), ADDR = N hex digits, data = hex byte pairs. Termination records carry the start address and are not
length-checked (the length shown in the public manual example does not match its own line). Symbol records are
checked and counted, not decoded.

Contiguous records become address-mapped images (``seg_<start>.bin``, gaps erased 0xFF, see ``flashimage``); a
malformed line stops the scan with a warning and keeps the records before it.
"""

from __future__ import annotations

from typing import Any

from ..base import Handler, LimitExceeded, NotThisFormat, read_at
from ..flashimage import Segment, emit_images

MAX_LINE = 1024
MAX_RECORDS = 2_000_000
_HEX = frozenset(b"0123456789abcdefABCDEF")


def _nibbles(text: bytes) -> list[int] | None:
    if not text or not _HEX.issuperset(text):
        return None
    return [int(chr(c), 16) for c in text]


def parse_standard(line: bytes) -> tuple[str, int, bytes] | None:
    """('data'|'end', address, data) for a Standard Tekhex line, None when it is not one."""
    if line[:1] != b"/" or len(line) < 9:
        return None
    n = _nibbles(line[1:])
    if n is None:
        return None
    count = n[4] * 16 + n[5]
    if (sum(n[:6]) & 0xFF) != n[6] * 16 + n[7]:
        return None
    addr = int(line[1:5], 16)
    if count == 0:
        return ("end", addr, b"") if len(line) == 9 else None
    if len(line) != 9 + 2 * count + 2:
        return None
    body = n[8:8 + 2 * count]
    if (sum(body) & 0xFF) != n[-2] * 16 + n[-1]:
        return None
    return "data", addr, bytes.fromhex(line[9:9 + 2 * count].decode("ascii"))


def parse_extended(line: bytes) -> tuple[str, int, bytes] | None:
    """('data'|'end'|'symbol', address, data) for an Extended Tekhex line, None when it is not one."""
    if line[:1] != b"%" or len(line) < 9:
        return None
    n = _nibbles(line[1:])
    if n is None:
        return None
    length, kind, csum, alen = n[0] * 16 + n[1], n[2], n[3] * 16 + n[4], n[5]
    if kind not in (3, 6, 8) or (sum(n[:3]) + sum(n[5:])) & 0xFF != csum:
        return None
    if kind == 3:  # symbol block: checked, not decoded
        return ("symbol", 0, b"") if length == len(line) - 1 else None
    if not 1 <= alen <= 16 or 6 + alen > len(n):
        return None
    addr = int(line[7:7 + alen], 16)
    rest = line[7 + alen:]
    if kind == 8:
        return "end", addr, b""
    if length != len(line) - 1 or len(rest) % 2:
        return None
    return ("data" if kind == 6 else "symbol"), addr, bytes.fromhex(rest.decode("ascii"))


def _parser(first: bytes):
    return parse_standard if first[:1] == b"/" else parse_extended if first[:1] == b"%" else None


def _lines(head: bytes) -> list[bytes]:
    return [ln.strip() for ln in head.split(b"\n")[:16] if ln.strip()]


class Tekhex(Handler):
    name = "tekhex"
    magics = [(0, b"/"), (0, b"%")]
    carvable = False  # a leading '/' or '%' is far too common to carve for
    priority = 45

    def probe(self, f, offset, size):
        lines = _lines(read_at(f, offset, 8192))
        parser = _parser(lines[0]) if lines else None
        if parser is None:
            return None
        good = 0
        for ln in lines:
            rec = parser(ln)
            if rec is None:
                break
            good += 1
            if rec[0] == "end":
                break
        if good < 2:
            return None
        return self.match(offset, None, style="standard" if parser is parse_standard else "extended")

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            f.seek(offset)
            first = f.readline(MAX_LINE + 2)
            parser = _parser(first.strip())
            if parser is None:
                raise NotThisFormat("Tektronix hex")
            f.seek(offset)
            segs: list[Segment] = []
            pos, lineno, symbols = offset, 0, 0
            meta: dict[str, Any] = {}
            while pos < end:
                ctx.check()
                raw = f.readline(MAX_LINE + 2)
                if not raw:
                    break
                pos += len(raw)
                lineno += 1
                text = raw.strip()
                if not text:
                    continue
                rec = parser(text)
                if rec is None:
                    ctx.warn(f"tekhex: line {lineno}: malformed record; scan stopped")
                    break
                kind, addr, data = rec
                if kind == "data":
                    segs.append(Segment(addr, len(data), data=data))
                    if len(segs) > MAX_RECORDS:
                        raise LimitExceeded("too many Tektronix hex records")
                elif kind == "symbol":
                    symbols += 1
                else:
                    meta["start_address"] = f"{addr:#x}"
                    break
            if not segs:
                raise NotThisFormat("no Tektronix hex data records")
            ctx.meta.update(meta, format="tekhex-standard" if parser is parse_standard else "tekhex-extended")
            if symbols:
                ctx.meta["symbol_records"] = symbols
            emit_images(ctx, segs, namer=lambda g, _m: f"seg_{g.start:08x}.bin")
            ctx.consumed = min(pos, end) - offset


HANDLERS = [Tekhex]
