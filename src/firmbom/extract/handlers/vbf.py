"""VBF (Versatile Binary Format) ECU flash files, used across automotive ECU suppliers for UDS/CAN flashing.

Text header ``vbf_version = 2.x; header { key = value; ... }`` (C-style comments and quoted strings allowed),
then binary blocks {u32 BE start address, u32 BE length, data, u16 BE CRC-16/CCITT-FALSE of data} to the
end of the file. Header keys kept as node metadata: sw_part_number, sw_part_type (SBL, EXE, DATA, GBL,
SIGCFG, CARCFG, TEST ...), ecu_address, data_format_identifier, file_checksum, description, network,
and whether the file carries a signature (``sw_signature*``, ``verification_block_root_hash``,
``public_key_hash``). Each block is emitted as ``block_<address>.bin``.
"""

from __future__ import annotations

import binascii
import re
import struct

from ...analyze.textscan import strip_c_comments
from ..base import Handler, NotThisFormat, read_at

MAGIC = b"vbf_version"
MAX_HEADER = 1 << 20
MAX_BLOCKS = 4096
SIGNATURE_KEYS = (b"sw_signature", b"sw_signature_dev", b"verification_block_root_hash", b"public_key_hash")


def crc16_ccitt(data: bytes, crc: int = 0xFFFF) -> int:
    # binascii's CRC-CCITT (poly 0x1021, no reflection) is this CRC in C: the bitwise Python loop took minutes on
    # a block of tens of MiB, and probe and extract both run it
    return binascii.crc_hqx(data, crc)


def header_end(text: bytes) -> int | None:
    """Offset just past the closing brace of ``header { ... }``, skipping strings and comments."""
    m = re.match(rb"\s*vbf_version\s*=\s*[\d.]+\s*;\s*(?:(?://[^\n]*\n|/\*.*?\*/)\s*)*header\s*\{", text, re.S)
    if not m:
        return None
    depth, i, n = 1, m.end(), len(text)
    while i < n:
        c = text[i]
        if c == 0x22:  # "
            j = text.find(b'"', i + 1)
            if j < 0:
                return None
            i = j + 1
            continue
        if text.startswith(b"//", i):
            j = text.find(b"\n", i)
            i = n if j < 0 else j + 1
            continue
        if text.startswith(b"/*", i):
            j = text.find(b"*/", i + 2)
            if j < 0:
                return None
            i = j + 2
            continue
        if c == 0x7B:
            depth += 1
        elif c == 0x7D:
            depth -= 1
            if depth == 0:
                return i + 1
        elif c < 0x09 or 0x0E <= c < 0x20:
            return None  # binary before the header closed
        i += 1
    return None


def statements(body: str) -> list[str]:
    """``key = value;`` statements of a comment-free header body, split at semicolons outside strings and
    braces in one pass."""
    out: list[str] = []
    depth, start, i, n = 0, 0, 0, len(body)
    while i < n:
        c = body[i]
        if c == '"':
            j = body.find('"', i + 1)
            i = n if j < 0 else j + 1
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth = max(0, depth - 1)
        elif c == ";" and depth == 0:
            out.append(body[start:i])
            start = i + 1
        i += 1
    return out


_KEY = re.compile(r"\s*(\w{1,64})\s*=\s*")
_ITEM = re.compile(r'"([^"]{0,4096})"|(0x[0-9A-Fa-f]{1,64}|\w{1,256})')


def header_fields(text: bytes) -> dict[str, str]:
    body = strip_c_comments(text.decode("latin-1"))
    out: dict[str, str] = {}
    v = re.search(r"vbf_version\s*=\s*([\d.]{1,16})", body)
    if v:
        out["vbf_version"] = v.group(1)
    for st in statements(body[body.find("{") + 1:]):
        m = _KEY.match(st)
        if not m:
            continue
        key = m.group(1).lower()
        sval = re.sub(r"\s+", " ", st[m.end():]).strip()
        if sval.startswith("{"):
            sval = ",".join(a or b for a, b in _ITEM.findall(sval))
        out.setdefault(key, sval.strip('"'))
    return out

def blocks(f, start: int, end: int) -> tuple[list[tuple[int, int, int, bool]], int]:
    """[(address, data position, length, crc ok)], end of the last whole block."""
    out = []
    pos = start
    while pos + 8 <= end and len(out) < MAX_BLOCKS:
        addr, ln = struct.unpack(">II", read_at(f, pos, 8))
        if not ln or pos + 8 + ln + 2 > end:
            break
        crc = struct.unpack(">H", read_at(f, pos + 8 + ln, 2))[0]
        ok = crc16_ccitt(read_at(f, pos + 8, ln)) == crc if ln <= 64 << 20 else False
        out.append((addr, pos + 8, ln, ok))
        pos += 8 + ln + 2
    return out, pos


class Vbf(Handler):
    name = "vbf"
    magics = [(0, MAGIC)]
    priority = 60

    def _parse(self, f, offset: int, end: int):
        head = read_at(f, offset, min(MAX_HEADER, end - offset))
        h_end = header_end(head)
        if h_end is None:
            return None
        found, stop = blocks(f, offset + h_end, end)
        if not found:
            return None
        return head[:h_end], found, stop

    def probe(self, f, offset, size):
        p = self._parse(f, offset, size)
        if p is None:
            return None
        return self.match(offset, p[2] - offset, blocks=len(p[1]))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = offset + length if length is not None else f.seek(0, 2)
            p = self._parse(f, offset, end)
            if p is None:
                raise NotThisFormat("VBF file")
            head, found, _ = p
            fields = header_fields(head)
            meta = {"vbf_" + k if not k.startswith("vbf_") else k: v for k, v in fields.items()
                    if k in ("vbf_version", "sw_part_number", "sw_part_type", "ecu_address", "data_format_identifier",
                             "file_checksum", "description", "network", "sw_version")}
            meta["vbf_signed"] = any(k.encode() in SIGNATURE_KEYS for k in fields)
            meta["vbf_block_crc"] = "verified" if all(ok for *_, ok in found) else "not verified"
            ctx.meta.update(meta)
            for addr, pos, ln, _ok in found:
                f.seek(pos)
                ctx.add_file(f"block_{addr:08x}.bin", f, length=ln, meta={**meta, "load_address": f"{addr:#x}"})


HANDLERS = [Vbf]
