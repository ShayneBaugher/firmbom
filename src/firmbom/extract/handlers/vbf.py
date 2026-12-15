"""VBF (Versatile Binary Format) ECU flash files, used across automotive ECU suppliers for UDS/CAN flashing.

Public descriptions this handler follows (no vendor specification is public; these are community write-ups and
open-source tools, cross-checked against each other):

* the VBF page of the mk4 wiki, https://mk4-wiki.denkdose.de/artikel/vbf/start (header keys, block layout,
  checksums), and
* the ``vbf-tool`` writer, https://github.com/EWYan/vbf-tool (``file_checksum`` = CRC-32 over the whole binary part,
  per-block CRC-16, data_format_identifier comment ``0x00 = Uncompressed, 0x10 = Compressed``), and the ``vbftool``
  and ``vbfdecode`` projects (version values 2.2 - 3.0 and a letter-prefixed variant; keys ``sw_part_type``,
  ``network``, ``frame_format``, ``erase``, ``call``, ``verification_block_*``).

Layout: text header ``vbf_version = 2.x; header { key = value; ... }`` (C-style comments and quoted strings
allowed, keywords case-insensitive, optional UTF-8 BOM, blank lines and comments before it), then binary blocks
{u32 BE start address, u32 BE length, data, u16 BE CRC-16/CCITT-FALSE of the data} to the end of the file. A block of
length 0 is followed by the CRC of nothing (0xFFFF) and is skipped. Header keys kept as node metadata:
sw_part_number, sw_part_type (SBL, EXE, DATA, GBL, SIGCFG, CARCFG, TEST ...), ecu_address, data_format_identifier,
file_checksum, description, network, and whether the file carries a signature (``sw_signature*``,
``verification_block_root_hash``, ``public_key_hash``).

Checks, each recorded as node metadata (never only a warning):

* ``vbf_block_crc``: every block's CRC-16 over its stored bytes (``verified`` or ``mismatch``);
* ``vbf_file_checksum``: the header's ``file_checksum`` against CRC-32 (zlib) over the binary part (all blocks with
  their CRC-16 trailers, not the text header): ``verified``, ``mismatch`` or ``absent``;
* an incomplete last block (declared length longer than the bytes left) is reported, the whole blocks before it
  are kept.

``data_format_identifier`` follows ISO 14229 (UDS RequestDownload dataFormatIdentifier): high nibble = compression
method, low nibble = encryption method. Nothing public describes a VBF compression method or key, so a file with a
non-zero identifier is named and closed: no block bytes are emitted as code, one "other" entry per block says
``compressed (method N)`` or ``encrypted (method N)``, and the header is kept as text. Their CRC-16 still covers the
stored bytes and is checked.
"""

from __future__ import annotations

import binascii
import re
import struct
import zlib
from dataclasses import dataclass

from ...core.textscan import strip_c_comments
from ..base import CHUNK, Handler, NotThisFormat, read_at
from ..flashimage import Segment, emit_images

MAGIC = b"vbf_version"
MAX_HEADER = 1 << 20
MAX_BLOCKS = 65536
SIGNATURE_KEYS = (b"sw_signature", b"sw_signature_dev", b"verification_block_root_hash", b"public_key_hash")
META_KEYS = ("vbf_version", "sw_part_number", "sw_part_type", "ecu_address", "data_format_identifier",
             "file_checksum", "description", "network", "sw_version", "frame_format", "call", "erase",
             "verification_block_start", "verification_block_length")
EMPTY_CRC = 0xFFFF  # CRC-16/CCITT-FALSE of no bytes: what a zero-length block carries


def crc16_ccitt(data: bytes, crc: int = 0xFFFF) -> int:
    # binascii's CRC-CCITT (poly 0x1021, no reflection) is this CRC in C: the bitwise Python loop took minutes on
    # a block of tens of MiB, and probe and extract both run it
    return binascii.crc_hqx(data, crc)


# A BOM, blank lines and comments may precede the keyword; keywords are case-insensitive; the version may carry a
# short letter prefix (seen in public tools).
_HEAD = re.compile(
    rb"(?:\xef\xbb\xbf)?(?:\s|//[^\n]*(?:\n|$)|/\*.*?\*/)*"
    rb"vbf_version\s*=\s*[A-Za-z]{0,8}[\d.]+\s*;\s*(?:(?://[^\n]*\n|/\*.*?\*/)\s*)*header\s*\{", re.S | re.I)


def header_end(text: bytes) -> int | None:
    """Offset just past the closing brace of ``header { ... }``, skipping strings and comments."""
    m = _HEAD.match(text)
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
    body = strip_c_comments(text.decode("latin-1").lstrip("\xef\xbb\xbf"))
    out: dict[str, str] = {}
    v = re.search(r"vbf_version\s*=\s*([A-Za-z]{0,8}[\d.]{1,16})", body, re.I)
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


@dataclass
class Block:
    addr: int
    pos: int  # position of the data in the file
    length: int
    ok: bool | None  # CRC-16 matches (None: not checked)


@dataclass
class Layout:
    head: bytes
    blocks: list[Block]  # data blocks (length > 0)
    zero_blocks: int
    start: int  # first byte of the binary part
    stop: int  # end of the last whole block
    incomplete: tuple[int, int, int] | None  # (address, declared length, bytes present) of a cut-off last block
    block_limit: bool = False


def crc16_region(f, pos: int, n: int) -> int:
    crc = 0xFFFF
    f.seek(pos)
    while n > 0:
        buf = f.read(min(CHUNK, n))
        if not buf:
            break
        crc = binascii.crc_hqx(buf, crc)
        n -= len(buf)
    return crc


def crc32_region(f, pos: int, n: int) -> int:
    crc = 0
    f.seek(pos)
    while n > 0:
        buf = f.read(min(CHUNK, n))
        if not buf:
            break
        crc = zlib.crc32(buf, crc)
        n -= len(buf)
    return crc & 0xFFFFFFFF


def read_blocks(f, start: int, end: int, verify: bool = False) -> tuple[list[Block], int, int, tuple | None, bool]:
    """(data blocks, zero-length blocks, end of the last whole block, incomplete last block, block limit hit)."""
    out: list[Block] = []
    zero = 0
    pos = start
    while pos + 8 <= end:
        if len(out) + zero >= MAX_BLOCKS:
            return out, zero, pos, None, True
        addr, ln = struct.unpack(">II", read_at(f, pos, 8))
        if pos + 8 + ln + 2 > end:
            tail = read_at(f, pos, 64)
            if not tail.strip(b"\x00") or not tail.strip(b"\xff") or end - pos < 10:
                break  # padding or a few stray bytes, not a block
            return out, zero, pos, (addr, ln, end - (pos + 8)), False
        crc = struct.unpack(">H", read_at(f, pos + 8 + ln, 2))[0]
        if ln == 0:
            if crc != EMPTY_CRC:
                break
            zero += 1
        else:
            ok = (crc16_region(f, pos + 8, ln) == crc) if verify else None
            out.append(Block(addr, pos + 8, ln, ok))
        pos += 8 + ln + 2
    return out, zero, pos, None, False


def parse(f, offset: int, end: int, verify: bool = False) -> Layout | None:
    head = read_at(f, offset, min(MAX_HEADER, end - offset))
    h_end = header_end(head)
    if h_end is None:
        return None
    blocks, zero, stop, incomplete, limit = read_blocks(f, offset + h_end, end, verify)
    return Layout(head[:h_end], blocks, zero, offset + h_end, stop, incomplete, limit)


def _int(text: str | None) -> int | None:
    try:
        return int(str(text).strip().strip('"'), 0)
    except (TypeError, ValueError):
        return None


def data_format(fields: dict[str, str]) -> tuple[str, str | None]:
    """(label, reason it is closed or None). ISO 14229 dataFormatIdentifier: high nibble compression, low encryption."""
    raw = fields.get("data_format_identifier")
    if raw is None:
        return "plain (data_format_identifier absent)", None
    v = _int(raw)
    if v is None or not 0 <= v <= 0xFF:
        return f"unreadable ({raw[:20]})", f"data_format_identifier {raw[:20]!r} is not a byte value"
    comp, enc = v >> 4, v & 0xF
    if enc:
        return f"encrypted (method {enc})" + (f", compressed (method {comp})" if comp else ""), \
            f"encrypted (method {enc}); the key and method are not public"
    if comp:
        return f"compressed (method {comp})", \
            f"compressed (method {comp}); no public description of the method, so it is not decoded"
    return "plain", None


def file_checksum_verdict(f, lay: Layout, fields: dict[str, str], size: int) -> str:
    want = _int(fields.get("file_checksum"))
    if want is None:
        return "absent"
    if lay.incomplete is not None:
        return "not checked (incomplete last block)"
    got = crc32_region(f, lay.start, lay.stop - lay.start)
    if got == want:
        return "verified"
    if size > lay.stop and crc32_region(f, lay.start, size - lay.start) == want:
        return "verified (includes trailing bytes)"
    return f"mismatch (header {want:#010x}, computed {got:#010x})"


class Vbf(Handler):
    name = "vbf"
    magics = [(0, MAGIC), (0, MAGIC.upper())]
    priority = 60

    def probe(self, f, offset, size):
        if MAGIC not in read_at(f, offset, 4096).lower():
            return None  # (the loose probe is tried on any file that starts with a blank, a comment or a "v")
        lay = parse(f, offset, size)
        if lay is None:
            return None
        return self.match(offset, lay.stop - offset, blocks=len(lay.blocks))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            size = f.seek(0, 2)
            lay = parse(f, offset, size, verify=True)
            if lay is None:
                raise NotThisFormat("VBF file")
            self._extract(f, size, lay, ctx)

    def _extract(self, f, size: int, lay: Layout, ctx) -> None:
        fields = header_fields(lay.head)
        fmt, closed = data_format(fields)
        meta = {k if k.startswith("vbf_") else "vbf_" + k: v for k, v in fields.items() if k in META_KEYS}
        meta["vbf_signed"] = any(k.encode() in SIGNATURE_KEYS for k in fields)
        bad = [b for b in lay.blocks if b.ok is False]
        meta["vbf_block_crc"] = ("not applicable (no data blocks)" if not lay.blocks else "verified" if not bad
                                 else f"mismatch ({len(bad)} of {len(lay.blocks)} blocks)")
        meta["vbf_data_format"] = fmt
        meta["vbf_blocks"] = len(lay.blocks)
        meta["vbf_file_checksum"] = file_checksum_verdict(f, lay, fields, size)
        if lay.incomplete is not None:
            a, ln, have = lay.incomplete
            meta["vbf_incomplete_block"] = f"{a:#x}: declares {ln} bytes, {have} present"
            ctx.warn(f"vbf: last block at {a:#x} declares {ln} bytes but only {have} follow "
                     f"(truncated file or trailing data); the {len(lay.blocks)} whole blocks before it are kept")
        if lay.block_limit:
            ctx.warn(f"vbf: stopped after {MAX_BLOCKS} blocks")
        for b in bad[:20]:
            ctx.warn(f"vbf: block at {b.addr:#x} fails its CRC-16 (kept)")
        if meta["vbf_file_checksum"].startswith("mismatch"):
            ctx.warn(f"vbf: file_checksum {meta['vbf_file_checksum']}")
        ctx.meta.update(meta)
        if closed is not None or not lay.blocks:
            self._closed(ctx, lay, meta, closed)
            return
        self._images(ctx, f, lay, meta)

    @staticmethod
    def _images(ctx, f, lay: Layout, meta: dict) -> None:
        """Blocks of one contiguous address range are joined into one ``image_<start>-<end>.bin`` (end exclusive,
        gaps erased 0xFF): a file system or string that crosses a block boundary is only whole there, and the
        same bytes are not also emitted per block. A block with no neighbour stays ``block_<address>.bin``."""
        by_pos = {b.pos: b for b in lay.blocks}

        def name(g, members):
            return (f"block_{g.start:08x}.bin" if len(members) == 1 else f"image_{g.start:08x}-{g.end:08x}.bin")

        def member_meta(g, members):
            bad = [by_pos[s.pos] for s in members if by_pos[s.pos].ok is False]
            m = {**meta, "load_address": f"{g.start:#x}",
                 "vbf_block_crc": "verified" if not bad else f"mismatch ({len(bad)} of {len(members)} blocks)"}
            if len(members) > 1:
                shown = ",".join(f"{s.addr:#x}+{s.length}" for s in members[:64])
                m["vbf_segments"] = shown + (",..." if len(members) > 64 else "")
            return m

        emit_images(ctx, [Segment(b.addr, b.length, pos=b.pos) for b in lay.blocks], f, namer=name,
                    meta=member_meta)

    @staticmethod
    def _closed(ctx, lay: Layout, meta: dict, reason: str | None) -> None:
        """Named but not opened: the header is kept (its fields identify the file); no block is emitted as code."""
        ctx.add_file("vbf_header.txt", lay.head.lstrip(b"\xef\xbb\xbf"), meta=dict(meta))
        if reason is None:
            ctx.add_other("no_data_blocks", "empty")
            ctx.warn("vbf: header without data blocks")
            return
        label = "encrypted" if reason.startswith("encrypted") else "compressed" if reason.startswith(
            "compressed") else "unreadable-format"
        for b in lay.blocks:
            ctx.add_other(f"block_{b.addr:08x}.{label}", label)
        ctx.warn(f"vbf: {len(lay.blocks)} block(s) not extracted: {reason}")


class VbfLoose(Handler):
    """The same format when something precedes the keyword at offset 0 (BOM, blank lines, comments) or the keyword
    is spelled with other capitals. Never carved: the leading bytes are common."""

    name = "vbf-loose"
    fmt = "vbf"
    magics = [(0, b"\xef\xbb\xbf"), (0, b"//"), (0, b"/*"), (0, b"\r"), (0, b"\n"), (0, b" "), (0, b"\t"),
              (0, b"V"), (0, b"v")]
    carvable = False
    priority = 59

    def probe(self, f, offset, size):
        return Vbf().probe(f, offset, size)

    def extract(self, src, offset, length, ctx, m):
        Vbf().extract(src, offset, length, ctx, m)


HANDLERS = [Vbf, VbfLoose]
