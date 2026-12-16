"""Boot-chain and firmware-image formats.

Handlers:
  uimage      U-Boot legacy image (single or multi-file), CRC checked
  fdt-fit     Flattened device tree; FIT images (/images) are unpacked, plain DTBs are left alone
  intel-hex   Intel HEX text, one file per contiguous segment
  ti-txt      TI-TXT text (MSP430/C2000), one file per contiguous segment
  srec        Motorola S-record text, one file per contiguous segment
  trx         Broadcom TRX firmware container, partitions by offset table
  linux-bzimage  x86 Linux kernel image, the compressed payload

Pure Python (struct, zlib). Every header field is bounds-checked; malformed data raises only
NotThisFormat or LimitExceeded.
"""

from __future__ import annotations

import re
import struct
import zlib
from typing import Any, Iterator

from ..base import ExtractContext, Handler, LimitExceeded, NotThisFormat, read_at
from ..flashimage import Segment, emit_images
from .partitions import budget, copy_region, file_end, region_pieces, safe_name

MAX_LINE = 1024
MERGE_GAP = 64 << 10
FILL_RATIO = 4  # filler bytes in one segment: at most this many times its data bytes ...
FILL_SLACK = 4 << 10  # ... or this much (alignment padding between sections), whichever is larger
PROBE_CRC_BYTES = 1 << 20  # a probe checksums at most this much; extraction checks up to MAX_CRC_BYTES
MAX_CRC_BYTES = 64 << 20
MAX_FDT_BYTES = 64 << 20


def _scan_lines(f, offset: int, end: int, ctx: ExtractContext, parser) -> Iterator[Any]:
    """Yield parsed records from the text lines at ``offset``; a malformed line stops the scan."""
    f.seek(offset)
    pos = offset
    lineno = 0
    while pos < end:
        ctx.check()
        line = f.readline(MAX_LINE + 2)
        if not line:
            break
        pos += len(line)
        lineno += 1
        text = line.rstrip(b"\r\n")
        if not text.strip():
            continue
        rec = parser(text)
        if rec is None:
            ctx.warn(f"line {lineno}: malformed record; scan stopped")
            return
        yield rec


def _leading_valid_lines(head: bytes, parser, want_first=None) -> int:
    good = 0
    for line in head.split(b"\n")[:16]:
        text = line.rstrip(b"\r")
        if not text.strip():
            continue
        rec = parser(text)
        if rec is None or (want_first is not None and good == 0 and rec[0] not in want_first):
            break
        good += 1
    return good


def _emit_segments(ctx: ExtractContext, records: list[tuple[int, bytes]]) -> None:
    """Merge records into contiguous segments (gaps up to MERGE_GAP filled with 0xFF) and emit each.

    A segment's filler may not outgrow its data: one byte every 64 KiB, 4,000 times, once chained into a
    250 MiB segment from a 120 KB file. A gap is filled only while the segment's filler stays within
    FILL_SLACK or FILL_RATIO times its data; otherwise a new segment starts."""
    emit_images(ctx, [Segment(a, len(d), data=d) for a, d in records],
                namer=lambda g, _members: f"seg_{g.start:08x}.bin", merge_gap=MERGE_GAP, fill_slack=FILL_SLACK,
                fill_ratio=FILL_RATIO)


# ----------------------------------------------------------------------- uImage

UIMAGE_MAGIC = 0x27051956
UIMAGE_TYPE_MULTI = 4
UIMAGE_TYPE_SCRIPT = 6
UIMAGE_COMP_EXT = {0: "bin", 1: "gz", 2: "bz2", 3: "lzma", 4: "lzo", 5: "lz4", 6: "zst"}
UIMAGE_COMP_NAME = {0: "none", 1: "gzip", 2: "bzip2", 3: "lzma", 4: "lzo", 5: "lz4", 6: "zstd"}
UIMAGE_OS = {1: "openbsd", 2: "netbsd", 3: "freebsd", 4: "4.4bsd", 5: "linux", 6: "svr4", 7: "esix",
             8: "solaris", 9: "irix", 10: "sco", 11: "dell", 12: "ncr", 13: "lynxos", 14: "vxworks",
             15: "psos", 16: "qnx", 17: "u-boot", 18: "rtems", 19: "artos", 20: "unity", 21: "integrity"}
UIMAGE_ARCH = {1: "alpha", 2: "arm", 3: "i386", 4: "ia64", 5: "mips", 6: "mips64", 7: "powerpc", 8: "s390",
               9: "sh", 10: "sparc", 11: "sparc64", 12: "m68k", 13: "nios", 14: "microblaze", 15: "nios2",
               16: "blackfin", 17: "avr32", 18: "st200", 19: "sandbox", 20: "nds32", 22: "arm64"}
UIMAGE_TYPE = {1: "standalone", 2: "kernel", 3: "ramdisk", 4: "multi", 5: "firmware", 6: "script",
               7: "filesystem", 8: "flat_dt", 9: "kwbimage", 10: "imximage", 11: "ublimage", 12: "atmelimage",
               13: "kermitimage", 14: "ispimage", 15: "standalone"}


def _uimage_header(f, offset: int, end: int) -> dict[str, Any] | None:
    h = read_at(f, offset, 64)
    if len(h) < 64 or struct.unpack_from(">I", h, 0)[0] != UIMAGE_MAGIC:
        return None
    hcrc = struct.unpack_from(">I", h, 4)[0]
    if zlib.crc32(h[:4] + b"\x00" * 4 + h[8:]) != hcrc:
        return None
    ts, size, load, entry, dcrc = struct.unpack_from(">5I", h, 8)
    os_, arch, typ, comp = h[28], h[29], h[30], h[31]
    if size == 0 or offset + 64 + size > end:
        return None
    return {
        "name": h[32:64].split(b"\x00", 1)[0].decode("latin-1"), "timestamp": ts, "size": size,
        "load": load, "entry": entry, "dcrc": dcrc, "os": os_, "arch": arch, "type": typ, "comp": comp,
    }


def _uimage_meta(hd: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": hd["name"], "timestamp": hd["timestamp"],
        "os": UIMAGE_OS.get(hd["os"], str(hd["os"])), "arch": UIMAGE_ARCH.get(hd["arch"], str(hd["arch"])),
        "type": UIMAGE_TYPE.get(hd["type"], str(hd["type"])),
        "comp": UIMAGE_COMP_NAME.get(hd["comp"], str(hd["comp"])),
        "load": f"{hd['load']:#010x}", "entry": f"{hd['entry']:#010x}",
    }


class UImage(Handler):
    name = "uimage"
    magics = [(0, struct.pack(">I", UIMAGE_MAGIC))]
    priority = 60

    def probe(self, f, offset, size):
        end = file_end(f, offset, None)
        hd = _uimage_header(f, offset, end)
        if hd is None or hd["comp"] not in UIMAGE_COMP_EXT:
            return None
        return self.match(offset, 64 + hd["size"], type_id=hd["type"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            hd = _uimage_header(f, offset, end)
            if hd is None:
                raise NotThisFormat("bad uImage header or header CRC")
            if hd["comp"] not in UIMAGE_COMP_EXT:
                raise NotThisFormat(f"unknown uImage compression {hd['comp']}")
            ext = UIMAGE_COMP_EXT[hd["comp"]]
            base = safe_name(hd["name"], "payload")
            data_off = offset + 64
            ctx.meta.update(_uimage_meta(hd))
            if hd["size"] <= MAX_CRC_BYTES:
                c = 0
                for piece in region_pieces(f, data_off, hd["size"]):
                    c = zlib.crc32(piece, c)
                if c != hd["dcrc"]:
                    ctx.warn("uImage data CRC mismatch")
            if hd["type"] == UIMAGE_TYPE_MULTI:
                self._multi(f, data_off, hd["size"], end, base, ext, ctx)
            elif hd["type"] == UIMAGE_TYPE_SCRIPT and self._script(f, data_off, hd["size"], end, base, ctx):
                pass
            else:
                copy_region(ctx, f, data_off, hd["size"], f"{base}.{ext}", end)
            ctx.consumed = 64 + hd["size"]

    @staticmethod
    def _script(f, data_off: int, size: int, end: int, base: str, ctx: ExtractContext) -> bool:
        """A script image (IH_TYPE_SCRIPT) is never compressed whatever its compression byte says: U-Boot's ``source``
        reads it as a multi-file image (``image_multi_getimg``), a be32 size table ending in 0, then the script. Emits
        the script as ``<name>.sh``; False (nothing emitted) when the table does not tile the payload exactly."""
        raw = read_at(f, data_off, 8)
        if len(raw) < 8 or size < 8:
            return False
        n, zero = struct.unpack(">II", raw)
        if zero != 0 or n == 0 or 8 + n != size:
            return False
        copy_region(ctx, f, data_off + 8, n, f"{base}.sh", end)
        return True

    @staticmethod
    def _multi(f, data_off: int, size: int, end: int, base: str, ext: str, ctx: ExtractContext) -> None:
        lim = data_off + size
        pos = data_off
        sizes: list[int] = []
        while True:
            raw = read_at(f, pos, 4)
            if len(raw) < 4 or pos + 4 > lim:
                raise NotThisFormat("multi-image size table is truncated")
            sz = struct.unpack(">I", raw)[0]
            pos += 4
            if sz == 0:
                break
            sizes.append(sz)
            if len(sizes) > 256:
                raise NotThisFormat("multi-image has too many sub-images")
        cur = pos
        for i, sz in enumerate(sizes):
            ctx.check()
            if cur + sz > lim:
                ctx.warn(f"multi-image entry {i} runs past the image; stopped")
                break
            copy_region(ctx, f, cur, sz, f"{base}-{i}.{ext}", end)
            cur += sz


# ------------------------------------------------------------- FDT / FIT images

FDT_MAGIC = 0xD00DFEED


class _FdtNode:
    __slots__ = ("name", "props", "children")

    def __init__(self, name: str):
        self.name = name
        self.props: dict[str, bytes] = {}
        self.children: list[_FdtNode] = []

    def child(self, name: str) -> _FdtNode | None:
        for c in self.children:
            if c.name == name:
                return c
        return None


def _be32(buf: bytes, pos: int) -> int:
    if pos < 0 or pos + 4 > len(buf):
        raise NotThisFormat("truncated FDT field")
    return struct.unpack_from(">I", buf, pos)[0]


def _align4(x: int) -> int:
    return (x + 3) & ~3


def parse_fdt(blob: bytes) -> _FdtNode:
    if len(blob) < 40 or _be32(blob, 0) != FDT_MAGIC:
        raise NotThisFormat("not a flattened device tree")
    total = _be32(blob, 4)
    off_struct = _be32(blob, 8)
    off_strings = _be32(blob, 12)
    version = _be32(blob, 20)
    size_strings = _be32(blob, 32)
    size_struct = _be32(blob, 36)
    if version not in (16, 17):
        raise NotThisFormat(f"unsupported FDT version {version}")
    if total < 40 or total > len(blob):
        raise NotThisFormat("FDT totalsize exceeds the available data")
    if off_struct + size_struct > total or off_strings + size_strings > total:
        raise NotThisFormat("FDT blocks lie outside totalsize")
    blob = blob[:total]
    sblk = blob[off_struct:off_struct + size_struct]
    strs = blob[off_strings:off_strings + size_strings]
    pos = 0
    stack: list[_FdtNode] = []
    root: _FdtNode | None = None
    for _ in range(1_000_000):
        tok = _be32(sblk, pos)
        pos += 4
        if tok == 1:  # FDT_BEGIN_NODE
            end = sblk.find(b"\x00", pos)
            if end < 0:
                raise NotThisFormat("unterminated FDT node name")
            node = _FdtNode(sblk[pos:end].decode("utf-8", "replace"))
            pos = _align4(end + 1)
            if stack:
                stack[-1].children.append(node)
            elif root is None:
                root = node
            else:
                raise NotThisFormat("FDT has more than one root node")
            stack.append(node)
            if len(stack) > 64:
                raise NotThisFormat("FDT nested too deeply")
        elif tok == 2:  # FDT_END_NODE
            if not stack:
                raise NotThisFormat("unbalanced FDT end node")
            stack.pop()
        elif tok == 3:  # FDT_PROP
            ln = _be32(sblk, pos)
            nameoff = _be32(sblk, pos + 4)
            pos += 8
            if pos + ln > len(sblk) or nameoff >= len(strs) or not stack:
                raise NotThisFormat("bad FDT property")
            val = sblk[pos:pos + ln]
            pos = _align4(pos + ln)
            pend = strs.find(b"\x00", nameoff)
            if pend < 0:
                raise NotThisFormat("unterminated FDT property name")
            stack[-1].props[strs[nameoff:pend].decode("utf-8", "replace")] = val
        elif tok == 4:  # FDT_NOP
            continue
        elif tok == 9:  # FDT_END
            if stack or root is None:
                raise NotThisFormat("FDT ended with open nodes")
            return root
        else:
            raise NotThisFormat(f"bad FDT token {tok}")
    raise NotThisFormat("FDT structure block too long")


_parse_fdt = parse_fdt  # the old name, for callers


def _fdt_total(f, offset: int, end: int) -> int | None:
    hdr = read_at(f, offset, 8)
    if len(hdr) < 8 or struct.unpack_from(">I", hdr, 0)[0] != FDT_MAGIC:
        return None
    total = struct.unpack_from(">I", hdr, 4)[0]
    if total < 40 or total > MAX_FDT_BYTES or offset + total > end:
        return None
    return total


def _prop_str(v: bytes | None) -> str:
    return "" if v is None else v.split(b"\x00", 1)[0].decode("utf-8", "replace")


def _prop_u32(v: bytes | None) -> int | None:
    if v is None or len(v) != 4:
        return None
    return struct.unpack(">I", v)[0]


class FdtFit(Handler):
    name = "fdt-fit"
    magics = [(0, struct.pack(">I", FDT_MAGIC))]
    priority = 50

    def probe(self, f, offset, size):
        end = file_end(f, offset, None)
        total = _fdt_total(f, offset, end)
        if total is None:
            return None
        try:
            root = parse_fdt(read_at(f, offset, total))
        except NotThisFormat:
            return None
        images = root.child("images")
        if images is None:
            return None
        external = any("data-size" in c.props for c in images.children)
        return self.match(offset, None if external else total, external=external)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            total = _fdt_total(f, offset, end)
            if total is None:
                raise NotThisFormat("bad FDT header or size")
            root = parse_fdt(read_at(f, offset, total))
            images = root.child("images")
            if images is None:
                raise NotThisFormat("FDT has no /images node (plain DTB)")
            ctx.meta["description"] = _prop_str(root.props.get("description"))
            infos: list[dict[str, Any]] = []
            for node in images.children[:256]:
                ctx.check()
                fname = f"{safe_name(node.name, 'image')}.bin"
                info: dict[str, Any] = {
                    "name": node.name,
                    "description": _prop_str(node.props.get("description")),
                    "type": _prop_str(node.props.get("type")),
                    "arch": _prop_str(node.props.get("arch")),
                    "os": _prop_str(node.props.get("os")),
                    "compression": _prop_str(node.props.get("compression")) or "none",
                }
                data = node.props.get("data")
                if data is not None:
                    if len(data) > budget(ctx):
                        ctx.warn(f"FIT image {node.name!r} exceeds the output budget")
                        continue
                    ctx.add_file(fname, data)
                    info["size"] = len(data)
                    info["external"] = False
                else:
                    size = _prop_u32(node.props.get("data-size"))
                    pos_abs = _prop_u32(node.props.get("data-position"))
                    rel = _prop_u32(node.props.get("data-offset"))
                    if size is None:
                        ctx.warn(f"FIT image {node.name!r} has no data")
                        continue
                    if pos_abs is not None:
                        start = offset + pos_abs
                    elif rel is not None:
                        start = offset + total + rel
                    else:
                        ctx.warn(f"FIT image {node.name!r} has no data location")
                        continue
                    if not copy_region(ctx, f, start, size, fname, end):
                        continue
                    info["size"] = size
                    info["external"] = True
                infos.append(info)
            ctx.meta["images"] = infos
            ctx.consumed = total


# ---------------------------------------------------------------- Intel HEX

def _ihex_parse(text: bytes) -> tuple[int, int, bytes] | None:
    if not text.startswith(b":") or len(text) < 11 or len(text) % 2 == 0:
        return None
    try:
        raw = bytes.fromhex(text[1:].decode("ascii"))
    except ValueError:
        return None
    if len(raw) < 5 or raw[0] + 5 != len(raw) or sum(raw) & 0xFF:
        return None
    rtype = raw[3]
    if rtype > 5:
        return None
    return rtype, (raw[1] << 8) | raw[2], raw[4:4 + raw[0]]


class IntelHex(Handler):
    name = "intel-hex"
    magics = [(0, b":")]
    carvable = False
    priority = 50

    def probe(self, f, offset, size):
        head = read_at(f, offset, 65536)
        if _leading_valid_lines(head, _ihex_parse) < 2:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            records: list[tuple[int, bytes]] = []
            base = 0
            starts: dict[str, str] = {}
            for rtype, addr, data in _scan_lines(f, offset, end, ctx, _ihex_parse):
                if rtype == 0:
                    records.append((base + addr, data))
                    if len(records) > 2_000_000:
                        raise LimitExceeded("too many Intel HEX records")
                elif rtype == 1:
                    break
                elif rtype == 2 and len(data) == 2:
                    base = int.from_bytes(data, "big") << 4
                elif rtype == 4 and len(data) == 2:
                    base = int.from_bytes(data, "big") << 16
                elif rtype == 3:
                    starts["cs_ip"] = data.hex()
                elif rtype == 5:
                    starts["eip"] = data.hex()
            if not records:
                raise NotThisFormat("no Intel HEX data records")
            if starts:
                ctx.meta["start"] = starts
            ctx.meta["format"] = "intel-hex"
            _emit_segments(ctx, records)
            ctx.consumed = end - offset


# ------------------------------------------------------------ Motorola S-record

SREC_ADDR_LEN = {0: 2, 1: 2, 2: 3, 3: 4, 5: 2, 6: 3, 7: 4, 8: 3, 9: 2}


def _srec_parse(text: bytes) -> tuple[int, int, bytes] | None:
    if len(text) < 6 or text[:1] != b"S" or not text[1:2].isdigit():
        return None
    t = text[1] - 0x30
    if t not in SREC_ADDR_LEN:
        return None
    try:
        body = bytes.fromhex(text[2:].decode("ascii"))
    except ValueError:
        return None
    alen = SREC_ADDR_LEN[t]
    if len(body) < 2 + alen or body[0] != len(body) - 1:
        return None
    if (~sum(body[:-1])) & 0xFF != body[-1]:
        return None
    return t, int.from_bytes(body[1:1 + alen], "big"), body[1 + alen:-1]


class SRecord(Handler):
    name = "srec"
    magics = [(0, b"S0"), (0, b"S1"), (0, b"S2"), (0, b"S3")]
    carvable = False
    priority = 50

    def probe(self, f, offset, size):
        head = read_at(f, offset, 65536)
        if _leading_valid_lines(head, _srec_parse, want_first=(0, 1, 2, 3)) < 2:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            records: list[tuple[int, bytes]] = []
            for t, addr, data in _scan_lines(f, offset, end, ctx, _srec_parse):
                if t == 0:
                    ctx.meta["header"] = data.decode("latin-1").replace("\x00", "")
                elif t in (1, 2, 3):
                    records.append((addr, data))
                    if len(records) > 2_000_000:
                        raise LimitExceeded("too many S-records")
                elif t in (7, 8, 9):
                    ctx.meta["start_address"] = f"{addr:#x}"
                    break
            if not records:
                raise NotThisFormat("no S-record data records")
            ctx.meta["format"] = "srec"
            _emit_segments(ctx, records)
            ctx.consumed = end - offset


# ----------------------------------------------------------------- TI-TXT

_TITXT_ADDR = re.compile(rb"@([0-9A-Fa-f]{1,8})\s*$")
_TITXT_DATA = re.compile(rb"(?:[0-9A-Fa-f]{2}[ \t]*){1,64}$")


class TiTxt(Handler):
    """TI-TXT (MSP430, C2000, CC13xx flash programming files): "@<hex address>" lines start a section, data
    lines carry space-separated hex bytes, "q" ends the file."""
    name = "ti-txt"
    magics = [(0, b"@")]
    carvable = False
    priority = 50

    def probe(self, f, offset, size):
        lines = read_at(f, offset, 4096).splitlines()
        if len(lines) < 2 or not _TITXT_ADDR.match(lines[0].strip()) or not _TITXT_DATA.match(lines[1].strip()):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            f.seek(offset)
            records: list[tuple[int, bytes]] = []
            addr = None
            pos = offset
            for raw in f:
                pos += len(raw)
                if pos > end + len(raw):
                    break
                line = raw.strip()
                if not line:
                    continue
                if line in (b"q", b"Q"):
                    break
                a = _TITXT_ADDR.match(line)
                if a:
                    addr = int(a.group(1), 16)
                    continue
                if addr is None or not _TITXT_DATA.match(line):
                    ctx.warn("TI-TXT: stopped at a line that is not data")
                    break
                data = bytes.fromhex(line.decode("ascii"))
                records.append((addr, data))
                addr += len(data)
                if len(records) > 2_000_000:
                    raise LimitExceeded("too many TI-TXT lines")
                ctx.check()
            if not records:
                raise NotThisFormat("no TI-TXT data")
            ctx.meta["format"] = "ti-txt"
            _emit_segments(ctx, records)
            ctx.consumed = min(pos, end) - offset


# ---------------------------------------------------------------------- TRX

class Trx(Handler):
    name = "trx"
    magics = [(0, b"HDR0")]
    priority = 50

    @staticmethod
    def _header(f, offset: int, end: int) -> dict[str, Any] | None:
        h = read_at(f, offset, 32)
        if len(h) < 16 or h[:4] != b"HDR0":
            return None
        ln, crc = struct.unpack_from("<II", h, 4)
        flags, version = struct.unpack_from("<HH", h, 12)
        if version not in (1, 2):
            return None
        nofs = 4 if version == 2 else 3
        hsize = 16 + 4 * nofs
        if len(h) < hsize or ln < hsize or offset + ln > end:
            return None
        offs = list(struct.unpack_from(f"<{nofs}I", h, 16))
        nonzero = [o for o in offs if o]
        if any(o < hsize or o >= ln for o in nonzero) or nonzero != sorted(nonzero):
            return None
        return {"length": ln, "crc": crc, "flags": flags, "version": version, "offsets": offs, "hsize": hsize}

    def probe(self, f, offset, size):
        end = file_end(f, offset, None)
        hd = self._header(f, offset, end)
        if hd is None:
            return None
        # a probe stays cheap: the CRC is checked here only for small images (a file of crafted "HDR0" headers
        # each claiming 64 MiB cost 144 ms per probe); larger ones are judged on the header, which must be
        # consistent, and extraction checks the CRC and says when it does not match
        if hd["length"] <= PROBE_CRC_BYTES:
            c = 0
            for piece in region_pieces(f, offset + 12, hd["length"] - 12):
                c = zlib.crc32(piece, c)
            if c != hd["crc"]:
                return None
        return self.match(offset, hd["length"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            hd = self._header(f, offset, end)
            if hd is None:
                raise NotThisFormat("bad TRX header")
            if hd["length"] <= MAX_CRC_BYTES:
                c = 0
                for piece in region_pieces(f, offset + 12, hd["length"] - 12):
                    c = zlib.crc32(piece, c)
                if c != hd["crc"]:
                    ctx.warn("TRX CRC32 mismatch")
            ln = hd["length"]
            starts = [(i, o) for i, o in enumerate(hd["offsets"]) if o]
            for n, (i, start) in enumerate(starts):
                nxt = starts[n + 1][1] if n + 1 < len(starts) else ln
                copy_region(ctx, f, offset + start, nxt - start, f"part{i}.bin", end)
            ctx.meta["trx"] = {"version": hd["version"], "flags": hd["flags"], "length": ln,
                               "offsets": hd["offsets"]}
            ctx.consumed = ln


# ---------------------------------------------------------- Linux x86 bzImage

class BzImage(Handler):
    name = "linux-bzimage"
    magics = [(0x202, b"HdrS")]
    priority = 50

    @staticmethod
    def _layout(f, offset: int, end: int) -> dict[str, Any] | None:
        h = read_at(f, offset, 0x260)
        if len(h) < 0x25C or h[0x1FE:0x200] != b"\x55\xaa" or h[0x202:0x206] != b"HdrS":
            return None
        sects = h[0x1F1] or 4
        pm = offset + (sects + 1) * 512
        poff, plen = struct.unpack_from("<II", h, 0x248)
        if plen == 0 or pm + poff + plen > end:
            return None
        kv = struct.unpack_from("<H", h, 0x20E)[0]
        version = ""
        if kv:
            raw = read_at(f, offset + 0x200 + kv, 256)
            version = _prop_str(raw) if all(32 <= b < 127 or b == 0 for b in raw[:64]) else ""
        return {"payload_start": pm + poff, "payload_length": plen, "end": pm + poff + plen - offset,
                "kernel_version": version, "setup_sects": sects}

    def probe(self, f, offset, size):
        end = file_end(f, offset, None)
        lay = self._layout(f, offset, end)
        if lay is None:
            return None
        return self.match(offset, lay["end"], kernel_version=lay["kernel_version"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            lay = self._layout(f, offset, end)
            if lay is None:
                raise NotThisFormat("bad bzImage header")
            ctx.meta["kernel_version"] = lay["kernel_version"]
            ctx.meta["setup_sects"] = lay["setup_sects"]
            copy_region(ctx, f, lay["payload_start"], lay["payload_length"], "vmlinux.compressed", end)
            ctx.consumed = lay["end"]


HANDLERS = [UImage, FdtFit, IntelHex, SRecord, TiTxt, Trx, BzImage]
