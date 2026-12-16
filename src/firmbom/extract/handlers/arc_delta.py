"""Delta and index files named with what they need: bsdiff, VCDIFF, Zucchini, casync indexes.

A delta cannot be applied without its base. Nothing is decoded into content; one ``other`` entry names the file, the
metadata gives the base requirement taken from the header, and a warning says why it stays closed.

* **bsdiff 4.0** (``BSDIFF40``; Colin Percival's bsdiff, public description in its man page and source): header = magic,
  control-block length, diff-block length, new size (sign-magnitude little-endian 64-bit), then three bzip2 streams.
  The control block is decoded and checked: the add and copy lengths must sum to the new size, and the largest old
  offset read gives the least size the base can have.
* **ENDSLEY/BSDIFF43** (the 16-byte magic plus new size, Android/Chrome OS variant): named with the new size only.
* **VCDIFF** (RFC 3284; xdelta3, open-vcdiff): header, application data, then windows. The window chain is walked and
  must end exactly at the end of the file; the target size is the sum of window sizes and the base requirement is the
  largest source segment end.
* **Zucchini** (Chromium ``components/zucchini/patch_utils.h``): magic ``Zucc``, versions, then the size and CRC-32 of the
  old and new file: the base is identified exactly.
* **casync index** (``.caibx`` blob index, ``.caidx`` directory index; casync ``caformat.h``): feature flags, chunk size
  limits, the chunk table (offset + chunk id) with its tail marker. The chunks live in a separate chunk store
  (``.castr``) that is not part of the file. The chunk count and the size of the described data are recorded.
"""

from __future__ import annotations

import bz2
import struct

from ..base import ExtractContext, Handler, Match, read_at
from ..codecs import CodecError
from ..codecs import bsdiff as bsdiff_codec

MAX_CTRL = 64 << 20
MAX_WINDOWS = 1_000_000


def _sm64(b: bytes) -> int:
    """bsdiff's offtin: 64-bit little-endian sign-magnitude."""
    v = int.from_bytes(b, "little")
    return -(v & 0x7FFFFFFFFFFFFFFF) if v >> 63 else v


def _close(ctx: ExtractContext, name: str, kind: str, reason: str, **meta) -> None:
    ctx.add_other(name, kind)
    for k, v in meta.items():
        ctx.meta[f"{kind}_{k}"] = v
    ctx.warn(reason)


# ------------------------------------------------------------------------------------------------- bsdiff
MAX_PATCH = 256 << 20  # a patch read into memory for decoding


def _bsdiff_open(ctx: ExtractContext, src, offset: int, length: int | None, parse) -> bool:
    """Decode the patch and check that its blocks add up. A patch that reads no byte of a base is the new file
    (the extra block): stored whole and True is returned. Otherwise the extra block (the bytes the base lacks) is
    stored as ``extra.bin`` and False is returned: the new file needs its base."""
    with open(src, "rb") as f:
        raw = read_at(f, offset, min(length if length is not None else MAX_PATCH, MAX_PATCH))
    try:
        p = parse(raw, ctx.budget.file_room()[0])
    except (CodecError, ValueError) as e:
        ctx.warn(f"bsdiff patch does not decode: {e}")
        return False
    ctx.meta.update(bsdiff_triples=len(p.triples), bsdiff_diff_bytes=len(p.diff), bsdiff_extra_bytes=len(p.extra))
    if p.base_free:
        ctx.add_file("new-file", p.extra)
        ctx.warn(f"bsdiff patch reads no byte of a base: the {p.new_size}-byte new file is its extra block")
        return True
    if p.extra:
        ctx.add_file("extra.bin", p.extra)
        ctx.warn(f"bsdiff extra block ({len(p.extra)} of {p.new_size} new bytes, the bytes the base lacks) stored as extra.bin")
    return False


class Bsdiff40(Handler):
    name = "bsdiff40"
    fmt = "bsdiff"
    magics = [(0, b"BSDIFF40")]
    carvable = False
    priority = 55

    def probe(self, f, offset, size):
        h = read_at(f, offset, 32)
        if len(h) < 32:
            return None
        ctrl, diff, new = (_sm64(h[8:16]), _sm64(h[16:24]), _sm64(h[24:32]))
        if not (0 < ctrl <= MAX_CTRL and diff >= 0 and new >= 0) or 32 + ctrl + diff > size - offset:
            return None
        # the control block is a bzip2 stream of (add, copy, seek) triples whose add + copy lengths make the new file
        raw = read_at(f, offset + 32, ctrl)
        try:
            d = bz2.BZ2Decompressor()
            data = d.decompress(raw, MAX_CTRL)
        except (OSError, ValueError):
            return None
        if len(data) % 24 or not data:
            return None
        total, pos, need = 0, 0, 0
        for i in range(0, len(data), 24):
            x, y, z = _sm64(data[i:i + 8]), _sm64(data[i + 8:i + 16]), _sm64(data[i + 16:i + 24])
            if x < 0 or y < 0:
                return None
            need = max(need, pos + x)
            total += x + y
            pos += x + z
            if pos < 0 or total > new:
                return None
        if total != new:
            return None
        return self.match(offset, None, new_size=new, base_min_size=need, ctrl_triples=len(data) // 24)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        i = m.info
        if _bsdiff_open(ctx, src, offset, length, bsdiff_codec.parse40):
            return
        _close(ctx, "bsdiff-patch", "bsdiff",
               f"bsdiff 4.0 patch producing {i['new_size']} bytes from a base of at least {i['base_min_size']} bytes "
               "(base not in the input: not applied)", new_size=i["new_size"], base_min_size=i["base_min_size"])


class Bsdiff43(Handler):
    name = "bsdiff43"
    fmt = "bsdiff"
    magics = [(0, b"ENDSLEY/BSDIFF43")]
    carvable = False
    priority = 55

    def probe(self, f, offset, size):
        h = read_at(f, offset, 24)
        if len(h) < 24:
            return None
        new = _sm64(h[16:24])
        if new < 0 or new > 1 << 48:
            return None
        return self.match(offset, None, new_size=new)

    def extract(self, src, offset, length, ctx, m):
        if _bsdiff_open(ctx, src, offset, length, bsdiff_codec.parse43):
            return
        _close(ctx, "bsdiff-patch", "bsdiff", f"bsdiff ENDSLEY/BSDIFF43 patch producing {m.info['new_size']} bytes; "
               "needs its base file (not in the input: not applied)", new_size=m.info["new_size"])


# ------------------------------------------------------------------------------------------------- VCDIFF
def _varint(buf: bytes, pos: int) -> tuple[int, int]:
    v = 0
    for i in range(10):
        if pos >= len(buf):
            raise ValueError("truncated varint")
        b = buf[pos]
        pos += 1
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            return v, pos
    raise ValueError("varint too long")


def walk_vcdiff(f, offset: int, size: int) -> dict | None:
    """Header and window chain of a VCDIFF file, or None when the chain does not end exactly at the end."""
    end = offset + size
    h = read_at(f, offset, 4096)
    if len(h) < 6 or h[:3] != b"\xd6\xc3\xc4" or h[3] not in (0, 0x53):
        return None
    ind = h[4]
    if ind & ~0x07:
        return None
    pos = 5
    info: dict = {"version": h[3], "secondary": None, "app_header": b""}
    try:
        if ind & 1:
            info["secondary"] = h[pos]
            pos += 1
        if ind & 2:
            n, pos = _varint(h, pos)  # code table data: custom table (length of the encoded table)
            pos += n
            info["custom_code_table"] = True
        if ind & 4:
            n, pos = _varint(h, pos)
            info["app_header"] = h[pos:pos + min(n, 256)]
            pos += n
    except (ValueError, IndexError):
        return None
    pos += offset
    windows, target, need = 0, 0, 0
    while pos < end:
        if windows >= MAX_WINDOWS:
            return None
        w = read_at(f, pos, 64)
        if not w:
            return None
        wi = w[0]
        if wi & ~0x07 or (wi & 3) == 3:  # VCD_SOURCE and VCD_TARGET together are invalid; 0x04 is Adler-32
            return None
        p = 1
        try:
            seg_size = seg_pos = 0
            if wi & 3:
                seg_size, p = _varint(w, p)
                seg_pos, p = _varint(w, p)
            delta_len, p = _varint(w, p)  # counts the bytes after this varint
            tgt_len, _ = _varint(w, p)
        except (ValueError, IndexError):
            return None
        if delta_len <= 0:
            return None
        pos += p + delta_len
        if pos > end:
            return None
        windows += 1
        target += tgt_len
        if wi & 1:
            need = max(need, seg_pos + seg_size)
    if pos != end or not windows:
        return None
    info.update(windows=windows, target_size=target, base_min_size=need)
    return info

class Vcdiff(Handler):
    name = "vcdiff"
    fmt = "vcdiff"
    magics = [(0, b"\xd6\xc3\xc4\x00"), (0, b"\xd6\xc3\xc4\x53")]
    carvable = False
    priority = 55

    def probe(self, f, offset, size):
        info = walk_vcdiff(f, offset, size - offset)
        if info is None:
            return None
        info["app_header"] = bytes(info["app_header"]).decode("latin-1")
        info["app_header"] = "".join(c if 32 <= ord(c) < 127 else "?" for c in info["app_header"])
        return self.match(offset, None, **info)

    def extract(self, src, offset, length, ctx, m):
        i = m.info
        sec = {None: "", 1: ", DJW secondary compression", 2: ", LZMA secondary compression", 16: ", FGK secondary compression"}.get(i.get("secondary"), ", secondary compression")
        base = (f"a base file of at least {i['base_min_size']} bytes" if i["base_min_size"]
                else "no base (the target is built from the delta alone)")
        _close(ctx, "vcdiff-delta", "vcdiff", f"VCDIFF delta (RFC 3284) with {i['windows']} window(s) producing "
               f"{i['target_size']} bytes; needs {base}{sec} (not applied)", windows=i["windows"],
               target_size=i["target_size"], base_min_size=i["base_min_size"], app_header=i["app_header"])


# ------------------------------------------------------------------------------------------------- Zucchini
class Zucchini(Handler):
    name = "zucchini"
    fmt = "zucchini"
    magics = [(0, b"Zucc")]
    carvable = False
    priority = 55

    def probe(self, f, offset, size):
        h = read_at(f, offset, 24)
        if len(h) < 24:
            return None
        major, minor, old_size, old_crc, new_size, new_crc = struct.unpack_from("<HHIIII", h, 4)
        if major == 0 or major > 16 or size - offset < 24 + 8:
            return None
        return self.match(offset, None, major=major, minor=minor, old_size=old_size, old_crc=f"{old_crc:08x}",
                          new_size=new_size, new_crc=f"{new_crc:08x}")

    def extract(self, src, offset, length, ctx, m):
        i = m.info
        _close(ctx, "zucchini-patch", "zucchini",
               f"Zucchini patch v{i['major']}.{i['minor']}: base of {i['old_size']} bytes (CRC-32 {i['old_crc']}) "
               f"becomes {i['new_size']} bytes (CRC-32 {i['new_crc']}); base not in the input: not applied",
               old_size=i["old_size"], old_crc32=i["old_crc"], new_size=i["new_size"], new_crc32=i["new_crc"])


# ------------------------------------------------------------------------------------------------- casync index
CA_INDEX = 0x96824D9C7B129FF9
CA_TABLE = 0xE75B9E112F17417D
CA_TABLE_TAIL = 0x4B4F050E5549ECD1


class CasyncIndex(Handler):
    name = "casync_index"
    fmt = "casync-index"
    magics = [(8, struct.pack("<Q", CA_INDEX))]
    carvable = False
    priority = 55

    def probe(self, f, offset, size):
        h = read_at(f, offset, 48)
        if len(h) < 48:
            return None
        hsize, typ, flags, cmin, cavg, cmax = struct.unpack_from("<6Q", h)
        if hsize != 48 or typ != CA_INDEX or not 0 < cmin <= cavg <= cmax:
            return None
        total = size - offset
        # TABLE header (16 bytes, size UINT64_MAX), items of 40 bytes (offset + 32-byte chunk id), then a 40-byte tail
        th = read_at(f, offset + 48, 16)
        if len(th) < 16 or struct.unpack("<QQ", th) != (0xFFFFFFFFFFFFFFFF, CA_TABLE):
            return None
        body = total - 48 - 16
        if body < 40 or (body - 40) % 40:
            return None
        tail = read_at(f, offset + total - 40, 40)
        z1, z2, index_off, tsize, marker = struct.unpack("<5Q", tail)
        if marker != CA_TABLE_TAIL or z1 or z2 or tsize != total - 48 or index_off != 48:
            return None
        n = (body - 40) // 40
        described = struct.unpack("<Q", read_at(f, offset + total - 80, 8))[0] if n else 0  # item offsets are chunk ends
        return self.match(offset, total, chunks=n, chunk_min=cmin, chunk_avg=cavg, chunk_max=cmax, feature_flags=flags,
                          described_size=described)

    def extract(self, src, offset, length, ctx, m):
        i = m.info
        _close(ctx, "casync-index", "casync-index",
               f"casync index describing {i['described_size']} bytes in {i['chunks']} chunk(s), chunk size {i['chunk_min']}-{i['chunk_max']} "
               f"(avg {i['chunk_avg']}); the chunk store (.castr) is not part of the input: contents not read",
               chunks=i["chunks"], chunk_avg=i["chunk_avg"], described_size=i["described_size"])
        ctx.consumed = length


HANDLERS = [Bsdiff40, Bsdiff43, Vcdiff, Zucchini, CasyncIndex]
