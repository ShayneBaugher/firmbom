"""Partition tables and Android partition containers.

Handlers:
  mbr             MBR partition table; extended/logical partitions followed with loop protection
  gpt             GUID partition table, 512 and 4096 byte sectors, header CRC checked
  android-sparse  Android sparse image, expanded to one raw image while streaming
  android-boot    boot / recovery image, header v0-v4 (kernel, ramdisk, second, dtb, recovery_dtbo)
  vendor-boot     vendor_boot image, header v3-v4 (vendor ramdisk, ramdisk table, dtb, bootconfig)
  android-super   dynamic partitions (LP metadata, slot 0): one "<name>.img" per logical partition
  android-ota    payload.bin, format version 2, full (non-delta) operations

Pure Python (struct, zlib, lzma, bz2, hashlib, uuid). Every offset and count read from a
header is bounds-checked before use; bad data raises only NotThisFormat or LimitExceeded.
"""

from __future__ import annotations

import bz2
import hashlib
import io
import lzma
import struct
import uuid
import zlib
from pathlib import Path
from typing import Any, BinaryIO, Iterator

from ..base import CHUNK, ExtractContext, Handler, LimitExceeded, NotThisFormat, read_at

SECTOR = 512
MAX_MBR_PARTS = 64
MAX_EBR = 128
MAX_GPT_ENTRIES = 1024
EXT_TYPES = (0x05, 0x0F, 0x85)
GPT_SIG = b"EFI PART"
SPARSE_MAGIC = 0xED26FF3A
SPARSE_RAW, SPARSE_FILL, SPARSE_DONT_CARE, SPARSE_CRC = 0xCAC1, 0xCAC2, 0xCAC3, 0xCAC4
SPARSE_MAX_CHUNKS = 1 << 22
ANDROID_MAGIC = b"ANDROID!"
VENDOR_MAGIC = b"VNDRBOOT"
LP_GEOMETRY_MAGIC = 0x616C4467
LP_METADATA_MAGIC = 0x414C5030
LP_RESERVED = 4096  # LP_PARTITION_RESERVED_BYTES
LP_GEOMETRY_SIZE = 4096  # LP_METADATA_GEOMETRY_SIZE
LP_MAJOR_VERSION = 10
OTA_MAGIC = b"CrAU"
OP_REPLACE, OP_REPLACE_BZ, OP_ZERO, OP_DISCARD, OP_REPLACE_XZ = 0, 1, 6, 7, 8
OP_FULL = (OP_REPLACE, OP_REPLACE_BZ, OP_ZERO, OP_DISCARD, OP_REPLACE_XZ)
PAGE_SIZES = (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536)


# ----------------------------------------------------------------- shared helpers

def file_end(f: BinaryIO, offset: int, length: int | None) -> int:
    """Absolute end of the region starting at ``offset`` (``length`` bytes if given), clipped to the file."""
    f.seek(0, 2)
    end = f.tell()
    if length is not None:
        end = min(end, offset + length)
    return end


def budget(ctx: ExtractContext) -> int:
    """Bytes this container may still write."""
    return max(0, min(ctx.limits.max_file_bytes, ctx.budget_bytes - ctx.bytes_written))


def safe_name(text: str, default: str) -> str:
    kept = "".join(c if (c.isascii() and (c.isalnum() or c in "-_.+@")) else "_" for c in text)
    kept = kept.strip("._")[:120]
    return kept or default


def copy_region(ctx: ExtractContext, f: BinaryIO, start: int, n: int, name: str, end: int,
                meta: dict[str, Any] | None = None) -> bool:
    """Emit ``n`` bytes at ``start`` as a file, if they lie inside ``end`` and within budget."""
    if n <= 0:
        return False
    if start < 0 or start >= end:
        ctx.warn(f"{name}: region {start:#x}+{n:#x} lies outside the image; not extracted")
        return False
    if start + n > end:
        # Truncated images (OpenWrt, partial dumps) are normal: keep what is there.
        ctx.warn(f"{name}: region {start:#x}+{n:#x} runs past the end of the image; truncated")
        n = end - start
        meta = {**(meta or {}), "truncated": True}
    if n > budget(ctx):
        ctx.warn(f"{name}: {n} bytes exceed the output budget; not extracted")
        return False
    f.seek(start)
    ctx.add_file(name, f, length=n, meta=meta)
    return True


def region_pieces(f: BinaryIO, start: int, n: int) -> Iterator[bytes]:
    f.seek(start)
    left = n
    while left > 0:
        b = f.read(min(CHUNK, left))
        if not b:
            return
        left -= len(b)
        yield b


class GenReader(io.RawIOBase):
    """Readable stream over a generator of bytes, for ``ctx.add_file``."""

    def __init__(self, gen: Iterator[bytes]):
        self._gen = gen
        self._buf = b""

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:  # type: ignore[override]
        while not self._buf:
            try:
                self._buf = next(self._gen)
            except StopIteration:
                return 0
        n = min(len(b), len(self._buf))
        b[:n] = self._buf[:n]
        self._buf = self._buf[n:]
        return n


class _Skip(Exception):
    """One OTA partition cannot be rebuilt; the rest of the payload is still extracted."""


# ------------------------------------------------------------------------- MBR

def _mbr_entries(sec: bytes) -> list[tuple[int, int, int, int]]:
    """(status, type, start_lba, sectors) for the four primary entries."""
    out = []
    for i in range(4):
        base = 446 + 16 * i
        lba, cnt = struct.unpack_from("<II", sec, base + 8)
        out.append((sec[base], sec[base + 4], lba, cnt))
    return out


def _fat_like(sec: bytes) -> bool:
    """A FAT or NTFS volume boot sector: it also carries 0x55AA but is not a partition table."""
    if len(sec) < 64 or sec[0] not in (0xEB, 0xE9):
        return False
    if sec[3:11] == b"NTFS    ":
        return True
    bps = struct.unpack_from("<H", sec, 11)[0]
    return bps in (512, 1024, 2048, 4096)


def _walk_ebr(f: BinaryIO, offset: int, end: int, base_lba: int, ctx: ExtractContext,
              found: list[dict[str, Any]]) -> None:
    """Follow an extended partition's chain of EBRs. Loops and runaway chains stop the walk."""
    ebr = base_lba
    seen: set[int] = set()
    while True:
        ctx.check()
        if ebr in seen:
            ctx.warn(f"extended partition chain loops back to LBA {ebr}")
            return
        if len(seen) >= MAX_EBR:
            ctx.warn("too many EBRs in extended partition; walk stopped")
            return
        seen.add(ebr)
        pos = offset + ebr * SECTOR
        if pos + SECTOR > end:
            ctx.warn(f"EBR at LBA {ebr} lies beyond the image")
            return
        sec = read_at(f, pos, SECTOR)
        if len(sec) < SECTOR or sec[510:512] != b"\x55\xaa":
            ctx.warn(f"bad EBR signature at LBA {ebr}")
            return
        ents = _mbr_entries(sec)
        status, ptype, lba, cnt = ents[0]
        if ptype and lba and cnt and status in (0x00, 0x80) and ptype not in EXT_TYPES:
            start = ebr + lba
            if offset + (start + cnt) * SECTOR <= end and len(found) < MAX_MBR_PARTS:
                found.append({"lba": start, "sectors": cnt, "type": ptype, "status": status, "logical": True})
            elif offset + start * SECTOR < end and len(found) < MAX_MBR_PARTS:
                clipped = (end - offset) // SECTOR - start
                ctx.warn(f"logical partition at LBA {start} extends past the image; truncated")
                found.append({"lba": start, "sectors": clipped, "type": ptype, "status": status, "logical": True, "truncated": True})
            else:
                ctx.warn(f"logical partition at LBA {start} starts past the end of the image")
        status2, ptype2, lba2, _cnt2 = ents[1]
        if ptype2 in EXT_TYPES and lba2:
            ebr = base_lba + lba2
            continue
        return


class Mbr(Handler):
    name = "mbr"
    magics = [(510, b"\x55\xaa")]
    carvable = False
    priority = 40

    def probe(self, f, offset, size):
        sec = read_at(f, offset, SECTOR)
        if len(sec) < SECTOR or sec[510:512] != b"\x55\xaa" or _fat_like(sec):
            return None
        end = file_end(f, offset, None)
        for status, ptype, lba, cnt in _mbr_entries(sec):
            if status in (0x00, 0x80) and ptype and lba and cnt and offset + lba * SECTOR < end:
                return self.match(offset, None)
        return None

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            sec = read_at(f, offset, SECTOR)
            if len(sec) < SECTOR or sec[510:512] != b"\x55\xaa":
                raise NotThisFormat("no MBR signature")
            if _fat_like(sec):
                raise NotThisFormat("FAT/NTFS boot sector, not a partition table")
            found: list[dict[str, Any]] = []
            ext_bases: list[int] = []
            for status, ptype, lba, cnt in _mbr_entries(sec):
                if ptype == 0 or status not in (0x00, 0x80) or lba == 0 or cnt == 0:
                    continue
                if ptype in EXT_TYPES:
                    ext_bases.append(lba)
                elif offset + (lba + cnt) * SECTOR <= end:
                    found.append({"lba": lba, "sectors": cnt, "type": ptype, "status": status, "logical": False})
                elif offset + lba * SECTOR < end:
                    clipped = (end - offset) // SECTOR - lba
                    ctx.warn(f"primary partition at LBA {lba} extends past the image; truncated to {clipped} sectors")
                    found.append({"lba": lba, "sectors": clipped, "type": ptype, "status": status, "logical": False, "truncated": True})
                else:
                    ctx.warn(f"primary partition at LBA {lba} starts past the end of the image")
            for base in ext_bases:
                _walk_ebr(f, offset, end, base, ctx, found)
            if not found:
                raise NotThisFormat("no valid partition entries")
            parts_meta = []
            for idx, p in enumerate(found, 1):
                ctx.check()
                name = f"p{idx}-{p['type']:02x}.img"
                parts_meta.append({
                    "index": idx, "name": name, "type": f"0x{p['type']:02x}", "start_lba": p["lba"],
                    "sectors": p["sectors"], "logical": p["logical"], "bootable": p["status"] == 0x80,
                })
                copy_region(ctx, f, offset + p["lba"] * SECTOR, p["sectors"] * SECTOR, name, end)
            ctx.meta["table"] = "mbr"
            ctx.meta["partitions"] = parts_meta


# ------------------------------------------------------------------------- GPT

def _gpt_header(f: BinaryIO, offset: int, sector: int, end: int) -> dict[str, Any] | None:
    """Primary GPT header at LBA1 (``sector`` bytes in), CRC32 checked. None if absent or invalid."""
    pos = offset + sector
    if pos + 92 > end:
        return None
    raw = read_at(f, pos, 92)
    if len(raw) < 92 or raw[:8] != GPT_SIG:
        return None
    hsize = struct.unpack_from("<I", raw, 12)[0]
    if not 92 <= hsize <= 512 or pos + hsize > end:
        return None
    raw = read_at(f, pos, hsize)
    if len(raw) < hsize:
        return None
    stored_crc = struct.unpack_from("<I", raw, 16)[0]
    if zlib.crc32(raw[:16] + b"\x00\x00\x00\x00" + raw[20:]) != stored_crc:
        return None
    _cur, backup, first_usable, last_usable = struct.unpack_from("<4Q", raw, 24)
    entries_lba, n_entries, entry_size, array_crc = struct.unpack_from("<QIII", raw, 72)
    if not 128 <= entry_size <= 4096 or entry_size % 8 or not 1 <= n_entries <= MAX_GPT_ENTRIES:
        return None
    return {
        "sector": sector, "entries_lba": entries_lba, "n_entries": n_entries, "entry_size": entry_size,
        "array_crc": array_crc, "backup_lba": backup, "first_usable": first_usable, "last_usable": last_usable,
    }


class Gpt(Handler):
    name = "gpt"
    magics = [(512, GPT_SIG), (4096, GPT_SIG)]
    carvable = False
    priority = 70  # beats the protective MBR at offset 0

    def probe(self, f, offset, size):
        end = file_end(f, offset, None)
        for sector in (512, 4096):
            if _gpt_header(f, offset, sector, end) is not None:
                return self.match(offset, None, sector=sector)
        return None

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            sector = int(m.info.get("sector", 512))
            hdr = _gpt_header(f, offset, sector, end)
            if hdr is None:
                raise NotThisFormat("no valid GPT header")
            ent_start = offset + hdr["entries_lba"] * sector
            want = hdr["n_entries"] * hdr["entry_size"]
            if ent_start >= end:
                raise NotThisFormat("GPT entry array lies beyond the image")
            want = min(want, end - ent_start)
            tbl = read_at(f, ent_start, want)
            if len(tbl) == hdr["n_entries"] * hdr["entry_size"] and zlib.crc32(tbl) != hdr["array_crc"]:
                ctx.warn("GPT partition entry array CRC mismatch")
            es = hdr["entry_size"]
            parts_meta = []
            for i in range(len(tbl) // es):
                ctx.check()
                e = tbl[i * es:(i + 1) * es]
                if e[:16] == b"\x00" * 16:
                    continue
                first, last, attrs = struct.unpack_from("<QQQ", e, 32)
                name = e[56:128].decode("utf-16-le", "replace").split("\x00", 1)[0]
                if last < first:
                    ctx.warn(f"GPT entry {i + 1} has last LBA before first LBA")
                    continue
                start = offset + first * sector
                n = (last - first + 1) * sector
                fn = f"{safe_name(name, f'p{i + 1}')}.img"
                info = {
                    "index": i + 1, "name": name, "file": fn,
                    "type_guid": str(uuid.UUID(bytes_le=e[:16])),
                    "unique_guid": str(uuid.UUID(bytes_le=e[16:32])),
                    "first_lba": first, "last_lba": last, "attributes": attrs,
                }
                if copy_region(ctx, f, start, n, fn, end):
                    parts_meta.append(info)
            ctx.meta["table"] = "gpt"
            ctx.meta["sector_size"] = sector
            ctx.meta["backup_lba"] = hdr["backup_lba"]
            ctx.meta["partitions"] = parts_meta


# --------------------------------------------------------------- Android sparse

def _sparse_header(f: BinaryIO, offset: int) -> dict[str, int] | None:
    hdr = read_at(f, offset, 28)
    if len(hdr) < 28 or struct.unpack_from("<I", hdr, 0)[0] != SPARSE_MAGIC:
        return None
    major, _minor, fhs, chs, blk, total_blks, total_chunks, _csum = struct.unpack_from("<HHHHIIII", hdr, 4)
    if major != 1 or fhs < 28 or chs < 12 or blk == 0 or blk % 4 or blk > (1 << 24):
        return None
    if total_blks == 0 or total_chunks == 0 or total_chunks > SPARSE_MAX_CHUNKS:
        return None
    return {"fhs": fhs, "chs": chs, "blk": blk, "blocks": total_blks, "chunks": total_chunks}


SPARSE_FILL_RATIO = 64  # filled bytes (FILL, DONT_CARE, the unclaimed tail): at most this many times the RAW data ...
SPARSE_FILL_SLACK = 256 << 20  # ... or this much, whichever is larger


def _cap_sparse_fill(plan: list[tuple[str, int, int, bytes]], out_size: int, ctx) -> int:
    """Bound what a sparse image may write that is not in the file. A 60-byte image can claim terabytes of
    DONT_CARE blocks; a real one stores its data and leaves the empty part of the partition out. The empty
    tail after the last RAW chunk is dropped first (it holds nothing); filler between chunks is kept while it
    stays within SPARSE_FILL_SLACK or SPARSE_FILL_RATIO times the RAW data, and expansion stops (with a
    warning, so the scan is partial) where it would not. Returns the bytes to write; trims ``plan`` in place."""
    raw = sum(n for kind, _p, n, _f in plan if kind == "raw")
    allowed = max(SPARSE_FILL_SLACK, SPARSE_FILL_RATIO * raw)
    total = sum(n for _k, _p, n, _f in plan)
    if out_size - raw <= allowed:
        return out_size
    last = max((i for i, e in enumerate(plan) if e[0] == "raw"), default=-1)
    tail = total - sum(n for _k, _p, n, _f in plan[:last + 1])
    del plan[last + 1:]  # FILL / DONT_CARE after the last data, and the unclaimed blocks after the chunks
    # no data is lost, so this is a note on the image, not a warning that makes the scan partial
    ctx.meta["sparse_tail_not_written"] = out_size - total + tail
    filled, written = 0, 0
    for i, (kind, _p, n, _f) in enumerate(plan):
        if kind != "raw":
            if filled + n > allowed:
                del plan[i:]
                ctx.warn(f"sparse image: filler beyond {allowed} bytes at output offset {written}; expansion "
                         f"stopped, later data not extracted")
                break
            filled += n
        written += n
    return sum(n for _k, _p, n, _f in plan)


class SparseImage(Handler):
    uses_source_name = True
    name = "android-sparse"
    magics = [(0, struct.pack("<I", SPARSE_MAGIC))]
    priority = 60

    def probe(self, f, offset, size):
        h = _sparse_header(f, offset)
        if h is None:
            return None
        ch = read_at(f, offset + h["fhs"], 12)
        if len(ch) < 12 or struct.unpack_from("<H", ch, 0)[0] not in (SPARSE_RAW, SPARSE_FILL, SPARSE_DONT_CARE, SPARSE_CRC):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            h = _sparse_header(f, offset)
            if h is None:
                raise NotThisFormat("bad sparse header")
            blk, chs = h["blk"], h["chs"]
            out_size = h["blocks"] * blk
            plan: list[tuple[str, int, int, bytes]] = []  # (kind, data position, bytes, fill word)
            pos = offset + h["fhs"]
            blocks = 0
            for _ in range(h["chunks"]):
                ctx.check()
                if pos + 12 > end:
                    ctx.warn("sparse image truncated")
                    break
                ctype, _res, csz, tsz = struct.unpack_from("<HHII", read_at(f, pos, 12), 0)
                if tsz < chs or pos + tsz > end or (csz == 0 and ctype != SPARSE_CRC) or blocks + csz > h["blocks"]:
                    ctx.warn(f"bad sparse chunk at {pos - offset:#x}; expansion stopped")
                    break
                data = pos + chs
                nbytes = csz * blk
                if ctype == SPARSE_RAW:
                    if tsz - chs != nbytes:
                        ctx.warn(f"sparse RAW chunk at {pos - offset:#x} has inconsistent size")
                        break
                    plan.append(("raw", data, nbytes, b""))
                elif ctype == SPARSE_FILL:
                    if tsz != chs + 4:
                        ctx.warn(f"sparse FILL chunk at {pos - offset:#x} has inconsistent size")
                        break
                    plan.append(("fill", 0, nbytes, read_at(f, data, 4)))
                elif ctype == SPARSE_DONT_CARE:
                    if tsz != chs:
                        ctx.warn(f"sparse DONT_CARE chunk at {pos - offset:#x} has inconsistent size")
                        break
                    plan.append(("zero", 0, nbytes, b""))
                elif ctype == SPARSE_CRC:
                    if tsz != chs + 4:
                        ctx.warn("sparse CRC chunk has inconsistent size")
                        break
                else:
                    ctx.warn(f"unknown sparse chunk type {ctype:#x}; expansion stopped")
                    break
                blocks += csz
                pos += tsz
            if not plan:
                raise NotThisFormat("no usable sparse chunks")
            ctx.consumed = pos - offset
            out_size = _cap_sparse_fill(plan, out_size, ctx)
            if not plan:
                raise NotThisFormat("no sparse data within the expansion bound")
            if out_size > budget(ctx):
                raise LimitExceeded(f"sparse image expands to {out_size} bytes, beyond the output budget")
            name = (m.info.get("src_name") or "").rsplit(".", 1)[0]
            stem = safe_name(name, "sparse")

            def gen() -> Iterator[bytes]:
                produced = 0
                for kind, dpos, nbytes, fill in plan:
                    if kind == "raw":
                        for piece in region_pieces(f, dpos, nbytes):
                            produced += len(piece)
                            yield piece
                    elif kind == "fill":
                        unit = fill * (CHUNK // 4)
                        left = nbytes
                        while left > 0:
                            k = min(len(unit), left)
                            yield unit[:k]
                            left -= k
                            produced += k
                    else:
                        zero = bytes(CHUNK)
                        left = nbytes
                        while left > 0:
                            k = min(len(zero), left)
                            yield zero[:k]
                            left -= k
                            produced += k
                left = out_size - produced
                while left > 0:
                    k = min(CHUNK, left)
                    yield bytes(k)
                    left -= k

            ctx.meta["sparse"] = {"block_size": blk, "blocks": h["blocks"], "chunks_used": len(plan)}
            ctx.add_file(f"{stem}.raw", GenReader(gen()))


# ------------------------------------------------------------- Android boot images

def _align(x: int, a: int) -> int:
    return (x + a - 1) // a * a


def _cstr(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("utf-8", "replace")


def _os_version(v: int) -> str:
    if v == 0:
        return ""
    return f"{(v >> 25) & 0x7F}.{(v >> 18) & 0x7F}.{(v >> 11) & 0x7F}"


def _patch_level(v: int) -> str:
    month = v & 0xF
    year = ((v >> 4) & 0x7F) + 2000
    if v == 0 or not 1 <= month <= 12:
        return ""
    return f"{year:04d}-{month:02d}"


def _parse_android_boot(hdr: bytes) -> dict[str, Any] | None:
    """Parse an 'ANDROID!' header (v0-v4). Returns None if the layout is not sane."""
    if len(hdr) < 48 or hdr[:8] != ANDROID_MAGIC:
        return None
    hv = struct.unpack_from("<I", hdr, 40)[0]
    if hv >= 3:
        if len(hdr) < 1580:
            return None
        ks, rs, osv = struct.unpack_from("<III", hdr, 8)
        page, ss, name, cmd = 4096, 0, "", hdr[44:1580]
        rec_size = rec_off = dtb_size = 0
    else:
        if len(hdr) < 576:
            return None
        ks, _ka, rs, _ra, ss, _sa, _tags, page, _h, osv = struct.unpack_from("<10I", hdr, 8)
        if page not in PAGE_SIZES:
            return None
        name, cmd = _cstr(hdr[48:64]), hdr[64:576]
        rec_size = rec_off = dtb_size = 0
        if hv >= 1 and len(hdr) >= 1644:
            rec_size = struct.unpack_from("<I", hdr, 1632)[0]
            rec_off = struct.unpack_from("<Q", hdr, 1636)[0]
        if hv >= 2 and len(hdr) >= 1660:
            dtb_size = struct.unpack_from("<I", hdr, 1648)[0]
    k_off = page
    r_off = k_off + _align(ks, page)
    s_off = r_off + _align(rs, page)
    parts: list[tuple[str, int, int]] = [("kernel", k_off, ks), ("ramdisk", r_off, rs), ("second", s_off, ss)]
    if hv >= 1:
        parts.append(("recovery_dtbo", rec_off, rec_size))
    if hv >= 2:
        parts.append(("dtb", s_off + _align(ss, page), dtb_size))
    return {
        "header_version": hv, "page_size": page, "kernel_size": ks, "parts": parts,
        "name": name, "cmdline": cmd.split(b"\x00", 1)[0].decode("utf-8", "replace"),
        "os_version": _os_version(osv), "os_patch_level": _patch_level(osv),
    }


class AndroidBoot(Handler):
    name = "android-boot"
    magics = [(0, ANDROID_MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        end = file_end(f, offset, None)
        info = _parse_android_boot(read_at(f, offset, 1660))
        if info is None or info["kernel_size"] == 0 or offset + info["page_size"] + info["kernel_size"] > end:
            return None
        return self.match(offset, None, header_version=info["header_version"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            info = _parse_android_boot(read_at(f, offset, 1660))
            if info is None or info["kernel_size"] == 0 or offset + info["page_size"] + info["kernel_size"] > end:
                raise NotThisFormat("not a complete Android boot image")
            for key in ("header_version", "page_size", "name", "cmdline", "os_version", "os_patch_level"):
                ctx.meta[key] = info[key]
            for part, start, size in info["parts"]:
                if size <= 0:
                    continue
                copy_region(ctx, f, offset + start, size, part, end)


def _parse_vendor_boot(hdr: bytes) -> dict[str, Any] | None:
    if len(hdr) < 2112 or hdr[:8] != VENDOR_MAGIC:
        return None
    hv, page, _ka, _ra, vrs = struct.unpack_from("<5I", hdr, 8)
    if hv not in (3, 4) or page not in PAGE_SIZES:
        return None
    hsize, dtb_size = struct.unpack_from("<II", hdr, 2096)
    if hsize < 2112:
        return None
    tbl_size = tbl_n = tbl_esz = bc_size = 0
    if hv >= 4:
        if len(hdr) < 2128:
            return None
        tbl_size, tbl_n, tbl_esz, bc_size = struct.unpack_from("<4I", hdr, 2112)
    vr_off = _align(hsize, page)
    dtb_off = vr_off + _align(vrs, page)
    tbl_off = dtb_off + _align(dtb_size, page)
    bc_off = tbl_off + _align(tbl_size, page)
    parts: list[tuple[str, int, int]] = [("ramdisk", vr_off, vrs), ("dtb", dtb_off, dtb_size)]
    if hv >= 4:
        parts.append(("bootconfig", bc_off, bc_size))
    return {
        "header_version": hv, "page_size": page, "parts": parts, "vendor_ramdisk_offset": vr_off,
        "table": (tbl_off, tbl_size, tbl_n, tbl_esz),
        "name": _cstr(hdr[2080:2096]), "cmdline": _cstr(hdr[28:2076]),
    }


class VendorBoot(Handler):
    name = "vendor-boot"
    magics = [(0, VENDOR_MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        end = file_end(f, offset, None)
        info = _parse_vendor_boot(read_at(f, offset, 2128))
        if info is None or offset + info["vendor_ramdisk_offset"] > end:
            return None
        return self.match(offset, None, header_version=info["header_version"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            info = _parse_vendor_boot(read_at(f, offset, 2128))
            if info is None or offset + info["vendor_ramdisk_offset"] > end:
                raise NotThisFormat("not a vendor_boot image")
            for key in ("header_version", "page_size", "name", "cmdline"):
                ctx.meta[key] = info[key]
            for part, start, size in info["parts"]:
                if size > 0:
                    copy_region(ctx, f, offset + start, size, part, end)
            tbl_off, tbl_size, tbl_n, tbl_esz = info["table"]
            if tbl_n and tbl_esz >= 44 and tbl_n * tbl_esz <= tbl_size and tbl_n <= 64:
                tbl = read_at(f, offset + tbl_off, tbl_n * tbl_esz)
                if len(tbl) < tbl_n * tbl_esz:
                    ctx.warn(f"vendor ramdisk table cut short: {len(tbl) // tbl_esz} of {tbl_n} entries present")
                    tbl_n = len(tbl) // tbl_esz
                entries = []
                for i in range(tbl_n):
                    ctx.check()
                    e = tbl[i * tbl_esz:(i + 1) * tbl_esz]
                    rsize, roff = struct.unpack_from("<II", e, 0)
                    ename = _cstr(e[12:44])
                    entries.append({"index": i, "name": ename, "size": rsize, "offset": roff})
                    if rsize:
                        copy_region(ctx, f, offset + info["vendor_ramdisk_offset"] + roff, rsize,
                                    f"ramdisk{i:02d}", end, meta={"entry_name": ename})
                ctx.meta["ramdisk_table"] = entries


# ----------------------------------------------------------- Android super (LP)

def _lp_geometry(f: BinaryIO, offset: int) -> dict[str, int] | None:
    """The primary geometry, or its backup copy when the primary fails its checksum."""
    for at in (offset + LP_RESERVED, offset + LP_RESERVED + LP_GEOMETRY_SIZE):
        geo = _lp_geometry_at(f, at)
        if geo is not None:
            return geo
    return None


def _lp_geometry_at(f: BinaryIO, at: int) -> dict[str, int] | None:
    raw = read_at(f, at, 52)
    if len(raw) < 52 or struct.unpack_from("<I", raw, 0)[0] != LP_GEOMETRY_MAGIC:
        return None
    gsize = struct.unpack_from("<I", raw, 4)[0]
    if not 52 <= gsize <= 4096:
        return None
    full = read_at(f, at, gsize)
    if len(full) < gsize:
        return None
    if hashlib.sha256(full[:8] + b"\x00" * 32 + full[40:gsize]).digest() != full[8:40]:
        return None
    mmax, nslots, lbs = struct.unpack_from("<III", full, 40)
    if not 128 <= mmax <= (1 << 24) or not 1 <= nslots <= 8 or lbs == 0 or lbs % 512:
        return None
    return {"metadata_max_size": mmax, "slots": nslots, "logical_block_size": lbs}


def _lp_table(tables: bytes, desc: tuple[int, int, int], struct_size: int, cap: int) -> list[bytes]:
    off, n, esz = desc
    if n > cap or esz < struct_size or off + n * esz > len(tables):
        raise NotThisFormat("LP table descriptor out of range")
    return [tables[off + i * esz: off + i * esz + struct_size] for i in range(n)]


def _lp_metadata(f: BinaryIO, offset: int, geo: dict[str, int]) -> dict[str, Any] | None:
    """Slot 0 metadata: the primary copy, or the backup copy when the primary is damaged. Returns the parsed
    tables, or None when neither copy is valid.

    Layout (AOSP liblp): 4096 reserved bytes, the geometry, its backup copy (4096 bytes each), then
    ``slots`` primary metadata slots of ``metadata_max_size`` bytes each, then as many backup slots."""
    primary = offset + LP_RESERVED + 2 * LP_GEOMETRY_SIZE
    for copy, base in (("primary", primary), ("backup", primary + geo["metadata_max_size"] * geo["slots"])):
        md = _lp_metadata_at(f, base, geo)
        if md is not None:
            md["copy"] = copy
            return md
    return None


def _lp_metadata_at(f: BinaryIO, base: int, geo: dict[str, int]) -> dict[str, Any] | None:
    hdr = read_at(f, base, 128)
    if len(hdr) < 128 or struct.unpack_from("<I", hdr, 0)[0] != LP_METADATA_MAGIC:
        return None
    major, minor, hsize = struct.unpack_from("<HHI", hdr, 4)
    if major != LP_MAJOR_VERSION or minor > 2 or not 128 <= hsize <= geo["metadata_max_size"]:
        return None
    full = read_at(f, base, hsize)
    if len(full) < hsize:
        return None
    if hashlib.sha256(full[:12] + b"\x00" * 32 + full[44:]).digest() != full[12:44]:
        return None
    tables_size = struct.unpack_from("<I", full, 44)[0]
    if hsize + tables_size > geo["metadata_max_size"]:
        return None
    tables = read_at(f, base + hsize, tables_size)
    if len(tables) < tables_size or hashlib.sha256(tables).digest() != full[48:80]:
        return None
    try:
        descs = [struct.unpack_from("<III", full, o) for o in (80, 92, 104, 116)]
        parts = [struct.unpack("<36sIIII", e) for e in _lp_table(tables, descs[0], 52, 4096)]
        extents = [struct.unpack("<QIQI", e) for e in _lp_table(tables, descs[1], 24, 1 << 20)]
        groups = [struct.unpack("<36sIQ", e) for e in _lp_table(tables, descs[2], 48, 4096)]
        devices = [struct.unpack("<QIIQ36sI", e) for e in _lp_table(tables, descs[3], 64, 256)]
    except (NotThisFormat, struct.error):
        return None
    return {
        "partitions": [
            {"name": n.split(b"\x00", 1)[0].decode("utf-8", "replace"), "attributes": a,
             "first": fe, "num": ne, "group": g}
            for n, a, fe, ne, g in parts
        ],
        "extents": extents,
        "groups": [{"name": n.split(b"\x00", 1)[0].decode("utf-8", "replace"), "flags": fl, "max_size": mx}
                   for n, fl, mx in groups],
        "devices": [{"name": n.split(b"\x00", 1)[0].decode("utf-8", "replace"), "first_sector": fs,
                     "sectors": sz} for fs, _al, _ao, sz, n, _fl in devices],
    }


class SuperImage(Handler):
    name = "android-super"
    magics = [(4096, struct.pack("<I", LP_GEOMETRY_MAGIC))]
    carvable = False
    priority = 60

    def probe(self, f, offset, size):
        geo = _lp_geometry(f, offset)
        if geo is None or _lp_metadata(f, offset, geo) is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            geo = _lp_geometry(f, offset)
            md = _lp_metadata(f, offset, geo) if geo else None
            if md is None:
                raise NotThisFormat("no valid LP geometry and slot-0 metadata")
            extents = md["extents"]
            done = []
            snapshots: list[dict[str, Any]] = []  # virtual partitions: copy-on-write snapshots, contents not here
            for idx, p in enumerate(md["partitions"], 1):
                ctx.check()
                if not p["name"] or p["num"] == 0:
                    continue
                if p["first"] + p["num"] > len(extents):
                    ctx.warn(f"LP partition {p['name']!r} references missing extents")
                    continue
                segs: list[tuple[str, int, int]] = []
                total = 0
                ok = True
                retrofit: int | None = None  # the block device an extent names when it is not this super
                virtual = False  # a virtual extent: a snapshot's data lives in the copy-on-write area
                for ns, ttype, tdata, tsrc in extents[p["first"]:p["first"] + p["num"]]:
                    n = ns * SECTOR
                    if ttype == 1:
                        segs.append(("zero", 0, n))
                    elif ttype == 0 and tsrc == 0 and offset + tdata * SECTOR + n <= end:
                        segs.append(("data", offset + tdata * SECTOR, n))
                    else:
                        ok = False
                        if ttype == 0 and tsrc != 0:
                            retrofit = tsrc
                        if ttype == 2:
                            virtual = True
                        break
                    total += n
                if not ok and retrofit is not None:
                    # retrofit devices: the extent is on another block device, a separate partition of the disk
                    devices = md["devices"]
                    dev = (devices[retrofit].get("name") if retrofit < len(devices) else None) or f"#{retrofit}"
                    ctx.warn(f"LP partition {p['name']!r} is on block device {dev!r} (retrofit), not in this super")
                    continue
                if not ok and virtual:
                    # listed by name and size, never read: during an update the partition's data is a snapshot
                    size = sum(ns for ns, _t, _d, _s in extents[p["first"]:p["first"] + p["num"]]) * SECTOR
                    snapshots.append({"name": p["name"], "bytes": size})
                    ctx.warn(f"LP partition {p['name']!r} ({size} bytes) is a virtual snapshot (copy-on-write during "
                             f"an update): its contents are not in this image")
                    continue
                if not ok:
                    ctx.warn(f"LP partition {p['name']!r} uses an unsupported or out-of-range extent")
                    continue
                if total == 0:
                    continue
                if total > budget(ctx):
                    ctx.warn(f"LP partition {p['name']!r}: {total} bytes exceed the output budget")
                    continue
                label = safe_name(p["name"], f"partition{idx}")
                ctx.add_file(f"{label}.img", GenReader(_lp_segments(f, segs)))
                done.append({"name": p["name"], "bytes": total, "group": p["group"]})
            ctx.meta["partitions"] = done
            if snapshots:
                ctx.meta["snapshot_partitions"] = snapshots
            ctx.meta["groups"] = md["groups"]
            ctx.meta["block_devices"] = md["devices"]
            if md["copy"] != "primary":
                ctx.meta["metadata_copy"] = md["copy"]
                ctx.warn("LP primary metadata is damaged; partitions read from the backup copy")


def _lp_segments(f: BinaryIO, segs: list[tuple[str, int, int]]) -> Iterator[bytes]:
    for kind, start, n in segs:
        if kind == "zero":
            left = n
            while left > 0:
                k = min(CHUNK, left)
                yield bytes(k)
                left -= k
        else:
            yield from region_pieces(f, start, n)


# ----------------------------------------------------- Android OTA (payload.bin)

def _varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        if pos >= len(buf) or shift > 63:
            raise NotThisFormat("malformed protobuf varint")
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val, pos
        shift += 7


def _pb_fields(buf: bytes) -> Iterator[tuple[int, int, Any]]:
    """Minimal protobuf reader: yields (field number, wire type, value). LEN values are bytes."""
    pos = 0
    count = 0
    while pos < len(buf):
        count += 1
        if count > 1_000_000:
            raise NotThisFormat("protobuf manifest has too many fields")
        key, pos = _varint(buf, pos)
        fno, wt = key >> 3, key & 7
        if wt == 0:
            val, pos = _varint(buf, pos)
        elif wt == 1:
            val = buf[pos:pos + 8]
            pos += 8
        elif wt == 2:
            ln, pos = _varint(buf, pos)
            if pos + ln > len(buf):
                raise NotThisFormat("protobuf length past the end of the manifest")
            val = buf[pos:pos + ln]
            pos += ln
        elif wt == 5:
            val = buf[pos:pos + 4]
            pos += 4
        else:
            raise NotThisFormat(f"unsupported protobuf wire type {wt}")
        if pos > len(buf):
            raise NotThisFormat("protobuf truncated")
        yield fno, wt, val


def _pb_extent(buf: bytes) -> tuple[int, int]:
    start = num = 0
    for fno, wt, v in _pb_fields(buf):
        if wt == 0 and fno == 1:
            start = v
        elif wt == 0 and fno == 2:
            num = v
    return start, num


def _pb_operation(buf: bytes) -> dict[str, Any]:
    op: dict[str, Any] = {"type": 0, "data_offset": 0, "data_length": 0, "dst": []}
    for fno, wt, v in _pb_fields(buf):
        if wt == 0 and fno == 1:
            op["type"] = v
        elif wt == 0 and fno == 2:
            op["data_offset"] = v
        elif wt == 0 and fno == 3:
            op["data_length"] = v
        elif wt == 2 and fno == 6:
            op["dst"].append(_pb_extent(v))
    return op


def _pb_partition(buf: bytes) -> dict[str, Any]:
    part: dict[str, Any] = {"name": "", "ops": [], "size": None}
    for fno, wt, v in _pb_fields(buf):
        if wt == 2 and fno == 1:
            part["name"] = v.decode("utf-8", "replace")
        elif wt == 2 and fno == 8:
            if len(part["ops"]) >= (1 << 20):
                raise NotThisFormat("too many operations in one partition")
            part["ops"].append(_pb_operation(v))
        elif wt == 2 and fno == 7:
            for f2, w2, v2 in _pb_fields(v):
                if w2 == 0 and f2 == 1:
                    part["size"] = v2
    return part


def _parse_manifest(buf: bytes) -> tuple[int, list[dict[str, Any]]]:
    block_size = 4096
    parts: list[dict[str, Any]] = []
    for fno, wt, v in _pb_fields(buf):
        if wt == 0 and fno == 3:
            block_size = v
        elif wt == 2 and fno == 13:
            if len(parts) >= 512:
                raise NotThisFormat("too many partitions in manifest")
            parts.append(_pb_partition(v))
    return block_size, parts


def _decomp_pieces(f: BinaryIO, pos: int, n: int, d: Any) -> Iterator[bytes]:
    """Stream-decompress ``n`` input bytes at ``pos`` with bounded output per step."""
    f.seek(pos)
    left = n
    stall = 0
    while not d.eof:
        if d.needs_input:
            if left <= 0:
                break
            chunk = f.read(min(CHUNK, left))
            if not chunk:
                break
            left -= len(chunk)
        else:
            chunk = b""
        out = d.decompress(chunk, CHUNK)
        if out:
            stall = 0
            yield out
        else:
            stall += 1
            if stall > 8:  # no progress: a truncated or corrupt stream, stop instead of spinning
                break


def _write_extents(out: BinaryIO, extents: list[tuple[int, int]], bs: int, pieces: Iterator[bytes]) -> None:
    ext = [(s * bs, n * bs) for s, n in extents if n > 0]
    i = 0
    cur = 0
    for piece in pieces:
        mv = memoryview(piece)
        while len(mv):
            if i >= len(ext):
                return  # data beyond the destination extents is dropped
            start, ln = ext[i]
            if cur >= ln:
                i += 1
                cur = 0
                continue
            k = min(len(mv), ln - cur)
            out.seek(start + cur)
            out.write(mv[:k])
            mv = mv[k:]
            cur += k


def _build_partition(ctx: ExtractContext, f: BinaryIO, base: int, end: int, bs: int,
                     part: dict[str, Any], tmp: Path) -> int:
    ops = part["ops"]
    for op in ops:
        if op["type"] not in OP_FULL:
            raise _Skip(f"operation type {op['type']} is a delta (or unknown) operation; partition skipped")
    max_end = 0
    for op in ops:
        for start, num in op["dst"]:
            max_end = max(max_end, start + num)
    size = max(part["size"] or 0, max_end * bs)
    if size == 0:
        raise _Skip("partition has no destination blocks")
    if size > budget(ctx):
        raise _Skip(f"{size} bytes exceed the output budget")
    with open(tmp, "w+b") as out:
        out.truncate(size)
        for op in ops:
            ctx.check()
            t = op["type"]
            if t in (OP_ZERO, OP_DISCARD):
                continue  # the temp file is already zero-filled
            dpos = base + op["data_offset"]
            dlen = op["data_length"]
            if dpos + dlen > end:
                raise _Skip("operation data lies past the end of the payload")
            if t == OP_REPLACE:
                pieces: Iterator[bytes] = region_pieces(f, dpos, dlen)
            elif t == OP_REPLACE_BZ:
                pieces = _decomp_pieces(f, dpos, dlen, bz2.BZ2Decompressor())
            else:
                pieces = _decomp_pieces(f, dpos, dlen, lzma.LZMADecompressor(lzma.FORMAT_XZ))
            _write_extents(out, op["dst"], bs, pieces)
        out.flush()
    return size


class OtaPayload(Handler):
    name = "android-ota"
    magics = [(0, OTA_MAGIC)]
    priority = 60

    def _header(self, f: BinaryIO, offset: int, end: int) -> tuple[int, int] | None:
        hdr = read_at(f, offset, 24)
        if len(hdr) < 24 or hdr[:4] != OTA_MAGIC:
            return None
        version = struct.unpack_from(">Q", hdr, 4)[0]
        mlen = struct.unpack_from(">Q", hdr, 12)[0]
        sig = struct.unpack_from(">I", hdr, 20)[0]
        if version != 2 or not 1 <= mlen <= (16 << 20) or sig > (1 << 20):
            return None
        if offset + 24 + mlen + sig > end:
            return None
        return mlen, sig

    def probe(self, f, offset, size):
        end = file_end(f, offset, None)
        h = self._header(f, offset, end)
        if h is None:
            return None
        try:
            _parse_manifest(read_at(f, offset + 24, h[0]))
        except NotThisFormat:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            h = self._header(f, offset, end)
            if h is None:
                raise NotThisFormat("bad OTA payload header")
            mlen, sig = h
            bs, parts = _parse_manifest(read_at(f, offset + 24, mlen))
            if bs < 512 or bs > (1 << 20) or bs % 512:
                raise NotThisFormat(f"bad OTA block size {bs}")
            base = offset + 24 + mlen + sig
            work = ctx.tempdir()
            done: list[dict[str, Any]] = []
            skipped: list[str] = []
            for idx, part in enumerate(parts, 1):
                ctx.check()
                label = safe_name(part["name"], f"partition{idx}")
                tmp = work / f"part{idx}.tmp"
                try:
                    size = _build_partition(ctx, f, base, end, bs, part, tmp)
                except _Skip as e:
                    ctx.warn(f"OTA partition {part['name']!r}: {e}")
                    skipped.append(part["name"])
                    tmp.unlink(missing_ok=True)
                    continue
                except (OSError, EOFError, ValueError, lzma.LZMAError) as e:
                    ctx.warn(f"OTA partition {part['name']!r}: decompression failed ({e})")
                    skipped.append(part["name"])
                    tmp.unlink(missing_ok=True)
                    continue
                ctx.add_file(f"{label}.img", tmp)
                tmp.unlink(missing_ok=True)
                done.append({"name": part["name"], "bytes": size, "operations": len(part["ops"])})
            ctx.meta["ota"] = {"version": 2, "block_size": bs, "partitions": done, "skipped": skipped}


HANDLERS = [Mbr, Gpt, SparseImage, AndroidBoot, VendorBoot, SuperImage, OtaPayload]
