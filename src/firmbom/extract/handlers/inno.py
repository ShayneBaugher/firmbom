"""Inno Setup installers (5.1.5 up to 6.x): a PE whose overlay holds the setup data.

Loader table (PE resource RCDATA 11111): ``rDlPtS`` + CD E6 D7 7B 0B 2A, a revision (1: u32 offsets, 2: u64),
the total size, the offset of the packed setup program, its size and CRC, then ``header_offset`` (setup-0:
the setup header) and ``data_offset`` (setup-1: the file chunks).

setup-0 starts with a 64-byte stamp ``Inno Setup Setup Data (5.5.7) (u)`` (``(u)``: Unicode strings; 6.x
is always Unicode). Two compressed blocks follow, each as {crc32, stored size (u32, u64 in 6.7+), compressed
flag} and 4096-byte sub-blocks with their own CRC; 6.5+ puts a 53-byte encryption header first. Block 1 is the
setup header: length-prefixed strings (AppName, AppVerName, AppId, AppCopyright, AppPublisher, URLs, AppVersion,
DefaultDirName ...), the counts of every entry kind, then the entry tables (languages, messages ... files).
Block 2 is the table of data entries (fixed-size records: slices, chunk offset, file offset in the chunk, sizes,
checksum, timestamp, version, flags).

The file chunks in setup-1 start with ``zlb\\x1a`` and hold the files of one solid stream (zlib, bzip2, LZMA1
or LZMA2). Each file's install name comes from the file table, which is located by its record structure, so
only layouts the code can verify are read; anything else is reported with the version and left unread.
Executables stored with Inno's x86 call filter are restored (``extract.innofilter``) and checked against the entry's
checksum. Encrypted chunks (6.5+ with Password+Encryption) and files kept in external slices (``.bin``) are reported.
"""

from __future__ import annotations

import bz2
import hashlib
import lzma
import re
import struct
import zlib

from ..base import Handler, NotThisFormat, Window, read_at
from ..innofilter import CALL_OPTIMIZED_BIT, decode_calls, parse_version
from ..pe_util import PeLayout

LOADER_ID = b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a"
CHUNK_ID = b"zlb\x1a"
STAMP = re.compile(rb"Inno Setup Setup Data \(([0-9][0-9.a-z]*)\)( \(([a-z]+)\))?")
MAX_BLOCK = 512 << 20
MAX_ENTRIES = 200_000
FILE_STRINGS = 10
CONSTANTS = {"app": "app", "pf": "Program Files", "pf32": "Program Files (x86)", "pf64": "Program Files",
             "commonpf": "Program Files", "commonpf32": "Program Files (x86)", "commonpf64": "Program Files",
             "cf": "Program Files/Common Files", "sys": "Windows/System32", "syswow64": "Windows/SysWOW64",
             "win": "Windows", "fonts": "Windows/Fonts", "tmp": "tmp", "src": "src", "group": "Start Menu",
             "userdocs": "Documents", "commondocs": "Documents", "localappdata": "AppData/Local",
             "userappdata": "AppData/Roaming", "commonappdata": "ProgramData", "sd": "", "dao": "Program Files"}


def parse_version(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def find_table(f, size: int) -> dict | None:
    """The loader offset table: from the PE resource (5.1.5+)."""
    try:
        lay = PeLayout(f, size)
    except (ValueError, struct.error):
        return None
    res = lay.find_resource(10, 11111)
    if res is None or res[1] < 44:
        return None
    t = read_at(f, res[0], min(res[1], 128))
    if t[:12] != LOADER_ID:
        return None
    rev = struct.unpack_from("<I", t, 12)[0]
    try:
        if rev == 1:
            total, exe_off, exe_un, _crc, hdr, data = struct.unpack_from("<IIIIII", t, 16)
        elif rev == 2:
            total, exe_off = struct.unpack_from("<QQ", t, 16)
            exe_un, _crc = struct.unpack_from("<II", t, 32)
            hdr, data = struct.unpack_from("<QQ", t, 40)
        else:
            return None
    except struct.error:
        return None
    if not 0 < hdr < size or not 0 <= data < size or exe_off > size:
        return None
    stamp = STAMP.match(read_at(f, hdr, 64))
    if stamp is None:
        return None
    ver = stamp.group(1).decode()
    return {"revision": rev, "header": hdr, "data": data, "exe_offset": exe_off, "version": ver,
            "unicode": stamp.group(3) == b"u" or parse_version(ver) >= (6, 0, 0), "total": total}


# ------------------------------------------------------------------------------------------------ blocks
def _decompress(raw: bytes, limit: int) -> bytes:
    if not raw:
        return b""
    first = raw[0]
    try:
        if first == 0x78:
            d = zlib.decompressobj()
            out = d.decompress(raw, limit + 1)
        elif raw[:3] == b"BZh":
            out = bz2.BZ2Decompressor().decompress(raw, limit + 1)
        elif first <= 0x28:  # LZMA2: a dictionary-size code, then the chunk sequence
            dsz = 0xFFFFFFFF if first == 40 else (2 | (first & 1)) << (first // 2 + 11)
            out = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[
                {"id": lzma.FILTER_LZMA2, "dict_size": min(max(dsz, 4096), 1536 << 20)}]).decompress(raw[1:], limit + 1)
        else:  # LZMA1: properties byte + dictionary size
            props = first
            lc, rest = props % 9, props // 9
            out = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[{
                "id": lzma.FILTER_LZMA1, "dict_size": max(4096, min(struct.unpack_from("<I", raw, 1)[0], 1536 << 20)),
                "lc": lc, "lp": rest % 5, "pb": rest // 5}]).decompress(raw[5:], limit + 1)
    except (lzma.LZMAError, zlib.error, OSError, EOFError, struct.error) as e:
        raise ValueError(f"decompression failed: {e}") from e
    if len(out) > limit:
        raise ValueError("block exceeds the output budget")
    return out


def _sub_blocks(f, pos: int, stored: int, end: int) -> tuple[bytes, int]:
    """The payload of a block's 4096-byte CRC'd sub-blocks, and the offset after it."""
    if stored > end - pos or stored > MAX_BLOCK:
        raise ValueError("block size out of range")
    raw = read_at(f, pos, stored)
    out = bytearray()
    p = 0
    while p + 4 < len(raw):
        n = min(4096, len(raw) - p - 4)
        out += raw[p + 4:p + 4 + n]
        p += 4 + n
    return bytes(out), pos + stored


def read_blocks(f, start: int, end: int) -> tuple[bytes, bytes, int, int]:
    """(header block, data-entry block, offset after both, layout flags) of setup-0 at ``start`` (after the stamp)."""
    for enc in (0, 1):
        for wide in (0, 1):
            q = start + (53 if enc else 0)
            head = read_at(f, q, 16)
            if len(head) < 13:
                continue
            stored = struct.unpack_from("<Q" if wide else "<I", head, 4)[0]
            q2 = q + (12 if wide else 8)
            comp = read_at(f, q2, 1)
            first = read_at(f, q2 + 5, 1)
            if comp != b"\x01" or not first or not 0 < stored < end - q2 or (first[0] > 0x28 and first[0] not in (0x5D, 0x78, 0x42)):
                continue
            try:
                raw1, pos = _sub_blocks(f, q2 + 1, stored, end)
                head2 = read_at(f, pos, 13)
                stored2 = struct.unpack_from("<Q" if wide else "<I", head2, 4)[0]
                flag2 = head2[12 if wide else 8]
                raw2, pos2 = _sub_blocks(f, pos + (13 if wide else 9), stored2, end)
                b1 = _decompress(raw1, MAX_BLOCK)
                b2 = _decompress(raw2, MAX_BLOCK) if flag2 else raw2
            except (ValueError, struct.error, IndexError):
                continue
            return b1, b2, pos2, wide | (enc << 1)
    raise ValueError("setup header blocks not readable")


# ------------------------------------------------------------------------------------------------ header
def _read_string(b: bytes, p: int, uni: bool) -> tuple[str, int] | None:
    if p + 4 > len(b):
        return None
    n = struct.unpack_from("<I", b, p)[0]
    if n > 1 << 20 or p + 4 + n > len(b):
        return None
    raw = b[p + 4:p + 4 + n]
    # some fields stay ANSI strings in Unicode builds (RTF license text): an odd length cannot be UTF-16
    return raw.decode("utf-16-le" if uni and n % 2 == 0 else "cp1252", "replace"), p + 4 + n


def header_strings(b: bytes, uni: bool) -> tuple[list[str], int]:
    """The leading length-prefixed strings of the setup header (up to the compiled script), and where they end."""
    out: list[str] = []
    p = 0
    while len(out) < 80:
        r = _read_string(b, p, uni)
        if r is None:
            break
        if b[p + 4:p + 8] == b"IFPS" and len(out) >= 20:
            out.append("<script>")
            p = r[1]
            break
        out.append(r[0])
        p = r[1]
    return out, p


def find_counts(b1: bytes, start: int, n_data: int, b2_len: int) -> tuple[int, int, int] | None:
    """(offset of the counts, number of files, number of data entries) found after the strings.

    The counts are 16 or 17 u32 (languages, messages, permissions, types, components, tasks, directories,
    [signature keys], files, data entries, icons, ini, registry, deletes, runs): the one whose data-entry count
    divides the size of block 2 into plausible records locates them."""
    for p in range(start, min(len(b1) - 80, start + 4096)):
        v = struct.unpack_from("<17I", b1, p)
        for k in (7, 8):
            if max(v[:k + 9]) > MAX_ENTRIES:
                continue  # index of the files count (6.5+ has the signature-key count before it)
            files, datas = v[k], v[k + 1]
            if datas and b2_len % datas == 0 and 40 <= b2_len // datas <= 200 and files and files >= 1:
                if v[2] <= 200 and v[3] <= 1000 and v[4] <= 1000 and v[5] <= 1000 and datas >= 1 and files >= 1:
                    return p + 4 * (k + 2), files, datas  # offset is informational (after the files/data counts)
    return None


def parse_data_entries(b2: bytes, count: int) -> list[dict]:
    """The data-entry records: first/last slice (u32), chunk offset (u32, u64 in 6.7+), offset of the file in the
    decompressed chunk, its size and the chunk's stored size (u64 each), a checksum (CRC-32, MD5, SHA-1 or
    SHA-256), a FILETIME, the file version (two u32) and 1-6 bytes of option flags."""
    rec = len(b2) // count
    best = None
    for width in (4, 8):
        csum = next((c for c in (32, 20, 16, 4) if 1 <= rec - (8 + width + 24 + c + 16) <= 6), None)
        if csum is None:
            continue
        fixed = 8 + width + 24 + csum + 16
        fmt = "<IIIQQQ" if width == 4 else "<IIQQQQ"
        out = []
        for i in range(count):
            o = i * rec
            first_slice, last_slice, chunk_off, file_off, file_size, chunk_size = struct.unpack_from(fmt, b2, o)
            out.append({"slice": first_slice, "last_slice": last_slice, "chunk": chunk_off, "offset": file_off,
                        "size": file_size, "stored": chunk_size, "flags": int.from_bytes(b2[o + fixed:o + rec], "little"),
                        "checksum_len": csum, "checksum": b2[o + 8 + width + 24:o + 8 + width + 24 + csum]})
        if all(d["size"] < 1 << 40 and d["offset"] < 1 << 40 and d["stored"] < 1 << 40 and d["slice"] < 1 << 16
               for d in out):
            return out
        best = best or out
    raise ValueError(f"data entry size {rec} not understood")

def _try_files(b1: bytes, p: int, files: int, datas: int, uni: bool) -> list[tuple[str, int, str]] | None:
    """Parse the file records starting at ``p``: ten strings and a fixed tail whose size and the position of the
    data-entry index inside it depend on the version, so both are found by structure (the tail length that keeps
    every record's strings valid, the offset whose values are valid, varying data-entry indexes). The table counts
    as found when min(files, datas) records parse (the count field may include one record past the table)."""
    need = max(1, min(files, datas))
    for tail in range(36, 200):
        strs: list[tuple[str, str]] = []
        tails: list[int] = []
        q = p
        for _ in range(files):
            rec = []
            r = q
            for _k in range(FILE_STRINGS):
                s = _read_string(b1, r, uni)
                if s is None:
                    break
                rec.append(s[0])
                r = s[1]
            if len(rec) < FILE_STRINGS or r + tail > len(b1):
                break
            strs.append((rec[1], rec[0]))
            tails.append(r)
            q = r + tail
        if len(strs) < need:
            continue
        best = None
        for off in range(0, tail - 3):
            locs = [struct.unpack_from("<I", b1, t + off)[0] for t in tails]
            if all(v < datas for v in locs):
                distinct = len(set(locs))
                if best is None or distinct > best[0]:
                    best = (distinct, off, locs)
        if best is None or best[0] < min(need, 2):
            continue
        return [(strs[i][0], best[2][i], strs[i][1]) for i in range(len(strs))]
    return None


def find_files(b1: bytes, start: int, files: int, datas: int, uni: bool) -> list[tuple[str, int, str]] | None:
    """The file table, found by structure: its first record's destination starts with a constant such as ``{app}``."""
    needle = "{".encode("utf-16-le" if uni else "latin-1")
    q = b1.find(needle, start)
    tried = 0
    while q >= 0 and tried < 5000:
        tried += 1
        dlen_pos = q - 4
        dlen = struct.unpack_from("<I", b1, dlen_pos)[0] if dlen_pos >= 0 else 0
        if 2 <= dlen <= 1040 and (not uni or dlen % 2 == 0):
            for n1 in range(0, 1041, 2 if uni else 1):
                p = dlen_pos - 4 - n1
                if p < start or struct.unpack_from("<I", b1, p)[0] != n1:
                    continue
                got = _try_files(b1, p, files, datas, uni)
                if got is not None:
                    return got
        q = b1.find(needle, q + 1)
    return None

def inno_rel(dest: str) -> str:
    def sub(m: re.Match) -> str:
        name = m.group(1).split(":")[0].lower()
        return CONSTANTS.get(name, name)
    p = re.sub(r"\{([^{}]*)\}", sub, dest.replace("{{", "{"))
    return p.replace("\\", "/").strip("/")


class Inno(Handler):
    name = "inno"
    magics = []
    is_filesystem = False
    carvable = False
    appended = True
    priority = 47

    def probe(self, f, offset, size):
        t = find_table(f, size)
        return self.match(0, None, inno_version=t["version"]) if t else None

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            t = find_table(f, size)
            if t is None:
                raise NotThisFormat("no Inno Setup loader table")
            uni = t["unicode"]
            ctx.meta.update(inno_version=t["version"], inno_unicode="yes" if uni else "no",
                            installer_format="inno")
            try:
                b1, b2, _end, _lay = read_blocks(f, t["header"] + 64, size)
            except ValueError as e:
                ctx.warn(f"Inno Setup {t['version']}: setup header unreadable ({e})")
                ctx.add_other("setup-0", "inno-header-unread")
                return
            strs, spos = header_strings(b1, uni)
            if len(strs) >= 10:
                if strs[0]:
                    ctx.meta["installer_name"] = strs[0][:300]
                if strs[9] and "{" not in strs[9]:
                    ctx.meta["installer_version"] = strs[9][:100]
                if strs[4]:
                    ctx.meta["installer_vendor"] = strs[4][:300]
                if strs[2]:
                    ctx.meta["inno_app_id"] = strs[2][:200]
            counts = find_counts(b1, spos, 0, len(b2))
            if counts is None:
                ctx.warn(f"Inno Setup {t['version']}: entry counts not found; files not extracted")
                ctx.add_other("setup-1", "inno-files-unread")
                return
            after, nfiles, ndata = counts
            try:
                datas = parse_data_entries(b2, ndata)
            except ValueError as e:
                ctx.warn(f"Inno Setup {t['version']}: {e}")
                ctx.add_other("setup-1", "inno-files-unread")
                return
            names = find_files(b1, after, nfiles, ndata, uni)
            if names is None:
                ctx.warn(f"Inno Setup {t['version']}: file table layout not recognised; files get numbered names")
            self._emit(f, size, t, datas, names, ctx)

    def _emit(self, f, size: int, t: dict, datas: list[dict], names, ctx) -> None:
        by_loc: dict[int, list[str]] = {}
        for dest, loc, _src in names or []:
            by_loc.setdefault(loc, []).append(inno_rel(dest) or f"file_{loc}")
        chunks: dict[int, list[int]] = {}
        for i, d in enumerate(datas):
            chunks.setdefault(d["chunk"], []).append(i)
        ctx.meta["inno_files"] = len(datas)
        version = parse_version(str(t["version"]))
        for off, idxs in sorted(chunks.items()):
            ctx.check()
            first = datas[idxs[0]]
            pos = t["data"] + off
            targets = []
            for i in idxs:
                for nm in by_loc.get(i, [f"_unreferenced/file_{i}"]):
                    targets.append((nm, datas[i]))
            if first["slice"] != 0 or first["last_slice"] != 0 or pos + 4 > size or read_at(f, pos, 4) != CHUNK_ID:
                for nm, _d in targets:
                    ctx.add_other(nm, "inno-external-slice")
                ctx.warn(f"chunk at {off:#x}: data is not in this file (disk slice {first['slice']})")
                continue
            need = max(datas[i]["offset"] + datas[i]["size"] for i in idxs)
            if need > ctx.budget_bytes - ctx.bytes_written:
                for nm, _d in targets:
                    ctx.add_other(nm, "inno-over-budget")
                ctx.warn(f"chunk at {off:#x}: {need} bytes exceed the output budget")
                continue
            stored = min(first["stored"] + 16, size - pos - 4)
            raw = read_at(f, pos + 4, stored)
            try:
                data = self._inflate(raw, need)
            except ValueError as e:
                for nm, _d in targets:
                    ctx.add_other(nm, "inno-chunk-unreadable")
                ctx.warn(f"chunk at {off:#x}: {e}")
                continue
            for nm, d in targets:
                if d["offset"] + d["size"] <= len(data):
                    ctx.add_file(nm, self._file_bytes(data[d["offset"]:d["offset"] + d["size"]], d, version, ctx))
                else:
                    ctx.add_other(nm, "inno-truncated")

    @staticmethod
    def _checksum_ok(d: dict, data: bytes) -> bool | None:
        want = d.get("checksum") or b""
        algo = {32: hashlib.sha256, 20: hashlib.sha1, 16: hashlib.md5}.get(len(want))
        if algo is not None:
            return algo(data).digest() == want
        if len(want) == 4:
            return zlib.crc32(data) == int.from_bytes(want, "little")
        return None

    def _file_bytes(self, raw: bytes, d: dict, version: tuple, ctx) -> bytes:
        """The stored bytes of one file, with the x86 call filter undone when the entry says it was applied. The
        entry's checksum (of the original file) decides: a file whose checksum fails either way is kept as filtered
        back and counted."""
        if not d["flags"] & CALL_OPTIMIZED_BIT:
            return raw
        out = decode_calls(raw, version)
        ok = self._checksum_ok(d, out)
        if ok is False:
            if self._checksum_ok(d, raw):
                return raw
            ctx.meta["inno_checksum_mismatch"] = ctx.meta.get("inno_checksum_mismatch", 0) + 1
        else:
            ctx.meta["inno_call_filtered"] = ctx.meta.get("inno_call_filtered", 0) + 1
        return out

    @staticmethod
    def _inflate(raw: bytes, need: int) -> bytes:
        if not raw:
            raise ValueError("empty chunk")
        if raw[0] in (0x78, 0x42) or raw[0] <= 0x28 or raw[0] == 0x5D:
            try:
                return _decompress_prefix(raw, need)
            except ValueError:
                pass
        if len(raw) >= need:  # stored
            return raw
        raise ValueError("unknown or encrypted chunk compression")


def _decompress_prefix(raw: bytes, need: int) -> bytes:
    """Decompress ``raw`` until ``need`` bytes (or the stream's end) are available."""
    first = raw[0]
    try:
        if first == 0x78:
            return zlib.decompressobj().decompress(raw, need)
        if raw[:3] == b"BZh":
            return bz2.BZ2Decompressor().decompress(raw, need)
        if first <= 0x28:
            dsz = 0xFFFFFFFF if first == 40 else (2 | (first & 1)) << (first // 2 + 11)
            return lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[
                {"id": lzma.FILTER_LZMA2, "dict_size": min(max(dsz, 4096), 1536 << 20)}]).decompress(raw[1:], need)
        lc, rest = first % 9, first // 9
        return lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[{
            "id": lzma.FILTER_LZMA1, "dict_size": max(4096, min(struct.unpack_from("<I", raw, 1)[0], 1536 << 20)),
            "lc": lc, "lp": rest % 5, "pb": rest // 5}]).decompress(raw[5:], need)
    except (lzma.LZMAError, zlib.error, OSError, EOFError, struct.error) as e:
        raise ValueError(f"decompression failed: {e}") from e


HANDLERS = [Inno]
