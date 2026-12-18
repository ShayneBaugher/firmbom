"""NTFS volumes (Windows system images, recovery partitions, forensic images).

The boot sector gives the cluster size and the MFT start. Records of the $MFT are read in order (the MFT's own
$DATA runlist maps it), fixups are applied, and every in-use base record contributes its FILE_NAME attributes
(parent MFT number and name); paths are rebuilt from those parent references, so no index B-tree is walked.
File content comes from the unnamed $DATA attribute: resident bytes, or a non-resident runlist (sparse runs read
as zeros, bytes past the initialised size read as zeros). LZNT1-compressed attributes are decompressed per
compression unit. Attribute lists that spread $DATA over extension records are followed. Symlink and junction
reparse points become symlinks. NTFS system files (MFT numbers 0-23 except the root) are not emitted;
alternate data streams are counted, not emitted; EFS-encrypted files and Windows Overlay Filter (WOF) compressed
files are listed and reported as unread.
"""

from __future__ import annotations

import struct
from typing import Iterator

from ..base import CHUNK, Handler, NotThisFormat, read_at
from ._fsio import MAX_DEPTH, add_stream, fit
from .partitions import file_end

MAX_RECORDS = 4_000_000
MAX_RUNS = 1 << 20
ROOT = 5
T_ATTR_LIST, T_FILE_NAME, T_DATA, T_REPARSE = 0x20, 0x30, 0x80, 0xC0
F_COMPRESSED, F_ENCRYPTED, F_SPARSE = 0x0001, 0x4000, 0x8000
IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_WOF = 0xA000000C, 0xA0000003, 0x80000017


class _Bad(Exception):
    pass


def lznt1_decompress(data: bytes, limit: int) -> bytes:
    out = bytearray()
    i, n = 0, len(data)
    while i + 2 <= n and len(out) < limit:
        h = struct.unpack_from("<H", data, i)[0]
        if h == 0:
            break
        size = (h & 0xFFF) + 3
        end = min(i + size, n)
        i += 2
        chunk_start = len(out)
        if not h & 0x8000:
            out += data[i:end]
            i = end
            continue
        while i < end and len(out) - chunk_start < 4096:
            flags = data[i]
            i += 1
            for bit in range(8):
                if i >= end or len(out) - chunk_start >= 4096:
                    break
                if not flags & (1 << bit):
                    out.append(data[i])
                    i += 1
                    continue
                if i + 2 > end:
                    raise _Bad("LZNT1 truncated token")
                pt = data[i] | (data[i + 1] << 8)
                i += 2
                pos = len(out) - chunk_start
                lg, v = 0, pos - 1
                while v >= 0x10:
                    v >>= 1
                    lg += 1
                back = (pt >> (12 - lg)) + 1
                ln = (pt & (0xFFF >> lg)) + 3
                if back > pos:
                    raise _Bad("LZNT1 back-reference before the chunk")
                for _ in range(ln):
                    out.append(out[-back])
        i = end
    return bytes(out[:limit])


def parse_runlist(buf: bytes, pos: int = 0, limit_clusters: int = 1 << 40) -> list[tuple[int | None, int]]:
    runs: list[tuple[int | None, int]] = []
    lcn = 0
    total = 0
    n = len(buf)
    while pos < n and buf[pos]:
        h = buf[pos]
        ls, os_ = h & 0xF, h >> 4
        pos += 1
        if ls == 0 or ls > 8 or os_ > 8 or pos + ls + os_ > n:
            raise _Bad("bad runlist")
        length = int.from_bytes(buf[pos:pos + ls], "little")
        pos += ls
        if os_:
            lcn += int.from_bytes(buf[pos:pos + os_], "little", signed=True)
            pos += os_
            runs.append((lcn, length))
        else:
            runs.append((None, length))
        total += length
        if len(runs) > MAX_RUNS or total > limit_clusters:
            raise _Bad("runlist too long")
    return runs


def _boot(f, base: int) -> dict:
    b = read_at(f, base, 512)
    if len(b) < 512 or b[3:11] != b"NTFS    " or b[510:512] != b"\x55\xaa":
        raise NotThisFormat("no NTFS boot sector")
    bps = struct.unpack_from("<H", b, 11)[0]
    spc = b[13]
    if spc > 0x80:
        spc = 1 << (256 - spc)
    total = struct.unpack_from("<Q", b, 40)[0]
    mft_lcn = struct.unpack_from("<Q", b, 48)[0]
    rec = struct.unpack_from("<b", b, 64)[0]
    cs = bps * spc
    rsize = rec * cs if rec > 0 else 1 << -rec
    if bps not in (512, 1024, 2048, 4096) or spc == 0 or spc & (spc - 1) or cs > (2 << 20) or total == 0 \
            or not 256 <= rsize <= 65536 or rsize & (rsize - 1) or mft_lcn * cs >= total * bps:
        raise NotThisFormat("implausible NTFS boot sector")
    return {"bps": bps, "cs": cs, "total": total, "mft": mft_lcn, "rsize": rsize}


class _Runs:
    """A byte range of the volume described by a runlist (clusters)."""

    def __init__(self, f, base: int, end: int, cs: int, runs):
        self.f, self.base, self.end, self.cs, self.runs = f, base, end, cs, runs

    def pieces(self, skip: int = 0) -> Iterator[bytes]:
        """All bytes of the runs, sparse runs as zeros; ``skip`` bytes are dropped from the front."""
        for lcn, cnt in self.runs:
            n = cnt * self.cs
            if skip >= n:
                skip -= n
                continue
            if lcn is None:
                left = n - skip
                skip = 0
                while left > 0:
                    k = min(CHUNK, left)
                    yield bytes(k)
                    left -= k
                continue
            pos = self.base + lcn * self.cs + skip
            left = n - skip
            skip = 0
            while left > 0:
                k = min(CHUNK, left)
                b = b"" if pos >= self.end else read_at(self.f, pos, min(k, self.end - pos))
                if len(b) < k:
                    b += bytes(k - len(b))
                yield b
                pos += k
                left -= k

    def read(self, pos: int, n: int) -> bytes:
        out = bytearray()
        for p in self.pieces(pos - pos % 1):
            out += p
            if len(out) >= n:
                break
        return bytes(out[:n])


def apply_fixups(rec: bytearray) -> bool:
    usa, cnt = struct.unpack_from("<HH", rec, 4)
    if rec[:4] != b"FILE" or cnt < 2 or usa + 2 * cnt > len(rec) or cnt - 1 > len(rec) // 512:
        return False
    usn = bytes(rec[usa:usa + 2])
    for i in range(1, cnt):
        end = i * 512
        if end > len(rec) or bytes(rec[end - 2:end]) != usn:
            return False
        rec[end - 2:end] = rec[usa + 2 * i:usa + 2 * i + 2]
    return True


def attrs_of(rec: bytes) -> list[dict]:
    pos = struct.unpack_from("<H", rec, 20)[0]
    out = []
    while pos + 16 <= len(rec) and len(out) < 512:
        typ, ln = struct.unpack_from("<II", rec, pos)
        if typ == 0xFFFFFFFF:
            break
        if ln < 16 or ln % 8 or pos + ln > len(rec):
            raise _Bad("bad attribute length")
        nonres, nlen, noff, flags = rec[pos + 8], rec[pos + 9], struct.unpack_from("<H", rec, pos + 10)[0], \
            struct.unpack_from("<H", rec, pos + 12)[0]
        name = rec[pos + noff:pos + noff + 2 * nlen].decode("utf-16-le", "replace") if nlen else ""
        a = {"type": typ, "name": name, "nonres": bool(nonres), "flags": flags}
        if nonres:
            svcn = struct.unpack_from("<Q", rec, pos + 16)[0]
            rloff, cunit = struct.unpack_from("<HH", rec, pos + 32)
            alloc, real, init = struct.unpack_from("<QQQ", rec, pos + 40)
            a.update(svcn=svcn, runs=parse_runlist(rec[pos + rloff:pos + ln]) if rloff < ln else [], cunit=cunit,
                     alloc=alloc, size=real, init=init)
        else:
            size, off = struct.unpack_from("<IH", rec, pos + 16)
            if off + size > ln:
                raise _Bad("resident attribute outside its record")
            a["value"] = bytes(rec[pos + off:pos + off + size])
            a["size"] = size
        out.append(a)
        pos += ln
    return out


def _names(attrs: list[dict]) -> list[tuple[int, str, int]]:
    """(parent MFT number, name, namespace) of the non-DOS names."""
    out = []
    for a in attrs:
        if a["type"] == T_FILE_NAME and not a["nonres"] and len(a["value"]) >= 66:
            v = a["value"]
            parent = struct.unpack_from("<Q", v, 0)[0] & 0xFFFFFFFFFFFF
            nlen, ns = v[64], v[65]
            nm = v[66:66 + 2 * nlen].decode("utf-16-le", "replace")
            out.append((parent, nm, ns))
    good = [x for x in out if x[2] != 2]
    return good or out


class Ntfs(Handler):
    name = "ntfs"
    magics = [(3, b"NTFS    ")]
    is_filesystem = True
    carvable = False
    priority = 55

    def probe(self, f, offset, size):
        try:
            b = _boot(f, offset)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, min((b["total"] + 1) * b["bps"], size - offset))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            b = _boot(f, offset)
            try:
                _Walk(f, offset, end, b, ctx).run()
            except (_Bad, struct.error, IndexError, OSError, ValueError) as ex:
                if not ctx.entries:
                    raise NotThisFormat(f"ntfs: {ex}") from ex
                ctx.warn(f"ntfs tree truncated: {ex}")


class _Walk:
    def __init__(self, f, base: int, end: int, boot: dict, ctx):
        self.f, self.base, self.end, self.b, self.ctx = f, base, end, boot, ctx
        self.cs, self.rs = boot["cs"], boot["rsize"]
        self.ads = 0

    def runs(self, runs) -> _Runs:
        return _Runs(self.f, self.base, self.end, self.cs, runs)

    def run(self) -> None:
        ctx, rs = self.ctx, self.rs
        raw = bytearray(read_at(self.f, self.base + self.b["mft"] * self.cs, rs))
        if len(raw) < rs or not apply_fixups(raw):
            raise NotThisFormat("NTFS $MFT record unreadable")
        data = [a for a in attrs_of(bytes(raw)) if a["type"] == T_DATA and not a["name"]]
        if not data or not data[0]["nonres"]:
            raise NotThisFormat("$MFT has no non-resident $DATA")
        self.mft = self.runs(data[0]["runs"])
        total = min(data[0]["size"] // rs, MAX_RECORDS)
        if data[0]["size"] // rs > MAX_RECORDS:
            ctx.warn("ntfs: MFT record limit reached")
        names: dict[int, list[tuple[int, str]]] = {}
        isdir: dict[int, bool] = {}
        stream = self.mft.pieces()
        buf = b""
        num = 0
        for piece in stream:
            buf += piece
            while len(buf) >= rs and num < total:
                rec = bytearray(buf[:rs])
                buf = buf[rs:]
                cur, num = num, num + 1
                if cur & 0x3FF == 0:
                    ctx.check()
                if rec[:4] != b"FILE" or not apply_fixups(rec):
                    continue
                flags = struct.unpack_from("<H", rec, 22)[0]
                if not flags & 1 or struct.unpack_from("<Q", rec, 32)[0]:
                    continue  # unused, or an extension record of another file
                try:
                    nm = _names(attrs_of(bytes(rec)))
                except _Bad:
                    continue
                if nm or cur == ROOT:
                    names[cur] = [(p, n) for p, n, _ns in nm]
                    isdir[cur] = bool(flags & 2)
            if num >= total:
                break
        self.names, self.isdir = names, isdir
        self.cache: dict[int, str | None] = {ROOT: ""}
        for rec_no in sorted(names):
            ctx.check()
            if rec_no == ROOT or (rec_no < 24):
                continue
            for parent, nm in names[rec_no]:
                rel = self.path_of(rec_no, parent, nm)
                if rel is None:
                    continue
                self.emit(rec_no, rel)
        ctx.meta["ntfs"] = {"cluster_size": self.cs, "record_size": rs, "mft_records": total, "files": len(names), "files_with_streams": self.ads}

    def path_of(self, rec_no: int, parent: int, nm: str) -> str | None:
        parts = [nm.replace("/", "_")]
        cur, depth = parent, 0
        seen = {rec_no}
        while cur != ROOT:
            if cur in seen or depth > MAX_DEPTH:
                return None
            seen.add(cur)
            if cur < 24:
                return None  # inside a system directory ($Extend ...)
            cached = self.cache.get(cur)
            if cached is not None:
                parts.append(cached)
                break
            ent = self.names.get(cur)
            if not ent or not self.isdir.get(cur):
                parts.append("_orphaned")
                break
            parts.append(ent[0][1].replace("/", "_"))
            cur = ent[0][0]
            depth += 1
        out = "/".join(reversed(parts))
        if rec_no in self.isdir and self.isdir[rec_no]:
            self.cache[rec_no] = out
        return out

    def emit(self, rec_no: int, rel: str) -> None:
        ctx = self.ctx
        if self.isdir.get(rec_no):
            ctx.add_dir(rel)
            return
        raw = self.mft.read(rec_no * self.rs, self.rs)
        rec = bytearray(raw)
        if len(raw) < self.rs or not apply_fixups(rec):
            ctx.warn(f"ntfs: {rel}: record unreadable")
            ctx.add_other(rel, "damaged")
            return
        try:
            attrs = attrs_of(bytes(rec))
            reparse = next((a for a in attrs if a["type"] == T_REPARSE), None)
            if reparse is not None and reparse["nonres"]:  # a long link target lives outside the record
                rp = dict(reparse)
                rp["value"] = self.runs(reparse["runs"]).read(0, min(reparse["size"], 16384))
                reparse = rp
            if reparse is not None:
                tgt = self._reparse(reparse["value"])
                if tgt is not None:
                    ctx.add_symlink(rel, tgt)
                    return
                if len(reparse["value"]) >= 4 and struct.unpack_from("<I", reparse["value"], 0)[0] == IO_REPARSE_TAG_WOF:
                    ctx.warn(f"ntfs: {rel}: WOF-compressed file (CompactOS); content not read")
                    ctx.add_other(rel, "wof-compressed")
                    return
            datas = [a for a in attrs if a["type"] == T_DATA and not a["name"]]
            if any(a["type"] == T_DATA and a["name"] for a in attrs):
                self.ads += 1
            if any(a["type"] == T_ATTR_LIST for a in attrs):
                datas = self._from_attr_list(rec_no, attrs, datas)
            if not datas:
                ctx.add_file(rel, b"")
                return
            self.data(rel, datas)
        except _Bad as ex:
            ctx.warn(f"ntfs: {rel}: {ex}")
            ctx.add_other(rel, "damaged")

    @staticmethod
    def _reparse(v: bytes) -> str | None:
        if len(v) < 16:
            return None
        tag = struct.unpack_from("<I", v, 0)[0]
        if tag == IO_REPARSE_TAG_SYMLINK and len(v) >= 20:
            so, sl, po, pl = struct.unpack_from("<HHHH", v, 8)
            buf = v[20:]
        elif tag == IO_REPARSE_TAG_MOUNT_POINT:
            so, sl, po, pl = struct.unpack_from("<HHHH", v, 8)
            buf = v[16:]
        else:
            return None
        name = buf[po:po + pl].decode("utf-16-le", "replace") or buf[so:so + sl].decode("utf-16-le", "replace")
        return name.replace("\\??\\", "").replace("\\", "/")

    def _from_attr_list(self, rec_no: int, attrs: list[dict], datas: list[dict]) -> list[dict]:
        al = next(a for a in attrs if a["type"] == T_ATTR_LIST)
        if al["nonres"]:
            val = self.runs(al["runs"]).read(0, min(al["size"], 4 << 20))
        else:
            val = al["value"]
        pos, parts = 0, list(datas)
        extra: set[int] = set()
        while pos + 26 <= len(val):
            typ, ln, nlen = struct.unpack_from("<IHB", val, pos)
            if ln < 26:
                break
            ref = struct.unpack_from("<Q", val, pos + 16)[0] & 0xFFFFFFFFFFFF
            if typ == T_DATA and nlen == 0 and ref != rec_no:
                extra.add(ref)
            pos += ln
        for ref in sorted(extra)[:256]:
            raw = bytearray(self.mft.read(ref * self.rs, self.rs))
            if len(raw) == self.rs and apply_fixups(raw):
                parts += [a for a in attrs_of(bytes(raw)) if a["type"] == T_DATA and not a["name"] and a["nonres"]]
        parts.sort(key=lambda a: a.get("svcn", 0))
        if len(parts) > 1 and all(a["nonres"] for a in parts):
            head = dict(parts[0])
            head["runs"] = [r for a in parts for r in a["runs"]]
            return [head]
        return parts[:1] or datas

    def data(self, rel: str, datas: list[dict]) -> None:
        a = datas[0]
        ctx = self.ctx
        if a["flags"] & F_ENCRYPTED:
            ctx.warn(f"ntfs: {rel}: EFS-encrypted; content not read")
            ctx.add_other(rel, "encrypted")
            return
        if not a["nonres"]:
            v = a["value"]
            if v[:8] == b"IntxLNK\x01":  # an Interix / ntfs-3g symbolic link: the target follows as UTF-16
                ctx.add_symlink(rel, v[8:].decode("utf-16-le", "replace"))
                return
            ctx.add_file(rel, v)
            return
        size, init = a["size"], min(a["init"], a["size"])
        rn = self.runs(a["runs"])
        if a["flags"] & F_COMPRESSED and a["cunit"]:
            chunks = self._compressed(rn, a["cunit"], size)
        else:
            chunks = rn.pieces()
        add_stream(ctx, rel, size, self._with_init(chunks, init, size))

    @staticmethod
    def _with_init(chunks, init: int, size: int):
        yield from fit(chunks, init)
        yield from fit([], size - init)

    def _compressed(self, rn: _Runs, cunit: int, size: int) -> Iterator[bytes]:
        unit = 1 << cunit
        ub = unit * self.cs
        # expand the runlist unit by unit
        pend = list(rn.runs)
        idx = 0
        total_units = (size + ub - 1) // ub
        for _ in range(total_units):
            self.ctx.check()
            need = unit
            alloc: list[int] = []
            sparse = 0
            while need and idx < len(pend):
                lcn, cnt = pend[idx]
                take = min(cnt, need)
                if lcn is None:
                    sparse += take
                else:
                    alloc.extend(range(lcn, lcn + take))
                pend[idx] = (None if lcn is None else lcn + take, cnt - take)
                if pend[idx][1] == 0:
                    idx += 1
                need -= take
            if not alloc:
                yield bytes(ub)
                continue
            raw = b"".join(read_at(self.f, self.base + c * self.cs, self.cs) if self.base + c * self.cs < self.end
                           else bytes(self.cs) for c in alloc)
            if len(alloc) >= unit:
                yield raw
            else:
                try:
                    out = lznt1_decompress(raw, ub)
                except _Bad as ex:
                    self.ctx.warn(f"ntfs: compression unit damaged ({ex})")
                    out = b""
                yield out + bytes(ub - len(out))


HANDLERS = [Ntfs]
