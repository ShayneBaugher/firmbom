"""InstallShield cabinets (``data1.cab`` / ``data1.hdr``, magic ``ISc(``), versions 3 to 2020+.

Layout, as unshield (MIT) documents it. A 20-byte common header {"ISc(", version word, volume info, offset and size
of the cabinet descriptor}. The *cabinet descriptor* (in ``data1.hdr``, or in a ``data1.cab`` that holds its own
header) gives the file table (offset, sizes, directory and file counts) and 71 file-group and 71 component list
heads. The file table is an array of u32 offsets: the directory names first, then (version 5 and older) the file
descriptors themselves, or (version 6 and newer) just name offsets with the descriptors in a separate array of
0x57-byte records {flags, expanded, compressed size and data offset as u64, MD5, name offset, directory index, link
fields, volume}. Strings are NUL-terminated (UTF-16 from version 17 on). A file group lists a first and last file
index.

File data sits in the ``.cab`` volumes after a volume header (40 bytes up to version 5, 64 from 6). A compressed file
is a run of chunks ``u16 length`` + raw deflate (each at most 64 KiB of output); older cabinets (``-O`` in unshield)
use raw deflate chunks separated by ``00 00 ff ff``. Flag 2 obfuscates the bytes: ``ror8(b ^ 0xd5, 2) - (n % 0x47)``
over the running count ``n`` of bytes read for the file. Version 6+ files carry an MD5 that is checked.

One file can only show what it holds: a ``data1.cab`` with its descriptor extracts the files stored in it; a
``data1.hdr`` (no data) lists the names as unread members; a data volume without descriptor is reported. Files whose
data is in another volume (split files, later volumes) are reported as unread, never dropped.
"""

from __future__ import annotations

import hashlib
import struct
import zlib

from ..base import Handler, NotThisFormat, read_at

MAGIC = b"ISc("
MAX_HEADER = 64 << 20
MAX_FILES = 500_000
MAX_DIRS = 100_000
FILE_SPLIT, FILE_OBFUSCATED, FILE_COMPRESSED, FILE_INVALID = 1, 2, 4, 8


class ISError(ValueError):
    pass


def major_version(word: int) -> int:
    top = word >> 24
    if top == 1:
        return (word >> 12) & 0xF
    if top in (2, 4):
        v = word & 0xFFFF
        return v // 100 if v else 0
    return 0


class FileEntry:
    __slots__ = ("index", "name", "directory", "flags", "expanded", "compressed", "offset", "md5", "volume",
                 "link_prev", "link_flags", "group")

    def __init__(self):
        self.group = ""
        self.link_prev = 0
        self.link_flags = 0
        self.volume = 1
        self.md5 = b""

    @property
    def stored(self) -> int:
        return self.compressed if self.flags & FILE_COMPRESSED else self.expanded


class Header:
    """The parsed cabinet descriptor."""

    def __init__(self, data: bytes):
        if len(data) < 20 or data[:4] != MAGIC:
            raise ISError("not an InstallShield cabinet")
        self.d = data
        self.version, self.volume_info, self.desc_off, self.desc_size = struct.unpack_from("<IIII", data, 4)
        self.major = major_version(self.version)
        self.dirs: list[str] = []
        self.files: list[FileEntry] = []
        self.groups: list[tuple[str, int, int]] = []

    def u32(self, at: int) -> int:
        if at < 0 or at + 4 > len(self.d):
            raise ISError("offset outside the header")
        return struct.unpack_from("<I", self.d, at)[0]

    def u16(self, at: int) -> int:
        if at < 0 or at + 2 > len(self.d):
            raise ISError("offset outside the header")
        return struct.unpack_from("<H", self.d, at)[0]

    def string(self, at: int) -> str:
        if at <= 0 or at >= len(self.d):
            return ""
        if self.major >= 17:
            end = at
            while end + 2 <= len(self.d) and self.d[end:end + 2] != b"\0\0" and end - at < 2048:
                end += 2
            return self.d[at:end].decode("utf-16-le", "replace")
        end = self.d.find(b"\0", at, at + 1024)
        return self.d[at:len(self.d) if end < 0 else end].decode("latin-1")

    @staticmethod
    def needed(data: bytes) -> int:
        """Bytes from the start of the cabinet that the descriptor and its tables occupy."""
        version, _vi, off, size = struct.unpack_from("<IIII", data, 4)
        end = off + size
        if size and off + 0x30 <= len(data):
            fto, _x, fts = struct.unpack_from("<III", data, off + 0xC)
            end = max(end, off + fto + fts)
            if major_version(version) >= 6:
                nfiles = struct.unpack_from("<I", data, off + 0x28)[0]
                fto2 = struct.unpack_from("<I", data, off + 0x2C)[0]
                end = max(end, off + fto + fto2 + nfiles * 0x57)
        return end

    def parse(self) -> None:
        if not self.desc_size:
            raise ISError("no cabinet descriptor")
        base = self.desc_off
        if base + 0x15A > len(self.d):
            raise ISError("descriptor outside the header")
        fto = self.u32(base + 0xC)
        ndirs = self.u32(base + 0x1C)
        nfiles = self.u32(base + 0x28)
        fto2 = self.u32(base + 0x2C)
        if ndirs > MAX_DIRS or nfiles > MAX_FILES:
            raise ISError("implausible directory or file count")
        group_heads = [self.u32(base + 0x3E + 4 * i) for i in range(71)]
        table = base + fto
        if ndirs + nfiles == 0:
            raise ISError("empty file table")
        offsets = [self.u32(table + 4 * i) for i in range(ndirs + nfiles)]
        self.dirs = [self.string(table + o) for o in offsets[:ndirs]]
        for i in range(nfiles):
            e = FileEntry()
            e.index = i
            if self.major <= 5:
                q = table + offsets[ndirs + i]
                name_off = self.u32(q)
                e.directory = self.u16(q + 4)
                e.flags = self.u16(q + 8)
                e.expanded = self.u32(q + 10)
                e.compressed = self.u32(q + 14)
                e.offset = self.u32(q + 0x26)
                e.md5 = self.d[q + 0x2A:q + 0x3A] if self.major == 5 else b""
            else:
                q = base + fto + fto2 + i * 0x57
                if q + 0x57 > len(self.d):
                    raise ISError("file descriptor outside the header")
                e.flags = self.u16(q)
                e.expanded, e.compressed, e.offset = struct.unpack_from("<QQQ", self.d, q + 2)
                e.md5 = self.d[q + 0x1A:q + 0x2A]
                name_off = self.u32(q + 0x3A)
                e.directory = self.u16(q + 0x3E)
                e.link_prev = self.u32(q + 0x4C)
                e.link_flags = self.d[q + 0x54]
                e.volume = self.u16(q + 0x55)
            e.name = self.string(table + name_off) if name_off else ""
            self.files.append(e)
        seen = 0
        for head in group_heads:  # file groups: linked lists of (name, descriptor, next)
            nxt = head
            while nxt and seen < 4096:
                seen += 1
                rec = base + nxt
                desc_off, nxt = self.u32(rec + 4), self.u32(rec + 8)
                d = base + desc_off
                gname = self.string(base + self.u32(d))
                skip = 0x48 if self.major <= 5 else 0x12
                first = struct.unpack_from("<i", self.d, d + 4 + skip)[0]
                last = struct.unpack_from("<i", self.d, d + 8 + skip)[0]
                self.groups.append((gname, first, last))
        for gname, first, last in self.groups:
            for i in range(max(first, 0), min(last, nfiles - 1) + 1):
                if not self.files[i].group:
                    self.files[i].group = gname

    def rel_path(self, e: FileEntry) -> str:
        d = self.dirs[e.directory] if e.directory < len(self.dirs) else ""
        parts = [e.group or "_ungrouped", d.replace("\\", "/"), e.name]
        return "/".join(p for p in parts if p)


def _ror8(x: int, n: int) -> int:
    return ((x >> n) | (x << (8 - n))) & 0xFF


_DEOBF = [bytes(((_ror8(b ^ 0xD5, 2) - s) & 0xFF) for b in range(256)) for s in range(0x47)]


def deobfuscate(buf: bytes, seed: int) -> tuple[bytes, int]:
    return bytes(_DEOBF[(seed + i) % 0x47][b] for i, b in enumerate(buf)), seed + len(buf)


class VolumeReader:
    """Reads one file's stored bytes from its volume, undoing the obfuscation."""

    def __init__(self, f, base: int, entry: FileEntry, volume_size: int):
        self.f = f
        self.entry = entry
        self.seed = 0
        if entry.offset + entry.stored > volume_size:
            raise ISError("file data runs past the volume")
        self.pos = base + entry.offset
        self.left = entry.stored

    def read(self, n: int) -> bytes:
        if n > self.left:
            raise ISError("read past the stored size")
        self.f.seek(self.pos)
        b = self.f.read(n)
        if len(b) != n:
            raise ISError("short read")
        self.pos += n
        self.left -= n
        if self.entry.flags & FILE_OBFUSCATED:
            b, self.seed = deobfuscate(b, self.seed)
        return b


END_OF_CHUNK = b"\x00\x00\xff\xff"


def read_file(f, base: int, volume_size: int, e: FileEntry, limit: int, major: int) -> bytes:
    """The file's bytes (at most ``limit``), checked against the MD5 from version 6 on. Raises ISError."""
    if e.expanded > limit:
        raise ISError("file larger than the remaining output budget")
    r = VolumeReader(f, base, e, volume_size)
    out = bytearray()
    if not e.flags & FILE_COMPRESSED:
        out += r.read(e.expanded)
    else:
        try:
            while r.left > 0:
                n = struct.unpack("<H", r.read(2))[0]
                if n == 0:
                    raise ISError("zero chunk length")
                out += zlib.decompressobj(-15).decompress(r.read(n) + b"\0", (1 << 16) + 1)
                if len(out) > e.expanded:
                    raise ISError("more data than the expanded size")
        except (zlib.error, ISError, struct.error):
            out = bytearray(_read_old(f, base, volume_size, e))
    if len(out) != e.expanded:
        raise ISError(f"expanded {len(out)} bytes, descriptor says {e.expanded}")
    if major >= 6 and e.md5 and any(e.md5) and hashlib.md5(out).digest() != e.md5:
        raise ISError("MD5 differs")
    return bytes(out)


def _read_old(f, base: int, volume_size: int, e: FileEntry) -> bytes:
    """The older layout: raw deflate chunks separated by ``00 00 ff ff``."""
    r = VolumeReader(f, base, e, volume_size)
    raw = r.read(r.left)
    out = bytearray()
    pos = 0
    while pos < len(raw) and len(out) < e.expanded:
        end = raw.find(END_OF_CHUNK, pos)
        while end != -1 and end + 4 < len(raw) and raw[end + 4] & 1:
            end = raw.find(END_OF_CHUNK, end + 4)  # the marker occurs inside the chunk
        if end < 0:
            end = len(raw)
        try:
            out += zlib.decompressobj(-15).decompress(raw[pos:end] + END_OF_CHUNK, 1 << 20)
        except zlib.error as ex:
            raise ISError(f"chunk does not inflate: {ex}") from ex
        pos = end + 4
        if len(out) > e.expanded:
            raise ISError("more data than the expanded size")
    return bytes(out)


def volume_header(f, off: int, major: int) -> dict[str, int] | None:
    """data offset and first / last file index of a volume (versions up to 5 place files by index)."""
    size = 40 if major <= 5 else 64
    raw = read_at(f, off + 20, size)
    if len(raw) < size:
        return None
    v = struct.unpack_from("<10I" if major <= 5 else "<16I", raw, 0)
    return {"data_offset": v[0], "first": v[2], "last": v[3], "size": size}


def holds_data(hdr: Header, volume_size: int, vh: dict | None) -> bool:
    """True when at least one file's bytes lie inside this volume, outside the descriptor."""
    lo = 20 + (vh["size"] if vh else 40)
    d0, d1 = hdr.desc_off, hdr.desc_off + hdr.desc_size
    for e in hdr.files:
        if e.offset >= lo and e.offset + e.stored <= volume_size and not d0 <= e.offset < d1 and e.name:
            return True
    return False


def emit(f, base: int, volume_size: int, hdr: Header, ctx, *, this_volume: int = 1, has_data: bool = True
         ) -> tuple[int, int]:
    """Extract (or, without data, list) the files of ``hdr`` from the volume ``f``. Returns (read, unread)."""
    vh = volume_header(f, base, hdr.major) if has_data else None
    ok = bad = 0
    for e in hdr.files:
        ctx.check()
        if e.flags & FILE_INVALID or not e.name or not e.offset:
            continue
        rel = hdr.rel_path(e) or f"file_{e.index:06d}"
        local = has_data and not e.flags & FILE_SPLIT and not e.link_flags & 1
        if local and hdr.major <= 5 and vh is not None and vh["last"] and not vh["first"] <= e.index <= vh["last"]:
            local = False
        if local and hdr.major > 5 and e.volume != this_volume:
            local = False
        if not local:
            ctx.add_other(rel, "installshield-file-in-other-volume")
            bad += 1
            continue
        try:
            data = read_file(f, base, volume_size, e, ctx.budget.file_room()[0], hdr.major)
        except (ISError, struct.error, zlib.error) as ex:
            ctx.warn(f"{rel}: {ex}")
            ctx.add_other(rel, "installshield-file-unreadable")
            bad += 1
            continue
        ctx.add_file(rel, data, meta={"installshield_file_index": e.index})
        ok += 1
    return ok, bad


def load_header(f, offset: int, size: int) -> Header:
    head = read_at(f, offset, 20)
    if len(head) < 20 or head[:4] != MAGIC:
        raise ISError("not an InstallShield cabinet")
    version, _vi, doff, dsize = struct.unpack_from("<IIII", head, 4)
    if version >> 24 not in (0, 1, 2, 4) or doff >= 1 << 31:
        raise ISError("implausible version or offset")
    if not dsize:
        return Header(head)
    first = read_at(f, offset, min(size - offset, doff + 0x300))
    need = Header.needed(first) if len(first) >= doff + 0x30 else doff + dsize
    need = max(len(first), min(need, MAX_HEADER, size - offset))
    return Header(first if need <= len(first) else read_at(f, offset, need))


class InstallShield(Handler):
    name = "installshield"
    magics = [(0, MAGIC)]
    is_filesystem = False
    carvable = False
    priority = 30

    def probe(self, f, offset, size):
        head = read_at(f, offset, 20)
        if len(head) < 20 or head[:4] != MAGIC:
            return None
        ver, _vi, doff = struct.unpack_from("<III", head, 4)
        if ver >> 24 not in (0, 1, 2, 4) or doff >= 1 << 31:
            return None
        return self.match(offset, size - offset, version=hex(ver))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            try:
                hdr = load_header(f, offset, size)
            except ISError as e:
                raise NotThisFormat(str(e)) from e
            ctx.meta["installer_format"] = "installshield"
            ctx.meta["installshield_version_word"] = hex(hdr.version)
            ctx.meta["installshield_major"] = hdr.major
            if not hdr.desc_size:
                ctx.warn("InstallShield data volume without descriptor (the header is in data1.hdr): contents unread")
                ctx.add_other("members", "installshield-volume-unread")
                return
            try:
                hdr.parse()
            except (ISError, struct.error) as e:
                ctx.warn(f"InstallShield cabinet (version {hdr.version:#x}): descriptor not decoded ({e}); contents unread")
                ctx.add_other("members", "installshield-cabinet-unread")
                return
            ctx.meta.update(installshield_files=len(hdr.files), installshield_groups=len(hdr.groups))
            vh = volume_header(f, offset, hdr.major)
            has_data = holds_data(hdr, size - offset, vh)
            if not has_data:
                ctx.warn("InstallShield header only: the files are in the .cab volumes; names listed, contents unread")
            ok, bad = emit(f, offset, size - offset, hdr, ctx, has_data=has_data)
            ctx.meta["installshield_extracted"] = ok
            if bad:
                ctx.meta["installshield_unread"] = bad
                ctx.warn(f"InstallShield: {bad} files are not readable from this cabinet")


HANDLERS = [InstallShield]
