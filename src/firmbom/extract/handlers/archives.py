"""Archive formats: zip (jar/apk/apex), tar, cpio (newc/crc/odc/binary), ar (deb, static libs)."""

from __future__ import annotations

import copy
import io
import os
import stat
import struct
import tarfile
import zipfile

from ..base import ExtractContext, Handler, Match, NotThisFormat, Window, read_at
from ..blockimg import synthesize as synthesize_block_images
from . import cod_zipmethods, cod_zipscan


def _zip_name(zi: zipfile.ZipInfo) -> str:
    """A member's name. Without the UTF-8 flag (general purpose bit 11) zipfile decodes the name as CP437, which
    maps every byte, so the raw bytes are recovered from it. As Info-ZIP and unblob do, strict UTF-8 is used when
    those bytes are valid UTF-8, and CP437 otherwise."""
    name = zi.filename
    if zi.flag_bits & 0x800:
        return name
    try:
        return name.encode("cp437").decode("utf-8")
    except UnicodeError:
        return name


def _headers_agree(zf: zipfile.ZipFile, n: int = 3) -> bool:
    """The first members' local headers sit where the directory says and carry the directory's names."""
    for zi in zf.infolist()[:n]:
        zf.fp.seek(zi.header_offset)
        h = zf.fp.read(30)
        if len(h) < 30 or h[:4] != b"PK\x03\x04":
            return False
        nlen = struct.unpack_from("<H", h, 26)[0]
        if zf.fp.read(nlen) != zi.orig_filename.encode("utf-8" if zi.flag_bits & 0x800 else "cp437", "replace"):
            return False
    return True


def _end_record_window(f, start: int, length: int | None) -> int | None:
    """Window length that makes ``zipfile`` find the right end record. zipfile takes the last end-record signature (``PK`` 05 06) of the final 64 KiB, so an
    archive comment that itself contains that signature hides the real record (no member is listed). When the tail holds
    several candidates and one of them is exactly the record whose comment length reaches the end of the data, the window
    is cut to that record's 22 bytes (the comment is not needed); otherwise the length is returned as it was."""
    f.seek(0, os.SEEK_END)
    end = f.tell() if length is None else start + length
    tail_at = max(start, end - (65535 + 22))
    tail = read_at(f, tail_at, end - tail_at)
    if tail.count(b"PK\x05\x06") < 2:
        return length
    i = tail.rfind(b"PK\x05\x06")
    last = i
    while i != -1:
        if i + 22 <= len(tail) and i + 22 + struct.unpack_from("<H", tail, i + 20)[0] == len(tail):
            if i == last:
                return length
            return tail_at + i + 22 - start
        i = tail.rfind(b"PK\x05\x06", 0, i)
    return length

def _open_zip(f, offset: int, length: int | None) -> zipfile.ZipFile:
    """The archive at ``offset``. A zip with bytes in front of it (a self-extractor stub, a comment) comes either with
    directory offsets counted from its own start (plain concatenation) or from the start of the file (Info-ZIP's
    ``zip -A``): the window is tried from the archive's start first and, when the headers do not sit where the
    directory says, from the start of the file."""
    last: Exception | None = None
    starts = (offset, 0) if offset > 0 else (offset,)
    for start in starts:
        wlen = None if length is None else length + (offset - start)
        wlen = _end_record_window(f, start, wlen)
        w = io.BufferedReader(Window(f, start, wlen), 1 << 16)
        try:
            zf = zipfile.ZipFile(w)
        except (zipfile.BadZipFile, NotImplementedError) as e:  # a central directory naming zip version 8.4 is not zip
            last = e
            continue
        if starts[-1] == start or _headers_agree(zf):
            return zf
    raise NotThisFormat(str(last) if last else "not a zip")


def _zip64_consistent(f, at: int, start: int) -> bool:
    """Whether the end record at ``at`` closes the zip64 archive that begins at ``start``: its locator (20 bytes before) names a
    zip64 end record, which names a central directory that ends where that record begins, and whose first entry's local header
    is at the archive start. Offsets are counted from the archive start (concatenation) or from the start of the file
    (Info-ZIP ``zip -A``), as in the 32-bit case."""
    if at < start + 20 + 56:
        return False
    loc = read_at(f, at - 20, 20)
    if len(loc) != 20 or loc[:4] != b"PK\x06\x07":
        return False
    disk, z64off, ndisks = struct.unpack_from("<IQI", loc, 4)
    if disk != 0 or ndisks > 1:
        return False
    for base in dict.fromkeys((start, 0)):
        zpos = base + z64off
        if not start <= zpos <= at - 20 - 56:
            continue
        rec = read_at(f, zpos, 56)
        if len(rec) != 56 or rec[:4] != b"PK\x06\x06":
            continue
        rec_size, = struct.unpack_from("<Q", rec, 4)
        _ver, _need, d0, d1, n_here, n_total, cd_size, cd_off = struct.unpack_from("<HHIIQQQQ", rec, 12)
        if d0 != 0 or d1 != 0 or n_here != n_total or n_total == 0 or rec_size < 44 or zpos + 12 + rec_size != at - 20:
            continue
        if base + cd_off + cd_size != zpos:
            continue
        first = read_at(f, base + cd_off, 46)
        if len(first) != 46 or first[:4] != b"PK\x01\x02":
            continue
        if base == start:
            return True  # offsets counted from the archive start: the directory sitting where its end record says is the proof
        if base + struct.unpack_from("<I", first, 42)[0] == start:  # counted from the file start: the first entry names this start
            return True
    return False


class Zip(Handler):
    name = "zip"
    magics = [(0, b"PK\x03\x04")]
    is_filesystem = True
    priority = 60

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 30)
        if len(hdr) < 30:
            return None
        ver, flags, method = struct.unpack_from("<HHH", hdr, 4)
        nlen, xlen = struct.unpack_from("<HH", hdr, 26)
        if ver & 0xFF > 100 or method not in (0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 14, 93, 95, 98, 99) or nlen == 0 or nlen > 4096:
            return None
        return self.match(offset, None)

    def measure(self, f, offset, size):
        """Length of a zip starting at ``offset``: up to the end-of-central-directory record that is consistent
        with the start (central directory offset + size == its own position), so that a carved zip is one
        archive and not one match per local file header."""
        pos, chunk = offset, 1 << 20
        limit = min(size, offset + (1 << 31))
        while pos < limit:
            buf = read_at(f, pos, chunk + 22)
            if len(buf) < 22:
                return None
            i = buf.find(b"PK\x05\x06")
            while i != -1 and i + 22 <= len(buf):
                cd_size, cd_off, clen = struct.unpack_from("<IIH", buf, i + 12)
                at = pos + i
                if cd_off != 0xFFFFFFFF and at - offset == cd_off + cd_size and at + 22 + clen <= size:
                    return at + 22 + clen - offset
                # offsets counted from the start of the file (zip -A on a stub): the first directory record names
                # this archive's start as its first local header
                if offset and cd_off != 0xFFFFFFFF and at == cd_off + cd_size and at + 22 + clen <= size:
                    first = read_at(f, cd_off, 46)
                    if len(first) == 46 and first[:4] == b"PK\x01\x02" and struct.unpack_from("<I", first, 42)[0] == offset:
                        return at + 22 + clen - offset
                if (cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF or struct.unpack_from("<H", buf, i + 10)[0] == 0xFFFF) \
                        and at + 22 + clen <= size and _zip64_consistent(f, at, offset):
                    return at + 22 + clen - offset
                i = buf.find(b"PK\x05\x06", i + 1)
            pos += chunk
        return None

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            try:
                zf = _open_zip(f, offset, length)
            except NotThisFormat:
                # no usable central directory (a cut or damaged file): the members are read from their local headers
                end = os.path.getsize(src) if length is None else offset + length
                ctx.meta["archive_kind"] = "zip"
                if not cod_zipscan.scan(f, offset, end, ctx):
                    raise
                ctx.warn("zip central directory missing or damaged: members read from the local file headers")
                return
            names = {_zip_name(zi) for zi in zf.infolist()}
            kind = "zip"
            if "AndroidManifest.xml" in names:
                kind = "apex" if "apex_payload.img" in names else "apk"
            elif "META-INF/MANIFEST.MF" in names:
                kind = "jar"
            elif any(n.startswith("Payload/") and ".app/" in n for n in names):
                kind = "ipa"  # an iOS app archive: Payload/<name>.app/ holds the bundle and its frameworks
            elif "BundleConfig.pb" in names or any(n.endswith("/manifest/AndroidManifest.xml") for n in names):
                kind = "aab"  # an Android App Bundle: per-module protobuf manifests, no root AndroidManifest.xml
            elif "toc.pb" in names and any(n.endswith(".apk") for n in names):
                kind = "apks"  # a split APK set (bundletool output): the splits are ordinary APKs
            elif "manifest.json" in names and any(n.endswith(".apk") for n in names):
                kind = "xapk"  # an XAPK bundle: APKs plus a manifest.json naming the package and version
            elif ("payload.bin" in names and "META-INF/com/android/metadata" in names) or any(
                    n.endswith(".transfer.list") for n in names):
                kind = "android-ota"
            ctx.meta["archive_kind"] = kind
            enc = 0
            overlap = cod_zipmethods.overlapping(zf.infolist())
            for zi in zf.infolist():
                ctx.check()
                name = _zip_name(zi)
                if id(zi) in overlap:
                    ctx.warn(f"skipped {name}: its local header lies inside the data of {overlap[id(zi)]!r} "
                             "(overlapping zip entries)")
                    continue
                mode = (zi.external_attr >> 16) or None
                if zi.is_dir():
                    ctx.add_dir(name, mode=mode)
                    continue
                if mode and stat.S_ISLNK(mode):
                    try:
                        # a link target is a path: read no more than one (a 256 MiB "target" is a bomb)
                        with zf.open(zi) as member:
                            ctx.add_symlink(name, member.read(4096))
                    except Exception:  # noqa: BLE001
                        ctx.add_other(name, "symlink?")
                    continue
                if zi.flag_bits & 0x1:
                    enc += 1
                    ctx.add_other(name, "encrypted")
                    continue
                # the same ratio guard as every container (rejected here, before the member is read)
                if zi.compress_size and zi.file_size > ctx.budget.ratio_cap(zi.compress_size):
                    ctx.warn(f"skipped {name}: compression ratio too high (ratio budget)")
                    continue
                try:
                    with zf.open(zi) as member:
                        ctx.add_file(name, member, mode=mode)
                except NotImplementedError as e:
                    try:  # a method zipfile lacks: the cod_zipmethods decoders, checked against size and CRC-32
                        ctx.add_file(name, cod_zipmethods.member(zf.fp, zi, ctx.budget.file_room()[0], ctx.check), mode=mode)
                    except cod_zipmethods.MemberError as e2:
                        ctx.warn(f"{name}: {e} ({e2})")
                        ctx.add_other(name, "unsupported-compression")
                except (zipfile.BadZipFile, EOFError, OSError, ValueError) as e:
                    if "differ" in str(e) and self._read_renamed(ctx, zf, zi, name, mode):
                        continue
                    ctx.warn(f"{name}: {e}")
            if enc:
                ctx.warn(f"{enc} encrypted members not extracted")
            synthesize_block_images(ctx)


    @staticmethod
    def _read_renamed(ctx, zf, zi, name, mode) -> bool:
        """A member whose local header names another file than the central directory (python refuses it): read it with
        the local header's name and keep the central directory's name, as the other extractors do."""
        try:
            zf.fp.seek(zi.header_offset)
            hdr = zf.fp.read(30)
            nlen = struct.unpack_from("<H", hdr, 26)[0]
            local = zf.fp.read(nlen)
            alt = copy.copy(zi)
            alt.orig_filename = local.decode("cp437" if not zi.flag_bits & 0x800 else "utf-8", "replace")
            with zf.open(alt) as member:
                ctx.add_file(name, member, mode=mode)
            ctx.warn(f"{name}: the local header says {alt.orig_filename!r}; kept the central directory name")
            return True
        except (zipfile.BadZipFile, EOFError, OSError, ValueError, struct.error, NotImplementedError):
            return False


class Tar(Handler):
    name = "tar"
    magics = [(257, b"ustar")]
    is_filesystem = True
    priority = 55
    zero_probe = True  # a v7 tar has no "ustar" magic: at offset 0 the header checksum has to carry the identification

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 512)
        if len(hdr) < 512:
            return None
        try:
            chk = int(hdr[148:156].split(b"\x00")[0].strip() or b"0", 8)
        except ValueError:
            return None
        calc = sum(hdr[:148]) + 8 * 32 + sum(hdr[156:])
        if chk != calc:
            return None
        if hdr[257:262] != b"ustar":
            # no magic: a name that is printable text, octal mode and size fields, and a checksum that is not the sum
            # of a zero-ish block
            name = hdr[:100].split(b"\x00")[0]
            if not name or any(c < 32 or c == 127 for c in name):
                return None
            if not all(c in b"01234567 \x00" for c in hdr[100:108] + hdr[124:136]) or not hdr[124:136].strip(b"\x00 "):
                return None
        return self.match(offset, None)

    def measure(self, f, offset, size):
        """Length of a tar starting at ``offset``: walk the headers (checksummed) to the end-of-archive blocks."""
        pos, steps = offset, 0
        while pos + 512 <= size and steps < 2_000_000:
            hdr = read_at(f, pos, 512)
            if len(hdr) < 512:
                return None
            if not any(hdr):
                # end of archive: this and the following zero blocks, through the zero padding that fills the
                # last record (tar writes whole records of 20 blocks, 10240 bytes): the archive owns that padding
                end = pos + 512
                while end + 512 <= size and end - offset < _align(pos - offset + 1024, 10240) \
                        and not any(read_at(f, end, 512)):
                    end += 512
                return end - offset
            try:
                chk = int(hdr[148:156].split(b"\x00")[0].strip() or b"0", 8)
            except ValueError:
                return (pos - offset) or None
            if chk != sum(hdr[:148]) + 8 * 32 + sum(hdr[156:]):
                return (pos - offset) or None
            raw = hdr[124:136]
            try:
                if raw[0] & 0x80:  # GNU base-256 size
                    n = int.from_bytes(bytes([raw[0] & 0x7F]) + raw[1:], "big")
                else:
                    n = int(raw.split(b"\x00")[0].strip() or b"0", 8)
            except ValueError:
                return (pos - offset) or None
            data = 0 if hdr[156:157] in (b"1", b"2", b"3", b"4", b"5", b"6") else (n + 511) // 512 * 512
            pos += 512 + data
            steps += 1
        return min(pos, size) - offset or None

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            w = io.BufferedReader(Window(f, offset, length), 1 << 16)
            try:
                tf = tarfile.open(fileobj=w, mode="r:", errorlevel=0)
            except tarfile.TarError as e:
                raise NotThisFormat(str(e))
            try:
                for ti in tf:
                    ctx.check()
                    # the member's modification time: package builds stamp each release's files with its own
                    mt = {"mtime": int(ti.mtime)} if isinstance(ti.mtime, (int, float)) and ti.mtime > 0 else {}
                    if ti.isdir():
                        ctx.add_dir(ti.name, mode=ti.mode)
                    elif ti.issym():
                        ctx.add_symlink(ti.name, ti.linkname, mode=ti.mode, meta=mt)
                    elif ti.islnk():
                        try:
                            fo = tf.extractfile(ti)
                        except (KeyError, tarfile.TarError):
                            fo = None
                        if fo is None:
                            ctx.add_symlink(ti.name, "/" + ti.linkname.lstrip("/"), meta=mt)
                        else:
                            ctx.add_file(ti.name, fo, mode=ti.mode, meta=mt)
                    elif ti.isfile():
                        fo = tf.extractfile(ti)
                        rel = ctx.add_file(ti.name, fo if fo is not None else b"", mode=ti.mode, meta=mt)
                        if ctx.entries[rel].size != ti.size:
                            ctx.warn(f"{ti.name}: {ctx.entries[rel].size} of {ti.size} bytes present (archive cut short)")
                    else:
                        ctx.add_other(ti.name, "device" if (ti.ischr() or ti.isblk()) else "fifo", mode=ti.mode)
            except tarfile.TarError as e:
                ctx.warn(f"tar stream ended early: {e}")
            ctx.consumed = getattr(tf, "offset", None)
            tail = read_at(f, offset + ctx.consumed, 512) if ctx.consumed is not None else b""
            if tail and not any(tail):
                pass  # the end-of-archive blocks (or zero padding) follow the last member
            elif not ctx.warnings:
                ctx.warn("tar archive ends without its end-of-archive blocks; it may be cut short")
            synthesize_block_images(ctx)


_CPIO_TYPES = frozenset({stat.S_IFIFO, stat.S_IFCHR, stat.S_IFDIR, stat.S_IFBLK, stat.S_IFREG, stat.S_IFLNK,
                         stat.S_IFSOCK})


def _cpio_entry_ok(f, name_off: int, mode: int, namesize: int, filesize: int, avail: int, high: bool = False) -> bool:
    """A first odc/binary cpio header is real only with a file type, a size that fits and a printable
    NUL-terminated name: a two-byte magic alone turns up all over compiled code. The trailer entry
    ("TRAILER!!!", mode 0) is accepted too. ``high``: bytes above 127 are allowed in the name (a legacy code page; the\n    seventy digits of an odc header are evidence enough)."""
    if not 2 <= namesize <= 4096 or filesize > avail:
        return False
    name = read_at(f, name_off, namesize)
    if len(name) != namesize or name[-1:] != b"\x00" or not all(32 <= c < 127 or (high and c > 127) for c in name[:-1]):
        return False
    return stat.S_IFMT(mode & 0xFFFF) in _CPIO_TYPES or (mode == 0 and name[:-1] == b"TRAILER!!!")


class Cpio(Handler):
    name = "cpio"
    magics = [(0, b"070701"), (0, b"070702"), (0, b"070707"), (0, b"\xc7\x71"), (0, b"\x71\xc7")]
    is_filesystem = True
    priority = 55

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 110)
        if hdr[:6] in (b"070701", b"070702"):
            try:
                _num(hdr[6:110], 16)
                namesize = _num(hdr[94:102], 16)
                filesize = _num(hdr[54:62], 16)
            except ValueError:
                return None
            if not 2 <= namesize <= 4096 or filesize > size - offset:
                return None
            name = read_at(f, offset + 110, namesize)
            # the name must be NUL-terminated printable text (rejects "070701" inside other data)
            if len(name) != namesize or name[-1:] != b"\x00" or not all(32 <= c < 127 or c > 127 for c in name[:-1]):
                return None
        elif hdr[:6] == b"070707":
            try:
                _num(hdr[6:76], 8)
                mode, namesize, filesize = _num(hdr[18:24], 8), _num(hdr[59:65], 8), _num(hdr[65:76], 8)
            except ValueError:
                return None
            if not _cpio_entry_ok(f, offset + 76, mode, namesize, filesize, size - offset, high=True):
                return None
        elif hdr[:2] in (b"\xc7\x71", b"\x71\xc7"):
            if len(hdr) < 26:
                return None
            e = "<" if hdr[:2] == b"\xc7\x71" else ">"
            mode = struct.unpack_from(e + "H", hdr, 6)[0]
            namesize = struct.unpack_from(e + "H", hdr, 20)[0]
            hi, lo = struct.unpack_from(e + "HH", hdr, 22)
            if not _cpio_entry_ok(f, offset + 26, mode, namesize, (hi << 16) | lo, size - offset):
                return None
        else:
            return None
        return self.match(offset, None)

    @staticmethod
    def measure(f, offset: int, size: int) -> int | None:
        """Where a carved archive ends: walk the member headers (data is skipped) to the TRAILER!!! entry, or to
        the last whole member when a header stops making sense. Each member starts with the magic, so without
        this the carver would end the archive at its own second member."""
        pos, count = offset, 0
        while pos < size and count < 1_000_000:
            hdr = read_at(f, pos, 110)
            if hdr[:6] in (b"070701", b"070702"):
                try:
                    filesize, namesize = _num(hdr[54:62], 16), _num(hdr[94:102], 16)
                except ValueError:
                    break
                name_off, data_off = pos + 110, offset + _align(pos - offset + 110 + namesize, 4)
                nxt = offset + _align(data_off - offset + filesize, 4)
            elif hdr[:6] == b"070707":
                try:
                    namesize, filesize = _num(hdr[59:65], 8), _num(hdr[65:76], 8)
                except ValueError:
                    break
                name_off = pos + 76
                nxt = name_off + namesize + filesize
            elif hdr[:2] in (b"\xc7\x71", b"\x71\xc7") and len(hdr) >= 26:
                e = "<" if hdr[:2] == b"\xc7\x71" else ">"
                namesize = struct.unpack_from(e + "H", hdr, 20)[0]
                hi, lo = struct.unpack_from(e + "HH", hdr, 22)
                name_off = pos + 26
                nxt = offset + _align(_align(name_off - offset + namesize, 2) + ((hi << 16) | lo), 2)
            else:
                break
            if not 1 <= namesize <= _CPIO_MAX_NAME or nxt > size:
                break
            count += 1
            pos = nxt
            if namesize == 11 and read_at(f, name_off, 11) == b"TRAILER!!!\x00":
                return pos - offset
        return (pos - offset) if count else None

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            pos = offset
            count = 0
            closed = False  # the last archive ended with its TRAILER!!! entry
            # newc/crc hard links: the data of an inode with nlink > 1 is stored once, on the LAST name of the
            # group; the earlier names carry filesize 0. ``waiting`` holds those names until their data shows up
            # (or the archive ends, when the group is empty); ``carried`` maps a group to its data's location.
            waiting: dict[tuple[int, int, int], list[tuple[str, int]]] = {}
            carried: dict[tuple[int, int, int], tuple[int, int]] = {}

            def flush_waiting() -> None:
                for alias, amode in (x for group in waiting.values() for x in group):
                    ctx.add_file(alias, b"", mode=amode)
                waiting.clear()

            while pos < end:
                ctx.check()
                f.seek(pos)
                magic = f.read(6)
                link = None  # (dev major, dev minor, inode) of a newc/crc member with nlink > 1
                if magic in (b"070701", b"070702"):
                    hdr = magic + f.read(104)
                    try:
                        fields = [_num(hdr[6 + i * 8: 14 + i * 8], 16) for i in range(13)]
                    except ValueError:
                        ctx.warn(f"bad cpio header at {pos - offset}")
                        break
                    mode, filesize, namesize = fields[1], fields[6], fields[11]
                    if namesize > _CPIO_MAX_NAME:
                        ctx.warn(f"cpio name of {namesize} bytes at {pos - offset}")
                        break
                    name = f.read(namesize)[:-1]
                    data_off = offset + _align(pos - offset + 110 + namesize, 4)
                    nxt = offset + _align(data_off - offset + filesize, 4)
                    if fields[4] > 1:
                        link = (fields[7], fields[8], fields[0])
                elif magic == b"070707":
                    hdr = magic + f.read(70)
                    try:
                        mode = _num(hdr[18:24], 8)
                        namesize = _num(hdr[59:65], 8)
                        filesize = _num(hdr[65:76], 8)
                    except ValueError:
                        ctx.warn(f"bad cpio header at {pos - offset}")
                        break
                    name = f.read(min(namesize, _CPIO_MAX_NAME))[:-1]
                    data_off = pos + 76 + namesize
                    nxt = data_off + filesize
                elif magic[:2] in (b"\xc7\x71", b"\x71\xc7"):
                    e = "<" if magic[:2] == b"\xc7\x71" else ">"
                    hdr = magic + f.read(20)
                    mode = struct.unpack_from(e + "H", hdr, 6)[0]
                    namesize = struct.unpack_from(e + "H", hdr, 20)[0]
                    hi, lo = struct.unpack_from(e + "HH", hdr, 22)
                    filesize = (hi << 16) | lo
                    name = f.read(namesize)[:-1]
                    data_off = offset + _align(pos - offset + 26 + namesize, 2)
                    nxt = offset + _align(data_off - offset + filesize, 2)
                else:
                    # Kernel initramfs images pad with zeros between concatenated archives, sometimes by more
                    # than a page: skip the whole zero run (bounded by the region) and look for another header.
                    skipped = _zero_run(f, pos, end, ctx)
                    if skipped >= 4 and pos + (skipped & ~3) < end:
                        pos += skipped & ~3
                        continue
                    if count == 0:
                        raise NotThisFormat("bad cpio header")
                    break
                if name == b"TRAILER!!!":
                    flush_waiting()
                    pos = nxt
                    closed = True
                    # another archive may follow (early microcode + initramfs)
                    continue
                if data_off + filesize > end:
                    ctx.warn(f"truncated member {name!r}")
                    closed = True  # warned already
                    break
                count += 1
                closed = False
                ftype = stat.S_IFMT(mode & 0xFFFF)  # stat.S_IFMT raises OverflowError for wider values (Windows)
                if link is not None and ftype == stat.S_IFREG:
                    if filesize > 0 and link not in carried:
                        carried[link] = (data_off, filesize)
                        for alias, amode in waiting.pop(link, []):
                            f.seek(data_off)
                            ctx.add_file(alias, f, length=filesize, mode=amode)
                    elif filesize == 0 and link not in carried:
                        waiting.setdefault(link, []).append((name, mode))
                        pos = nxt
                        continue
                    elif filesize == 0:
                        d_off, d_size = carried[link]
                        f.seek(d_off)
                        ctx.add_file(name, f, length=d_size, mode=mode)
                        pos = nxt
                        continue
                if ftype == stat.S_IFDIR:
                    ctx.add_dir(name, mode=mode)
                elif ftype == stat.S_IFLNK:
                    f.seek(data_off)
                    ctx.add_symlink(name, f.read(min(filesize, 4096)), mode=mode)
                elif ftype == stat.S_IFREG or ftype == 0:
                    f.seek(data_off)
                    ctx.add_file(name, f, length=filesize, mode=mode)
                else:
                    ctx.add_other(name, "device", mode=mode)
                pos = nxt
            flush_waiting()  # hard-link groups whose data never came: empty files
            ctx.consumed = pos - offset
            if count == 0:
                raise NotThisFormat("empty cpio")
            if not closed:
                # the listing stopped before the archive's end marker: entries after this point may be missing
                ctx.warn(f"cpio archive stops without its TRAILER!!! entry at {pos - offset}; listing may be incomplete")


def _num(b: bytes, base: int) -> int:
    """A header field of digits only: int() would also take signs, blanks and underscores (a negative mode or size)."""
    if not b or b.translate(None, b"01234567" if base == 8 else b"0123456789abcdefABCDEF"):
        raise ValueError("not a number")
    return int(b, base)


def _align(x: int, a: int) -> int:
    return (x + a - 1) & ~(a - 1)


_CPIO_MAX_NAME = 1 << 16  # PATH_MAX is 4096; a longer name field is a corrupt header
MAX_AR_LONGNAMES = 64 << 20  # an ar "//" table is read whole; its size comes from the header


def _zero_run(f, pos: int, end: int, ctx=None, chunk: int = 1 << 16) -> int:
    """Length of the run of zero bytes at ``pos`` (up to ``end``)."""
    n = 0
    f.seek(pos)
    while pos + n < end:
        if ctx is not None:
            ctx.check()
        b = f.read(min(chunk, end - pos - n))
        if not b:
            break
        s = len(b) - len(b.lstrip(b"\x00"))
        n += s
        if s < len(b):
            break
    return n


class Ar(Handler):
    name = "ar"
    magics = [(0, b"!<arch>\n")]
    is_filesystem = False
    priority = 50

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 68)
        if len(hdr) < 68 or hdr[66:68] != b"`\n":
            return None
        # the first member header (16 name, 12 date, 6 uid, 6 gid, 8 mode, 10 size): the numeric fields are decimal
        # (or octal for the mode), blank-padded; this keeps a carve from taking any "!<arch>" string inside data
        if not all(hdr[a:b].strip().isdigit() or not hdr[a:b].strip() for a, b in ((24, 36), (36, 42), (42, 48),
                                                                                    (48, 56), (56, 66))):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            pos = offset + 8
            longnames = b""
            while pos + 60 <= end:
                ctx.check()
                f.seek(pos)
                hdr = f.read(60)
                if hdr[58:60] != b"`\n":
                    break
                name = hdr[:16].rstrip()
                field = hdr[48:58].strip() or b"0"
                if not field.isdigit():  # a size is unsigned decimal; "-60" would step backwards forever
                    ctx.warn(f"bad member size {field!r} at {pos - offset}")
                    break
                sz = int(field)
                data_off = pos + 60
                if data_off + sz > end:
                    ctx.warn(f"truncated member {name!r}")
                    break
                next_pos = data_off + sz + (sz & 1)
                if name == b"//":
                    if sz > MAX_AR_LONGNAMES:
                        ctx.warn(f"long-name table of {sz} bytes is over {MAX_AR_LONGNAMES}; names kept short")
                    else:
                        longnames = f.read(sz)
                elif name in (b"/", b"/SYM64/", b"__.SYMDEF", b"__.SYMDEF SORTED"):
                    pass
                else:
                    if name.startswith(b"/") and name[1:].isdigit() and longnames:
                        i = int(name[1:])
                        j = longnames.find(b"/\n", i)
                        name = longnames[i:j if j != -1 else None]
                    elif name.startswith(b"#1/"):  # BSD long name
                        if not name[3:].isdigit() or int(name[3:]) > sz:
                            ctx.warn(f"bad BSD long name {name!r}")
                            break
                        nl = int(name[3:])
                        name = f.read(nl).rstrip(b"\x00")
                        data_off += nl
                        sz -= nl
                    name = name.rstrip(b"/")
                    f.seek(data_off)
                    ctx.add_file(name or b"member", f, length=sz)
                pos = next_pos
            ctx.consumed = pos - offset


class Asar(Handler):
    """Electron app archive (app.asar): Chromium Pickle {u32 4, u32 header pickle size} then the header
    pickle {u32 payload size, u32 JSON length, JSON}; file data follows at 8 + header pickle size. The JSON
    tree nests {"files": {...}} for directories, {"size", "offset" (string)} for files, {"link"} for links;
    "unpacked" files live in app.asar.unpacked next to the archive."""
    name = "asar"
    magics = [(0, b"\x04\x00\x00\x00")]
    is_filesystem = True
    carvable = False
    priority = 50
    MAX_HEADER = 64 << 20

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 24)
        if len(hdr) < 24:
            return None
        one, hsize, payload, jlen = struct.unpack_from("<4I", hdr)
        if one != 4 or not (jlen + 8 <= hsize <= self.MAX_HEADER) or payload + 4 != hsize or hdr[16:24] != b'{"files"':
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        import json

        with open(src, "rb") as f:
            one, hsize, _payload, jlen = struct.unpack("<4I", read_at(f, offset, 16))
            try:
                tree = json.loads(read_at(f, offset + 16, jlen).decode("utf-8"))
            except (ValueError, UnicodeDecodeError) as e:
                raise NotThisFormat(f"asar header: {e}")
            base = offset + 8 + hsize
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)  # data past the file is "outside"
            stack = [("", tree)]
            while stack:
                ctx.check()
                prefix, node = stack.pop()
                files = node.get("files") if isinstance(node, dict) else None
                if not isinstance(files, dict):
                    continue
                for name in sorted(files, reverse=True):
                    e = files[name]
                    path = f"{prefix}/{name}" if prefix else name
                    if not isinstance(e, dict) or "/" in name or name in ("", ".", ".."):
                        continue
                    if "files" in e:
                        ctx.add_dir(path)
                        stack.append((path, e))
                    elif "link" in e:
                        ctx.add_symlink(path, str(e["link"]))
                    elif e.get("unpacked"):
                        ctx.add_other(path, "asar-unpacked")
                    else:
                        try:
                            sz, off = int(e.get("size", 0)), int(e.get("offset", 0))
                        except (TypeError, ValueError):
                            continue
                        if sz < 0 or off < 0 or base + off + sz > end:
                            ctx.warn(f"{path}: outside the archive")
                            continue
                        f.seek(base + off)
                        ctx.add_file(path, f, length=sz)


HANDLERS = [Zip, Tar, Cpio, Ar, Asar]
