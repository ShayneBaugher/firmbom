"""Archive formats: zip (jar/apk/apex), tar, cpio (newc/crc/odc/binary), ar (deb, static libs)."""

from __future__ import annotations

import io
import stat
import struct
import tarfile
import zipfile

from ..base import ExtractContext, Handler, Match, NotThisFormat, Window, read_at
from ..blockimg import synthesize as synthesize_block_images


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
        if ver > 100 or method not in (0, 1, 6, 8, 9, 12, 14, 93, 95, 98, 99) or nlen == 0 or nlen > 4096:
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
                i = buf.find(b"PK\x05\x06", i + 1)
            pos += chunk
        return None

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            w = io.BufferedReader(Window(f, offset, length), 1 << 16)
            try:
                zf = zipfile.ZipFile(w)
            except zipfile.BadZipFile as e:
                raise NotThisFormat(str(e))
            names = set(zf.namelist())
            kind = "zip"
            if "AndroidManifest.xml" in names:
                kind = "apex" if "apex_payload.img" in names else "apk"
            elif "META-INF/MANIFEST.MF" in names:
                kind = "jar"
            elif ("payload.bin" in names and "META-INF/com/android/metadata" in names) or any(
                    n.endswith(".transfer.list") for n in names):
                kind = "android-ota"
            ctx.meta["archive_kind"] = kind
            enc = 0
            for zi in zf.infolist():
                ctx.check()
                mode = (zi.external_attr >> 16) or None
                if zi.is_dir():
                    ctx.add_dir(zi.filename, mode=mode)
                    continue
                if mode and stat.S_ISLNK(mode):
                    try:
                        ctx.add_symlink(zi.filename, zf.read(zi)[:4096])
                    except Exception:  # noqa: BLE001
                        ctx.add_other(zi.filename, "symlink?")
                    continue
                if zi.flag_bits & 0x1:
                    enc += 1
                    ctx.add_other(zi.filename, "encrypted")
                    continue
                if zi.compress_size and zi.file_size / max(zi.compress_size, 1) > ctx.limits.max_ratio:
                    ctx.warn(f"skipped {zi.filename}: compression ratio too high")
                    continue
                try:
                    with zf.open(zi) as member:
                        ctx.add_file(zi.filename, member, mode=mode)
                except NotImplementedError as e:
                    ctx.warn(f"{zi.filename}: {e}")
                    ctx.add_other(zi.filename, "unsupported-compression")
                except (zipfile.BadZipFile, EOFError, OSError, ValueError) as e:
                    ctx.warn(f"{zi.filename}: {e}")
            if enc:
                ctx.warn(f"{enc} encrypted members not extracted")
            synthesize_block_images(ctx)


class Tar(Handler):
    name = "tar"
    magics = [(257, b"ustar")]
    is_filesystem = True
    priority = 55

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
        return self.match(offset, None)

    def measure(self, f, offset, size):
        """Length of a tar starting at ``offset``: walk the headers (checksummed) to the end-of-archive blocks."""
        pos, steps = offset, 0
        while pos + 512 <= size and steps < 2_000_000:
            hdr = read_at(f, pos, 512)
            if len(hdr) < 512:
                return None
            if not any(hdr):
                # end of archive: this and the following zero block
                end = pos + 512
                if end + 512 <= size and not any(read_at(f, end, 512)):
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
                        ctx.add_file(ti.name, fo if fo is not None else b"", mode=ti.mode, meta=mt)
                    else:
                        ctx.add_other(ti.name, "device" if (ti.ischr() or ti.isblk()) else "fifo", mode=ti.mode)
            except tarfile.TarError as e:
                ctx.warn(f"tar stream ended early: {e}")
            ctx.consumed = getattr(tf, "offset", None)
            synthesize_block_images(ctx)


_CPIO_TYPES = frozenset({stat.S_IFIFO, stat.S_IFCHR, stat.S_IFDIR, stat.S_IFBLK, stat.S_IFREG, stat.S_IFLNK,
                         stat.S_IFSOCK})


def _cpio_entry_ok(f, name_off: int, mode: int, namesize: int, filesize: int, avail: int) -> bool:
    """A first odc/binary cpio header is real only with a file type, a size that fits and a printable
    NUL-terminated name: a two-byte magic alone turns up all over compiled code. The trailer entry
    ("TRAILER!!!", mode 0) is accepted too."""
    if not 2 <= namesize <= 4096 or filesize > avail:
        return False
    name = read_at(f, name_off, namesize)
    if len(name) != namesize or name[-1:] != b"\x00" or not all(32 <= c < 127 for c in name[:-1]):
        return False
    return stat.S_IFMT(mode) in _CPIO_TYPES or (mode == 0 and name[:-1] == b"TRAILER!!!")


class Cpio(Handler):
    name = "cpio"
    magics = [(0, b"070701"), (0, b"070702"), (0, b"070707"), (0, b"\xc7\x71"), (0, b"\x71\xc7")]
    is_filesystem = True
    priority = 55

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 110)
        if hdr[:6] in (b"070701", b"070702"):
            try:
                int(hdr[6:110], 16)
            except ValueError:
                return None
            namesize = int(hdr[94:102], 16)
            filesize = int(hdr[54:62], 16)
            if not 2 <= namesize <= 4096 or filesize > size - offset:
                return None
            name = read_at(f, offset + 110, namesize)
            # the name must be NUL-terminated printable text (rejects "070701" inside other data)
            if len(name) != namesize or name[-1:] != b"\x00" or not all(32 <= c < 127 for c in name[:-1]):
                return None
        elif hdr[:6] == b"070707":
            try:
                int(hdr[6:76], 8)
            except ValueError:
                return None
            mode, namesize, filesize = int(hdr[18:24], 8), int(hdr[59:65], 8), int(hdr[65:76], 8)
            if not _cpio_entry_ok(f, offset + 76, mode, namesize, filesize, size - offset):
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

    def measure(self, f, offset, size):
        """Length of a newc/crc/odc cpio: walk the entries to the TRAILER!!! record. (Binary cpio: unknown.)"""
        pos, steps = offset, 0
        while pos + 76 <= size and steps < 2_000_000:
            hdr = read_at(f, pos, 110)
            try:
                if hdr[:6] in (b"070701", b"070702"):
                    fsz, nsz = int(hdr[54:62], 16), int(hdr[94:102], 16)
                    name = read_at(f, pos + 110, nsz)[:-1]
                    # padding is relative to the start of the archive, which need not be 4-aligned in a blob
                    nxt = offset + _align(_align(pos - offset + 110 + nsz, 4) + fsz, 4)
                elif hdr[:6] == b"070707":
                    nsz, fsz = int(hdr[59:65], 8), int(hdr[65:76], 8)
                    name = read_at(f, pos + 76, nsz)[:-1]
                    nxt = pos + 76 + nsz + fsz
                else:
                    return (pos - offset) or None
            except ValueError:
                return (pos - offset) or None
            if name == b"TRAILER!!!":
                return min(nxt, size) - offset
            if nxt <= pos:
                return None
            pos, steps = nxt, steps + 1
        return (pos - offset) or None

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            pos = offset
            count = 0
            while pos < end:
                ctx.check()
                f.seek(pos)
                magic = f.read(6)
                if magic in (b"070701", b"070702"):
                    hdr = magic + f.read(104)
                    fields = [int(hdr[6 + i * 8: 14 + i * 8], 16) for i in range(13)]
                    mode, filesize, namesize = fields[1], fields[6], fields[11]
                    name = f.read(namesize)[:-1]
                    data_off = offset + _align(pos - offset + 110 + namesize, 4)
                    nxt = offset + _align(data_off - offset + filesize, 4)
                elif magic == b"070707":
                    hdr = magic + f.read(70)
                    mode = int(hdr[18:24], 8)
                    namesize = int(hdr[59:65], 8)
                    filesize = int(hdr[65:76], 8)
                    name = f.read(namesize)[:-1]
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
                    # Kernel initramfs images pad with zeros between concatenated archives.
                    f.seek(pos)
                    pad = f.read(min(4096, end - pos))
                    stripped = len(pad) - len(pad.lstrip(b"\x00"))
                    if stripped and stripped < len(pad):
                        pos += stripped & ~3
                        if stripped & ~3:
                            continue
                    if count == 0:
                        raise NotThisFormat("bad cpio header")
                    break
                if name == b"TRAILER!!!":
                    pos = nxt
                    # another archive may follow (early microcode + initramfs)
                    continue
                if data_off + filesize > end:
                    ctx.warn(f"truncated member {name!r}")
                    break
                count += 1
                ftype = stat.S_IFMT(mode)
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
            ctx.consumed = pos - offset
            if count == 0:
                raise NotThisFormat("empty cpio")


def _align(x: int, a: int) -> int:
    return (x + a - 1) & ~(a - 1)


class Ar(Handler):
    name = "ar"
    magics = [(0, b"!<arch>\n")]
    is_filesystem = False
    carvable = False
    priority = 50

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 68)
        if len(hdr) < 68 or hdr[66:68] != b"`\n":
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
                try:
                    sz = int(hdr[48:58].strip() or b"0")
                except ValueError:
                    break
                data_off = pos + 60
                next_pos = data_off + sz + (sz & 1)
                if name == b"//":
                    longnames = f.read(sz)
                elif name in (b"/", b"/SYM64/", b"__.SYMDEF", b"__.SYMDEF SORTED"):
                    pass
                else:
                    if name.startswith(b"/") and name[1:].isdigit() and longnames:
                        i = int(name[1:])
                        j = longnames.find(b"/\n", i)
                        name = longnames[i:j if j != -1 else None]
                    elif name.startswith(b"#1/"):  # BSD long name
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
            end = offset + length if length is not None else None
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
                        if sz < 0 or off < 0 or (end is not None and base + off + sz > end):
                            ctx.warn(f"{path}: outside the archive")
                            continue
                        f.seek(base + off)
                        ctx.add_file(path, f, length=sz)


HANDLERS = [Zip, Tar, Cpio, Ar, Asar]
