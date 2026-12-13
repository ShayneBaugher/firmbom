"""NSIS (Nullsoft Scriptable Install System) installers: a PE whose overlay holds the installer data.

Layout: at a 512-byte boundary after the last PE section, ``firstheader`` = {u32 flags, EF BE AD DE "NullsoftInst",
u32 inflated header length, u32 length of everything that follows}. What follows is either one **solid**
compressed stream (u32 header length, the header, then each file as u32 length + bytes) or **non-solid** blocks
(u32 length, bit 31 set = compressed, then the bytes): the header first, then one block per file. Compression is
deflate (raw), bzip2 (NSIS strips the ``BZh9`` stamp: the stream starts ``31 41 59 26 53 59``) or LZMA (5 property
bytes, no size, no end marker).

The decompressed header lists the script as 28-byte entries {opcode, six parameters}; ``EW_EXTRACTFILE`` (20)
carries the output name (a string-table offset) and where the file's block starts, ``EW_CREATEDIR`` (11) with
the set-outdir flag is ``SetOutPath``, and ``EW_WRITEREG`` (51) of ``DisplayName`` / ``DisplayVersion`` /
``Publisher`` names the product. Files whose names cannot be recovered keep numbered names.
"""

from __future__ import annotations

import bz2
import hashlib
import lzma
import re
import struct
import zlib

from ..base import Handler, NotThisFormat, read_at
from ..pe_util import PeLayout

SIG = b"\xef\xbe\xad\xdeNullsoftInst"
FH = struct.Struct("<I4s12sII")
MAX_HEADER = 64 << 20
MAX_ENTRIES = 2_000_000
EW_CREATEDIR, EW_EXTRACTFILE, EW_WRITEREG = 11, 20, 51
VARS = ["$0", "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9", "$R0", "$R1", "$R2", "$R3", "$R4", "$R5", "$R6",
        "$R7", "$R8", "$R9", "$CMDLINE", "$INSTDIR", "$OUTDIR", "$EXEDIR", "$LANGUAGE", "$TEMP", "$PLUGINSDIR",
        "$EXEPATH", "$EXEFILE", "$HWNDPARENT", "$_CLICK", "$_OUTDIR"]


def find_first_header(f, size: int) -> int | None:
    """Offset of the firstheader (the flags word before the signature) in the PE overlay, or None."""
    try:
        lay = PeLayout(f, size)
    except (ValueError, struct.error):
        return None
    start = lay.overlay_start
    window = read_at(f, start, 1 << 16)
    i = window.find(SIG)
    while i >= 4 - 0 and i != -1:
        off = start + i - 4
        if off >= start and off % 512 == start % 512 or off == start:
            try:
                _flags, _sig, _magic, inflated, total = FH.unpack(read_at(f, off, FH.size))
            except struct.error:
                return None
            if 0 < inflated <= MAX_HEADER and 4 < total <= size - off:
                return off
        i = window.find(SIG, i + 1)
    return None


class _Algo:
    DEFLATE, BZIP2, LZMA, NONE = "deflate", "bzip2", "lzma", "none"


def detect_algo(b: bytes) -> str:
    """Compression of a stream or block body from its first bytes."""
    if len(b) >= 6 and b[0] == 0x5D and b[5:6] is not None and b[1:5] != b"\0\0\0\0":
        return _Algo.LZMA
    if b[:6] == b"\x31\x41\x59\x26\x53\x59":
        return _Algo.BZIP2
    return _Algo.DEFLATE


def _lzma_decoder(b: bytes):
    props = b[0]
    lc, rest = props % 9, props // 9
    lp, pb = rest % 5, rest // 5
    dict_size = struct.unpack_from("<I", b, 1)[0]
    return lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": max(4096, min(dict_size, 1536 << 20)), "lc": lc, "lp": lp, "pb": pb}])


def inflate(algo: str, body: bytes, limit: int) -> bytes:
    """Decode one NSIS block body, producing at most ``limit`` bytes (more raises ValueError)."""
    try:
        if algo == _Algo.LZMA:
            out = _lzma_decoder(body).decompress(body[5:], limit + 1)
        elif algo == _Algo.BZIP2:
            out = bz2.BZ2Decompressor().decompress(b"BZh9" + body, limit + 1)
        elif algo == _Algo.DEFLATE:
            out = zlib.decompressobj(-15).decompress(body, limit + 1)
        else:
            out = body
    except (lzma.LZMAError, OSError, zlib.error, EOFError) as e:
        raise ValueError(f"{algo}: {e}") from e
    if len(out) > limit:
        raise ValueError("block exceeds the output budget")
    return out


def _pieces(dec, chunk: bytes):
    """Decoded output of one input chunk in pieces of at most 1 MiB."""
    if hasattr(dec, "unconsumed_tail"):  # zlib
        data = chunk
        while data and not dec.eof:
            yield dec.decompress(data, 1 << 20)
            data = dec.unconsumed_tail
        return
    yield dec.decompress(chunk, 1 << 20)
    while not dec.eof and not dec.needs_input:
        yield dec.decompress(b"", 1 << 20)


def stream_to_file(algo: str, f, start: int, end: int, out, limit: int) -> int:
    """Decode the solid stream file[start:end] into ``out``; returns the bytes written."""
    prefix = b""
    pos = start
    if algo == _Algo.LZMA:
        dec, pos = _lzma_decoder(read_at(f, start, 5)), start + 5
    elif algo == _Algo.BZIP2:
        dec, prefix = bz2.BZ2Decompressor(), b"BZh9"
    else:
        dec = zlib.decompressobj(-15)
    total = 0
    try:
        while pos < end and not dec.eof:
            raw = read_at(f, pos, min(1 << 20, end - pos))
            if not raw:
                break
            pos += len(raw)
            for piece in _pieces(dec, prefix + raw):
                total += len(piece)
                if total > limit:
                    raise ValueError("solid stream exceeds the output budget")
                out.write(piece)
            prefix = b""
    except (lzma.LZMAError, OSError, zlib.error, EOFError) as e:
        if total == 0:
            raise ValueError(f"{algo}: {e}") from e
    return total

class Script:
    """The decoded NSIS header: entries and strings."""

    def __init__(self, hdr: bytes):
        if len(hdr) < 68 + 28:
            raise ValueError("header too small")
        self.hdr = hdr
        self.blocks = [struct.unpack_from("<II", hdr, 4 + 8 * i) for i in range(8)]
        e_off, e_num = self.blocks[2]
        self.str_off = self.blocks[3][0]
        if not 0 < e_num <= MAX_ENTRIES or e_off + 28 * e_num > len(hdr) or not 0 < self.str_off < len(hdr):
            raise ValueError("implausible entry table")
        self.entries = [struct.unpack_from("<7i", hdr, e_off + 28 * i) for i in range(e_num)]
        ends = [o for o, _ in self.blocks if o > self.str_off]
        self.str_end = min(ends) if ends else len(hdr)
        self.unicode = self._guess_unicode()

    def _score(self, unicode: bool) -> int:
        score = 0
        for e in self.entries:
            if e[0] == EW_EXTRACTFILE:
                s = self.string(e[2], unicode)
                if len(s) >= 3 and all(32 <= ord(c) < 127 or c in "$\\" for c in s[:40]) and "." in s:
                    score += 1
                    if score >= 20:
                        break
        return score

    def _guess_unicode(self) -> bool:
        return self._score(True) > self._score(False)

    def string(self, off: int, unicode: bool | None = None) -> str:
        """The string-table string at ``off`` (a character offset in Unicode builds), with variables as $NAME."""
        uni = self.unicode if unicode is None else unicode
        if off < 0:
            return ""
        out: list[str] = []
        if uni:
            p = self.str_off + 2 * off
            while p + 2 <= self.str_end and len(out) < 1024:
                c = struct.unpack_from("<H", self.hdr, p)[0]
                p += 2
                if c == 0:
                    break
                if 1 <= c <= 4:  # NS_LANG_CODE, NS_SHELL_CODE, NS_VAR_CODE, NS_SKIP_CODE + one 16-bit payload
                    if p + 2 > self.str_end:
                        break
                    v = struct.unpack_from("<H", self.hdr, p)[0]
                    p += 2
                    if c == 4:  # the next character is literal
                        out.append(chr(v))
                    else:
                        out.append(self._code(c, (v & 0x7F) | (((v >> 8) & 0x7F) << 7)))
                else:
                    out.append(chr(c))
        else:
            p = self.str_off + off
            while p < self.str_end and len(out) < 1024:
                c = self.hdr[p]
                p += 1
                if c == 0:
                    break
                code = {1: 1, 2: 2, 3: 3, 4: 4, 255: 1, 254: 2, 253: 3, 252: 4}.get(c)
                if code and p + 2 <= self.str_end:
                    if code == 4:  # NS_SKIP_CODE: the next character is literal
                        out.append(chr(self.hdr[p]))
                        p += 1
                        continue
                    v = (self.hdr[p] & 0x7F) | ((self.hdr[p + 1] & 0x7F) << 7)
                    p += 2
                    out.append(self._code(code, v))
                else:
                    out.append(bytes([c]).decode("cp1252", "replace"))
        return "".join(out)

    @staticmethod
    def _code(code: int, v: int) -> str:
        if code == 3:  # NS_VAR_CODE
            return VARS[v] if v < len(VARS) else f"$VAR{v}"
        if code == 2:  # NS_SHELL_CODE
            return "$SHELL"
        return ""  # NS_LANG_CODE: a language string, not part of any name


def nsis_rel(path: str) -> str:
    """An install path as a relative tree path: $INSTDIR / $OUTDIR are the root, drive letters are dropped."""
    p = path.replace("/", "\\")
    p = re.sub(r"^(\$INSTDIR|\$OUTDIR)(?=\\|$)", "", p)
    p = re.sub(r"^[A-Za-z]:", "", p)
    return p.lstrip("\\").replace("\\", "/")


class Nsis(Handler):
    name = "nsis"
    magics = []  # found in the overlay of an executable by the engine
    is_filesystem = False
    carvable = False
    appended = True
    priority = 48

    def probe(self, f, offset, size):
        off = find_first_header(f, size)
        if off is None:
            return None
        return self.match(0, None, header_offset=off)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            off = find_first_header(f, size)
            if off is None:
                raise NotThisFormat("no NSIS firstheader")
            _fl, _s, _m, inflated, total = FH.unpack(read_at(f, off, FH.size))
            data = off + FH.size
            end = min(size, off + total + 32)  # 	otal counts from the firstheader; allow its CRC trailer
            self._extract(f, data, end, inflated, ctx)
            ctx.meta["installer_format"] = "nsis"

    # ----------------------------------------------------------------------------------------------
    def _extract(self, f, data: int, end: int, inflated: int, ctx) -> None:
        head = read_at(f, data, 16)
        room = lambda: max(0, ctx.budget_bytes - ctx.bytes_written)  # noqa: E731
        first = struct.unpack_from("<I", head, 0)[0]
        solid_tmp = None
        # non-solid: u32 length (bit 31 = compressed) then the body; solid: the stream itself
        nonsolid = (head[3] == 0x80 and 0 < (first & 0x7FFFFFFF) <= end - data - 4 and
                    (detect_algo(head[4:]) != _Algo.DEFLATE or (first & 0x7FFFFFFF) >= 8)) or \
                   (head[3] == 0 and first == inflated)
        dict_size = struct.unpack_from("<I", head, 1)[0]
        if (head[0] == 0x5D and head[5] == 0 and dict_size and (dict_size & (dict_size - 1) == 0 or head[3] != 0x80)
                or head[:6] == b"\x31\x41\x59\x26\x53\x59"):
            nonsolid = False  # a solid LZMA / bzip2 stream starts with its own stamp, not a block length
        if nonsolid:
            comp = bool(first & 0x80000000)
            n = first & 0x7FFFFFFF
            body = read_at(f, data + 4, n)
            algo = detect_algo(body) if comp else _Algo.NONE
            hdr = inflate(algo, body, MAX_HEADER)
            base = data + 4 + n
            ctx.meta.update(nsis_compression=algo if comp else "none", nsis_solid="no")
            reader = _NonSolid(f, base, end, algo, comp)
        else:
            algo = detect_algo(head)
            tmp = ctx.tempdir() / "solid.bin"
            with open(tmp, "wb") as out:
                try:
                    stream_to_file(algo, f, data, end, out, room())
                except ValueError as e:
                    ctx.warn(f"solid stream: {e}")
            solid_tmp = open(tmp, "rb")
            try:
                n = struct.unpack("<I", solid_tmp.read(4))[0]
                if n > MAX_HEADER:
                    raise ValueError("header length")
                hdr = solid_tmp.read(n)
            except (struct.error, ValueError) as e:
                solid_tmp.close()
                raise NotThisFormat(f"NSIS solid header unreadable: {e}") from e
            ctx.meta.update(nsis_compression=algo, nsis_solid="yes")
            reader = _Solid(solid_tmp, 4 + n)
        try:
            self._emit(hdr, reader, ctx)
        finally:
            if solid_tmp:
                solid_tmp.close()

    def _emit(self, hdr: bytes, reader, ctx) -> None:
        try:
            script = Script(hdr)
        except ValueError as e:
            ctx.warn(f"NSIS script header unreadable ({e}); files get numbered names")
            return self._emit_unnamed(reader, ctx)
        ctx.meta["nsis_unicode"] = "yes" if script.unicode else "no"
        m = re.search(rb"Nullsoft Install System v?([0-9][0-9.a-z\-]*)", hdr) or \
            re.search("Nullsoft Install System v?([0-9][0-9.a-z\\-]*)".encode("utf-16-le"), hdr)
        if m:
            ctx.meta["nsis_version"] = m.group(1).decode("utf-16-le" if b"\0" in m.group(0) else "ascii")[:30]
        reg: dict[str, str] = {}
        outdir = "$INSTDIR"
        done: set[tuple[str, bytes]] = set()
        for e in script.entries:
            op = e[0]
            if op == EW_CREATEDIR and e[2] == 1:
                outdir = script.string(e[1]) or outdir
            elif op == EW_WRITEREG and e[5] in (1, 2):
                key = script.string(e[3])
                if key in ("DisplayName", "DisplayVersion", "Publisher", "URLInfoAbout", "Comments"):
                    reg.setdefault(key, script.string(e[4]))
            elif op == EW_EXTRACTFILE:
                ctx.check()
                dataoff = e[3]
                name = script.string(e[2])
                full = name if name.startswith("$") or re.match(r"[A-Za-z]:", name) else outdir.rstrip("\\") + "\\" + name
                rel = nsis_rel(full) or f"file_{dataoff:08x}"
                try:
                    blob = reader.read(dataoff, max(0, ctx.budget_bytes - ctx.bytes_written))
                except ValueError as ex:
                    ctx.warn(f"{rel}: {ex}")
                    ctx.add_other(rel, "nsis-unreadable")
                    continue
                if blob is None:
                    ctx.add_other(rel, "nsis-truncated")
                    continue
                key = (rel, hashlib.sha256(blob).digest())
                if key in done:  # the script extracts the same file to the same place again (every page of a wizard)
                    continue
                done.add(key)
                ctx.add_file(rel, blob, meta={"nsis_offset": dataoff})
        if reg.get("DisplayName"):
            ctx.meta["installer_name"] = reg["DisplayName"][:300]
            ver = reg.get("DisplayVersion", "")
            if ver and "$" not in ver:
                ctx.meta["installer_version"] = ver[:100]
            if reg.get("Publisher") and "$" not in reg["Publisher"]:
                ctx.meta["installer_vendor"] = reg["Publisher"][:300]
        elif ctx.meta.get("nsis_version"):
            ctx.meta.setdefault("installer_version_nsis", ctx.meta["nsis_version"])

    @staticmethod
    def _emit_unnamed(reader, ctx) -> None:
        ctx.add_other("_nsis_data", "nsis-script-unreadable")


class _NonSolid:
    def __init__(self, f, base: int, end: int, algo: str, comp: bool):
        self.f, self.base, self.end, self.algo, self.comp = f, base, end, algo, comp

    def read(self, off: int, limit: int):
        pos = self.base + off
        raw = read_at(self.f, pos, 4)
        if len(raw) < 4:
            return None
        v = struct.unpack("<I", raw)[0]
        n, comp = v & 0x7FFFFFFF, bool(v & 0x80000000)
        if pos + 4 + n > self.end:
            return None
        body = read_at(self.f, pos + 4, n)
        if not comp:
            return body
        return inflate(detect_algo(body), body, limit)


class _Solid:
    def __init__(self, fh, base: int):
        self.fh, self.base = fh, base

    def read(self, off: int, limit: int):
        self.fh.seek(self.base + off)
        raw = self.fh.read(4)
        if len(raw) < 4:
            return None
        n = struct.unpack("<I", raw)[0] & 0x7FFFFFFF
        if n > limit:
            raise ValueError("file exceeds the output budget")
        body = self.fh.read(n)
        return body if len(body) == n else None


HANDLERS = [Nsis]
