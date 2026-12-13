"""DrayTek Vigor firmware (``.all`` / ``.rst`` images and the files of their DrayFS).

- LZ4 chunk stream: the marker ``aa 1d 7f 50``, then chunks of {u32 little-endian compressed length, raw LZ4
  block of at most 64 KiB decompressed}, until a length that is not one. The RTOS, the DrayFS image and most files
  inside the DrayFS (pages, scripts, style sheets) are each one such stream; the decompressed bytes are emitted
  under the source's own name (``swm.css`` stays ``swm.css``), or as ``decompressed`` when carved from a blob.
- PFS/1.0 (the DrayFS file table): "PFS/1.0" NUL-padded to 14 bytes, a u16 little-endian file count, then one
  44-byte entry per file {name[32] (DOS-style ``V2000\\tm_sp.htm``), u32 time, u32 offset, u32 size} and the file
  data, whose offsets count from the end of the table.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

LZ4C_MARKER = b"\xaa\x1d\x7f\x50"
LZ4C_OUT = 1 << 16  # a chunk decompresses to at most 64 KiB
LZ4C_MAX_IN = LZ4C_OUT + LZ4C_OUT // 255 + 16  # LZ4's worst case for an incompressible 64 KiB block
LZ4C_MAX_CHUNKS = 1 << 16


def _walk(f, offset: int, size: int) -> tuple[int, int]:
    """(chunk count, stream length) of the chunk stream at ``offset`` by its length fields alone (no decoding)."""
    pos, n = offset + 4, 0
    while n < LZ4C_MAX_CHUNKS and pos + 4 <= size:
        hd = read_at(f, pos, 4)
        if len(hd) < 4:
            break
        ln = struct.unpack("<I", hd)[0]
        if not 0 < ln <= LZ4C_MAX_IN or pos + 4 + ln > size:
            break
        pos += 4 + ln
        n += 1
    return n, pos - offset


class DrayTekLz4(Handler):
    name = "draytek-lz4"
    uses_source_name = True
    magics = [(0, LZ4C_MARKER)]
    is_filesystem = False
    priority = 60

    def probe(self, f, offset, size):
        try:
            import lz4.block
        except ImportError:
            return None
        n, length = _walk(f, offset, size)
        if n == 0:
            return None
        # the first chunk must decode (the marker alone is four bytes that can occur anywhere)
        ln = struct.unpack("<I", read_at(f, offset + 4, 4))[0]
        try:
            out = lz4.block.decompress(read_at(f, offset + 8, ln), uncompressed_size=LZ4C_OUT)
        except Exception:  # noqa: BLE001
            return None
        if not out or (n > 1 and len(out) != LZ4C_OUT):
            return None  # every chunk but the last holds a full 64 KiB
        return self.match(offset, length, chunks=n)

    def extract(self, src, offset, length, ctx, m):
        import lz4.block

        from .compression import _GenReader

        def gen():
            with open(src, "rb") as f:
                size = f.seek(0, 2)
                end = min(size, offset + length) if length else size
                pos = offset + 4
                while pos + 4 <= end:
                    ln = struct.unpack("<I", read_at(f, pos, 4))[0]
                    if not 0 < ln <= LZ4C_MAX_IN or pos + 4 + ln > end:
                        break
                    try:
                        yield lz4.block.decompress(read_at(f, pos + 4, ln), uncompressed_size=LZ4C_OUT)
                    except Exception:  # noqa: BLE001
                        ctx.warn(f"LZ4 chunk at {pos:#x} does not decode")
                        break
                    pos += 4 + ln
                ctx.consumed = pos - offset

        src_name = (m.info.get("src_name") or "").split("/")[-1]
        out = src_name if src_name and not src_name.startswith("@0x") else "decompressed"
        ctx.add_file(out, _GenReader(gen()))


PFS_MAGIC = b"PFS/1.0\x00"
PFS_ENTRY = 44
PFS_MAX_FILES = 65535


class DrayTekPfs(Handler):
    name = "draytek-pfs"
    magics = [(0, PFS_MAGIC)]
    is_filesystem = True
    carvable = False
    priority = 60

    @staticmethod
    def _table(f, offset: int, size: int) -> tuple[int, list[tuple[str, int, int]]] | None:
        hdr = read_at(f, offset, 16)
        if len(hdr) < 16 or hdr[:8] != PFS_MAGIC or any(hdr[8:14]):
            return None
        n = struct.unpack_from("<H", hdr, 14)[0]
        if not 0 < n <= PFS_MAX_FILES:
            return None
        base = 16 + n * PFS_ENTRY
        table = read_at(f, offset + 16, n * PFS_ENTRY)
        if len(table) < n * PFS_ENTRY:
            return None
        files, end = [], base
        for i in range(n):
            e = table[i * PFS_ENTRY:(i + 1) * PFS_ENTRY]
            raw = e[:32].split(b"\0", 1)[0]
            _t, off, sz = struct.unpack_from("<III", e, 32)
            if not raw or base + off + sz > size - offset:
                return None
            files.append((raw.decode("latin-1").replace("\\", "/"), base + off, sz))
            end = max(end, base + off + sz)
        return end, files

    def probe(self, f, offset, size):
        t = self._table(f, offset, size)
        if t is None:
            return None
        return self.match(offset, t[0], files=len(t[1]))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            size = f.seek(0, 2)
            t = self._table(f, offset, size)
            if t is None:
                raise NotThisFormat("PFS table")
            for name, pos, sz in t[1]:
                f.seek(offset + pos)
                ctx.add_file(name, f, length=sz)
            ctx.consumed = t[0]


HANDLERS = [DrayTekLz4, DrayTekPfs]
