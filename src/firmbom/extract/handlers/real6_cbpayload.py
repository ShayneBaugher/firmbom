"""coreboot payload (the ``payload`` files of a CBFS: segments with a load address, loaded by coreboot's ``selfload``).

Layout (coreboot ``src/include/program_loading.h`` and ``util/cbfstool/payload_*``/``cbfs_image.c``; every field is
big-endian): a table of 28-byte segment descriptors at the start of the file,

    u32 type         'CODE' 'DATA' 'BSS ' 'PARA' (parameters) 'ENTR' (entry point, ends the table)
    u32 compression  0 none, 1 LZMA (the ``.lzma`` header form), 2 LZ4 (a frame, as in CBFS files)
    u32 offset       of the stored bytes from the start of the payload
    u64 load_addr    where the segment is loaded (the entry point for ENTR)
    u32 len          stored bytes
    u32 mem_len      bytes in memory after decompression (BSS: bytes to clear)

Each CODE, DATA and PARA segment becomes ``seg-<n>-<type>-<load address>.bin``, decompressed; the decoded length must
equal ``mem_len`` (an uncompressed segment must have ``len == mem_len``), which is the check that the codec worked.
BSS segments carry no bytes and are recorded in the metadata. The entry point is recorded as well."""

from __future__ import annotations

import lzma
import struct

from ..base import ExtractContext, Handler, NotThisFormat, read_at
from ..codecs import CodecError
from .mcu_cbfs import _lz4_frame

SEG = struct.Struct(">4sIIQII")
TYPES = {b"CODE": "code", b"DATA": "data", b"BSS ": "bss", b"PARA": "params", b"ENTR": "entry"}
BYTES_TYPES = (b"CODE", b"DATA", b"PARA")
MAX_SEGMENTS = 64


def _table(head: bytes, size: int):
    """The segment descriptors up to and including ENTR, or None when ``head`` is not a plausible table."""
    segs = []
    for i in range(MAX_SEGMENTS):
        if (i + 1) * SEG.size > len(head):
            return None
        t, comp, off, load, ln, mem = SEG.unpack_from(head, i * SEG.size)
        if t not in TYPES or comp not in (0, 1, 2):
            return None
        segs.append((t, comp, off, load, ln, mem))
        if t == b"ENTR":
            if ln or mem or comp or i == 0:
                return None
            return segs
        if t == b"BSS ":
            if ln or off or comp:
                return None
            continue
        table_end = (i + 1) * SEG.size
        if off < table_end or ln == 0 or off + ln > size or mem == 0:
            return None
        if comp == 0 and ln != mem:
            return None
    return None


class CbPayload(Handler):
    name = "cbfs-payload"
    fmt = "cbfs-payload"
    magics = [(0, b"CODE"), (0, b"DATA"), (0, b"PARA"), (0, b"BSS ")]
    carvable = False  # four ASCII bytes: only a whole file (a CBFS payload member) is offered to it
    priority = 40

    def probe(self, f, offset, size):
        head = read_at(f, offset, MAX_SEGMENTS * SEG.size)
        segs = _table(head, size - offset)
        if segs is None:
            return None
        end = max(off + ln for (_t, _c, off, _l, ln, _m) in segs)
        return self.match(offset, end, segments=len(segs) - 1)

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            segs = _table(read_at(f, offset, MAX_SEGMENTS * SEG.size), end - offset)
            if segs is None:
                raise NotThisFormat("coreboot payload segment table")
            info = []
            for n, (t, comp, off, load, ln, mem) in enumerate(segs):
                ctx.check()
                kind = TYPES[t]
                if t == b"ENTR":
                    ctx.meta["entry_point"] = load
                    continue
                if t == b"BSS ":
                    info.append({"type": kind, "load_address": load, "memory_bytes": mem})
                    continue
                stored = read_at(f, offset + off, ln)
                if len(stored) != ln:
                    raise NotThisFormat("coreboot payload segment is cut")
                name = f"seg-{n}-{kind}-0x{load:x}.bin"
                if mem > ctx.budget.file_room()[0]:
                    ctx.warn(f"cbfs-payload: segment {n} ({kind}) would decode to {mem} bytes, over the limit")
                    ctx.add_file(name + ".compressed", stored,
                                 meta={"compression": ("none", "lzma", "lz4")[comp], "load_address": load})
                    info.append({"type": kind, "load_address": load, "stored_bytes": ln, "decoded": False})
                    continue
                try:
                    data = self._decode(comp, stored, mem)
                except CodecError as ex:
                    ctx.warn(f"cbfs-payload: segment {n} ({kind}): {ex}")
                    ctx.add_file(name + ".compressed", stored,
                                 meta={"compression": ("none", "lzma", "lz4")[comp], "load_address": load})
                    info.append({"type": kind, "load_address": load, "stored_bytes": ln, "decoded": False})
                    continue
                ctx.add_file(name, data, meta={"compression": ("none", "lzma", "lz4")[comp], "load_address": load})
                info.append({"type": kind, "load_address": load, "stored_bytes": ln, "memory_bytes": mem})
            ctx.meta["segments"] = info
            ctx.consumed = max(off + ln for (_t, _c, off, _l, ln, _m) in segs)

    @staticmethod
    def _decode(comp: int, stored: bytes, mem: int) -> bytes:
        if comp == 0:
            return stored
        if comp == 1:
            d = lzma.LZMADecompressor(lzma.FORMAT_ALONE)
            try:
                out = d.decompress(stored, mem + 1)
            except lzma.LZMAError as ex:
                raise CodecError(f"lzma: {ex}") from ex
        else:
            out = _lz4_frame(stored, mem + 1)
        if len(out) != mem:
            raise CodecError(f"decoded {len(out)} bytes, the table says {mem}")
        return out


HANDLERS = [CbPayload]
