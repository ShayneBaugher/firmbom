"""7-Zip archives, read with the standard library.

Layout: a 32-byte signature header {"7z\\xBC\\xAF\\x27\\x1C", version, start-header CRC, u64 next-header
offset, u64 next-header size, next-header CRC}; packed streams follow it, the header ends the archive. The
header (often itself LZMA-packed: kEncodedHeader) lists pack streams, folders (coder chains) and files.

Coders: copy, LZMA, LZMA2, Deflate, BZip2, PPMd (variant H, pure Python, model memory capped), Delta and the
branch filters (x86, PowerPC, IA-64, ARM, ARM-Thumb, SPARC, ARM64 where liblzma has it), in single-input chains,
and BCJ2 (the four-stream x86 converter, decoded in memory over whatever coders feed its main, call and jump
streams: ``extract.bcj2``). Encrypted (AES) folders are reported and skipped. CRC32s stored in the archive are
checked after decoding. Unix modes come from p7zip's attribute extension (bit 15 set, mode in the high 16 bits), which
also marks symbolic links (the link target is the file content).
"""

from __future__ import annotations

import bz2
import io
import lzma
import stat
import struct
import zlib
from dataclasses import dataclass, field
from typing import Callable, Iterator

from ..base import Handler, LimitExceeded, NotThisFormat, read_at
from ..bcj2 import Bcj2Error, bcj2_decode
from ..ppmd7 import PpmdError, decode_7z
from . import cod_filters
from .cod_inflate import InflateError, inflate

SIG = b"7z\xbc\xaf\x27\x1c"
CHUNK = 1 << 20
MAX_HEADER = 64 << 20
MAX_ITEMS = 1 << 20

K_END, K_HEADER, K_ARCHIVE_PROPS, K_ADD_STREAMS, K_MAIN_STREAMS, K_FILES = 0, 1, 2, 3, 4, 5
K_PACK, K_UNPACK, K_SUBSTREAMS, K_SIZE, K_CRC, K_FOLDER, K_UNPACK_SIZE, K_NUM_UNPACK = 6, 7, 8, 9, 10, 11, 12, 13
K_EMPTY_STREAM, K_EMPTY_FILE, K_NAME, K_ATTRIBUTES, K_ENCODED_HEADER, K_DUMMY = 14, 15, 17, 21, 23, 25

_BRANCH = {
    bytes.fromhex("03030103"): lzma.FILTER_X86,
    bytes.fromhex("03030205"): lzma.FILTER_POWERPC,
    bytes.fromhex("03030401"): lzma.FILTER_IA64,
    bytes.fromhex("03030501"): lzma.FILTER_ARM,
    bytes.fromhex("03030701"): lzma.FILTER_ARMTHUMB,
    bytes.fromhex("03030805"): lzma.FILTER_SPARC,
}
if hasattr(lzma, "FILTER_ARM64"):
    _BRANCH[b"\x0a"] = lzma.FILTER_ARM64
COPY, LZMA1, LZMA2, DELTA = b"\x00", bytes.fromhex("030101"), b"\x21", b"\x03"
DEFLATE, BZIP2 = bytes.fromhex("040108"), bytes.fromhex("040202")
AES = bytes.fromhex("06f10701")
PPMD = bytes.fromhex("030401")
DEFLATE64 = bytes.fromhex("040109")
ZSTD7 = bytes.fromhex("04f71101")  # the 7-Zip-zstd fork's Zstandard coder: one or more plain zstd frames
ARM64_7Z, SWAP2, SWAP4 = b"\x0a", bytes.fromhex("020302"), bytes.fromhex("020304")
RISCV_7Z = b"\x0b"  # filters liblzma lacks: cod_filters
BCJ2 = bytes.fromhex("0303011b")


class _Bad(Exception):
    pass


# what a corrupt header or stream raises: reported, never propagated
_ERRORS = (
    _Bad, PpmdError, Bcj2Error, lzma.LZMAError, EOFError, zlib.error, OSError, ValueError, IndexError, struct.error, KeyError,
)


class _R:
    def __init__(self, b: bytes):
        self.b, self.p = b, 0

    def byte(self) -> int:
        if self.p >= len(self.b):
            raise _Bad("truncated header")
        v = self.b[self.p]
        self.p += 1
        return v

    def take(self, n: int) -> bytes:
        if n < 0 or self.p + n > len(self.b):
            raise _Bad("truncated header")
        v = self.b[self.p:self.p + n]
        self.p += n
        return v

    def num(self) -> int:
        first, mask, value = self.byte(), 0x80, 0
        for i in range(8):
            if not first & mask:
                return value | ((first & (mask - 1)) << (8 * i))
            value |= self.byte() << (8 * i)
            mask >>= 1
        return value

    def count(self, limit: int = MAX_ITEMS) -> int:
        n = self.num()
        if n > limit:
            raise _Bad("implausible count")
        return n

    def bits(self, n: int) -> list[bool]:
        out, byte, mask = [], 0, 0
        for _ in range(n):
            if not mask:
                byte, mask = self.byte(), 0x80
            out.append(bool(byte & mask))
            mask >>= 1
        return out

    def defined(self, n: int) -> list[bool]:
        return [True] * n if self.byte() else self.bits(n)


@dataclass
class _Coder:
    cid: bytes
    n_in: int
    n_out: int
    props: bytes


@dataclass
class _Folder:
    coders: list[_Coder]
    binds: list[tuple[int, int]]  # (in index, out index)
    packed: list[int]  # in-stream indices fed by pack streams
    unpack_sizes: list[int] = field(default_factory=list)
    n_sub: int = 1

    def size(self) -> int:
        bound = {o for _, o in self.binds}
        for i in range(len(self.unpack_sizes)):
            if i not in bound:
                return self.unpack_sizes[i]
        raise _Bad("folder has no final output")


@dataclass
class _Streams:
    pack_pos: int = 0
    pack_sizes: list[int] = field(default_factory=list)
    folders: list[_Folder] = field(default_factory=list)
    sub_sizes: list[list[int]] = field(default_factory=list)
    folder_crc: list[bool] = field(default_factory=list)
    folder_crc_vals: list = field(default_factory=list)
    sub_crcs: list = field(default_factory=list)  # per folder, per substream: CRC32 or None


def _skip_digests(r: _R, n: int) -> None:
    d = r.defined(n)
    r.take(4 * sum(d))


def _digests(r: _R, n: int) -> list:
    return [struct.unpack("<I", r.take(4))[0] if x else None for x in r.defined(n)]


def _folder(r: _R) -> _Folder:
    coders = []
    for _ in range(r.count(64)):
        flags = r.byte()
        cid = r.take(flags & 0x0F)
        n_in, n_out = (r.count(64), r.count(64)) if flags & 0x10 else (1, 1)
        props = r.take(r.count(1 << 16)) if flags & 0x20 else b""
        if flags & 0x80:
            raise _Bad("alternative coder methods")
        coders.append(_Coder(cid, n_in, n_out, props))
    total_in = sum(c.n_in for c in coders)
    total_out = sum(c.n_out for c in coders)
    binds = [(r.count(), r.count()) for _ in range(max(0, total_out - 1))]
    n_packed = total_in - len(binds)
    if n_packed < 1:
        raise _Bad("folder without packed input")
    if n_packed == 1:
        bound_in = {i for i, _ in binds}
        packed = [next(i for i in range(total_in) if i not in bound_in)]
    else:
        packed = [r.count() for _ in range(n_packed)]
    return _Folder(coders, binds, packed)


def _streams(r: _R) -> _Streams:
    s = _Streams()
    while True:
        t = r.byte()
        if t == K_END:
            break
        if t == K_PACK:
            s.pack_pos = r.num()
            n = r.count()
            while True:
                u = r.byte()
                if u == K_END:
                    break
                if u == K_SIZE:
                    s.pack_sizes = [r.num() for _ in range(n)]
                elif u == K_CRC:
                    _skip_digests(r, n)
                else:
                    raise _Bad("pack info")
        elif t == K_UNPACK:
            if r.byte() != K_FOLDER:
                raise _Bad("unpack info")
            nf = r.count()
            if r.byte():
                raise _Bad("external folders")
            s.folders = [_folder(r) for _ in range(nf)]
            if r.byte() != K_UNPACK_SIZE:
                raise _Bad("unpack sizes")
            for f in s.folders:
                f.unpack_sizes = [r.num() for _ in range(sum(c.n_out for c in f.coders))]
            while True:
                u = r.byte()
                if u == K_END:
                    break
                if u == K_CRC:
                    s.folder_crc_vals = _digests(r, nf)
                    s.folder_crc = [v is not None for v in s.folder_crc_vals]
                else:
                    raise _Bad("unpack info tail")
        elif t == K_SUBSTREAMS:
            u = r.byte()
            if u == K_NUM_UNPACK:
                for f in s.folders:
                    f.n_sub = r.count()
                u = r.byte()
            sizes: list[list[int]] = []
            explicit = u == K_SIZE
            for f in s.folders:
                if not f.n_sub:
                    sizes.append([])
                    continue
                part = [r.num() for _ in range(f.n_sub - 1)] if explicit else []
                if not explicit and f.n_sub != 1:
                    raise _Bad("substream sizes missing")
                rest = f.size() - sum(part)
                if rest < 0:
                    raise _Bad("substream sizes exceed folder")
                sizes.append(part + [rest])
            s.sub_sizes = sizes
            if explicit:
                u = r.byte()
            while u != K_END:
                if u == K_CRC:
                    # digests for every substream whose CRC the folder record does not already give
                    crc = s.folder_crc or [False] * len(s.folders)
                    n = sum(0 if f.n_sub == 1 and crc[i] else f.n_sub for i, f in enumerate(s.folders))
                    vals = iter(_digests(r, n))
                    s.sub_crcs = [[s.folder_crc_vals[i]] if f.n_sub == 1 and crc[i]
                                  else [next(vals) for _ in range(f.n_sub)] for i, f in enumerate(s.folders)]
                else:
                    raise _Bad("substreams info")
                u = r.byte()
        else:
            raise _Bad(f"streams property {t}")
    if not s.sub_sizes:
        s.sub_sizes = [[f.size()] for f in s.folders]
    if not s.sub_crcs:
        s.sub_crcs = [[s.folder_crc_vals[i]] if f.n_sub == 1 and i < len(s.folder_crc_vals) else [None] * f.n_sub
                      for i, f in enumerate(s.folders)]
    return s


def _chain_order(folder: _Folder) -> list[int] | None:
    """Coder indices of a single-input chain in decoding order (the one fed by the pack stream first)."""
    if len(folder.packed) != 1 or any(c.n_in != 1 or c.n_out != 1 for c in folder.coders):
        return None
    # follow the chain from the coder fed by the pack stream to the one producing the final output
    out_of_in = {i: o for i, o in folder.binds}  # coder in-stream i is fed by out-stream o
    order = []  # decoding order
    cur = folder.packed[0]
    seen = set()
    while True:
        if cur in seen:
            raise _Bad("coder loop")
        seen.add(cur)
        order.append(cur)
        # out-stream index of coder `cur` equals its index (one out each); who consumes it?
        nxt = [i for i, o in out_of_in.items() if o == cur]
        if not nxt:
            break
        cur = nxt[0]
    return order


def _lzma_filters(folder: _Folder) -> list[dict] | None:
    """liblzma raw filter chain for a single-input chain of LZMA-family coders, outermost (last decoder) first;
    None when a coder is not one liblzma decodes."""
    order = _chain_order(folder)
    if order is None:
        return None
    filters: list[dict] = []
    for idx in reversed(order):  # liblzma takes the chain in encoding order: the reverse of decoding
        c = folder.coders[idx]
        if c.cid == LZMA2:
            if not c.props:
                raise _Bad("LZMA2 props")
            b = c.props[0] & 0x3F
            dict_size = 0xFFFFFFFF if b >= 40 else (2 | (b & 1)) << (b // 2 + 11)
            filters.append({"id": lzma.FILTER_LZMA2, "dict_size": min(dict_size, 1 << 30)})
        elif c.cid == LZMA1:
            if len(c.props) < 5:
                raise _Bad("LZMA props")
            d = c.props[0]
            lc, lp, pb = d % 9, (d // 9) % 5, d // 45
            dict_size = max(struct.unpack_from("<I", c.props, 1)[0], 4096)
            filters.append({"id": lzma.FILTER_LZMA1, "dict_size": min(dict_size, 1 << 30), "lc": lc, "lp": lp,
                            "pb": pb})
        elif c.cid in _BRANCH:
            filters.append({"id": _BRANCH[c.cid]})
        elif c.cid == DELTA:
            filters.append({"id": lzma.FILTER_DELTA, "dist": (c.props[0] + 1) if c.props else 1})
        else:
            return None
    if not filters or filters[-1]["id"] not in (lzma.FILTER_LZMA1, lzma.FILTER_LZMA2):
        return None
    return filters


OUT_STEP = 4 << 20  # most output one decompress() call may produce: 1 MiB of input can inflate to gigabytes


def _stepped(d) -> Callable[[bytes], Iterator[bytes]]:
    """feed(chunk) for a bz2/lzma decompressor: yields the output in pieces of at most OUT_STEP."""
    def feed(b: bytes) -> Iterator[bytes]:
        if d.eof:
            return
        yield d.decompress(b, OUT_STEP)
        while not d.eof and not d.needs_input:
            yield d.decompress(b"", OUT_STEP)
    return feed


def _ppmd_decoder(folder: _Folder, order: list[int], tick):
    """PPMd as the first coder, optionally followed by branch/delta filters. The filters are run by liblzma over the
    PPMd output wrapped as LZMA2 stored chunks (the module cannot run a filter chain without an LZMA coder)."""
    c = folder.coders[order[0]]
    if len(c.props) < 5:
        raise _Bad("PPMd props")
    po, mem = c.props[0], struct.unpack_from("<I", c.props, 1)[0]
    size = folder.unpack_sizes[order[0]]
    filters: list[dict] = []
    for idx in reversed(order[1:]):
        f = folder.coders[idx]
        if f.cid in _BRANCH:
            filters.append({"id": _BRANCH[f.cid]})
        elif f.cid == DELTA:
            filters.append({"id": lzma.FILTER_DELTA, "dist": (f.props[0] + 1) if f.props else 1})
        else:
            raise _Bad("unsupported coder after PPMd: " + f.cid.hex())
    packed = bytearray()

    def feed(b: bytes) -> Iterator[bytes]:
        packed.extend(b)
        return iter(())

    def flush(written: int) -> bytes:
        raw = decode_7z(bytes(packed), size, po, mem, tick)
        if not filters:
            return raw[written:]
        d = lzma.LZMADecompressor(format=lzma.FORMAT_RAW,
                                  filters=filters + [{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}])
        parts = []
        for i in range(0, len(raw), 1 << 16):
            piece = raw[i:i + (1 << 16)]
            parts.append(d.decompress(bytes([1 if i == 0 else 2]) + (len(piece) - 1).to_bytes(2, "big") + piece))
        parts.append(d.decompress(b"\x00"))
        res = b"".join(parts)
        return (res + raw[len(res):])[written:]

    return feed, flush


def _zstd_decoder(folder: _Folder):
    """Zstandard coder of the 7-Zip-zstd fork (plain frames): gathered, then decoded within the folder size."""
    packed = bytearray()
    size = folder.unpack_sizes[0]

    def feed(b: bytes) -> Iterator[bytes]:
        packed.extend(b)
        return iter(())

    def flush(written: int) -> bytes:
        import io

        import zstandard
        try:
            with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(bytes(packed)), read_across_frames=True) as r:
                out = r.read(size + 1)
        except zstandard.ZstdError as e:
            raise _Bad(f"zstd: {e}") from e
        return out[written:size]

    return feed, flush


def _is_filter(c: _Coder) -> bool:
    """A coder that only rewrites its input (branch converters, Delta, ARM64, RISC-V, Swap2/4)."""
    return c.cid in _BRANCH or c.cid in (DELTA, ARM64_7Z, SWAP2, SWAP4, RISCV_7Z)


def _post_filter(c: _Coder, raw: bytes) -> bytes:
    """One filter coder (branch, delta, ARM64, Swap2/4) run over a whole decoded stream."""
    if c.cid == ARM64_7Z:
        if c.props:
            raise _Bad("ARM64 filter with a start offset")
        return cod_filters.Arm64().run(raw, True)
    if c.cid in (SWAP2, SWAP4):
        return cod_filters.Swap(2 if c.cid == SWAP2 else 4).run(raw, True)
    if c.cid == RISCV_7Z:
        return cod_filters.Riscv(int.from_bytes(c.props[:4], "little") if c.props else 0).run(raw, True)
    if c.cid in _BRANCH:
        filt = {"id": _BRANCH[c.cid]}
    elif c.cid == DELTA:
        filt = {"id": lzma.FILTER_DELTA, "dist": (c.props[0] + 1) if c.props else 1}
    else:
        raise _Bad("unsupported coder " + c.cid.hex())
    # liblzma runs a filter only inside a chain that ends in LZMA2: the stream goes through as stored chunks
    d = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[filt, {"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}])
    parts = []
    for i in range(0, len(raw), 1 << 16):
        piece = raw[i:i + (1 << 16)]
        parts.append(d.decompress(bytes([1 if i == 0 else 2]) + (len(piece) - 1).to_bytes(2, "big") + piece))
    parts.append(d.decompress(b"\x00"))
    res = b"".join(parts)
    return res + raw[len(res):]  # the last few bytes a branch filter holds back pass through unchanged


STAGE_SLACK = 64  # an LZMA1 stream without an end marker may decode a few bytes of the range coder's flush past its size


def _staged_decoder(folder: _Folder, order: list[int], tick):
    """A chain that liblzma cannot run as one filter chain (the first coder is not LZMA, or two LZMA coders follow each
    other): each coder is decoded as a folder of its own over the whole output of the one before; filters run over it.
    A filter may also come first (``7z a -m0=LZMA -m1=BCJ`` lists the filter second and so applies it to the packed
    stream: decoding runs the filter over the pack stream, then LZMA): the packed stream is gathered and the filter
    runs over it."""
    filter_first = _is_filter(folder.coders[order[0]])
    parts: list[bytes] = []
    got = [0]
    first_cap = folder.unpack_sizes[order[0]]
    if filter_first:
        def feed(b: bytes) -> Iterator[bytes]:
            parts.append(b)
            return iter(())

        flush = None
    else:
        dec, flush = _decoder(_Folder([folder.coders[order[0]]], [], [0], [first_cap]), tick)

        def feed(b: bytes) -> Iterator[bytes]:
            for piece in dec(b):
                got[0] += len(piece)
                if got[0] > first_cap + STAGE_SLACK:
                    raise _Bad(f"a coder produced more than its stated size ({first_cap})")
                parts.append(piece)
            return iter(())

    def finish(written: int) -> bytes:
        raw = b"".join(parts)
        if flush is not None:
            raw = (raw + flush(len(raw)))[:first_cap]
        for i in order[0 if filter_first else 1:]:
            c = folder.coders[i]
            if _is_filter(c):
                raw = _post_filter(c, raw)
                continue
            cap = folder.unpack_sizes[i]
            d2, f2 = _decoder(_Folder([c], [], [0], [cap]), tick)
            out, n = [], 0
            for piece in d2(raw):
                n += len(piece)
                if n > cap + STAGE_SLACK:
                    raise _Bad(f"a coder produced more than its stated size ({cap})")
                out.append(piece)
            raw = (b"".join(out) + f2(n))[:cap]
        return raw[written:]

    return feed, finish

def _deflate64_decoder(folder: _Folder):
    """Deflate64 (no streaming decoder): the packed stream is gathered, then decoded at the end within the folder size."""
    packed = bytearray()
    size = folder.unpack_sizes[0]

    def feed(b: bytes) -> Iterator[bytes]:
        packed.extend(b)
        return iter(())

    def flush(written: int) -> bytes:
        try:
            out, _ = inflate(bytes(packed), True, size)
        except InflateError as e:
            raise _Bad(f"Deflate64: {e}") from e
        return out[written:]

    return feed, flush


def _own_filter_decoder(folder: _Folder, order: list[int], tick):
    """The coders up to the last are decoded as a chain of their own; the last is a filter liblzma lacks (ARM64, Swap2,
    Swap4) and runs over their output."""
    last = folder.coders[order[-1]]
    if last.cid == RISCV_7Z:
        flt = cod_filters.Riscv(int.from_bytes(last.props[:4], "little") if last.props else 0)
    else:
        flt = cod_filters.Arm64() if last.cid == ARM64_7Z else cod_filters.Swap(2 if last.cid == SWAP2 else 4)
    if last.cid == ARM64_7Z and last.props:
        raise _Bad("ARM64 filter with a start offset")
    inner = [folder.coders[i] for i in order[:-1]]
    sub = _Folder(inner, [(j + 1, j) for j in range(len(inner) - 1)], [0],
                  [folder.unpack_sizes[i] for i in order[:-1]])
    dec, flush = _decoder(sub, tick)

    fed = {"n": 0}  # what the inner chain has produced: its flush() needs it

    def feed(b: bytes) -> Iterator[bytes]:
        for piece in dec(b):
            fed["n"] += len(piece)
            yield flt.run(piece)

    def finish(written: int) -> bytes:
        return flt.run(flush(fed["n"]), True)

    return feed, finish


def _decoder(folder: _Folder, tick=None):
    """feed(chunk) -> iterator of output pieces (each at most OUT_STEP), plus flush(written) for the bytes the
    decoder still holds when the input ends (``written`` is the output produced so far), for the folder's coder
    chain."""
    coders = folder.coders
    if len(coders) == 1 and coders[0].n_in == 1:
        cid = coders[0].cid
        if cid == COPY:
            return (lambda b: iter((b,))), (lambda written: b"")
        if cid == DEFLATE:
            z = zlib.decompressobj(-15)

            def inflate(b: bytes) -> Iterator[bytes]:
                yield z.decompress(b, OUT_STEP)
                while z.unconsumed_tail:
                    yield z.decompress(z.unconsumed_tail, OUT_STEP)
            return inflate, (lambda written: z.flush(OUT_STEP))
        if cid == BZIP2:
            return _stepped(bz2.BZ2Decompressor()), (lambda written: b"")
        if cid == DEFLATE64:
            return _deflate64_decoder(folder)
        if cid == ZSTD7:
            return _zstd_decoder(folder)
    order = _chain_order(folder)
    if order is not None and len(order) > 1 and coders[order[-1]].cid in (ARM64_7Z, SWAP2, SWAP4, RISCV_7Z):
        return _own_filter_decoder(folder, order, tick)
    if order is not None and len(order) > 1 and (coders[order[0]].cid not in (LZMA1, LZMA2)
                                                 or sum(c.cid in (LZMA1, LZMA2) for c in coders) > 1):
        return _staged_decoder(folder, order, tick)
    if order is not None and coders[order[0]].cid == PPMD:
        return _ppmd_decoder(folder, order, tick)
    if any(c.cid == AES for c in coders):
        raise _Bad("encrypted")
    filters = _lzma_filters(folder)
    if filters is None:
        raise _Bad("unsupported coder " + ",".join(c.cid.hex() for c in coders))
    if len(filters) == 1:
        return _stepped(lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)), (lambda written: b"")
    # A branch filter (x86 BCJ, ARM, ...) over LZMA. Python's raw decoder cannot run the filter alone, and it
    # keeps the last few bytes of the filter's output back until more input arrives; liblzma would release them
    # only on LZMA_FINISH, which the module never passes. Those bytes are the LZMA output's last bytes, passed
    # through unchanged, so the LZMA stage is decoded alongside (its output is only kept as a short tail) and the
    # missing bytes are taken from that tail at the end.
    combined = _stepped(lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters))
    plain = _stepped(lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[filters[-1]]))
    lzma_out = {"total": 0, "tail": b""}

    def feed(b: bytes) -> Iterator[bytes]:
        for piece in plain(b):
            lzma_out["total"] += len(piece)
            lzma_out["tail"] = (lzma_out["tail"] + piece)[-HOLDBACK_MAX:]
        yield from combined(b)

    def flush_branch(written: int) -> bytes:
        held = lzma_out["total"] - written
        return lzma_out["tail"][-held:] if 0 < held <= len(lzma_out["tail"]) else b""

    return feed, flush_branch


HOLDBACK_MAX = 64  # bytes a branch filter may hold back at the end of its input (x86 needs 4)


def _decode_graph(f, base: int, folder: _Folder, pack_off: int, sizes: list[int], limit: int, tick=None) -> bytes:
    """A folder whose coders have several inputs (BCJ2) or several pack streams: every coder is decoded in memory,
    each one from the output of the coders bound to its inputs or from its pack stream."""
    if any(s > limit for s in folder.unpack_sizes):
        raise LimitExceeded("7z folder exceeds the container budget")
    in_base, out_base, n = [], [], 0
    for c in folder.coders:
        in_base.append(n)
        n += c.n_in
    n = 0
    for c in folder.coders:
        out_base.append(n)
        n += c.n_out
    if any(c.n_out != 1 for c in folder.coders) or len(sizes) != len(folder.packed):
        raise _Bad("unsupported coder graph")
    feeds = {i: o for i, o in folder.binds}  # in-stream i takes out-stream o
    packed: dict[int, bytes] = {}
    pos = base + pack_off
    for idx, size in zip(folder.packed, sizes):
        f.seek(pos)
        packed[idx] = f.read(size)
        pos += size
    cache: dict[int, bytes] = {}
    busy: set[int] = set()

    def out_stream(o: int) -> bytes:
        if o in cache:
            return cache[o]
        if o in busy or not 0 <= o < len(folder.coders):
            raise _Bad("coder loop")
        busy.add(o)
        c = folder.coders[o]  # one out-stream per coder: out index == coder index
        ins = []
        for k in range(c.n_in):
            i = in_base[o] + k
            if i in feeds:
                ins.append(out_stream(feeds[i]))
            elif i in packed:
                ins.append(packed[i])
            else:
                raise _Bad("coder input without a source")
        want = folder.unpack_sizes[o]
        if c.cid == BCJ2:
            if len(ins) != 4:
                raise _Bad("BCJ2 needs four input streams")
            data = bcj2_decode(ins[0], ins[1], ins[2], ins[3], want)
        elif c.n_in == 1:
            dec, flush = _decoder(_Folder([c], [], [0], [want]), tick)
            parts, got = [], 0
            for piece in dec(ins[0]):
                parts.append(piece)
                got += len(piece)
                if got >= want:
                    break
            data = b"".join(parts)
            if got < want:
                data += flush(got)
            data = data[:want]
        else:
            raise _Bad("unsupported coder " + c.cid.hex())
        if len(data) < want:
            raise _Bad(f"coder produced {len(data)} of {want} bytes")
        busy.discard(o)
        cache[o] = data
        return data

    bound_outs = {o for _, o in folder.binds}
    finals = [o for o in range(len(folder.coders)) if o not in bound_outs]
    if len(finals) != 1:
        raise _Bad("folder has no single final output")
    return out_stream(finals[0])


def _decode_folder(f, base: int, folder: _Folder, pack_off: int, pack_size: int, out, limit: int, tick=None,
                   sizes: list[int] | None = None) -> int:
    """Decode one folder from the archive into the writable `out`; returns the bytes written."""
    size = folder.size()
    if size > limit or any(s > limit for s in folder.unpack_sizes):
        raise LimitExceeded("7z folder exceeds the container budget")
    if sizes is not None and (len(folder.packed) > 1 or any(c.cid == BCJ2 for c in folder.coders)):
        data = _decode_graph(f, base, folder, pack_off, sizes, limit, tick)
        out.write(data[:size])
        return min(len(data), size)
    dec, flush = _decoder(folder, tick)
    f.seek(base + pack_off)
    left, written = pack_size, 0
    while left > 0 and written < size:
        chunk = f.read(min(CHUNK, left))
        if not chunk:
            break
        left -= len(chunk)
        for data in dec(chunk):
            if written + len(data) > size:
                data = data[:size - written]
            out.write(data)
            written += len(data)
            if written >= size:
                break
    if written < size:
        data = flush(written)[:size - written]
        out.write(data)
        written += len(data)
    return written


@dataclass
class _File:
    name: str
    has_stream: bool
    is_dir: bool
    attrib: int | None


def _files(r: _R) -> list[_File]:
    n = r.count()
    empty_stream = [False] * n
    empty_file: list[bool] = []
    names: list[str] = []
    attrs: list[int | None] = [None] * n
    while True:
        t = r.byte()
        if t == K_END:
            break
        size = r.num()
        body = _R(r.take(size))
        if t == K_EMPTY_STREAM:
            empty_stream = body.bits(n)
        elif t == K_EMPTY_FILE:
            empty_file = body.bits(sum(empty_stream))
        elif t == K_NAME:
            if body.byte():
                raise _Bad("external names")
            raw = body.b[body.p:]
            names = [x.decode("utf-16-le", "replace") for x in _split_utf16(raw)][:n]
        elif t == K_ATTRIBUTES:
            d = body.defined(n)
            if body.byte():
                raise _Bad("external attributes")
            for i in range(n):
                if d[i]:
                    attrs[i] = struct.unpack("<I", body.take(4))[0]
    out, ei = [], 0
    for i in range(n):
        name = names[i] if i < len(names) else f"file{i}"
        if empty_stream[i]:
            # an empty stream that is not an empty file is a directory
            is_file = empty_file[ei] if ei < len(empty_file) else False
            ei += 1
            out.append(_File(name, False, not is_file, attrs[i]))
        else:
            out.append(_File(name, True, False, attrs[i]))
    return out


def _split_utf16(raw: bytes) -> list[bytes]:
    out, start = [], 0
    for i in range(0, len(raw) - 1, 2):
        if raw[i] == 0 and raw[i + 1] == 0:
            out.append(raw[start:i])
            start = i + 2
    return out


class SevenZip(Handler):
    name = "7z"
    magics = [(0, SIG)]
    is_filesystem = True  # member paths form a tree (an archived rootfs keeps /etc, /usr ...)
    priority = 60

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 32)
        if len(hdr) < 32 or hdr[:6] != SIG:
            return None
        nh_off, nh_size, nh_crc = struct.unpack_from("<QQI", hdr, 12)
        if zlib.crc32(hdr[12:32]) != struct.unpack_from("<I", hdr, 8)[0]:
            return None
        total = 32 + nh_off + nh_size
        if not 0 < nh_size <= MAX_HEADER or total > size - offset:
            return None
        if zlib.crc32(read_at(f, offset + 32 + nh_off, nh_size)) != nh_crc:
            return None
        return self.match(offset, total)

    def _header(self, f, offset: int, ctx) -> tuple[_Streams | None, list[_File]]:
        hdr = read_at(f, offset, 32)
        nh_off, nh_size = struct.unpack_from("<QQ", hdr, 12)
        if not 0 < nh_size <= MAX_HEADER:
            raise _Bad("next-header size")
        raw = read_at(f, offset + 32 + nh_off, nh_size)
        for _ in range(4):  # an encoded header decodes to another header
            r = _R(raw)
            t = r.byte()
            if t == K_ENCODED_HEADER:
                s = _streams(r)
                if not s.folders or not s.pack_sizes:
                    raise _Bad("encoded header without data")
                buf = io.BytesIO()
                _decode_folder(f, offset + 32, s.folders[0], s.pack_pos, s.pack_sizes[0], buf, MAX_HEADER)
                raw = buf.getvalue()
                continue
            if t != K_HEADER:
                raise _Bad("header type")
            streams, files = None, []
            while True:
                u = r.byte()
                if u == K_END:
                    break
                if u == K_ARCHIVE_PROPS:
                    while r.byte() != K_END:
                        r.take(r.num())
                elif u == K_ADD_STREAMS:
                    _streams(r)
                elif u == K_MAIN_STREAMS:
                    streams = _streams(r)
                elif u == K_FILES:
                    files = _files(r)
                else:
                    raise _Bad(f"header property {u}")
            return streams, files
        raise _Bad("nested encoded headers")

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            try:
                streams, files = self._header(f, offset, ctx)
            except _ERRORS as e:
                raise NotThisFormat(f"7z header: {e}") from e
            with_stream = [x for x in files if x.has_stream]
            for x in files:
                if not x.has_stream:
                    if x.is_dir:
                        ctx.add_dir(x.name, mode=_mode(x.attrib))
                    else:
                        ctx.add_file(x.name, b"", mode=_mode(x.attrib))
            if streams is None or not with_stream:
                return
            tmp = ctx.tempdir()
            pack_off = streams.pack_pos
            pack_idx = 0
            fi = 0
            for k, folder in enumerate(streams.folders):
                sizes = streams.sub_sizes[k] if k < len(streams.sub_sizes) else [folder.size()]
                psize = sum(streams.pack_sizes[pack_idx:pack_idx + len(folder.packed)])
                members = with_stream[fi:fi + len(sizes)]
                fi += len(sizes)
                path = tmp / f"folder{k}"
                try:
                    with open(path, "wb") as out:
                        got = _decode_folder(f, offset + 32, folder, pack_off, psize, out, ctx.budget_bytes,
                                             ctx.check,
                                             streams.pack_sizes[pack_idx:pack_idx + len(folder.packed)])
                    if got < folder.size():
                        ctx.warn(f"7z folder {k} decoded {got} of {folder.size()} bytes: members truncated")
                except _ERRORS as e:
                    ctx.warn(f"7z folder {k} not decoded: {e} ({len(members)} files)")
                    for x in members:
                        ctx.add_other(x.name, "undecoded-7z-member")
                    pack_off += psize
                    pack_idx += len(folder.packed)
                    continue
                pack_off += psize
                pack_idx += len(folder.packed)
                pos = 0
                crcs = streams.sub_crcs[k] if k < len(streams.sub_crcs) else []
                with open(path, "rb") as data:
                    for mi, (x, sz) in enumerate(zip(members, sizes)):
                        mode = _mode(x.attrib)
                        want = crcs[mi] if mi < len(crcs) else None
                        if want is not None and not _crc_ok(data, pos, sz, want):
                            ctx.warn(f"{x.name}: CRC32 mismatch after extraction")
                        data.seek(pos)
                        if mode is not None and stat.S_ISLNK(mode) and sz < 4096:
                            ctx.add_symlink(x.name, data.read(sz), mode=mode)
                        else:
                            ctx.add_file(x.name, data, length=sz, mode=mode)
                        pos += sz
                path.unlink(missing_ok=True)


def _crc_ok(data, pos: int, size: int, want: int) -> bool:
    data.seek(pos)
    crc, left = 0, size
    while left > 0:
        chunk = data.read(min(left, CHUNK))
        if not chunk:
            break
        crc = zlib.crc32(chunk, crc)
        left -= len(chunk)
    return left == 0 and crc == want


def _mode(attrib: int | None) -> int | None:
    if attrib is None or not attrib & 0x8000:
        return None
    return attrib >> 16


HANDLERS = [SevenZip]
