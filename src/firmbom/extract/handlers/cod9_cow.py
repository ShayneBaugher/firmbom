"""Android virtual A/B snapshot COW files (version 2 and 3): the blocks they carry, written as an Android sparse image.

``cod4_cow`` names these files. A COW is an update for a base partition, so only the blocks its replace and zero operations
carry can be rebuilt: this handler decodes them (gzip, brotli, lz4 and zstd data, compression factors above one block) and
writes ``blocks.simg``, an Android sparse image of the new image's block range in which every block the file carries is
real data (RAW) or zeros (FILL) and every other block (copy and xor operations, which read the base, and blocks no
operation touches) is DONT_CARE. The sparse reader of this extractor then opens it like any partition image, expanding
DONT_CARE as zeros: a file system found inside is a partial view and the metadata says how many blocks are missing.
Layout and sources: ``codecs/cow.py``; checked against AOSP's own CowWriter and CowReader (``docs/lanes/codec9.md``).
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from ..codecs import CodecError, OutputLimit
from ..codecs import cow as C

SPARSE_MAGIC = 0xED26FF3A
RAW_C, FILL_C, DONT_C = 0xCAC1, 0xCAC2, 0xCAC3
RUN_MAX = 16 << 20  # bytes of one RAW chunk
MAX_BLOCKS = 1 << 24
MAX_CARRIED = 1 << 22  # blocks listed as carried (about 100 bytes each while the table is built)
MAX_TOUCHED = 1 << 26  # blocks the operations name, counting every rewrite of one block


class Cod9Cow(Handler):
    name = "cow-unpack"
    fmt = "android-cow"
    magics = [(0, C.MAGIC)]
    carvable = False
    priority = 56  # above cod4_cow (55), which only names the file

    def probe(self, f, offset, size):
        h = read_at(f, offset, C.H3)
        if len(h) < C.H2 or h[:8] != C.MAGIC:
            return None
        major, _minor, hsize, _fs, opsize, bsize = struct.unpack_from("<HHHHHI", h, 8)
        want = {2: (C.H2, C.OP2), 3: (C.H3, C.OP3)}.get(major)
        if want is None or (hsize, opsize) != want or bsize < 512 or bsize & (bsize - 1) or bsize > 1 << 24:
            return None
        try:  # the operations must parse and carry blocks; anything else is left to cod4_cow, which names it
            cow = C.parse(lambda off, n: read_at(f, offset + off, n), size - offset)
        except (CodecError, OutputLimit):
            return None
        if not cow.complete or not any(op.type in (C.REPLACE, C.ZERO) for op in cow.ops):
            return None
        return self.match(offset, None, version=major, block_size=bsize)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            end = length if length is not None else None
            if end is None:
                f.seek(0, 2)
                end = f.tell() - offset

            def read(off: int, n: int) -> bytes:
                return read_at(f, offset + off, n)

            try:
                cow = C.parse(read, end)
                C.check_limit(cow, MAX_BLOCKS * cow.block_size)
            except (CodecError, OutputLimit) as e:  # cod4_cow then names it
                raise NotThisFormat(f"COW operations do not parse: {e}") from None
            self._unpack(ctx, cow, read)

    def _unpack(self, ctx: ExtractContext, cow: C.Cow, read) -> None:
        counts: dict[str, int] = {}
        for op in cow.ops:
            counts[C.NAMES[op.type]] = counts.get(C.NAMES[op.type], 0) + 1
        carried: dict[int, tuple[int, int]] = {}  # block -> (operation index, block within its data) or (-1, 0) for zeros
        total = base = touched = 0
        for i, op in enumerate(cow.ops):
            ctx.check()
            n = 1 << op.factor if op.type == C.REPLACE else 1
            if len(carried) + n > MAX_CARRIED or touched > MAX_TOUCHED:
                # a table of operations that claim more blocks than a real update carries (a 2 MB file can claim 16 M
                # blocks and take 1.5 GiB of memory to list them)
                raise ctx.budget.overrun("max_file_bytes", MAX_CARRIED * cow.block_size, len(carried) * cow.block_size)
            touched += n
            if op.type in (C.REPLACE, C.ZERO, C.COPY, C.XOR):
                total = max(total, op.new_block + n)
            for k in range(n):
                if op.type == C.REPLACE:
                    carried[op.new_block + k] = (i, k)
                elif op.type == C.ZERO:
                    carried[op.new_block] = (-1, 0)
                elif op.type in (C.COPY, C.XOR):
                    carried.pop(op.new_block, None)
                    base += 1
        meta = dict(cow_version=cow.version, cow_block_size=cow.block_size, cow_ops=counts, cow_complete=cow.complete,
                    cow_compression=C.ALGOS.get(cow.algo, "per operation") if cow.version == 3 else "per operation",
                    cow_base_blocks=base)
        ctx.meta.update(meta)
        if not carried:
            ctx.add_other("cow-image", "android-cow")
            ctx.warn("Android COW carries no replace or zero operation (copy and xor operations read the base image): "
                     "named, not unpacked")
            return
        path = ctx.tempdir() / "blocks.simg"
        stats = _write_sparse(ctx, cow, read, carried, total, path)
        ctx.meta.update(cow_replaced_blocks=stats["raw"], cow_zero_blocks=stats["zero"], cow_unreadable_ops=stats["bad"],
                        cow_image_blocks=total)
        ctx.add_file("blocks.simg", path)
        ctx.warn(f"Android COW v{cow.version} ({counts}): {stats['raw']} blocks of data and {stats['zero']} zero blocks "
                 f"written to blocks.simg of {total} blocks; {total - stats['raw'] - stats['zero']} blocks are "
                 "DONT_CARE (they read the base image or no operation writes them)"
                 + (f"; {stats['bad']} operations did not decode and were left out" if stats["bad"] else ""))


class _Units:
    """Decoded replace operations, a few kept while a run walks through the blocks of one."""

    def __init__(self, cow: C.Cow, read):
        self.cow, self.read, self.cache, self.bad = cow, read, {}, set()

    def block(self, idx: int, k: int) -> bytes | None:
        if idx in self.bad:
            return None
        data = self.cache.get(idx)
        if data is None:
            op = self.cow.ops[idx]
            try:
                data = C.decode(self.cow, op, self.read(op.source, op.data_length))
            except CodecError:
                self.bad.add(idx)
                return None
            if len(self.cache) >= 4:
                self.cache.pop(next(iter(self.cache)))
            self.cache[idx] = data
        bs = self.cow.block_size
        return data[k * bs:(k + 1) * bs] if (k + 1) * bs <= len(data) else None


class _Sparse:
    """Writes the chunks of an Android sparse image from runs of RAW and zero (FILL) blocks, DONT_CARE in between."""

    def __init__(self, out, block_size: int):
        self.out, self.bs = out, block_size
        self.chunks = 0
        self.pos = 0  # first block not yet described
        self.kind = ""  # the open run: "raw" or "zero"
        self.start = 0
        self.data: list[bytes] = []
        self.n = 0
        self.raw_blocks = self.zero_blocks = 0

    def _chunk(self, kind: int, blocks: int, payload: bytes = b"") -> None:
        self.out.write(struct.pack("<HHII", kind, 0, blocks, 12 + len(payload)))
        self.out.write(payload)
        self.chunks += 1

    def close(self) -> None:
        if not self.kind:
            return
        if self.start > self.pos:
            self._chunk(DONT_C, self.start - self.pos)
        if self.kind == "raw":
            self._chunk(RAW_C, self.n, b"".join(self.data))
            self.raw_blocks += self.n
        else:
            self._chunk(FILL_C, self.n, b"\0\0\0\0")
            self.zero_blocks += self.n
        self.pos = self.start + self.n
        self.kind, self.data, self.n = "", [], 0

    def add(self, blk: int, kind: str, data: bytes = b"") -> None:
        if self.kind and (kind != self.kind or blk != self.start + self.n or (kind == "raw" and self.n * self.bs >= RUN_MAX)):
            self.close()
        if not self.kind:
            self.kind, self.start = kind, blk
        self.n += 1
        if kind == "raw":
            self.data.append(data)

    def finish(self, total: int) -> None:
        self.close()
        if total > self.pos:
            self._chunk(DONT_C, total - self.pos)
        self.out.seek(0)
        self.out.write(struct.pack("<IHHHHIIII", SPARSE_MAGIC, 1, 0, 28, 12, self.bs, total, self.chunks, 0))


def _write_sparse(ctx: ExtractContext, cow: C.Cow, read, carried, total: int, path) -> dict[str, int]:
    units = _Units(cow, read)
    room = ctx.budget.file_room()[0]
    with open(path, "wb") as out:
        out.write(b"\0" * 28)
        sp = _Sparse(out, cow.block_size)
        for blk in sorted(carried):
            ctx.check()
            idx, k = carried[blk]
            if idx < 0:
                sp.add(blk, "zero")
                continue
            data = units.block(idx, k)
            if data is not None:
                sp.add(blk, "raw", data)
                if sp.raw_blocks * cow.block_size + sp.n * cow.block_size > room:
                    raise ctx.budget.overrun("max_file_bytes", room, sp.raw_blocks * cow.block_size)
        sp.finish(total)
    return {"raw": sp.raw_blocks, "zero": sp.zero_blocks, "bad": len(units.bad)}


HANDLERS = [Cod9Cow]