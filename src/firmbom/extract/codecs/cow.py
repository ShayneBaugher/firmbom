"""Android virtual A/B snapshot COW files (``.cow``, libsnapshot / snapuserd), version 2 and 3: parse and read operations.

Layout (AOSP ``system/core/fs_mgr/libsnapshot/libsnapshot_cow``: ``cow_format.h``, ``parser_v2.cpp``, ``parser_v3.cpp``,
``cow_reader.cpp``; read for the layout, code written again; little-endian, packed):

* Header: magic ``0x436f77634f572121`` (u64), major, minor, header size (u16 each), footer size, op size (u16), block size
  (u32), cluster ops (u32), merged-op count (u64), scratch buffer size (u32): 38 bytes. Version 3 adds sequence-data count
  (u64), resume-point count and maximum (u32), op count and maximum (u64), compression algorithm and largest compression
  size (u32): 78 bytes.
* Version 2: after the header and the scratch buffer, clusters of ``cluster_ops`` 20-byte operations (type u8, compression
  u8, data length u16, new block u64, source u64) each followed by the data of its operations; a cluster operation's
  ``source`` is the length of the data region that follows; an 84-byte footer (type 255) ends the file. A replace
  operation's ``source`` is the absolute file offset of its data.
* Version 3: after the header and scratch buffer: the sequence data (u32 each), the resume points (16 bytes, maximum
  count), the operation table (``op_count_max`` entries of 16 bytes: data length u32, new block u32, source word u64 with
  type in bits 60-63, compression factor in bits 57-59 and the source in the low 48 bits) and then the data. Data of the
  operations follow each other in table order and a replace operation's source must equal the running position.
* A replace operation covers ``block_size << factor`` bytes (version 3; one block in version 2). Its data is stored as is
  when its length equals that (version 3 always; version 2 for no compression, lz4 and zstd), else compressed with the
  file's algorithm: gzip (a zlib stream), brotli, lz4 (block) or zstd (frame).

Copy and xor operations name blocks of the base image, so they cannot be rebuilt; replace and zero operations carry their
blocks.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field

from . import CodecError, OutputLimit

MAGIC = struct.pack("<Q", 0x436F77634F572121)
H2, H3 = 38, 78
OP2, OP3 = 20, 16
COPY, REPLACE, ZERO, LABEL, CLUSTER, XOR, SEQUENCE, FOOTER = 1, 2, 3, 4, 5, 6, 7, 255
NAMES = {COPY: "copy", REPLACE: "replace", ZERO: "zero", LABEL: "label", CLUSTER: "cluster", XOR: "xor",
         SEQUENCE: "sequence", FOOTER: "footer"}
ALGOS = {0: "none", 1: "gzip", 2: "brotli", 3: "lz4", 4: "zstd"}
MAX_OPS = 1 << 23
MAX_UNIT = 64 << 20  # one replace operation (AOSP writes at most 256 KiB, a compression factor of 6 on 4 KiB blocks)


@dataclass
class Op:
    type: int
    new_block: int
    data_length: int
    source: int
    factor: int = 0  # compression factor bits (version 3): the data covers block_size << factor bytes
    algo: int = 0  # compression algorithm of the data


@dataclass
class Cow:
    version: int
    block_size: int
    algo: int  # file algorithm (version 3); version 2 has it per operation
    ops: list[Op] = field(default_factory=list)
    complete: bool = True  # footer found (version 2); version 3 files always state their op count


def _u(fmt: str, b: bytes, at: int = 0):
    return struct.unpack_from(fmt, b, at)


def parse(read, size: int) -> Cow:
    """Read the header and operations of a COW file; ``read(offset, n)`` returns up to n bytes at an offset."""
    h = read(0, H3)
    if len(h) < H2 or h[:8] != MAGIC:
        raise CodecError("not an Android COW file")
    major, _minor, hsize, fsize, opsize, bsize, cluster, _merged, buf = _u("<HHHHHIIQI", h, 8)
    if bsize < 512 or bsize & (bsize - 1) or bsize > 1 << 24:
        raise CodecError("COW block size is not a power of two between 512 and 16 MiB")
    if major == 2:
        if hsize != H2 or opsize != OP2 or cluster == 1:
            raise CodecError("COW version 2 header fields are not the documented ones")
        return _parse2(read, size, bsize, cluster, hsize + buf)
    if major == 3:
        if hsize != H3 or opsize != OP3 or fsize != 0 or cluster != 0 or len(h) < H3:
            raise CodecError("COW version 3 header fields are not the documented ones")
        return _parse3(read, size, bsize, h, hsize, buf)
    raise CodecError(f"COW version {major} is not supported")


def _parse2(read, size: int, bsize: int, cluster: int, start: int) -> Cow:
    cow = Cow(2, bsize, 0, complete=False)
    pos, last_label = start, 0
    per = cluster or 1
    footer = None
    while footer is None and len(cow.ops) < MAX_OPS:
        n = min(per, (size - pos) // OP2)
        if n <= 0:
            break
        raw = read(pos, n * OP2)
        if len(raw) < n * OP2:
            break
        for i in range(n):
            t, comp, dlen, nb, src = struct.unpack_from("<BBHQQ", raw, i * OP2)
            if t == FOOTER:
                footer = (nb, src, dlen)
                break
            if t not in NAMES:
                raise CodecError(f"COW operation of unknown type {t}")
            cow.ops.append(Op(t, nb, dlen, src, 0, comp))
            pos += OP2
            if t == LABEL:
                last_label = len(cow.ops)
            if t == CLUSTER:
                pos += src
                break
            if cluster == 0 and t in (REPLACE, XOR):
                pos += dlen
        else:
            continue
    if footer is not None:  # the footer operation holds the size of the operations and their count
        ops_size, num_ops, _dlen = footer
        cow.complete = num_ops == len(cow.ops) and ops_size == num_ops * OP2
    if not cow.complete:
        del cow.ops[last_label:]  # only what a label has committed
    return cow


def _parse3(read, size: int, bsize: int, h: bytes, hsize: int, buf: int) -> Cow:
    seq, rcount, rmax, opc, opmax, algo, _maxc = _u("<QIIQQII", h, 38)
    if opc > opmax or opmax > MAX_OPS or seq > MAX_OPS or rmax > 1 << 16 or rcount > rmax or algo not in ALGOS:
        raise CodecError("COW version 3 counts out of range")
    table = hsize + buf + 4 * seq + 16 * rmax
    data_at = table + OP3 * opmax
    if data_at > size:
        raise CodecError("COW version 3 operation table passes the end of the file")
    raw = read(table, OP3 * opc)
    if len(raw) < OP3 * opc:
        raise CodecError("COW version 3 operation table is cut short")
    cow = Cow(3, bsize, algo)
    pos = data_at
    for i in range(opc):
        dlen, nb, word = struct.unpack_from("<IIQ", raw, i * OP3)
        t = word >> 60
        if t not in NAMES or t == FOOTER:
            raise CodecError(f"COW operation of unknown type {t}")
        op = Op(t, nb, dlen, word & ((1 << 48) - 1), (word >> 57) & 7, algo)
        if t == REPLACE and op.source != pos:
            raise CodecError("COW replace operation does not start where the previous data ends")
        pos += dlen
        cow.ops.append(op)
    if pos > size:
        raise CodecError("COW data passes the end of the file")
    return cow


def unit_bytes(cow: Cow, op: Op) -> int:
    """The bytes a replace operation holds once decompressed (a whole number of blocks)."""
    return cow.block_size << op.factor


def _lz4(data: bytes, n: int) -> bytes:
    try:
        import lz4.block  # type: ignore[import-not-found]
        return lz4.block.decompress(data, uncompressed_size=n)
    except ImportError:
        from . import lz4block
        return lz4block.decompress(data, n, n)


def decode(cow: Cow, op: Op, raw: bytes) -> bytes:
    """The block data of a replace operation from its stored bytes; CodecError when it does not come out exact."""
    n = unit_bytes(cow, op)
    if n > MAX_UNIT:
        raise CodecError(f"COW operation covers {n} bytes, more than a writer produces ({MAX_UNIT})")
    algo = op.algo
    stored = algo == 0 or (len(raw) == n and (cow.version == 3 or algo in (3, 4)))
    if stored:
        if len(raw) % cow.block_size or not raw:
            raise CodecError("COW stored data is not a whole number of blocks")
        return raw
    try:
        if algo == 1:
            d = zlib.decompressobj()
            out = d.decompress(raw, n)
            if not d.eof and not d.unconsumed_tail and d.decompress(b"", 1):
                raise CodecError("COW gzip data longer than the operation")
        elif algo == 2:
            import brotli  # type: ignore[import-not-found]
            d2 = brotli.Decompressor()  # a brotli stream of a few bytes can state gigabytes: stop at one byte too many
            out = d2.process(raw, output_buffer_limit=n + 1)
            if len(out) > n:
                raise CodecError("COW brotli data longer than the operation")
        elif algo == 3:
            out = _lz4(raw, n)
        elif algo == 4:
            import zstandard  # type: ignore[import-not-found]
            out = zstandard.ZstdDecompressor().decompress(raw, max_output_size=n)
        else:
            raise CodecError(f"COW compression algorithm {algo} is unknown")
    except ImportError:
        raise CodecError(f"no decoder for {ALGOS.get(algo, algo)} in this installation") from None
    except CodecError:
        raise
    except Exception as e:  # noqa: BLE001 - zlib, brotli, lz4 and zstandard each raise their own error type
        raise CodecError(f"COW {ALGOS.get(algo, algo)} data does not decode: {e}") from None
    if len(out) != n:
        raise CodecError(f"COW data decodes to {len(out)} bytes, not the {n} the operation covers")
    return out


def check_limit(cow: Cow, limit: int) -> None:
    blocks = max((op.new_block + (1 << op.factor) for op in cow.ops if op.type != LABEL), default=0)
    if blocks * cow.block_size > limit:
        raise OutputLimit(f"COW describes an image of {blocks * cow.block_size} bytes, over {limit}")
