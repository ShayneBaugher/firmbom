"""sparsepack.py <image> <out.spk.xz> [blocksize]: keep only the non-zero blocks of a big mostly-empty image.

Format (before xz): b"SPK1", u64 total size, u32 block size, then records (u64 offset, u32 length, data) for runs of
non-zero blocks. tests/test_fs_sparse.py expands it.
"""
import lzma
import struct
import sys

src, dst = sys.argv[1], sys.argv[2]
bs = int(sys.argv[3]) if len(sys.argv) > 3 else 4096
out = bytearray(b"SPK1")
with open(src, "rb") as f:
    f.seek(0, 2)
    total = f.tell()
    f.seek(0)
    out += struct.pack("<QI", total, bs)
    run_off, run = None, bytearray()
    off = 0
    while off < total:
        b = f.read(bs)
        if any(b):
            if run_off is None:
                run_off = off
            run += b
        elif run_off is not None:
            out += struct.pack("<QI", run_off, len(run)) + run
            run_off, run = None, bytearray()
        off += len(b)
    if run_off is not None:
        out += struct.pack("<QI", run_off, len(run)) + run
with open(dst, "wb") as g:
    g.write(lzma.compress(bytes(out), preset=9 | lzma.PRESET_EXTREME))
print(dst, len(out), "->", len(lzma.compress(bytes(out), preset=9)))
