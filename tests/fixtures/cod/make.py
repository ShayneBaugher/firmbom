#!/usr/bin/env python3
"""Rebuilds the fixtures of tests/test_cod_*.py with the reference tools (run in a Linux shell, from this directory):

    python3 make.py            # all groups
    python3 make.py lzip xz    # chosen groups

Every fixture is a compressed form of tests/test_cod_support.payload() (or of a named part of it); the tests decode it
with firmbom and compare the SHA-256 with the payload's. Tool versions are in README.md.
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
from test_cod_support import payload  # noqa: E402

OUT = HERE
W = os.path.join(HERE, "_work")
GROUPS = {}


def group(fn):
    GROUPS[fn.__name__] = fn
    return fn


def put(name, data):
    open(os.path.join(OUT, name), "wb").write(data)


def run(cmd, data=None, cwd=None):
    r = subprocess.run(cmd, shell=True, input=data, capture_output=True, cwd=cwd or W, executable="/bin/bash")
    if r.returncode:
        raise SystemExit(f"failed: {cmd}\n{r.stderr.decode()}")
    return r.stdout


@group
def lzip():
    p = payload()
    put("p.lz", run("lzip -9 -c", p))
    h = len(p) // 2
    put("p_multi.lz", run("lzip -c", p[:h]) + run("lzip -c", p[h:]))
    put("p_plz.lz", run("plzip -c -B 8192", p))


@group
def zstd():
    p = payload()
    h = len(p) // 2
    put("p.zst", run("zstd -q -19 -c", p))
    put("p_multi.zst", run("zstd -q -c", p[:h]) + run("zstd -q -c", p[h:]))
    put("p_blocks.zst", run("zstd -q -B1024 --no-check -c", p))  # many blocks, no content checksum
    import zstandard  # python3-zstandard: a trained dictionary, so that the frame carries a dictionary id
    samples = [p[i:i + 300] for i in range(0, len(p), 150)]
    d = zstandard.train_dictionary(1200, samples, dict_id=0x5EED)
    put("p_dict.zst", zstandard.ZstdCompressor(dict_data=d).compress(p))


@group
def lz4():
    p = payload()
    h = len(p) // 2
    put("p.lz4", run("lz4 -q -9 -c", p))
    put("big_b4.lz4", run("lz4 -q -B4 -BD -c", p * 12))  # 64 KiB linked blocks, several of them
    put("p_nosum.lz4", run("lz4 -q --no-frame-crc -c", p))
    put("p_blocksum.lz4", run("lz4 -q -BX -c", p))
    put("p_multi.lz4", run("lz4 -q -c", p[:h]) + run("lz4 -q -c", p[h:]))
    put("p_legacy.lz4", run("lz4 -q -l -c", p))


@group
def xz():
    p = payload()
    h = len(p) // 2
    put("p_arm64.xz", run("xz --arm64 --lzma2 -c", p))
    put("p_x86.xz", run("xz --x86 --lzma2 -c", p))
    put("p_crc64.xz", run("xz -C crc64 -c", p))
    put("p_sha256.xz", run("xz -C sha256 -c", p))
    put("p_multi.xz", run("xz -c", p[:h]) + b"\0" * 8 + run("xz -c", p[h:]))  # two streams, stream padding between
    put("p_blocks.xz", run("xz --block-size=4096 -T1 -c", p))  # several blocks
    put("p_arm64_delta.xz", run("xz --arm64 --delta=dist=4 --lzma2 -c", p))  # arm64 first, delta second


@group
def bzip2():
    p = payload()
    h = len(p) // 2
    put("p_multi.bz2", run("bzip2 -c", p[:h]) + run("bzip2 -c", p[h:]))
    put("p.bz2", run("bzip2 -9 -c", p))

def tree_files():
    """the three files of the archive fixtures: text, noise, code-like (names a.txt, b.bin, c.bin)"""
    d = os.path.join(W, "tree")
    os.makedirs(d, exist_ok=True)
    for name, part in (("a.txt", "t"), ("b.bin", "b"), ("c.bin", "c")):
        open(os.path.join(d, name), "wb").write(payload(part))
    return d


@group
def sevenzip():
    d = tree_files()
    for nm, opts in (("arm64", "-mf=ARM64 -m0=lzma2"), ("swap4", "-m0=swap4 -m1=lzma2"), ("swap2", "-m0=swap2 -m1=lzma2"),
                     ("deflate64", "-m0=deflate64"), ("bcj", "-mf=BCJ -m0=lzma2")):
        out = os.path.join(OUT, f"t_{nm}.7z")
        if os.path.exists(out):
            os.remove(out)
        run(f"7z a -bd -y -mtm=off -mtc=off -mta=off -mx=9 {opts} {out} a.txt b.bin c.bin", cwd=d)


@group
def zipmethods():
    d = tree_files()
    for nm, opts in (("deflate64", "-mm=Deflate64"), ("xz", "-mm=XZ"), ("lzma", "-mm=LZMA"), ("bzip2", "-mm=BZip2")):
        out = os.path.join(OUT, f"t_{nm}.zip")
        if os.path.exists(out):
            os.remove(out)
        run(f"7z a -bd -y -tzip -mtm=off -mtc=off -mta=off {opts} {out} a.txt b.bin c.bin", cwd=d)

@group
def lzma():
    p = payload()
    put("p_lc0.lzma", run("xz --format=lzma --lzma1=lc=0,lp=2,pb=0 -c", p))
    put("p_lc4.lzma", run("xz --format=lzma --lzma1=preset=6,lc=4,lp=0,pb=4 -c", p))

@group
def arthin():
    d = tree_files()
    out = os.path.join(OUT, "thin.a")
    if os.path.exists(out):
        os.remove(out)
    run(f"ar rcsT {out} a.txt b.bin c.bin", cwd=d)

@group
def rar():
    d = tree_files()
    open(os.path.join(d, "empty"), "wb").close()
    out = os.path.join(OUT, "solid_empty.rar")
    if os.path.exists(out):
        os.remove(out)
    run(f"rar a -ma5 -s -m3 -inul {out} a.txt empty b.bin c.bin", cwd=d)  # solid, with an empty file between the others

@group
def lrzip():
    p = payload()
    open(os.path.join(W, "p.bin"), "wb").write(p)
    for nm, opt in (("lzo", "-l"), ("zpaq", "-z")):
        out = os.path.join(OUT, f"p_{nm}.lrz")
        if os.path.exists(out):
            os.remove(out)
        run(f"lrzip -q {opt} -o {out} -f p.bin")

@group
def compress():
    p = payload()
    put("p_sparse.Z", run("compress -c", b"\0" * (6 << 20) + p + b"\0" * (6 << 20)))  # ~12 MB from a few KB: sparse, like a disk image

@group
def lzop():
    p = payload()
    h = len(p) // 2
    put("p.lzo", run("lzop -c -9", p))  # adler32 of the uncompressed and of the compressed data per block
    put("p_crc32.lzo", run("lzop -c --crc32", p))
    put("p_parts.lzo", run("lzop -c", p[:h]) + run("lzop -c", p[h:]))  # two files back to back, as a tar split into parts

@group
def xzriscv():
    """The RISC-V filter needs xz 5.6 (the distribution's 5.4 lacks it): build it from the release tarball and point
    XZ56 at the binary."""
    xz = os.environ.get("XZ56", "xz")
    p = payload()
    put("p_riscv.xz", run(f"{xz} --riscv --lzma2=preset=6 -c", p))

if __name__ == "__main__":
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(W)
    for g in (sys.argv[1:] or sorted(GROUPS)):
        GROUPS[g]()
    shutil.rmtree(W, ignore_errors=True)
