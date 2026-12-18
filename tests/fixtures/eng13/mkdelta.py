"""Build the delta-payload fixtures of tests/test_eng13_payload.py (run in WSL; see README.md).

    python3 mkdelta.py OUTDIR UPDATE_ENGINE_SCRIPTS_DIR AOSP_BSDIFF

Writes acme_base_system.img (the previous build), acme_delta_payload.bin (an incremental payload, serialised with the
AOSP ``update_metadata.proto`` bindings), acme_new_system.img (what applying it must give) and its SHA-256.
"""
import hashlib, os, random, struct, subprocess, sys, tempfile

out, ue, bsdiff = sys.argv[1:4]
sys.path.insert(0, ue)
import update_metadata_pb2 as um

BS = 4096
HOLE = (1 << 64) - 1
random.seed(13)


def rnd(n):
    return bytes(random.getrandbits(8) for _ in range(n))


def text(tag, n):
    return "".join(f"acme {tag} record {i}\n" for i in range(n))[:n].encode()


# the previous build: 16 blocks
base = text("alpha", BS * 4) + rnd(BS * 3) + text("beta", BS * 5) + rnd(BS * 4)
assert len(base) == BS * 16
blk = lambda img, i, n=1: img[i * BS:(i + n) * BS]

# the new build (16 blocks): blocks 0-1 copied, 2-3 from a hole + block 0, 4-8 patched from base 4-6 + 10-11,
# 9-12 patched (brotli) from base 12-15, 13 a new random block (REPLACE), 14-15 zeros
patched = bytearray(blk(base, 4, 3) + blk(base, 10, 2))
patched[100:140] = b"ACME PATCHED BYTES 0123456789 ABCDEFGH.."
patched[BS * 3 + 5:BS * 3 + 25] = b"*" * 20
patched = bytes(patched)
brot = bytearray(blk(base, 12, 4))
for i in range(0, len(brot), 700):
    brot[i] ^= 0x5A
brot = bytes(brot)
fresh = rnd(BS)
tail = bytearray(blk(base, 14))
tail[7::13] = bytes(len(tail[7::13]))
tail = bytes(tail)
new = blk(base, 0, 2) + bytes(BS) + blk(base, 0) + patched + brot + fresh + tail + bytes(BS)
assert len(new) == BS * 16, len(new)

man = um.DeltaArchiveManifest()
man.block_size = BS
man.minor_version = 7
man.max_timestamp = 1790000000
blobs = b""


def add(p, typ, dst, src=(), data=b"", src_bytes=None):
    global blobs
    o = p.operations.add()
    o.type = typ
    for s, n in src:
        e = o.src_extents.add(); e.start_block = s; e.num_blocks = n
    for s, n in dst:
        e = o.dst_extents.add(); e.start_block = s; e.num_blocks = n
    if src_bytes is not None:
        o.src_sha256_hash = hashlib.sha256(src_bytes).digest()
    if data:
        o.data_offset = len(blobs); o.data_length = len(data)
        o.data_sha256_hash = hashlib.sha256(data).digest()
        blobs += data


def diff(old, newb, fmt, typ):
    d = tempfile.mkdtemp()
    for n, b in (("o", old), ("n", newb)):
        open(f"{d}/{n}", "wb").write(b)
    cmd = [bsdiff, "--format", fmt]
    if typ:
        cmd += ["--type", typ]
    subprocess.check_call(cmd + [f"{d}/o", f"{d}/n", f"{d}/p"])
    return open(f"{d}/p", "rb").read()


p = man.partitions.add()
p.partition_name = "system"
p.old_partition_info.size = len(base)
p.old_partition_info.hash = hashlib.sha256(base).digest()
p.new_partition_info.size = len(new)
p.new_partition_info.hash = hashlib.sha256(new).digest()
add(p, um.InstallOperation.SOURCE_COPY, [(0, 2)], [(0, 2)], src_bytes=blk(base, 0, 2))
add(p, um.InstallOperation.SOURCE_COPY, [(2, 2)], [(HOLE, 1), (0, 1)], src_bytes=bytes(BS) + blk(base, 0))
src = blk(base, 4, 3) + blk(base, 10, 2)
add(p, um.InstallOperation.SOURCE_BSDIFF, [(4, 5)], [(4, 3), (10, 2)], diff(src, patched, "legacy", None), src)
src = blk(base, 12, 4)
add(p, um.InstallOperation.BROTLI_BSDIFF, [(9, 4)], [(12, 4)], diff(src, brot, "bsdf2", "brotli"), src)
add(p, um.InstallOperation.REPLACE, [(13, 1)], data=fresh)
add(p, um.InstallOperation.SOURCE_BSDIFF, [(14, 1)], [(14, 1)], diff(blk(base, 14), tail, "bsdf2", "bz2"), blk(base, 14))
add(p, um.InstallOperation.ZERO, [(15, 1)])

# independent check: AOSP's own bspatch (with extents) applies every bsdiff operation of the payload to the base
bspatch = os.path.join(os.path.dirname(bsdiff), "aosp-bspatch")
tmp = tempfile.mkdtemp()
open(f"{tmp}/old", "wb").write(base)
open(f"{tmp}/new", "wb").write(bytes(len(new)))
for i, o in enumerate(p.operations):
    if o.type in (um.InstallOperation.SOURCE_BSDIFF, um.InstallOperation.BROTLI_BSDIFF):
        open(f"{tmp}/patch", "wb").write(blobs[o.data_offset:o.data_offset + o.data_length])
        ext = lambda xs: ",".join(f"{e.start_block * BS}:{e.num_blocks * BS}" for e in xs)
        subprocess.check_call([bspatch, f"{tmp}/old", f"{tmp}/new", f"{tmp}/patch", ext(o.src_extents), ext(o.dst_extents)])
        got = open(f"{tmp}/new", "rb").read()
        for e in o.dst_extents:
            assert got[e.start_block * BS:(e.start_block + e.num_blocks) * BS] == new[e.start_block * BS:(e.start_block + e.num_blocks) * BS], i
print("AOSP bspatch agrees with every bsdiff operation")

manifest = man.SerializeToString()
hdr = b"CrAU" + struct.pack(">QQI", 2, len(manifest), 0)
open(f"{out}/acme_delta_payload.bin", "wb").write(hdr + manifest + blobs)
open(f"{out}/acme_base_system.img", "wb").write(base)
open(f"{out}/acme_new_system.img", "wb").write(new)
print(hashlib.sha256(base).hexdigest(), hashlib.sha256(new).hexdigest())
