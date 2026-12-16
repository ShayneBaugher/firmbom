"""Build tests/fixtures/and/acme_payload.bin with the official update_metadata.proto (protoc output)."""
import bz2, hashlib, lzma, struct, sys, os, random
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "pb"))
import update_metadata_pb2 as um

BS = 4096
random.seed(11)
def rnd(n): return bytes(random.getrandbits(8) for _ in range(n))

# the system partition: 10 blocks. blocks 0-2 REPLACE (raw), 3-5 REPLACE_XZ (text), 6-7 ZERO, 8-9 REPLACE_BZ
raw = rnd(BS * 3)
txt = (b"acme system file contents\n" * 500)[:BS * 3]
bzd = (b"bz2 compressible block\n" * 500)[:BS * 2]
image = raw + txt + b"\0" * (BS * 2) + bzd

man = um.DeltaArchiveManifest()
man.block_size = BS
man.minor_version = 0
man.max_timestamp = 1790000000
man.security_patch_level = "2026-11-05"
man.partial_update = False
blobs = b""

def op(p, typ, dst, data=b""):
    global blobs
    o = p.operations.add()
    o.type = typ
    for s, n in dst:
        e = o.dst_extents.add(); e.start_block = s; e.num_blocks = n
    if data:
        o.data_offset = len(blobs); o.data_length = len(data)
        o.data_sha256_hash = hashlib.sha256(data).digest()
        blobs += data
    return o

p = man.partitions.add()
p.partition_name = "system"
p.version = "20261105"
op(p, um.InstallOperation.REPLACE, [(0, 3)], raw)
op(p, um.InstallOperation.REPLACE_XZ, [(3, 3)], lzma.compress(txt, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32))
op(p, um.InstallOperation.ZERO, [(6, 2)])
op(p, um.InstallOperation.REPLACE_BZ, [(8, 2)], bz2.compress(bzd))
p.new_partition_info.size = len(image)
p.new_partition_info.hash = hashlib.sha256(image).digest()

# a partition that is an incremental update: patched onto a base that is not in the payload
q = man.partitions.add()
q.partition_name = "vendor"
q.old_partition_info.size = 8 * BS
q.old_partition_info.hash = hashlib.sha256(b"base vendor build").digest()
q.new_partition_info.size = 8 * BS
q.new_partition_info.hash = hashlib.sha256(b"new vendor build").digest()
o = op(q, um.InstallOperation.SOURCE_COPY, [(0, 4)])
s = o.src_extents.add(); s.start_block = 0; s.num_blocks = 4
op(q, um.InstallOperation.REPLACE, [(4, 1)], rnd(BS))

# dynamic-partition metadata and an APEX table, as a real A/B payload carries them
dp = man.dynamic_partition_metadata
g = dp.groups.add(); g.name = "acme_dynamic_partitions"; g.size = 1 << 30; g.partition_names.extend(["system", "vendor"])
dp.snapshot_enabled = True; dp.vabc_enabled = True; dp.vabc_compression_param = "lz4"; dp.cow_version = 2
a = man.apex_info.add(); a.package_name = "com.acme.runtime"; a.version = 340090000; a.is_compressed = True

manifest = man.SerializeToString()
sigmsg = b""
hdr = b"CrAU" + struct.pack(">QQI", 2, len(manifest), len(sigmsg))
open("acme_payload.bin", "wb").write(hdr + manifest + sigmsg + blobs)
open("acme_system.img", "wb").write(image)
print(hashlib.sha256(image).hexdigest())
