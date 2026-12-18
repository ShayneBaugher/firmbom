"""Cluster and legacy file systems recognised and named, not opened: GFS2, OCFS2, VxFS, HPFS.

Same pattern as fs_named.py (one "other" entry names the volume, a warning gives the reason, the header's own statements go
to ``ctx.meta``); a volume that a reader above (priority 38) opens is not claimed here.

* GFS2: the superblock is block 16 of 4 KiB (offset 65536), a meta header (magic 0x01161970, big endian, type 1, format 100)
  followed by ``sb_fs_format`` (1800-1899) and ``sb_multihost_format`` (1900-1999), block size, lock protocol / table names
  and UUID (util-linux ``libblkid/superblocks/gfs.c``; checked on volumes written by ``mkfs.gfs2`` 3.5).
* OCFS2: the superblock is the inode of block 2 (offset ``2 << blocksize_bits``); it starts with ``OCFSV2`` and holds
  ``s_blocksize_bits`` at 248, ``s_clustersize_bits`` at 252, ``s_max_slots`` at 256, the label at 272 and the UUID at 336
  (field order of ``libblkid/superblocks/ocfs.c``; offsets checked on volumes written by ``mkfs.ocfs2`` 1.8.7).
* VxFS: ``vs_magic`` 0xA501FCF5 at 1 KiB (little endian) or 8 KiB (big endian), version, block size, size
  (``libblkid/superblocks/vxfs.c``, Linux ``fs/freevxfs/vxfs.h``). Not verified on a real volume (no writer).
* HPFS: sector 16 holds the super block (``magic`` 0xF995E849, ``magic1`` 0xFA53E9C5, version, functional version, root fnode,
  sector count; Linux ``fs/hpfs/hpfs.h``). Not verified on a real volume (no writer).
"""

from __future__ import annotations

import struct

from ..base import read_at
from .fs_named import _Named, _ascii

GFS2_MAGIC = b"\x01\x16\x19\x70"
GFS2_OFF = 65536
VXFS_MAGIC = 0xA501FCF5


class Gfs2(_Named):
    name = "gfs2-unread"
    fmt = "gfs2"
    kind = "gfs2"
    magics = [(GFS2_OFF, GFS2_MAGIC)]
    carvable = False
    reason = ("GFS2 volume (format {fs_format}, {block_size}-byte blocks, lock protocol {lockproto}), not read: no reader "
              "for its resource-group and dinode layout")

    def probe(self, f, offset, size):
        sb = read_at(f, offset + GFS2_OFF, 272)
        if len(sb) < 272 or sb[:4] != GFS2_MAGIC:
            return None
        _magic, mtype, _pad, mformat = struct.unpack_from(">IIQI", sb, 0)
        fs_format, multi, _p0, bsize, shift = struct.unpack_from(">IIIII", sb, 24)
        if mtype != 1 or not 1800 <= fs_format < 1900 or not 1900 <= multi < 2000:
            return None
        if bsize not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536) or (1 << shift) != bsize:
            return None
        return self.match(offset, None, fs_format=fs_format, multihost_format=multi, block_size=bsize,
                          lockproto=_ascii(sb[96:160]), locktable=_ascii(sb[160:224]), uuid=sb[256:272].hex())


class Ocfs2(_Named):
    name = "ocfs2-unread"
    fmt = "ocfs2"
    kind = "ocfs2"
    magics = [(2 << bits, b"OCFSV2\0\0") for bits in (10, 11, 12)]
    carvable = False
    reason = ("OCFS2 volume ({block_size}-byte blocks, {cluster_size}-byte clusters, {slots} node slot(s)), not read: "
              "no reader for its extent-tree and system-file layout")

    def probe(self, f, offset, size):
        for bits in (10, 11, 12):
            sb = read_at(f, offset + (2 << bits), 352)
            if len(sb) < 352 or sb[:8] != b"OCFSV2\0\0":
                continue
            bbits, cbits = struct.unpack_from("<II", sb, 248)
            slots = struct.unpack_from("<H", sb, 256)[0]
            if bbits != bits or not 12 <= cbits <= 20 or not 1 <= slots <= 255:
                continue
            return self.match(offset, None, block_size=1 << bbits, cluster_size=1 << cbits, slots=slots,
                              label=_ascii(sb[272:336]), uuid=sb[336:352].hex())
        return None


class Vxfs(_Named):
    name = "vxfs-unread"
    fmt = "vxfs"
    kind = "vxfs"
    magics = [(1024, struct.pack("<I", VXFS_MAGIC)), (8192, struct.pack(">I", VXFS_MAGIC))]
    carvable = False
    reason = "VxFS volume (layout version {version}, {block_size}-byte blocks, {byte_order} endian), not read"

    def probe(self, f, offset, size):
        for off, order in ((1024, "<"), (8192, ">")):
            sb = read_at(f, offset + off, 48)
            if len(sb) < 48 or struct.unpack_from(order + "I", sb, 0)[0] != VXFS_MAGIC:
                continue
            version, bsize, total, dsize = struct.unpack_from(order + "I", sb, 4)[0], \
                struct.unpack_from(order + "I", sb, 32)[0], struct.unpack_from(order + "I", sb, 36)[0], \
                struct.unpack_from(order + "I", sb, 40)[0]
            if not 1 <= version <= 12 or bsize not in (512, 1024, 2048, 4096, 8192) or not 0 < dsize <= total:
                continue
            return self.match(offset, None, version=version, block_size=bsize, blocks=total,
                              byte_order="little" if order == "<" else "big")
        return None


class Hpfs(_Named):
    name = "hpfs-unread"
    fmt = "hpfs"
    kind = "hpfs"
    magics = [(0x2000, struct.pack("<II", 0xF995E849, 0xFA53E9C5))]
    carvable = False
    reason = "HPFS volume (version {version}, {sectors} sectors), not read"

    def probe(self, f, offset, size):
        sb = read_at(f, offset + 0x2000, 32)
        if len(sb) < 32:
            return None
        magic, magic1, version, funcver, zero, root, nsec = struct.unpack_from("<IIBBHII", sb, 0)
        if magic != 0xF995E849 or magic1 != 0xFA53E9C5 or zero != 0 or version not in (2, 3, 4):
            return None
        if funcver not in (2, 3, 4) or not 32 < root < nsec or nsec * 512 > (4 << 40):
            return None
        return self.match(offset, None, version=version, functional_version=funcver, sectors=nsec, root_fnode=root)


HANDLERS = [Gfs2, Ocfs2, Vxfs, Hpfs]
