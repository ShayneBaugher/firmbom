"""Volumes recognised and named, but not opened: LUKS (encrypted), bcachefs, ZFS, JFS, NILFS2, AXFS.

Same pattern as unread_fs.py: one "other" entry names the volume, a warning gives the reason, and the header's own
statements (version, cipher, label, sizes) go to ``ctx.meta`` so the report says more than "unknown". Nothing is
decoded and no content is added, so a scan is marked incomplete rather than silently short.

Sources: LUKS1 on-disk format (cryptsetup docs, LUKS1 "On-Disk Format Specification") and LUKS2 on-disk format
(gitlab.com/cryptsetup/LUKS2-docs); bcachefs superblock (bcachefs-tools / "bcachefs principles of operation");
ZFS label and uberblock (Sun "ZFS On-Disk Specification", 2006; OpenZFS ``sys/vdev_impl.h``, ``sys/uberblock_impl.h``);
JFS superblock (IBM "JFS Overview", jfsutils ``jfs_superblock.h`` field list); NILFS2 superblock (kernel
``Documentation/filesystems/nilfs2.rst`` and ``include/uapi/linux/nilfs2_ondisk.h`` field list); AXFS (Advanced XIP
File System, ``axfs_fs.h`` of the 2010 patch set).

A volume that a reader below this one opens is not claimed here (priority 38).
"""

from __future__ import annotations

import json
import struct
import zlib

from ..base import ExtractContext, Handler, Match, read_at

LUKS_MAGICS = (b"LUKS\xba\xbe", b"SKUL\xba\xbe")
BCACHEFS_MAGIC = bytes.fromhex("c68573f666ce90a9d96a60cf803df7ef")
ZFS_UB_MAGIC = 0x00BAB10C
ZFS_LABEL_UB_OFF = 0x20000
ZFS_NVLIST_OFF = 0x4000


def _ascii(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("ascii", "replace")


def _printable(b: bytes) -> bool:
    s = b.split(b"\0", 1)[0]
    return bool(s) and all(32 <= c < 127 for c in s) and not any(b[len(s):])


class _Named(Handler):
    """Base: subclass sets ``kind`` (entry name) and ``reason``; ``probe`` fills ``info``."""

    is_filesystem = False
    priority = 38
    kind = ""
    reason = ""

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match) -> None:
        ctx.add_other(f"{self.kind}-volume", self.name)
        ctx.warn(f"{self.kind}: {self.reason.format(**m.info)}")
        ctx.meta[self.kind] = dict(m.info)


class Luks(_Named):
    name = "luks-unread"
    fmt = "luks"
    kind = "luks"
    magics = [(0, m) for m in LUKS_MAGICS]
    reason = ("encrypted volume (LUKS{version}, {cipher}), not read: the data needs the passphrase or key, which "
              "firmbom does not take")

    def probe(self, f, offset, size):
        head = read_at(f, offset, 4096)
        if len(head) < 592 or head[:6] not in LUKS_MAGICS:
            return None
        version = struct.unpack_from(">H", head, 6)[0]
        if version == 1:
            cipher, mode, hashspec = head[8:40], head[40:72], head[72:104]
            if not (_printable(cipher) and _printable(mode) and _printable(hashspec)):
                return None
            payload, keybytes = struct.unpack_from(">II", head, 104)
            if keybytes not in (16, 24, 32, 48, 64) or payload < 8:
                return None
            slots = [struct.unpack_from(">I", head, 208 + 48 * i)[0] for i in range(8)]
            active = sum(1 for s in slots if s == 0x00AC71F3)
            return self.match(offset, None, version=1, cipher=f"{_ascii(cipher)}-{_ascii(mode)}",
                              hash=_ascii(hashspec), key_bits=keybytes * 8, payload_offset=payload * 512,
                              active_keyslots=active, uuid=_ascii(head[168:208]))
        if version == 2:
            hdr = struct.unpack_from(">Q", head, 8)[0]
            if hdr not in (1 << k for k in range(14, 23)):
                return None
            info: dict = {"version": 2, "cipher": "unknown cipher", "header_bytes": hdr,
                          "uuid": _ascii(head[168:208]), "label": _ascii(head[24:72]),
                          "checksum": _ascii(head[72:104])}
            js = read_at(f, offset + 4096, hdr - 4096)
            try:
                meta = json.loads(js.split(b"\0", 1)[0].decode("utf-8"))
                seg = next((s for s in meta.get("segments", {}).values() if s.get("type") == "crypt"), {})
                info["cipher"] = str(seg.get("encryption", "unknown cipher"))
                info["sector_size"] = seg.get("sector_size")
                ks = meta.get("keyslots", {})
                info["keyslots"] = len(ks)
                info["kdf"] = sorted({str(k.get("kdf", {}).get("type")) for k in ks.values()})
            except (ValueError, AttributeError, UnicodeDecodeError):
                info["json"] = "unreadable"
            return self.match(offset, None, **info)
        return None


class Bcachefs(_Named):
    name = "bcachefs-unread"
    fmt = "bcachefs"
    kind = "bcachefs"
    magics = [(4096 + 24, BCACHEFS_MAGIC)]
    reason = "bcachefs {version} volume ({devices} device(s)), not read: no reader for its b-tree / journal layout"

    def probe(self, f, offset, size):
        sb = read_at(f, offset + 4096, 256)
        if len(sb) < 128 or sb[24:40] != BCACHEFS_MAGIC:
            return None
        version, version_min = struct.unpack_from("<HH", sb, 16)
        bs, dev_idx, ndev = struct.unpack_from("<HBB", sb, 120)
        if version >> 10 == 0 or ndev == 0 or dev_idx >= max(ndev, 1) or bs == 0 or bs & (bs - 1):
            return None
        return self.match(offset, None, version=f"{version >> 10}.{version & 0x3FF}",
                          version_min=f"{version_min >> 10}.{version_min & 0x3FF}", devices=ndev,
                          label=_ascii(sb[72:104]), uuid=sb[40:56].hex(), block_size=bs * 512)


class Jfs(_Named):
    name = "jfs-unread"
    fmt = "jfs"
    kind = "jfs"
    magics = [(0x8000, b"JFS1")]
    carvable = False
    reason = "JFS version {version} volume ({block_size}-byte blocks), not read"

    def probe(self, f, offset, size):
        sb = read_at(f, offset + 0x8000, 64)
        if len(sb) < 40 or sb[:4] != b"JFS1":
            return None
        version, nblocks, bsize, l2bsize, l2bfactor, pbsize, l2pbsize = struct.unpack_from("<IqiHHiH", sb, 4)
        if version not in (1, 2) or bsize not in (512, 1024, 2048, 4096) or bsize != 1 << l2bsize:
            return None
        if pbsize < 512 or pbsize != 1 << l2pbsize or bsize != pbsize << l2bfactor or nblocks <= 0:
            return None
        total = nblocks * pbsize
        return self.match(offset, total if total <= size - offset else None, version=version, block_size=bsize,
                          size_bytes=total)


class Nilfs2(_Named):
    name = "nilfs2-unread"
    fmt = "nilfs2"
    kind = "nilfs2"
    magics = [(1024 + 6, b"\x34\x34")]
    carvable = False
    reason = "NILFS2 revision {revision} volume {label!r} ({block_size}-byte blocks), not read: log-structured layout"

    def probe(self, f, offset, size):
        sb = read_at(f, offset + 1024, 1024)
        if len(sb) < 400 or sb[6:8] != b"\x34\x34":
            return None
        rev, _minor, _magic, nbytes, _flags, seed, csum, logbs = struct.unpack_from("<IHHHHIII", sb, 0)
        if rev != 2 or not 0x100 <= nbytes <= 1024 or logbs > 6:
            return None
        body = sb[:nbytes]
        body = body[:16] + bytes(4) + body[20:]
        if (~zlib.crc32(body, ~seed & 0xFFFFFFFF)) & 0xFFFFFFFF != csum:
            return None
        dev_size = struct.unpack_from("<Q", sb, 32)[0]
        return self.match(offset, dev_size if 0 < dev_size <= size - offset else None, revision=rev,
                          block_size=1024 << logbs, label=_ascii(sb[168:248]), segments=struct.unpack_from("<Q", sb, 24)[0])


class Axfs(_Named):
    name = "axfs-unread"
    fmt = "axfs"
    kind = "axfs"
    magics = [(0, b"\x48\xa0\xe4\xcd")]
    reason = "AXFS (Advanced XIP FS) image, not read: no stable public layout"

    def probe(self, f, offset, size):
        sb = read_at(f, offset, 64)
        if len(sb) < 24 or sb[:4] != b"\x48\xa0\xe4\xcd" or sb[4:19] != b"Advanced XIP FS":
            return None
        return self.match(offset, None, signature="Advanced XIP FS")


def _xdr_pairs(buf: bytes, pos: int, end: int, depth: int = 0) -> dict:
    """Name -> value of an XDR-encoded nvlist body (after the 8-byte version/flags); uint64, string and nested lists."""
    out: dict = {}
    while pos + 8 <= end:
        enc, _dec = struct.unpack_from(">II", buf, pos)
        if enc == 0 or enc < 20 or pos + enc > end:
            break
        nlen = struct.unpack_from(">I", buf, pos + 8)[0]
        p = pos + 12 + ((nlen + 3) & ~3)
        if nlen > 256 or p + 8 > pos + enc:
            break
        name = buf[pos + 12:pos + 12 + nlen].decode("latin-1")
        typ, nelem = struct.unpack_from(">II", buf, p)
        p += 8
        if typ == 8 and nelem == 1 and p + 8 <= pos + enc:
            out[name] = struct.unpack_from(">Q", buf, p)[0]
        elif typ == 9 and nelem == 1 and p + 4 <= pos + enc:
            sl = struct.unpack_from(">I", buf, p)[0]
            if p + 4 + sl <= pos + enc:
                out[name] = buf[p + 4:p + 4 + sl].decode("utf-8", "replace")
        elif typ == 19 and depth < 3:
            out[name] = _xdr_pairs(buf, p + 8, pos + enc, depth + 1)
        pos += enc
    return out


class ZfsLabel(_Named):
    name = "zfs-unread"
    fmt = "zfs"
    kind = "zfs"
    magics = [(ZFS_LABEL_UB_OFF + 1024 * k, struct.pack(e + "Q", ZFS_UB_MAGIC)) for k in range(128) for e in "<>"]
    carvable = False
    reason = "ZFS pool member {pool!r} (on-disk version {version}), not read: no reader for the DMU / ZAP object layers"

    def probe(self, f, offset, size):
        head = read_at(f, offset + ZFS_NVLIST_OFF, 8)
        if len(head) < 8 or head[0] != 1 or head[1] not in (0, 1) or head[2:4] != b"\0\0":
            return None
        raw = read_at(f, offset + ZFS_NVLIST_OFF, 112 * 1024)
        pairs = _xdr_pairs(raw, 12, len(raw))
        if "name" not in pairs or "version" not in pairs and "features_for_read" not in pairs:
            return None
        ub = read_at(f, offset + ZFS_LABEL_UB_OFF, 128 * 1024)
        order = None
        for k in range(len(ub) // 1024):
            m = ub[1024 * k:1024 * k + 8]
            if m == struct.pack("<Q", ZFS_UB_MAGIC):
                order = "<"
                break
            if m == struct.pack(">Q", ZFS_UB_MAGIC):
                order = ">"
                break
        if order is None:
            return None
        tree = pairs.get("vdev_tree", {}) if isinstance(pairs.get("vdev_tree"), dict) else {}
        return self.match(offset, None, pool=pairs["name"], version=pairs.get("version", "features"),
                          state=pairs.get("state"), txg=pairs.get("txg"), pool_guid=pairs.get("pool_guid"),
                          ashift=tree.get("ashift"), byte_order="little" if order == "<" else "big",
                          hostname=pairs.get("hostname"))


HANDLERS = [Luks, Bcachefs, Jfs, Nilfs2, Axfs, ZfsLabel]
