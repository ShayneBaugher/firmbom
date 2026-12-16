"""Volume-management members named with their header facts: LVM2 physical volumes, Linux md (software RAID)
version 1.x members, BitLocker-encrypted volumes.

Same pattern as ``fs_named``: one "other" entry names the volume, a warning gives the reason, and the header's own
statements go to ``ctx.meta`` so the report says what the member is (which volume group, which array, which
logical volumes) instead of "unknown". Arrays are not assembled: their data is spread over members that are not in
this file. An LVM2 physical volume whose metadata checks out opens the logical volumes that lie wholly on it as
members (``fs5_lvm.py``); the others are named with the reason.

Sources: LVM2 ``lib/format_text`` (label "LABELONE", ``pv_header``, ``mda_header``, ``raw_locn``; the text
metadata is a public, documented format), Linux ``include/uapi/linux/raid/md_p.h`` (``mdp_superblock_1``), the
libbde "BitLocker Drive Encryption (BDE) format" document (boot sector with "-FVE-FS-").
"""

from __future__ import annotations

import re
import struct
import zlib

from ..base import Handler, NotThisFormat, read_at
from .fs5_lvm import open_logical_volumes, read_metadata
from .fs_named import _Named, _ascii

LVM_LABEL = b"LABELONE"
LVM_MDA_MAGIC = b" LVM2 x[5A%r0N*>"
LVM_INITIAL_CRC = 0xF597A6CF
MD_MAGIC = b"\xfc\x4e\x2b\xa9"
MD_LEVELS = {-4: "multipath", -1: "linear", 0: "raid0", 1: "raid1", 4: "raid4", 5: "raid5", 6: "raid6", 10: "raid10"}
MAX_LVS = 256


def _lvm_crc(data: bytes) -> int:
    return zlib.crc32(data, LVM_INITIAL_CRC ^ 0xFFFFFFFF) ^ 0xFFFFFFFF


def _lvm_text(text: str) -> dict:
    """Volume group name, sequence number and logical volume names from LVM2's text metadata."""
    out: dict = {}
    first = text.split("{", 1)[0].strip().split()
    if first:
        out["vg"] = first[-1]
    m = re.search(r"^\s*seqno\s*=\s*(\d+)", text, re.M)
    if m:
        out["seqno"] = int(m.group(1))
    m = re.search(r"logical_volumes\s*\{", text)
    if m:
        depth, i, lvs = 1, m.end(), []
        start = i
        while i < len(text) and depth and len(lvs) < MAX_LVS:
            c = text[i]
            if c == "{":
                if depth == 1:
                    name = text[start:i].strip().split()
                    if name and re.fullmatch(r"[A-Za-z0-9+_.\-]+", name[-1]):
                        lvs.append(name[-1])
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 1:
                    start = i + 1
            i += 1
        out["logical_volumes"] = lvs
    return out


class Lvm2(_Named):
    name = "lvm2-pv"
    fmt = "lvm2"
    kind = "lvm2"
    magics = [(512 * k, LVM_LABEL) for k in range(4)]
    carvable = False
    reason = ("LVM2 physical volume of group {vg!r} ({lv_count} logical volume(s)), not assembled: the logical "
              "volumes are spread over the group's members")

    def probe(self, f, offset, size):
        found = self._scan(f, offset, size)
        return None if found is None else self.match(offset, None, **found[0])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            found = self._scan(f, offset, f.tell())
            if found is None:
                raise NotThisFormat("lvm2: label not found again")
            info, texts, avail = found
            ctx.meta[self.kind] = dict(info)
            opened = open_logical_volumes(f, offset, avail, info, texts, ctx)
        if not opened:
            _Named.extract(self, src, offset, length, ctx, m)

    def _scan(self, f, offset, size):
        """(info, metadata candidates, bytes available from ``offset``) of the physical volume, or None."""
        head = read_at(f, offset, 2048)
        for k in range(4):
            lab = head[512 * k:512 * k + 512]
            if len(lab) < 512 or lab[:8] != LVM_LABEL:
                continue
            sector, crc, off = struct.unpack_from("<QII", lab, 8)
            if sector != k or lab[24:32] != b"LVM2 001" or not 32 <= off <= 480 or _lvm_crc(lab[20:]) != crc:
                continue
            pv = lab[off:]
            uuid = pv[:32].decode("ascii", "replace")
            dev_size = struct.unpack_from("<Q", pv, 32)[0]
            info: dict = {"pv_uuid": uuid, "device_bytes": dev_size, "label_sector": k, "vg": "?", "lv_count": 0}
            # two lists of (offset, size): data areas, then metadata areas, each ended by (0, 0)
            pos, lists, cur = 40, [[], []], 0
            while pos + 16 <= len(pv) and cur < 2:
                o, s = struct.unpack_from("<QQ", pv, pos)
                pos += 16
                if o == 0 and s == 0:
                    cur += 1
                else:
                    lists[cur].append((o, s))
            info["data_start"] = lists[0][0][0] if lists[0] else None
            texts = read_metadata(f, offset, size, lists[1])
            if texts:
                parsed = _lvm_text(texts[0]["text"])
                info.update(parsed)
                info["lv_count"] = len(parsed.get("logical_volumes", []))
            return info, texts, size - offset
        return None


class MdRaid(_Named):
    name = "mdraid-member"
    fmt = "mdraid"
    kind = "mdraid"
    magics = [(0, MD_MAGIC), (4096, MD_MAGIC)]
    carvable = False
    reason = ("Linux md {level} member ({raid_disks} device(s)) of array {array!r}, not assembled: the array's data "
              "is spread over members that are not in this file")

    def probe(self, f, offset, size):
        sb = read_at(f, offset, 4096 + 1024)
        for base in (0, 4096):
            b = sb[base:base + 1024]
            if len(b) < 256 or b[:4] != MD_MAGIC:
                continue
            major = struct.unpack_from("<I", b, 4)[0]
            if major != 1:
                continue
            level, layout, size_sect, chunk, disks = struct.unpack_from("<iIQII", b, 72)
            if not 1 <= disks <= 1920 or level not in MD_LEVELS:
                continue
            sb_size = 256 + 2 * disks
            if sb_size > len(b):
                continue
            raw = bytearray(b[:sb_size])
            stored = struct.unpack_from("<I", raw, 216)[0]
            raw[216:220] = bytes(4)
            if sb_size % 4:
                raw += bytes(4 - sb_size % 4)
            total = sum(struct.unpack(f"<{len(raw) // 4}I", raw))
            total = (total & 0xFFFFFFFF) + (total >> 32)
            if total & 0xFFFFFFFF != stored:
                continue
            data_off, data_size = struct.unpack_from("<QQ", b, 128)
            return self.match(offset, None, version="1.1" if base == 0 else "1.2", level=MD_LEVELS[level],
                              raid_disks=disks, chunk_bytes=chunk * 512, array=_ascii(b[32:64]),
                              array_uuid=b[16:32].hex(), device_uuid=b[168:184].hex(),
                              device_number=struct.unpack_from("<I", b, 160)[0], data_offset=data_off * 512,
                              data_bytes=data_size * 512, array_bytes=size_sect * 512)
        return None


class BitLocker(_Named):
    name = "bitlocker-volume"
    fmt = "bitlocker"
    kind = "bitlocker"
    magics = [(3, b"-FVE-FS-")]
    carvable = False
    reason = ("BitLocker-encrypted NTFS volume (metadata version {metadata_version}), not read: the data needs the "
              "recovery key or the TPM / password protector, which firmbom does not take")

    def probe(self, f, offset, size):
        h = read_at(f, offset, 512)
        if len(h) < 512 or h[3:11] != b"-FVE-FS-" or h[510:512] != b"\x55\xaa":
            return None
        bps = struct.unpack_from("<H", h, 11)[0]
        spc = h[13]
        if bps not in (512, 1024, 2048, 4096) or spc not in (1, 2, 4, 8, 16, 32, 64, 128):
            return None
        total = struct.unpack_from("<Q", h, 40)[0]
        meta = [x for x in struct.unpack_from("<3Q", h, 176) if x]
        info = {"sector_bytes": bps, "volume_bytes": total * bps, "volume_guid": h[160:176].hex(),
                "metadata_offsets": meta, "metadata_version": 0}
        for mo in meta[:1]:
            if mo < size - offset:
                blk = read_at(f, offset + mo, 16)
                if len(blk) == 16 and blk[:8] == b"-FVE-FS-":
                    info["metadata_version"] = struct.unpack_from("<H", blk, 10)[0]
        return self.match(offset, total * bps if 0 < total * bps <= size - offset else None, **info)


HANDLERS = [Lvm2, MdRaid, BitLocker]
