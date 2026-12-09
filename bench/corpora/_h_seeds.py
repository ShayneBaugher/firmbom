"""Seed images for corpus H (hostile inputs).

Each seed is a small, well-formed image of one handler's format, returned with the header fields that the
mutation families (``_h_gen``) overwrite. Python builds most seeds; the filesystem and some compressed formats
come from the ``firmbom-bench-h-tools`` Docker image (``bench/docker/H/Dockerfile``), built on demand.

Field spec: ``(offset, width, kind, endian)``. ``kind`` is ``"u"`` (binary integer) or ``"a"`` (ASCII digits
or hex, space or NUL padded to ``width``). A negative offset counts from the end of the seed.
"""

from __future__ import annotations

import bz2
import contextlib
import gzip
import hashlib
import io
import lzma
import os
import re
import struct
import subprocess
import tarfile
import uuid
import zipfile
import zlib
from pathlib import Path

MiB = 1 << 20

Field = tuple  # (offset, width, kind, endian)


# ---- small writers -----------------------------------------------------------------------------------------

def crc32(b: bytes) -> int:
    return zlib.crc32(b) & 0xFFFFFFFF


def zeros_stream(n: int, make, chunk: int = 8 * MiB) -> bytes:
    """Stream ``n`` zero bytes through a compressor object built by ``make`` (returns compressed bytes)."""
    c = make()
    out = []
    z = bytes(chunk)
    left = n
    while left > 0:
        k = min(left, chunk)
        out.append(c.compress(z if k == chunk else z[:k]))
        left -= k
    out.append(c.flush())
    return b"".join(out)


def gzip_bomb(n: int = 512 * MiB) -> bytes:
    return zeros_stream(n, lambda: zlib.compressobj(9, zlib.DEFLATED, 31))


def zlib_bomb(n: int = 512 * MiB) -> bytes:
    return zeros_stream(n, lambda: zlib.compressobj(9))


def bz2_bomb(n: int = 512 * MiB) -> bytes:
    return zeros_stream(n, lambda: bz2.BZ2Compressor(9))


def xz_bomb(n: int = 1024 * MiB) -> bytes:
    return zeros_stream(n, lambda: lzma.LZMACompressor(format=lzma.FORMAT_XZ, preset=1))


def lzma_bomb(n: int = 512 * MiB) -> bytes:
    return zeros_stream(n, lambda: lzma.LZMACompressor(format=lzma.FORMAT_ALONE, preset=1))


def cstr(s: str, width: int) -> bytes:
    return s.encode()[:width].ljust(width, b"\0")


def ascii_field(value: bytes, width: int) -> bytes:
    """Left-justify a numeric string into a fixed-width ASCII field (space padded)."""
    return value[:width].ljust(width, b" ")


# ---- archives ----------------------------------------------------------------------------------------------

def zip_bytes(members: list[tuple[str, bytes, int]]) -> bytes:
    """members: (name, data, compress_type) ; ZIP_STORED=0, ZIP_DEFLATED=8."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data, ct in members:
            zf.writestr(zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0)), data, compress_type=ct)
    return buf.getvalue()


def tar_bytes(members: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in members:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def cpio_newc(name: str, data: bytes, ino: int = 1, mode: int = 0o100644) -> bytes:
    nb = name.encode() + b"\0"
    vals = [ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nb), 0]
    hdr = b"070701" + b"".join(b"%08X" % v for v in vals)
    out = hdr + nb
    out += b"\0" * (-len(out) % 4)
    out += data
    out += b"\0" * (-len(out) % 4)
    return out


def cpio_archive(members: list[tuple[str, bytes]]) -> bytes:
    body = b"".join(cpio_newc(n, d, ino=i + 1) for i, (n, d) in enumerate(members))
    return body + cpio_newc("TRAILER!!!", b"")


def ar_archive(members: list[tuple[str, bytes]]) -> bytes:
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        hdr = (name + "/").ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6) + "100644".ljust(8) \
            + str(len(data)).ljust(10) + "`\n"
        out += hdr.encode("ascii") + data
        if len(data) % 2:
            out += b"\n"
    return bytes(out)


def asar_bytes(files: dict[str, bytes]) -> bytes:
    import json
    meta: dict = {"files": {}}
    payload = b""
    for name, data in files.items():
        meta["files"][name] = {"size": len(data), "offset": str(len(payload))}
        payload += data
    js = json.dumps(meta, separators=(",", ":")).encode()
    hdr = struct.pack("<4I", 4, len(js) + 8, len(js) + 4, len(js)) + js
    return hdr + payload


# ---- compressed streams ------------------------------------------------------------------------------------

def lzma_alone(data: bytes, preset: int = 6) -> bytes:
    return lzma.compress(data, format=lzma.FORMAT_ALONE, preset=preset)


# ---- firmware and boot images ------------------------------------------------------------------------------

def uimage(payload: bytes, comp: int = 0, typ: int = 5, name: bytes = b"firmbom-hostile") -> bytes:
    hdr = bytearray(64)
    struct.pack_into(">I", hdr, 0, 0x27051956)
    struct.pack_into(">5I", hdr, 8, 0x60000000, len(payload), 0x80008000, 0x80008000, crc32(payload))
    hdr[28:32] = bytes([5, 2, typ, comp])
    hdr[32:64] = name[:32].ljust(32, b"\0")
    struct.pack_into(">I", hdr, 4, crc32(bytes(hdr)))
    return bytes(hdr) + payload


def trx(payload: bytes) -> bytes:
    total = 28 + len(payload)
    hdr = struct.pack("<4s IIHH III", b"HDR0", total, 0, 0, 1, 28, 0, 0)
    body = hdr + payload
    crc = crc32(body[12:])
    return body[:8] + struct.pack("<I", crc) + body[12:]


def fdt(prop_value: bytes = b"firmbom") -> bytes:
    strings = b"description\0"
    struct_blk = b""
    struct_blk += struct.pack(">I", 1) + b"\0" * 4          # BEGIN_NODE "" padded
    struct_blk += struct.pack(">III", 3, len(prop_value), 0) + prop_value + b"\0" * (-len(prop_value) % 4)
    struct_blk += struct.pack(">I", 2) + struct.pack(">I", 9)
    rsv = b"\0" * 16
    off_rsv = 40
    off_struct = off_rsv + len(rsv)
    off_strings = off_struct + len(struct_blk)
    total = off_strings + len(strings)
    hdr = struct.pack(">10I", 0xD00DFEED, total, off_struct, off_strings, off_rsv, 17, 16, 0,
                      len(strings), len(struct_blk))
    return hdr + rsv + struct_blk + strings


def gpt_disk() -> bytes:
    img = bytearray(64 * 512)
    img[510:512] = b"\x55\xaa"
    img[446 + 4] = 0xEE
    struct.pack_into("<I", img, 446 + 8, 1)
    struct.pack_into("<I", img, 446 + 12, 63)
    hdr = bytearray(92)
    hdr[0:8] = b"EFI PART"
    struct.pack_into("<IIIIQQQQ16sQIII", hdr, 8, 0x10000, 92, 0, 0, 1, 63, 34, 62, bytes(16), 2, 128, 128, 0)
    struct.pack_into("<I", hdr, 16, crc32(bytes(hdr)))
    img[512:512 + 92] = hdr
    entry = bytearray(128)
    entry[0:16] = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
    entry[16:32] = uuid.UUID("11111111-2222-3333-4444-555555555555").bytes_le
    struct.pack_into("<QQ", entry, 32, 34, 40)
    img[1024:1024 + 128] = entry
    return bytes(img)


def mbr_disk() -> bytes:
    img = bytearray(64 * 512)
    img[510:512] = b"\x55\xaa"
    # primary 1: linux at LBA 1, 8 sectors; primary 2: extended at LBA 16, 16 sectors
    for i, (typ, start, count) in enumerate([(0x83, 1, 8), (0x05, 16, 16)]):
        e = 446 + 16 * i
        img[e + 4] = typ
        struct.pack_into("<II", img, e + 8, start, count)
    # EBR at LBA 16: logical partition at relative LBA 1, then a link entry
    ebr = 16 * 512
    e = ebr + 446
    img[e + 4] = 0x83
    struct.pack_into("<II", img, e + 8, 1, 4)
    e2 = ebr + 446 + 16
    img[e2 + 4] = 0x05
    struct.pack_into("<II", img, e2 + 8, 8, 2)
    img[ebr + 510:ebr + 512] = b"\x55\xaa"
    return bytes(img)


def android_sparse() -> bytes:
    blk = 4096
    data = bytes(range(256)) * 16
    hdr = struct.pack("<IHHHHIIII", 0xED26FF3A, 1, 0, 28, 12, blk, 1, 1, 0)
    chunk = struct.pack("<HHII", 0xCAC1, 0, 1, 12 + blk) + data[:blk]
    return hdr + chunk


def android_boot(kernel: bytes, ramdisk: bytes = b"") -> bytes:
    page = 4096
    hdr = bytearray(page)
    hdr[0:8] = b"ANDROID!"
    struct.pack_into("<IIIIIIIII", hdr, 8, len(kernel), 0x10008000, len(ramdisk), 0x11000000, 0, 0x10000000,
                     0x10000100, page, 4)
    out = bytes(hdr) + kernel + b"\0" * (-len(kernel) % page)
    out += ramdisk + b"\0" * (-len(ramdisk) % page)
    return out


def vendor_boot(ramdisk: bytes) -> bytes:
    page = 4096
    hdr = bytearray(page)
    hdr[0:8] = b"VNDRBOOT"
    struct.pack_into("<IIIIII", hdr, 8, 4, page, 0x10008000, 0x11000000, len(ramdisk), 0x10000100)
    return bytes(hdr) + ramdisk + b"\0" * (-len(ramdisk) % page)


def mcuboot(payload: bytes) -> bytes:
    hdr = bytearray(32)
    struct.pack_into("<IIHHII", hdr, 0, 0x96F3B83D, 0, 32, 0, len(payload), 0)
    tlv = struct.pack("<HH", 0x6907, 4)
    return bytes(hdr) + payload + tlv


def fip(payload: bytes) -> bytes:
    hdr = struct.pack("<IIQ", 0xAA640001, 0, 0)
    entry = uuid.UUID("5A8B8B63-1DF2-4E2C-9FB0-89C0F2F7D1A0").bytes_le + struct.pack("<QQ", 0x80, len(payload))
    term = b"\0" * 16 + struct.pack("<QQ", 0, 0)
    body = hdr + entry + term
    return body + b"\0" * (0x80 - len(body)) + payload


def mtk(payload: bytes) -> bytes:
    hdr = bytearray(0x200)
    struct.pack_into("<II", hdr, 0, 0x58881688, len(payload))
    hdr[8:16] = b"FIRMBOM\0"
    return bytes(hdr) + payload


def seama(payload: bytes) -> bytes:
    hdr = struct.pack(">I", 0x5EA3A417) + struct.pack(">HHI", 0, 0, len(payload)) + b"\0" * 8
    return hdr + payload


def netgear(payload: bytes) -> bytes:
    hdr = bytearray(40)
    hdr[0:4] = b"*#$^"
    struct.pack_into(">I", hdr, 4, 40)
    struct.pack_into(">II", hdr, 24, len(payload), 0)
    return bytes(hdr) + payload


def bzimage(payload: bytes) -> bytes:
    img = bytearray(0x400)
    img[0:2] = b"MZ"
    img[0x202:0x206] = b"HdrS"
    struct.pack_into("<II", img, 0x248, 0x400, len(payload))
    return bytes(img) + payload


def cab(payload: bytes) -> bytes:
    """One uncompressed folder, one file, one CFDATA block."""
    name = b"file.bin\0"
    files_off = 36 + 8                                # CFHEADER then one CFFOLDER
    data_off = files_off + 16 + len(name)
    cfdata = struct.pack("<IHH", 0, len(payload), len(payload)) + payload
    total = data_off + len(cfdata)
    hdr = b"MSCF" + b"\0" * 4 + struct.pack("<II", total, 0) + struct.pack("<II", 0, files_off) + b"\0" * 4
    hdr += struct.pack("<BBHHHHH", 3, 1, 1, 1, 0, 0, 0)
    folder = struct.pack("<IHH", data_off, 1, 0)
    cffile = struct.pack("<IIHHHH", len(payload), 0, 0, 0, 0x20, 0)
    return hdr + folder + cffile + name + cfdata


def rpm_pkg(payload: bytes) -> bytes:
    lead = bytearray(96)
    lead[0:4] = b"\xed\xab\xee\xdb"
    lead[4] = 3
    lead[5] = 0
    hdr_magic = b"\x8e\xad\xe8\x01" + b"\0" * 4
    index = struct.pack(">IIII", 1, 0, 0, 0)     # tag, type, offset, count (simplified)
    hsize = len(payload)
    hdr = hdr_magic + struct.pack(">II", 1, hsize) + index + payload
    return bytes(lead) + hdr


def qcow2(size: int = 1 << 20) -> bytes:
    cluster = 1 << 16
    img = bytearray(4 * cluster)
    struct.pack_into(">4sIQIIQIIQIIQ", img, 0, b"QFI\xfb", 3, 0, 0, 16, size, 0, 1, 2 * cluster, 1, 0, 0)
    return bytes(img)


def vmdk() -> bytes:
    img = bytearray(64 * 512)
    img[0:4] = b"KDMV"
    struct.pack_into("<IIQQQQIQQ", img, 4, 1, 0, 2048, 128, 1, 1, 512, 0, 21)
    struct.pack_into("<Q", img, 56, 21)
    return bytes(img)


def vhd_fixed(payload: bytes = b"\x00" * 4096) -> bytes:
    footer = bytearray(512)
    footer[0:8] = b"conectix"
    struct.pack_into(">II", footer, 8, 2, 0x00010000)
    struct.pack_into(">Q", footer, 16, 0xFFFFFFFFFFFFFFFF)
    struct.pack_into(">QQ", footer, 48, len(payload), len(payload))
    struct.pack_into(">I", footer, 36, 2)
    return payload + bytes(footer)


def vdi(payload: bytes = b"\x00" * 4096) -> bytes:
    img = bytearray(0x400)
    img[0:0x40] = b"<<< Oracle VM VirtualBox Disk Image >>>\n".ljust(0x40, b" ")
    struct.pack_into("<IIIII", img, 0x40, 0xBEDA107F, 0x00010001, 0x190, 1, 0)
    struct.pack_into("<I", img, 0x154, 0x400)
    struct.pack_into("<I", img, 0x158, 0x1000)
    struct.pack_into("<Q", img, 0x170, len(payload))
    struct.pack_into("<I", img, 0x178, 0x100000)
    struct.pack_into("<I", img, 0x180, 1)
    struct.pack_into("<I", img, 0x184, 1)
    img += b"\0" * (0x1000 - len(img))
    img += payload
    return bytes(img)


def pyinstaller(payload: bytes = b"A" * 256) -> bytes:
    name = b"hello.txt\0"
    entry_len = 4 * 4 + 1 + 1 + len(name)
    data_start = len(payload)
    entry = struct.pack(">iiiiBc", entry_len, data_start, 0, 0, 0, b"m") + name
    toc_off = data_start + 0
    body = payload + entry
    cookie = struct.pack("!8siiii64s", b"MEI\x0c\x0b\x0a\x0b\x0e", len(body) + 88, toc_off + len(payload),
                         len(entry), 311, b"python311.dll".ljust(64, b"\0"))
    return body + cookie


def uefi_fv(sections: bytes, total_pad: int = 0) -> bytes:
    """One FFS file (type 0x07) holding ``sections``; FFS2 filesystem GUID."""
    hdr_len = 72
    ffs_hdr = bytearray(24)
    ffs_hdr[0:16] = uuid.UUID("9E21FD93-9C72-4C15-8C4B-E77F1DB2D792").bytes_le
    ffs_hdr[18] = 0x07
    ffs_hdr[23] = 0xF8
    fsize = 24 + len(sections)
    ffs_hdr[20:23] = fsize.to_bytes(3, "little")
    body = bytes(ffs_hdr) + sections
    total = hdr_len + len(body) + total_pad
    fv = bytearray(hdr_len)
    fv[16:32] = uuid.UUID("8C8CE578-8A3D-4F1C-9935-896185C32DD3").bytes_le
    struct.pack_into("<Q", fv, 32, total)
    fv[40:44] = b"_FVH"
    struct.pack_into("<I", fv, 44, 0x4FEFF)
    struct.pack_into("<H", fv, 48, hdr_len)
    fv[55] = 2
    struct.pack_into("<II", fv, 56, 1, total)         # block map: one block of the whole volume
    struct.pack_into("<II", fv, 64, 0, 0)
    words = struct.unpack_from("<%dH" % (hdr_len // 2), fv, 0)
    struct.pack_into("<H", fv, 50, (-sum(words)) & 0xFFFF)
    return bytes(fv) + body + b"\0" * total_pad


def uefi_section(typ: int, body: bytes) -> bytes:
    size = 4 + len(body)
    return size.to_bytes(3, "little") + bytes([typ]) + body + b"\0" * (-size % 4)


def uefi_guid_lzma_section(payload: bytes) -> bytes:
    guid = uuid.UUID("EE4E5898-3914-4259-9D6E-DC7BD79403CF").bytes_le
    body = guid + struct.pack("<HH", 24, 0) + lzma_alone(payload)
    return uefi_section(0x02, body)


def uefi_raw_section(data: bytes) -> bytes:
    return uefi_section(0x19, data)


# ---- docker seeds for filesystems and stream formats -----------------------------------------------------

# Reproducible: the payload is built in the container's own /tmp from a blob the caller writes (``blob``, a hash
# chain), every file time is the epoch, and each tool gets its fixed-UUID / fixed-time options. lzop reads stdin
# (no name stored). What the tools still take from the clock or a random source is fixed afterwards on the host
# (``_fix_ubifs``, ``_fix_lzop``); ubinize then runs on the fixed UBIFS image (UBINIZE_SCRIPT); the ISO 9660
# seed is written with pycdlib under an epoch clock (``iso9660_bytes``).
DOCKER_SCRIPT = r"""
set +e
export SOURCE_DATE_EPOCH=0 E2FSPROGS_FAKE_TIME=0 TZ=UTC
cd /tmp && rm -rf payload && mkdir -p payload/etc payload/bin
echo hello > payload/etc/motd
cp /w/blob.bin payload/bin/blob
ln -sf /etc/motd payload/link
chmod 755 payload payload/etc payload/bin; chmod 644 payload/etc/motd payload/bin/blob
find payload -exec touch -h -d @0 {} +
mksquashfs payload /out/squashfs.bin -comp xz -noappend -quiet -all-root
mke2fs -q -t ext4 -F -U 6a2b0c1e-0000-4000-8000-000000000001 -E hash_seed=6a2b0c1e-0000-4000-8000-000000000002 \
  -d payload /out/ext4.bin 4M
mkfs.erofs -T0 -U 6a2b0c1e-0000-4000-8000-000000000003 /out/erofs.bin payload >/dev/null 2>&1
mkfs.jffs2 -r payload -o /out/jffs2.bin >/dev/null 2>&1
mkfs.ubifs -r payload -m 2048 -e 126976 -c 40 -o /tmp/ubifs.bin >/dev/null 2>&1
cp /tmp/ubifs.bin /out/ubifs.bin
dd if=/dev/zero of=/tmp/fat.bin bs=1k count=1440 2>/dev/null
mkfs.fat --invariant -i 12345678 /tmp/fat.bin >/dev/null 2>&1
mcopy -m -i /tmp/fat.bin payload/etc/motd ::motd
cp /tmp/fat.bin /out/fat.bin
7z a -bd -y -mtm=off -mtc=off -mta=off -mmt=1 /out/sevenzip.7z payload >/dev/null 2>&1
7z a -bd -y -mtm=off -mtc=off -mta=off -mmt=1 /out/sevenzip-bomb.7z payload/bin/blob >/dev/null 2>&1
zstd -q -f payload/bin/blob -o /out/zstd.zst
lz4 -q -f payload/bin/blob /out/lz4.lz4
lz4 -q -f -l payload/bin/blob /out/lz4-legacy.lz4
lzop -q -c < payload/bin/blob > /out/lzop.lzo
head -c 536870912 /dev/zero | zstd -q -o /out/zstd-bomb.zst
head -c 536870912 /dev/zero | lz4 -q - /out/lz4-bomb.lz4
head -c 536870912 /dev/zero | lz4 -q -l - /out/lz4-legacy-bomb.lz4
head -c 536870912 /dev/zero | lzop -q -c > /out/lzop-bomb.lzo
ls -l /out
"""


def blob(n: int = 65536) -> bytes:
    """Incompressible bytes that are the same on every build: a SHA-256 counter chain."""
    out = bytearray()
    i = 0
    while len(out) < n:
        out += hashlib.sha256(b"firmbom-h-blob-%d" % i).digest()
        i += 1
    return bytes(out[:n])


UBINIZE_SCRIPT = r"""
printf '[ubi]\nmode=ubi\nimage=/out/ubifs.bin\nvol_id=0\nvol_type=dynamic\nvol_name=rootfs\nvol_alignment=1\nvol_flags=autoresize\n' > /tmp/ubi.ini
ubinize -Q 1 -o /out/ubi.bin -p 131072 -m 2048 -s 2048 -O 2048 /tmp/ubi.ini
"""

UBIFS_MAGIC = 0x06101831
UBIFS_FIXED_UUID = bytes.fromhex("6a2b0c1e00004000800000000000000a")


def _ubifs_crc(b: bytes) -> int:
    return zlib.crc32(b) ^ 0xFFFFFFFF  # crc32 seeded with 0xFFFFFFFF, no final inversion


def _fix_ubifs(data: bytes) -> bytes:
    """The superblock's random UUID set to a constant; each inode's atime and ctime (read and touch times inside
    the container) set to its mtime; node CRCs recomputed. Only nodes whose CRC checks are touched."""
    b = bytearray(data)
    off = 0
    while off + 24 <= len(b):
        magic, crc, _sq, length, ntype = struct.unpack_from("<IIQIB", b, off)
        if magic != UBIFS_MAGIC or length < 24 or off + length > len(b) or _ubifs_crc(bytes(b[off + 8:off + length])) != crc:
            off += 8
            continue
        if ntype == 6:  # superblock: uuid at 108
            b[off + 108:off + 124] = UBIFS_FIXED_UUID
        elif ntype == 0 and length >= 92:  # inode: atime 56, ctime 64, mtime 72 (u64 s); nsec 80, 84, 88
            b[off + 56:off + 64] = b[off + 72:off + 80]
            b[off + 64:off + 72] = b[off + 72:off + 80]
            b[off + 80:off + 84] = b[off + 88:off + 92]
            b[off + 84:off + 88] = b[off + 88:off + 92]
        struct.pack_into("<I", b, off + 4, _ubifs_crc(bytes(b[off + 8:off + length])))
        off += (length + 7) & ~7
    return bytes(b)


def _fix_lzop(data: bytes) -> bytes:
    """lzop stores the time it compressed a pipe: set the header's mtime to 0 and recompute its checksum."""
    if not data.startswith(b"\x89LZO\x00\r\n\x1a\n"):
        return data
    b = bytearray(data)
    flags = struct.unpack_from(">I", b, 17)[0]
    if flags & 0x800:  # F_H_FILTER adds a filter field before the mode
        return data
    b[25:33] = bytes(8)  # mtime_low, mtime_high
    end = 34 + b[33]  # after the name
    head = bytes(b[9:end])
    check = zlib.crc32(head) if flags & 0x1000 else zlib.adler32(head)
    struct.pack_into(">I", b, end, check & 0xFFFFFFFF)
    return bytes(b)


@contextlib.contextmanager
def _epoch_clock():
    import time
    saved = time.time, time.localtime
    time.time = lambda: 0.0
    time.localtime = lambda t=None: time.gmtime(0 if t is None else t)
    try:
        yield
    finally:
        time.time, time.localtime = saved


def iso9660_bytes() -> bytes:
    """The payload as ISO 9660 with Rock Ridge (a symlink included), every date the epoch."""
    import pycdlib
    motd, data = b"hello\n", blob()
    with _epoch_clock():
        iso = pycdlib.PyCdlib()
        iso.new(interchange_level=3, rock_ridge="1.09", vol_ident="FIRMBOM_H")
        iso.add_directory("/ETC", rr_name="etc")
        iso.add_directory("/BIN", rr_name="bin")
        iso.add_fp(io.BytesIO(motd), len(motd), "/ETC/MOTD.;1", rr_name="motd")
        iso.add_fp(io.BytesIO(data), len(data), "/BIN/BLOB.;1", rr_name="blob")
        iso.add_symlink("/LINK.;1", rr_symlink_name="link", rr_path="/etc/motd")
        out = io.BytesIO()
        iso.write_fp(out)
        iso.close()
    return out.getvalue()


def docker_seeds(out_dir: Path, image: str = "firmbom-bench-h-tools:1") -> dict[str, bytes]:
    """Run the tools image; returns {name: bytes} for every file it produced (empty dict on failure). The same
    image gives the same bytes on every run."""
    out_dir.mkdir(parents=True, exist_ok=True)
    work = out_dir.parent / "_docker_w"
    work.mkdir(parents=True, exist_ok=True)
    (work / "blob.bin").write_bytes(blob())
    cmd = ["docker", "run", "--rm", "-v", f"{out_dir}:/out", "-v", f"{work}:/w", image, "sh", "-c", DOCKER_SCRIPT]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=1500)
    ubifs = out_dir / "ubifs.bin"
    if ubifs.is_file():
        ubifs.write_bytes(_fix_ubifs(ubifs.read_bytes()))
        subprocess.run(["docker", "run", "--rm", "-v", f"{out_dir}:/out", image, "sh", "-c", UBINIZE_SCRIPT],
                       capture_output=True, text=True, timeout=600)
    for f in out_dir.glob("*.lzo"):
        f.write_bytes(_fix_lzop(f.read_bytes()))
    (out_dir / "iso9660.bin").write_bytes(iso9660_bytes())
    found: dict[str, bytes] = {}
    for f in out_dir.iterdir():
        if f.is_file() and f.stat().st_size > 0:
            found[f.name] = f.read_bytes()
    if p.returncode != 0:
        (out_dir.parent / "docker_seeds.stderr").write_text(p.stderr[-4000:], encoding="utf-8")
    expected = set(re.findall(r"/out/([\w.\-]+)", DOCKER_SCRIPT + UBINIZE_SCRIPT)) | {"iso9660.bin"}
    missing = sorted(expected - set(found))
    if len(found) > 1 and missing:  # the tools ran, but some seed was not made: a corpus must not lose a family
        raise RuntimeError(f"H docker seeds missing {missing}; tool output: {p.stderr[-2000:]}")
    return found


def sizes_note(d: dict[str, bytes]) -> str:
    return ", ".join(f"{k}={len(v)}" for k, v in sorted(d.items()))
