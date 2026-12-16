"""Tests for partition tables, Android partition containers and boot-chain formats.

Fixtures are built in Python here (no external tools) with correct CRCs and checksums, and every
test runs the real Extractor end to end. Hostile inputs must not raise and must finish quickly.
"""

from __future__ import annotations

import gzip
import hashlib
import lzma
import struct
import time
import uuid
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.registry import IMPORT_ERRORS

LINUX_GUID = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4")


# ----------------------------------------------------------------------- helpers

def run(tmp_path: Path, data: bytes, name: str = "image.bin"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / f"w-{name}").scan(src)


def files(tree) -> dict[str, object]:
    return {n.path.rsplit("/", 1)[-1]: n for n in tree.kids(0) if n.kind == "file"}


def content(tree, node) -> bytes:
    return tree.blob_path(node).read_bytes()


def info(tree) -> dict:
    return tree.nodes[0].meta.get("format_info", {})


def pad(b: bytes, a: int) -> bytes:
    return b + b"\x00" * ((-len(b)) % a)


def disk(sectors: int) -> bytearray:
    img = bytearray(sectors * 512)
    img[510:512] = b"\x55\xaa"
    return img


def put_entry(img, off, status, ptype, lba, cnt):
    struct.pack_into("<B3sB3sII", img, off, status, b"\x00" * 3, ptype, b"\x00" * 3, lba, cnt)


def put_ebr(img, lba, logical=None, link=None):
    off = lba * 512
    if logical:
        put_entry(img, off + 446, 0x00, logical[0], logical[1], logical[2])
    if link:
        put_entry(img, off + 462, 0x00, link[0], link[1], link[2])
    img[off + 510:off + 512] = b"\x55\xaa"


def fill(img, lba, sectors, byte):
    img[lba * 512:(lba + sectors) * 512] = byte * (sectors * 512)


# ------------------------------------------------------------------ MBR / GPT

def test_mbr_primary_and_extended(tmp_path):
    img = disk(512)
    put_entry(img, 446, 0x80, 0x83, 64, 32)
    put_entry(img, 462, 0x00, 0x0C, 96, 32)
    put_entry(img, 478, 0x00, 0x05, 160, 64)  # extended container
    put_ebr(img, 160, logical=(0x83, 1, 16), link=(0x05, 32, 32))
    put_ebr(img, 192, logical=(0x83, 1, 16))
    fill(img, 64, 32, b"A")
    fill(img, 96, 32, b"B")
    fill(img, 161, 16, b"C")
    fill(img, 193, 16, b"D")
    tree = run(tmp_path, bytes(img), "disk.img")
    f = files(tree)
    assert set(f) == {"p1-83.img", "p2-0c.img", "p3-83.img", "p4-83.img"}
    assert content(tree, f["p1-83.img"]) == b"A" * 32 * 512
    assert content(tree, f["p2-0c.img"]) == b"B" * 32 * 512
    assert content(tree, f["p3-83.img"]) == b"C" * 16 * 512
    assert content(tree, f["p4-83.img"]) == b"D" * 16 * 512
    assert info(tree)["table"] == "mbr"
    assert info(tree)["partitions"][0]["bootable"] is True


def test_mbr_extended_loop_terminates(tmp_path):
    img = disk(256)
    put_entry(img, 478, 0x00, 0x05, 100, 50)
    put_ebr(img, 100, logical=(0x83, 1, 10), link=(0x05, 20, 30))
    put_ebr(img, 120, logical=(0x83, 1, 10), link=(0x05, 20, 10))  # 120 -> 120 loop
    t0 = time.monotonic()
    tree = run(tmp_path, bytes(img), "loop.img")
    assert time.monotonic() - t0 < 10
    assert set(files(tree)) == {"p1-83.img", "p2-83.img"}
    assert any("loops" in w for w in tree.nodes[0].meta.get("warnings", []))


def test_mbr_absurd_counts_are_rejected(tmp_path):
    img = disk(256)
    put_entry(img, 446, 0x80, 0x83, 0xFFFFFFF0, 0xFFFFFFFF)
    tree = run(tmp_path, bytes(img), "absurd.img")
    assert files(tree) == {}
    assert "table" not in info(tree)


def test_fat_boot_sector_is_not_an_mbr(tmp_path):
    img = disk(64)
    img[0:3] = b"\xEB\x3C\x90"
    img[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", img, 11, 512)
    put_entry(img, 446, 0x80, 0x83, 2, 10)  # would be valid if the sector were a table
    tree = run(tmp_path, bytes(img), "fat.img")
    assert files(tree) == {}
    assert "table" not in info(tree)


def test_truncated_mbr_does_not_raise(tmp_path):
    tree = run(tmp_path, bytes(disk(512))[:300], "trunc.img")
    assert tree.nodes[0] is not None


def make_gpt(total, sector=512, parts=(), corrupt_hdr=False):
    img = bytearray(total * sector)
    put_entry(img, 446, 0x00, 0xEE, 1, min(total - 1, 0xFFFFFFFF))  # protective MBR
    img[510:512] = b"\x55\xaa"
    nent, esz = 128, 128
    ents = bytearray(nent * esz)
    for i, (name, first, last) in enumerate(parts):
        e = bytearray(esz)
        e[0:16] = LINUX_GUID.bytes_le
        e[16:32] = uuid.UUID(int=i + 1).bytes_le
        struct.pack_into("<QQQ", e, 32, first, last, 0)
        nb = name.encode("utf-16-le")
        e[56:56 + len(nb)] = nb
        ents[i * esz:(i + 1) * esz] = e
        img[first * sector:(last + 1) * sector] = bytes([0x30 + i]) * ((last - first + 1) * sector)
    arr_crc = zlib.crc32(bytes(ents))
    ent_sectors = (nent * esz) // sector
    hdr = bytearray(92)
    struct.pack_into("<8sIIIIQQQQ16sQIII", hdr, 0, b"EFI PART", 0x10000, 92, 0, 0, 1, total - 1,
                     2 + ent_sectors, total - 1 - ent_sectors, uuid.UUID(int=99).bytes_le, 2, nent, esz, arr_crc)
    struct.pack_into("<I", hdr, 16, zlib.crc32(bytes(hdr)))
    if corrupt_hdr:
        hdr[20] ^= 0xFF
    img[sector:sector + 92] = hdr
    img[2 * sector:2 * sector + len(ents)] = ents
    return bytes(img)


def test_gpt_names_and_contents(tmp_path):
    data = make_gpt(256, parts=[("boot", 40, 47), ("system_a", 48, 63), ("", 64, 65)])
    tree = run(tmp_path, data, "disk.img")
    f = files(tree)
    assert "boot.img" in f and "system_a.img" in f and "p3.img" in f
    assert content(tree, f["boot.img"]) == b"\x30" * 8 * 512
    assert content(tree, f["system_a.img"]) == b"\x31" * 16 * 512
    assert info(tree)["table"] == "gpt"
    assert info(tree)["sector_size"] == 512


def test_gpt_4k_sectors(tmp_path):
    data = make_gpt(16, sector=4096, parts=[("data", 6, 7)])
    tree = run(tmp_path, data, "disk4k.img")
    f = files(tree)
    assert "data.img" in f
    assert content(tree, f["data.img"]) == b"\x30" * 2 * 4096
    assert info(tree)["sector_size"] == 4096


def test_gpt_header_crc_mismatch_is_not_gpt(tmp_path):
    data = make_gpt(256, parts=[("boot", 40, 47)], corrupt_hdr=True)
    tree = run(tmp_path, data, "badcrc.img")
    assert "boot.img" not in files(tree)
    assert info(tree).get("table") != "gpt"


# ------------------------------------------------------------- Android sparse

def make_sparse(specs, blk=4096):
    body = bytearray()
    blocks = 0
    for s in specs:
        if s[0] == "raw":
            nb = len(s[1]) // blk
            body += struct.pack("<HHII", 0xCAC1, 0, nb, 12 + len(s[1])) + s[1]
        elif s[0] == "fill":
            body += struct.pack("<HHII", 0xCAC2, 0, s[1], 16) + s[2]
            nb = s[1]
        elif s[0] == "dc":
            body += struct.pack("<HHII", 0xCAC3, 0, s[1], 12)
            nb = s[1]
        else:
            body += struct.pack("<HHII", 0xCAC4, 0, 0, 16) + b"\x00\x00\x00\x00"
            nb = 0
        blocks += nb
    hdr = struct.pack("<IHHHHIIII", 0xED26FF3A, 1, 0, 28, 12, blk, blocks, len(specs), 0)
    return hdr + bytes(body)


def test_sparse_expands_raw_fill_dontcare(tmp_path):
    word = b"\xde\xad\xbe\xef"
    data = make_sparse([("raw", b"A" * 8192), ("dc", 1), ("fill", 2, word), ("crc",), ("raw", b"B" * 4096)])
    tree = run(tmp_path, data, "system.img")
    f = files(tree)
    expected = b"A" * 8192 + b"\x00" * 4096 + word * 2048 + b"B" * 4096
    assert set(f) == {"system.raw"}
    assert content(tree, f["system.raw"]) == expected


def test_sparse_absurd_expansion_is_refused(tmp_path):
    """A header claiming ~8 TiB with 4 KiB of chunks: only the data is written, quickly."""
    data = make_sparse([("raw", b"A" * 4096)])
    data = data[:16] + struct.pack("<I", 0x7FFFFFFF) + data[20:]  # total_blks -> ~8 TiB
    t0 = time.monotonic()
    tree = run(tmp_path, data, "huge.img")
    assert time.monotonic() - t0 < 10
    assert content(tree, files(tree)["huge.raw"]) == b"A" * 4096


def test_sparse_empty_tail_is_not_written(tmp_path):
    """4 GiB of DONT_CARE after 8 KiB of data: the data is extracted, the empty tail is not written."""
    data = make_sparse([("raw", b"A" * 8192), ("dc", 1 << 20)])
    t0 = time.monotonic()
    tree = run(tmp_path, data, "userdata.img")
    assert time.monotonic() - t0 < 30
    f = files(tree)
    assert content(tree, f["userdata.raw"]) == b"A" * 8192


def test_sparse_filler_between_data_is_bounded(tmp_path):
    """16 GiB of DONT_CARE between two 4 KiB RAW chunks: expansion stops at the filler, with a warning."""
    data = make_sparse([("raw", b"A" * 4096), ("dc", 1 << 22), ("raw", b"B" * 4096)])
    t0 = time.monotonic()
    tree = run(tmp_path, data, "acme.img")
    assert time.monotonic() - t0 < 30
    f = files(tree)
    assert content(tree, f["acme.raw"]) == b"A" * 4096
    assert any("expansion stopped" in w for n in tree.nodes for w in n.meta.get("warnings", []))


# ---------------------------------------------------- Android boot / vendor_boot

def boot_v0(kernel, ramdisk, second, page=2048, name=b"test", cmd=b"console=ttyS0", osv=0):
    h = bytearray(page)
    h[0:8] = b"ANDROID!"
    struct.pack_into("<10I", h, 8, len(kernel), 0x10008000, len(ramdisk), 0x11000000, len(second),
                     0x10F00000, 0x100, page, 0, osv)
    h[48:48 + len(name)] = name
    h[64:64 + len(cmd)] = cmd
    return bytes(h) + pad(kernel, page) + pad(ramdisk, page) + pad(second, page)


def test_android_boot_v0_parts_and_meta(tmp_path):
    osv = (12 << 25) | (23 << 4) | 5  # 12.0.0, patch 2023-05
    data = boot_v0(b"K" * 5000, b"R" * 3000, b"S" * 100, osv=osv)
    tree = run(tmp_path, data, "boot.img")
    f = files(tree)
    assert content(tree, f["kernel"]) == b"K" * 5000
    assert content(tree, f["ramdisk"]) == b"R" * 3000
    assert content(tree, f["second"]) == b"S" * 100
    meta = info(tree)
    assert meta["os_version"] == "12.0.0"
    assert meta["os_patch_level"] == "2023-05"
    assert meta["cmdline"] == "console=ttyS0"
    assert meta["header_version"] == 0


def test_android_boot_v3(tmp_path):
    h = bytearray(4096)
    h[0:8] = b"ANDROID!"
    struct.pack_into("<IIII", h, 8, 6000, 2100, 0, 1580)
    struct.pack_into("<I", h, 40, 3)
    cmd = b"androidboot.hardware=test"
    h[44:44 + len(cmd)] = cmd
    data = bytes(h) + pad(b"KERNEL" * 1000, 4096) + pad(b"RAMDISK" * 300, 4096)
    tree = run(tmp_path, data, "boot3.img")
    f = files(tree)
    assert content(tree, f["kernel"]) == b"KERNEL" * 1000
    assert content(tree, f["ramdisk"]) == b"RAMDISK" * 300
    assert info(tree)["header_version"] == 3
    assert info(tree)["page_size"] == 4096


def test_vendor_boot_v4_with_ramdisk_table(tmp_path):
    page = 4096
    vr = [b"V0" * 100, b"V1" * 50]
    vrd = b"".join(vr)
    dtb = b"DTB!" * 40
    table = b""
    off = 0
    for i, part in enumerate(vr):
        name = f"entry{i}".encode()
        e = struct.pack("<III", len(part), off, 1) + name.ljust(32, b"\x00") + b"\x00" * 64
        table += e
        off += len(part)
    bootconfig = b"androidboot.x=1\n"
    h = bytearray(page)
    h[0:8] = b"VNDRBOOT"
    struct.pack_into("<IIII", h, 8, 4, page, 0x10008000, 0x11000000)
    struct.pack_into("<I", h, 24, len(vrd))
    h[28:28 + 5] = b"vend\x00"
    h[2080:2080 + 4] = b"vnd1"
    struct.pack_into("<IIQ", h, 2096, 2128, len(dtb), 0)
    struct.pack_into("<IIII", h, 2112, len(table), len(vr), 108, len(bootconfig))
    data = bytes(h) + pad(vrd, page) + pad(dtb, page) + pad(table, page) + pad(bootconfig, page)
    tree = run(tmp_path, data, "vendor.img")
    f = files(tree)
    assert content(tree, f["ramdisk"]) == vrd
    assert content(tree, f["dtb"]) == dtb
    assert content(tree, f["bootconfig"]) == bootconfig
    assert content(tree, f["ramdisk00"]) == vr[0]
    assert content(tree, f["ramdisk01"]) == vr[1]


def test_boot_header_absurd_kernel_size_rejected(tmp_path):
    data = bytearray(boot_v0(b"K" * 100, b"", b""))
    struct.pack_into("<I", data, 8, 0x7FFFFF00)
    tree = run(tmp_path, bytes(data), "bigboot.img")
    assert files(tree) == {}


# ------------------------------------------------------------ Android super (LP)

def make_super(backup: bool = False):
    data = bytearray(256 * 512)
    data[100 * 512:108 * 512] = b"S" * (8 * 512)
    data[200 * 512:204 * 512] = b"V" * (4 * 512)
    partitions = struct.pack("<36sIIII", b"system_a", 0, 0, 2, 0)
    partitions += struct.pack("<36sIIII", b"vendor_a", 0, 2, 1, 0)
    extents = struct.pack("<QIQI", 8, 0, 100, 0)
    extents += struct.pack("<QIQI", 4, 1, 0, 0)
    extents += struct.pack("<QIQI", 4, 0, 200, 0)
    groups = struct.pack("<36sIQ", b"default", 0, 0)
    devices = struct.pack("<QIIQ36sI", 0, 0, 0, 256 * 512, b"super", 0)
    tables = partitions + extents + groups + devices
    off_p, off_e, off_g, off_d = 0, 104, 176, 224
    hdr = bytearray(128)
    struct.pack_into("<IHHI", hdr, 0, 0x414C5030, 10, 0, 128)
    struct.pack_into("<I", hdr, 44, len(tables))
    hdr[48:80] = hashlib.sha256(tables).digest()
    struct.pack_into("<III", hdr, 80, off_p, 2, 52)
    struct.pack_into("<III", hdr, 92, off_e, 3, 24)
    struct.pack_into("<III", hdr, 104, off_g, 1, 48)
    struct.pack_into("<III", hdr, 116, off_d, 1, 64)
    hdr[12:44] = hashlib.sha256(bytes(hdr)).digest()
    geo = bytearray(52)
    struct.pack_into("<II", geo, 0, 0x616C4467, 52)
    struct.pack_into("<III", geo, 40, 4096, 2, 512)
    geo[8:40] = hashlib.sha256(bytes(geo)).digest()
    data[4096:4096 + 52] = geo
    data[8192:8192 + 52] = geo  # backup geometry (AOSP liblp layout); metadata slot 0 follows at 12288
    data[12288:12288 + 128] = hdr
    data[12288 + 128:12288 + 128 + len(tables)] = tables
    if backup:  # backup slot 0 follows the primary slots: 12288 + metadata_max_size * slots
        data[20480:20480 + 128] = hdr
        data[20480 + 128:20480 + 128 + len(tables)] = tables
    return bytes(data)


def test_android_super_logical_partitions(tmp_path):
    tree = run(tmp_path, make_super(), "super.img")
    f = files(tree)
    assert content(tree, f["system_a.img"]) == b"S" * 8 * 512 + b"\x00" * 4 * 512
    assert content(tree, f["vendor_a.img"]) == b"V" * 4 * 512
    assert info(tree)["groups"][0]["name"] == "default"


def test_android_super_bad_geometry_checksum(tmp_path):
    data = bytearray(make_super())
    data[4096 + 8] ^= 0xFF  # primary geometry checksum byte: the backup geometry is used
    assert "vendor_a.img" in files(run(tmp_path / "a", bytes(data), "superbad.img"))
    data[8192 + 8] ^= 0xFF  # both copies damaged
    assert files(run(tmp_path / "b", bytes(data), "superbad.img")) == {}


def test_android_super_backup_metadata(tmp_path):
    data = bytearray(make_super(backup=True))
    data[12288 + 20] ^= 0xFF  # primary header checksum
    tree = run(tmp_path / "a", bytes(data), "super.img")
    assert content(tree, files(tree)["vendor_a.img"]) == b"V" * 4 * 512
    assert info(tree)["metadata_copy"] == "backup"
    data = bytearray(make_super())
    data[12288 + 20] ^= 0xFF  # no backup copy written
    assert files(run(tmp_path / "b", bytes(data), "super.img")) == {}


# -------------------------------------------------------------- OTA payload.bin

def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def pf_v(no: int, v: int) -> bytes:
    return varint(no << 3) + varint(v)


def pf_b(no: int, b: bytes) -> bytes:
    return varint((no << 3) | 2) + varint(len(b)) + b


def pb_op(typ, data_off=0, data_len=0, dst=()):
    b = pf_v(1, typ) + pf_v(2, data_off) + pf_v(3, data_len)
    for start, num in dst:
        b += pf_b(6, pf_v(1, start) + pf_v(2, num))
    return b


def make_ota(extra_delta=True):
    blob = bytearray()
    raw_sys = b"S" * 4096 + b"T" * 4096
    xz = lzma.compress(raw_sys, format=lzma.FORMAT_XZ)
    sys_ops = [pb_op(8, len(blob), len(xz), [(0, 2)]), pb_op(6, 0, 0, [(2, 1)])]
    blob += xz
    sys_part = pf_b(1, b"system") + b"".join(pf_b(8, o) for o in sys_ops) + pf_b(7, pf_v(1, 3 * 4096))
    raw_v = b"V" * 4096
    vend_ops = [pb_op(0, len(blob), len(raw_v), [(0, 1)])]
    blob += raw_v
    vend_part = pf_b(1, b"vendor") + b"".join(pf_b(8, o) for o in vend_ops) + pf_b(7, pf_v(1, 4096))
    manifest = pf_b(13, sys_part) + pf_b(13, vend_part)
    if extra_delta:
        delta = pf_b(1, b"delta_part") + pf_b(8, pb_op(4, 0, 0, [(0, 1)]))
        manifest += pf_b(13, delta)
    manifest += pf_v(3, 4096)
    sig = b"\x00" * 16
    header = b"CrAU" + struct.pack(">Q", 2) + struct.pack(">Q", len(manifest)) + struct.pack(">I", len(sig))
    return header + manifest + sig + bytes(blob), raw_sys


def test_ota_payload_replace_xz_zero_replace(tmp_path):
    data, raw_sys = make_ota()
    tree = run(tmp_path, data, "payload.bin")
    f = files(tree)
    assert content(tree, f["system.img"]) == raw_sys + b"\x00" * 4096
    assert content(tree, f["vendor.img"]) == b"V" * 4096
    assert "delta_part.img" not in f
    warnings = " ".join(tree.nodes[0].meta.get("warnings", []))
    assert "delta" in warnings
    assert info(tree)["ota"]["skipped"] == ["delta_part"]


def test_ota_huge_destination_is_skipped(tmp_path):
    blob = pb_op(0, 0, 4096, [(0, 0x7FFFFFFF)])
    manifest = pf_b(13, pf_b(1, b"huge") + pf_b(8, blob)) + pf_v(3, 4096)
    header = b"CrAU" + struct.pack(">Q", 2) + struct.pack(">Q", len(manifest)) + struct.pack(">I", 0)
    t0 = time.monotonic()
    tree = run(tmp_path, header + manifest + b"\x00" * 4096, "hugeota.bin")
    assert time.monotonic() - t0 < 10
    assert "huge.img" not in files(tree)


# ---------------------------------------------------------------- uImage

def uimage(payload, name=b"linux", comp=0, typ=2, os_=5, arch=2, load=0x80008000, ep=0x80008000, ts=1700000000):
    h = bytearray(64)
    struct.pack_into(">IIIIII", h, 0, 0x27051956, 0, ts, len(payload), load, ep)
    struct.pack_into(">I", h, 24, zlib.crc32(payload))
    h[28], h[29], h[30], h[31] = os_, arch, typ, comp
    h[32:32 + len(name)] = name
    struct.pack_into(">I", h, 4, zlib.crc32(bytes(h)))
    return bytes(h) + payload


def test_uimage_gzip_payload(tmp_path):
    raw = b"hello uimage " * 200
    gz = gzip.compress(raw)
    data = uimage(gz, comp=1)
    tree = run(tmp_path, data, "uimage.img")
    f = files(tree)
    assert content(tree, f["linux.gz"]) == gz
    assert any(content(tree, n) == raw for n in tree.nodes if n.kind == "file" and n.sha256)
    meta = info(tree)
    assert meta["comp"] == "gzip"
    assert meta["os"] == "linux"
    assert meta["arch"] == "arm"
    assert meta["type"] == "kernel"


def test_uimage_multi_file_split(tmp_path):
    a, b = b"AAAA", b"BBBBBBBB"
    payload = struct.pack(">III", len(a), len(b), 0) + a + b
    tree = run(tmp_path, uimage(payload, name=b"multi", typ=4), "multi.img")
    f = files(tree)
    assert content(tree, f["multi-0.bin"]) == a
    assert content(tree, f["multi-1.bin"]) == b


def test_uimage_hostile_header_crc_and_size(tmp_path):
    good = bytearray(uimage(b"x" * 100))
    bad_crc = bytes(good[:20]) + bytes([good[20] ^ 0x55]) + bytes(good[21:])
    assert files(run(tmp_path, bad_crc, "crc.img")) == {}
    big = bytearray(uimage(b"x" * 100))
    struct.pack_into(">I", big, 12, 0x7FFFFFF0)
    struct.pack_into(">I", big, 4, 0)
    struct.pack_into(">I", big, 4, zlib.crc32(bytes(big[:64])))  # header CRC with the field zeroed
    assert files(run(tmp_path, bytes(big), "big.img")) == {}


# ---------------------------------------------------------------- FDT / FIT

class FdtBuilder:
    def __init__(self):
        self.struct = bytearray()
        self.strings = bytearray()
        self.index: dict[bytes, int] = {}

    def _name(self, name: bytes) -> int:
        if name not in self.index:
            self.index[name] = len(self.strings)
            self.strings += name + b"\x00"
        return self.index[name]

    def begin(self, name: str):
        nb = name.encode() + b"\x00"
        self.struct += struct.pack(">I", 1) + nb + b"\x00" * ((-len(nb)) % 4)

    def end(self):
        self.struct += struct.pack(">I", 2)

    def prop(self, name: str, value: bytes):
        self.struct += struct.pack(">III", 3, len(value), self._name(name.encode()))
        self.struct += value + b"\x00" * ((-len(value)) % 4)

    def blob(self, version: int = 17) -> bytes:
        self.struct += struct.pack(">I", 9)
        off_struct = 56
        off_strings = off_struct + len(self.struct)
        total = off_strings + len(self.strings)
        hdr = struct.pack(">10I", 0xD00DFEED, total, off_struct, off_strings, 40, version, 16, 0,
                          len(self.strings), len(self.struct))
        return hdr + b"\x00" * 16 + bytes(self.struct) + bytes(self.strings)


def make_fit(extra: bytes):
    f = FdtBuilder()
    f.begin("")
    f.prop("description", b"test fit\x00")
    f.begin("images")
    f.begin("kernel-1")
    f.prop("description", b"Linux kernel\x00")
    f.prop("type", b"kernel\x00")
    f.prop("arch", b"arm\x00")
    f.prop("os", b"linux\x00")
    f.prop("compression", b"none\x00")
    f.prop("data", b"KERNELBYTES")
    f.end()
    f.begin("fdt-1")
    f.prop("type", b"flat_dt\x00")
    f.prop("data-size", struct.pack(">I", len(extra)))
    f.prop("data-offset", struct.pack(">I", 0))
    f.end()
    f.end()
    f.end()
    return f.blob()


def test_fit_inline_and_external_images(tmp_path):
    extra = b"EXTERNAL-DTB" * 10
    blob = make_fit(extra)
    tree = run(tmp_path, blob + extra, "fit.itb")
    f = files(tree)
    assert content(tree, f["kernel-1.bin"]) == b"KERNELBYTES"
    assert content(tree, f["fdt-1.bin"]) == extra
    meta = info(tree)
    assert meta["description"] == "test fit"
    kinds = {i["name"]: i for i in meta["images"]}
    assert kinds["kernel-1"]["arch"] == "arm"
    assert kinds["fdt-1"]["external"] is True


def test_plain_dtb_is_not_extracted(tmp_path):
    f = FdtBuilder()
    f.begin("")
    f.prop("model", b"board\x00")
    f.begin("cpus")
    f.end()
    f.end()
    tree = run(tmp_path, f.blob(), "board.dtb")
    assert files(tree) == {}
    assert "images" not in info(tree)


def test_fdt_absurd_totalsize_rejected(tmp_path):
    blob = bytearray(make_fit(b""))
    struct.pack_into(">I", blob, 4, 0x7FFFFFFF)
    assert files(run(tmp_path, bytes(blob), "bigfdt.itb")) == {}


# ---------------------------------------------------------------- Intel HEX

def ihex(rtype, addr, data):
    raw = bytes([len(data), (addr >> 8) & 0xFF, addr & 0xFF, rtype]) + data
    cs = (-sum(raw)) & 0xFF
    return (":" + (raw + bytes([cs])).hex().upper() + "\n").encode()


def test_intel_hex_segments(tmp_path):
    data = (ihex(0, 0x0100, b"ABCD") + ihex(0, 0x0104, b"EFGH") + ihex(4, 0, b"\x00\x02")
            + ihex(0, 0, b"WXYZ") + ihex(1, 0, b""))
    tree = run(tmp_path, data, "fw.hex")
    f = files(tree)
    assert content(tree, f["seg_00000100.bin"]) == b"ABCDEFGH"
    assert content(tree, f["seg_00020000.bin"]) == b"WXYZ"


def test_intel_hex_bad_first_line_rejected(tmp_path):
    data = b":10000000" + b"ZZ" * 20 + b"\n" + ihex(0, 0, b"AB")
    assert files(run(tmp_path, data, "bad.hex")) == {}


def test_intel_hex_bad_checksum_stops_scan(tmp_path):
    good = ihex(0, 0x0100, b"ABCD") + ihex(0, 0x0104, b"EFGH")
    bad = bytearray(ihex(0, 0x0200, b"QQQQ"))
    bad[-3] = ord("0") if bad[-3] != ord("0") else ord("1")  # corrupt the checksum's high nibble
    tree = run(tmp_path, good + bytes(bad), "trunc.hex")
    f = files(tree)
    assert content(tree, f["seg_00000100.bin"]) == b"ABCDEFGH"
    assert "seg_00000200.bin" not in f
    assert any("bad length or checksum" in w for w in tree.nodes[0].meta.get("warnings", []))


# ----------------------------------------------------------- Motorola S-record

def srec(t, addr, data):
    alen = {0: 2, 1: 2, 2: 3, 3: 4, 5: 2, 6: 3, 7: 4, 8: 3, 9: 2}[t]
    body = bytes([alen + len(data) + 1]) + addr.to_bytes(alen, "big") + data
    cs = (~sum(body)) & 0xFF
    return f"S{t}".encode() + (body + bytes([cs])).hex().upper().encode() + b"\n"


def test_srec_segments_and_header(tmp_path):
    data = (srec(0, 0, b"HELLO") + srec(1, 0x1000, b"\x01\x02\x03\x04") + srec(1, 0x1004, b"\x05\x06\x07\x08")
            + srec(9, 0, b""))
    tree = run(tmp_path, data, "fw.srec")
    f = files(tree)
    assert content(tree, f["seg_00001000.bin"]) == bytes(range(1, 9))
    assert info(tree)["header"] == "HELLO"


def test_srec_checksum_mismatch_first_line(tmp_path):
    line = srec(1, 0x1000, b"\x01\x02").rstrip(b"\n")
    bad = line[:-2] + (b"00" if line[-2:] != b"00" else b"11") + b"\n"
    assert files(run(tmp_path, bad + srec(1, 0, b"\xAA"), "bad.srec")) == {}


# --------------------------------------------------------------------- TRX

def make_trx(parts, version=2):
    nofs = 4 if version == 2 else 3
    hsize = 16 + 4 * nofs
    offs, body, pos = [], bytearray(), hsize
    for p in parts[:nofs]:
        offs.append(pos)
        body += p
        pos += len(p)
    offs += [0] * (nofs - len(offs))
    ln = hsize + len(body)
    img = bytearray(hsize)
    struct.pack_into("<4sIIHH", img, 0, b"HDR0", ln, 0, 0, version)
    struct.pack_into(f"<{nofs}I", img, 16, *offs)
    img += body
    struct.pack_into("<I", img, 8, zlib.crc32(bytes(img[12:])))
    return bytes(img)


def test_trx_partitions(tmp_path):
    tree = run(tmp_path, make_trx([b"AAAA", b"BBBBBBBB", b"CC"]), "fw.trx")
    f = files(tree)
    assert content(tree, f["part0.bin"]) == b"AAAA"
    assert content(tree, f["part1.bin"]) == b"BBBBBBBB"
    assert content(tree, f["part2.bin"]) == b"CC"
    assert info(tree)["trx"]["version"] == 2


def test_trx_crc_mismatch_is_rejected(tmp_path):
    data = bytearray(make_trx([b"AAAA", b"BBBB"]))
    data[-1] ^= 0xFF
    assert files(run(tmp_path, bytes(data), "badtrx.trx")) == {}


def test_trx_absurd_length_rejected(tmp_path):
    data = bytearray(make_trx([b"AAAA"]))
    struct.pack_into("<I", data, 4, 0x7FFFFFF0)
    assert files(run(tmp_path, bytes(data), "longtrx.trx")) == {}


# -------------------------------------------------------- Linux x86 bzImage

def make_bzimage(payload: bytes, version: bytes = b"Linux version 6.1.0-test"):
    setup = bytearray(1024)
    setup[0x1F1] = 1  # setup_sects: (1 + 1) * 512 bytes of setup code
    setup[0x1FE:0x200] = b"\x55\xaa"
    setup[0x202:0x206] = b"HdrS"
    struct.pack_into("<H", setup, 0x20E, 0x100)
    setup[0x300:0x300 + len(version) + 1] = version + b"\x00"
    struct.pack_into("<II", setup, 0x248, 0x200, len(payload))
    protected = b"\x90" * 0x200 + payload
    return bytes(setup) + protected


def test_bzimage_payload_and_version(tmp_path):
    payload = b"PAYLOAD" * 9
    tree = run(tmp_path, make_bzimage(payload), "bzImage")
    f = files(tree)
    assert content(tree, f["vmlinux.compressed"]) == payload
    assert info(tree)["kernel_version"] == "Linux version 6.1.0-test"


def test_bzimage_payload_past_end_rejected(tmp_path):
    data = bytearray(make_bzimage(b"PAY" * 10))
    struct.pack_into("<I", data, 0x24C, 0x7FFFFFF)
    assert files(run(tmp_path, bytes(data), "badbz")) == {}


# ------------------------------------------------------------ sanity and hostile

def test_new_handler_modules_import_cleanly():
    assert not any(k in ("partitions", "boot") for k in IMPORT_ERRORS)


def test_random_bytes_do_not_raise(tmp_path):
    import random
    rnd = random.Random(7)
    for i in range(4):
        data = bytes(rnd.randrange(256) for _ in range(20000))
        # plant magics at random places so every probe runs
        for magic_off, magic in ((510, b"\x55\xaa"), (4096, struct.pack("<I", 0x616C4467)),
                                 (0x202, b"HdrS"), (0, b"HDR0"), (0, b"CrAU"), (0, b"ANDROID!")):
            pos = rnd.randrange(0, len(data) - 300)
            data = data[:pos] + magic + data[pos + len(magic):]
        run(tmp_path / str(i), data, "noise.bin")


def test_truncated_real_images_do_not_raise(tmp_path):
    samples = [
        make_gpt(256, parts=[("boot", 40, 47)]),
        make_sparse([("raw", b"A" * 8192), ("fill", 2, b"\x01\x02\x03\x04")]),
        boot_v0(b"K" * 5000, b"R" * 3000, b"S" * 100),
        make_super(),
        make_fit(b"x" * 50),
        make_trx([b"AAAA", b"BBBBBBBB"]),
        make_bzimage(b"PAYLOAD" * 9),
        bytes(make_ota()[0]),
    ]
    for i, data in enumerate(samples):
        for cut in (7, 100, len(data) // 2, len(data) - 3):
            run(tmp_path / f"t{i}-{cut}", data[:cut], f"cut{i}.bin")


def test_avb_tail_is_not_a_gap(tmp_path):
    payload = gzip.compress(b"acme partition content " * 400)
    body = payload + b"\x00" * (65536 - len(payload))  # the "filesystem" the footer describes
    tail = bytes(range(256)) * 128  # hash tree / FEC / vbmeta stand-in
    footer = b"AVBf" + struct.pack(">II", 1, 0) + struct.pack(">QQQ", len(body), len(body) + 1024, 1024) + bytes(28)
    data = body + tail + footer
    tree = run(tmp_path, data, "vendor_boot_like.img")
    root = tree.nodes[0]
    assert root.meta.get("avb_original_image_size") == len(body)
    assert root.meta.get("gap_bytes", 0) <= len(body) - len(payload)
    assert all(o + n <= len(body) for o, n in root.meta.get("gaps", []))

def test_ti_txt(tmp_path):
    text = b"@F000\n31 40 00 24 B0 12 08 F0\n0C 43 30 41\n@FFFE\n00 F0\nq\n"
    tree = run(tmp_path, text, "app.txt")
    f = files(tree)
    code = bytes.fromhex("31400024B01208F00C433041")
    # nearby sections merge into one segment, the gap filled with erased-flash 0xFF
    assert content(tree, f["seg_0000f000.bin"]) == code + b"\xff" * (0xFFE - len(code)) + b"\x00\xf0"
    assert not files(run(tmp_path / "b", b"@not an address\nhello\n", "x.txt"))