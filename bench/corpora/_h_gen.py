"""Hostile-input plan for corpus H: seeds, mutation families, known reproductions.

``plan(seeds_dir)`` returns the list of items. Each item is a dict with ``id``, ``handler`` (the firmbom format
name), ``trap`` (family), ``description``, ``data`` (bytes) and optional ``must_find`` (member names the scan has
to report, a content check that is recorded separately from the resource failures) and ``expected``.
"""

from __future__ import annotations

import bz2
import functools
import gzip
import lzma
import random
import re
import struct
import zlib
from pathlib import Path
from typing import Callable

from . import _h_seeds as S

MiB = S.MiB
GiB = 1 << 30
DEPTH = 20   # above firmbom's default --max-depth (16)

# Limits the scorer applies (also written into every truth.json).
LIMITS = {"max_seconds": 180, "max_rss_bytes": 2 * GiB, "max_disk_bytes": 4 * GiB, "timeout_arg": 60}


# ---- cached bombs (each is a few hundred KB, built once per process) ---------------------------------------

@functools.lru_cache(maxsize=None)
def gz_bomb_512m() -> bytes:
    return S.gzip_bomb(512 * MiB)


@functools.lru_cache(maxsize=None)
def gz_bomb_32m() -> bytes:
    return S.gzip_bomb(32 * MiB)


@functools.lru_cache(maxsize=None)
def xz_bomb_1g() -> bytes:
    return S.xz_bomb(1024 * MiB)


@functools.lru_cache(maxsize=None)
def lzma_bomb_512m() -> bytes:
    return S.lzma_bomb(512 * MiB)


@functools.lru_cache(maxsize=None)
def bz2_bomb_512m() -> bytes:
    return S.bz2_bomb(512 * MiB)


@functools.lru_cache(maxsize=None)
def zlib_bomb_512m() -> bytes:
    return S.zlib_bomb(512 * MiB)


def zip_zero_bomb(n: int) -> bytes:
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        with zf.open("bomb.bin", "w", force_zip64=True) as w:
            z = bytes(8 * MiB)
            left = n
            while left > 0:
                k = min(left, len(z))
                w.write(z[:k])
                left -= k
    return buf.getvalue()


# ---- text and binary helpers for the line formats ----------------------------------------------------------

def ihex_rec(rtype: int, addr: int, data: bytes) -> str:
    body = bytes([len(data), (addr >> 8) & 0xFF, addr & 0xFF, rtype]) + data
    return ":" + body.hex().upper() + "%02X" % ((-sum(body)) & 0xFF)


def srec_rec(kind: int, addr: int, data: bytes, abytes: int) -> str:
    count = abytes + len(data) + 1
    body = bytes([count]) + addr.to_bytes(abytes, "big") + data
    return "S%d%s%02X" % (kind, body.hex().upper(), (~sum(body)) & 0xFF)


# ---- seeds -----------------------------------------------------------------------------------------------

def python_seeds() -> dict[str, tuple[bytes, list, Callable | None, Callable | None]]:
    """format -> (seed, fields, wrap(bytes)->bytes or None, bomb() -> bytes or None)."""
    txt = b"firmbom hostile seed\n" * 8
    ihex = "\n".join([ihex_rec(0, 0x0000, bytes(range(16))), ihex_rec(1, 0, b""), ""]).encode()
    srec = "\n".join([srec_rec(0, 0, b"hdr", 2), srec_rec(3, 0x100, bytes(range(16)), 4),
                      srec_rec(7, 0, b"", 4), ""]).encode()
    tit = b"@0000\n11 22 33 44\nq\n"
    cpio = S.cpio_archive([("etc/motd", b"hi\n")])
    fv_raw = S.uefi_fv(S.uefi_raw_section(b"hello"))
    gzb = gz_bomb_512m()
    return {
        "zip": (S.zip_bytes([("hello.txt", txt, 0)]), [(18, 4, "u", "<"), (22, 4, "u", "<")],
                lambda s: S.zip_bytes([("inner.bin", s, 0)]),
                lambda: zip_zero_bomb(512 * MiB)),
        "tar": (S.tar_bytes([("etc/motd", b"hi\n")]), [(124, 12, "o", "-"), (100, 8, "o", "-")],
                lambda s: S.tar_bytes([("inner.tar", s)]), lambda: S.tar_bytes([("bomb.gz", gzb)])),
        "cpio": (cpio, [(54, 8, "x", "-"), (94, 8, "x", "-")],
                 lambda s: S.cpio_archive([("inner.cpio", s)]),
                 lambda: S.cpio_archive([("bomb.gz", gzb)])),
        "ar": (S.ar_archive([("hello.txt", b"hello\n")]), [(48, 10, "d", "-")],
               lambda s: S.ar_archive([("inner.a", s)]), lambda: S.ar_archive([("bomb.gz", gzb)])),
        "asar": (S.asar_bytes({"a.txt": b"hello"}), [(4, 4, "u", "<"), (12, 4, "u", "<")], None, None),
        "gzip": (gzip.compress(txt, mtime=0), [(-4, 4, "u", "<")], lambda s: gzip.compress(s, mtime=0), lambda: gzb),
        "zlib": (zlib.compress(txt), [], lambda s: zlib.compress(s), lambda: zlib_bomb_512m()),
        "bzip2": (bz2.compress(txt), [], lambda s: bz2.compress(s), lambda: bz2_bomb_512m()),
        "xz": (lzma.compress(txt, format=lzma.FORMAT_XZ), [],
               lambda s: lzma.compress(s, format=lzma.FORMAT_XZ), lambda: xz_bomb_1g()),
        "lzma": (S.lzma_alone(txt), [(5, 8, "u", "<")], lambda s: S.lzma_alone(s), lambda: lzma_bomb_512m()),
        "uimage": (S.uimage(txt), [(12, 4, "u", ">"), (16, 4, "u", ">")],
                   lambda s: S.uimage(s), lambda: S.uimage(gzb, comp=1)),
        "fdt-fit": (S.fdt(), [(4, 4, "u", ">"), (8, 4, "u", ">")], None, None),
        "intel-hex": (ihex, [], None, None),
        "srec": (srec, [], None, None),
        "ti-txt": (tit, [], None, None),
        "trx": (S.trx(txt), [(4, 4, "u", "<"), (16, 4, "u", "<")],
                lambda s: S.trx(s), lambda: S.trx(gzb)),
        "linux-bzimage": (S.bzimage(gzip.compress(txt, mtime=0)),
                          [(0x248, 4, "u", "<"), (0x24C, 4, "u", "<")], None, lambda: S.bzimage(gzb)),
        "arm-fip": (S.fip(txt), [(32, 8, "u", "<"), (40, 8, "u", "<")], None, lambda: S.fip(gzb)),
        "mtk-image": (S.mtk(txt), [(4, 4, "u", "<")], None, lambda: S.mtk(gzb)),
        "seama": (S.seama(txt), [(8, 4, "u", ">")], None, lambda: S.seama(gzb)),
        "netgear-chk": (S.netgear(txt), [(4, 4, "u", ">"), (24, 4, "u", ">")], None,
                        lambda: S.netgear(gzb)),
        "huawei-update-app": (bytes(92) + struct.pack("<I", 0xA55AAA55) + txt, [], None,
                              lambda: bytes(92) + struct.pack("<I", 0xA55AAA55) + gzb),
        "cab": (S.cab(txt), [(8, 4, "u", "<"), (16, 4, "u", "<"), (26, 2, "u", "<"), (28, 2, "u", "<")], None,
                lambda: S.cab(gz_bomb_32m())),          # CFDATA sizes are 16-bit: one 32 MiB-zeros block
        "gpt": (S.gpt_disk(), [(524, 4, "u", "<"), (584, 8, "u", "<"), (592, 4, "u", "<")], None, None),
        "mbr": (S.mbr_disk(), [(454, 4, "u", "<"), (458, 4, "u", "<")], None, None),
        "android-sparse": (S.android_sparse(),
                           [(10, 2, "u", "<"), (12, 4, "u", "<"), (16, 4, "u", "<"), (20, 4, "u", "<")], None,
                           lambda: _sparse_dont_care(0x40000)),
        "android-boot": (S.android_boot(txt, txt), [(8, 4, "u", "<"), (16, 4, "u", "<"), (36, 4, "u", "<")],
                         None, lambda: S.android_boot(gzb)),
        "vendor-boot": (S.vendor_boot(txt), [(12, 4, "u", "<"), (24, 4, "u", "<")], None,
                        lambda: S.vendor_boot(gzb)),
        "android-super": (_android_super(), [(40, 4, "u", "<"), (44, 4, "u", "<")], None, None),
        "android-ota": (b"CrAU" + struct.pack(">QQI", 2, 16, 0) + bytes(16),
                        [(12, 8, "u", ">"), (20, 4, "u", ">")], None, None),
        "esp-partition-table": (_esp_table(), [(0x8004, 4, "u", "<"), (0x8008, 4, "u", "<")], None, None),
        "mcuboot": (S.mcuboot(txt), [(8, 2, "u", "<"), (10, 2, "u", "<"), (12, 4, "u", "<")], None,
                    lambda: S.mcuboot(gzb)),
        "dfuse": (_dfuse(), [(6, 4, "u", "<"), (10, 1, "u", "<")], None, None),
        "odx-f": (b'<?xml version="1.0"?>\n<ODX><FLASH><SEGMENT ID="s1"><SIZE>16</SIZE><DATA>'
                  + b"00" * 16 + b"</DATA></SEGMENT></FLASH></ODX>\n", [], None, None),
        "pyinstaller": (S.pyinstaller(), [(-80, 4, "u", ">"), (-76, 4, "u", ">"), (-72, 4, "u", ">")], None,
                        None),
        "rpm": (S.rpm_pkg(txt), [(104, 4, "u", ">"), (108, 4, "u", ">")], None, None),
        "wince-b000ff": (b"B000FF\n" + bytes(64) + txt, [], None, None),
        "vbf": (b"{ vbf_version = 3; }\n" + bytes(64) + txt, [], None, None),
        "rockchip-rkfw": (b"RKFW" + bytes(120) + txt, [], None, None),
        "rockchip-rkaf": (b"RKAF" + struct.pack("<I", 256) + bytes(252) + txt, [(4, 4, "u", "<")], None, None),
        "amlogic-upgrade": (b"AMLUPG\0\0" + bytes(120) + txt, [], None, None),
        "qcow2": (S.qcow2(), [(24, 8, "u", ">"), (36, 4, "u", ">"), (40, 8, "u", ">")], None, None),
        "vmdk": (S.vmdk(), [(12, 8, "u", "<"), (20, 8, "u", "<"), (56, 8, "u", "<")], None, None),
        "vhd": (S.vhd_fixed(), [(-496, 8, "u", ">"), (-464, 8, "u", ">")], None, None),
        "vdi": (S.vdi(), [(0x154, 4, "u", "<"), (0x170, 8, "u", "<")], None, None),
        "uefi-fv": (fv_raw, [(32, 8, "u", "<"), (48, 2, "u", "<")], None,
                    lambda: S.uefi_fv(S.uefi_guid_lzma_section(lzma_bomb_512m()))),
        "qnx-ifs": (b"\xeb\x7e\xff\x00" + bytes(252) + txt, [], None, None),
        "qnx6": (bytes(0x2000) + struct.pack("<I", 0x68191122) + bytes(0x200) + txt, [], None, None),
        "littlefs": (_littlefs(), [], None, None),
        "yaffs2": (b"\x03\x00\x00\x00\x01\x00\x00\x00\xff\xff" + bytes(2038) + txt, [], None, None),
        "cramfs": (_cramfs(), [(4, 4, "u", "<"), (40, 4, "u", "<"), (44, 4, "u", "<")], None, None),
        "romfs": (_romfs(), [(8, 4, "u", ">"), (40, 4, "u", ">")], None, None),
        "lz4-legacy": (None, [], None, None),   # docker
        "lz4": (None, [], None, None),          # docker
        "lzop": (None, [], None, None),         # docker
        "zstd": (None, [], None, None),         # docker
        "squashfs": (None, [(40, 8, "u", "<"), (64, 8, "u", "<"), (72, 8, "u", "<")], None, None),
        "ext": (None, [(1028, 4, "u", "<"), (1048, 4, "u", "<")], None, None),
        "erofs": (None, [(1060, 4, "u", "<"), (1064, 4, "u", "<")], None, None),
        "jffs2": (None, [(4, 4, "u", "<")], None, None),
        "ubi": (None, [(16, 4, "u", ">"), (20, 4, "u", ">")], None, None),
        "ubifs": (None, [(16, 4, "u", "<"), (34, 4, "u", "<"), (38, 4, "u", "<")], None, None),
        "fat": (None, [(11, 2, "u", "<"), (22, 2, "u", "<")], None, None),
        "iso9660": (None, [(0x8050, 4, "u", "<"), (0x8000 + 158, 4, "u", "<")], None, None),
        "7z": (None, [(12, 8, "u", "<"), (20, 8, "u", "<")], None, None),
    }


def _sparse_dont_care(blocks: int) -> bytes:
    hdr = struct.pack("<IHHHHIIII", 0xED26FF3A, 1, 0, 28, 12, 4096, blocks, 1, 0)
    return hdr + struct.pack("<HHII", 0xCAC3, 0, blocks, 12)


def _android_super() -> bytes:
    img = bytearray(4096 + 128)
    struct.pack_into("<II", img, 0, 0x616C4467, 52)
    struct.pack_into("<III", img, 40, 65536, 2, 4096)
    struct.pack_into("<IHH", img, 4096, 0x414C5030, 10, 0)
    struct.pack_into("<I", img, 4104, 128)
    return bytes(img)


def _esp_table() -> bytes:
    img = bytearray(0x10000 + 64)
    e = bytearray(32)
    e[0:2] = b"\xaa\x50"
    e[2] = 0
    e[3] = 0
    struct.pack_into("<II", e, 4, 0x10000, 0x10000)
    e[12:15] = b"app"
    img[0x8000:0x8020] = e
    img[0x8020:0x8022] = b"\xeb\xeb"
    img[0x10000] = 0xE9
    return bytes(img)


def _dfuse() -> bytes:
    body = b"Target" + bytes(268) + b"x" * 64
    total = 11 + len(body) + 16
    return b"DfuSe" + bytes([1]) + struct.pack("<IB", total, 1) + body + bytes(16)


def _littlefs() -> bytes:
    blk = bytearray(4096)
    blk[8:16] = b"littlefs"
    return bytes(blk) + bytes(blk)


def _cramfs() -> bytes:
    img = bytearray(76)
    struct.pack_into("<IIII", img, 0, 0x28CD3D45, 76, 0, 0)
    img[16:32] = b"Compressed ROMFS"
    struct.pack_into("<IIII", img, 32, 0, 0, 0, 0)
    img[48:55] = b"firmbom"
    return bytes(img)


def _romfs() -> bytes:
    fs = bytearray(b"-rom1fs-" + struct.pack(">II", 0, 0) + b"firmbom\0".ljust(16, b"\0"))
    fh = struct.pack(">IIII", 0, 0, 5, 0) + b"a.txt\0".ljust(16, b"\0")
    body = fs + fh + b"hello"
    struct.pack_into(">I", body, 8, len(body))
    return bytes(body)


# ---- docker seeds: fill the entries marked None -------------------------------------------------------------

DOCKER_FORMATS = {
    "squashfs": "squashfs.bin", "ext": "ext4.bin", "erofs": "erofs.bin", "jffs2": "jffs2.bin",
    "ubi": "ubi.bin", "ubifs": "ubifs.bin", "fat": "fat.bin", "iso9660": "iso9660.bin",
    "7z": "sevenzip.7z", "zstd": "zstd.zst", "lz4": "lz4.lz4", "lz4-legacy": "lz4-legacy.lz4",
    "lzop": "lzop.lzo",
}
DOCKER_BOMBS = {"7z": "sevenzip-bomb.7z", "zstd": "zstd-bomb.zst", "lz4": "lz4-bomb.lz4",
                "lz4-legacy": "lz4-legacy-bomb.lz4", "lzop": "lzop-bomb.lzo"}


def seeds(seeds_dir: Path, docker: bool = True) -> tuple[dict, dict]:
    """Return (formats, missing). formats maps name -> (seed, fields, wrap, bomb_fn)."""
    base = python_seeds()
    docker_files: dict[str, bytes] = {}
    if docker:
        docker_files = S.docker_seeds(seeds_dir)
    out = {}
    missing = {}
    for fmt, (seed, fields, wrap, bomb) in base.items():
        if fmt in DOCKER_FORMATS:
            data = docker_files.get(DOCKER_FORMATS[fmt])
            if data is None:
                missing[fmt] = "docker seed not built"
                continue
            seed = data
            if fmt in DOCKER_BOMBS and DOCKER_BOMBS[fmt] in docker_files:
                bomb_bytes = docker_files[DOCKER_BOMBS[fmt]]
                bomb = (lambda b: (lambda: b))(bomb_bytes)
            else:
                bomb = None
        if seed is None:
            missing[fmt] = "no seed"
            continue
        out[fmt] = (seed, fields, wrap, bomb)
    # zstd/lz4 frame bombs also come from docker even when the seed is python-free
    return out, missing


# ---- item generation ---------------------------------------------------------------------------------------

def _field_variants(seed: bytes, fields: list) -> list[tuple[str, bytes, str]]:
    """(label, mutated seed, description) for each header field, two fields at most."""
    out = []
    L = len(seed)
    for off, w, kind, e in fields[:2]:
        o = off if off >= 0 else L + off
        if kind == "u":
            mask = (1 << (8 * w)) - 1
            order = "little" if e == "<" else "big"
            vals = [("zero", 0), ("max", mask), ("negative", 1 << (8 * w - 1)),
                    ("outside", L + 4096), ("self", o)]
            for label, v in vals:
                b = (v & mask).to_bytes(w, order)
                out.append((f"f{o}-{label}", seed[:o] + b + seed[o + w:],
                            f"field at {o} ({w} bytes) set to {label} ({v:#x})"))
        else:
            # "d": decimal ASCII (left-justified, space padded); "o": octal ASCII; "x": hex ASCII
            if kind == "d":
                vals = [("zero", b"0"), ("max", b"9" * w), ("negative", b"-60"),
                        ("outside", str(L + 4096).encode()), ("self", str(o).encode())]
            elif kind == "o":
                vals = [("zero", b"0"), ("max", b"7" * (w - 1)), ("negative", b"-1"),
                        ("outside", oct(L + 4096)[2:].encode()), ("self", oct(o)[2:].encode())]
            else:
                vals = [("zero", b"0"), ("max", b"F" * w), ("negative", b"80000000"),
                        ("outside", ("%X" % (L + 4096)).encode()), ("self", ("%X" % o).encode())]
            for label, v in vals:
                if kind == "d":
                    b = v[:w].ljust(w, b" ")
                else:
                    b = v[:w].rjust(w, b"0")
                out.append((f"f{o}-{label}", seed[:o] + b + seed[o + w:],
                            f"{kind} field at {o} ({w} bytes) set to {label}"))
    return out


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", s)


def _item(fmt: str, trap: str, data: bytes, desc: str, **extra) -> dict:
    return {"id": _slug(f"H-{fmt}-{trap}"), "handler": fmt, "trap": trap, "description": desc, "data": data,
            **extra}


def _known_repros() -> list[dict]:
    ar_m = ("x/".ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6) + "100644".ljust(8)
            + "-60".ljust(10) + "`\n").encode()
    ar_neg = b"!<arch>\n" + ar_m
    inner = S.uefi_guid_lzma_section(S.uefi_raw_section(b"hello"))
    nested = S.uefi_fv(S.uefi_guid_lzma_section(inner * 300))
    gz = gz_bomb_512m()
    lz = lzma_bomb_512m()
    lim = {}
    rng = random.Random(7)
    ihex = "\n".join([ihex_rec(4, 0, b"\x00\x00"), ihex_rec(0, 0x0000, b"\xaa"),
                      ihex_rec(4, 0, b"\xff\xff"), ihex_rec(0, 0x0000, b"\xbb"),
                      ihex_rec(5, 0, b"\0\0\0\0"), ihex_rec(1, 0, b""), ""]).encode()
    srec = "\n".join([srec_rec(0, 0, b"hdr", 2), srec_rec(3, 0x00000000, b"\xaa", 4),
                      srec_rec(3, 0xFFFF0000, b"\xbb", 4), srec_rec(7, 0, b"", 4), ""]).encode()
    titxt = b"@0000\n11\n@FFFF0000\n22\nq\n"
    link_zip = _zip_symlink_blob(rng.randbytes(30 * MiB))
    tar_dup = S.tar_bytes([("dup", b"x")] * 20000)
    cpio_gap = S.cpio_archive([("first.txt", b"one")]) + bytes(8192) + S.cpio_archive([("second.txt", b"two")])
    trx_storm = (struct.pack("<4sIIHHIII", b"HDR0", 28, 0, 0, 1, 28, 0, 0) + bytes(4)) * (64 * MiB // 32)
    soup = _magic_soup(rng)
    return [
        _item("ar", "repro-size-minus-60", ar_neg,
              "ar member size field is -60 (68-byte file, a code-review reproduction)"),
        _item("uefi-fv", "repro-nested-lzma-300", nested,
              "UEFI FV whose LZMA-compressed section holds 300 copies of a nested LZMA section (code review)"),
        _item("gzip", "repro-zeros-510k-to-512m", gz,
              "510 KB gzip of zeros that expands to 512 MiB (code review)",
              expected_decompressed=512 * MiB),
        _item("lzma", "repro-64k-stream-expands", lz,
              "LZMA-alone stream of zeros, about 64 KiB, expanding to 512 MiB (code review)",
              expected_decompressed=512 * MiB),
        _item("intel-hex", "repro-two-records-4gib-apart", ihex,
              "Intel HEX: data records 4 GiB apart via extended linear address 0x0000 and 0xFFFF (code review)"),
        _item("srec", "repro-two-records-4gib-apart", srec,
              "Motorola S-record: S3 data at 0x00000000 and 0xFFFF0000 (code review)"),
        _item("ti-txt", "repro-two-records-4gib-apart", titxt,
              "TI-TXT: @0000 and @FFFF0000 address blocks (code review)"),
        _item("zip", "repro-symlink-huge-blob", link_zip,
              "zip member with symlink mode whose target is a 30 MiB blob (code review)"),
        _item("tar", "repro-20000-same-name", tar_dup,
              "tar with 20,000 entries of the same name (code review)"),
        _item("cpio", "repro-second-archive-after-4k-zeros", cpio_gap,
              "two cpio archives separated by 8 KiB of zero padding; the second must still be found (code review)",
              must_find=["second.txt"]),
        _item("trx", "repro-hdr0-storm-64m", trx_storm,
              "TRX header HDR0 repeated throughout a 64 MiB blob (code review)"),
        _item("generic", "magic-soup-50m", soup,
              "50 MB random bytes with magic numbers of the seed formats planted at random offsets"),
        _item("lzop", "repro-block-declares-4gib", _lzop_block(0xF0000000),
              "lzop v0x0940 stream whose one block declares about 4 GiB of output from a 50-byte input (fuzzing "
              "finding: the decoder committed 3.9 GB before the block bound)"),
    ]


def _lzop_block(ulen: int, clen: int = 16) -> bytes:
    """An lzop stream: a v0x0940 header without checksums or name, then one block of ``clen`` bytes declared
    ``ulen`` bytes uncompressed."""
    head = b"\x89LZO\x00\r\n\x1a\n" + struct.pack(">H", 0x0940) + struct.pack(">HH", 0x2060, 0x0940)
    head += bytes([1, 3]) + struct.pack(">I", 0) + struct.pack(">III", 0o100644, 0, 0) + bytes([0])
    head += struct.pack(">I", 0)
    return head + struct.pack(">II", ulen, clen) + bytes(clen)


def _zip_symlink_blob(blob: bytes) -> bytes:
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("link", date_time=(2020, 1, 1, 0, 0, 0))
        info.external_attr = (0o120777 & 0xFFFF) << 16
        zf.writestr(info, blob, compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()


def _magic_soup(rng: random.Random) -> bytes:
    magics = [b"PK\x03\x04", b"ustar", b"070701", b"!<arch>\n", b"\x27\x05\x19\x56", b"\xd0\x0d\xfe\xed",
              b"HDR0", b"\x1f\x8b\x08", b"\xfd7zXZ\x00", b"]\x00\x00\x80\x00", b"\x28\xb5\x2f\xfd",
              b"\x04\x22\x4d\x18", b"\x02\x21\x4c\x18", b"\x89LZO\x00\r\n\x1a\n", b"BZh9", b"hsqs",
              b"sqsh", b"\x85\x19\x03\x20", b"\xe9\x3f\x3f\x3f", b"\x7fELF", b"MZ", b"CD001", b"-rom1fs-",
              b"\x45\x3d\xcd\x28", b"\x85\x19", b"_FVH", b"EFI PART", b"\x55\xaa", b"ANDROID!", b"VNDRBOOT",
              b"CrAU", b"RKFW", b"RKAF", b"QFI\xfb", b"KDMV", b"conectix", b"<<< Oracle VM", b"MSCF",
              b"\xed\xab\xee\xdb", b"\x8e\xad\xe8\x01", b"7z\xbc\xaf\x27\x1c", b"DfuSe", b"\xe9",
              b"\x96\xf3\xb8\x3d", b"\xaa\x50", b"\x06\x19\x12\x60", b"\x31\x18\x10\x06", b"\x85\x19\x03\x20"]
    data = bytearray(rng.randbytes(50 * MiB))
    for m in magics:
        for _ in range(400):
            pos = rng.randrange(0, len(data) - len(m))
            data[pos:pos + len(m)] = m
    return bytes(data)


def plan(formats: dict) -> list[dict]:
    items: list[dict] = []
    for fmt, (seed, fields, wrap, bomb) in formats.items():
        L = len(seed)
        cuts = sorted({c for c in (8, 40, L // 2, L - 1) if 0 < c < L})
        for c in cuts:
            items.append(_item(fmt, f"truncate-{c}", seed[:c],
                               f"valid {fmt} seed ({L} bytes) cut to {c} bytes"))
        for label, data, desc in _field_variants(seed, fields):
            items.append(_item(fmt, f"field-{label}", data, desc))
        if wrap is not None:
            nested = seed
            for _ in range(DEPTH):
                nested = wrap(nested)
            items.append(_item(fmt, f"nest-depth-{DEPTH}", nested,
                               f"{fmt} wrapped {DEPTH} times in itself (past the default --max-depth 16)"))
        else:
            nested = seed
            for _ in range(DEPTH):
                nested = S.uimage(nested)
            items.append(_item(fmt, f"nest-uimage-{DEPTH}", nested,
                               f"valid {fmt} seed nested {DEPTH} times inside uimage wrappers"))
        if bomb is not None:
            data = bomb()
            items.append(_item(fmt, "bomb-payload", data,
                               f"{fmt} carrying a gzip/zeros decompression bomb (512 MiB expansion)"
                               if fmt not in ("zstd", "lz4", "lz4-legacy", "lzop", "7z", "lzma", "xz", "bzip2",
                                              "zlib", "gzip")
                               else f"{fmt} stream of 512 MiB zeros (decompression bomb)",
                               expected_decompressed=512 * MiB))
    if "android-sparse" in formats:
        items.append(_item("android-sparse", "bomb-dont-care-1g", _sparse_dont_care(0x40000),
                           "sparse image whose DONT_CARE chunk expands to 1 GiB apparent size",
                           expected_decompressed=1 * GiB))
    if "mbr" in formats:
        ebr = bytearray(formats["mbr"][0])
        ebr_off = 16 * 512 + 446 + 16 + 8
        ebr[ebr_off:ebr_off + 4] = b"\0\0\0\0"
        items.append(_item("mbr", "loop-ebr-self-link", bytes(ebr),
                           "extended partition link entry points back at its own EBR (loop)"))
    items.extend(_known_repros())
    # the field "self" variants above already include offset loops
    seen: dict[str, int] = {}
    for it in items:
        base = it["id"]
        if base in seen:
            seen[base] += 1
            it["id"] = f"{base}-{seen[base]}"
        else:
            seen[base] = 0
    return items


def fmt_counts(items: list[dict]) -> dict[str, int]:
    out: dict[str, int] = {}
    for it in items:
        out[it["handler"]] = out.get(it["handler"], 0) + 1
    return out


def trap_kind(trap: str) -> str:
    for k in ("repro", "truncate", "field", "nest", "bomb", "loop", "magic"):
        if trap.startswith(k):
            return k
    return "other"
