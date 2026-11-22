"""Tests for the QNX (IFS, QNX6) and EROFS handlers.

IFS and QNX6 images are built in Python here (no QNX tools exist on the test machine). EROFS
fixtures in tests/fixtures/erofs/ were made with mkfs.erofs (see README.md there); a synthetic
EROFS image with a directory loop is built in Python.
"""

from __future__ import annotations

import random
import stat
import struct
import time
import zlib
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import erofs as erofs_mod
from firmbom.extract.ucl import nrv2b_decompress
from nrv2b_encoder import nrv2b_compress

FIX = Path(__file__).parent / "fixtures" / "erofs"
BIG_TEXT = "".join(f"line {i:05d} lorem ipsum dolor sit amet\n" for i in range(1, 601)).encode()


# ----------------------------------------------------------------------- helpers

def scan(tmp_path: Path, img: Path):
    """Run the Extractor end to end; return (tree, {rel: (kind, value)})."""
    tree = Extractor(tmp_path / "w").scan(img)
    prefix = img.name + "/"
    out: dict[str, tuple] = {}
    for n in tree.nodes:
        if n.parent is None or not n.path.startswith(prefix):
            continue
        rel = n.path[len(prefix):]
        if n.kind == "file":
            out[rel] = ("file", tree.blob_path(n).read_bytes())
        elif n.kind == "symlink":
            out[rel] = ("symlink", n.link_target)
        elif n.kind == "dir":
            out[rel] = ("dir", None)
        else:
            out[rel] = ("other", n.meta.get("type"))
    return tree, out


def root_info(tree) -> dict:
    root = next(n for n in tree.nodes if n.parent is None)
    return root.meta.get("format_info", {})


# ------------------------------------------------------------------ QNX IFS

IFS_ITEMS = [
    ("dir", "etc", None, 2),
    ("file", "etc/motd", "welcome to QNX\n", 3),
    ("dir", "bin", None, 4),
    ("file", "bin/sh", "#!sh\n" * 60, 5),
    ("symlink", "bin/ksh", "sh", 6),
    ("file", "boot/script", "procnto\nsh\n", 7),
]
IFS_SCRIPT_INO = 7


def ifs_image(items, *, big=False, startup=True, compress=None, script_ino=IFS_SCRIPT_INO,
              mountpoint="/") -> bytes:
    e = ">" if big else "<"

    def dir_entry(kind, path, payload, ino, off):
        mode = {"file": 0o100644, "dir": 0o40755, "symlink": 0o120777}[kind]
        p = path.encode() + b"\0"
        if kind == "file":
            data = payload.encode() if isinstance(payload, str) else payload
            body = struct.pack(e + "II", off, len(data)) + p
        elif kind == "dir":
            body = p
        else:
            tgt = payload.encode() + b"\0"
            sym_off = 24 + 4 + len(p)
            body = struct.pack(e + "HH", sym_off, len(payload)) + p + tgt
        ent_len = 24 + len(body)
        pad = (-ent_len) % 4
        hdr = struct.pack(e + "HHIIIII", ent_len + pad, 0, ino, mode, 0, 0, 0)
        return hdr + body + b"\0" * pad

    def payload_of(kind, payload):
        return payload.encode() if isinstance(payload, str) else payload

    dirb = b"".join(dir_entry(k, p, pl, i, 0) for k, p, pl, i in items)
    data_start = (96 + len(dirb) + 2 + 3) & ~3
    offsets: dict[int, int] = {}
    datab = bytearray()
    for k, p, pl, i in items:
        if k == "file":
            d = payload_of(k, pl)
            offsets[i] = data_start + len(datab)
            datab += d + b"\0" * ((-len(d)) % 4)
    dirb = b"".join(dir_entry(k, p, pl, i, offsets.get(i, 0)) for k, p, pl, i in items)
    image = bytearray(96)
    image[0:7] = b"imagefs"
    image[7] = 1 if big else 0
    struct.pack_into(e + "III", image, 8, 0, 0, 96)
    struct.pack_into(e + "I", image, 36, script_ino)
    mp = mountpoint.encode() + b"\0"
    image[88:88 + len(mp)] = mp
    image += dirb + b"\0\0"
    image += b"\0" * (data_start - len(image))
    image += datab
    struct.pack_into(e + "I", image, 8, len(image))
    if not startup:
        assert compress is None
        return bytes(image)
    flags1 = (0x02 if big else 0) | {"zlib": 0x04, "ucl": 0x0C}.get(compress or "", 0)
    code = b"\x90" * 448
    h = bytearray(64)
    h[0:4] = b"\xeb\x7e\xff\x00"
    struct.pack_into(e + "H", h, 4, 1)
    h[6] = flags1
    struct.pack_into(e + "HH", h, 8, 64, 62)
    struct.pack_into(e + "II", h, 32, 64 + len(code), 0)
    startup_region = bytes(h) + code
    body = bytes(image)
    if compress in ("zlib", "ucl"):
        blocks = bytearray()
        for i in range(0, len(body), 1000):
            c = zlib.compress(body[i:i + 1000]) if compress == "zlib" else nrv2b_compress(body[i:i + 1000])
            blocks += struct.pack(">H", len(c)) + c
        blocks += b"\0\0"
        body = bytes(blocks)
    return startup_region + body


def _ifs_tree_ok(out: dict) -> None:
    assert out["etc/motd"] == ("file", b"welcome to QNX\n")
    assert out["bin/sh"] == ("file", ("#!sh\n" * 60).encode())
    assert out["bin/ksh"] == ("symlink", "sh")
    assert out["etc"] == ("dir", None)
    assert out["bin"] == ("dir", None)
    assert out[".script"] == ("file", b"procnto\nsh\n")


@pytest.mark.parametrize("big", [False, True], ids=["le", "be"])
def test_ifs_startup_uncompressed(tmp_path, big):
    img = tmp_path / "ifs.img"
    img.write_bytes(ifs_image(IFS_ITEMS, big=big, startup=True))
    tree, out = scan(tmp_path, img)
    _ifs_tree_ok(out)
    assert out["startup.bin"][0] == "file" and len(out["startup.bin"][1]) == 512
    info = root_info(tree)
    assert info["machine"] == 62 and info["startup"] is True
    assert info["mountpoint"] == "/" and info["script_path"] == "boot/script"
    assert info["endianness"] == ("big" if big else "little")
    assert tree.stats.errors == []


def test_ifs_plain_imagefs_without_startup(tmp_path):
    img = tmp_path / "plain.ifs"
    img.write_bytes(ifs_image(IFS_ITEMS, big=True, startup=False))
    tree, out = scan(tmp_path, img)
    _ifs_tree_ok(out)
    assert "startup.bin" not in out
    assert root_info(tree)["endianness"] == "big"


@pytest.mark.parametrize("big", [False, True], ids=["le", "be"])
def test_ifs_zlib_compressed(tmp_path, big):
    img = tmp_path / "z.img"
    img.write_bytes(ifs_image(IFS_ITEMS, big=big, startup=True, compress="zlib"))
    tree, out = scan(tmp_path, img)
    _ifs_tree_ok(out)
    assert root_info(tree)["compression"] == "zlib"


@pytest.mark.parametrize("big", [False, True], ids=["le", "be"])
def test_ifs_ucl_compressed(tmp_path, big):
    img = tmp_path / "ucl.img"
    img.write_bytes(ifs_image(IFS_ITEMS, big=big, startup=True, compress="ucl"))
    tree, out = scan(tmp_path, img)
    _ifs_tree_ok(out)
    assert root_info(tree)["compression"] == "ucl"


def test_ifs_ucl_garbage_keeps_startup(tmp_path):
    raw = bytearray(ifs_image(IFS_ITEMS, startup=True))
    raw[6] = 0x0C  # claims UCL, but the image is stored plain: blocks do not decode
    img = tmp_path / "ucl.img"
    img.write_bytes(bytes(raw))
    tree, out = scan(tmp_path, img)
    assert "startup.bin" in out and "etc/motd" not in out


@pytest.mark.parametrize("seed", range(6))
def test_nrv2b_roundtrip(seed):
    rnd = random.Random(seed)
    parts = [BIG_TEXT[: rnd.randint(0, 3000)], bytes(rnd.randint(0, 255) for _ in range(rnd.randint(0, 500))),
             b"A" * rnd.randint(0, 5000), BIG_TEXT[1000:9000], bytes(rnd.getrandbits(8) for _ in range(4000)),
             BIG_TEXT[:2000]]  # repeats at offsets > 0xd00 (long-offset length rule)
    data = b"".join(parts)
    assert nrv2b_decompress(nrv2b_compress(data), max_out=1 << 22) == data


def test_nrv2b_rejects_garbage():
    from firmbom.extract.ucl import UclError
    rnd = random.Random(1)
    for _ in range(200):
        junk = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 300)))
        try:
            nrv2b_decompress(junk, max_out=1 << 16)
        except UclError:
            pass


def test_ifs_truncated_and_bad_entries_do_not_raise(tmp_path):
    good = ifs_image(IFS_ITEMS, startup=False)
    for cut in (100, len(good) // 2, len(good) - 5):
        img = tmp_path / f"cut{cut}.img"
        img.write_bytes(good[:cut])
        t0 = time.monotonic()
        scan(tmp_path, img)
        assert time.monotonic() - t0 < 10
    # absurd directory entry size: must warn and stop, not loop or raise
    bad = bytearray(good)
    struct.pack_into("<H", bad, 96, 0xFFFE)
    img = tmp_path / "badsize.img"
    img.write_bytes(bytes(bad))
    scan(tmp_path, img)
    # huge file offset/size fields must be clipped, not read
    bad2 = bytearray(good)
    entry_at = 96
    esz = struct.unpack_from("<H", bad2, entry_at)[0]
    struct.pack_into("<II", bad2, entry_at + 24, 0xFFFFFFF0, 0xFFFFFFF0)
    img2 = tmp_path / "bigfile.img"
    img2.write_bytes(bytes(bad2))
    _, out = scan(tmp_path, img2)
    assert all(v[0] != "file" or len(v[1]) < 1 << 20 for v in out.values())
    assert esz > 0


def test_ifs_bad_directory_offset_not_matched(tmp_path):
    raw = bytearray(ifs_image(IFS_ITEMS, startup=False))
    struct.pack_into("<I", raw, 16, 0x7FFFFFF0)  # dir_offset beyond image
    img = tmp_path / "baddir.img"
    img.write_bytes(bytes(raw))
    tree, out = scan(tmp_path, img)
    assert "etc/motd" not in out


# ------------------------------------------------------------------ QNX6

QNX_BS = 512


QNX6_BASE = 0x3000  # superblock at 0x2000 + 0x1000 superblock area: data block 0


def qnx6_image(items, *, big=False, loop=False, size_override=None) -> bytes:
    """items: (path, kind, payload) with kind dir/file/symlink; root is inode 1 (inode numbers are
    1-based: entry n-1 of the inode file). Layout as in the Linux qnx6 driver."""
    e = ">" if big else "<"
    size_override = size_override or {}
    img = bytearray(QNX6_BASE + 160 * QNX_BS)
    next_blk = [1]

    def alloc(data: bytes) -> list[int]:
        blocks = []
        for i in range(0, len(data), QNX_BS):
            b = next_blk[0]
            next_blk[0] += 1
            chunk = data[i:i + QNX_BS]
            o = QNX6_BASE + b * QNX_BS
            img[o:o + len(chunk)] = chunk
            blocks.append(b)
        return blocks

    def ptrs16(blocks):
        return (blocks + [0xFFFFFFFF] * 16)[:16]

    def root_node(blocks, size):
        return struct.pack(e + "Q16IBB6x", size, *ptrs16(blocks), 0, 0)

    long_names: list[bytes] = []

    def dirent(name: str, ino: int) -> bytes:
        nb = name.encode()
        if len(nb) <= 27:
            return struct.pack(e + "IB27s", ino, len(nb), nb)
        long_names.append(nb)
        return struct.pack(e + "IB3xII16x", ino, 0xFF, len(long_names) - 1, 0)

    children: dict[int, list[tuple[str, int]]] = {1: []}
    ino_of = {"": 1}
    recs: dict[int, tuple[int, bytes]] = {}
    next_ino = 2
    for path, kind, payload in items:
        parent, _, name = path.rpartition("/")
        ino = next_ino
        next_ino += 1
        ino_of[path] = ino
        children[ino_of[parent]].append((name, ino))
        if kind == "dir":
            children[ino] = []
            recs[ino] = (0o40755, b"")
        elif kind == "file":
            recs[ino] = (0o100644, payload.encode() if isinstance(payload, str) else payload)
        else:
            recs[ino] = (0o120777, payload.encode())
    if loop:
        children[1].append(("loop", 1))
    for ino, kids in children.items():
        recs[ino] = (0o40755, b"".join(dirent(n, k) for n, k in kids))
    max_ino = max(recs)
    table = bytearray(max_ino * 128)
    for ino, (mode, data) in recs.items():
        blocks = alloc(data)
        size = size_override.get(ino, len(data))
        rec = bytearray(128)
        struct.pack_into(e + "Q", rec, 0, size)
        struct.pack_into(e + "H", rec, 32, mode)
        struct.pack_into(e + "16I", rec, 36, *ptrs16(blocks))
        table[(ino - 1) * 128:ino * 128] = rec
    tbl_blocks = alloc(bytes(table))
    lf_blocks = [alloc(struct.pack(e + "H", len(nb)) + nb + bytes(QNX_BS - 2 - len(nb)))[0] for nb in long_names]
    sb = bytearray(512)
    struct.pack_into(e + "I", sb, 0, 0x68191122)
    struct.pack_into(e + "I", sb, 48, QNX_BS)
    struct.pack_into(e + "I", sb, 52, max_ino)
    struct.pack_into(e + "I", sb, 60, (len(img) - QNX6_BASE) // QNX_BS)
    sb[72:72 + 80] = root_node(tbl_blocks, len(table))
    sb[72 + 160:72 + 240] = root_node(lf_blocks, len(lf_blocks) * QNX_BS)
    img[0x2000:0x2000 + 512] = sb
    return bytes(img)


QNX6_ITEMS = [
    ("etc", "dir", None),
    ("etc/motd", "file", "welcome to QNX6\n"),
    ("bin", "dir", None),
    ("bin/sh", "file", "sh-binary\n" * 20),
    ("bin/ksh", "symlink", "sh"),
    ("bin/a-file-name-longer-than-27-bytes.txt", "file", "long\n"),
]


@pytest.mark.parametrize("big", [False, True], ids=["le", "be"])
def test_qnx6_tree(tmp_path, big):
    img = tmp_path / "qnx6.img"
    img.write_bytes(qnx6_image(QNX6_ITEMS, big=big))
    tree, out = scan(tmp_path, img)
    assert out["etc/motd"] == ("file", b"welcome to QNX6\n")
    assert out["bin/sh"] == ("file", b"sh-binary\n" * 20)
    assert out["bin/ksh"] == ("symlink", "sh")
    assert out["bin/a-file-name-longer-than-27-bytes.txt"] == ("file", b"long\n")
    assert out["etc"] == ("dir", None) and out["bin"] == ("dir", None)
    assert root_info(tree)["endianness"] == ("big" if big else "little")
    assert tree.stats.errors == []


def test_qnx6_directory_loop_terminates(tmp_path):
    img = tmp_path / "loop.img"
    img.write_bytes(qnx6_image(QNX6_ITEMS, loop=True))
    t0 = time.monotonic()
    tree, out = scan(tmp_path, img)
    assert time.monotonic() - t0 < 10
    assert out["etc/motd"][0] == "file"
    assert "loop" not in out
    assert tree.stats.errors == []


def test_qnx6_absurd_file_size_is_skipped(tmp_path):
    # inode numbers: etc=2, etc/motd=3, bin=4, bin/sh=5, bin/ksh=6
    img = tmp_path / "huge.img"
    img.write_bytes(qnx6_image(QNX6_ITEMS, size_override={3: 1 << 40}))
    t0 = time.monotonic()
    tree, out = scan(tmp_path, img)
    assert time.monotonic() - t0 < 10
    assert out["etc/motd"] == ("other", "too-large")
    assert out["bin/sh"][0] == "file"
    assert tree.stats.errors == []


def test_qnx6_truncated_and_random_do_not_raise(tmp_path):
    good = qnx6_image(QNX6_ITEMS)
    for cut in (0x2100, 0x2200, 0x3000, len(good) // 2):
        img = tmp_path / f"t{cut}.img"
        img.write_bytes(good[:cut])
        scan(tmp_path, img)
    rnd = random.Random(7)
    for i in range(5):
        blob = bytearray(rnd.getrandbits(8) for _ in range(0x6000))
        blob[0x2000:0x2004] = struct.pack("<I", 0x68191122)
        blob[0x2000 + 48:0x2000 + 52] = struct.pack("<I", 512 if i % 2 else 3)
        img = tmp_path / f"rnd{i}.img"
        img.write_bytes(bytes(blob))
        t0 = time.monotonic()
        scan(tmp_path, img)
        assert time.monotonic() - t0 < 10


# ------------------------------------------------------------------ EROFS fixtures

def _erofs_tree_plain(out: dict) -> None:
    assert out["hello.txt"] == ("file", b"hello erofs\n")
    assert out["dir/nested.txt"] == ("file", b"nested file\n")
    assert out["big.txt"] == ("file", BIG_TEXT)
    assert out["link"] == ("symlink", "hello.txt")
    assert out["dir"] == ("dir", None)
    assert out["dir/sub"] == ("dir", None)


def test_erofs_plain_fixture(tmp_path):
    tree, out = scan(tmp_path, FIX / "plain.erofs")
    _erofs_tree_plain(out)
    assert root_info(tree)["block_size"] == 4096
    assert tree.stats.errors == []


@pytest.mark.parametrize("name", ["lz4.erofs", "lz4hc.erofs"])
def test_erofs_compressed_fixture(tmp_path, name):
    tree, out = scan(tmp_path, FIX / name)
    _erofs_tree_plain(out)
    assert tree.stats.errors == []


Z_FIXTURES = ["z-lz4hc-big-ztail", "z-frag-dedupe", "z-allfrag", "z-lzma", "z-deflate", "z-legacy"]


@pytest.mark.parametrize("name", Z_FIXTURES)
def test_erofs_z_layouts_decode_exactly(tmp_path, name):
    """z_erofs variants made by mkfs.erofs (README.md): big pclusters, ztailpacking, fragments in the
    packed inode, dedupe, interlaced uncompressed pclusters, MicroLZMA, DEFLATE, legacy full indexes."""
    import hashlib
    want = dict(reversed(line.split(None, 1)) for line in (FIX / "z-manifest.txt").read_text().splitlines())
    tree, out = scan(tmp_path, FIX / f"{name}.erofs")
    got = {rel: hashlib.sha256(v[1]).hexdigest() for rel, v in out.items() if v[0] == "file"}
    assert got == want
    assert tree.stats.errors == []


@pytest.mark.parametrize("name", Z_FIXTURES)
def test_erofs_z_damage_never_raises(tmp_path, name):
    import random
    data = bytearray((FIX / f"{name}.erofs").read_bytes())
    r = random.Random(name)
    for i in range(6):
        bad = bytearray(data)
        for _ in range(40):
            bad[r.randrange(4096, len(bad))] ^= 1 << r.randrange(8)
        img = tmp_path / f"bad{i}.erofs"
        img.write_bytes(bytes(bad[:r.randrange(len(bad) // 2, len(bad) + 1)]))
        t0 = time.monotonic()
        scan(tmp_path / f"w{i}", img)
        assert time.monotonic() - t0 < 20


@pytest.mark.parametrize("cut", [100, 1500, 4096 + 200, 8000, 12000])
def test_erofs_truncated_fixture_does_not_raise(tmp_path, cut):
    data = (FIX / "plain.erofs").read_bytes()
    img = tmp_path / f"cut{cut}.erofs"
    img.write_bytes(data[:cut])
    t0 = time.monotonic()
    scan(tmp_path, img)
    assert time.monotonic() - t0 < 10


def test_erofs_random_corruption_does_not_raise(tmp_path):
    data = bytearray((FIX / "plain.erofs").read_bytes())
    rnd = random.Random(3)
    for i in range(20):
        d = bytearray(data)
        for _ in range(40):
            d[rnd.randrange(1024, len(d))] = rnd.getrandbits(8)
        img = tmp_path / f"c{i}.erofs"
        img.write_bytes(bytes(d))
        t0 = time.monotonic()
        scan(tmp_path, img)
        assert time.monotonic() - t0 < 10


# ------------------------------------------------------------------ EROFS synthetic

def erofs_loop_image(*, huge_file: bool = False) -> bytes:
    """4 x 4 KiB blocks. Root dir (nid 0) has 'loop' -> nid 0 and 'big' -> nid 2."""
    bs = 4096
    img = bytearray(4 * bs)
    sb = bytearray(128)
    sb[0:4] = erofs_mod.EROFS_MAGIC
    sb[12] = 12
    struct.pack_into("<H", sb, 14, 0)  # root_nid
    struct.pack_into("<I", sb, 36, 4)  # blocks
    struct.pack_into("<I", sb, 40, 1)  # meta_blkaddr
    img[1024:1024 + 128] = sb
    slot = bs  # inode table starts at block 1

    def inode(nid, mode, size, iu):
        return struct.pack("<HHHHIIIIHHI", 0, 0, mode, 1, size, 0, iu, nid, 0, 0, 0)

    img[slot:slot + 32] = inode(0, stat.S_IFDIR | 0o755, bs, 2)
    img[slot + 64:slot + 96] = inode(2, stat.S_IFREG | 0o644, 0xFFFFFFF0 if huge_file else 5, 3)
    dirdata = bytearray(bs)
    dirdata[0:12] = struct.pack("<QHBB", 0, 24, 2, 0)
    dirdata[12:24] = struct.pack("<QHBB", 2, 29, 1, 0)
    dirdata[24:29] = b"loop\0"
    dirdata[29:33] = b"big\0"
    img[2 * bs:3 * bs] = dirdata
    img[3 * bs:3 * bs + 5] = b"hello"
    return bytes(img)


def test_erofs_directory_loop_terminates(tmp_path):
    img = tmp_path / "loop.erofs"
    img.write_bytes(erofs_loop_image())
    t0 = time.monotonic()
    tree, out = scan(tmp_path, img)
    assert time.monotonic() - t0 < 10
    assert "loop" not in out
    assert out["big"] == ("file", b"hello")
    assert tree.stats.errors == []


def test_erofs_absurd_file_size(tmp_path):
    img = tmp_path / "huge.erofs"
    img.write_bytes(erofs_loop_image(huge_file=True))
    t0 = time.monotonic()
    tree, out = scan(tmp_path, img)
    assert time.monotonic() - t0 < 10
    assert out["big"] == ("other", erofs_mod.CORRUPT)
    assert tree.stats.errors == []


def test_erofs_bad_superblock_not_matched(tmp_path):
    raw = bytearray(erofs_loop_image())
    raw[1024 + 12] = 40  # block size bits out of range
    img = tmp_path / "badsb.erofs"
    img.write_bytes(bytes(raw))
    tree, out = scan(tmp_path, img)
    assert out == {}
