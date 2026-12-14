"""exFAT reader against a volume built in code (FAT chains, NoFatChain, valid data length, deleted entries)."""

import random
import struct

from firmbom.extract.engine import Extractor

BPS, SPC = 512, 8
CS = BPS * SPC
FAT_SEC, HEAP_SEC = 24, 64


def _entry_set(name, attrs, first, size, valid=None, nofat=False):
    n = name.encode("utf-16-le")
    names = [n[i:i + 30].ljust(30, b"\0") for i in range(0, len(n), 30)]
    f = struct.pack("<BBHH", 0x85, 1 + len(names), 0, attrs).ljust(32, b"\0")
    s = bytearray(32)
    s[0] = 0xC0
    s[1] = 1 | (2 if nofat else 0)
    s[3] = len(name)
    struct.pack_into("<Q", s, 8, size if valid is None else valid)
    struct.pack_into("<I", s, 20, first)
    struct.pack_into("<Q", s, 24, size)
    return f + bytes(s) + b"".join(b"\xC1\x00" + x for x in names)


def build_exfat():
    nclusters = 64
    img = bytearray((HEAP_SEC * BPS) + nclusters * CS)
    fat = [0] * (nclusters + 2)
    nxt = [3]  # cluster 2 = root dir

    def put(data, chain=True):
        n = max(1, (len(data) + CS - 1) // CS)
        cl = list(range(nxt[0], nxt[0] + n))
        nxt[0] += n
        for i, c in enumerate(cl):
            d = data[i * CS:(i + 1) * CS]
            at = HEAP_SEC * BPS + (c - 2) * CS
            img[at:at + len(d)] = d
            fat[c] = cl[i + 1] if i + 1 < n and chain else 0xFFFFFFFF
        return cl[0]

    inner = b"inner file contents"
    c_inner = put(inner)
    c_sub = put(_entry_set("inner.txt", 0x20, c_inner, len(inner)))
    big = bytes(range(256)) * 60  # 4 clusters, FAT chain
    c_big = put(big)
    contig = b"contiguous " * 600  # NoFatChain
    c_con = put(contig, chain=False)
    partial = b"valid part"  # data length 5000, valid data length 10
    c_val = put(partial)
    longname = "a very long file name that needs two name entries.txt"
    root = b"".join([
        _entry_set("big.bin", 0x20, c_big, len(big)),
        _entry_set("contig.dat", 0x20, c_con, len(contig), nofat=True),
        _entry_set("sub", 0x10, c_sub, CS),
        _entry_set("partial.bin", 0x20, c_val, 5000, valid=len(partial)),
        _entry_set("empty", 0x20, 0, 0),
        bytes([0x05]) + bytes(31),  # a deleted entry
        _entry_set(longname, 0x20, put(b"long"), 4),
    ])
    img[HEAP_SEC * BPS:HEAP_SEC * BPS + len(root)] = root
    fat[2] = 0xFFFFFFFF
    for c, v in enumerate(fat):
        struct.pack_into("<I", img, FAT_SEC * BPS + 4 * c, v)
    b = bytearray(512)
    b[0:3] = b"\xeb\x76\x90"
    b[3:11] = b"EXFAT   "
    struct.pack_into("<Q", b, 72, len(img) // BPS)
    struct.pack_into("<IIIII", b, 80, FAT_SEC, 8, HEAP_SEC, nclusters, 2)
    b[108], b[109], b[110] = 9, 3, 1
    b[510:512] = b"\x55\xaa"
    img[:512] = b
    expect = {"big.bin": big, "contig.dat": contig, "sub/inner.txt": inner,
              "partial.bin": partial + bytes(5000 - len(partial)), "empty": b"", longname: b"long"}
    return bytes(img), expect


def _scan(tmp_path, data, name="v.exfat"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / name
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    return tree, {n.path.split(name + "/", 1)[1]: n for n in tree.nodes if name + "/" in n.path}


def test_exfat_tree(tmp_path):
    img, expect = build_exfat()
    tree, nodes = _scan(tmp_path, img)
    for path, want in expect.items():
        n = nodes[path]
        assert (tree.blob_path(n).read_bytes() == want) if want else n.kind == "file", path


def test_exfat_damage_never_raises(tmp_path):
    img, _ = build_exfat()
    rng = random.Random(8)
    for i in range(25):
        x = bytearray(img)
        for _ in range(rng.randint(1, 10)):
            x[rng.randrange(0, HEAP_SEC * BPS + 12 * CS)] = rng.randrange(256)
        p = tmp_path / f"c{i}.exfat"
        p.write_bytes(bytes(x))
        tree = Extractor(tmp_path / f"w{i}").scan(p)
        assert not [e for e in tree.stats.errors if not str(e.get("error", "")).startswith(("NotThisFormat", "not "))]
