"""HFS+ reader against volumes built in code: catalog B-tree over several nodes, extents overflow, symlinks,
hard links, decmpfs-compressed files, a DMG wrapper and hostile input."""

import struct
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor
from test_dmg import make_dmg

BS = 4096
NS = 4096


def _fork(size, extents, total=None):
    ext = b"".join(struct.pack(">II", s, c) for s, c in extents[:8]).ljust(64, b"\0")
    return struct.pack(">QII", size, 0, total if total is not None else sum(c for _s, c in extents)) + ext


def _node(kind, recs, flink=0, blink=0):
    buf = bytearray(NS)
    struct.pack_into(">IIbBH", buf, 0, flink, blink, kind, 1, len(recs))
    pos, offs = 14, []
    for r in recs:
        offs.append(pos)
        buf[pos:pos + len(r)] = r
        pos += len(r)
    offs.append(pos)
    for i, o in enumerate(offs):
        struct.pack_into(">H", buf, NS - 2 * (i + 1), o)
    return bytes(buf)


def _btree(leaf_groups):
    k = len(leaf_groups)
    hdr = struct.pack(">HIIIIHHI", 1, 1, sum(len(g) for g in leaf_groups), 1, k, NS, 516, k + 1)
    out = _node(1, [hdr.ljust(106, b"\0"), bytes(128), bytes(256)])
    for i, g in enumerate(leaf_groups):
        out += _node(-1, g, flink=i + 2 if i + 1 < k else 0, blink=i if i else 0)
    return out


def _ckey(parent, name):
    n = name.encode("utf-16-be")
    key = struct.pack(">HIH", 6 + len(n), parent, len(n) // 2) + n
    return key + (b"\0" if len(key) & 1 else b"")


def _folder(cnid, mode=0o755):
    r = bytearray(88)
    struct.pack_into(">HHII", r, 0, 1, 0, 0, cnid)
    struct.pack_into(">H", r, 42, 0o040000 | mode)
    return bytes(r)


def _file(cnid, size, extents, mode=0o100644, ftype=b"", creator=b"", special=0, flags=0, total=None):
    r = bytearray(248)
    struct.pack_into(">HHII", r, 0, 2, 0, 0, cnid)
    r[41] = flags
    struct.pack_into(">HI", r, 42, mode, special)
    r[48:52], r[52:56] = ftype, creator
    r[88:168] = _fork(size, extents, total)
    return bytes(r)


def build_hfsplus(frag_ext=False, hx=False):
    """Returns (image bytes, expected {path: bytes}). Block layout: 0 boot, 1 alloc, 2 extents tree,
    3.. catalog tree, then attrs tree, then data."""
    big = bytes(range(256)) * (160 if frag_ext else 40)  # 3 blocks, or 10 separate extents when frag_ext
    files = {"readme.txt": b"hello hfs+\n", "bin/tool": b"\x7fELF" + bytes(500), "bin/data/blob": big,
             "zeros.bin": b"", "fixed/lib/libx.so.1": b"LIB" * 2000}
    for i in range(24):
        files[f"many/file{i:02d}"] = (b"%d" % i) * (i + 3)
    comp_text = b"compressed content " * 300
    data_blocks: list[bytes] = []
    next_blk = [20]
    alloc: dict[str, list] = {}

    def put(data, gaps=False):
        n = max(1, (len(data) + BS - 1) // BS) if data else 0
        if frag_ext and gaps:
            n = 10
            exts = []
            for i in range(n):
                chunk = data[i * BS:(i + 1) * BS]
                data_blocks.append((next_blk[0] + 2 * i, chunk))  # leave a hole between extents
                exts.append((next_blk[0] + 2 * i, 1))
            next_blk[0] += 2 * n
            return exts
        exts = [(next_blk[0], n)] if n else []
        for j in range(n):
            data_blocks.append((next_blk[0] + j, data[j * BS:(j + 1) * BS]))
        next_blk[0] += n
        return exts

    cnid = [16]

    def new():
        cnid[0] += 1
        return cnid[0] - 1

    dirs = {"": 2}
    recs = [(1, "", _folder(2))]  # thread-less: the root folder's own record is keyed by its parent (1)
    root_name = "vol"
    recs = [(1, root_name, _folder(2))]
    overflow = []
    expect = {}
    for path, data in files.items():
        parts = path.split("/")
        for i in range(1, len(parts)):
            d = "/".join(parts[:i])
            if d not in dirs:
                dirs[d] = new()
                recs.append((dirs["/".join(parts[:i - 1])], parts[i - 1], _folder(dirs[d])))
        fid = new()
        exts = put(data, gaps=(path == "bin/data/blob"))
        if frag_ext and path == "bin/data/blob":
            overflow.append((fid, exts[8:]))
        recs.append((dirs["/".join(parts[:-1])], parts[-1], _file(fid, len(data), exts[:8], total=sum(c for _s, c in exts))))
        expect[path] = data
    # symlink
    sid = new()
    t = b"readme.txt"
    recs.append((2, "link", _file(sid, len(t), put(t), mode=0o120777, ftype=b"slnk", creator=b"rhap")))
    expect["link"] = ("sym", "readme.txt")
    # hard links through the private data directory
    pid = new()
    recs.append((2, "\x00\x00\x00\x00HFS+ Private Data", _folder(pid, 0o700)))
    iid = new()
    shared = b"shared inode content"
    recs.append((pid, "iNode77", _file(iid, len(shared), put(shared))))
    for nm in ("hl_a", "hl_b"):
        recs.append((2, nm, _file(new(), 0, [], ftype=b"hlnk", creator=b"hfs+", special=77)))
        expect[nm] = shared
    # decmpfs file
    cid = new()
    recs.append((2, "comp.txt", _file(cid, 0, [], flags=0x20)))
    expect["comp.txt"] = comp_text
    attr_body = b"fpmc" + struct.pack("<IQ", 3, len(comp_text)) + zlib.compress(comp_text)
    akey = struct.pack(">HHIIH", 0, 0, cid, 0, len("com.apple.decmpfs")) + "com.apple.decmpfs".encode("utf-16-be")
    akey = struct.pack(">H", len(akey) - 2) + akey[2:]
    arec = akey + (b"\0" if len(akey) & 1 else b"") + struct.pack(">I8xI", 0x10, len(attr_body)) + attr_body
    attrs = _btree([[arec]])

    # catalog leaves, key-sorted per record, up to ~12 per node
    cat_recs = [_ckey(p, n) + r for p, n, r in recs]
    groups, cur, used = [], [], 0
    for r in cat_recs:
        if used + len(r) + 2 > NS - 40:
            groups.append(cur)
            cur, used = [], 0
        cur.append(r)
        used += len(r) + 2
    groups.append(cur)
    catalog = _btree(groups)
    ext_recs = []
    for fid, exts in overflow:
        key = struct.pack(">HBBII", 10, 0, 0, fid, 8)
        ext_recs.append(key + b"".join(struct.pack(">II", s, c) for s, c in exts).ljust(64, b"\0"))
    extents_tree = _btree([ext_recs])
    cat_blocks = len(catalog) // BS
    assert 4 + cat_blocks < 14 and 14 + 1 <= 20
    total_blocks = next_blk[0] + 2
    img = bytearray(total_blocks * BS)
    img[2 * BS:2 * BS + len(extents_tree)] = extents_tree
    img[4 * BS:4 * BS + len(catalog)] = catalog
    img[14 * BS:14 * BS + len(attrs)] = attrs
    for b, d in data_blocks:
        img[b * BS:b * BS + len(d)] = d
    vh = bytearray(512)
    vh[:2] = b"HX" if hx else b"H+"
    struct.pack_into(">HI", vh, 2, 5 if hx else 4, 0)
    struct.pack_into(">II", vh, 32, len(files), len(dirs))
    struct.pack_into(">II", vh, 40, BS, total_blocks)
    vh[112:192] = _fork(BS, [(1, 1)])
    vh[192:272] = _fork(len(extents_tree), [(2, len(extents_tree) // BS)])
    vh[272:352] = _fork(len(catalog), [(4, cat_blocks)])
    vh[352:432] = _fork(len(attrs), [(14, len(attrs) // BS)])
    img[1024:1536] = vh
    return bytes(img), expect


def _scan(tmp_path, data, name="v.img"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / name
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    return tree, {n.path.split(name + "/", 1)[1]: n for n in tree.nodes if name + "/" in n.path}


def _check(tree, nodes, expect, prefix=""):
    for path, want in expect.items():
        n = nodes[prefix + path]
        if isinstance(want, tuple):
            assert n.kind == "symlink"
        else:
            assert tree.blob_path(n).read_bytes() == want if want else n.kind == "file", path


def test_hfsplus_tree(tmp_path):
    img, expect = build_hfsplus()
    tree, nodes = _scan(tmp_path, img)
    _check(tree, nodes, expect)
    assert not any("Private" in p for p in nodes)


def test_hfsx_with_extents_overflow(tmp_path):
    img, expect = build_hfsplus(frag_ext=True, hx=True)
    tree, nodes = _scan(tmp_path, img)
    big = expect["bin/data/blob"]
    got = tree.blob_path(nodes["bin/data/blob"]).read_bytes()
    assert got == big
    _check(tree, nodes, {k: v for k, v in expect.items() if k != "bin/data/blob"})


def test_hfsplus_inside_dmg(tmp_path):
    img, expect = build_hfsplus()
    nsec = len(img) // 512
    tree, nodes = _scan(tmp_path, make_dmg([(0x80000005, nsec, zlib.compress(img))]), "d.dmg")
    assert any(k.startswith("disk.raw/") for k in nodes), "a dmg whose data starts with a zlib stream must be read as UDIF"
    f = {k: v for k, v in nodes.items() if k.endswith("readme.txt")}
    assert f, sorted(nodes)[:20]
    assert tree.blob_path(list(f.values())[0]).read_bytes() == b"hello hfs+\n"


def test_hfsplus_damage_never_raises(tmp_path):
    import random
    img, _ = build_hfsplus()
    rng = random.Random(11)
    for i in range(25):
        x = bytearray(img)
        for _ in range(rng.randint(1, 12)):
            x[rng.randrange(1024, 14 * BS)] = rng.randrange(256)
        p = tmp_path / f"c{i}.img"
        p.write_bytes(bytes(x))
        tree = Extractor(tmp_path / f"w{i}").scan(p)
        assert not [e for e in tree.stats.errors if not str(e.get("error", "")).startswith(("NotThisFormat", "not "))]
