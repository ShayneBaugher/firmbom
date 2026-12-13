"""UDF: a hand-built UDF-only image (short and long ADs, in-ICB data, symlink, subdirectory), a pycdlib-made
UDF/ISO bridge disc, and hostile input."""

import io
import random
import struct

import pytest

from firmbom.extract.engine import Extractor

BS = 2048
PSTART = 260


def tag(ident, loc, body_len=0):
    b = bytearray(16)
    struct.pack_into("<HHxxHHHI", b, 0, ident, 3, 1, 0, body_len, loc)
    b[4] = (sum(b[:4]) + sum(b[5:16])) & 0xFF
    return bytes(b)


def block(ident, loc, body=b""):
    raw = bytearray(tag(ident, loc) + body)
    raw = bytearray(raw.ljust(BS, b"\0"))
    raw[:16] = tag(ident, loc)
    raw[4] = (sum(raw[:4]) + sum(raw[5:16])) & 0xFF
    return bytes(raw)


def fe(ftype, info, ads=b"", kind=0, loc=0):
    body = bytearray(176 - 16)
    body[27 - 16] = ftype
    struct.pack_into("<H", body, 34 - 16, kind)
    struct.pack_into("<Q", body, 56 - 16, info)
    struct.pack_into("<II", body, 168 - 16, 0, len(ads))
    return block(261, loc, bytes(body) + ads)


def short_ad(n, lbn, typ=0):
    return struct.pack("<II", n | (typ << 30), lbn)


def long_ad(n, lbn, pref=0):
    return struct.pack("<IIH6x", n, lbn, pref)


def fid(name, icb_lbn, chars=0):
    nm = b"\x08" + name.encode("latin-1")
    raw = bytearray(38 + len(nm))
    struct.pack_into("<HH", raw, 0, 257, 3)
    struct.pack_into("<H", raw, 16, 1)
    raw[18], raw[19] = chars, len(nm)
    raw[20:36] = long_ad(BS, icb_lbn)
    raw[38:] = nm
    raw[:16] = tag(257, 0)
    raw[4] = (sum(raw[:4]) + sum(raw[5:16])) & 0xFF
    return bytes(raw.ljust((len(raw) + 3) & ~3, b"\0"))


def build_udf():
    img = bytearray((PSTART + 40) * BS)

    def put(abs_blk, data):
        img[abs_blk * BS:abs_blk * BS + len(data)] = data

    put(16, b"\0BEA01\x01")
    put(17, b"\0NSR02\x01")
    put(18, b"\0TEA01\x01")
    put(256, block(2, 256, struct.pack("<II", 4 * BS, 257) + bytes(8)))
    pd = bytearray(180)
    struct.pack_into("<H", pd, 22 - 16, 0)
    struct.pack_into("<II", pd, 188 - 16, PSTART, 40)
    put(257, block(5, 257, bytes(pd)))
    lv = bytearray(440 - 16 + 6)
    struct.pack_into("<I", lv, 212 - 16, BS)
    lv[248 - 16:264 - 16] = long_ad(BS, 0)
    struct.pack_into("<II", lv, 264 - 16, 6, 1)
    lv[440 - 16:446 - 16] = bytes([1, 6, 1, 0, 0, 0])
    put(258, block(6, 258, bytes(lv)))
    put(259, block(8, 259))
    P = lambda n: PSTART + n  # noqa: E731
    fsd = bytearray(400 - 16 + 16)
    fsd[400 - 16:416 - 16] = long_ad(BS, 1)
    put(P(0), block(256, 0, bytes(fsd)))
    inline = b"inline data file"
    big = bytes(range(256)) * 12  # 3072 bytes over two blocks via a short AD
    sub_file = b"inside the subdirectory " * 10
    root = fid("", 1, 10) + fid("small.txt", 3) + fid("big.bin", 4) + fid("sub", 7) + fid("link", 11) + \
        fid("gone.txt", 3, 4)
    put(P(1), fe(4, len(root), short_ad(len(root), 2)))
    put(P(2), root)
    put(P(3), fe(5, len(inline), inline, kind=3))
    put(P(4), fe(5, len(big), short_ad(len(big), 5)))
    put(P(5), big)
    subdir = fid("", 7, 10) + fid("deep.txt", 9)
    put(P(7), fe(4, len(subdir), short_ad(len(subdir), 8)))
    put(P(8), subdir)
    put(P(9), fe(5, len(sub_file), long_ad(len(sub_file), 10), kind=1))
    put(P(10), sub_file)
    comp = bytes([5, 10, 0, 0]) + b"\x08small.txt"
    comps = bytes([3, 0, 0, 0]) + bytes([5, 10, 0, 0]) + b"\x08small.txt"
    put(P(11), fe(12, len(comps), comps, kind=3))
    return bytes(img), {"small.txt": inline, "big.bin": big, "sub/deep.txt": sub_file}


def _scan(tmp_path, blob, name="u.iso"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / name
    p.write_bytes(blob)
    tree = Extractor(tmp_path / "w").scan(p)
    return tree, {n.path.split(name + "/", 1)[1]: n for n in tree.nodes if name + "/" in n.path}


def test_udf_only(tmp_path):
    img, expect = build_udf()
    tree, nodes = _scan(tmp_path, img)
    for path, data in expect.items():
        assert tree.blob_path(nodes[path]).read_bytes() == data, path
    assert nodes["link"].kind == "symlink" and nodes["link"].link_target == "../small.txt"
    assert "gone.txt" not in nodes


def test_udf_bridge_disc(tmp_path):
    pycdlib = pytest.importorskip("pycdlib")
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, udf="2.60")
    files = {"readme.txt": b"hello bridge\n", "docs.txt": b"x" * 5000}
    for n, d in files.items():
        iso.add_fp(io.BytesIO(d), len(d), "/" + n.split(".")[0].upper() + ".TXT;1", udf_path="/" + n)
    out = io.BytesIO()
    iso.write_fp(out)
    tree, nodes = _scan(tmp_path, out.getvalue(), "b.iso")
    assert tree.nodes[0].fmt == "udf"
    for n, d in files.items():  # lower-case names exist only in the UDF tree
        assert tree.blob_path(nodes[n]).read_bytes() == d

def test_udf_damage_never_raises(tmp_path):
    img, _ = build_udf()
    rng = random.Random(23)
    for i in range(30):
        x = bytearray(img)
        for _ in range(rng.randint(1, 10)):
            x[rng.randrange(256 * BS, (PSTART + 14) * BS)] = rng.randrange(256)
        p = tmp_path / f"c{i}.iso"
        p.write_bytes(bytes(x))
        tree = Extractor(tmp_path / f"w{i}").scan(p)
        assert not [e for e in tree.stats.errors if not str(e.get("error", "")).startswith(("NotThisFormat", "not "))]
