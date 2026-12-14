"""NTFS reader against volumes built in code (fixups, resident and non-resident data, sparse runs, initialised size,
LZNT1 compression units, reparse points, system files, hostile input)."""

import random
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.ntfs import lznt1_decompress

CS = 4096
RS = 1024


def lznt1_compress(data: bytes) -> bytes:
    out = b""
    for c0 in range(0, len(data), 4096):
        chunk = data[c0:c0 + 4096]
        body, pos = bytearray(), 0
        while pos < len(chunk):
            flag, toks = 0, bytearray()
            for bit in range(8):
                if pos >= len(chunk):
                    break
                lg, v = 0, pos - 1
                while v >= 0x10:
                    v >>= 1
                    lg += 1
                maxlen = (0xFFF >> lg) + 3
                back, ln = 8, 0
                if pos >= back:
                    while pos + ln < len(chunk) and ln < maxlen and chunk[pos + ln] == chunk[pos + ln - back]:
                        ln += 1
                if ln >= 3:
                    toks += struct.pack("<H", ((back - 1) << (12 - lg)) | (ln - 3))
                    flag |= 1 << bit
                    pos += ln
                else:
                    toks.append(chunk[pos])
                    pos += 1
            body += bytes([flag]) + toks
        out += struct.pack("<H", 0xB000 | (len(body) - 1)) + body
    return out


def runlist(runs):
    out, prev = b"", 0
    for lcn, n in runs:
        ln = n.to_bytes((n.bit_length() + 7) // 8 or 1, "little")
        if lcn is None:
            out += bytes([len(ln)]) + ln
        else:
            d = lcn - prev
            prev = lcn
            ob = d.to_bytes(((d if d >= 0 else ~d).bit_length() // 8) + 1, "little", signed=True)
            out += bytes([len(ln) | len(ob) << 4]) + ln + ob
    return out + b"\0"


def _pad8(b):
    return b + bytes(-len(b) % 8)


def res_attr(typ, value, aid=0):
    ln = 24 + len(_pad8(value))
    return struct.pack("<IIBBHHH IHxx", typ, ln, 0, 0, 24, 0, aid, len(value), 24) + _pad8(value)


def nonres_attr(typ, runs, size, init=None, flags=0, cunit=0, alloc=None):
    rl = _pad8(runlist(runs))
    ln = 64 + len(rl)
    nclu = sum(n for _l, n in runs)
    return struct.pack("<IIBBHHH QQHH4xQQQ", typ, ln, 1, 0, 64, flags, 0, 0, max(nclu - 1, 0), 64, cunit,
                       alloc if alloc is not None else nclu * CS, size, size if init is None else init) + rl


def fname(parent, name, ns=1, flags=0):
    n = name.encode("utf-16-le")
    return struct.pack("<Q32xQQIIBB", parent | (1 << 48), 0, 0, flags, 0, len(name), ns) + n


def record(num, attrs, flags=1, base=0):
    body = b"".join(attrs) + struct.pack("<I", 0xFFFFFFFF)
    rec = bytearray(RS)
    struct.pack_into("<4sHHQHHHHIIQHHI", rec, 0, b"FILE", 0x30, 3, 0, 1, 1, 0x38, flags, 0x38 + len(body), RS, base, 0, 0, num)
    rec[0x38:0x38 + len(body)] = body
    usn = b"\x07\x00"
    rec[0x30:0x32] = usn
    for i in (1, 2):
        rec[0x30 + 2 * i:0x32 + 2 * i] = rec[i * 512 - 2:i * 512]
        rec[i * 512 - 2:i * 512] = usn
    return bytes(rec)


def build_ntfs(*, hostile_mft=False):
    NREC = 40
    mft_lcn, nmft = 4, NREC * RS // CS
    data_lcn = [20]
    clusters = {}

    def alloc(nbytes):
        n = max(1, (nbytes + CS - 1) // CS)
        s = data_lcn[0]
        data_lcn[0] += n
        return s, n

    def put(data):
        s, n = alloc(len(data))
        for i in range(n):
            clusters[s + i] = data[i * CS:(i + 1) * CS]
        return s, n

    recs = {}
    std = res_attr(0x10, bytes(72))
    recs[0] = record(0, [std, res_attr(0x30, fname(5, "$MFT")), nonres_attr(0x80, [(mft_lcn, nmft)], NREC * RS)])
    recs[5] = record(5, [std, res_attr(0x30, fname(5, ".", flags=0x10000000))], flags=3)
    recs[11] = record(11, [std, res_attr(0x30, fname(5, "$Extend"))], flags=3)
    expect = {}
    recs[24] = record(24, [std, res_attr(0x30, fname(5, "docs")) ], flags=3)
    recs[25] = record(25, [std, res_attr(0x30, fname(24, "Hello.txt")), res_attr(0x80, b"resident hello")])
    expect["docs/Hello.txt"] = b"resident hello"
    # DOS + Win32 name pair: the long name must win
    recs[26] = record(26, [std, res_attr(0x30, fname(24, "LONGNA~1.TXT", ns=2)), res_attr(0x30, fname(24, "long name file.txt")),
                           res_attr(0x80, b"long")])
    expect["docs/long name file.txt"] = b"long"
    # non-resident: two runs with a hole, initialised size short of the real size
    payload = bytes(range(256)) * 16  # one cluster
    a, _ = put(payload)
    b, _ = put(payload[::-1])
    size = 3 * CS + 100
    recs[27] = record(27, [std, res_attr(0x30, fname(5, "frag.bin")),
                           nonres_attr(0x80, [(a, 1), (None, 1), (b, 1), (None, 1)], size, init=2 * CS + 10)])
    want = bytearray(payload + bytes(CS) + payload[::-1] + bytes(CS))[:size]
    want[2 * CS + 10:] = bytes(len(want) - 2 * CS - 10)
    expect["frag.bin"] = bytes(want)
    # LZNT1 compressed: unit 0 compressed into one cluster, unit 1 entirely sparse, unit 2 stored raw (16 clusters)
    unit = 16 * CS
    u0 = b"ABCDEFGH" * (unit // 8)
    comp = lznt1_compress(u0)
    assert len(comp) <= CS
    c0, _ = put(comp)
    raw_unit = bytes(random.Random(1).randrange(256) for _ in range(unit))
    s2, n2 = alloc(unit)
    for i in range(16):
        clusters[s2 + i] = raw_unit[i * CS:(i + 1) * CS]
    runs = [(c0, 1), (None, 15), (None, 16), (s2, 16)]
    recs[28] = record(28, [std, res_attr(0x30, fname(5, "packed.dat")),
                           nonres_attr(0x80, runs, 3 * unit, flags=1, cunit=4)])
    expect["packed.dat"] = u0 + bytes(unit) + raw_unit
    # symlink reparse point
    tgt = "..\\docs\\Hello.txt".encode("utf-16-le")
    rp = struct.pack("<IHHHHHHI", 0xA000000C, 12 + len(tgt) * 2 + 0, 0, 0, len(tgt), len(tgt), len(tgt), 0) + tgt + tgt
    recs[29] = record(29, [std, res_attr(0x30, fname(5, "lnk")), res_attr(0xC0, rp)])
    expect["lnk"] = ("sym",)
    # a deleted record and a hidden system child
    recs[30] = record(30, [std, res_attr(0x30, fname(5, "deleted.txt")), res_attr(0x80, b"gone")], flags=0)
    recs[31] = record(31, [std, res_attr(0x30, fname(11, "$ObjId")), res_attr(0x80, b"sys")])
    # an alternate data stream beside the main one
    ads = res_attr(0x80, b"zone")
    ads = ads[:9] + bytes([4]) + struct.pack("<H", 24) + ads[12:]  # name length 4 (UTF-16), name at 24
    recs[32] = record(32, [std, res_attr(0x30, fname(5, "withads.txt")), res_attr(0x80, b"main"),
                           struct.pack("<IIBBHHH IHxx", 0x80, 24 + 8 + 8, 0, 4, 24, 0, 1, 4, 32) + "Zone".encode("utf-16-le") + b"zone" + bytes(4)])
    expect["withads.txt"] = b"main"
    mft = b"".join(recs.get(i, bytes(RS)) for i in range(NREC))
    total_clusters = data_lcn[0] + 4
    img = bytearray(total_clusters * CS)
    boot = bytearray(512)
    boot[0:3] = b"\xeb\x52\x90"
    boot[3:11] = b"NTFS    "
    struct.pack_into("<HBH", boot, 11, 512, 8, 0)
    struct.pack_into("<Q", boot, 40, total_clusters * 8 - 1)
    struct.pack_into("<QQ", boot, 48, mft_lcn, 2)
    struct.pack_into("<b", boot, 64, -10)  # 2**10 = 1024-byte records
    struct.pack_into("<b", boot, 68, 1)
    boot[510:512] = b"\x55\xaa"
    img[:512] = boot
    img[mft_lcn * CS:mft_lcn * CS + len(mft)] = mft
    for lcn, d in clusters.items():
        img[lcn * CS:lcn * CS + len(d)] = d
    return bytes(img), expect


def _scan(tmp_path, data, name="v.ntfs"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / name
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    return tree, {n.path.split(name + "/", 1)[1]: n for n in tree.nodes if name + "/" in n.path}


def test_lznt1_roundtrip():
    d = b"ABCDEFGH" * 900 + b"tail bytes!"
    assert lznt1_decompress(lznt1_compress(d), len(d)) == d


def test_ntfs_tree(tmp_path):
    img, expect = build_ntfs()
    tree, nodes = _scan(tmp_path, img)
    for path, want in expect.items():
        n = nodes[path]
        if isinstance(want, tuple):
            assert n.kind == "symlink"
        else:
            assert tree.blob_path(n).read_bytes() == want, path
    assert not any(k.startswith("$") or "deleted" in k or "ObjId" in k or "LONGNA" in k for k in nodes)


def test_ntfs_damage_never_raises(tmp_path):
    img, _ = build_ntfs()
    rng = random.Random(21)
    for i in range(25):
        x = bytearray(img)
        for _ in range(rng.randint(1, 10)):
            x[rng.randrange(0, 4 * CS + 40 * RS)] = rng.randrange(256)
        p = tmp_path / f"c{i}.ntfs"
        p.write_bytes(bytes(x))
        tree = Extractor(tmp_path / f"w{i}").scan(p)
        assert not [e for e in tree.stats.errors if not str(e.get("error", "")).startswith(("NotThisFormat", "not "))]
