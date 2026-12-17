"""WIM: archives built in code (stored, XPRESS-Huffman chunks), a reparse symlink, LZMS reporting, hostile input."""

import hashlib
import random
import struct

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.wim import xpress_decompress

CHUNK = 32768


def xpress_compress(data: bytes) -> bytes:
    """All 512 symbols with 9-bit codes (a complete code); matches are found among offsets 1..8."""
    words: list[int] = []
    inserts: list[tuple[int, int]] = []  # (word index before which the byte goes, byte)
    acc, nacc, total = 0, 0, 0

    def put(v, n):
        nonlocal acc, nacc, total
        acc = (acc << n) | v
        nacc += n
        total += n
        while nacc >= 16:
            words.append((acc >> (nacc - 16)) & 0xFFFF)
            nacc -= 16
            acc &= (1 << nacc) - 1

    def loaded_words():
        return 2 + max(0, -(-(total - 16) // 16))

    pos = 0
    while pos < len(data):
        best = (0, 0)
        for d in range(1, 9):
            if pos >= d:
                ln = 0
                while pos + ln < len(data) and data[pos + ln] == data[pos + ln - d] and ln < 1000:
                    ln += 1
                if ln >= 3 and ln > best[0]:
                    best = (ln, d)
        ln, d = best
        if ln < 3:
            put(data[pos], 9)
            pos += 1
            continue
        obits = d.bit_length() - 1
        field = min(ln - 3, 15)
        put(256 + (obits << 4) + field, 9)
        if ln - 3 >= 15:
            w = loaded_words()
            if ln - 3 - 15 < 255:
                inserts.append((w, ln - 3 - 15))
            else:
                inserts.append((w, 255))
                inserts.append((w, ln - 3 & 0xFF))
                inserts.append((w, (ln - 3) >> 8))
        if obits:
            put(d - (1 << obits), obits)
        pos += ln
    if nacc:
        words.append((acc << (16 - nacc)) & 0xFFFF)
    words += [0, 0]
    out = bytearray(b"\x99" * 256)
    for i, wd in enumerate(words):
        for at, b in inserts:
            if at == i:
                out.append(b)
        out += struct.pack("<H", wd)
    return bytes(out)


def _dlen(name):
    return (102 + (len(name) * 2 + 2 if name else 0) + 7) & ~7


def _dentry(name, attrs, sub, h, tag=0):
    n = name.encode("utf-16-le")
    body = bytearray(_dlen(name))
    struct.pack_into("<QIiQ", body, 0, len(body), attrs, -1, sub)
    body[64:84] = h
    struct.pack_into("<I", body, 88, tag)
    struct.pack_into("<H", body, 100, len(n))
    body[102:102 + len(n)] = n
    return bytes(body)


def build_wim(files, compress=False, lzms=False, symlink=None):
    tree = {}
    for path, data in files.items():
        node = tree
        parts = path.split("/")
        for p in parts[:-1]:
            node = node.setdefault(p, {})
        node[parts[-1]] = data
    res_data = b""
    table = b""
    hdr_len = 208

    def store(data, meta=False):
        nonlocal res_data, table
        off = hdr_len + len(res_data)
        if compress:
            chunks = [data[i:i + CHUNK] for i in range(0, len(data), CHUNK)] or [b""]
            comp = []
            for c in chunks:
                x = xpress_compress(c)
                comp.append(x if len(x) < len(c) else c)
            offs, acc = [], 0
            for c in comp[:-1]:
                acc += len(c)
                offs.append(acc)
            blob = b"".join(struct.pack("<I", o) for o in offs) + b"".join(comp)
            flags = 4 | (2 if meta else 0)
        else:
            blob, flags = data, (2 if meta else 0)
        res_data += blob
        ent = struct.pack("<QQQ", len(blob) | (flags << 56), off, len(data)) + struct.pack("<HI", 1, 1)
        h = hashlib.sha1(data).digest()
        table += ent + h
        return h

    hashes = {}

    def walk(node, path=""):
        for n, v in node.items():
            if isinstance(v, dict):
                walk(v, path + n + "/")
            else:
                hashes[path + n] = store(v) if v else bytes(20)

    walk(tree)
    # directory metadata
    dirs = [("", tree)]
    cur = 8 + _dlen("") + 8
    offs = {}
    i = 0
    while i < len(dirs):
        p, node = dirs[i]
        offs[p] = cur
        cur += sum(_dlen(n) for n in node) + 8
        for n, v in node.items():
            if isinstance(v, dict):
                dirs.append((p + n + "/", v))
        i += 1
    meta = struct.pack("<II", 8, 0) + _dentry("", 0x10, offs[""], bytes(20)) + bytes(8)
    for p, node in dirs:
        for n, v in node.items():
            if isinstance(v, dict):
                meta += _dentry(n, 0x10, offs[p + n + "/"], bytes(20))
            else:
                meta += _dentry(n, 0x20, 0, hashes[p + n])
        meta += bytes(8)
    store(meta, meta=True)
    lookup_off = hdr_len + len(res_data)
    res_data += table
    xml = ("﻿<WIM><IMAGE INDEX=\"1\"><NAME>Test image</NAME></IMAGE></WIM>").encode("utf-16-le")
    xml_off = hdr_len + len(res_data)
    res_data += xml
    h = bytearray(208)
    h[:8] = b"MSWIM\0\0\0"
    flags = (0x2 | 0x20000) if compress else 0
    if lzms:
        flags = 0x2 | 0x80000
    struct.pack_into("<IIII", h, 8, 208, 0x10D00, flags, CHUNK)
    struct.pack_into("<HHI", h, 40, 1, 1, 1)
    struct.pack_into("<QQQ", h, 48, len(table), lookup_off, len(table))
    struct.pack_into("<QQQ", h, 72, len(xml), xml_off, len(xml))
    return bytes(h) + res_data


def test_xpress_roundtrip_with_extended_lengths():
    for data in (b"abcd" * 3000, b"\0" * 20000, bytes(random.Random(2).randrange(256) for _ in range(500)) + b"x" * 400,
                 b"abc" * 5):
        assert xpress_decompress(xpress_compress(data), len(data)) == data


FILES = {"Windows/System32/config.txt": b"setting=1\n" * 100, "Windows/readme.md": b"hello wim", "top.bin": bytes(range(256)) * 200,
         "empty.txt": b""}


def _scan(tmp_path, blob, name="a.wim"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / name
    p.write_bytes(blob)
    tree = Extractor(tmp_path / "w").scan(p)
    return tree, {n.path.split(name + "/", 1)[1]: n for n in tree.nodes if name + "/" in n.path}


def test_stored_and_xpress_wim(tmp_path):
    for sub, comp in (("s", False), ("x", True)):
        tree, nodes = _scan(tmp_path / sub, build_wim(FILES, compress=comp))
        for path, data in FILES.items():
            n = nodes[path]
            assert (tree.blob_path(n).read_bytes() == data) if data else n.kind == "file", (sub, path)


def test_xpress_multi_chunk(tmp_path):
    big = (b"line of text %d\n" * 1) * 1 + bytes(random.Random(5).randrange(40, 60) for _ in range(70000))
    tree, nodes = _scan(tmp_path, build_wim({"big.dat": big}, compress=True))
    assert tree.blob_path(nodes["big.dat"]).read_bytes() == big


def test_lzms_flagged_wim_with_stored_resources_is_read(tmp_path):
    """LZMS images are decoded now (tests/test_fs4_wim_lzms.py); chunks stored raw inside an LZMS-flagged WIM stay readable."""
    tree, nodes = _scan(tmp_path, build_wim(FILES, lzms=True))
    assert tree.blob_path(nodes["top.bin"]).read_bytes() == FILES["top.bin"]


def test_wim_damage_never_raises(tmp_path):
    base = build_wim(FILES, compress=True)
    rng = random.Random(13)
    for i in range(30):
        x = bytearray(base)
        for _ in range(rng.randint(1, 10)):
            x[rng.randrange(len(x))] = rng.randrange(256)
        p = tmp_path / f"c{i}.wim"
        p.write_bytes(bytes(x))
        tree = Extractor(tmp_path / f"w{i}").scan(p)
        assert not [e for e in tree.stats.errors if not str(e.get("error", "")).startswith(("NotThisFormat", "not "))]
