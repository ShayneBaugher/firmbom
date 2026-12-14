"""Compact dex (cdex001): its strings sit in a data section shared by the dex files of a vdex."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze import dex
from firmbom.extract.engine import Extractor

HDR = 0x88


def _mutf8(s: str) -> bytes:
    raw = s.encode()
    n = len(raw)
    return (bytes([n]) if n < 0x80 else bytes([0x80 | (n & 0x7F), n >> 7])) + raw + b"\0"


def _tables(classes: list[str], pool: list[str], data: bytearray, data_start: int, ids_at: int):
    """The id tables of one compact dex whose strings are appended to ``data`` (shared)."""
    strs = sorted(set(pool) | set(classes) | {"Ljava/lang/Object;"})
    offs = []
    for s in strs:
        offs.append(len(data))
        data += _mutf8(s)
    types = sorted(set(classes) | {"Ljava/lang/Object;"})
    o_str, o_typ = HDR, HDR + 4 * len(strs)
    o_cls = o_typ + 4 * len(types)
    body = struct.pack(f"<{len(strs)}I", *offs) + struct.pack(f"<{len(types)}I", *[strs.index(t) for t in types])
    for c in classes:
        body += struct.pack("<8I", types.index(c), 1, 0, 0, 0, 0, 0, 0)
    return strs, types, o_str, o_typ, o_cls, body


def make_cdex(classes, pool, data: bytearray, data_gap: int, data_size_ref: list) -> bytes:
    """One compact dex; ``data_gap`` is the distance from this file's start to the shared data section."""
    strs, types, o_str, o_typ, o_cls, body = _tables(classes, pool, data, 0, 0)
    size = HDR + len(body)
    h = bytearray(HDR)
    h[0:8] = b"cdex001\0"
    struct.pack_into("<III", h, 32, size, HDR, 0x12345678)
    struct.pack_into("<4I", h, 56, len(strs), o_str, len(types), o_typ)
    struct.pack_into("<2I", h, 96, len(classes), o_cls)
    struct.pack_into("<I", h, 108, data_gap)
    data_size_ref.append(h)
    return bytes(h) + body


def make_vdex(files: list[tuple[list[str], list[str]]]) -> tuple[bytes, list[bytes]]:
    data = bytearray()
    cdexes, headers = [], []
    for classes, pool in files:
        cdexes.append(make_cdex(classes, pool, data, 0, headers))
    # layout: vdex header | cdex0 | cdex1 ... | shared data; data_off is relative to each file's own start
    head = b"vdex021\0" + bytes(40)
    pos = len(head)
    out = bytearray(head)
    patched = []
    starts = []
    for c in cdexes:
        starts.append(pos)
        pos += len(c)
    data_start = pos
    for c, st, h in zip(cdexes, starts, headers):
        c = bytearray(c)
        struct.pack_into("<I", c, 108, data_start - st)
        struct.pack_into("<I", c, 104, len(data))
        out += c
        patched.append(bytes(c))
    out += data
    return bytes(out), patched


FILES = [(["Lcom/squareup/okhttp3/OkHttpClient;", "Lokhttp3/Call;"], ["okhttp/4.12.0", "hello"]),
         (["Lcom/bumptech/glide/Glide;"], ["a constant"])]


def test_plain_reader_reads_a_standalone_cdex():
    blob, _ = make_vdex(FILES[:1])
    first = blob[48:]  # the one cdex, its data section follows it in the same buffer
    assert dex.defined_classes(first) == FILES[0][0]
    assert "okhttp/4.12.0" in dex.strings(first)


def test_a_cdex_cut_from_its_vdex_has_no_data():
    blob, cdexes = make_vdex(FILES)
    assert dex.defined_classes(cdexes[0]) == [] and dex.strings(cdexes[0]) == []


def test_compact_to_plain_roundtrip():
    blob, cdexes = make_vdex(FILES)
    off = 48
    data_off = struct.unpack_from("<I", cdexes[0], 108)[0]
    assert data_off > len(cdexes[0])  # the data section lies past the file, as in a real vdex
    data_size = struct.unpack_from("<I", blob, off + 104)[0]
    data = blob[off + data_off: off + data_off + data_size]
    plain = dex.compact_to_plain(cdexes[0], data)
    assert plain is not None and plain[:8] == b"dex\n035\0"
    assert dex.defined_classes(plain) == FILES[0][0]
    assert {"okhttp/4.12.0", "hello"} <= set(dex.strings(plain))


def test_vdex_with_shared_data_gives_a_plain_dex_per_cdex(tmp_path: Path):
    blob, _ = make_vdex(FILES)
    img = tmp_path / "app.vdex"
    img.write_bytes(blob)
    tree = Extractor(tmp_path / "w").scan(img)
    got = []
    for n in tree.nodes:
        if n.kind == "file" and n.path.endswith(".dex"):
            got.append(dex.defined_classes(Path(tree.blob_path(n)).read_bytes()))
    assert sorted(got) == sorted([FILES[0][0], FILES[1][0]]), [(n.path, n.fmt) for n in tree.nodes]


def test_missing_data_section_is_reported_not_dropped(tmp_path: Path):
    _, cdexes = make_vdex(FILES)
    img = tmp_path / "x.vdex"
    img.write_bytes(b"vdex021\0" + bytes(40) + cdexes[0])
    tree = Extractor(tmp_path / "w").scan(img)
    notes = [n for n in tree.nodes if "cdex_unread" in n.meta.get("format_info", {})]
    assert notes and "data section" in notes[0].meta["warnings"][0]
    assert not any(n.path.endswith(".dex") for n in tree.nodes)


def test_hostile_headers_give_nothing():
    blob, cdexes = make_vdex(FILES)
    bad = bytearray(blob[48:48 + len(cdexes[0])] + bytes(100))
    struct.pack_into("<I", bad, 56, 1 << 28)  # string count far past the file
    assert dex.strings(bytes(bad)) == []
    assert dex.compact_to_plain(bytes(bad), b"") is None
    struct.pack_into("<I", bad, 56, 2)
    struct.pack_into("<I", bad, 108, 1 << 30)  # data section far outside
    assert dex.strings(bytes(bad)) == []

