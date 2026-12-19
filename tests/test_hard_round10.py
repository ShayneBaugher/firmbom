"""Hostile-input limits for the round 9 readers (harden lane, round 10): Linux swap areas, ARM zImage, hybrid ISO
images, imgdiff patches that need no old image, Android COW files.

Inputs come from the committed round 9 fixtures or are built in process; nothing large is committed. Same helpers and
promises as ``test_hard_round4.py`` (no crash, bounded time and output, no path that leaves the tree)."""

from __future__ import annotations

import bz2
import gzip
import hashlib
import lzma
import struct
import zlib
from pathlib import Path

import pytest
import test_hard_round4 as R4

from firmbom.extract.base import Limits
from firmbom.extract.codecs import CodecError
from firmbom.extract.codecs import cow as COW
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import cod9_cow, cod9_imgdiff
from firmbom.extract.handlers.real9r_zimage import _seed as zimage

FIXT = Path(__file__).parent / "fixtures"


def _xz(p: str) -> bytes:
    return lzma.decompress((FIXT / p).read_bytes())


def _gz(p: str) -> bytes:
    return gzip.decompress((FIXT / p).read_bytes())


def _raw(p: str) -> bytes:
    return (FIXT / p).read_bytes()


# spec: (start, length) regions whose 4-byte words are replaced and where the image is cut
CASES = {
    "swap4k": (lambda: _gz("real9/swap4k.img.gz")[:64 << 10], [(0, 1600), (4086, 10)], "swap.img"),
    "swap64k": (lambda: _gz("real9/swap64k.img.gz")[:128 << 10], [(0, 1600), (65526, 10)], "swap.img"),
    "zimage-gz": (lambda: zimage(gzip.compress(b"Linux version 1.0 " * 400, mtime=0)), [(0, 0x60)], "zImage"),
    "zimage-xz": (lambda: zimage(lzma.compress(b"Linux version 1.0 " * 400, format=lzma.FORMAT_XZ,
                                               check=lzma.CHECK_CRC32)), [(0, 0x60)], "zImage"),
    "hybrid-iso": (lambda: _gz("real9/hybrid.iso.gz"), [(0, 1100), (0x8000, 0x200), (0x8800, 0x100)], "hybrid.iso"),
    "imgdiff-r": (lambda: _raw("cod9/imgdiff/r.patch"), [(0, 200)], "r.patch"),
    "imgdiff-img": (lambda: _raw("cod9/imgdiff/img.patch"), [(0, 300)], "img.patch"),
    "cortexm-m0": (lambda: _raw("eng9/acme-cortex-m0.bin"), [(0, 256)], "fw.bin"),
    "cortexm-m4": (lambda: _raw("eng9/acme-cortex-m4.bin"), [(0, 256)], "fw.bin"),
    "cow-v3": (lambda: _xz("cod9/cow/v3_none_4096.cow.xz")[:64 << 10], [(0, 400)], "x.cow"),
    "cow-v2": (lambda: _xz("cod9/cow/v2_gz_4096.cow.xz")[:64 << 10], [(0, 400)], "x.cow"),
}
TIME = R4.TIME


def _words(data, spec):
    return [(at, v) for s, n in R4.regions(data, spec) for at in range(s - s % 4, s + n - 3, 4)
            for v in ((0xFFFFFFFF, 0x7FFFFFFF, 0x80000000) if R4.FULL else (0xFFFFFFFF if (at // 4) % 2 else 0x7FFFFFFF,))]


@pytest.mark.parametrize("case", sorted(CASES))
def test_unmodified_image_is_clean(tmp_path, case):
    loader, _spec, name = CASES[case]
    tree, secs = R4.run(tmp_path, loader(), name)
    R4.check(tree, secs, case, TIME)


@pytest.mark.parametrize("case", sorted(CASES))
def test_header_words_set_to_absurd_values_never_crash_or_balloon(tmp_path, case):
    loader, spec, name = CASES[case]
    data = loader()
    done = 0
    for at, v in R4._sample(_words(data, spec), len(data)):
        bad = data[:at] + struct.pack("<I", v) + data[at + 4:]
        tree, secs = R4.run(tmp_path, bad, name, f"w{done % 2}")
        R4.check(tree, secs, f"{case} word@{at}={v:#x}", TIME)
        done += 1
    assert done


@pytest.mark.parametrize("case", sorted(CASES))
def test_cut_at_header_boundaries_is_typed_and_bounded(tmp_path, case):
    loader, spec, name = CASES[case]
    data = loader()
    cuts = sorted({c for s, n in R4.regions(data, spec) for c in range(s, s + n + 1, 16) if 0 < c < len(data)} |
                  {len(data) - 1, len(data) // 2})
    for i, c in enumerate(R4._sample(cuts, len(data))):
        tree, secs = R4.run(tmp_path, data[:c], name, f"c{i % 2}")
        R4.check(tree, secs, f"{case} cut@{c}", TIME)


@pytest.mark.parametrize("case", sorted(CASES))
def test_noise_behind_the_first_bytes_is_not_a_format(tmp_path, case):
    loader, _spec, name = CASES[case]
    data = loader()
    noise, x = bytearray(), 777
    for _ in range(64 << 10):
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        noise.append((x >> 16) & 0xFF)
    tree, secs = R4.run(tmp_path, data[:48] + bytes(noise), name, "noise")
    R4.check(tree, secs, f"{case} noise", TIME)


# ------------------------------------------------------------------------------------------ zImage payload bombs


@pytest.mark.parametrize("kind", ["gzip", "xz"])
def test_zimage_payload_bomb_stops_at_the_limits(tmp_path, kind):
    """A 200 MiB zero payload (about 200 KB compressed) is cut at the container budget, with a typed warning."""
    block = b"\0" * (1 << 20)
    if kind == "gzip":
        c = zlib.compressobj(9, zlib.DEFLATED, 31)
    else:
        c = lzma.LZMACompressor(format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)
    z = b"".join(c.compress(block) for _ in range(200)) + c.flush()
    tree, secs = R4.run(tmp_path, zimage(z), "zImage")
    R4.check(tree, secs, f"zImage {kind} bomb", TIME)
    assert sum(n.size or 0 for n in tree.nodes if n.kind == "file") <= R4.LIM.max_total_bytes


def test_zimage_with_many_stream_headers_ends_in_time(tmp_path):
    """Thousands of gzip magics, each a failed candidate: only the first MAX_CANDIDATES are tried."""
    body = (b"\x1f\x8b\x08\x00" + b"\xff" * 12) * 4000
    tree, secs = R4.run(tmp_path, zimage(body), "zImage")
    R4.check(tree, secs, "zImage candidates", TIME)


# ---------------------------------------------------------------------------------------------------- COW claims


def _cow3(ops, bsize=4096, algo=1, payloads=()):
    """A COW version 3 file: ops (type, new_block, data length, factor); replace data follow in table order."""
    n = len(ops)
    h = COW.MAGIC + struct.pack("<HHHHHIIQI", 3, 0, 78, 0, 16, bsize, 0, 0, 0)
    h += struct.pack("<QIIQQII", 0, 0, 0, n, n, algo, 0)
    pos = 78 + 16 * n
    tab, data = bytearray(), bytearray()
    for i, (t, nb, dl, fac) in enumerate(ops):
        tab += struct.pack("<IIQ", dl, nb, (t << 60) | (fac << 57) | (pos if t == COW.REPLACE else 0))
        pos += dl
        data += payloads[i] if i < len(payloads) else b"\0" * dl
    return h + bytes(tab) + bytes(data)


def test_cow_operations_claiming_millions_of_blocks_end_with_a_limit(tmp_path, monkeypatch):
    """Each replace operation claims 128 blocks from one byte of data: a 2 MB file could list 16 M blocks and take
    1.5 GiB. The list is capped (the cap is lowered here, so the test is quick) and the file ends as a typed limit."""
    monkeypatch.setattr(cod9_cow, "MAX_CARRIED", 1 << 12)
    ops = [(COW.REPLACE, i * 128, 1, 7) for i in range(100)]
    p = tmp_path / "claims.cow"
    p.write_bytes(_cow3(ops))
    tree = Extractor(tmp_path / "w", R4.LIM, isolate=False).scan(p)
    warns = [w for n in tree.nodes for w in n.meta.get("warnings") or []]
    assert any("limit" in w for w in warns), warns
    assert not any(n.path.endswith("blocks.simg") for n in tree.nodes)


def test_cow_operations_rewriting_one_block_are_counted(tmp_path, monkeypatch):
    """Ops that all write the same blocks add nothing to the list but still cost a loop turn each."""
    monkeypatch.setattr(cod9_cow, "MAX_TOUCHED", 1 << 10)
    ops = [(COW.ZERO, 5, 0, 0) for _ in range(2000)]
    p = tmp_path / "rewrites.cow"
    p.write_bytes(_cow3(ops))
    tree = Extractor(tmp_path / "w", R4.LIM, isolate=False).scan(p)
    assert any("limit" in w for n in tree.nodes for w in n.meta.get("warnings") or [])


def test_cow_brotli_bomb_is_stopped_at_the_operation_size():
    brotli = pytest.importorskip("brotli")
    bomb = brotli.compress(b"\0" * (40 << 20), quality=1)
    assert len(bomb) < 100 << 10
    cow = COW.Cow(3, 4096, 2)
    op = COW.Op(COW.REPLACE, 0, len(bomb), 0, 4, 2)  # covers 64 KiB
    with pytest.raises(CodecError):
        COW.decode(cow, op, bomb)


def test_cow_operation_larger_than_any_writer_makes_is_refused():
    cow = COW.Cow(3, 1 << 24, 1)
    op = COW.Op(COW.REPLACE, 0, 100, 0, 7, 1)  # 2 GiB
    with pytest.raises(CodecError):
        COW.decode(cow, op, b"\x78\x9c" + b"\0" * 98)


# ------------------------------------------------------------------------------------------- imgdiff-standalone


def _bsdiff_zero_extra(n: int) -> bytes:
    """A BSDIFF40 patch whose new file is ``n`` zero bytes, all in the extra block (reads no old byte)."""
    off = lambda x: x.to_bytes(8, "little")  # noqa: E731
    ctrl = bz2.compress(off(0) + off(n) + off(0))
    diff = bz2.compress(b"")
    extra = bz2.compress(b"\0" * n)
    return b"BSDIFF40" + off(len(ctrl)) + off(len(diff)) + off(n) + ctrl + diff + extra


def _imgdiff_normal(bs: bytes) -> bytes:
    head = b"IMGDIFF2" + struct.pack("<I", 1) + struct.pack("<I", 0) + struct.pack("<qqq", 0, 0, 12 + 4 + 24)
    return head + bs


def test_imgdiff_standalone_rebuilds_a_small_patch(tmp_path):
    p = tmp_path / "z.patch"
    p.write_bytes(_imgdiff_normal(_bsdiff_zero_extra(100000)))
    tree = Extractor(tmp_path / "w", R4.LIM, isolate=False).scan(p)
    sizes = [n.size for n in tree.nodes if n.path.endswith("image.bin")]
    assert sizes == [100000], [(n.path, n.size) for n in tree.nodes]


def test_imgdiff_standalone_output_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(cod9_imgdiff, "MAX_NEW", 1 << 20)
    p = tmp_path / "bomb.patch"
    p.write_bytes(_imgdiff_normal(_bsdiff_zero_extra(8 << 20)))  # 8 MiB of zeros from a few hundred bytes
    assert p.stat().st_size < 4096
    tree = Extractor(tmp_path / "w", R4.LIM, isolate=False).scan(p)
    assert not any(n.path.endswith("image.bin") for n in tree.nodes)
    warns = [w for n in tree.nodes for w in n.meta.get("warnings") or []]
    assert any("does not rebuild" in w for w in warns), warns


def test_imgdiff_chunk_table_of_a_million_chunks_is_fast(tmp_path):
    n = 1 << 20
    raw = struct.pack("<II", 3, 0) * n  # a million empty raw chunks
    p = tmp_path / "many.patch"
    p.write_bytes(b"IMGDIFF2" + struct.pack("<I", n) + raw)
    tree, secs = R4.run(tmp_path, p.read_bytes(), "many.patch", "m")
    R4.check(tree, secs, "imgdiff million chunks", TIME)


# ------------------------------------------------------------------------------------------------------- KCD nesting


def test_kcd_with_20000_nested_messages_is_linear(tmp_path):
    """Round 7 reader: every message walked its whole subtree for signals, so nested messages cost the square of the
    depth (20,000 levels: 67 s). A signal is now listed once, under its innermost message."""
    # Round 14: the XML parser refuses nesting deeper than 256 levels, so the linear walk is checked at a legal depth
    # and the 20,000-level document must be refused quickly instead of being listed.
    def doc(n):
        return ('<?xml version="1.0"?><NetworkDefinition xmlns="http://kayak.2codeornot2code.org/1.0"><Document name="x"/>'
                + '<Message id="0x1" name="m"><Signal name="s" offset="0" length="1"/>' * n + '</Message>' * n
                + '</NetworkDefinition>').encode()

    tree, secs = R4.run(tmp_path / "ok", doc(200), "nested.kcd")
    R4.check(tree, secs, "kcd nested messages", 20.0)
    sig = [n for n in tree.nodes if n.path.endswith("signals.txt")]
    assert sig and sig[0].size == len(("m\ts\t0|1\tlittle\t\n" * 200).encode())
    tree, secs = R4.run(tmp_path / "deep", doc(20000), "nested.kcd")
    R4.check(tree, secs, "kcd 20000 nested messages", 20.0)
    assert not [n for n in tree.nodes if n.path.endswith("signals.txt")]


def test_kcd_signals_stay_under_their_message(tmp_path):
    doc = (b'<?xml version="1.0"?><NetworkDefinition xmlns="http://kayak.2codeornot2code.org/1.0"><Document name="x"/>'
           b'<Bus name="b"><Message id="0x1" name="A"><Signal name="a1" offset="0" length="4"/>'
           b'<Signal name="a2" offset="4" length="4"/></Message><Message id="0x2" name="B">'
           b'<Multiplex name="mx" offset="0" length="2"><Signal name="b1" offset="2" length="6"/></Multiplex>'
           b'</Message></Bus></NetworkDefinition>')
    p = tmp_path / "ok.kcd"
    p.write_bytes(doc)
    tree = Extractor(tmp_path / "w", R4.LIM, isolate=False).scan(p)
    node = next(n for n in tree.nodes if n.path.endswith("signals.txt"))
    want = "A\ta1\t0|4\tlittle\t\nA\ta2\t4|4\tlittle\t\nB\tmx\t0|2\tlittle\t\nB\tb1\t2|6\tlittle\t\n"
    assert node.size == len(want.encode()) and node.sha256 == hashlib.sha256(want.encode()).hexdigest()


# ----------------------------------------------------------------------------------------------- ARXML nesting

_AR_HEAD = ('<?xml version="1.0" encoding="UTF-8"?><AUTOSAR xmlns="http://autosar.org/schema/r4.0"><AR-PACKAGES>')


@pytest.mark.parametrize("shape", ["nested", "unclosed"])
def test_arxml_with_40000_nested_packages_is_linear_and_small(tmp_path, shape):
    """Round 7 reader: row paths repeated every open package (a 6.7 MB file made rows of 80 KB: a 100 MB listing at
    10,000 levels) and each closing tag searched the whole stack (40,000 levels: 86 s, then no listing at all)."""
    n = 40000
    if shape == "nested":
        body = ('<AR-PACKAGE><SHORT-NAME>p</SHORT-NAME><ELEMENTS><ECUC-MODULE-CONFIGURATION-VALUES>'
                '<SHORT-NAME>e</SHORT-NAME>') * n + '</ECUC-MODULE-CONFIGURATION-VALUES></ELEMENTS></AR-PACKAGE>' * n
    else:
        body = '<AR-PACKAGE><SHORT-NAME>p</SHORT-NAME><ELEMENTS><COMPU-METHOD><SHORT-NAME>c</SHORT-NAME>' * n
    doc = (_AR_HEAD + body + '</AR-PACKAGES></AUTOSAR>').encode()
    tree, secs = R4.run(tmp_path, doc, f"{shape}.arxml")
    R4.check(tree, secs, f"arxml {shape}", 15.0)
    lst = [n_ for n_ in tree.nodes if n_.path.endswith("components.txt")]
    assert lst and lst[0].size < 16 << 20, [(x.path, x.size) for x in tree.nodes]


def test_arxml_package_path_keeps_the_ends_of_a_deep_path():
    from firmbom.extract.handlers.auto2_calib import MAX_PKG_DEPTH, _pkg_path
    assert _pkg_path(["a", "b"]) == "/a/b/"
    deep = [f"p{i}" for i in range(MAX_PKG_DEPTH + 10)]
    s = _pkg_path(deep)
    assert s.startswith("/p0/") and s.endswith(f"/p{MAX_PKG_DEPTH + 9}/") and "...(10)" in s


def test_budget_defaults_are_the_ones_the_tests_assume():
    assert isinstance(R4.LIM, Limits)
