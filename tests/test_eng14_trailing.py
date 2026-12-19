"""Round 14 engine lane: a container behind a Mach-O, WebAssembly or COFF object file, and behind an `ar` archive."""

from __future__ import annotations

import io
import random
import struct
import tarfile
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.salvage import trailing, trailing_ext as tx

FIX = Path(__file__).parent / "fixtures" / "eng14"
TAIL = (FIX / "tail.tar").read_bytes()
HOSTS = [  # (file, leaf format the engine names it)
    ("acme_x64.o", "macho"), ("acme_x64.macho", "macho"), ("acme_fat.macho", "macho-fat"), ("acme.wasm", "wasm"),
    ("acme_wasm.o", "wasm"), ("acme_x64.coff.obj", "coff"), ("acme_i386.coff.obj", "coff"),
]


def scan(tmp: Path, data: bytes, name: str = "in.bin"):
    p = tmp / name
    p.write_bytes(data)
    return Extractor(tmp / "w", isolate=False).scan(p)


def extent(data: bytes, fmt: str) -> int | None:
    return trailing.extent(io.BytesIO(data), fmt, len(data))


@pytest.mark.parametrize("name,fmt", HOSTS)
def test_the_extent_of_a_tool_built_file_is_its_length(name, fmt):
    d = (FIX / name).read_bytes()
    assert extent(d, fmt) == len(d)


@pytest.mark.parametrize("name,fmt", HOSTS)
def test_tar_behind_the_file_is_a_member(tmp_path, name, fmt):
    d = (FIX / name).read_bytes()
    t = scan(tmp_path, d + TAIL, name)
    kids = [n for n in t.nodes if n.parent == 0]
    assert t.nodes[0].fmt == fmt and not t.nodes[0].extracted  # still the program, still a leaf
    assert t.nodes[0].meta["trailing_container"] == "tar"
    assert [(k.meta["offset"], k.meta.get("format_hint")) for k in kids] == [(len(d), "tar")]
    assert [n.path.rsplit("/", 1)[-1] for n in t.nodes if n.fmt == "text"] == ["one.txt", "two.txt"]


@pytest.mark.parametrize("name,fmt", HOSTS)
def test_padding_then_tar(tmp_path, name, fmt):
    d = (FIX / name).read_bytes()
    t = scan(tmp_path, d + b"\0" * 300 + TAIL, name)
    assert [k.meta["offset"] for k in t.nodes if k.parent == 0] == [len(d) + 300]


@pytest.mark.parametrize("name,fmt", HOSTS)
def test_noise_behind_the_file_is_left_alone(tmp_path, name, fmt):
    d = (FIX / name).read_bytes()
    t = scan(tmp_path, d + random.Random(4).randbytes(5000), name)
    assert len(t.nodes) == 1 and "trailing_container" not in t.nodes[0].meta


@pytest.mark.parametrize("name,fmt", HOSTS)
def test_a_file_that_ends_where_it_says_is_unchanged(tmp_path, name, fmt):
    t = scan(tmp_path, (FIX / name).read_bytes(), name)
    assert len(t.nodes) == 1 and t.nodes[0].fmt == fmt and "trailing_container" not in t.nodes[0].meta


def test_another_executable_behind_a_wasm_module(tmp_path):
    a, b = (FIX / "acme.wasm").read_bytes(), (FIX / "acme_x64.macho").read_bytes()
    t = scan(tmp_path, a + b)
    (k,) = [n for n in t.nodes if n.parent == 0]
    assert k.fmt == "macho" and k.size == len(b) and k.meta["offset"] == len(a)
    assert t.nodes[0].meta["trailing_container"] == "macho"


def test_two_members_behind_a_macho(tmp_path):
    a, b = (FIX / "acme_x64.macho").read_bytes(), (FIX / "acme_x64.coff.obj").read_bytes()
    t = scan(tmp_path, a + b + TAIL)  # a COFF object, then a tar: both are members of the first file
    kids = [n for n in t.nodes if n.parent == 0]
    assert [(k.fmt, k.meta["offset"], k.size) for k in kids] == [("coff", len(a), len(b)), ("tar", len(a) + len(b), len(TAIL))]
    assert not t.nodes[0].meta.get("gaps")
    assert t.nodes[0].meta["trailing_container"] == "coff"


@pytest.mark.parametrize("name", ["acme_short.a", "acme_long.a", "acme_darwin.a"])
def test_tar_behind_an_ar_archive(tmp_path, name):
    d = (FIX / name).read_bytes()
    t = scan(tmp_path, d + TAIL, name)
    assert t.nodes[0].fmt == "ar"
    assert [(k.meta["offset"], k.meta.get("format_hint")) for k in t.nodes if k.parent == 0 and k.meta.get("carved_from")] \
        == [(len(d), "tar")]
    assert any(n.fmt == "macho" for n in t.nodes)  # its members are read as before


# ------------------------------------------------------------------------------------------------ hostile input
def test_cut_headers_have_no_extent():
    for name, fmt in HOSTS:
        d = (FIX / name).read_bytes()
        for n in (4, 8, 19, 27, 40, 100, len(d) - 1):
            assert extent(d[:n], fmt) is None or extent(d[:n], fmt) <= n, (name, n)
    assert extent((FIX / "acme_x64.macho").read_bytes()[:5000], "macho") is None  # segments past the end of the file
    assert extent((FIX / "acme_fat.macho").read_bytes()[:40000], "macho-fat") is None


def test_absurd_counts_are_refused():
    d = bytearray((FIX / "acme_x64.macho").read_bytes())
    struct.pack_into("<II", d, 16, 0xFFFFFFF, 0xFFFFFFF)  # ncmds, sizeofcmds
    assert extent(bytes(d), "macho") is None
    c = bytearray((FIX / "acme_x64.coff.obj").read_bytes())
    struct.pack_into("<H", c, 2, 0xFFFF)  # sections
    assert extent(bytes(c), "coff") is None
    c = bytearray((FIX / "acme_x64.coff.obj").read_bytes())
    struct.pack_into("<I", c, 8, len(c) - 2)  # symbol table pointer at the very end
    assert extent(bytes(c), "coff") is None
    w = bytearray(b"\0asm\1\0\0\0" + b"\x01\xff\xff\xff\xff\x0f")  # a section of 4 GiB
    assert extent(bytes(w), "wasm") is None


def test_wasm_sections_must_come_in_order():
    ok = b"\0asm\1\0\0\0" + b"\x01\x04\x01\x60\x00\x00" + b"\x03\x02\x01\x00"
    assert extent(ok, "wasm") == len(ok)
    bad = b"\0asm\1\0\0\0" + b"\x03\x02\x01\x00" + b"\x01\x04\x01\x60\x00\x00"  # type section after function section
    assert extent(bad, "wasm") == 8 + 4
    custom = ok + b"\0\x04\x01n\1\2"  # a custom section may follow anything
    assert extent(custom, "wasm") == len(custom)


def test_fat64_and_a_slice_that_is_no_macho():
    thin = (FIX / "acme_x64.macho").read_bytes()
    off = 0x4000
    fat = struct.pack(">II", 0xCAFEBABF, 1) + struct.pack(">IIQQII", 0x01000007, 3, off, len(thin), 14, 0)
    fat = fat.ljust(off, b"\0") + thin
    assert tx.macho_extent(io.BytesIO(fat), 0, len(fat)) == len(fat)
    bad = fat[:off] + b"\0\0\0\0" + fat[off + 4:]
    assert tx.macho_extent(io.BytesIO(bad), 0, len(bad)) is None


def test_java_class_is_not_a_fat_binary(tmp_path):
    cls = bytes.fromhex("cafebabe00000034") + b"\0" * 200
    assert extent(cls, "macho-fat") is None


def test_random_bytes_behind_every_magic_never_raise():
    rng = random.Random(9)
    magics = [b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf",
              b"\0asm\1\0\0\0", b"\x64\x86", b"\x4c\x01"]
    for _ in range(400):
        d = rng.choice(magics) + rng.randbytes(rng.randrange(0, 600))
        for fmt in ("macho", "macho-fat", "wasm", "coff"):
            e = extent(d, fmt)
            assert e is None or 0 < e <= len(d)


def test_a_tar_named_in_the_tail_is_found_by_the_tar_handler_not_the_extent(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
        ti = tarfile.TarInfo("x.txt")
        ti.size = 300
        t.addfile(ti, io.BytesIO(b"y" * 300))
    d = (FIX / "acme.wasm").read_bytes()
    t = scan(tmp_path, d + buf.getvalue())
    assert t.nodes[0].meta["trailing_container"] == "tar"
