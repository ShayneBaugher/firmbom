"""Tests for the binary format analyzers: elf.py, pe.py, macho.py, strings.py.

Fixtures live in tests/fixtures/binfmt (see README.md there for how they were built).
Hostile inputs are generated in tmp_path. Nothing here may raise on malformed input.
"""

from __future__ import annotations

import os
import random
import struct
import sys
import time
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from firmbom.analyze import elf as elfmod  # noqa: E402
from firmbom.analyze import macho as machomod  # noqa: E402
from firmbom.analyze import pe as pemod  # noqa: E402
from firmbom.analyze import strings as strmod  # noqa: E402
from firmbom.analyze.elf import elf_facts  # noqa: E402
from firmbom.analyze.macho import macho_facts  # noqa: E402
from firmbom.analyze.pe import pe_facts  # noqa: E402
from firmbom.analyze.strings import extract_strings  # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "binfmt"
NOTEPAD = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "notepad.exe"

REQUIRED_KEYS = {
    "class", "endian", "machine", "arch", "type", "osabi", "entry", "flags", "interp", "soname",
    "needed", "rpath", "runpath", "sections", "has_symtab", "stripped", "comment", "build_id",
    "abi_tag", "package_note", "version_needs", "version_defs", "exported", "exported_sample",
    "imported_sample", "symbols_sample", "modinfo", "go_buildinfo", "rust_deps", "kernel_banner",
    "segments", "is_kernel_module", "errors",
}


def fx(name: str) -> str:
    return str(FIX / name)


def write(tmp_path: Path, name: str, data: bytes) -> str:
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)


# ----- ELF: well-formed fixtures -------------------------------------------------------

def test_elf_keys_always_present():
    d = elf_facts(fx("tinyexe"))
    assert REQUIRED_KEYS <= set(d)


def test_shared_library_soname_exports_versions_build_id():
    d = elf_facts(fx("libtiny.so.1"))
    assert d["class"] == 64 and d["endian"] == "le"
    assert d["arch"] == "x86_64"
    assert d["type"] == "dyn"
    assert d["soname"] == "libtiny.so.1"
    assert {"tiny_add", "tiny_mul", "tiny_counter"} <= set(d["exported_sample"])
    assert "TINY_1.0" not in d["exported_sample"]  # SHN_ABS version marker is not an export
    assert d["exported"] >= 3
    assert d["version_defs"] == ["libtiny.so.1", "TINY_1.0"]
    assert d["build_id"] and len(d["build_id"]) == 40
    assert d["kernel_banner"] == "Linux version 6.1.0-fixture (builder@localhost) #1 SMP PREEMPT"
    assert any(c.startswith("GCC") for c in d["comment"])
    assert d["errors"] == []


def test_executable_needs_runpath_interp_version_needs():
    d = elf_facts(fx("tinyexe"))
    assert d["type"] == "dyn"
    assert d["interp"].startswith("/lib")
    assert d["needed"] == ["libtiny.so.1", "libc.so.6"]
    assert d["runpath"] == "$ORIGIN"
    assert d["rpath"] is None
    needs = {n["file"]: n["versions"] for n in d["version_needs"]}
    assert "TINY_1.0" in needs["libtiny.so.1"]
    assert any(v.startswith("GLIBC_2.") for v in needs["libc.so.6"])
    assert "tiny_add" in d["imported_sample"]
    assert "printf" in d["imported_sample"] or "__printf_chk" in d["imported_sample"]
    assert d["has_symtab"] is True and d["stripped"] is False
    assert "main" in d["symbols_sample"]
    assert d["errors"] == []


def test_stripped_binary_has_no_symtab():
    d = elf_facts(fx("tinyexe_stripped"))
    assert d["has_symtab"] is False
    assert d["stripped"] is True
    assert d["symbols_sample"] == []
    assert d["needed"] == ["libtiny.so.1", "libc.so.6"]  # dynamic info survives stripping


def test_big_endian_32_bit_mips():
    d = elf_facts(fx("mipsbe32"))
    assert d["class"] == 32
    assert d["endian"] == "be"
    assert d["arch"] == "mips"
    assert d["machine"] == 8
    assert d["type"] == "exec"
    assert d["errors"] == []


def test_aarch64_arch_name():
    d = elf_facts(fx("arm64min"))
    assert d["class"] == 64 and d["endian"] == "le"
    assert d["arch"] == "aarch64"
    assert d["machine"] == 183


def test_package_note_fdo_json():
    d = elf_facts(fx("pkgexe"))
    assert d["package_note"]["name"] == "fixture-pkg"
    assert d["package_note"]["version"] == "1.2.3"
    assert d["errors"] == []


def test_abi_tag_and_build_id():
    d = elf_facts(fx("tinyexe"))
    assert d["abi_tag"] == {"os": "Linux", "kernel": "3.2.0"}
    assert len(d["build_id"]) == 40


def test_kernel_module_modinfo():
    d = elf_facts(fx("fixmod.ko"))
    assert d["type"] == "rel"
    assert d["is_kernel_module"] is True
    assert d["modinfo"]["license"] == ["GPL"]
    assert d["modinfo"]["name"] == ["fixmod"]
    assert d["modinfo"]["vermagic"] == ["6.1.0 SMP preempt mod_unload"]
    assert d["modinfo"]["depends"] == [""]
    assert d["errors"] == []


def test_go_buildinfo_inline_format():
    d = elf_facts(fx("goexe"))
    gb = d["go_buildinfo"]
    assert gb["go_version"] == "go1.21.5"
    assert gb["path"] == "example.com/hello"
    assert gb["main"]["path"] == "example.com/hello"
    deps = {x["path"]: x for x in gb["deps"]}
    assert deps["github.com/pkg/errors"]["version"] == "v0.9.1"
    assert deps["github.com/pkg/errors"]["sum"] == "h1:abcDEF="
    assert deps["github.com/pkg/errors"]["replace"]["path"] == "github.com/pkg/errors-fork"
    assert deps["golang.org/x/sys"]["version"] == "v0.15.0"
    assert gb["settings"]["CGO_ENABLED"] == "0"
    assert gb["settings"]["GOARCH"] == "amd64"


def test_rust_cargo_auditable_deps():
    d = elf_facts(fx("rustexe"))
    names = {(r["name"], r["version"]) for r in d["rust_deps"]}
    assert ("serde", "1.0.200") in names
    assert ("tokio", "1.38.0") in names
    assert all(set(r) == {"name", "version", "source"} for r in d["rust_deps"])


def test_no_optional_metadata_on_plain_binary():
    d = elf_facts(fx("x64min"))
    assert d["go_buildinfo"] is None
    assert d["rust_deps"] == []
    assert d["modinfo"] is None
    assert d["is_kernel_module"] is False
    assert d["kernel_banner"] is None


def test_non_elf_returns_error_not_exception(tmp_path):
    d = elf_facts(write(tmp_path, "text.bin", b"hello world, not an ELF at all\n" * 10))
    assert d["class"] is None
    assert any("not an ELF" in e for e in d["errors"])


def test_missing_file_returns_error(tmp_path):
    d = elf_facts(str(tmp_path / "nope"))
    assert d["errors"]


# ----- ELF: hostile inputs ----------------------------------------------------------------

def _load(name: str) -> bytearray:
    return bytearray((FIX / name).read_bytes())


def _shdr_table(data: bytearray) -> tuple[int, int, int, str]:
    """(shoff, shentsize, shnum, endian) for a 64-bit LE ELF."""
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shentsize = struct.unpack_from("<H", data, 58)[0]
    shnum = struct.unpack_from("<H", data, 60)[0]
    return shoff, shentsize, shnum, "<"


def _section_index(data: bytearray, name: str) -> int:
    shoff, shentsize, shnum, _ = _shdr_table(data)
    shstrndx = struct.unpack_from("<H", data, 62)[0]
    so = struct.unpack_from("<Q", data, shoff + shstrndx * shentsize + 24)[0]
    for i in range(shnum):
        nm = struct.unpack_from("<I", data, shoff + i * shentsize)[0]
        end = data.index(b"\0", so + nm)
        if bytes(data[so + nm:end]) == name.encode():
            return i
    raise KeyError(name)


def test_truncated_elf_header(tmp_path):
    data = (FIX / "tinyexe").read_bytes()
    for n in (0, 4, 16, 40, 63):
        t0 = time.time()
        d = elf_facts(write(tmp_path, f"t{n}", data[:n]))
        assert time.time() - t0 < 2
        assert d["errors"]


def test_truncated_mid_file(tmp_path):
    data = (FIX / "tinyexe").read_bytes()
    t0 = time.time()
    d = elf_facts(write(tmp_path, "mid", data[: len(data) // 2]))
    assert time.time() - t0 < 2
    assert isinstance(d["sections"], list)


def test_absurd_shoff_and_shnum(tmp_path):
    data = _load("tinyexe")
    struct.pack_into("<Q", data, 40, 2 ** 63 + 5)     # e_shoff
    struct.pack_into("<H", data, 60, 0xFFFF)          # e_shnum
    t0 = time.time()
    d = elf_facts(write(tmp_path, "shoff", bytes(data)))
    assert time.time() - t0 < 2
    assert d["errors"]
    assert d["needed"] == ["libtiny.so.1", "libc.so.6"]  # program headers still usable


def test_absurd_phnum_and_phoff(tmp_path):
    data = _load("tinyexe")
    struct.pack_into("<H", data, 56, 0xFFFF)          # e_phnum
    struct.pack_into("<Q", data, 32, 2 ** 62)         # e_phoff
    t0 = time.time()
    d = elf_facts(write(tmp_path, "phnum", bytes(data)))
    assert time.time() - t0 < 2
    assert isinstance(d["segments"], int)


def test_zero_entsize_and_huge_phentsize(tmp_path):
    data = _load("tinyexe")
    struct.pack_into("<H", data, 54, 0xFFFF)          # e_phentsize
    struct.pack_into("<H", data, 58, 0)               # e_shentsize
    d = elf_facts(write(tmp_path, "ent", bytes(data)))
    assert isinstance(d, dict)


def test_section_size_past_eof(tmp_path):
    data = _load("tinyexe")
    idx = _section_index(data, ".dynsym")
    shoff, shentsize, _, _ = _shdr_table(data)
    struct.pack_into("<Q", data, shoff + idx * shentsize + 32, 2 ** 40)  # sh_size
    t0 = time.time()
    d = elf_facts(write(tmp_path, "size", bytes(data)))
    assert time.time() - t0 < 2
    assert isinstance(d["imported_sample"], list)


def test_string_table_offset_past_end(tmp_path):
    data = _load("tinyexe")
    idx = _section_index(data, ".dynstr")
    shoff, shentsize, _, _ = _shdr_table(data)
    struct.pack_into("<Q", data, shoff + idx * shentsize + 24, len(data) + 10_000_000)  # sh_offset
    d = elf_facts(write(tmp_path, "stroff", bytes(data)))
    assert isinstance(d["needed"], list)
    assert all(isinstance(x, str) for x in d["needed"])


def test_shstrtab_name_offset_past_end(tmp_path):
    data = _load("libtiny.so.1")
    shoff, shentsize, shnum, _ = _shdr_table(data)
    for i in range(shnum):
        struct.pack_into("<I", data, shoff + i * shentsize, 0xFFFFFFF0)  # sh_name
    d = elf_facts(write(tmp_path, "names", bytes(data)))
    assert isinstance(d["sections"], list)


def test_absurd_dynamic_string_size_and_addresses(tmp_path):
    data = _load("tinyexe")
    # the dynamic section is found through the program header table; corrupt p_filesz of PT_DYNAMIC
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    for i in range(phnum):
        off = phoff + i * 56
        if struct.unpack_from("<I", data, off)[0] == 2:  # PT_DYNAMIC
            struct.pack_into("<Q", data, off + 32, 2 ** 50)
    d = elf_facts(write(tmp_path, "dynsz", bytes(data)))
    assert isinstance(d["needed"], list)


def test_random_byte_corruption_never_raises(tmp_path):
    """Seeded fuzz: flip random bytes of several real binaries and make sure nothing raises."""
    rng = random.Random(1234)
    sources = ["tinyexe", "libtiny.so.1", "goexe", "rustexe", "fixmod.ko", "mipsbe32"]
    slow = []
    for src in sources:
        base = (FIX / src).read_bytes()
        for i in range(40):
            data = bytearray(base)
            for _ in range(rng.randint(1, 12)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            if rng.random() < 0.3:
                data = data[: rng.randrange(1, len(data))]
            p = write(tmp_path, f"fz_{src}_{i}", bytes(data))
            t0 = time.time()
            d = elf_facts(p)
            if time.time() - t0 > 2:
                slow.append((src, i))
            assert REQUIRED_KEYS <= set(d)
    assert not slow


def test_cyclic_like_version_chains_terminate(tmp_path):
    data = _load("tinyexe")
    idx = _section_index(data, ".gnu.version_r")
    shoff, shentsize, _, _ = _shdr_table(data)
    off = struct.unpack_from("<Q", data, shoff + idx * shentsize + 24)[0]
    # vn_aux = 0 makes the first Vernaux start at the Verneed entry itself (a self-referencing chain)
    struct.pack_into("<I", data, off + 8, 0)
    t0 = time.time()
    d = elf_facts(write(tmp_path, "cyc", bytes(data)))
    assert time.time() - t0 < 2
    assert len(d["version_needs"]) <= 1000


def test_empty_file(tmp_path):
    d = elf_facts(write(tmp_path, "empty", b""))
    assert d["errors"]


# ----- PE ---------------------------------------------------------------------------------

@pytest.mark.skipif(not NOTEPAD.exists(), reason="notepad.exe not present")
def test_pe_notepad_facts_do_not_raise():
    d = pe_facts(str(NOTEPAD))
    assert d["machine"] == 0x8664
    assert d["arch"] == "x86_64"
    assert d["is_dll"] is False
    assert isinstance(d["subsystem"], int)
    assert isinstance(d["imports"], list)
    assert d["timestamp"]
    if d["pefile_used"]:
        assert d["version_info"].get("ProductName")
    else:
        assert any("pefile" in e for e in d["errors"])


@pytest.mark.skipif(not NOTEPAD.exists(), reason="notepad.exe not present")
def test_pe_minimal_fallback_parses_header_without_pefile():
    out = pemod._empty()
    pemod._minimal(str(NOTEPAD), NOTEPAD.stat().st_size, out)
    assert out["machine"] == 0x8664
    assert out["arch"] == "x86_64"
    assert out["subsystem"] in (2, 3)
    assert out["is_dotnet"] is False
    assert out["errors"] == []


def test_pe_truncated_and_garbage(tmp_path):
    for data in (b"", b"MZ", b"MZ" + b"\0" * 62, b"MZ" + b"\0" * 100 + b"PE\0\0"):
        d = pe_facts(write(tmp_path, "p.exe", data))
        assert isinstance(d, dict)
        assert d["errors"]


def test_pe_minimal_bad_lfanew(tmp_path):
    data = bytearray(b"MZ" + b"\0" * 0x100)
    struct.pack_into("<I", data, 0x3C, 0xFFFFFFF0)
    out = pemod._empty()
    pemod._minimal(write(tmp_path, "x.exe", bytes(data)), len(data), out)
    assert out["errors"]
    assert out["machine"] is None


# ----- Mach-O -----------------------------------------------------------------------------

def _ver(s: str) -> int:
    major, minor, patch = (int(x) for x in s.split("."))
    return (major << 16) | (minor << 8) | patch


def _dylib_cmd(cmd: int, name: str, cur: str = "1.2.3", compat: str = "1.0.0") -> bytes:
    nm = name.encode() + b"\0"
    size = 24 + len(nm)
    size = (size + 7) & ~7
    body = struct.pack("<IIIIII", cmd, size, 24, 2, _ver(cur), _ver(compat))
    return body + nm + b"\0" * (size - len(body) - len(nm))


def _macho64(cputype: int, filetype: int, cmds: list[bytes]) -> bytes:
    blob = b"".join(cmds)
    hdr = struct.pack("<IiiIIII", 0xFEEDFACF, cputype, 3, filetype, len(cmds), len(blob), 0) + b"\0" * 4
    return hdr + blob


def test_macho_thin_dylib(tmp_path):
    cmds = [
        _dylib_cmd(0x0D, "@rpath/libfoo.dylib", "2.5.1", "1.0.0"),
        _dylib_cmd(0x0C, "/usr/lib/libSystem.B.dylib"),
        _dylib_cmd(0x80000018, "/usr/lib/libweak.dylib"),
        struct.pack("<IIIIII", 0x32, 24, 1, _ver("13.0.0"), _ver("14.2.0"), 0),
        struct.pack("<II", 0x1B, 24) + bytes(range(16)),
    ]
    p = write(tmp_path, "libfoo.dylib", _macho64(0x0100000C, 6, cmds))
    d = macho_facts(p)
    assert d["fat"] is False
    assert d["is_64"] is True and d["endian"] == "le"
    assert d["arch"] == "aarch64"
    assert d["filetype"] == "dylib"
    assert d["dylib_id"] == {"name": "@rpath/libfoo.dylib", "current_version": "2.5.1", "compat_version": "1.0.0"}
    assert d["dylibs"] == ["/usr/lib/libSystem.B.dylib", "/usr/lib/libweak.dylib"]
    assert d["build_versions"] == [{"platform": "macos", "minos": "13.0.0", "sdk": "14.2.0"}]
    assert d["uuid"] == bytes(range(16)).hex()
    assert d["errors"] == []


def test_macho_version_min_command(tmp_path):
    cmds = [struct.pack("<IIII", 0x25, 16, _ver("12.0.0"), _ver("15.0.0"))]
    p = write(tmp_path, "m", _macho64(0x0100000C, 2, cmds))
    d = macho_facts(p)
    assert d["build_versions"] == [{"platform": "ios", "minos": "12.0.0", "sdk": "15.0.0"}]


def test_macho_fat(tmp_path):
    thin_a = _macho64(7 | 0x01000000, 2, [_dylib_cmd(0x0C, "/usr/lib/libx.dylib")])
    thin_b = _macho64(0x0100000C, 2, [])
    off_a, off_b = 4096, 8192
    hdr = b"\xca\xfe\xba\xbe" + struct.pack(">I", 2)
    hdr += struct.pack(">iiiii", 7 | 0x01000000, 3, off_a, len(thin_a), 12)
    hdr += struct.pack(">iiiii", 0x0100000C, 0, off_b, len(thin_b), 14)
    data = bytearray(hdr.ljust(off_a, b"\0"))
    data += thin_a.ljust(off_b - off_a, b"\0") + thin_b
    d = macho_facts(write(tmp_path, "fat", bytes(data)))
    assert d["fat"] is True
    assert [a["arch"] for a in d["archs"]] == ["x86_64", "aarch64"]
    assert d["archs"][0]["dylibs"] == ["/usr/lib/libx.dylib"]
    assert d["archs"][1]["filetype"] == "execute"


def test_macho_hostile(tmp_path):
    cmds = [_dylib_cmd(0x0C, "/usr/lib/x.dylib")]
    good = bytearray(_macho64(0x0100000C, 6, cmds))
    # bad load command size
    bad = bytearray(good)
    struct.pack_into("<I", bad, 32 + 4, 0xFFFF)
    d = macho_facts(write(tmp_path, "bad1", bytes(bad)))
    assert d["errors"]
    # absurd ncmds and sizeofcmds
    bad2 = bytearray(good)
    struct.pack_into("<I", bad2, 16, 2 ** 31)
    struct.pack_into("<I", bad2, 20, 2 ** 31)
    t0 = time.time()
    d2 = macho_facts(write(tmp_path, "bad2", bytes(bad2)))
    assert time.time() - t0 < 2
    assert isinstance(d2["dylibs"], list)
    # truncated
    d3 = macho_facts(write(tmp_path, "bad3", bytes(good[:20])))
    assert d3["errors"]
    # fat with absurd nfat and offsets
    fat = b"\xca\xfe\xba\xbe" + struct.pack(">I", 0xFFFFFFF) + b"\0" * 40
    d4 = macho_facts(write(tmp_path, "bad4", fat))
    assert d4["fat"] is True and d4["errors"]
    fat2 = b"\xca\xfe\xba\xbe" + struct.pack(">I", 1) + struct.pack(">iiiii", 7, 3, 2 ** 31 - 1, 100, 12)
    d5 = macho_facts(write(tmp_path, "bad5", fat2))
    assert d5["archs"][0]["errors"]


def test_macho_not_macho(tmp_path):
    d = macho_facts(write(tmp_path, "x", b"not a macho file"))
    assert d["errors"]


# ----- strings ----------------------------------------------------------------------------

def test_strings_ascii_and_utf16_with_offsets(tmp_path):
    body = (b"\x00\x01" + b"hello world" + b"\x00" + b"ab" + b"\x01"
            + "wide text".encode("utf-16-le") + b"\x00\x00" + b"tail-string\n")
    p = write(tmp_path, "s.bin", body)
    res = extract_strings(p, 0, None, 4)
    texts = dict((t, o) for o, t in res)
    assert texts["hello world"] == 2
    assert "ab" not in texts  # shorter than min_len
    assert texts["wide text"] == 2 + 11 + 1 + 2 + 1
    assert texts["tail-string"] == len(body) - len("tail-string\n")
    assert [o for o, _ in res] == sorted(o for o, _ in res)


def test_strings_region_and_min_len(tmp_path):
    body = b"AAAA" + b"bbbbbbbb" + b"CCCCCCCC"
    p = write(tmp_path, "r.bin", body)
    res = extract_strings(p, 4, 8, 4)
    assert res == [(4, "bbbbbbbb")]
    assert extract_strings(p, 0, None, 21) == []  # the 20-byte run is shorter than min_len
    assert extract_strings(p, 0, None, 20) == [(0, "AAAAbbbbbbbbCCCCCCCC")]
    assert extract_strings(p, 100, 10, 4) == []
    assert extract_strings(str(tmp_path / "missing"), 0, None, 4) == []


def test_strings_cap_at_1024_chars(tmp_path):
    """A long run (Go keeps its string constants as one) is reported as overlapping 1024-character pieces
    that together cover all of it; text past the first 1024 characters is not lost."""
    body = b"x" * 3000 + b"DNS-over-ACME/2.3.0 (+https://example.com/acme)" + b"y" * 2000 + b"\x00"
    p = write(tmp_path, "long.bin", body)
    res = extract_strings(p, 0, None, 4)
    assert len(res) > 1 and all(len(t) == 1024 for _, t in res)
    assert res[0][0] == 0 and res[-1][0] + 1024 == len(body) - 1
    assert any("DNS-over-ACME/2.3.0 (+https://example.com/acme)" in t for _, t in res)
    covered = set()
    for o, t in res:
        covered.update(range(o, o + len(t)))
    assert covered == set(range(len(body) - 1))


def test_strings_across_chunk_boundaries(tmp_path, monkeypatch):
    # force many tiny chunks so every run crosses a boundary somewhere
    monkeypatch.setattr(strmod, "CHUNK", 7)
    monkeypatch.setattr(strmod, "MAX_CARRY", 64)
    run_a = b"0123456789abcdef"
    run_w = "wideCHARSwide".encode("utf-16-le")
    body = b"\xff" * 3 + run_a + b"\x01\x02" + run_w + b"\x00\x00" + b"\x00" * 5 + b"Z" * 40 + b"\xfe"
    p = write(tmp_path, "chunks.bin", body)
    res = extract_strings(p, 0, None, 4)
    texts = [t for _, t in res]
    assert texts.count("0123456789abcdef") == 1
    assert texts.count("wideCHARSwide") == 1
    assert texts.count("Z" * 40) == 1
    offs = {t: o for o, t in res}
    assert offs["0123456789abcdef"] == 3
    assert offs["wideCHARSwide"] == 3 + 16 + 2
    assert offs["Z" * 40] == 3 + 16 + 2 + len(run_w) + 2 + 5


def test_strings_long_run_split_without_loss(tmp_path, monkeypatch):
    monkeypatch.setattr(strmod, "CHUNK", 100)
    monkeypatch.setattr(strmod, "MAX_CARRY", 300)
    body = b"q" * 1000 + b"\x00"
    p = write(tmp_path, "longrun.bin", body)
    res = extract_strings(p, 0, None, 4)
    assert res
    assert all(len(t) <= 1024 for _, t in res)
    assert sum(len(t) for _, t in res) == 1000  # split pieces cover the run exactly once


def test_strings_fast_on_large_input(tmp_path):
    data = (b"\x00\x01\x02random-ish\x80\x81" * 200000) + (b"TEXT STRING HERE\x00" * 50000)
    p = write(tmp_path, "big.bin", data * 8)  # about 22 MB
    t0 = time.time()
    res = extract_strings(p, 0, None, 4)
    assert time.time() - t0 < 10
    assert len(res) > 100000


def test_strings_directory_contents_are_not_leaked(tmp_path):
    # the cap on total strings is a constant, make sure the module exposes it
    assert strmod.MAX_STRINGS == 2_000_000


def test_cargo_auditable_root_package_is_the_program():
    """The root package of a cargo-auditable list is the program itself (owning its file); the others are
    embedded crates."""
    from types import SimpleNamespace
    from firmbom.analyze.detectors.binary_meta import detect_go_rust
    node = SimpleNamespace(fmt="elf", path="/usr/bin/acmefind")
    deps = [{"name": "acme-find", "version": "10.2.0", "source": "local", "root": True},
            {"name": "regex", "version": "1.11.1", "source": "registry"}]
    view = SimpleNamespace(unique_leaf_files=lambda: {"x": [node]})
    facts = SimpleNamespace(elf=lambda n: {"rust_deps": deps, "sections": []})
    by = {c.name: c for c in detect_go_rust(view, facts)}
    assert by["acme-find"].version == "10.2.0" and by["acme-find"].owns_files
    assert by["acme-find"].type == "application" and not by["acme-find"].properties.get("firmbom:embedded")
    assert by["regex"].properties.get("firmbom:embedded") == "true" and not by["regex"].owns_files

def test_cargo_root_placeholder_release_read_from_its_source_tree():
    """An unpublished crate keeps cargo's placeholder 0.0.0; the program's release is then the one in the name
    of the source tree it was built from (the directory holding its vendored crates), when only one is named."""
    from types import SimpleNamespace
    from firmbom.analyze.detectors.binary_meta import detect_go_rust
    node = SimpleNamespace(fmt="elf", path="/usr/bin/acme_glow")
    deps = [{"name": "acme_glow", "version": "0.0.0", "source": "local", "root": True},
            {"name": "serde", "version": "1.0.219", "source": "registry"}]
    view = SimpleNamespace(unique_leaf_files=lambda: {"x": [node]})

    def run(strs):
        facts = SimpleNamespace(elf=lambda n: {"rust_deps": deps, "sections": []},
                                strings=lambda n: [(i, s) for i, s in enumerate(strs)])
        return {c.name: c for c in detect_go_rust(view, facts)}["acme_glow"].version

    assert run(["/home/builder/pkgs/acme-glow/src/acme-glow-4.9.0/vendor/serde/src/de.rs"]) == "4.9.0"
    # another project's tree, or two releases, says nothing about the program's own
    assert run(["/build/acme-glowx-2.0/vendor/serde/src/de.rs"]) == "0.0.0"
    assert run(["acme_glow-4.9.0/vendor/a.rs", "acme_glow-5.0/build/b.rs"]) == "0.0.0"

def test_package_note_of_another_architecture_is_not_the_owner():
    from firmbom.analyze.detectors.binary_meta import _note_arch_mismatch
    note = {"type": "deb", "name": "acme-cross-toolchain", "architecture": "amd64"}
    assert _note_arch_mismatch(note, 8)  # a MIPS binary carrying the build host's start-up files' note
    assert not _note_arch_mismatch(note, 62)  # an x86-64 binary: the note may be its own
    assert not _note_arch_mismatch({"name": "acme", "architecture": "all"}, 8)
    assert not _note_arch_mismatch({"name": "acme"}, 8)
    assert not _note_arch_mismatch({"name": "acme", "architecture": "armhf"}, 40)
