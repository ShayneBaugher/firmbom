"""Bare-metal ELF to flash image (auto2_elf): a real arm-none-eabi-gcc/ld output, synthetic big/little-endian ELFs."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto2"


def run(tmp_path: Path, data: bytes, name: str = "acme.elf"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def images(t) -> dict[str, bytes]:
    return {n.path.rsplit("/", 1)[-1]: t.blob_path(n).read_bytes() for n in t.nodes if n.kind == "file" and
            n.path.rsplit("/", 1)[-1].startswith("image_")}


def build_elf(segments, *, is64=False, big=False, etype=2, osabi=0, extra_phdrs=(), sections=(), machine=40,
              phdrs=True) -> bytes:
    """An ELF with PT_LOAD segments [(paddr, vaddr, bytes)], optional extra program headers [(type, ...)] and sections
    [(name, type, flags, addr, bytes)]."""
    e = ">" if big else "<"
    eh = 64 if is64 else 52
    phs = 56 if is64 else 32
    shs = 64 if is64 else 40
    loads = list(segments) if phdrs else []
    n_ph = len(loads) + len(extra_phdrs) if phdrs else 0
    pos = eh + phs * n_ph
    body = b""
    placed = []
    for pa, va, data in loads:
        placed.append((pa, va, pos + len(body), data))
        body += data
    sec_off = []
    for _n, _t, _f, _a, data in sections:
        sec_off.append(pos + len(body))
        body += data
    names = b"\0" + b"".join(n.encode() + b"\0" for n, *_ in sections) + b".shstrtab\0"
    str_off = pos + len(body)
    body += names
    shoff = pos + len(body)
    ph = b""
    for pa, va, off, data in placed:
        if is64:
            ph += struct.pack(e + "IIQQQQQQ", 1, 5, off, va, pa, len(data), len(data) + 8, 16)
        else:
            ph += struct.pack(e + "IIIIIIII", 1, off, va, pa, len(data), len(data) + 8, 5, 16)
    for t in extra_phdrs:
        ph += struct.pack(e + ("IIQQQQQQ" if is64 else "IIIIIIII"), *(
            (t, 5, 0, 0, 0, 0, 0, 1) if is64 else (t, 0, 0, 0, 0, 0, 5, 1)))
    sh = bytes(shs)
    nm = 1
    for (n, typ, fl, addr, data), off in zip(sections, sec_off):
        if is64:
            sh += struct.pack(e + "IIQQQQIIQQ", nm, typ, fl, addr, off, len(data), 0, 0, 1, 0)
        else:
            sh += struct.pack(e + "IIIIIIIIII", nm, typ, fl, addr, off, len(data), 0, 0, 1, 0)
        nm += len(n) + 1
    if is64:
        sh += struct.pack(e + "IIQQQQIIQQ", nm, 3, 0, 0, str_off, len(names), 0, 0, 1, 0)
    else:
        sh += struct.pack(e + "IIIIIIIIII", nm, 3, 0, 0, str_off, len(names), 0, 0, 1, 0)
    shnum = len(sections) + 2
    ident = b"\x7fELF" + bytes([2 if is64 else 1, 2 if big else 1, 1, osabi]) + bytes(8)
    if is64:
        head = ident + struct.pack(e + "HHIQQQIHHHHHH", etype, machine, 1, 0, eh if phdrs else 0, shoff, 0, eh, phs,
                                   n_ph, shs, shnum, shnum - 1)
    else:
        head = ident + struct.pack(e + "HHIIIIIHHHHHH", etype, machine, 1, 0, eh if phdrs else 0, shoff, 0, eh, phs,
                                   n_ph, shs, shnum, shnum - 1)
    return head + ph + body + sh


# -- a real tool-chain output -------------------------------------------------------------------------------------

def test_real_cortex_m_elf_is_laid_out_like_objcopy_binary(tmp_path):
    elf = (FIX / "mcu.elf").read_bytes()
    ref = (FIX / "mcu.bin").read_bytes()  # arm-none-eabi-objcopy -O binary: zero-filled from 0x08000000
    t = run(tmp_path, elf, "fw.elf")
    assert t.nodes[0].fmt == "elf"  # the ELF stays an ELF, a leaf the analyzers read
    got = images(t)
    assert got["image_08000000-08000031.bin"] == ref[:0x31]
    # .cal and .data (loaded at its flash address, running in RAM) are one contiguous piece of flash
    assert got["image_08008000-08008018.bin"] == ref[0x8000:0x8018]
    assert len(got) == 2
    assert b"Acme mcu boot 2.4.1" in got["image_08000000-08000031.bin"]
    assert b"ACME-CAL-TABLE-0001" in got["image_08008000-08008018.bin"]
    assert got["image_08008000-08008018.bin"][0x14:] == bytes.fromhex("cdab3412")  # .data initial value, in flash
    kid = next(n for n in t.nodes if n.path.endswith("image_08008000-08008018.bin"))
    assert kid.meta["elf_machine"] == "arm" and kid.meta["load_address"] == "0x08008000"


def test_hosted_program_is_not_a_flash_image(tmp_path):
    t = run(tmp_path, (FIX / "hosteddyn").read_bytes(), "prog")
    assert not images(t)


# -- synthetic ELFs: every class and byte order --------------------------------------------------------------------

def test_every_class_and_byte_order_gives_the_same_images(tmp_path):
    segs = [(0x10000, 0x20000000, b"Acme boot A" * 20), (0x10000 + 220, 0x30000000, b"tail"),
            (0x400000, 0x400000, b"Acme cal B" * 10)]
    for i, (is64, big) in enumerate([(False, False), (False, True), (True, False), (True, True)]):
        t = run(tmp_path / str(i), build_elf(segs, is64=is64, big=big, machine=20 if big else 40))
        got = images(t)
        assert got == {"image_00010000-000100e0.bin": b"Acme boot A" * 20 + b"tail",
                       "image_00400000-00400064.bin": b"Acme cal B" * 10}, (is64, big)


def test_physical_address_is_used_and_vaddr_only_when_paddr_is_zero(tmp_path):
    t = run(tmp_path / "a", build_elf([(0x1000, 0x8000, b"phys")]))
    assert images(t) == {"image_00001000-00001004.bin": b"phys"}
    t = run(tmp_path / "b", build_elf([(0, 0x8000, b"virt")]))
    assert images(t) == {"image_00008000-00008004.bin": b"virt"}


def test_elf_without_program_headers_uses_allocated_sections(tmp_path):
    secs = [(".text", 1, 6, 0x0800_0000, b"code" * 8), (".rodata", 1, 2, 0x0800_0020, b"Acme-ro"),
            (".bss", 8, 3, 0x2000_0000, b"\0" * 8), (".comment", 1, 0, 0, b"GCC")]
    t = run(tmp_path, build_elf([], sections=secs, phdrs=False))
    assert images(t) == {"image_08000000-08000027.bin": b"code" * 8 + b"Acme-ro"}


def test_overlapping_segments_are_reported_later_wins(tmp_path):
    t = run(tmp_path, build_elf([(0x100, 0x100, b"AAAAAAAA"), (0x104, 0x104, b"BBBBBBBB")]))
    assert images(t) == {"image_00000100-0000010c.bin": b"AAAABBBBBBBB"}
    assert t.nodes[0].meta["format_info"]["flash_overlaps"] == 1


def test_kernels_and_hosted_markers_are_left_alone(tmp_path):
    seg = [(0x1000, 0x1000, b"x" * 64)]
    for name, kw in {"interp": {"extra_phdrs": (3,)}, "dynamic": {"extra_phdrs": (2,)},
                     "gnu-stack": {"extra_phdrs": (0x6474E551,)}, "linux-abi": {"osabi": 3}, "dyn": {"etype": 3},
                     "rel": {"etype": 1}, "kernel": {"sections": [(".init.text", 1, 6, 0x1000, b"y")]}}.items():
        assert not images(run(tmp_path / name, build_elf(seg, **kw))), name


def test_a_static_program_whose_segment_maps_its_own_header_is_not_a_flash_image(tmp_path):
    """RouterOS's /init and an ARM opkg binary: ET_EXEC, static, no PT_GNU_STACK, the text segment loaded from file
    offset 0 (it maps the ELF header) at 0x400000 / 0x8000. Not flash: the "image" would be an ELF again."""
    for big, base, machine in ((True, 0x400000, 8), (False, 0x8000, 40)):
        e = ">" if big else "<"
        body = b"Acme static init " * 40
        size = 52 + 32 + len(body)
        head = (b"\x7fELF\x01" + (b"\x02" if big else b"\x01") + b"\x01\x00" + bytes(8)
                + struct.pack(e + "HHIIIIIHHHHHH", 2, machine, 1, base + 84, 52, 0, 0, 52, 32, 1, 40, 0, 0))
        ph = struct.pack(e + "8I", 1, 0, base, base, size, size, 5, 0x1000)
        t = run(tmp_path / hex(base), head + ph + body, "init")
        assert not images(t), hex(base)


# -- hostile input -------------------------------------------------------------------------------------------------

def test_truncated_and_damaged_elfs(tmp_path):
    good = build_elf([(0x1000, 0x1000, b"Acme boot code " * 10), (0x9000, 0x9000, b"cal " * 8)])
    t = run(tmp_path / "a", good[:280])  # cut inside the second segment
    assert list(images(t)) == ["image_00001000-00001096.bin"]
    assert any("past the end" in w for w in t.nodes[0].meta["warnings"])
    t = run(tmp_path / "b", good[:60])  # headers cut off
    assert not images(t)
    # an absurd file size and offset in a program header: skipped, never read
    bad = bytearray(good)
    struct.pack_into("<I", bad, 52 + 4, 0xFFFFFF00)  # p_offset of the first segment
    assert list(images(run(tmp_path / "c", bytes(bad)))) == ["image_00009000-00009020.bin"]
    bad = bytearray(good)
    struct.pack_into("<I", bad, 52 + 16, 0xFFFFFF00)  # p_filesz of the first segment
    t = run(tmp_path / "d", bytes(bad))
    assert images(t) == {"image_00009000-00009020.bin": b"cal " * 8}
    # a program-header count that cannot fit
    bad = bytearray(good)
    struct.pack_into("<H", bad, 44, 0xFFFF)
    assert not images(run(tmp_path / "e", bytes(bad)))


def test_far_apart_segments_do_not_become_a_huge_image(tmp_path):
    t = run(tmp_path, build_elf([(0x0, 0x0, b"low" * 50), (0xF000_0000, 0xF000_0000, b"high" * 50)]))
    assert sorted(images(t)) == ["image_00000000-00000096.bin", "image_f0000000-f00000c8.bin"]
