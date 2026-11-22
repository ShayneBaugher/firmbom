"""``.note.android.ident``: the NDK a native library was built with."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.elf import elf_facts
from firmbom.scan import scan

from test_build_paths import _tar


def _elf_with_note(api: int = 21, ndk: bytes = b"r25c", build: bytes = b"9519653") -> bytes:
    desc = struct.pack("<I", api) + ndk.ljust(64, b"\x00") + build.ljust(64, b"\x00")
    note = struct.pack("<III", 8, len(desc), 1) + b"Android\x00" + desc
    shstr = b"\x00.note.android.ident\x00.shstrtab\x00"
    off_note = 64
    off_shs = off_note + len(note)
    off_sh = off_shs + len(shstr)
    off_sh += (-off_sh) % 8
    ehdr = (b"\x7fELF\x02\x01\x01" + bytes(9)
            + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, off_sh, 0, 64, 56, 0, 64, 3, 2))
    sh = bytes(64)
    sh += struct.pack("<IIQQQQIIQQ", 1, 7, 2, 0, off_note, len(note), 0, 0, 4, 0)
    sh += struct.pack("<IIQQQQIIQQ", 21, 3, 0, 0, off_shs, len(shstr), 0, 0, 1, 0)
    body = ehdr + note + shstr
    body += bytes(off_sh - len(body))
    return body + sh + bytes(512)


def test_note_parsed(tmp_path: Path):
    p = tmp_path / "libacme.so"
    p.write_bytes(_elf_with_note())
    ident = elf_facts(p)["android_ident"]
    assert ident == {"api": 21, "ndk": "r25c", "ndk_build": "9519653"}


def test_ndk_is_a_compiler_fact(tmp_path: Path):
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/vendor/lib64/libacmecam.so": _elf_with_note()})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = next(c for c in r.components if any(f.endswith("/libacmecam.so") for f in c.files))
    assert "android-ndk r25c" in owner.properties.get("firmbom:compiler", ""), owner.properties
    assert not any(c.name == "android-ndk" for c in r.components)
