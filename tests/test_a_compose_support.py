"""Builders for the corpus-A composition tests (test_a_compose_*): small invented ELF files and tar rootfs images.
No tests here."""

from __future__ import annotations

import io
import struct
import tarfile
from pathlib import Path

from firmbom.scan import scan

MUSL_LOADER = "/lib/ld-musl-x86_64.so.1"
GLIBC_LOADER = "/lib64/ld-linux-x86-64.so.2"


def tar(path: Path, files: dict[str, bytes]) -> Path:
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))
    return path


def elf(strings: bytes = b"", interp: str | None = None, rel: bool = False, pad: int = 2048) -> bytes:
    """A little-endian ELF64 x86-64 file: an executable (with a PT_INTERP naming ``interp`` when given) or a
    relocatable object (``rel``), whose .rodata holds ``strings`` as they are given (NUL-separated by the caller),
    after ``pad`` bytes of code-like data."""
    code = bytes((i * 37 + 11) % 256 | 0x80 for i in range(pad))
    secs: list[tuple[str, int, int, bytes]] = []  # name, type, flags, data
    if interp and not rel:
        secs.append((".interp", 1, 2, interp.encode() + b"\0"))
    secs.append((".text", 1, 6, code))
    secs.append((".rodata", 1, 2, b"\0" + strings + b"\0"))
    names = b"\0"
    name_off: dict[str, int] = {}
    for n in [s[0] for s in secs] + [".shstrtab"]:
        name_off[n] = len(names)
        names += n.encode() + b"\0"
    secs.append((".shstrtab", 3, 0, names))
    phnum = 0 if rel else (2 if interp else 1)
    off = 64 + 56 * phnum
    body = b""
    placed: list[tuple[str, int, int, int, int]] = []
    for name, typ, flags, data in secs:
        placed.append((name, typ, flags, off + len(body), len(data)))
        body += data
        body += b"\0" * (-(off + len(body)) % 8)
    shoff = off + len(body)
    total = shoff + 64 * (len(secs) + 1)
    ph = b""
    if not rel:
        if interp:
            io_ = next(p for p in placed if p[0] == ".interp")
            ph += struct.pack("<IIQQQQQQ", 3, 4, io_[3], io_[3], io_[3], io_[4], io_[4], 1)
        ph += struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total, 0x1000)
    sh = bytes(64)
    for name, typ, flags, o, size in placed:
        sh += struct.pack("<IIQQQQIIQQ", name_off[name], typ, flags, o if flags & 2 else 0, o, size, 0, 0, 1, 0)
    ehdr = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 1 if rel else 3, 62, 1, 0, 64 if phnum else 0, shoff, 0, 64, 56 if phnum else 0,
        phnum, 64, len(secs) + 1, len(secs))
    return ehdr + ph + body + sh


def scan_image(tmp_path: Path, files: dict[str, bytes]):
    img = tar(tmp_path / "rootfs.tar", files)
    return scan(img, tmp_path / "work", isolate=False).components


def by_name(comps, name: str) -> list:
    return [c for c in comps if c.name == name]


def owner_of(comps, rel: str):
    """The software components listing a file whose path ends with ``rel``."""
    return [c for c in comps if c.type != "cryptographic-asset" and any(f.endswith(rel) for f in c.files)]
