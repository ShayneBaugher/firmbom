"""Shared libraries a component needs that the image does not ship."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar


def elf_needing(*libs: str, soname: str | None = None) -> bytes:
    """ELF64 shared object whose .dynamic lists DT_NEEDED ``libs`` (and DT_SONAME) against .dynstr."""
    dynstr = b"\x00"
    entries = []
    for lib in libs:
        entries.append((1, len(dynstr)))
        dynstr += lib.encode() + b"\x00"
    if soname:
        entries.append((14, len(dynstr)))
        dynstr += soname.encode() + b"\x00"
    dynamic = b"".join(struct.pack("<QQ", t, v) for t, v in entries) + struct.pack("<QQ", 0, 0)
    shstr = b"\x00.dynstr\x00.dynamic\x00.shstrtab\x00"
    off_str = 64
    off_dyn = off_str + len(dynstr)
    off_dyn += (-off_dyn) % 8
    off_shs = off_dyn + len(dynamic)
    off_sh = off_shs + len(shstr)
    off_sh += (-off_sh) % 8
    ehdr = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, off_sh, 0, 64, 56, 0,
                                                             64, 4, 3)
    sh = bytes(64)
    sh += struct.pack("<IIQQQQIIQQ", 1, 3, 2, 0, off_str, len(dynstr), 0, 0, 1, 0)
    sh += struct.pack("<IIQQQQIIQQ", 9, 6, 3, 0, off_dyn, len(dynamic), 1, 0, 8, 16)
    sh += struct.pack("<IIQQQQIIQQ", 18, 3, 0, 0, off_shs, len(shstr), 0, 0, 1, 0)
    body = ehdr + dynstr
    body += bytes(off_dyn - len(body)) + dynamic + shstr
    body += bytes(off_sh - len(body))
    return body + sh + bytes(512)


def test_unresolved_needed(tmp_path: Path):
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/usr/bin/acme-app": elf_needing("libacmeplat.so.1", "libz.so.1"),
               "/usr/lib/libz.so.1": elf_needing(soname="libz.so.1") + b"deflate 1.3.1 Copyright 1995-2024 "
                                                                       b"Jean-loup Gailly and Mark Adler\x00"})
    r = scan(img, tmp_path / "w", isolate=False)
    app = next(c for c in r.components if any(f.endswith("/acme-app") for f in c.files))
    assert app.properties.get("firmbom:unresolved_needed") == "libacmeplat.so.1", app.properties
    z = next(c for c in r.components if any(f.endswith("/libz.so.1") for f in c.files))
    assert "firmbom:unresolved_needed" not in z.properties


def test_needed_library_in_another_partition_is_an_edge(tmp_path: Path):
    """A vendor partition image links a library the system partition ships."""
    vend = tmp_path / "vendor.img"
    _tar(vend, {"/bin/acme-hal": elf_needing("libz.so.1")})
    img = tmp_path / "dev.tar"
    _tar(img, {"/vendor.img": vend.read_bytes(),
               "/system/lib64/libz.so.1": elf_needing(soname="libz.so.1") + b"deflate 1.3.1 Copyright 1995-2024 "
                                                                         b"Jean-loup Gailly and Mark Adler\x00"})
    r = scan(img, tmp_path / "w", isolate=False)
    hal = next(c for c in r.components if any(f.endswith("/acme-hal") for f in c.files))
    z = next(c for c in r.components if any(f.endswith("/libz.so.1") for f in c.files))
    assert z.bom_ref in r.dependencies.get(hal.bom_ref, []), r.dependencies

def test_project_banner_in_a_program_linked_to_the_project_library(tmp_path: Path):
    """"util-linux 2.39.3" (PACKAGE_STRING, in no public header) in a program that links libmount: the program
    is one of util-linux's own, not a user of the library that merely quotes its version."""
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/usr/bin/acmeeject": elf_needing("libmount.so.1") + b"\x00util-linux 2.39.3\x00" + bytes(64)})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = next(c for c in r.components if any(f.endswith("/acmeeject") for f in c.files)
                 and c.type != "cryptographic-asset")
    assert (owner.name, owner.version) == ("util-linux", "2.39.3"), [(c.name, c.version) for c in r.components]
    assert not any(c.name == "acmeeject" for c in r.components)

def test_member_library_joins_the_build_whose_library_it_links(tmp_path: Path):
    """Two binutils builds in one image: libctf links libbfd-2.42-system.so, so it belongs to that build."""
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/usr/lib/libbfd-2.42-system.so": elf_needing(soname="libbfd-2.42-system.so")
               + b"\x00(GNU Binutils for Acme) 2.42\x00" + bytes(64),
               "/usr/bin/acme-cross-ar": elf_needing("libc.so.6") + b"\x00(GNU Binutils) 2.41.90.20240122\x00" + bytes(64),
               "/usr/lib/libctf.so.0.0.0": elf_needing("libbfd-2.42-system.so", soname="libctf.so.0") + bytes(64)})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = next(c for c in r.components if any(f.endswith("/libctf.so.0.0.0") for f in c.files)
                 and c.type != "cryptographic-asset")
    assert (owner.name, owner.version) == ("binutils", "2.42"), [(c.name, c.version) for c in r.components]