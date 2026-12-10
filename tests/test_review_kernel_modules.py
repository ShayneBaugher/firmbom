"""Kernel modules whose .modinfo carries no vermagic (OpenWrt strips it) sit in /lib/modules/<release>/: the kernel
component that lists them takes the release the module tree names, so one kernel component carries the version and
the modules. The rootfs trees are invented and built at run time."""

from __future__ import annotations

import io
import struct
import tarfile
from pathlib import Path

from firmbom.scan import scan


def _tar(path: Path, files: dict[str, bytes]) -> None:
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))


def _elf(sections: dict[str, bytes], machine: int = 40) -> bytes:
    """A little-endian ELF32 relocatable holding the named sections."""
    shstr = b"\0"
    names: dict[str, int] = {}
    for name in [".shstrtab", *sections]:
        names[name] = len(shstr)
        shstr += name.encode() + b"\0"
    blobs = [(".shstrtab", shstr)] + list(sections.items())
    body = bytearray()
    offs: dict[str, int] = {}
    for name, data in blobs:
        offs[name] = 52 + len(body)
        body += data
    body += b"\0" * ((-(52 + len(body))) % 4)
    shoff = 52 + len(body)
    shdrs = [struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    for name, data in blobs:
        shdrs.append(struct.pack("<IIIIIIIIII", names[name], 3 if name == ".shstrtab" else 1, 0, 0,
                                 offs[name], len(data), 0, 0, 1, 0))
    ehdr = (b"\x7fELF\x01\x01\x01" + bytes(9)
            + struct.pack("<HHIIIIIHHHHHH", 1, machine, 1, 0, 0, shoff, 0, 52, 0, 0, 40, len(shdrs), 1))
    return ehdr + bytes(body) + b"".join(shdrs)


def _ko(name: str, vermagic: str | None = None) -> bytes:
    info = b"license=GPL\0depends=\0" + (f"vermagic={vermagic}\0".encode() if vermagic else b"")
    return _elf({".modinfo": info + f"name={name}\0".encode(), ".gnu.linkonce.this_module": bytes(64),
                 ".text": name.encode() * 8})


def test_modules_without_vermagic_join_the_release_of_their_module_tree(tmp_path: Path):
    img = tmp_path / "fw.tar"
    _tar(img, {
        "/lib/modules/4.14.99/acme_tables.ko": _ko("acme_tables"),
        "/lib/modules/4.14.99/acme_filter.ko": _ko("acme_filter"),
        "/lib/modules/4.14.99/acme_crc.ko": _ko("acme_crc"),
    })
    r = scan(img, tmp_path / "w", isolate=False)
    ks = [c for c in r.components if c.name == "linux_kernel"]
    assert [c.version for c in ks] == ["4.14.99"]
    assert sorted(f.rsplit("/", 1)[-1] for f in ks[0].files) == ["acme_crc.ko", "acme_filter.ko", "acme_tables.ko"]


def test_crypto_asset_never_owns_a_kernel_module(tmp_path: Path):
    # an in-tree hash module holds SHA-512's round constants: the CBOM entry lists the file, the kernel owns it
    sha512_k = struct.pack(">QQ", 0x428A2F98D728AE22, 0x7137449123EF65CD)
    ko = _elf({".modinfo": b"license=GPL\0depends=\0intree=Y\0name=sha512_generic\0vermagic=5.15.1 SMP mod_unload \0",
               ".gnu.linkonce.this_module": bytes(64), ".rodata": sha512_k * 4})
    img = tmp_path / "fw.tar"
    _tar(img, {"/lib/modules/5.15.1/sha512_generic.ko": ko, "/lib/modules/5.15.1/acme_crc.ko": _ko("acme_crc")})
    r = scan(img, tmp_path / "w", isolate=False)
    sha = [c for c in r.components if c.name == "SHA-512"]
    assert sha and sha[0].type == "cryptographic-asset"
    path = next(f for f in sha[0].files if f.endswith("sha512_generic.ko"))
    owner = next(c for c in r.components if c.bom_ref == r.file_owner[path])
    assert (owner.name, owner.version) == ("linux_kernel", "5.15.1")


def test_two_module_trees_leave_unattributed_modules_unversioned(tmp_path: Path):
    # two releases named by the layout: which one a vermagic-less module belongs to is unknown
    img = tmp_path / "fw.tar"
    _tar(img, {
        "/lib/modules/4.14.99/acme_tables.ko": _ko("acme_tables"),
        "/lib/modules/5.4.10/acme_filter.ko": _ko("acme_filter"),
    })
    r = scan(img, tmp_path / "w", isolate=False)
    ks = [c for c in r.components if c.name == "linux_kernel"]
    owning = [c for c in ks if c.files]
    assert owning and all(not c.version for c in owning)
    assert sorted(c.version for c in ks if c.version) == ["4.14.99", "5.4.10"]
