"""Layout and toolchain evidence (I8): the kernel release named by /lib/modules, /boot and module vermagic; clang and
rustc from .comment; ARM build attributes; rustc commits; Buildroot's release file. The rootfs trees are invented
(Acme) and built at run time."""

from __future__ import annotations

import io
import json
import struct
import tarfile
from pathlib import Path

from firmbom.analyze.elf import _uleb
from firmbom.scan import scan, write_outputs

HEX40 = "82e1608df3b1f8e0a5f0c8a9d7e6b5c4d3e2f1a0"


def _tar(path: Path, files: dict[str, bytes]) -> None:
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))


def _elf(sections: dict[str, bytes], machine: int = 183) -> bytes:
    """A little-endian ELF64 relocatable holding the named sections, with its section header table."""
    shstr = b"\0"
    names: dict[str, int] = {}
    for name in [".shstrtab", *sections]:
        names[name] = len(shstr)
        shstr += name.encode() + b"\0"
    blobs = [(".shstrtab", shstr)] + list(sections.items())
    body = bytearray()
    offs: dict[str, int] = {}
    for name, data in blobs:
        offs[name] = 64 + len(body)
        body += data
    body += b"\0" * ((-(64 + len(body))) % 8)
    shoff = 64 + len(body)
    shdrs = [struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    for name, data in blobs:
        shdrs.append(struct.pack("<IIQQQQIIQQ", names[name], 3 if name == ".shstrtab" else 1, 0, 0,
                                 offs[name], len(data), 0, 0, 1, 0))
    ehdr = (b"\x7fELF\x02\x01\x01" + bytes(9)
            + struct.pack("<HHIQQQIHHHHHH", 1, machine, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(shdrs), 1))
    return ehdr + bytes(body) + b"".join(shdrs)


def _ko(vermagic: str, name: str, author: str | None = None) -> bytes:
    """A loadable module: .modinfo (vermagic, name, licence, author) and the .gnu.linkonce.this_module section."""
    info = f"vermagic={vermagic}\0name={name}\0license=GPL\0".encode()
    if author:
        info += f"author={author}\0".encode()
    return _elf({".modinfo": info, ".gnu.linkonce.this_module": bytes(64)})


def _uleb_bytes(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _arm_attributes() -> bytes:
    """aeabi Tag_File: Tag_CPU_arch v7, Tag_CPU_name "Cortex-A9", Tag_CPU_arch_profile 'A', Tag_ABI_VFP_args 1,
    Tag_compatibility gnu."""
    attrs = (_uleb_bytes(6) + _uleb_bytes(10)
             + _uleb_bytes(5) + b"Cortex-A9\0"
             + _uleb_bytes(7) + _uleb_bytes(0x41)
             + _uleb_bytes(28) + _uleb_bytes(1)
             + _uleb_bytes(32) + _uleb_bytes(0) + b"gnu\0")
    tag_file = bytes([1]) + struct.pack("<I", 5 + len(attrs)) + attrs
    sub = struct.pack("<I", 4 + 6 + len(tag_file)) + b"aeabi\0" + tag_file
    return b"A" + sub


def _kernel(scan_result):
    return [c for c in scan_result.components if c.name == "linux_kernel"]


def test_uleb_round_trip():
    for n in (0, 1, 127, 128, 300, 65535, 2 ** 31):
        enc = _uleb_bytes(n)
        assert _uleb(enc, 0, len(enc)) == (n, len(enc))
    assert _uleb(b"\x80\x80", 0, 2) == (None, 2)


def test_kernel_release_agrees_across_module_tree_boot_files_and_vermagic(tmp_path: Path):
    img = tmp_path / "fw.tar"
    _tar(img, {
        "/lib/modules/6.1.23/modules.dep": b"extra/acme_net.ko:\n",
        "/lib/modules/6.1.23/modules.builtin": b"kernel/drivers/acme/acme_core.ko\n",
        "/lib/modules/6.1.23/extra/acme_net.ko": _ko("6.1.23 SMP preempt mod_unload aarch64", "acme_net"),
        "/boot/config-6.1.23": b"# Linux/arm64 6.1.23 Kernel Configuration\nCONFIG_MODULES=y\n",
        "/boot/System.map-6.1.23": b"ffff000008010000 T _text\n",
        "/boot/vmlinuz-6.1.23": b"\0" * 64,
    })
    r = scan(img, tmp_path / "w", isolate=False)
    ks = _kernel(r)
    assert [c.version for c in ks] == ["6.1.23"]
    k = ks[0]
    methods = {e.method for e in k.evidence}
    assert {"fs:kernel-module-dir", "fs:kernel-boot-config", "fs:kernel-system-map", "fs:kernel-image",
            "elf:vermagic"} <= methods
    assert k.properties["firmbom:kernel_vermagic_flags"] == "SMP preempt mod_unload (1)"
    assert k.properties["firmbom:kernel_module_dir"].endswith("/lib/modules/6.1.23")
    assert "firmbom:kernel_release_alternatives" not in k.properties


def test_boot_files_alone_name_the_release(tmp_path: Path):
    img = tmp_path / "fw.tar"
    _tar(img, {"/boot/vmlinuz-5.10.110-acme": b"\0" * 64,
               "/boot/System.map-5.10.110-acme": b"ffff000008010000 T _text\n"})
    r = scan(img, tmp_path / "w", isolate=False)
    ks = _kernel(r)
    assert [c.version for c in ks] == ["5.10.110-acme"]
    assert {e.method for e in ks[0].evidence} == {"fs:kernel-image", "fs:kernel-system-map"}


def test_conflicting_module_trees_are_all_recorded_not_chosen(tmp_path: Path):
    img = tmp_path / "fw.tar"
    _tar(img, {
        "/lib/modules/6.1.23/extra/acme_net.ko": _ko("6.1.23 SMP preempt mod_unload aarch64", "acme_net"),
        "/lib/modules/5.15.90/extra/acme_old.ko": _ko("5.15.90 SMP mod_unload aarch64", "acme_old"),
    })
    r = scan(img, tmp_path / "w", isolate=False)
    ks = _kernel(r)
    # the module-signature sighting stays versionless beside them (it names no release); the two releases stay apart
    assert sorted(c.version for c in ks if c.version) == ["5.15.90", "6.1.23"]
    by = {c.version: c for c in ks if c.version}
    assert by["6.1.23"].properties["firmbom:kernel_release_alternatives"] == "5.15.90"
    assert by["5.15.90"].properties["firmbom:kernel_release_alternatives"] == "6.1.23"
    assert by["6.1.23"].properties["firmbom:kernel_vermagic_flags"] == "SMP preempt mod_unload (1)"
    assert by["5.15.90"].properties["firmbom:kernel_vermagic_flags"] == "SMP mod_unload (1)"
    assert "none is chosen" in by["6.1.23"].properties["firmbom:kernel_release_findings"]


def test_module_built_for_another_release_is_a_finding_not_a_rival_kernel(tmp_path: Path):
    img = tmp_path / "fw.tar"
    # an author makes it an out-of-tree module (a GPL module without one is taken as in-tree, by binary_meta's rule)
    _tar(img, {"/lib/modules/4.9.152/fixmod.ko": _ko("6.1.0 SMP preempt mod_unload aarch64", "fixmod", "Acme Devices")})
    r = scan(img, tmp_path / "w", isolate=False)
    ks = _kernel(r)
    assert sorted(c.version for c in ks if c.version) == ["4.9.152"]
    k = next(c for c in ks if c.version == "4.9.152")
    assert k.properties["firmbom:kernel_vermagic_mismatch"].startswith("module vermagic names 6.1.0 (1 module(s))")


def test_toolchain_facts_arm_attributes_rustc_and_clang(tmp_path: Path):
    img = tmp_path / "fw.tar"
    _tar(img, {
        "/usr/lib/acme/libacme.so": _elf({".comment": b"\0Ubuntu clang version 14.0.6-2\0"}),
        "/usr/lib/acme/libarm.so": _elf({".ARM.attributes": _arm_attributes()}, machine=40),
        "/usr/bin/acme-rs": _elf({".comment": b"\0rustc version 1.75.0 (82e1608df 2023-12-21)\0",
                                  ".rodata": b"/rustc/" + HEX40.encode() + b"/library/core/src/panicking.rs\0"}),
    })
    r = scan(img, tmp_path / "w", isolate=False)
    t = r.toolchain
    assert t["compiler_comments"] == {"Ubuntu clang version 14.0.6-2": 1,
                                      "rustc version 1.75.0 (82e1608df 2023-12-21)": 1}
    assert t["rustc_commits"] == [HEX40]
    arm = t["arm_build_attributes"]
    assert arm["cpu_arch"] == {"v7": 1}
    assert arm["cpu_name"] == {"Cortex-A9": 1}
    assert arm["cpu_arch_profile"] == {"application": 1}
    assert arm["abi_vfp_args"] == {"VFP (hard-float)": 1}
    assert arm["compatibility"] == {"gnu": 1}
    # clang and rustc are sightings the composer attaches to the components of the files they built
    compilers = {c.properties.get("firmbom:compiler") for c in r.components}
    assert {"clang 14.0.6", "rustc 1.75.0"} <= compilers
    out = tmp_path / "out"
    write_outputs(r, out, ["json"])
    doc = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    assert doc["toolchain"]["rustc_commits"] == [HEX40]


def test_buildroot_release_file_names_the_build_system(tmp_path: Path):
    img = tmp_path / "fw.tar"
    _tar(img, {"/etc/buildroot_version": b"2024.02.1\n", "/usr/bin/acme": b"\x00" * 16})
    r = scan(img, tmp_path / "w", isolate=False)
    br = [c for c in r.components if c.name == "buildroot"]
    assert [c.version for c in br] == ["2024.02.1"]
    assert br[0].cpe and "buildroot:buildroot" in br[0].cpe
    assert any(e.method == "fs:buildroot-version" for e in br[0].evidence)
