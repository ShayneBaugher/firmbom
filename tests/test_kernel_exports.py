"""Kernel export evidence: reading the build structure, reading the tables out of an image, and the rules."""

import json
import lzma
import struct
from pathlib import Path

import firmbom.vulns.kexports as kexports
from firmbom.analyze.detectors.kernel_exports import elf_section, kernel_names, module_record, stem
from firmbom.applic.checks.kernel_exports import Kernel
from firmbom.applic.model import Facts
from firmbom.vulns.db import build, open_db
from firmbom.vulns.kexports import exports_of, from_tree, needs_from_kconfig
from firmbom.vulns.match import Subject, match_all

SRC = '''
int acme_a(void) { return 0; }
EXPORT_SYMBOL(acme_a);
EXPORT_SYMBOL_GPL(acme_b);
#ifdef CONFIG_ACME_DEBUG
EXPORT_SYMBOL(acme_dbg);
# if 1
EXPORT_SYMBOL_NS_GPL(acme_deep, ACME);
# endif
#endif
EXPORT_SYMBOL_NS(acme_ns, ACME);
EXPORT_SYMBOL(acme_##generated);
'''


def test_exports_outside_and_inside_conditionals():
    top, more = exports_of(SRC)
    assert top == ["acme_a", "acme_b", "acme_ns"] and more == ["acme_dbg", "acme_deep"]


def _tree():
    two = "EXPORT_SYMBOL(%s_a);\nEXPORT_SYMBOL(%s_b);\n"
    files = [
        ("Makefile", "obj-y += lib/ fs/ drivers/ net/\n"),
        ("lib/Makefile", "obj-y += core.o\nobj-$(CONFIG_ACME_CRC) += acmecrc.o\nobj-$(CONFIG_ACME_ZIP) += acmezip.o\n"
                         "lib-y += helper.o\n"),
        ("lib/core.c", two % ("core", "core")),
        ("lib/acmecrc.c", two % ("acmecrc", "acmecrc")),
        ("lib/acmezip.c", two % ("acmezip", "acmezip")),
        ("lib/helper.c", two % ("helper", "helper")),
        ("fs/Makefile", "obj-$(CONFIG_ACME_FS) += acmefs/\nobj-$(CONFIG_OTHER_FS) += otherfs/\n"),
        ("fs/acmefs/Makefile", "obj-$(CONFIG_ACME_FS) += acmefs.o\nacmefs-y := super.o inode.o\n"
                               "acmefs-$(CONFIG_ACME_FS_XATTR) += xattr.o\n"),
        ("fs/acmefs/super.c", "int x;\n"),
        ("fs/acmefs/inode.c", "int x;\n"),
        ("fs/acmefs/xattr.c", "int x;\n"),
        ("fs/otherfs/Makefile", "obj-$(CONFIG_OTHER_FS) += otherfs.o\notherfs-y := main.o api.o\n"),
        ("fs/otherfs/main.c", "int x;\n"),
        ("fs/otherfs/api.c", two % ("otherfs", "otherfs")),
        ("drivers/Makefile", "obj-y += acmebus/\nobj-$(CONFIG_ACME_NET) += acmenet/\n"
                             "obj-$(subst m,y,$(CONFIG_ACME_ODD)) += odd/\n"),
        ("drivers/acmebus/Makefile", "obj-y += bus.o\nobj-$(CONFIG_ACME_BUS_PCI) += pci.o\n"
                                     "ifdef CONFIG_ACME_BUS_EXTRA\nobj-y += extra.o\nendif\n"),
        ("drivers/acmebus/bus.c", two % ("acmebus", "acmebus")),
        ("drivers/acmebus/pci.c", "int x;\n"),
        ("drivers/acmebus/extra.c", two % ("acmeextra", "acmeextra")),
        ("drivers/acmenet/Makefile", "obj-$(CONFIG_ACME_NET) += acmenet.o\nacmenet-objs := main.o $(acmenet-y)\n"),
        ("drivers/acmenet/main.c", "int x;\n"),
        ("net/Makefile", "obj-$(CONFIG_ACME_PROTO) += acmeproto.o\nobj-y += sock.o\n"),
        ("net/acmeproto.c", "int x;\n"),
        ("net/sock.c", two % ("sock", "sock")),
        ("lib/Kconfig", "config ACME_CRC\n\ttristate \"crc\"\n\nconfig ACME_ZIP\n\ttristate\n\tselect ACME_CRC if X\n"),
        ("fs/Kconfig", "config ACME_FS\n\ttristate \"acme fs\"\n\tdepends on BLOCK && ACME_ZIP\n\tselect ACME_CRC\n"
                       "\thelp\n\t  select NOTHING\n\nconfig OTHER_FS\n\ttristate\n\tdepends on A || B\n"),
        ("net/Kconfig", "config ACME_PROTO\n\ttristate\n\tselect ACME_CRC\n"),
        ("arch/x/Kconfig", "config ACME_PROTO\n\ttristate\n\tselect ACME_CRC\n\tselect ONLY_HERE\n"),
        ("tools/Makefile", "obj-y += never.o\n"),
    ]
    return from_tree(files)


def test_build_structure_from_makefiles():
    t = _tree()
    assert t["exports"]["lib/core.c"] == {"top": ["core_a", "core_b"]} and "fs/acmefs/super.c" not in t["exports"]
    assert t["members"]["fs/acmefs/inode.o"] == ["fs/acmefs/acmefs.o"]
    assert t["always"]["fs/acmefs/acmefs.o"] == ["fs/acmefs/inode.o", "fs/acmefs/super.o"]  # not the xattr member
    assert t["objy"]["lib/"] == ["lib/core.o"]  # lib-y objects may be dropped by the linker: no witness
    assert t["objy"]["drivers/acmebus/"] == ["drivers/acmebus/bus.o"]  # extra.o sits inside an ifdef
    assert t["listed"]["fs/acmefs/acmefs.o"] == [["ACME_FS", "fs/acmefs/"]]
    assert t["listed"]["lib/helper.o"] == [["lib:y", "lib/"]]
    assert t["dirs"]["fs/acmefs/"] == ["fs/"]
    # a computed line: what it builds, and its directory, decide nothing
    assert "drivers/odd/" in t["direct"] and "drivers/" in t["direct"]
    assert "drivers/acmenet/main.o" in t["opaque"] and "drivers/acmenet/" in t["direct"]
    assert not any(k.startswith("tools/") for k in t["listed"])


def test_needs_from_kconfig():
    n = _tree()["needs"]
    assert n["ACME_FS"] == ["ACME_CRC", "ACME_ZIP", "BLOCK"]  # depends terms and the unconditional select
    assert "ACME_ZIP" not in n  # "select ... if" is conditional
    assert "OTHER_FS" not in n  # "A || B" is not a need for either
    assert n["ACME_PROTO"] == ["ACME_CRC"]  # defined twice: only what both definitions say
    assert needs_from_kconfig(["config A\n\tbool\n\tselect A\n"]) == {}


def _kernel(names, mod_names=(), stems=()):
    return Kernel(list(names), list(mod_names), set(stems), _tree())


BASE = ["core_a", "core_b", "acmebus_a", "acmebus_b", "sock_a", "sock_b"]


def test_rules():
    k = _kernel(BASE)
    # file: its own unconditional exports are nowhere
    assert "none of its 2 exported symbols" in k.absent("lib/acmecrc.c")
    assert k.absent("lib/core.c") is None and k.present("lib/core.c") == "core_a"
    # composite: otherfs always includes api.c, whose exports are nowhere
    assert "is built only as part of fs/otherfs/otherfs always includes fs/otherfs/api.c" in k.absent("fs/otherfs/main.c")
    # option: acmefs needs ACME_CRC, whose only object is missing from a built directory; no acmefs module shipped
    why = k.absent("fs/acmefs/inode.c")
    assert "built only with CONFIG_ACME_FS (as acmefs)" in why and "it needs CONFIG_ACME_CRC" in why
    assert "lib/acmecrc.c: none of its 2 exported symbols" in why and "ships no module acmefs" in why
    assert k.absent("fs/acmefs/xattr.c")  # a conditional member of the same composite
    # ... but the module may be shipped: then nothing is shown
    assert _kernel(BASE, stems={"acmefs"}).absent("fs/acmefs/inode.c") is None
    assert _kernel(BASE, stems={"acmefs_core"}).absent("fs/acmefs/inode.c") is None  # a related name is enough
    # a module that exports the witness's names: the option may be a module, and the file rule sees them
    k2 = _kernel(BASE, mod_names=["acmecrc_a"])
    assert k2.absent("lib/acmecrc.c") is None
    assert k2.absent("fs/acmefs/inode.c")  # ACME_CRC is still not built in; acmefs is still not shipped
    # the option rule on a plain object
    assert "CONFIG_ACME_PROTO" in k.absent("net/acmeproto.c")
    # nothing known about pci.c: its option has no witness
    assert k.absent("drivers/acmebus/pci.c") is None
    # computed Makefile lines: undecided
    assert k.absent("drivers/acmenet/main.c") is None


def test_directory_rule_and_tail_merged_names():
    # bus.o is always built in drivers/acmebus/; when its exports are missing the directory was not entered
    k = _kernel(["core_a", "core_b", "sock_a", "sock_b"])
    assert "drivers/acmebus/ is not built, since it always builds drivers/acmebus/bus.c" in k.absent("drivers/acmebus/pci.c")
    # a linker stores "sock_a" only as the tail of "acme_sock_a": still present
    k = _kernel(["core_a", "core_b", "xx_acmebus_a", "acmebus_b", "sock_a", "sock_b"])
    assert k.present("drivers/acmebus/bus.c") == "acmebus_a" and k.absent("drivers/acmebus/pci.c") is None


def test_whole_table_measure():
    k = _kernel(BASE)
    assert k.whole() == (1.0, 3)
    assert _kernel(["core_a", "acmebus_a", "sock_a"]).whole()[0] == 0.5  # a trimmed table: half the names gone


def _elf_module(names: bytes, with_sections=True) -> bytes:
    shstr = b"\x00__ksymtab_strings\x00.modinfo\x00.shstrtab\x00"
    modinfo = b"license=GPL\x00name=acme-mod\x00vermagic=6.1.55 SMP mod_unload\x00"
    body = names + modinfo + shstr
    off_names, off_mod, off_str = 52, 52 + len(names), 52 + len(names) + len(modinfo)
    shoff = 52 + len(body)

    def sh(name, off, size):
        return struct.pack("<IIIIIIIIII", name, 3, 0, 0, off, size, 0, 0, 1, 0)

    hdr = b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + struct.pack("<HHIIIIIHHHHHH", 1, 8, 1, 0, 0, shoff if with_sections else 0,
                                                              0, 52, 0, 0, 40, 4 if with_sections else 0, 3)
    secs = sh(0, 0, 0) + sh(1, off_names, len(names)) + sh(19, off_mod, len(modinfo)) + sh(28, off_str, len(shstr))
    return hdr + body + (secs if with_sections else b"")


def test_reading_tables_out_of_an_image():
    run = b"".join(b"acme_sym_%03d\x00" % i for i in range(700))
    img = b"\x00" * 100 + b"Linux version 6.1.55 (builder@acme) #1\n\x00" + b"junk\x00\x01\x02" + run + b"\xff" * 50
    v, names = kernel_names(img)
    assert v == "6.1.55" and len(names) == 700 and names[0] == "acme_sym_000"
    assert kernel_names(run) == (None, [])  # no kernel banner
    assert kernel_names(b"Linux version 6.1.55\x00" + b"a_b\x00" * 10)[1] == []  # a few strings are not a table
    mod = _elf_module(b"acme_export_one\x00acme_export_two\x00")
    assert elf_section(mod, b"__ksymtab_strings") == b"acme_export_one\x00acme_export_two\x00"
    assert elf_section(mod, b".nope") == b"" and elf_section(b"\x7fELF" + b"\x00" * 10, b"x") is None
    rec = module_record(mod)
    assert rec["version"] == "6.1.55" and rec["name"] == "acme-mod" and rec["names"] == {"acme_export_one", "acme_export_two"}
    # no section table left: every identifier counts as possibly exported (never fewer names than the truth)
    assert "acme_export_one" in module_record(_elf_module(b"acme_export_one\x00", with_sections=False))["names"]
    assert module_record(b"\x7fELF" + b"\x00" * 100) is None
    assert stem("/lib/modules/6.1.55/acme-mod.ko") == "acme_mod" and stem("x/acme.ko.xz") == "acme"


def _db(tmp_path: Path):
    nvd = tmp_path / "nvd.json.xz"

    def item(cid, files):
        return {"id": cid, "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "acme"}],
                "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.8,
                                                                              "baseSeverity": "HIGH"}}]},
                "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True,
                                                             "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                                                             "versionStartIncluding": "5.0",
                                                             "versionEndExcluding": "6.1.60"}]}]}],
                "affected": [{"source": "x", "affectedData": [{"vendor": "Linux", "product": "Linux",
                                                               "programFiles": files}]}]}
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"cve_items": [item("CVE-2099-2001", ["fs/acmefs/inode.c", "fs/acmefs/acmefs.h"]),
                                 item("CVE-2099-2002", ["lib/core.c"]),
                                 item("CVE-2099-2003", ["drivers/acmebus/pci.c"]),
                                 item("CVE-2099-2004", ["include/linux/acme.h"])]}, f)
    db = tmp_path / "v.sqlite"
    build(db, nvd=[nvd])
    return open_db(db)


SUBS = [Subject("k", "linux_kernel", "6.1.55", None, "cpe:2.3:o:linux:linux_kernel:6.1.55:*:*:*:*:*:*:*")]


def _facts(names, modules=True, version="6.1.55"):
    f = Facts()
    f.kernel_symbols = [{"location": "img/vmlinux", "version": version, "names": names}]
    if modules:
        f.kernel_module_files = {"count": 1, "versions": ["6.1.55"], "stems": ["acme_other"], "names": ["other_sym"]}
    return f


def test_check_end_to_end(tmp_path: Path, monkeypatch):
    tree = _tree()
    monkeypatch.setattr(kexports, "load", lambda: {"6.1": tree})
    monkeypatch.setattr("firmbom.applic.checks.kernel_exports.MIN_TABLE", 4)
    monkeypatch.setattr("firmbom.applic.checks.kernel_exports.MIN_WHOLE_FILES", 3)
    con = _db(tmp_path)

    def run(facts, mode="all"):
        r = match_all(con, SUBS, applicability=mode, facts=facts)
        return {f["id"]: next((s for s in f.get("applicability", []) if s["check"] == "kernel-exports"), None)
                for f in r["findings"]}, r

    st, r = run(_facts(BASE))
    assert st["CVE-2099-2001"]["result"] == "does_not_apply" and st["CVE-2099-2001"]["justification"] == "code_not_present"
    assert ["kernel", "img/vmlinux"] in st["CVE-2099-2001"]["evidence"]
    assert st["CVE-2099-2002"]["result"] == "applies" and "core_a" in st["CVE-2099-2002"]["detail"]
    assert st["CVE-2099-2003"]["result"] == "unknown"
    assert st["CVE-2099-2004"]["result"] == "unknown" and "header files only" in st["CVE-2099-2004"]["detail"]
    assert r["summary"]["applicability"]["ruled_out"] == {"kernel-exports": 1} and r["summary"]["not_affected"] == 1
    # the default mode does not run it
    assert all(v is None for v in run(_facts(BASE), "config")[0].values())
    # preconditions: each failure leaves every finding unknown, and says why
    st, _ = run(_facts(BASE, modules=False))
    assert {s["result"] for s in st.values()} == {"unknown"} and "no module built for this kernel" in st["CVE-2099-2001"]["detail"]
    st, _ = run(_facts(["core_a", "acmebus_a", "sock_a", "zz_a"]))
    assert {s["result"] for s in st.values()} == {"unknown"} and "looks trimmed" in st["CVE-2099-2001"]["detail"]
    st, _ = run(_facts(BASE[:2]))
    assert "has only 2 names" in st["CVE-2099-2001"]["detail"]
    # a table of another kernel release says nothing about this kernel
    assert all(v is None for v in run(_facts(BASE, version="6.1.5"))[0].values())
