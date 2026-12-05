"""Which kernel modules are the kernel's own: in-tree names per series, the intree flag, licence, install dir."""

from __future__ import annotations

from firmbom.analyze.detectors.binary_meta import module_kind
from firmbom.vulns.kbuild import in_kernel_tree


def _ef(**mi) -> dict:
    return {"is_kernel_module": True, "modinfo": {k: [v] for k, v in mi.items()}}


def test_flagged_kernel_needs_a_name_the_kernel_builds():
    # MikroTik builds its own drivers in its 5.6 tree: intree=Y, but no kernel Makefile names them
    assert in_kernel_tree("cdc_acm", "5.6.3", True)
    assert in_kernel_tree("cdc-acm", "5.6.3", True)  # module names fold "-" to "_"
    assert not in_kernel_tree("dot1x", "5.6.3", True)
    assert not in_kernel_tree("bridge2", "5.6.3", True)
    assert not in_kernel_tree("cdc_acm", "5.6.3", False)  # unflagged on a flagging kernel: out-of-tree
    # a module the tree gained later (ntfs3, 5.15) backported to an older kernel is still the kernel's
    assert in_kernel_tree("ntfs3", "5.6.3", True)


def test_old_kernel_goes_by_name_alone():
    assert in_kernel_tree("ip_conntrack", "2.6.21", False)
    assert in_kernel_tree("ip_conntrack", "2.6.36.4brcmarm", False)
    assert not in_kernel_tree("ctf", "2.6.36.4brcmarm", False)  # Broadcom's out-of-tree module


def test_unlicensed_module_beside_the_kernel_dir_is_the_vendors():
    # MikroTik ships its own lcd.ko and nf_conntrack_ipv4.ko (mainline names) unlicensed, outside kernel/
    vm = "5.6.3 mod_unload MIPS32_R2 32BIT "
    assert module_kind(_ef(intree="Y", name="lcd", vermagic=vm), "lib/modules/5.6.3/misc/lcd.ko") == "other"
    assert module_kind(_ef(intree="Y", name="nf_conntrack_ipv4", vermagic=vm),
                       "lib/modules/5.6.3/net/netfilter/nf_conntrack_ipv4.ko") == "other"
    # its fat.ko, licence stripped, sits where modules_install puts the kernel's own
    assert module_kind(_ef(intree="Y", name="fat", vermagic=vm), "lib/modules/5.6.3/kernel/fs/fat/fat.ko") == "kernel"
    assert module_kind(_ef(intree="Y", name="sch_sfq", license="GPL", vermagic=vm),
                       "lib/modules/5.6.3/net/sched/sch_sfq.ko") == "kernel"


def test_gpl_without_author_is_kernel_only_before_the_flag():
    # a flagging kernel says which modules are its own: a bare GPL vendor module (MikroTik's btest.ko) is not
    assert module_kind(_ef(intree="Y", name="btest", license="GPL", vermagic="5.6.3 mod_unload"),
                       "lib/modules/5.6.3/misc/btest.ko") == "other"
    assert module_kind(_ef(name="acme_led", license="GPL", vermagic="2.6.21 mod_unload"),
                       "lib/modules/2.6.21/acme_led.ko") == "kernel"


def test_proprietary_and_versioned_modules():
    assert module_kind(_ef(intree="Y", name="gpio", license="Proprietary", vermagic="4.14.54 SMP"),
                       "lib/modules/4.14.54/kernel/drivers/gpio.ko") != "kernel"
    assert module_kind(_ef(name="ipt_NETFLOW", license="GPL", version="2.4", author="<abc@openwall.com>",
                           vermagic="4.14.54-UBNT SMP mod_unload"), "lib/modules/4.14.54-UBNT/extra/ipt_NETFLOW.ko") \
        == "versioned"
