"""Which kernel modules are the kernel's own: in-tree names per series, the intree flag, licence, install dir."""

from __future__ import annotations

from firmbom.analyze.detectors.binary_meta import module_kind
from firmbom.vulns.kernel.kbuild import in_kernel_tree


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
    # ... a presumption only: the kernel tree builds no such module, so a project's banner inside it (Ralink's
    # "Raeth %s" v3.1 in raeth.ko on 2.6.36) still names that project
    from firmbom.analyze.detectors.binary_meta import built_by_kernel_tree
    raeth = _ef(name="raeth", license="GPL", vermagic="2.6.36 mod_unload MIPS32_R2 32BIT ")
    assert module_kind(raeth, "lib/modules/kmdir/kernel/drivers/net/raeth/raeth.ko") == "kernel"
    assert not built_by_kernel_tree(raeth, "lib/modules/kmdir/kernel/drivers/net/raeth/raeth.ko")


def test_renamed_copy_of_a_mainline_module_is_the_kernels():
    """MikroTik builds bridge2.ko, vxlan2.ko and fp_usbnet.ko in its tree (intree=Y): mainline's bridge, vxlan and
    usbnet with their own version constants ("2.3", "0.1", "22-Dec-2011")."""
    vm = "5.6.3 mod_unload MIPS32_R2 32BIT "
    for name, version in (("bridge2", "2.3"), ("vxlan2", "0.1"), ("fp_usbnet", "22-Dec-2011")):
        assert module_kind(_ef(intree="Y", name=name, license="GPL", version=version, vermagic=vm),
                           f"lib/modules/5.6.3/net/{name}.ko") == "kernel", name
    # a kernel naming prefix is no vendor's: the xtables TLS match is not net/tls's tls.ko
    assert module_kind(_ef(intree="Y", name="xt_tls", license="GPL", author="Nils Andreas Svee", vermagic=vm),
                       "lib/modules/5.6.3/net/netfilter/xt_tls.ko") == "other"
    # unflagged, a renamed module is out-of-tree code like any other
    assert module_kind(_ef(name="bridge2", license="GPL", version="2.3", vermagic=vm),
                       "lib/modules/5.6.3/net/bridge2.ko") == "versioned"


def test_proprietary_and_versioned_modules():
    assert module_kind(_ef(intree="Y", name="gpio", license="Proprietary", vermagic="4.14.54 SMP"),
                       "lib/modules/4.14.54/kernel/drivers/gpio.ko") != "kernel"
    assert module_kind(_ef(name="ipt_NETFLOW", license="GPL", version="2.4", author="<abc@openwall.com>",
                           vermagic="4.14.54-UBNT SMP mod_unload"), "lib/modules/4.14.54-UBNT/extra/ipt_NETFLOW.ko") \
        == "versioned"
