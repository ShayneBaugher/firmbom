"""Kernel configuration VEX: which options build a kernel source file, and kernel CVEs in code a configuration
leaves out marked not affected."""

import json
import lzma
from pathlib import Path

import firmbom.vulns.kernel.kbuild as kbuild
from firmbom.vulns.db import build, open_db
from firmbom.vulns.kernel.kbuild import KernelConfig, cve_not_built, gates_from_tree, not_built, series_for
from firmbom.vulns.match import Subject
from firmbom.applic import match_all

TREE = [
    ("Kbuild", "obj-y += init/\nobj-$(CONFIG_NET) += net/\nobj-y += fs/ drivers/\n"),
    ("fs/Makefile", "obj-y += namei.o \\\n\tread_write.o\nobj-$(CONFIG_ACMEFS) += acmefs/\n"
                    "obj-$(CONFIG_ACMEFS) += acme_common.o\nobj-$(CONFIG_OTHERFS) += acme_common.o\n"),
    ("fs/acmefs/Makefile", "obj-$(CONFIG_ACMEFS) += acmefs.o\nacmefs-y := super.o inode.o\n"
                           "acmefs-$(CONFIG_ACMEFS_XATTR) += xattr.o\n"
                           "ifdef CONFIG_ACMEFS_DEBUG\nacmefs-y += debug.o\nendif\n"),
    ("drivers/Makefile", "obj-$(subst m,y,$(CONFIG_ACME_WIDGET)) += widget/\nobj-$(CONFIG_UNDEFINED_X) += mystery/\n"
                         "obj-$(CONFIG_ACME_GPIO) += gpio-acme.o\nobj-y += gpio-acme.o\n"),
    ("drivers/widget/Makefile", "obj-$(CONFIG_ACME_WIDGET) += widget.o\n"),
    ("net/Makefile", "obj-$(CONFIG_ACME_PROTO) += acmeproto/\n"),
    ("Kconfig", "config NET\n\tbool\nconfig ACMEFS\n\ttristate\nconfig ACMEFS_XATTR\n\tbool\n"
                "menuconfig ACME_WIDGET\n\ttristate\nconfig OTHERFS\n\tbool\nconfig ACME_PROTO\n\tbool\n"
                "config ACME_GPIO\n\tbool\n"),
]


def _data():
    gates, syms = gates_from_tree(TREE)
    return {"6.1": {"gates": gates, "symbols": syms}}


def test_gates_from_makefiles():
    gates, syms = gates_from_tree(TREE)
    assert gates["fs/acmefs/"] == [["ACMEFS"]]
    assert gates["fs/acmefs/xattr.o"] == [["ACMEFS", "ACMEFS_XATTR"]]
    assert "fs/acmefs/super.o" not in gates  # only repeats its directory's gate
    assert gates["fs/acme_common.o"] == [["ACMEFS"], ["OTHERFS"]]  # either option builds it
    assert gates["drivers/widget/"] == [["ACME_WIDGET"]]  # $(subst m,y,...) is the option itself
    assert "drivers/gpio-acme.o" not in gates  # also listed unconditionally
    assert "fs/namei.o" not in gates and "fs/read_write.o" not in gates
    assert gates["net/"] == [["NET"]]
    assert "ACME_WIDGET" in syms and "UNDEFINED_X" not in syms


def test_not_built():
    data = _data()
    cfg = KernelConfig(["NET", "ACMEFS"], ["ACMEFS_XATTR"], "arm64", "6.1.55")
    assert not_built("fs/acmefs/super.c", cfg, data) is None
    assert "CONFIG_ACMEFS_XATTR" in not_built("fs/acmefs/xattr.c", cfg, data)
    # the ifdef is ignored: debug.o is taken as built with acmefs
    assert not_built("fs/acmefs/debug.c", cfg, data) is None
    # absent from the configuration and defined in the series' Kconfig: off
    assert "CONFIG_ACME_WIDGET" in not_built("drivers/widget/widget.c", cfg, data)
    assert "CONFIG_ACME_PROTO" in not_built("net/acmeproto/core.c", cfg, data)
    # an option the series does not define is undecided
    assert not_built("drivers/mystery/x.c", cfg, data) is None
    assert not_built("fs/acme_common.c", cfg, data) is None
    off = KernelConfig(["NET"], [], "arm64", "6.1.55")
    assert "CONFIG_ACMEFS, CONFIG_OTHERFS" in not_built("fs/acme_common.c", off, data)
    assert "architecture x86" in not_built("arch/x86/kvm/x86.c", cfg, data)
    assert not_built("arch/arm64/kernel/setup.c", cfg, data) is None
    assert KernelConfig([], [], "x86_64").arch == "x86"


def test_cve_files():
    data = _data()
    cfg = KernelConfig(["NET", "ACMEFS"], ["ACMEFS_XATTR"], "arm", "6.1.0")
    assert cve_not_built(["fs/acmefs/xattr.c", "fs/acmefs/acmefs.h"], cfg, data)
    assert cve_not_built(["fs/acmefs/xattr.c", "fs/acmefs/super.c"], cfg, data) is None  # one file is built
    assert cve_not_built(["include/linux/acme.h"], cfg, data) is None  # a shared header decides nothing
    assert cve_not_built(["drivers/widget/widget.h"], cfg, data)  # a driver's own header follows its directory
    from firmbom.vulns.kernel.kbuild import shared_headers
    assert shared_headers(["fs/acmefs/xattr.c", "fs/acmefs/acmefs.h"]) == []  # the code's own header
    assert shared_headers(["fs/acmefs/xattr.c", "include/linux/acme.h", "net/x/y.h"]) == \
        ["include/linux/acme.h", "net/x/y.h"]
    assert shared_headers(["drivers/widget/widget.h", "include/linux/w.h"]) == ["include/linux/w.h"]


def test_series_choice():
    data = {s: {} for s in ("4.9", "5.10", "6.1")}
    assert series_for("5.15.30", data) == "5.10"
    assert series_for("6.1.0", data) == "6.1"
    assert series_for("3.18.20", data) == "4.9"
    assert series_for(None, data) == "6.1"


def test_config_record_round_trip():
    from firmbom.analyze.detectors.kernel_config import config_record
    text = ("# Linux/arm64 6.1.55 Kernel Configuration\n" + "".join(f"CONFIG_OPT{i}=y\n" for i in range(25))
            + "CONFIG_ACMEFS=m\n# CONFIG_ACMEFS_XATTR is not set\nCONFIG_CMDLINE=\"\"\n").encode()
    rec = config_record(text, "boot/config")
    cfg = KernelConfig.from_dict(rec)
    assert "ACMEFS" in cfg.enabled and "ACMEFS_XATTR" in cfg.disabled and "CMDLINE" not in cfg.enabled
    assert cfg.arch == "arm64" and cfg.version == "6.1.55"


def test_matcher_marks_kernel_cves(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(kbuild, "_load", _data)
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
        json.dump({"cve_items": [item("CVE-2099-1001", ["fs/acmefs/xattr.c"]),
                                 item("CVE-2099-1002", ["fs/acmefs/super.c"]),
                                 item("CVE-2099-1003", ["arch/x86/kvm/x86.c"]),
                                 # off like 1001, but the fix also changes a shared header: never ruled out
                                 item("CVE-2099-1004", ["fs/acmefs/xattr.c", "include/linux/acme_xattr.h"])]}, f)
    db = tmp_path / "v.sqlite"
    assert build(db, nvd=[nvd])["kfile"] == 5
    con = open_db(db)
    subs = [Subject("k", "linux_kernel", "6.1.55", None, "cpe:2.3:o:linux:linux_kernel:6.1.55:*:*:*:*:*:*:*")]
    cfg = {"location": "boot/config", "version": "6.1.55", "arch": "arm64", "enabled": ["NET", "ACMEFS"],
           "disabled": ["ACMEFS_XATTR"]}
    r = match_all(con, subs, kernel_configs=[cfg])
    state = {f["id"]: (f.get("analysis") or {}).get("justification") for f in r["findings"]}
    assert state == {"CVE-2099-1001": "code_not_present", "CVE-2099-1002": None, "CVE-2099-1003": "code_not_present",
                     "CVE-2099-1004": None}
    step = next(s for f in r["findings"] if f["id"] == "CVE-2099-1004" for s in f.get("applicability") or []
                if s["check"] == "kernel-config")
    assert step["result"] == "unknown" and "shared headers" in step["detail"]
    assert ["hint", "shared-header"] in step["evidence"]
    s = r["summary"]
    assert s["findings"] == 4 and s["not_affected"] == 2 and s["vulnerabilities"] == 2 and s["by_severity"] == {"high": 2}
    # without a configuration every finding stands
    assert match_all(con, subs)["summary"]["vulnerabilities"] == 4
    # a configuration of another kernel (6.1.5 is not 6.1.55) decides nothing
    other = dict(cfg, version="6.1.5")
    assert match_all(con, subs, kernel_configs=[other])["summary"]["vulnerabilities"] == 4
    # a shipped module that is the code (fs/acmefs -> acmefs.ko) keeps the finding: its option is off in the
    # kernel configuration only because it was built out of tree
    withmod = subs + [Subject("m", "kmod-acmefs", "6.1.55", None, None)]
    r2 = match_all(con, withmod, kernel_configs=[cfg])
    st2 = {f["id"]: (f.get("analysis") or {}).get("justification") for f in r2["findings"]}
    assert st2["CVE-2099-1001"] is None and st2["CVE-2099-1002"] is None
    assert st2["CVE-2099-1003"] == "code_not_present"

    # a configuration of another kernel release (a recovery kernel's) rules nothing out for this one
    other = {**cfg, "version": "5.4.0"}
    assert match_all(con, subs, kernel_configs=[other])["summary"]["not_affected"] == 0
    # one that states no release still counts when it is the only kind there is
    assert match_all(con, subs, kernel_configs=[{**cfg, "version": None}])["summary"]["not_affected"] == 2

    from firmbom.output.vulns import cdx_vulnerabilities
    v = {x["id"]: x for x in cdx_vulnerabilities(r["findings"])}
    assert v["CVE-2099-1001"]["analysis"]["state"] == "not_affected"
    assert v["CVE-2099-1001"]["analysis"]["justification"] == "code_not_present"
    assert v["CVE-2099-1001"]["affects"][0]["versions"][0]["status"] == "unaffected"
    assert "analysis" not in v["CVE-2099-1002"]


def test_defconfig_absent_options_stay_undecided():
    data = _data()
    partial = KernelConfig(["NET"], ["ACMEFS_XATTR"], "arm", None, complete=False)
    assert not_built("drivers/widget/widget.c", partial, data) is None  # absent from a defconfig: the default
    assert not_built("fs/acmefs/xattr.c", partial, data)  # "is not set" still says off
    assert KernelConfig.from_dict({"enabled": [], "disabled": []}).complete is False

def test_kernel_cna_versions():
    from firmbom.vulns.match import _kernel_cna_affected
    rec = {"default": "affected", "versions": [
        {"version": "5.8", "status": "affected"},
        {"version": "0", "lessThan": "5.8", "status": "unaffected"},
        {"version": "5.10.200", "lessThanOrEqual": "5.10.*", "status": "unaffected"},
        {"version": "6.1.60", "lessThanOrEqual": "6.1.*", "status": "unaffected"},
        {"version": "6.6", "lessThanOrEqual": "*", "status": "unaffected"}]}
    assert _kernel_cna_affected("5.4.100", rec)[0] is False  # before the bug
    assert _kernel_cna_affected("5.10.150", rec)[:2] == (True, "5.10.200")  # its branch's fix
    assert _kernel_cna_affected("5.10.200", rec)[0] is False
    assert _kernel_cna_affected("6.1.55-acme", rec)[:2] == (True, "6.1.60")
    assert _kernel_cna_affected("5.15.30", rec)[:2] == (True, "6.6")  # no fix on 5.15: the mainline fix
    assert _kernel_cna_affected("6.6.0", rec)[0] is False and _kernel_cna_affected("6.12.3", rec)[0] is False
    only = {"default": "unaffected", "versions": [{"version": "6.1", "lessThan": "6.1.70", "status": "affected"}]}
    assert _kernel_cna_affected("6.1.20", only)[0] is True and _kernel_cna_affected("6.6.1", only)[0] is False


def test_cna_record_decides_over_cpe(tmp_path: Path):
    nvd = tmp_path / "nvd.json.xz"
    cpe = [{"vulnerable": True, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "5.8", "versionEndExcluding": "6.6"}]
    items = [
        # the NVD's range misses the 6.1 backport; the CNA record has it
        {"id": "CVE-2099-2001", "vulnStatus": "Analyzed", "configurations": [{"nodes": [{"cpeMatch": cpe}]}],
         "affected": [{"affectedData": [{"vendor": "Linux", "product": "Linux", "defaultStatus": "affected",
                                         "versions": [{"version": "0", "lessThan": "5.8", "status": "unaffected"},
                                                      {"version": "6.1.50", "lessThanOrEqual": "6.1.*",
                                                       "status": "unaffected"},
                                                      {"version": "abc", "lessThan": "def", "versionType": "git",
                                                       "status": "affected"}]}]}]},
        # not analysed by the NVD yet: only the CNA record knows
        {"id": "CVE-2099-2002", "vulnStatus": "Awaiting Analysis",
         "affected": [{"affectedData": [{"vendor": "Linux", "product": "Linux", "defaultStatus": "affected",
                                         "versions": [{"version": "6.1.70", "lessThanOrEqual": "6.1.*",
                                                       "status": "unaffected"}]}]}]},
        # the NVD alone
        {"id": "CVE-2099-2003", "vulnStatus": "Analyzed", "configurations": [{"nodes": [{"cpeMatch": cpe}]}]},
    ]
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"cve_items": items}, f)
    db = tmp_path / "v.sqlite"
    build(db, nvd=[nvd])
    con = open_db(db)
    subs = [Subject("k", "linux_kernel", "6.1.55", None, "cpe:2.3:o:linux:linux_kernel:6.1.55:*:*:*:*:*:*:*")]
    got = {f["id"]: (f["fixed"], f["fix_basis"]) for f in match_all(con, subs)["findings"]}
    assert got == {"CVE-2099-2002": ("6.1.70", "published"), "CVE-2099-2003": ("6.6", "range_end")}, got

def test_kernel_cna_wildcard_in_less_than():
    from firmbom.vulns.match import _kernel_cna_affected
    rec = {"default": "affected", "versions": [
        {"version": "4.9.115", "lessThan": "4.9.*", "status": "unaffected"},
        {"version": "4.18", "lessThan": "*", "status": "unaffected"}]}
    assert _kernel_cna_affected("4.9.152", rec)[0] is False
    assert _kernel_cna_affected("4.9.100", rec)[:2] == (True, "4.9.115")
    assert _kernel_cna_affected("5.4.1", rec)[0] is False

def test_kernel_cna_without_versions_defers_to_nvd():
    from firmbom.vulns.match import _cna_usable
    assert not _cna_usable({"default": "unknown", "versions": [{"status": "unknown", "version": "consult XSA-1"}]})
    assert not _cna_usable({"default": "affected", "versions": [{"status": "affected", "version": "abc123"}]})
    assert _cna_usable({"default": "affected", "versions": [{"status": "affected", "version": "5.8"}]})

def test_kernel_cna_blocks_combine():
    from firmbom.vulns.match import _kernel_cna_affected
    rec = {"blocks": [
        {"default": "unaffected", "versions": [{"version": "3.0.45", "lessThan": "3.1", "status": "affected"}]},
        {"default": "affected", "versions": [{"version": "3.7", "status": "affected"},
                                             {"version": "0", "lessThan": "3.7", "status": "unaffected"},
                                             {"version": "5.10.199", "lessThanOrEqual": "5.10.*", "status": "unaffected"},
                                             {"version": "6.6", "lessThanOrEqual": "*", "status": "unaffected"}]}]}
    assert _kernel_cna_affected("3.0.50", rec)[0] is True  # a backport broke it on 3.0
    assert _kernel_cna_affected("3.2.1", rec)[0] is False
    assert _kernel_cna_affected("5.10.110", rec)[:2] == (True, "5.10.199")
    assert _kernel_cna_affected("6.6.1", rec)[0] is False
