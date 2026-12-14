"""Built layer, kernel: the image's kernel configuration does not build the code a kernel CVE is in.

The Linux kernel CNA names the source files each fix touches (database table ``kfile``); the kernel's Makefiles
say which options build them (``firmbom.vulns.kernel.kbuild``). A finding is ruled out only when every configuration
that could belong to its kernel leaves every named source file out.

Preconditions, else "unknown":
  * a configuration of this very kernel: the same major.minor.patch, compared as numbers (6.1.5 is not 6.1.55),
    never "whatever configuration the image has";
  * the image does not ship the code as a module: an out-of-tree build of in-tree code (OpenWrt builds mac80211
    from backports with the option off in the kernel's own configuration) ships the code all the same.
"""

from __future__ import annotations

import re
import sqlite3

from ..model import Facts, Step

NAME = "kernel-config"

_KDIR_GENERIC = frozenset({"net", "drivers", "fs", "kernel", "arch", "sound", "crypto", "lib", "block", "mm",
                           "security", "include", "common", "core", "wireless", "net", "usb", "misc"})


def kver3(v: str | None) -> tuple[int, ...] | None:
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", v or "")
    return tuple(int(x or 0) for x in m.groups()) if m else None


def module_stem(name: str) -> str:
    n = name.lower()
    n = re.sub(r"\.ko(?:\.[a-z0-9]+)?$", "", n)
    n = re.sub(r"^(?:kmod-|kernel-module-)", "", n)
    return n.replace("-", "_")


def shipped_module(files: list[str], modules: set[str]) -> str | None:
    """The shipped module a source file of the CVE belongs to: a directory of its path or the file's own name is
    the module's name (net/mac80211/rx.c, mac80211.ko)."""
    for p in files:
        parts = [x.replace("-", "_").lower() for x in p.split("/")]
        parts[-1] = re.sub(r"\.[a-z]+$", "", parts[-1])
        for x in parts:
            if x in modules and x not in _KDIR_GENERIC:
                return x
    return None


def kernel_files(con: sqlite3.Connection, cve: str) -> list[str]:
    return [r[0] for r in con.execute("SELECT path FROM kfile WHERE cve=?", (cve,))]


def has_kfile(con: sqlite3.Connection) -> bool:
    return bool(con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='kfile'").fetchone())


def check(con: sqlite3.Connection, findings: list, facts: Facts) -> dict[int, Step]:
    out: dict[int, Step] = {}
    if not facts.kernel_configs or not findings or not has_kfile(con):
        return out
    from ...vulns.kernel.kbuild import KernelConfig, cve_not_built, shared_headers

    cfgs = [KernelConfig.from_dict(c) for c in facts.kernel_configs]
    cache: dict[tuple[str, str], str | None] = {}
    for i, f in enumerate(findings):
        if not f.id.startswith("CVE-"):
            continue
        files = kernel_files(con, f.id)
        if not files:
            continue
        # the configurations of this kernel release (compared as numbers: 6.1.5 is not 6.1.55); failing those, only
        # configurations that state no release: one of another kernel (a second partition, a recovery kernel) says
        # nothing about this one
        want = kver3(f.version)
        mine = [c for c in cfgs if want and kver3(c.version) == want] or [c for c in cfgs if not c.version]
        if not mine:
            continue
        ev = tuple(("kernel-config", c.location) for c in mine if c.location) + tuple(("source", p) for p in files)
        mod = shipped_module(files, facts.kernel_modules) if facts.kernel_modules else None
        if mod:
            out[i] = Step("built", NAME, "applies", f"the image ships the kernel module {mod}, built from this code",
                          evidence=(("module", mod),) + tuple(("source", p) for p in files))
            continue
        key = (f.id, ",".join(c.location for c in mine))
        if key not in cache:
            reasons = [cve_not_built(files, c) for c in mine]
            cache[key] = reasons[0] if all(reasons) else None
        shared = shared_headers(files) if cache[key] else []
        if shared:
            # the files that decide it are off, but a shared header may carry the flaw into built code
            out[i] = Step("built", NAME, "unknown",
                          f"{cache[key]}; but the fix also changes shared headers ({', '.join(shared)}) that built "
                          f"code may compile in", evidence=ev + (("hint", "shared-header"),))
        elif cache[key]:
            out[i] = Step("built", NAME, "does_not_apply", cache[key], "code_not_present", ev)
        else:
            out[i] = Step("built", NAME, "unknown",
                          "the kernel configuration does not rule out the source files the fix touches", evidence=ev)
    return out
