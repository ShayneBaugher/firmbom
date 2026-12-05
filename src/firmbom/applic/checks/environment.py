"""Environment layer: the vulnerability cannot exist on this platform.

``platform``     The NVD states some CVEs only for a product *running on* a platform (the vulnerable product AND a
                 platform that is not itself vulnerable). The database keeps those conditions (table ``env``). A
                 finding matched through the NVD is ruled out when every configuration of its product names only
                 platforms of an operating-system family the image is known not to be.

``kernel-arch``  A kernel CVE whose fix touches only ``arch/<other>/`` files, when the image's kernel modules are
                 built for a different architecture: that code is not in this kernel.

Preconditions, else "unknown" or no step:
  * the image's platform is known (the scan names at least one, and none it could not classify);
  * every platform the CVE names belongs to a family this module knows; hardware and application platforms
    ("running on device X", "inside product Y") are never judged;
  * the component does not ship files of the other family (a Windows installer carried inside a Linux image
    is vulnerable where it will be run);
  * for kernel-arch: the architecture comes from the kernel's own modules, which must match the kernel.
"""

from __future__ import annotations

import re
import sqlite3

from ..model import Facts, Step
from .kernel_config import has_kfile, kernel_files, kver3

PLATFORM = "platform"
ARCH = "kernel-arch"

# NVD platform (vendor, product pattern) -> operating-system family
_FAMILIES: list[tuple[str, str, str]] = [
    ("microsoft", r"windows.*", "windows"),
    ("apple", r"mac_?os.*|iphone_os|ipados|watchos|tvos|visionos|darwin", "apple"),
    ("linux", r"linux_kernel", "linux"),
    ("debian", r"debian_linux", "linux"), ("canonical", r"ubuntu_linux", "linux"),
    ("redhat", r"enterprise_linux.*|linux|fedora.*", "linux"), ("fedoraproject", r"fedora", "linux"),
    ("suse", r".*linux.*|.*enterprise.*", "linux"), ("opensuse", r".*", "linux"), ("novell", r".*suse.*", "linux"),
    ("oracle", r"linux", "linux"), ("centos", r"centos", "linux"), ("gentoo", r"linux", "linux"),
    ("alpinelinux", r"alpine_linux", "linux"), ("openwrt", r"openwrt", "linux"), ("google", r"chrome_os", "linux"),
    ("google", r"android", "android"),
    ("freebsd", r"freebsd", "bsd"), ("openbsd", r"openbsd", "bsd"), ("netbsd", r"netbsd", "bsd"),
    ("dragonflybsd", r"dragonfly.*", "bsd"),
    ("oracle", r"solaris|sunos", "solaris"), ("sun", r"solaris|sunos|opensolaris", "solaris"),
    ("ibm", r"aix", "aix"), ("hp", r"hp-ux", "hpux"), ("ibm", r"z\\/os|zos|i", "ibm-mainframe"),
    ("blackberry", r"qnx.*", "qnx"), ("windriver", r"vxworks", "rtos"),
]
# what an image of each scan platform can be
_IMAGE = {"linux": {"linux"}, "android": {"android", "linux"}, "qnx": {"qnx"}, "windows-ce": {"windows"},
          "rtos": {"rtos"}, "autosar": {"autosar"}, "bare-metal": {"bare-metal"}}
# files that belong to another family whatever image carries them
_FOREIGN_FILES = {"windows": re.compile(r"\.(?:exe|dll|sys|msi|ocx|cpl|scr|drv)$", re.I),
                  "apple": re.compile(r"\.(?:dylib|app|kext|ipa|pkg|dmg)$|\.framework/", re.I),
                  "android": re.compile(r"\.(?:apk|dex|odex|oat|vdex|aab)$", re.I)}

_MACHINE_DIR = {"x86": "x86", "i386": "x86", "x86_64": "x86", "mips": "mips", "mips64": "mips", "arm": "arm",
                "aarch64": "arm64", "arm64": "arm64", "ppc": "powerpc", "ppc64": "powerpc", "powerpc": "powerpc",
                "riscv": "riscv", "riscv32": "riscv", "riscv64": "riscv", "sparc": "sparc", "sparc64": "sparc",
                "sh": "sh", "s390": "s390", "s390x": "s390", "arc": "arc", "xtensa": "xtensa",
                "openrisc": "openrisc", "loongarch": "loongarch", "m68k": "m68k", "microblaze": "microblaze",
                "parisc": "parisc", "ia64": "ia64", "alpha": "alpha", "nios2": "nios2", "csky": "csky",
                "hexagon": "hexagon"}


def family(platform: str) -> str | None:
    """The operating-system family of an NVD platform "part:vendor:product", or None when not known."""
    part, _, rest = platform.partition(":")
    vendor, _, product = rest.partition(":")
    if part != "o":
        return None
    for v, pat, fam in _FAMILIES:
        if v == vendor and re.fullmatch(pat, product):
            return fam
    return None


def image_families(facts: Facts) -> set[str] | None:
    kinds = facts.platform.get("os") or set()
    if not kinds or any(k not in _IMAGE for k in kinds):
        return None
    out: set[str] = set()
    for k in kinds:
        out |= _IMAGE[k]
    return out


def _has_env(con: sqlite3.Connection) -> bool:
    return bool(con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='env'").fetchone())


def check_platform(con: sqlite3.Connection, findings: list, facts: Facts) -> dict[int, Step]:
    out: dict[int, Step] = {}
    if not findings or not _has_env(con):
        return out
    mine = image_families(facts)
    for i, f in enumerate(findings):
        if f.source != "nvd" or not f.id.startswith("CVE-") or not f.project:
            continue
        rows = [r[0] for r in con.execute("SELECT platforms FROM env WHERE cve=? AND product=?",
                                          (f.id, f.project.lower()))]
        if not rows or "" in rows:
            continue  # no condition, or a configuration of this product without one: affected anywhere
        named = sorted({p for r in rows for p in r.split(",") if p})
        fams = {p: family(p) for p in named}
        ev = tuple(("platform", p) for p in named)
        shown = ", ".join(named[:4]) + (", ..." if len(named) > 4 else "")
        if mine is None:
            out[i] = Step("environment", PLATFORM, "unknown",
                          f"the NVD lists this only for {f.project} running on {shown}; what this image runs is not known",
                          evidence=ev)
            continue
        if any(v is None for v in fams.values()):
            out[i] = Step("environment", PLATFORM, "unknown",
                          f"the NVD lists this only for {f.project} running on {shown}, which is not a platform "
                          "this check can compare the image with", evidence=ev)
            continue
        need = set(fams.values())
        if need & mine:
            out[i] = Step("environment", PLATFORM, "applies",
                          f"the NVD lists this for {f.project} running on {shown}; this image is of that family "
                          f"({', '.join(sorted(need & mine))})", evidence=ev)
            continue
        files = [p for ref in f.affects or [f.component] for p in facts.component_files.get(ref, ())]
        carried = sorted(fam for fam in need if fam in _FOREIGN_FILES and any(_FOREIGN_FILES[fam].search(p) for p in files))
        if carried:
            out[i] = Step("environment", PLATFORM, "unknown",
                          f"the NVD lists this only for {f.project} running on {shown}; the image is "
                          f"{'/'.join(sorted(mine))}, but the component ships {carried[0]} files that would run there",
                          evidence=ev)
            continue
        out[i] = Step("environment", PLATFORM, "does_not_apply",
                      f"the NVD lists this only for {f.project} running on {shown}; this image is "
                      f"{'/'.join(sorted(facts.platform.get('os') or ()))}",
                      "requires_environment", ev + tuple(("image", k) for k in sorted(facts.platform.get("os") or ())))
    return out


def check_kernel_arch(con: sqlite3.Connection, findings: list, facts: Facts) -> dict[int, Step]:
    out: dict[int, Step] = {}
    mf = facts.kernel_module_files or {}
    machines = [str(m) for m in mf.get("machines") or []]
    dirs = {_MACHINE_DIR.get(m) for m in machines}
    if "arm64" in dirs:
        dirs.add("arm")  # a 64-bit Arm kernel builds some arch/arm/ sources (Xen, older KVM)
    if not findings or not machines or None in dirs or not has_kfile(con):
        return out
    versions = {kver3(v) for v in mf.get("versions") or []}
    for i, f in enumerate(findings):
        if not f.id.startswith("CVE-") or kver3(f.version) not in versions:
            continue
        files = kernel_files(con, f.id)
        if not files:
            continue
        other = set()
        for p in files:
            m = re.match(r"^arch/([^/]+)/", p)
            if not m or m.group(1) in dirs or m.group(1) == "um":
                other = None
                break
            other.add(m.group(1))
        if other:
            out[i] = Step("built", ARCH, "does_not_apply",
                          f"the fix touches only {', '.join('arch/' + a + '/' for a in sorted(other))} code; this "
                          f"kernel's modules are built for {', '.join(sorted(machines))}",
                          "code_not_present", tuple(("source", p) for p in files) + tuple(("machine", m) for m in machines))
    return out
