"""Corpus B matching rules (independent of firmbom).

Name rule
  Two names match when, after lower-casing and mapping ``_`` and ``.`` to ``-``, they are equal, or are equal
  once a leading ``lib`` is removed from both (``libcurl`` == ``curl``, ``libc`` == ``libc``).
  A truth package has two names: its package name and, for OpenWrt, the basename of its feed ``Source``
  path (``libc`` -> ``toolchain/musl`` -> ``musl``). Either may match the firmbom component name. A package name
  that carries the library's ABI version also counts without it, when the suffix is its own soname's version
  (``libjson-script20230523`` with ``libjson_script.so.20230523`` -> ``libjson-script``; see ``abi_stripped``).

Version rule (``upstream_version``)
  Applied to both sides with the same function:
  1. drop an epoch (``N:``);
  2. drop a trailing release suffix (``-r12``, ``-12`` or ``-16.3``, OpenWrt and Debian style), then a trailing
     ``-stable`` channel tag (``5.5.3-stable``);
  3. drop a git snapshot marker and everything after it: ``~<hex>``, ``+git...``, ``-git...``, ``_git...``,
     ``.git...``, a trailing ``-g<hex>``, and a trailing ``-<hex>`` source hash with at least one letter;
  4. drop a trailing ``-<YYYY-MM-DD>-<hex>`` git date-and-hash (keeps the date only if the version is nothing else).
  Versions equal after this rule are the same upstream version. A version that ends in a full date
  (``2023-03-15``) has no release suffix: step 2 is skipped, so the day is not cut off as a release.

  Two lenient parts, reviewed and kept (measured at 04b38e2016, tuning):
  - ``.git`` tails: ``2.4.8.git-2020-10-03`` (a snapshot after the 2.4.8 release) counts as 2.4.8, as Debian's
    ``2.4.8+git20201003`` always has. The snapshot's own source still declares 2.4.8 (pppd's version string),
    so no binary can tell more, and vulnerability ranges name only upstream releases. Two records (ppp) depend
    on it.
  - the ABI strip below only extends the binary-package-name identity to ABI-suffixed names. Without it the same
    answer (``libjson_script`` for libubox's libjson-script library) counts as a name match on 19.07, whose
    package is plain ``libjson-script``, and as misnamed on 21.02 and later. It never makes an outcome ok on
    its own (the version must still be libubox's); 14 records move between unversioned and misnamed.

Truth identity (``truth_identity``)
  A binary package's identity is its binary name, its source directory basename (from the OpenWrt Makefile map,
  ``_b_srcmap.py``; the ipk control ``Source`` is the cross-check) and the Makefile's upstream PKG_NAME.
  Kernel modules are special. A kmod-* package whose source directory is under package/kernel/linux is built
  from the Linux kernel tree, so its identity is the Linux kernel at the image's kernel version (the upstream
  part of the kmod version, e.g. 6.6.144-r1 -> 6.6.144). Such a package is matched by a firmbom component named
  linux, linux_kernel or kernel with that version. A kmod-* package from package/kernel/<name> (out of tree) is
  identified by that source-package name, like any other package, with two exceptions: one versioned with the
  kernel itself (kmod-button-hotplug 5.4.238-3) is the kernel; one versioned ``<kernel>+<backports>-<rel>``
  (kmod-mac80211 5.4.238+5.10.168-1-1; apk form 6.6.144.6.12.96-r1) is also matched by ``backports`` and its
  version is the backports release (5.10.168-1, 6.12.96).

Neutral packages (``openwrt_own_version``)
  A userland package whose Makefile downloads nothing has an OpenWrt-own version with no upstream release;
  the scorer leaves it out of the metrics and reports it apart.

Classification of a truth package with at least one ELF file (``classify``)
  ok            an owning component (owner of one of its ELF files) has a matching name and the same upstream version
  unversioned   an owner has a matching name and firmbom reports no version
  wrong_version an owner has a matching name and a different upstream version
  misnamed      owners exist, none has a matching name
  missing       no firmbom component owns any of its ELF files
"""

from __future__ import annotations

import re

OK, UNVERSIONED, WRONG_VERSION, MISNAMED, MISSING = "ok", "unversioned", "wrong_version", "misnamed", "missing"
RANK = {OK: 0, UNVERSIONED: 1, WRONG_VERSION: 2, MISNAMED: 3, MISSING: 4}


def norm_name(name: str) -> str:
    n = (name or "").strip().lower().replace("_", "-").replace(".", "-")
    return n


def name_keys(name: str) -> set[str]:
    """The name and its ``lib``-less form, both normalised."""
    n = norm_name(name)
    keys = {n}
    if n.startswith("lib") and len(n) > 3:
        keys.add(n[3:])
    return keys


def names_match(a: str, b: str) -> bool:
    if not a or not b:
        return False
    return bool(name_keys(a) & name_keys(b))


_EPOCH = re.compile(r"^\d+:")
_GIT_TILDE = re.compile(r"~[0-9a-fA-F]{6,40}$")
_GIT_TAIL = re.compile(r"[+_.-]git[-0-9A-Za-z.]*$")
_GIT_HASH = re.compile(r"-g[0-9a-fA-F]{6,40}$")
_DATE_HASH = re.compile(r"(^|-)(\d{4}-\d{2}-\d{2})-[0-9a-fA-F]{6,40}$")
_RELEASE = re.compile(r"-r?\d+(?:\.\d+)?$")  # OpenWrt PKG_RELEASE can carry a dot (2.80-16.3)
_HEX_TAIL = re.compile(r"-(?=[0-9]*[a-f])[0-9a-f]{7,40}$")
_STABLE = re.compile(r"-stable$")  # an upstream tag naming its channel (wolfSSL v5.5.3-stable)


_ENDS_IN_DATE = re.compile(r"(?:^|-)\d{4}-\d{2}-\d{2}$")


def upstream_version(v: str | None) -> str:
    if not v:
        return ""
    s = v.strip()
    s = _EPOCH.sub("", s)
    if not _ENDS_IN_DATE.search(s):  # 2023-03-15 is a date, not 2023-03 with release 15
        s = _RELEASE.sub("", s)      # 1.2.5-r4 -> 1.2.5 ; 2024.10.16~38eccbb1-r1 -> 2024.10.16~38eccbb1
    s = _STABLE.sub("", s)           # 5.5.3-stable -> 5.5.3
    s = _GIT_TILDE.sub("", s)        # 2024.10.16~38eccbb1 -> 2024.10.16
    s = _DATE_HASH.sub(r"\1\2", s)   # 2024-01-02-abcdef12 -> 2024-01-02 ; 1.0-2024-01-02-abcdef12 -> 1.0-2024-01-02
    s = _GIT_HASH.sub("", s)         # 1.2-g1a2b3c4 -> 1.2
    s = _HEX_TAIL.sub("", s)         # 5.9-8fab0c9e -> 5.9 (a source hash; at least one letter, so not a date)
    s = _GIT_TAIL.sub("", s)         # 1.0+git20200101 -> 1.0
    return s


def versions_match(firmbom_version: str | None, truth_version: str | None) -> bool:
    fv = upstream_version(firmbom_version)
    tv = upstream_version(truth_version)
    return bool(fv) and fv == tv


KERNEL_NAMES = ["linux", "linux_kernel", "kernel"]


def kernel_version_of(kmod_version: str | None) -> str:
    """Upstream kernel version from a kmod version: '6.6.144-r1' -> '6.6.144', '4.14.171-1' -> '4.14.171'."""
    return upstream_version(kmod_version)


_SONAME_VER = re.compile(r"\.so\.([0-9A-Za-z][0-9A-Za-z.]*)$")


def abi_stripped(name: str, elf_files: list[str]) -> str | None:
    """OpenWrt appends a library's ABI version to its package name (libjson-script20230523, libuuid1,
    libjson-c5). The suffix is removed only when it equals the version part of one of the package's own ELF
    sonames (libjson_script.so.20230523, libuuid.so.1, libjson-c.so.5) or its leading part, never guessed."""
    for e in elf_files:
        m = _SONAME_VER.search(e.rsplit("/", 1)[-1])
        if not m:
            continue
        parts = m.group(1).split(".")
        for k in range(len(parts), 0, -1):
            suffix = ".".join(parts[:k])
            if name.endswith(suffix) and len(name) > len(suffix) + 1:
                return name[: -len(suffix)]
    return None


BACKPORTS_NAMES = ["backports"]


def backports_version(kmod_version: str | None, kernel_version: str) -> str | None:
    """The backports release of an OpenWrt mac80211-style kmod, whose version is ``<kernel>+<backports>-<rel>``
    (opkg: 5.4.238+5.10.168-1-1) or ``<kernel>.<backports>-r<rel>`` (apk, which has no ``+``:
    6.6.144.6.12.96-r1): the part after the kernel version without OpenWrt's release (5.10.168-1, 6.12.96).
    None for any other version."""
    v = (kmod_version or "").strip()
    if not kernel_version:
        return None
    for sep in ("+", "."):
        head = kernel_version + sep
        if v.startswith(head) and len(v) > len(head) and v[len(head)].isdigit():
            return _RELEASE.sub("", v[len(head):])
    return None


def openwrt_own_version(name: str, source_path: str, source_local: bool | None) -> bool:
    """A userland package built from source kept in the OpenWrt tree (its Makefile downloads nothing; the
    truth's ``source_local``): its version is OpenWrt's own (mtd 26, fwtool 2, rpcd-mod-rrdns 20170710,
    px5g-wolfssl 6.2, ucode-mod-html 1), with no upstream release that a binary could show. Such packages are
    neutral: left out of the metrics and reported apart. Kernel modules (judged against the kernel) and the
    toolchain directories (whose download is in an included common.mk) are never neutral."""
    if not source_local or name.startswith("kmod-"):
        return False
    return not (source_path or "").startswith("toolchain/")


def truth_identity(name: str, version: str, src_basename: str, src_pkg_name: str, in_tree_kernel: bool,
                   kernel_version: str, elf_files: list[str] | None = None) -> tuple[list[str], str]:
    """(names, version) that a firmbom component must match for a truth package (see the docstring)."""
    if in_tree_kernel and kernel_version:
        return list(KERNEL_NAMES), kernel_version
    if name.startswith("kmod-") and kernel_version:
        # an out-of-tree kmod versioned with the kernel itself (kmod-button-hotplug 5.4.238-3) is part of the
        # kernel build, like an in-tree kmod
        if upstream_version(version) == kernel_version:
            return list(KERNEL_NAMES), kernel_version
        bp = backports_version(version, kernel_version)
        if bp:
            names = [name] + [x for x in (src_basename, src_pkg_name, *BACKPORTS_NAMES) if x and x != name]
            return list(dict.fromkeys(names)), bp
    names = [name]
    base = abi_stripped(name, elf_files or [])
    for extra in (base, src_basename, src_pkg_name):
        if extra and extra not in names:
            names.append(extra)
    return names, version


def classify(truth_names: list[str], truth_version: str, owners: list[tuple[str, str]]) -> str:
    """``owners`` are (component name, component version) pairs of every firmbom component that owns one of the
    package's ELF files. Returns the best (lowest rank) outcome."""
    if not owners:
        return MISSING
    best = MISNAMED
    for cname, cver in owners:
        if not any(names_match(cname, t) for t in truth_names):
            continue
        if not cver:
            cand = UNVERSIONED
        elif versions_match(cver, truth_version):
            cand = OK
        else:
            cand = WRONG_VERSION
        if RANK[cand] < RANK[best]:
            best = cand
    return best
