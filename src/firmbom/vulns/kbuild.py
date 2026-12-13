"""Which kernel configuration options a Linux source file is built under.

The kernel's Kbuild Makefiles say it: ``obj-$(CONFIG_CACHEFILES) += cachefiles/`` in ``fs/Makefile`` builds the
directory only with that option, ``cachefiles-$(CONFIG_CACHEFILES_ONDEMAND) += ondemand.o`` adds one object of
the composite module. :func:`gates_from_tree` reads them (from a kernel source tarball) into *gates*:

    {"fs/cachefiles/": [["CACHEFILES"]], "fs/cachefiles/ondemand.o": [["CACHEFILES", "CACHEFILES_ONDEMAND"]]}

Each key is a directory (ending ``/``) or an object; its value lists the alternative ways it is built, each the
options that must all be on. Built unconditionally (``obj-y``) anywhere means it is always built, and such keys
are left out. Conditionals around assignments (``ifdef``, ``ifeq``) are ignored, which only ever adds ways to
be built: a file is reported as not built only when *every* way the Makefiles build it needs an option the
configuration leaves off.

:func:`not_built` evaluates one source path against an image's configuration. An option counts as off when the
configuration says ``# CONFIG_X is not set``, or leaves it out while the kernel series' Kconfig defines it
(absent options of that series are off; an option the series does not know stays undecided).
"""

from __future__ import annotations

import json
import lzma
import posixpath
import re
import tarfile
from functools import lru_cache
from pathlib import Path
from typing import Iterable

_DATA = Path(__file__).resolve().parent.parent / "data" / "kernel_gates.json.xz"

_ASSIGN = re.compile(r"^\s*(?P<lhs>[A-Za-z0-9_.$()/,-]+?)\s*(?:\+=|:=|\?=|=)\s*(?P<rhs>.*)$")
_COND = re.compile(r"^(?P<base>.+?)-(?P<cond>y|m|objs|\$\(CONFIG_(?P<sym>[A-Za-z0-9_]+)\))$")
_SUBST = re.compile(r"\$\((?:subst m,y,|if )\$\((CONFIG_[A-Za-z0-9_]+)\)(?:,\s*y)?\)")
_KCONFIG = re.compile(r"^\s*(?:menu)?config\s+([A-Za-z0-9_]+)\s*$", re.M)
# lists that are not kernel objects: host tools, flags, targets, cleaning
_SKIP_BASES = {"subdir", "hostprogs", "hostprogs-always", "always", "extra", "targets", "clean-files",
               "ccflags", "asflags", "ldflags", "cflags", "CFLAGS", "AFLAGS", "KBUILD_CFLAGS", "KBUILD_AFLAGS",
               "header-test", "userprogs", "userccflags", "no-clean-files", "mandatory-y", "generic-y",
               "generated-y", "dtb", "dtstree", "always-y", "subdir-ccflags", "hostprogs-y"}
# the top-level and arch Makefiles list directories relative to the source root
_ROOT_BASES = {"core", "drivers", "libs", "net", "init", "virt", "head", "platform", "machine", "plat", "boot"}


def _logical_lines(text: str) -> Iterable[str]:
    cur = ""
    for line in text.splitlines():
        if "#" in line:
            line = line.split("#", 1)[0]
        if line.endswith("\\"):
            cur += line[:-1] + " "
            continue
        yield cur + line
        cur = ""
    if cur:
        yield cur


def _norm(path: str) -> str:
    parts: list[str] = []
    for p in path.split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            if parts:
                parts.pop()
            continue
        parts.append(p)
    return "/".join(parts)


def parse_makefile(text: str, dirpath: str, is_root_list: bool = False) -> list[tuple[str, str, tuple]]:
    """(kind, target, condition) assignments of one Makefile: kind "obj" (an object or directory, the target
    relative to the source root), or "member:<composite>" (an object linked into a composite object); the
    condition is () when unconditional, else the one option it needs."""
    out = []
    for line in _logical_lines(text):
        line = _SUBST.sub(r"$(\1)", line)
        m = _ASSIGN.match(line)
        if not m:
            continue
        lhs, rhs = m.group("lhs"), m.group("rhs")
        c = _COND.match(lhs)
        if not c:
            continue
        base = c.group("base")
        sym = c.group("sym")
        cond: tuple = (sym,) if sym else ()
        if base in _SKIP_BASES or base.startswith(("hostprogs", "always", "subdir", "userprogs")):
            continue
        toks = [t for t in rhs.split() if "$" not in t and (t.endswith(".o") or t.endswith("/") or t.endswith(".a"))]
        if not toks:
            continue
        if base in ("obj", "lib"):
            for t in toks:
                out.append(("obj", _norm(dirpath + t) + ("/" if t.endswith("/") else ""), cond))
        elif base in _ROOT_BASES and (is_root_list or "/" in base):
            for t in toks:
                out.append(("obj", _norm(t) + ("/" if t.endswith("/") else ""), cond))
        elif "$" not in base and "/" not in base:
            for t in toks:
                out.append((f"member:{_norm(dirpath + base + '.o')}",
                            _norm(dirpath + t) + ("/" if t.endswith("/") else ""), cond))
    return out


def gates_from_assignments(assigns: list[tuple[str, str, tuple]]) -> dict[str, list[list[str]]]:
    direct: dict[str, set[tuple]] = {}
    members: dict[str, list[tuple[str, tuple]]] = {}  # member -> [(composite, cond)]
    for kind, target, cond in assigns:
        if kind == "obj":
            direct.setdefault(target, set()).add(cond)
        else:
            members.setdefault(target, []).append((kind[7:], cond))

    def alts(target: str, depth: int = 0) -> set[tuple]:
        out = set(direct.get(target, ()))
        if depth < 4:
            for comp, cond in members.get(target, ()):
                comp_alts = alts(comp, depth + 1) or {()}  # a composite nobody lists: assume it is built
                for a in comp_alts:
                    out.add(tuple(sorted(set(a) | set(cond))))
        return out

    gates: dict[str, list[list[str]]] = {}
    for target in sorted(set(direct) | set(members)):
        a = alts(target)
        if not a or () in a:
            continue  # unconditional, or unknown: never "not built"
        # a stricter alternative that contains a looser one adds nothing
        keep = [x for x in a if not any(set(y) < set(x) for y in a)]
        gates[target] = sorted(list(x) for x in keep)
    # an entry that only repeats the gate of a directory above it decides nothing more
    pruned = {}
    for k, v in gates.items():
        parts = k.rstrip("/").split("/")
        if not any(gates.get("/".join(parts[:i]) + "/") == v for i in range(1, len(parts))):
            pruned[k] = v
    return pruned


def gates_from_tree(files: Iterable[tuple[str, str]]) -> tuple[dict[str, list[list[str]]], list[str]]:
    """Gates and Kconfig symbols from (path relative to the source root, text) of the Makefiles/Kbuild/Kconfig."""
    assigns = []
    symbols: set[str] = set()
    for path, text in files:
        name = path.rsplit("/", 1)[-1]
        d = path[: len(path) - len(name)]
        if name.startswith("Kconfig"):
            symbols.update(_KCONFIG.findall(text))
        elif name in ("Makefile", "Kbuild"):
            root_list = d == "" or bool(re.match(r"^arch/[^/]+/$", d))
            assigns.extend(parse_makefile(text, d, root_list))
    return gates_from_assignments(assigns), sorted(symbols)


def gates_from_tarball(path: Path) -> tuple[str, dict[str, list[list[str]]], list[str]]:
    """(series "6.1", gates, symbols) of a kernel source tarball (linux-6.1.tar.xz)."""
    series = re.search(r"linux-(\d+\.\d+)", Path(path).name)
    files = []
    with tarfile.open(path) as t:
        for m in t:
            if not m.isfile():
                continue
            rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
            base = rel.rsplit("/", 1)[-1]
            if base in ("Makefile", "Kbuild") or base.startswith("Kconfig"):
                f = t.extractfile(m)
                if f is not None:
                    files.append((rel, f.read().decode("utf-8", "replace")))
    gates, syms = gates_from_tree(files)
    return (series.group(1) if series else "?"), gates, syms


_MODULES = _DATA.parent / "kernel_modules.json.xz"


# obj-m, obj-$(CONFIG_X), obj-$(subst y,$(CONFIG_L2TP),$(CONFIG_PPPOL2TP)) ...
_OBJ_LINE = re.compile(r"^\s*obj-(?:\$\((?:[^()]|\([^()]*\))*\)|[^\s=+:?$])*\s*(?:\+=|:=|\?=|=)\s*(?P<rhs>.*)$")


def module_names_from_tarball(path: Path) -> tuple[str, set[str]]:
    """(series "2.6.36", names of every object a kernel source tarball's Makefiles can build as a module):
    ``obj-$(CONFIG_EXT4_FS) += ext4.o`` gives ``ext4``. Architecture code counts only for its crypto drivers
    (the rest of arch/ is built in: an arch ``gpio.o`` is no module), ``-`` is folded to ``_``."""
    series = re.search(r"linux-(\d+\.\d+(?:\.\d+)?)", Path(path).name)
    s = series.group(1) if series else "?"
    if s.count(".") == 2 and not s.startswith("2."):
        s = s.rsplit(".", 1)[0]  # 4.14.336 is series 4.14; 2.6.36.4 is series 2.6.36
    names: set[str] = set()
    with tarfile.open(path) as t:
        for m in t:
            if not m.isfile():
                continue
            rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
            base = rel.rsplit("/", 1)[-1]
            if base not in ("Makefile", "Kbuild") or rel.startswith(("scripts/", "tools/", "Documentation/", "samples/")):
                continue
            if rel.startswith("arch/") and "/crypto/" not in rel:
                continue
            f = t.extractfile(m)
            if f is None:
                continue
            for line in _logical_lines(f.read().decode("utf-8", "replace")):
                mm = _OBJ_LINE.match(line)
                if not mm or line.lstrip().startswith("obj-y"):
                    continue
                for tok in mm.group("rhs").split():
                    if tok.endswith(".o") and "$" not in tok:
                        names.add(tok.rsplit("/", 1)[-1][:-2].replace("-", "_"))
    return s, names


def write_module_names(tarballs: list[Path], out: Path = _MODULES) -> dict[str, int]:
    """{series: module names} of the kernel source ``tarballs``."""
    data = {}
    for p in tarballs:
        s, names = module_names_from_tarball(p)
        data[s] = sorted(names)
    out.write_bytes(lzma.compress(json.dumps(data, sort_keys=True, separators=(",", ":")).encode(), preset=9))
    return {s: len(v) for s, v in data.items()}


def _release_key(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


@lru_cache(maxsize=1)
def _module_series() -> dict[tuple[int, ...], frozenset[str]]:
    try:
        raw = json.loads(lzma.decompress(_MODULES.read_bytes()))
    except OSError:
        return {}
    return {_release_key(s): frozenset(v) for s, v in raw.items()}


# from 3.x the kernel marks the modules it builds itself (modinfo intree=Y); an older module's name is all there is
INTREE_FLAG_SINCE = (3, 2)


def in_kernel_tree(name: str, kernel_release: str | None, intree_flag: bool) -> bool:
    """Whether a module of this name, built for this kernel release (from its vermagic), is the kernel tree's
    own. On kernels that mark their own modules, a marked module whose name the kernel's Makefiles build in
    any series (an unmarked one is out-of-tree; a vendor's own driver built in its tree is marked but named by
    no Makefile);
    older ones by the module names the Makefiles of that series or an earlier one build (2.6.36's pptp.ko is
    the out-of-tree accel-pptp, mainline only from 2.6.37; a pppol2tp.ko kept after 2.6.35 dropped it is still
    the kernel's code)."""
    series = _module_series()
    key = name.replace("-", "_")
    rel = _release_key(kernel_release or "")
    if not series:
        return intree_flag
    if not rel:
        return intree_flag or any(key in v for v in series.values())
    below = [s for s in series if s <= rel] or [min(series)]
    if rel >= INTREE_FLAG_SINCE:
        # a vendor building its own drivers in its kernel tree marks them in-tree too (MikroTik's dot1x.ko):
        # the flag counts for a module the kernel's own Makefiles build in some series (a backport such as
        # ntfs3 on a 5.6 kernel included)
        return intree_flag and any(key in v for v in series.values())
    return intree_flag or any(key in series[s] for s in below)


def write_data(tarballs: list[Path], out: Path = _DATA) -> dict[str, int]:
    data = {}
    for p in tarballs:
        series, gates, syms = gates_from_tarball(p)
        data[series] = {"gates": gates, "symbols": syms}
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    out.write_bytes(lzma.compress(raw, preset=9 | lzma.PRESET_EXTREME))
    return {s: len(v["gates"]) for s, v in data.items()}


# ---------------------------------------------------------------------------------------------------------------
# evaluation


def _vkey(s: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", s)[:2])


@lru_cache(maxsize=1)
def _load() -> dict:
    try:
        return json.loads(lzma.decompress(_DATA.read_bytes()))
    except (OSError, lzma.LZMAError, ValueError):
        return {}


def series_for(version: str | None, data: dict | None = None) -> str | None:
    """The newest kernel series in the data that is not newer than ``version`` (the oldest one for older
    kernels; the newest when the version is unknown)."""
    data = _load() if data is None else data
    if not data:
        return None
    ordered = sorted(data, key=_vkey)
    if not version or not re.match(r"\d+\.\d+", version):
        return ordered[-1]
    v = _vkey(version)
    best = ordered[0]
    for s in ordered:
        if _vkey(s) <= v:
            best = s
    return best


_ARCH_DIR = {"x86_64": "x86", "i386": "x86", "x86": "x86", "sparc64": "sparc", "sh64": "sh", "parisc64": "parisc",
             "ppc": "powerpc", "ppc64": "powerpc", "um": "um", "aarch64": "arm64", "mips64": "mips"}


class KernelConfig:
    """An image's kernel configuration, as the vulnerability matcher needs it."""

    def __init__(self, enabled: Iterable[str], disabled: Iterable[str], arch: str | None = None,
                 version: str | None = None, location: str = "", complete: bool = True):
        self.enabled = {s.removeprefix("CONFIG_") for s in enabled}
        self.disabled = {s.removeprefix("CONFIG_") for s in disabled}
        self.arch = _ARCH_DIR.get(arch or "", arch) if arch else None
        self.version = version
        self.location = location
        self.complete = complete  # every option it builds is listed: an absent one is off

    @classmethod
    def from_dict(cls, d: dict) -> "KernelConfig":
        return cls(d.get("enabled") or [], d.get("disabled") or [], d.get("arch"), d.get("version"),
                   d.get("location") or "", bool(d.get("complete", d.get("version"))))

    @classmethod
    def from_text(cls, text: str, location: str = "") -> "KernelConfig":
        from ..analyze.detectors.kernel_config import parse_config
        cfg = parse_config(text)
        on = [k for k, v in cfg["options"].items() if v not in ("n", "")]
        return cls(on, cfg["unset"], cfg["arch"], cfg["version"], location, cfg["version"] is not None)


def not_built(path: str, cfg: KernelConfig, data: dict | None = None) -> str | None:
    """Why the kernel source file ``path`` is not part of the kernel ``cfg`` configures, or None when it may be.
    The reason names the option(s) the configuration leaves off."""
    data = _load() if data is None else data
    path = _norm(path)
    m = re.match(r"^arch/([^/]+)/", path)
    if m and cfg.arch and m.group(1) != cfg.arch and m.group(1) != "um":
        return f"{path}: architecture {m.group(1)}, the kernel is built for {cfg.arch}"
    series = series_for(cfg.version, data)
    if series is None:
        return None
    gates = data[series]["gates"]
    entry = data[series]
    known = entry.get("_known")
    if known is None:
        known = entry["_known"] = frozenset(entry.get("symbols") or ())

    def off(sym: str) -> bool:
        if sym in cfg.enabled:
            return False
        return sym in cfg.disabled or (cfg.complete and sym in known)

    keys = []
    parts = path.split("/")
    for i in range(1, len(parts)):
        keys.append("/".join(parts[:i]) + "/")
    if re.search(r"\.(?:c|S)$", path):
        keys.append(path[:-2] + ".o")
    for k in keys:
        alts = gates.get(k)
        if not alts:
            continue
        reasons = []
        for alt in alts:
            offs = [s for s in alt if off(s)]
            if not offs:
                break
            reasons.append(offs[0])
        else:
            syms = ", ".join(f"CONFIG_{s}" for s in sorted(set(reasons)))
            return f"{path}: built only with {syms}, which the kernel configuration leaves off"
    return None


def _deciding_files(files: list[str]) -> list[str]:
    """The files whose build state decides a kernel CVE: its compiled sources, else the headers in a driver's own
    directory (a shared header alone decides nothing)."""
    srcs = [f for f in files if re.search(r"\.(?:c|S)$", f)]
    return srcs or [f for f in files if f.endswith(".h") and not re.match(r"^(?:include|arch/[^/]+/include)/", f)]


def shared_headers(files: list[str]) -> list[str]:
    """Headers a kernel fix touches outside the directories of the files that decide it (include/linux/...,
    another subsystem's header). They can carry the flaw in a macro or static inline function that other, built,
    files compile in, so code that is not built does not rule such a fix out."""
    dirs = {posixpath.dirname(s) for s in _deciding_files(files)}
    return sorted(h for h in files if h.endswith(".h") and posixpath.dirname(h) not in dirs)


def cve_not_built(files: list[str], cfg: KernelConfig, data: dict | None = None) -> str | None:
    """Why a kernel CVE's code is not in this kernel: every compiled source file it names is not built (header
    files alone decide nothing unless they sit in a driver's own directory that is not built). None otherwise.
    A fix that also changes a shared header (``shared_headers``) is for the caller to weigh."""
    srcs = _deciding_files(files)
    if not srcs:
        return None
    reasons = []
    for f in srcs:
        r = not_built(f, cfg, data)
        if r is None:
            return None
        reasons.append(r)
    return "; ".join(reasons)
