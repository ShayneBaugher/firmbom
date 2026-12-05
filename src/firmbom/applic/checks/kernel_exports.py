"""Built layer, kernel, without a configuration: the names the kernel and its modules export show which source
files were built (data and reasoning: ``firmbom.vulns.kexports``).

A source file is absent when one of these holds, each exact Kbuild behaviour:

  file       its unconditional exports (two or more) are in neither the kernel's export table nor any module;
  composite  it is linked into exactly one composite object, and a member that composite always has is absent;
  directory  its directory (or one only reachable through it) always builds an object that is absent;
  option     its object is built only with one option; that option is not built in, because an object only it
             builds is missing from the kernel although its directory is built, or because it needs such an
             option; and the image ships no module of that object's name.

A finding is ruled out when every compiled source file its fix touches is absent. A file with an export that is
present is positive evidence the code is there.

Preconditions, else "unknown" for every finding:
  * an export table of this very kernel (same major.minor.patch) with at least 1,000 names;
  * the table is whole: of the unconditional exports of files that have one export present, 95% are present
    (a kernel built with CONFIG_TRIM_UNUSED_KSYMS drops unused names, and absence would prove nothing);
  * the image holds the kernel's modules: at least one module built for this kernel (a kernel image alone
    cannot say which modules sit beside it).
"""

from __future__ import annotations

import re
import sqlite3

from ..model import Facts, Step
from .kernel_config import _KDIR_GENERIC, has_kfile, kernel_files, kver3, shipped_module

NAME = "kernel-exports"
MIN_EXPORTS = 2
MIN_TABLE = 1000
MIN_WHOLE = 0.95
MIN_WHOLE_FILES = 50


def _stem(obj: str) -> str:
    return obj.rsplit("/", 1)[-1][:-2].lower().replace("-", "_")


class Kernel:
    """One kernel's export evidence against one series' build structure."""

    def __init__(self, names: list[str], module_names: list[str], module_stems: set[str], data: dict):
        self.d = data
        self.exports = data.get("exports") or {}
        self.members = data.get("members") or {}
        self.always = data.get("always") or {}
        self.objy = data.get("objy") or {}
        self.listed = data.get("listed") or {}
        self.dirs = data.get("dirs") or {}
        self.direct = set(data.get("direct") or ())
        self.opaque = set(data.get("opaque") or ())
        self.needs = data.get("needs") or {}
        # a merged string table stores a name that ends another one only as that tail
        vm: set[str] = set()
        for s in names:
            for i in range(len(s) - 1):
                vm.add(s[i:])
        self.vm = vm
        self.anywhere = vm | set(module_names)
        self.module_stems = module_stems
        self._absent: dict[str, str | None] = {}
        self._noty: dict[str, str] | None = None
        self._dir_objs: dict[str, list[str]] | None = None

    # ---- sources and objects --------------------------------------------------------------------------
    def src(self, obj: str) -> str | None:
        for ext in (".c", ".S"):
            if obj[:-2] + ext in self.exports:
                return obj[:-2] + ext
        return None

    def _ex(self, src: str) -> tuple[list[str], list[str]]:
        e = self.exports.get(src) or {}
        return e.get("top") or [], e.get("more") or []

    def present(self, src: str, where: set[str] | None = None) -> str | None:
        """An export of the file that is in the kernel or a module (``where``: only there), or None."""
        top, more = self._ex(src)
        where = self.anywhere if where is None else where
        for e in top + more:
            if e in where:
                return e
        return None

    def file_absent(self, src: str, where: set[str] | None = None) -> str | None:
        top, _ = self._ex(src)
        if len(top) < MIN_EXPORTS or self.present(src, where):
            return None
        some = ", ".join(top[:3]) + (", ..." if len(top) > 3 else "")
        place = "the kernel's export table or any shipped module" if where is None else "the kernel's export table"
        return f"{src}: none of its {len(top)} exported symbols ({some}) is in {place}"

    def object_absent(self, obj: str, where: set[str] | None = None) -> str | None:
        """Why the object is not built: a plain object by its own file, a composite by a member it always has."""
        if obj in self.opaque:
            return None
        s = self.src(obj)
        if s:
            return self.file_absent(s, where)
        for m in self.always.get(obj, ()):
            ms = self.src(m)
            r = self.file_absent(ms, where) if ms else None
            if r:
                return f"{obj[:-2]} always includes {r}"
        return None

    def whole(self) -> tuple[float, int]:
        tot = pres = files = 0
        for src, e in self.exports.items():
            top = e.get("top") or []
            if src.startswith("arch/") or len(top) < MIN_EXPORTS:
                continue
            k = sum(1 for x in top if x in self.vm)
            if k:
                files += 1
                tot += len(top)
                pres += k
        return (pres / tot if tot else 0.0), files

    # ---- options --------------------------------------------------------------------------------------
    def _dir_built(self, d: str) -> bool:
        if self._dir_objs is None:
            idx: dict[str, list[str]] = {}
            for obj, ls in self.listed.items():
                for _, dd in ls:
                    idx.setdefault(dd, []).append(obj)
            for comp, ms in self.always.items():
                idx.setdefault(comp.rsplit("/", 1)[0] + "/" if "/" in comp else "", []).extend(ms)
            self._dir_objs = idx
        for obj in self._dir_objs.get(d, ()):
            s = self.src(obj)
            if s and self.present(s, self.vm):
                return True
        return False

    def not_built_in(self) -> dict[str, str]:
        """option -> why it is not built in (it may still be a module)."""
        if self._noty is not None:
            return self._noty
        noty: dict[str, str] = {}
        for obj in sorted(self.listed):
            ls = self.listed[obj]
            if len(ls) != 1 or obj in self.members or obj in self.opaque:
                continue
            opt, d = ls[0]
            if opt in ("y", "m", "objs") or opt.startswith("lib:") or opt in noty:
                continue
            why = self.object_absent(obj, self.vm)
            if why and self._dir_built(d):
                noty[opt] = f"CONFIG_{opt} is not built in ({why}, while {d or 'the top directory'} is built)"
        changed = True
        while changed:  # an option that needs one that is not built in is not built in either
            changed = False
            for opt in sorted(self.needs):
                if opt in noty:
                    continue
                for n in self.needs[opt]:
                    if n in noty:
                        noty[opt] = f"CONFIG_{opt} is not built in: it needs CONFIG_{n}; {noty[n]}"
                        changed = True
                        break
        self._noty = noty
        return noty

    # ---- one source file ------------------------------------------------------------------------------
    def absent(self, src: str) -> str | None:
        """Why the source file is in neither the kernel nor a shipped module, or None when that is not shown."""
        if src not in self._absent:
            self._absent[src] = self._why_absent(src)
        return self._absent[src]

    def _related_module(self, src: str, comps: list[str]) -> bool:
        parts = src.split("/")
        names = {_stem(src[:-2] + ".o")} | {_stem(c) for c in comps}
        if len(parts) > 1 and parts[-2] not in _KDIR_GENERIC:
            names.add(parts[-2].lower().replace("-", "_"))
        for n in names:
            for ms in self.module_stems:
                if ms == n or (len(n) >= 4 and ms.startswith(n)) or (len(ms) >= 4 and n.startswith(ms)):
                    return True
        return False

    def _why_absent(self, src: str) -> str | None:
        if src in self.exports and self.present(src):
            return None
        obj = src[:-2] + ".o"
        if obj in self.opaque:
            return None
        r = self.file_absent(src)
        if r:
            return r
        comps = self.members.get(obj, [])
        # the rules below reason from how the kernel tree builds the file. A module built outside the tree
        # (backports, a vendor fork) may be composed differently, so a shipped module whose name is related
        # to the file's object, composite or directory leaves it undecided.
        if self._related_module(src, comps):
            return None
        if len(comps) == 1 and obj not in self.listed:
            r = self.object_absent(comps[0])
            if r:
                return f"{src} is built only as part of {r}"
        d = src.rsplit("/", 1)[0] + "/" if "/" in src else ""
        while True:
            if d in self.direct:
                break
            for o in self.objy.get(d, ()):
                r = self.object_absent(o)
                if r:
                    return f"{src}: {d} is not built, since it always builds {r}"
            parent = d.rstrip("/").rsplit("/", 1)[0] + "/" if d.count("/") > 1 else None
            if parent is None or self.dirs.get(d) != [parent]:
                break
            d = parent
        # the object's one option is not built in, and no module of its name is shipped
        target = obj if obj in self.listed else (comps[0] if len(comps) == 1 else None)
        if target and target not in self.members and target not in self.opaque:
            ls = self.listed.get(target, [])
            if len(ls) == 1 and ls[0][0] not in ("y", "m", "objs") and not ls[0][0].startswith("lib:"):
                why = self.not_built_in().get(ls[0][0])
                if why and _stem(target) not in self.module_stems:
                    return (f"{src} is built only with CONFIG_{ls[0][0]} (as {target[:-2].rsplit('/', 1)[-1]}); {why}; "
                            f"and the image ships no module {_stem(target)}")
        return None


def _kernel_for(facts: Facts, version: str | None, data: dict, cache: dict) -> tuple[Kernel | None, str, str]:
    """(evaluator, location, why not) for a finding's kernel version."""
    want = kver3(version)
    key = want
    if key in cache:
        return cache[key]
    from ...vulns.kbuild import series_for
    out: tuple[Kernel | None, str, str] = (None, "", "")
    mine = [k for k in facts.kernel_symbols if want and kver3(k.get("version")) == want]
    if mine:
        k = mine[0]
        loc = str(k.get("location") or "")
        mf = facts.kernel_module_files or {}
        names = [str(x) for x in k.get("names") or []]
        series = series_for(k.get("version"), data)
        if len(names) < MIN_TABLE:
            out = (None, loc, f"the kernel's export table has only {len(names)} names")
        elif not any(kver3(v) == want for v in mf.get("versions") or []):
            out = (None, loc, "the image holds no module built for this kernel, so its modules may be elsewhere")
        elif series is None:
            out = (None, loc, "no build data for this kernel series")
        else:
            ev = Kernel(names, [str(x) for x in mf.get("names") or []],
                        {str(x) for x in mf.get("stems") or []} | set(facts.kernel_modules), data[series])
            ratio, files = ev.whole()
            if files < MIN_WHOLE_FILES or ratio < MIN_WHOLE:
                out = (None, loc, f"the kernel's export table looks trimmed: {ratio:.0%} of the expected names "
                                  f"of {files} built files are present")
            else:
                out = (ev, loc, "")
    cache[key] = out
    return out


def check(con: sqlite3.Connection, findings: list, facts: Facts) -> dict[int, Step]:
    out: dict[int, Step] = {}
    if not facts.kernel_symbols or not findings or not has_kfile(con):
        return out
    from ...vulns.kexports import load
    data = load()
    if not data:
        return out
    cache: dict = {}
    modules = set(facts.kernel_modules) | {str(x) for x in (facts.kernel_module_files or {}).get("stems") or []}
    for i, f in enumerate(findings):
        if not f.id.startswith("CVE-"):
            continue
        files = kernel_files(con, f.id)
        if not files:
            continue
        ev, loc, why_not = _kernel_for(facts, f.version, data, cache)
        if ev is None:
            if why_not:
                out[i] = Step("built", NAME, "unknown", why_not, evidence=(("kernel", loc),) if loc else ())
            continue
        srcs = [p for p in files if re.search(r"\.(?:c|S)$", p)]
        evid = (("kernel", loc),) + tuple(("source", p) for p in files)
        if not srcs:
            out[i] = Step("built", NAME, "unknown", "the fix touches header files only", evidence=evid)
            continue
        mod = shipped_module(files, modules) if modules else None
        if mod:
            out[i] = Step("built", NAME, "applies", f"the image ships the kernel module {mod}, built from this code",
                          evidence=(("module", mod),) + evid)
            continue
        there = [(p, ev.present(p)) for p in srcs if p in ev.exports]
        there = [(p, e) for p, e in there if e]
        if there:
            p, e = there[0]
            out[i] = Step("built", NAME, "applies", f"{p} is built: its exported symbol {e} is in the kernel or a module",
                          evidence=evid + (("symbol", e),))
            continue
        reasons = [ev.absent(p) for p in srcs]
        if all(reasons):
            out[i] = Step("built", NAME, "does_not_apply", "; ".join(reasons), "code_not_present", evid)
        else:
            out[i] = Step("built", NAME, "unknown",
                          "the export tables do not show whether the source files the fix touches are built",
                          evidence=evid)
    return out
