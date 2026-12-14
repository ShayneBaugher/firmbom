"""Built layer, kernel, without a configuration: the names the kernel and its modules export show which source
files were built (data: ``firmbom.vulns.kernel.kexports``).

A source file is absent when one of these holds:

  file       its unconditional exports (two or more) are in neither the kernel's export table nor any module.
             This is evidence about the file itself and holds on any tree.
  composite  it is linked into exactly one composite object; a member that composite always has is absent by
             the file rule; and no member of the composite shows an export anywhere.
  directory  its directory always builds an object that is absent, and no object of the directory shows an
             export anywhere.

The last two reason from how the upstream tree builds the file, and vendors patch that (OpenWrt makes
net/core/sock_diag.o optional: upstream it is always built). So they only hold when the whole unit is silent:
one present export of any member or neighbour and the unit is taken as built.

What upstream structure alone suggests is not a verdict. An object built only with an option that looks off
(an object only that option builds is missing, or it needs such an option), with no module of its name shipped,
is reported as "unknown" with that reasoning and the evidence kind "hint": it may rank the finding lower, it
never rules it out. A vendor patch that makes one witness optional would otherwise rule out code that is there.

A finding is ruled out when every compiled source file its fix touches is absent. An export that only this
file defines, found in the kernel or a module, is positive evidence the code is there. A header the fix touches
counts too: one in the directory of an absent source file is that code's own, but a shared one (under include/,
or anywhere else) can carry the flaw in a macro or static inline function that built files compile in, so the
finding is then "unknown" with the evidence kind "hint", never ruled out.

Preconditions, else "unknown" for every finding:
  * an export table of this very kernel (same major.minor.patch) with at least 1,000 names;
  * the table is whole: of the unconditional exports of files that have one export present, 95% are present
    (CONFIG_TRIM_UNUSED_KSYMS and OpenWrt's export stripping drop unused names; absence would prove nothing);
  * the image holds the kernel's modules: at least one module built for this kernel (a kernel image alone
    cannot say which modules sit beside it).
"""

from __future__ import annotations

import re
import sqlite3

from ...vulns.kernel.kbuild import shared_headers
from ..model import Facts, Step
from .kernel_config import _KDIR_GENERIC, has_kfile, kernel_files, kver3, shipped_module

NAME = "kernel-exports"
MIN_EXPORTS = 2
MIN_TABLE = 1000
MIN_WHOLE = 0.95
MIN_WHOLE_FILES = 50


def _stem(obj: str) -> str:
    return obj.rsplit("/", 1)[-1][:-2].lower().replace("-", "_")


def _dir(path: str) -> str:
    return path.rsplit("/", 1)[0] + "/" if "/" in path else ""


class Kernel:
    """One kernel's export evidence against one series' build structure."""

    def __init__(self, names: list[str], module_names: list[str], module_stems: set[str], data: dict):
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
        # how many source files define each exported name: architectures and alternative implementations
        # share names, and only a name with one definer says which file is there
        count: dict[str, int] = {}
        for e in self.exports.values():
            for n in set(e.get("top") or ()) | set(e.get("more") or ()):
                count[n] = count.get(n, 0) + 1
        self.definers = count
        parts: dict[str, list[str]] = {}
        for obj, comps in self.members.items():
            for c in comps:
                parts.setdefault(c, []).append(obj)
        self.parts = parts
        in_dir: dict[str, set[str]] = {}
        for obj in list(self.listed) + list(self.members):
            in_dir.setdefault(_dir(obj), set()).add(obj)
        self.in_dir = in_dir
        self._absent: dict[str, str | None] = {}
        self._off: dict[str, str] | None = None

    # ---- files --------------------------------------------------------------------------------------
    def src(self, obj: str) -> str | None:
        for ext in (".c", ".S"):
            if obj[:-2] + ext in self.exports:
                return obj[:-2] + ext
        return None

    def _ex(self, src: str) -> list[str]:
        e = self.exports.get(src) or {}
        return (e.get("top") or []) + (e.get("more") or [])

    def shows(self, src: str, where: set[str] | None = None) -> str | None:
        """An export of the file found in the kernel or a module (``where``: only there). The name may also be
        another file's: this is the cautious question "could it be built?"."""
        where = self.anywhere if where is None else where
        for e in self._ex(src):
            if e in where:
                return e
        return None

    def proves(self, src: str, where: set[str] | None = None) -> str | None:
        """An export only this file defines, found in the kernel or a module: the file is built."""
        where = self.anywhere if where is None else where
        for e in self._ex(src):
            if e in where and self.definers.get(e) == 1:
                return e
        return None

    def file_absent(self, src: str, where: set[str] | None = None) -> str | None:
        top = (self.exports.get(src) or {}).get("top") or []
        if len(top) < MIN_EXPORTS or self.shows(src, where):
            return None
        some = ", ".join(top[:3]) + (", ..." if len(top) > 3 else "")
        place = "the kernel's export table or any shipped module" if where is None else "the kernel's export table"
        return f"{src}: none of its {len(top)} exported symbols ({some}) is in {place}"

    def _silent(self, objs) -> bool:
        for o in objs:
            s = self.src(o)
            if s and self.shows(s):
                return False
            for m in self.parts.get(o, ()):
                ms = self.src(m)
                if ms and self.shows(ms):
                    return False
        return True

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

    # ---- units --------------------------------------------------------------------------------------
    def composite_absent(self, comp: str) -> str | None:
        if comp in self.opaque or not self._silent(self.parts.get(comp, ())):
            return None
        for m in self.always.get(comp, ()):
            ms = self.src(m)
            r = self.file_absent(ms) if ms and m not in self.opaque else None
            if r:
                return f"{comp[:-2]} always includes {r}, and no part of it shows an export"
        return None

    def directory_absent(self, d: str) -> str | None:
        if d in self.direct or not self._silent(self.in_dir.get(d, ())):
            return None
        for o in self.objy.get(d, ()):
            s = self.src(o)
            r = (self.file_absent(s) if s else self.composite_absent(o)) if o not in self.opaque else None
            if r:
                return f"{d} is not built: it always builds {r}, and nothing in it shows an export"
        return None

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

    def absent(self, src: str) -> str | None:
        """Why the source file is in neither the kernel nor a shipped module, or None when that is not shown."""
        if src not in self._absent:
            self._absent[src] = self._why_absent(src)
        return self._absent[src]

    def _why_absent(self, src: str) -> str | None:
        if self.shows(src):
            return None
        obj = src[:-2] + ".o"
        if obj in self.opaque:
            return None
        r = self.file_absent(src)
        if r:
            return r
        comps = self.members.get(obj, [])
        # a module built outside the tree (backports, a vendor fork) may be composed differently: a shipped
        # module whose name is related to the file's object, composite or directory leaves it undecided
        if self._related_module(src, comps):
            return None
        if len(comps) == 1 and obj not in self.listed:
            r = self.composite_absent(comps[0])
            if r:
                return f"{src} is built only as part of {r}"
        d = _dir(src)
        while True:
            r = self.directory_absent(d)
            if r:
                return f"{src}: {r}"
            parent = d.rstrip("/").rsplit("/", 1)[0] + "/" if d.count("/") > 1 else None
            if parent is None or self.dirs.get(d) != [parent] or d in self.direct:
                return None
            d = parent

    # ---- hints: what upstream structure suggests, never a verdict ------------------------------------
    def options_off(self) -> dict[str, str]:
        """option -> why it looks not built in. Upstream structure only: a vendor patch can make it wrong."""
        if self._off is not None:
            return self._off
        off: dict[str, str] = {}
        for obj in sorted(self.listed):
            ls = self.listed[obj]
            if len(ls) != 1 or obj in self.members or obj in self.opaque or obj.startswith("arch/"):
                continue
            opt, d = ls[0]
            if opt in ("y", "m", "objs") or opt.startswith("lib:") or opt in off:
                continue
            s = self.src(obj)
            why = self.file_absent(s, self.vm) if s else None
            if why is None and not s:
                for m in self.always.get(obj, ()):
                    ms = self.src(m)
                    why = self.file_absent(ms, self.vm) if ms else None
                    if why:
                        break
            if why and any(self.src(o) and self.proves(self.src(o), self.vm) for o in self.in_dir.get(d, ())):
                off[opt] = f"CONFIG_{opt} looks off ({why}, while {d or 'the top directory'} is built)"
        changed = True
        while changed:
            changed = False
            for opt in sorted(self.needs):
                if opt not in off:
                    n = next((n for n in self.needs[opt] if n in off), None)
                    if n:
                        off[opt] = f"CONFIG_{opt} needs CONFIG_{n}; {off[n]}"
                        changed = True
        self._off = off
        return off

    def hint(self, src: str) -> str | None:
        obj = src[:-2] + ".o"
        comps = self.members.get(obj, [])
        target = obj if obj in self.listed else (comps[0] if len(comps) == 1 else None)
        if not target or target in self.members or target in self.opaque or obj in self.opaque:
            return None
        ls = self.listed.get(target, [])
        if len(ls) != 1 or ls[0][0] in ("y", "m", "objs") or ls[0][0].startswith("lib:"):
            return None
        why = self.options_off().get(ls[0][0])
        if why and _stem(target) not in self.module_stems and not self._related_module(src, comps):
            return f"{src} is built only with CONFIG_{ls[0][0]}; {why}; and the image ships no module {_stem(target)}"
        return None


def _kernel_for(facts: Facts, version: str | None, data: dict, cache: dict) -> tuple[Kernel | None, str, str]:
    """(evaluator, location, why not) for a finding's kernel version."""
    want = kver3(version)
    if want in cache:
        return cache[want]
    from ...vulns.kernel.kbuild import series_for
    out: tuple[Kernel | None, str, str] = (None, "", "")
    mine = [k for k in facts.kernel_symbols if want and kver3(k.get("version")) == want]
    if len({tuple(sorted(str(x) for x in k.get("names") or [])) for k in mine}) > 1:
        # two kernels of this version with different export tables: different builds, and which one the finding
        # is about is not known
        out = (None, str(mine[0].get("location") or ""), "the image holds several kernels of this version with "
                                                          "different export tables")
        cache[want] = out
        return out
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
    cache[want] = out
    return out


def check(con: sqlite3.Connection, findings: list, facts: Facts) -> dict[int, Step]:
    out: dict[int, Step] = {}
    if not facts.kernel_symbols or not findings or not has_kfile(con):
        return out
    from ...vulns.kernel.kexports import load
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
        proof = next(((p, e) for p in srcs for e in [ev.proves(p)] if e), None)
        if proof:
            out[i] = Step("built", NAME, "applies",
                          f"{proof[0]} is built: {proof[1]}, which only it exports, is in the kernel or a module",
                          evidence=evid + (("symbol", proof[1]),))
            continue
        reasons = [ev.absent(p) for p in srcs]
        if all(reasons):
            shared = shared_headers(files)
            if shared:
                out[i] = Step("built", NAME, "unknown",
                              "the source files the fix touches are not built (" + "; ".join(reasons) + "), but it "
                              "also changes shared headers (" + ", ".join(shared) + ") that built code may compile in",
                              evidence=evid + (("hint", "shared-header"),))
                continue
            out[i] = Step("built", NAME, "does_not_apply", "; ".join(reasons), "code_not_present", evid)
            continue
        hints = [ev.absent(p) or ev.hint(p) for p in srcs]
        if all(hints):
            out[i] = Step("built", NAME, "unknown", "probably not built, by the upstream build rules (a vendor "
                          "patch could change them, so this does not rule the finding out): " + "; ".join(hints),
                          evidence=evid + (("hint", "kernel-option-off"),))
        else:
            out[i] = Step("built", NAME, "unknown",
                          "the export tables do not show whether the source files the fix touches are built",
                          evidence=evid)
    return out
