"""What a kernel leaves behind when a source file is built, and how files are built together.

A kernel that loads modules keeps the name of every symbol it exports (``EXPORT_SYMBOL(name)``) as a string; so
does each module. A source file whose unconditional exports are all missing from the kernel and from every
shipped module was not built. That alone decides the files that export something; Kbuild structure carries the
answer to the files built with them:

  * a composite object (``btrfs-y := super.o inode.o``) is built whole or not at all;
  * a directory whose Makefile builds an object unconditionally (``obj-y += core.o``) was not entered when that
    object is missing;
  * an option whose only object is missing is not built in, and neither is any option that needs it
    (``select``, plain ``depends on``); what such an option builds is then a module or absent.

This module reads that structure out of a kernel source tarball (per series, like ``kbuild``) into
``data/kernel_exports.json.xz``:

    {"6.1": {"exports": {"lib/acme.c": {"top": ["acme_a", "acme_b"], "more": ["acme_dbg"]}},
             "members": {"fs/acme/inode.o": ["fs/acme/acme.o"]},       # object -> composites it is linked into
             "always": {"fs/acme/acme.o": ["fs/acme/super.o"]},       # composite -> members it always has
             "objy": {"lib/": ["lib/acme.o"]},                        # directory -> objects it always builds
             "listed": {"fs/acme/acme.o": [["ACME_FS", "fs/acme/"]]}, # object -> every (option, Makefile dir) listing
             "dirs": {"fs/acme/": ["fs/"]},                           # directory -> the Makefile dirs that enter it
             "direct": ["drivers/acme/"],                             # directories with objects named from outside
             "needs": {"ACME_FS": ["BLOCK", "CRC32"]}}}               # option built in => these are built in

``top`` are the exports outside every ``#if``: present whenever the file is built. ``more`` are the others, which
only ever count as evidence that a file *is* built. Evaluation is in ``firmbom.applic.checks.kernel_exports``.
"""

from __future__ import annotations

import json
import lzma
import re
import tarfile
from functools import lru_cache
from pathlib import Path
from typing import Iterable

from .kbuild import _ASSIGN, _COND, _SKIP_BASES, _norm

_DATA = Path(__file__).resolve().parent.parent / "data" / "kernel_exports.json.xz"

_EXPORT = re.compile(r"^\s*EXPORT_(?:SYMBOL(?:_GPL)?(?:_FUTURE)?|SYMBOL_NS(?:_GPL)?|SYMBOL_FOR_MODULES|"
                     r"SYMBOL_GPL_FOR_MODULES)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*[,)]")
_SKIP_TREES = ("tools/", "scripts/", "Documentation/", "samples/", "usr/")
_LOOSE_ASSIGN = re.compile(r"^\s*(?P<lhs>[^\s=:+?][^=]*?)\s*(?:\+=|:=|\?=|=)\s*(?P<rhs>.*)$")
_MK_OPEN = re.compile(r"^\s*(?:ifeq|ifneq|ifdef|ifndef)\b")
_MK_CLOSE = re.compile(r"^\s*endif\b")
_KC_ENTRY = re.compile(r"^(?:menu)?config\s+([A-Za-z0-9_]+)\s*$")
_KC_DEPENDS = re.compile(r"^\s+depends\s+on\s+([A-Za-z0-9_]+(?:\s*&&\s*[A-Za-z0-9_]+)*)\s*$")
_KC_SELECT = re.compile(r"^\s+select\s+([A-Za-z0-9_]+)\s*$")
_KC_END = re.compile(r"^(?:config|menuconfig|choice|endchoice|menu|endmenu|if|endif|source|comment|mainmenu)\b")


def exports_of(text: str) -> tuple[list[str], list[str]]:
    """(exports outside every preprocessor conditional, the other exports) of one C or assembly source."""
    depth = 0
    top: set[str] = set()
    more: set[str] = set()
    for line in text.splitlines():
        s = line.lstrip()
        if s.startswith("#"):
            d = s[1:].lstrip()
            if d.startswith("if"):  # if, ifdef, ifndef
                depth += 1
            elif d.startswith("endif"):
                depth = max(0, depth - 1)
            continue
        if "EXPORT_" not in line:
            continue
        m = _EXPORT.match(line)
        if m:
            (top if depth == 0 else more).add(m.group(1))
    return sorted(top), sorted(more - top)


def _mk_lines(text: str) -> Iterable[tuple[str, int]]:
    cur, depth = "", 0
    for line in text.splitlines():
        if "#" in line:
            line = line.split("#", 1)[0]
        if line.endswith("\\"):
            cur += line[:-1] + " "
            continue
        full, cur = cur + line, ""
        if _MK_OPEN.match(full):
            depth += 1
        elif _MK_CLOSE.match(full):
            depth = max(0, depth - 1)
        else:
            yield full, depth
    if cur:
        yield cur, depth


class _Tree:
    def __init__(self) -> None:
        self.members: dict[str, set[str]] = {}
        self.always: dict[str, set[str]] = {}
        self.objy: dict[str, set[str]] = {}
        self.listed: dict[str, set[tuple[str, str]]] = {}
        self.dirs: dict[str, set[str]] = {}
        self.direct: set[str] = set()
        self.opaque: set[str] = set()  # objects and directories some line names in a way this parser cannot follow

    def makefile(self, text: str, d: str) -> None:
        for line, depth in _mk_lines(text):
            m = _ASSIGN.match(line)
            if not m:
                # a left side with spaces, obj-$(subst m,y,$(CONFIG_X)): its objects are built in ways not read
                m2 = _LOOSE_ASSIGN.match(line)
                if m2 and not line.startswith("\t"):
                    named = [_norm(d + t) + ("/" if t.endswith("/") else "") for t in m2.group("rhs").split()
                             if t.endswith((".o", "/")) and "$" not in t and not t.startswith("-")]
                    if named:
                        self.opaque.update(named)
                        self.opaque.add(d)
                continue
            lhs, rhs = m.group("lhs"), m.group("rhs")
            toks = [t for t in rhs.split() if t.endswith((".o", "/", ".a")) and not t.startswith("-")]
            if not toks:
                continue
            c = _COND.match(lhs)
            base = c.group("base") if c else lhs
            if c and (base in _SKIP_BASES or base.startswith(("hostprogs", "always", "subdir", "userprogs"))):
                continue
            plain = [(_norm(d + t) + ("/" if t.endswith("/") else "")) for t in toks if "$" not in t]
            # a computed left side ($(subst m,y,...), a variable name) or computed objects: whatever this line
            # may build is beyond this parser, so the objects it names and its directory decide nothing
            if c is None or "$" in base or "/" in base or any("$" in t for t in rhs.split()):
                self.opaque.update(plain)
                self.opaque.add(d)
                if c is None or "$" in base or "/" in base:
                    continue
            cond = c.group("sym") or c.group("cond")
            for tgt in plain:
                tdir = tgt.rstrip("/").rsplit("/", 1)[0] + "/" if "/" in tgt.rstrip("/") else ""
                if tgt.endswith("/"):
                    self.dirs.setdefault(tgt, set()).add(d)
                    continue
                if tdir != d:
                    self.direct.add(tdir)
                if base in ("obj", "lib"):
                    self.listed.setdefault(tgt, set()).add((cond if base == "obj" else "lib:" + cond, d))
                    if base == "obj" and cond == "y" and depth == 0 and tdir == d:
                        self.objy.setdefault(d, set()).add(tgt)
                else:
                    comp = _norm(d + base + ".o")
                    self.members.setdefault(tgt, set()).add(comp)
                    if cond in ("y", "objs") and depth == 0 and tdir == d:
                        self.always.setdefault(comp, set()).add(tgt)

    def result(self) -> dict:
        op = self.opaque
        return {
            "members": {k: sorted(v) for k, v in sorted(self.members.items())},
            "always": {k: sorted(x for x in v if x not in op) for k, v in sorted(self.always.items()) if k not in op},
            "objy": {k: sorted(x for x in v if x not in op) for k, v in sorted(self.objy.items()) if k not in op},
            "listed": {k: sorted([a, b] for a, b in v) for k, v in sorted(self.listed.items())},
            "dirs": {k: sorted(v) for k, v in sorted(self.dirs.items())},
            "direct": sorted(self.direct | {x for x in op if x.endswith("/")}),
            "opaque": sorted(x for x in op if not x.endswith("/")),
        }


def needs_from_kconfig(texts: Iterable[str]) -> dict[str, list[str]]:
    """option -> options that are built in whenever it is: its unconditional ``select`` lines and the terms of
    a plain ``depends on A && B``. An option defined more than once keeps only what every definition says."""
    seen: dict[str, list[set[str]]] = {}
    for text in texts:
        cur: str | None = None
        need: set[str] = set()
        in_help = False
        for line in text.splitlines():
            if _KC_END.match(line):
                if cur is not None:
                    seen.setdefault(cur, []).append(need)
                e = _KC_ENTRY.match(line)
                cur, need, in_help = (e.group(1) if e else None), set(), False
                continue
            if cur is None or in_help:
                continue
            if re.match(r"^\s+(?:help|---help---)\s*$", line):
                in_help = True
                continue
            d = _KC_DEPENDS.match(line)
            if d:
                need.update(x.strip() for x in d.group(1).split("&&"))
                continue
            s = _KC_SELECT.match(line)
            if s:
                need.add(s.group(1))
        if cur is not None:
            seen.setdefault(cur, []).append(need)
    out = {}
    for k, defs in seen.items():
        common = set.intersection(*defs) - {k}
        if common:
            out[k] = sorted(common)
    return dict(sorted(out.items()))


def from_tree(files: Iterable[tuple[str, str]]) -> dict:
    """The record of one series from (path relative to the source root, text) of its sources, Makefiles and
    Kconfig files."""
    tree = _Tree()
    exports: dict[str, dict[str, list[str]]] = {}
    kconfigs: list[str] = []
    for path, text in files:
        if path.startswith(_SKIP_TREES):
            continue
        name = path.rsplit("/", 1)[-1]
        d = path[: len(path) - len(name)]
        if name in ("Makefile", "Kbuild"):
            tree.makefile(text, d)
        elif name.startswith("Kconfig"):
            kconfigs.append(text)
        elif name.endswith((".c", ".S")) and "EXPORT_" in text:
            top, more = exports_of(text)
            if top or more:
                exports[path] = {"top": top, **({"more": more} if more else {})}
    return {"exports": dict(sorted(exports.items())), **tree.result(), "needs": needs_from_kconfig(kconfigs)}


def from_tarball(path: Path) -> tuple[str, dict]:
    series = re.search(r"linux-(\d+\.\d+)", Path(path).name)

    def files():
        with tarfile.open(path) as t:
            for m in t:
                if not m.isfile():
                    continue
                rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
                base = rel.rsplit("/", 1)[-1]
                if base in ("Makefile", "Kbuild") or base.startswith("Kconfig") or base.endswith((".c", ".S")):
                    if rel.startswith(_SKIP_TREES):
                        continue
                    f = t.extractfile(m)
                    if f is not None:
                        yield rel, f.read().decode("utf-8", "replace")

    return (series.group(1) if series else "?"), from_tree(files())


def write_data(tarballs: list[Path], out: Path = _DATA) -> dict[str, int]:
    data = {}
    for p in tarballs:
        series, rec = from_tarball(p)
        data[series] = rec
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    out.write_bytes(lzma.compress(raw, preset=9 | lzma.PRESET_EXTREME))
    return {s: len(v["exports"]) for s, v in data.items()}


@lru_cache(maxsize=1)
def load() -> dict:
    try:
        return json.loads(lzma.decompress(_DATA.read_bytes()))
    except (OSError, lzma.LZMAError, ValueError):
        return {}
