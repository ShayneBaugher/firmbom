"""Linker map files: the static libraries an image was linked from.

Bare-metal, RTOS and AUTOSAR deliveries usually ship (or keep beside the image) the linker's map file. It
names every archive member pulled into the image, and so every static library, including the toolchain's
runtime libraries that leave no strings in the binary: GNU ld ``libc_nano.a(lib_a-memcpy.o)`` and the
"Archive member included" section, armlink ``c_w.l(__main.o)``, TI ``rtsv7M4_T_le_eabi.lib : memcpy_t2.asm.obj``,
IAR ILINK ``dl7M_tlf.a: [2]`` module summaries, Green Hills ``libansi.a(ccvsprnt.o)``.

Each library becomes a component (type library, file-less, its map named in the evidence) with the number of
members linked and the linker that wrote the map. Toolchain runtimes are named for what they are: newlib (or
newlib-nano, picolibc), libgcc and libstdc++ with the GCC version from ``lib/gcc/<target>/<version>/``, the Arm
Compiler C/C++ libraries, the IAR DLIB runtime and the TI run-time support library.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from ...model import ORIGIN_OSS, ORIGIN_PROPRIETARY, Candidate, Evidence
from ._util import item

MAX_MAP = 64 << 20
HEAD = 256 << 10
MAP_NAME = re.compile(r"(?i)\.(?:map|mapfile)$")
LINKERS = [
    (re.compile(r"IAR ELF Linker V(?P<v>\d+\.\d+(?:\.\d+)*)"), "IAR ILINK"),
    (re.compile(r"Component: (?P<c>[^\n]{1,120}?) Tool: armlink"), "armlink"),
    # (the look-aheads end a match attempt where the next one starts: a line repeating the words stays linear)
    (re.compile(r"TI (?:ARM|ARM Clang|C2000|MSP430|C6000|PRU)(?: Clang)? Linker(?:(?!TI )[^\n])*? "
                r"v(?P<v>\d+\.\d+\.\d+(?:\.\w+)?)"), "TI linker"),
    (re.compile(r"Green Hills Software(?:(?!Green Hills)[^\n])*?Linker|\bELXR\b|"
                r"Load Map\b(?:(?!Load Map)[^\n])*\n[^\n]*Image Summary"), "Green Hills linker"),
    (re.compile(r"Linker script and memory map|Archive member included to satisfy reference by file"), "GNU ld"),
]
# anchored on the archive extension (the token before it is found by walking back), so that a hostile file of
# long tokens cannot make the match quadratic
MEMBER = re.compile(r"\.(?:a|lib|l)(?:\((?P<obj>[^()\s]{1,256})\)|[ \t]+:[ \t]+(?P<obj2>[^\s()]{1,256}\.(?:obj|o)))")
IAR_LIB = re.compile(r"(?m)^(?P<lib>\S+\.a): \[\d+\]")
GCC_DIR = re.compile(r"/lib/gcc(?:-lib)?/(?P<target>[^/]+)/(?P<v>\d+\.\d+(?:\.\d+)?)/")
NEWLIB = {"c", "g", "m", "c_nano", "g_nano", "m_nano", "nosys", "rdimon", "rdimon_nano", "rdpmon", "redboot"}
ARM_LIB = re.compile(r"^(?:c|m|f|fz|fj|g|h|cpp|cpprt|mc|mf|vfpsupport)_[a-z0-9]+\.l$")
IAR_RT = re.compile(r"^(?:dl|rt|m|sh|shb|dbg|cpp)[0-9][a-z0-9_]*\.a$", re.I)
TI_RT = re.compile(r"^rts[a-z0-9_]*\.lib$", re.I)


def map_linker(text: str) -> str | None:
    for rx, name in LINKERS:
        m = rx.search(text)
        if m:
            g = m.groupdict()
            if g.get("v"):
                return f"{name} {g['v']}"
            if g.get("c"):
                return f"{name} ({g['c'].strip()})"
            return name
    return None


def map_libraries(text: str, linker: str | None) -> dict[str, set[str]]:
    """{archive path as written: {member objects}} of a linker map."""
    libs: dict[str, set[str]] = {}
    for m in MEMBER.finditer(text):
        lo = max(0, m.start() - 512)
        seg = text[lo:m.start()]
        cut = max((i for i in (seg.rfind(c) for c in " \t\r\n()\"'<>|*?") if i >= 0), default=-1)
        if cut < 0 and lo > 0:
            continue  # a token longer than any path
        stem = seg[cut + 1:]
        if not stem:
            continue
        lib = stem + text[m.start():m.end()].split("(", 1)[0].split()[0]
        if len(lib) > 512 or len(re.sub(r"\.(?:a|lib|l)$", "", _base(lib))) < 1:
            continue
        libs.setdefault(lib, set()).add(m.group("obj") or m.group("obj2"))
    if linker and linker.startswith("IAR"):
        for m in IAR_LIB.finditer(text):
            libs.setdefault(m.group("lib"), set())
    return libs


def _base(lib: str) -> str:
    return PurePosixPath(lib.replace("\\", "/")).name


def classify(lib: str, linker: str | None) -> dict:
    """Component identity of one linked archive."""
    path = lib.replace("\\", "/")
    base = _base(lib)
    stem = re.sub(r"\.(?:a|lib|l)$", "", base)
    short = stem[3:] if stem.startswith("lib") else stem
    lk = linker or ""
    gcc = GCC_DIR.search(path)
    if short in ("gcc", "gcc_eh", "gcc_s", "gcov") or (gcc and short in ("gcc", "gcc_eh")):
        return {"name": "libgcc", "version": gcc.group("v") if gcc else None, "supplier": "GNU Project",
                "origin": ORIGIN_OSS, "licenses": ["GPL-3.0-or-later WITH GCC-exception-3.1"], "cpe": "gnu:gcc"}
    if short in ("stdc++", "stdc++_nano", "supc++", "supc++_nano"):
        return {"name": "libstdc++", "version": gcc.group("v") if gcc else None, "supplier": "GNU Project",
                "origin": ORIGIN_OSS, "licenses": ["GPL-3.0-or-later WITH GCC-exception-3.1"], "cpe": "gnu:gcc"}
    if short in NEWLIB and base.endswith(".a") and not lk.startswith("IAR"):
        if "picolibc" in path:
            return {"name": "picolibc", "supplier": "picolibc project", "origin": ORIGIN_OSS, "licenses": []}
        if "musl" in path:
            return {"name": "musl", "supplier": "musl libc", "origin": ORIGIN_OSS, "licenses": ["MIT"],
                    "cpe": "musl-libc:musl"}
        if gcc and not gcc.group("target").endswith(("-elf", "-eabi", "-eabihf", "-elf32", "-none")) \
                and "linux" in gcc.group("target"):
            return {"name": f"lib{short}", "origin": "unknown"}  # a static glibc/uclibc piece, not newlib
        name = "newlib-nano" if short.endswith("_nano") else "newlib"
        return {"name": name, "supplier": "Red Hat / newlib project", "origin": ORIGIN_OSS,
                "licenses": ["LicenseRef-newlib"], "cpe": "newlib_project:newlib"}
    if base.endswith(".l") and ARM_LIB.match(base):
        return {"name": "arm-compiler-runtime", "supplier": "Arm Limited", "origin": ORIGIN_PROPRIETARY,
                "licenses": ["LicenseRef-proprietary"]}
    if lk.startswith("IAR") and IAR_RT.match(base):
        return {"name": "iar-dlib-runtime", "supplier": "IAR Systems AB", "origin": ORIGIN_PROPRIETARY,
                "licenses": ["LicenseRef-proprietary"]}
    if TI_RT.match(base):
        m = re.search(r"ti-cgt-[a-z0-9]+_(?P<v>\d+\.\d+\.\d+)", path, re.I)
        return {"name": "ti-rts", "version": m.group("v") if m else None, "supplier": "Texas Instruments",
                "origin": ORIGIN_PROPRIETARY, "licenses": []}
    return {"name": short or stem, "origin": "unknown"}


def _looks_like_map(head: str) -> bool:
    return bool(map_linker(head)) or "Memory Configuration" in head or "MODULE SUMMARY" in head


def detect_linker_maps(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for sha, nodes in sorted(view.unique_leaf_files().items()):
        node = nodes[0]
        if not any(MAP_NAME.search(n.path) for n in nodes) or not 0 < (node.size or 0) <= MAX_MAP:
            continue
        with item(facts, node.path):
            raw = view.read(node, MAX_MAP)
            if b"\x00" in raw[:4096]:
                continue
            text = raw.decode("utf-8", "replace")
            if _looks_like_map(text[:HEAD]):
                out.extend(_from_map(node, text))
    return out


def _from_map(node, text: str) -> list[Candidate]:
    """The libraries one linker map names."""
    out: list[Candidate] = []
    linker = map_linker(text)
    libs = map_libraries(text, linker)
    merged: dict[str, dict] = {}
    for lib in sorted(libs):
        ident = classify(lib, linker)
        key = (ident["name"], ident.get("version"))
        e = merged.setdefault(key, {"ident": ident, "archives": set(), "objs": set()})
        e["archives"].add(_base(lib))
        e["objs"] |= {f"{_base(lib)}({o})" for o in libs[lib]}
    for (name, version), e in sorted(merged.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
        ident = e["ident"]
        props = {"firmbom:linked_archives": ", ".join(sorted(e["archives"])),
                 "firmbom:linked_objects": str(len(e["objs"])), "firmbom:linker_map": node.path}
        if linker:
            props["firmbom:linker"] = linker
        out.append(Candidate(
            name=name, version=version, type="library", supplier=ident.get("supplier"),
            origin=ident.get("origin", "unknown"), licenses=list(ident.get("licenses") or ()),
            purl_type="generic", cpe=ident.get("cpe"), files=[], owns_files=False, properties=props,
            evidence=[Evidence("linker-map", f"static library linked into the image ({linker or 'linker map'})",
                               node.path, ", ".join(sorted(e["objs"]))[:200], 0.75)]))
    return out


DETECTORS = [detect_linker_maps]
