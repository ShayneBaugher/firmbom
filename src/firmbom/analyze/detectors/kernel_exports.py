"""The names a kernel and its modules export, for the applicability checks (firmbom.applic).

A kernel built to load modules keeps the name of every exported symbol as a NUL-terminated string in one table
(``__ksymtab_strings``); each module keeps its own in a section of that name. They say which source files were
built: see ``firmbom.vulns.kexports``. This detector names no component; it records

    facts.applicability["kernel_symbols"] = [{"location", "version", "names": [...]}]
    facts.applicability["kernel_modules"] = {"count", "versions": [...], "stems": [...], "names": [...]}

The kernel's table is found by shape, in any decompressed kernel image: a long run of C identifiers separated
by NULs. Linkers merge strings that are the tail of another, so a name may be present only as a suffix of a
longer one; the check allows for that.
"""

from __future__ import annotations

import mmap
import re
import struct

MIN_KERNEL = 1 << 20
MAX_KERNEL = 512 << 20
MAX_MODULE = 64 << 20
MIN_NAMES = 500
MAX_NAMES = 200_000
BANNER = re.compile(rb"Linux version (\d+\.\d+(?:\.\d+)?)")
RUN = re.compile(rb"(?:[A-Za-z_][A-Za-z0-9_]{1,63}\x00{1,2}){64,}")
IDENT = re.compile(rb"[A-Za-z_][A-Za-z0-9_]{1,63}(?=\x00)")
VERMAGIC = re.compile(rb"\x00vermagic=(\d+\.\d+(?:\.\d+)?)")
MODNAME = re.compile(rb"\x00name=([A-Za-z0-9_.+-]{1,64})\x00")


def kernel_names(mm) -> tuple[str | None, list[str]]:
    """(kernel release, exported names) of a decompressed kernel image; no names when it has no such table."""
    b = BANNER.search(mm)
    if not b:
        return None, []
    names: set[str] = set()
    for m in RUN.finditer(mm):
        names.update(x.decode("ascii") for x in IDENT.findall(m.group(0)))
        if len(names) > MAX_NAMES:
            return None, []
    return b.group(1).decode("ascii"), sorted(names)


def elf_section(data, name: bytes) -> bytes | None:
    """The contents of the named section of an ELF file, or None."""
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    e = "<" if data[5] == 1 else ">"
    try:
        if data[4] == 1:
            shoff, = struct.unpack_from(e + "I", data, 32)
            shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", data, 46)
            fmt, f_name, f_off, f_size = e + "IIIIIIIIII", 0, 4, 5
        else:
            shoff, = struct.unpack_from(e + "Q", data, 40)
            shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", data, 58)
            fmt, f_name, f_off, f_size = e + "IIQQQQIIQQ", 0, 4, 5
        if not shoff or shnum == 0 or shnum > 65000 or shentsize < struct.calcsize(fmt) or shstrndx >= shnum:
            return None
        hdrs = [struct.unpack_from(fmt, data, shoff + i * shentsize) for i in range(shnum)]
        s = hdrs[shstrndx]
        strtab = data[s[f_off]: s[f_off] + s[f_size]]
        for h in hdrs:
            end = strtab.find(b"\x00", h[f_name])
            if end >= 0 and strtab[h[f_name]:end] == name:
                if h[f_off] + h[f_size] > len(data):
                    return None
                return bytes(data[h[f_off]: h[f_off] + h[f_size]])
    except struct.error:
        return None
    return b""  # a well-formed ELF without that section: it exports nothing


def module_record(data) -> dict | None:
    """{"version", "name", "names"} of a kernel module (an ELF with a vermagic), or None."""
    v = VERMAGIC.search(data)
    if not v or data[:4] != b"\x7fELF":
        return None
    sec = elf_section(data, b"__ksymtab_strings")
    if sec is None:  # section table gone: every identifier in the file is the safe over-estimate
        names = {x.decode("ascii") for x in IDENT.findall(data)}
    else:
        names = {x.decode("ascii") for x in sec.split(b"\x00") if x and re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]*", x)}
    n = MODNAME.search(data)
    return {"version": v.group(1).decode("ascii"), "name": n.group(1).decode("ascii") if n else None,
            "names": names}


def stem(name: str) -> str:
    n = name.rsplit("/", 1)[-1].lower()
    n = re.sub(r"\.ko(?:\.[a-z0-9]+)?$", "", n)
    return n.replace("-", "_")


def detect_kernel_exports(view, facts) -> list:
    store = getattr(facts, "applicability", None)
    if store is None:
        return []
    by_sha: dict[str, list] = {}
    for n in view.files():
        if n.sha256:
            by_sha.setdefault(n.sha256, []).append(n)
    kernels: list[dict] = []
    mods = {"count": 0, "versions": set(), "stems": set(), "names": set()}
    for sha in sorted(by_sha):
        nodes = sorted(by_sha[sha], key=lambda n: n.path)
        node = nodes[0]
        size = node.size or 0
        if node.fmt == "elf" and size <= MAX_MODULE and any(
                n.path.endswith(".ko") or ".ko." in n.path.rsplit("/", 1)[-1] for n in nodes):
            try:
                rec = module_record(view.blob_path(node).read_bytes())
            except OSError:
                rec = None
            if rec is not None:
                mods["count"] += 1
                mods["versions"].add(rec["version"])
                mods["names"] |= rec["names"]
                for n in nodes:
                    mods["stems"].add(stem(n.path))
                if rec["name"]:
                    mods["stems"].add(stem(rec["name"]))
                continue
        if node.fmt not in (None, "data", "elf") or not MIN_KERNEL <= size <= MAX_KERNEL:
            continue
        try:
            with open(view.blob_path(node), "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                version, names = kernel_names(mm)
        except (OSError, ValueError):
            continue
        if version and len(names) >= MIN_NAMES:
            kernels.append({"location": node.path, "version": version, "names": names})
    if kernels:
        # the same table seen in a container and in what was unpacked from it: keep the fullest per release
        best: dict[str, dict] = {}
        for k in sorted(kernels, key=lambda k: (-len(k["names"]), k["location"])):
            best.setdefault(k["version"], k)
        store["kernel_symbols"] = [best[v] for v in sorted(best)]
    if mods["count"]:
        store["kernel_modules"] = {"count": mods["count"], "versions": sorted(mods["versions"]),
                                   "stems": sorted(mods["stems"]), "names": sorted(mods["names"])}
    return []


DETECTORS = [detect_kernel_exports]
