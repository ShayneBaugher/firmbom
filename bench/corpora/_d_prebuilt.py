"""Corpus D: defined global function and object symbols of every prebuilt static archive in an ESP-IDF tree.

Runs inside the espressif/idf image (mounted from bench/corpora at run time; standard library only):

    python3 /src/_d_prebuilt.py --idf /opt/esp/idf --version 5.4.5 --out /out

Writes ``<out>/prebuilt-libs-idf-<version>.json``:
``{"idf_version": ..., "archives": {"components/esp_wifi/lib/esp32/libnet80211.a": ["fn", ...], ...}}``.
Only archives (``*.a``) are read. For each ELF member the symbols that are defined (st_shndx != SHN_UNDEF), GLOBAL
(weak and local symbols are dropped), of type FUNC or OBJECT are kept. No firmbom code is involved: this is the
build's own prebuilt libraries.
"""

from __future__ import annotations

import argparse
import json
import os
import struct
from pathlib import Path

SHT_SYMTAB = 2
STT_OBJECT = 1
STT_FUNC = 2
STB_GLOBAL = 1
SHN_UNDEF = 0


def _elf_functions(data: bytes) -> list[str]:
    """Defined global FUNC/OBJECT symbols of one ELF relocatable (ELF32 or ELF64, either byte order)."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return []
    is64 = data[4] == 2
    endian = "<" if data[5] == 1 else ">"
    if is64:
        (e_shoff,) = struct.unpack_from(endian + "Q", data, 0x28)
        e_shentsize, e_shnum = struct.unpack_from(endian + "HH", data, 0x3A)
    else:
        (e_shoff,) = struct.unpack_from(endian + "I", data, 0x20)
        e_shentsize, e_shnum = struct.unpack_from(endian + "HH", data, 0x2E)
    if not e_shoff or not e_shnum:
        return []
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if is64:
            name, typ, flags, addr, sh_off, sh_size, link, info, align, entsize = struct.unpack_from(
                endian + "IIQQQQIIQQ", data, off)
        else:
            name, typ, flags, addr, sh_off, sh_size, link, info, align, entsize = struct.unpack_from(
                endian + "IIIIIIIIII", data, off)
        sections.append((typ, sh_off, sh_size, link, entsize))
    names: list[str] = []
    for typ, sh_off, sh_size, link, entsize in sections:
        if typ != SHT_SYMTAB or not entsize:
            continue
        str_off = sections[link][1]
        for j in range(sh_size // entsize):
            base = sh_off + j * entsize
            if is64:
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                    endian + "IBBHQQ", data, base)
            else:
                st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from(
                    endian + "IIIBBH", data, base)
            # defined, GLOBAL (weak and local symbols are left out: weak ones are overridable, locals never link
            # across objects), of type FUNC or OBJECT
            if st_shndx == SHN_UNDEF or (st_info >> 4) != STB_GLOBAL or (st_info & 0xF) not in (STT_FUNC, STT_OBJECT):
                continue
            end = data.find(b"\x00", str_off + st_name)
            if end < 0:
                continue
            name = data[str_off + st_name:end].decode("utf-8", "replace")
            if name:
                names.append(name)
    return names


def _ar_members(data: bytes):
    """(name, payload) of each member of a System V / GNU ar archive."""
    if data[:8] != b"!<arch>\n":
        return
    pos = 8
    long_names = b""
    while pos + 60 <= len(data):
        hdr = data[pos:pos + 60]
        size = int(hdr[48:58].decode("ascii").strip() or 0)
        raw = hdr[0:16].decode("ascii", "replace").rstrip()
        body = data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
        if raw == "/" or raw == "/SYM64/":
            continue
        if raw == "//":
            long_names = body
            continue
        if raw.startswith("/") and raw[1:].strip().isdigit():
            start = int(raw[1:].strip())
            end = long_names.find(b"/\n", start)
            name = long_names[start:end].decode("utf-8", "replace")
        else:
            name = raw.rstrip("/")
        yield name, body


def archive_bytes_functions(data: bytes) -> list[str]:
    out: set[str] = set()
    for _name, payload in _ar_members(data):
        out.update(_elf_functions(payload))
    return sorted(out)


def archive_functions(path: Path) -> list[str]:
    return archive_bytes_functions(path.read_bytes())


def collect_zip(zip_path: Path, zip_url: str, zip_sha256: str, zip_bytes: int, version: str) -> dict:
    """Defined global FUNC/OBJECT symbols of every ``*.a`` under ``components/`` in an ESP-IDF release zip.

    The zip is untrusted data: each member is read in memory with ``ZipFile.open`` and nothing is extracted to disk.
    Member names are used only as dictionary keys (no paths are built from them). The top-level folder of the zip
    (``esp-idf-v<version>/``) is stripped so the keys match the container collector (``components/...``).
    """
    import zipfile

    archives: dict[str, list[str]] = {}
    with zipfile.ZipFile(zip_path) as zf:
        names = [i for i in zf.infolist() if not i.is_dir()]
        for info in names:
            name = info.filename.replace("\\", "/")
            if not name.endswith(".a") or "/components/" not in "/" + name:
                continue
            rel = name.split("/components/", 1)[1]
            if name.startswith("/") or ".." in name.split("/"):
                continue  # refuse odd member names outright
            key = "components/" + rel
            try:
                data = zf.read(info)
                archives[key] = archive_bytes_functions(data)
            except (OSError, ValueError, struct.error, zipfile.BadZipFile):
                archives[key] = []
    archives = dict(sorted(archives.items()))
    return {"idf_version": version, "idf_root": "/opt/esp/idf", "archive_count": len(archives),
            "source": {"kind": "release zip", "url": zip_url, "sha256": zip_sha256, "bytes": zip_bytes},
            "archives": archives}


def collect(idf_root: Path) -> dict[str, list[str]]:
    archives: dict[str, list[str]] = {}
    for dirpath, _dirs, files in os.walk(idf_root):
        for f in files:
            if not f.endswith(".a"):
                continue
            p = Path(dirpath) / f
            rel = p.relative_to(idf_root).as_posix()
            try:
                archives[rel] = archive_functions(p)
            except (OSError, ValueError, struct.error):
                archives[rel] = []
    return dict(sorted(archives.items()))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--idf", default="/opt/esp/idf")
    ap.add_argument("--version", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    archives = collect(Path(a.idf))
    doc = {"idf_version": a.version, "idf_root": a.idf, "archive_count": len(archives),
           "archives": archives}
    out = Path(a.out) / f"prebuilt-libs-idf-{a.version}.json"
    out.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
    print(f"archives {len(archives)} symbols {sum(len(v) for v in archives.values())} -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
