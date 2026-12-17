"""Libraries named by the constant tables of their code.

A small library linked statically into a stripped program can leave no string or symbol of its own: a static lz4
keeps only the release its LZ4_versionString() returns ("1.9.4"), nothing that names the project. Its code keeps
fixed lookup tables the compiler emits as data. LZ4_decompress_generic's offset tables (inc32table
{0,1,2,1,0,4,4,4} and dec64table {0,0,0,-1,-4,1,2,3}, both as 32-bit words) sit side by side in every lz4 release
since r131 and in no other library.

A table names the project; the release is a whole-string literal on the project's own release lines in the same
file (what its version function returns), taken only when exactly one distinct such literal is there.
"""

from __future__ import annotations

import mmap
import re
import struct

from ...model import Candidate, Evidence
from ..rules.index import get_database
from ._util import item

MAX_FILE = 64 << 20
MIN_FILE = 2048
SCAN_FORMATS = {"elf", "pe", "mz", "macho", "macho-fat", "coff", None}


def _both(fmt: str, *vals: int) -> list[bytes]:
    return [struct.pack("<" + fmt * len(vals), *vals), struct.pack(">" + fmt * len(vals), *vals)]


# project -> (tables: every one must occur, in either byte order; release literal pattern; what the tables are)
TABLES: dict[str, tuple[list[list[bytes]], re.Pattern, str]] = {
    "lz4": ([_both("I", 0, 1, 2, 1, 0, 4, 4, 4), _both("i", 0, 0, 0, -1, -4, 1, 2, 3)],
            # LZ4_versionString() exists since 1.7; older lines and zlib's 1.2/1.3 are other projects' numbers
            re.compile(r"1\.(?:[7-9]|1\d)\.\d{1,2}"),
            "LZ4_decompress_generic offset tables inc32table and dec64table"),
}


def find_tables(buf) -> dict[str, int]:
    """project -> offset of its first table, for projects all of whose tables occur in ``buf``."""
    out: dict[str, int] = {}
    for name, (tables, _rx, _what) in TABLES.items():
        offs = []
        for variants in tables:
            hits = [i for i in (buf.find(v) for v in variants) if i >= 0]
            if not hits:
                break
            offs.append(min(hits))
        else:
            out[name] = min(offs)
    return out


def release_literal(strings, rx: re.Pattern) -> tuple[str | None, str | None]:
    """The one distinct whole-string literal matching ``rx`` (release, the literal), else (None, None)."""
    seen: dict[str, str] = {}
    for _off, text in strings:
        t = text.strip()
        if len(t) <= 16 and rx.fullmatch(t):
            seen.setdefault(t, text)
    if len(seen) == 1:
        (v, lit), = seen.items()
        return v, lit
    return None, None


def detect_code_tables(view, facts) -> list[Candidate]:
    db = get_database()
    out: list[Candidate] = []
    by_key: dict[tuple[str, str | None], Candidate] = {}
    for _sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            n = nodes[0]
            size = n.size or 0
            if n.fmt not in SCAN_FORMATS or not MIN_FILE <= size <= MAX_FILE:
                continue
            try:
                with open(view.blob_path(n), "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    if n.fmt is None and b"\0" not in mm[:4096]:
                        continue  # a text file is no program
                    found = find_tables(mm)
            except (OSError, ValueError):
                continue
            if not found:
                continue
            paths = sorted({x.path for x in nodes})
            for name, off in sorted(found.items()):
                _tables, rx, what = TABLES[name]
                version, lit = release_literal(facts.strings(n), rx)
                ev = [Evidence(method=f"binary:code-tables:{name}", detail=what, location=f"{paths[0]}#0x{off:x}",
                               confidence=0.75)]
                if version:
                    ev.append(Evidence(method=f"binary:code-tables:{name}",
                                       detail=f"the one release literal on {name}'s release lines in the file",
                                       location=paths[0], quote=lit[:200], confidence=0.75))
                key = (name, version)
                if key in by_key:
                    by_key[key].files = sorted(set(by_key[key].files) | set(paths))
                    by_key[key].evidence.extend(ev[:1])
                    continue
                sig = db.signatures.get(name)
                props = {"firmbom:version_basis": "code-tables-and-version-string" if version else "code-tables"}
                cand = Candidate(name=sig.name if sig else name, version=version, type="library",
                                 supplier=sig.supplier if sig else None, origin="open-source",
                                 licenses=[sig.license] if sig and sig.license else [], purl_type="generic",
                                 cpe=sig.cpe if sig else None, files=paths, evidence=ev, properties=props,
                                 group_key=f"sig:{name}" if sig else f"code:{name}", description=None)
                by_key[key] = cand
                out.append(cand)
    return out


DETECTORS = [detect_code_tables]
