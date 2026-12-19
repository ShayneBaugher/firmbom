"""The files beside the scanned input that belong to its set, and the files a user names as base images (``--base``).

Both lists are names of plain files only (a link or reparse point could lead out of the directory), bounded, sorted;
a handler that needs them (``sibling_pattern``) receives them in ``match.info`` and opens them itself.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

MAX_SIBLING_DIR = 200_000  # directory entries looked at when a handler asks for the files beside the input
MAX_SIBLINGS = 4096  # names offered
BASE_HANDLERS = {"android-payload"}  # handlers that take the --base files (as absolute paths in ``siblings``)
BASE_ENV ="FIRMBOM_BASE"  # os.pathsep-separated files and directories (set by ``firmbom scan --base``)


def _plain(e: "os.DirEntry[str]") -> bool:
    try:
        if e.is_symlink() or not e.is_file(follow_symlinks=False):
            return False
        return not getattr(e.stat(follow_symlinks=False), "st_file_attributes", 0) & 0x400
    except OSError:
        return False


def beside(path: Path, name: str, pattern_of: Any) -> list[str]:
    """Names of the files beside the scanned input that belong to its set, as the handler's ``sibling_pattern``
    describes them. Only the input's own directory is listed (that directory is the scan root: nothing above or
    below it), only plain files, at most MAX_SIBLINGS names, sorted. The names, not paths, go to the handler; it joins
    them to the input's directory itself."""
    try:
        pattern = pattern_of(name)
        rx = re.compile(pattern, re.I) if pattern else None
    except re.error:
        rx = None
    if rx is None:
        return []
    found: list[str] = []
    try:
        with os.scandir(path.parent) as it:
            for i, e in enumerate(it):
                if i >= MAX_SIBLING_DIR:
                    break
                if e.name != name and rx.fullmatch(e.name) and _plain(e):
                    found.append(e.name)
    except OSError:
        return []
    return sorted(found)[:MAX_SIBLINGS]


def base_files(given: Any) -> list[str]:
    """The files named by ``--base`` as absolute paths: a file is itself, a directory is the plain files directly in
    it (not below it). Nothing is resolved through a link. Sorted, at most MAX_SIBLINGS, no duplicates."""
    out: list[str] = []
    for item in given or ():
        p = Path(item)
        try:
            if p.is_symlink():
                continue
            if p.is_file():
                out.append(str(p.resolve()))
            elif p.is_dir():
                with os.scandir(p) as it:
                    for i, e in enumerate(it):
                        if i >= MAX_SIBLING_DIR:
                            break
                        if _plain(e):
                            out.append(str(Path(e.path).resolve()))
        except OSError:
            continue
    return sorted(set(out))[:MAX_SIBLINGS]


def from_environment() -> list[str]:
    """``--base`` as the command line passes it on: through the environment, so isolated workers and wrappers of
    ``scan`` see it without a new parameter on every layer."""
    raw = os.environ.get(BASE_ENV, "")
    return [x for x in raw.split(os.pathsep) if x]


_ADDRESS = re.compile(r" object at 0x[0-9A-Fa-f]+")


def stable(warnings: list[str]) -> list[str]:
    """Handler warnings with the memory address of a library object removed (``<ext4.extent.ExtentHeader object at
    0x...>`` in an exception text): the address differs between two runs, and a scan's output is byte-reproducible."""
    return [_ADDRESS.sub("", w) if isinstance(w, str) and " object at 0x" in w else w for w in warnings]
