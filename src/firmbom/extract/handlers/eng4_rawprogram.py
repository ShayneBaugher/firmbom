"""Qualcomm flash packages: the files a ``rawprogram*.xml`` names, opened from beside it.

``soc_qcom_flash.py`` reads the XML itself (the program and patch tables). A package is the XML plus the image files it
names in the same directory; some of those are sparse images cut into several files (``<program sparse="true">`` more than
once for one ``label``). From one file the package is invisible, so two paths here:

* ``QcomFlashSet`` (handler, priority above ``qcom-flash-xml``): the input is named ``rawprogram*.xml``. The engine offers
  the names of the files beside it (``sibling_pattern``); the files the programs name are added as members, the sparse parts
  of one label joined into ``<label>.raw`` (``eng4_sparseset.join_parts``), the others stored as they are. A file the XML
  names that is not beside the input is listed in the metadata (``qcom_flash_missing``). Nothing outside the listed names is
  read, and only plain files of the input's own directory are offered.
* :func:`sparse_groups`: the member hook of ``eng4_sparseset.join_entries`` for a directory of a scanned tree or archive
  that holds a ``rawprogram*.xml``.

The attribute names are those Qualcomm's Firehose tools read; see ``soc_qcom_flash.py``. Verified on packages built here from
``simg2simg`` parts (no vendor package was available): **not verified on a real sample**.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Callable, Iterable

from ..base import Entry, ExtractContext, Handler, Match, NotThisFormat, read_at
from . import eng4_sparseset as sparse
from .partitions import GenReader, budget, safe_name
from .soc_qcom_flash import MAX_XML, QcomFlashXml, looks_like_flash_xml, parse_flash_xml

_RAWPROGRAM = re.compile(r"^rawprogram.*\.xml$", re.I)
MAX_FILES = 512


def _is_rawprogram(name: str) -> bool:
    return bool(_RAWPROGRAM.match(name))


def _pattern(name: str) -> str | None:
    return ".*" if _is_rawprogram(name) else None


def _file_name(raw: str) -> str | None:
    """A plain file name from the XML (no directory part, no traversal), else None."""
    if not raw or "/" in raw or "\\" in raw or raw in (".", "..") or "\x00" in raw:
        return None
    return raw


def programs_of(text: str) -> list[dict[str, str]]:
    return parse_flash_xml(text).get("program", [])


def groups_of(programs: Iterable[dict[str, str]], present: set[str]) -> tuple[dict[str, list[str]], list[str], list[str]]:
    """(sparse files per label with two or more files, plain files, missing files) of the programs, in XML order."""
    sparse_by_label: dict[str, list[str]] = {}
    plain: list[str] = []
    missing: list[str] = []
    seen: set[str] = set()
    for p in programs:
        name = _file_name(p.get("filename", ""))
        if name is None or name in seen:
            continue
        seen.add(name)
        if name not in present:
            missing.append(name)
        elif p.get("sparse", "").lower() == "true":
            sparse_by_label.setdefault(p.get("label") or name, []).append(name)
        else:
            plain.append(name)
    return sparse_by_label, plain, missing


def sparse_groups(files: dict[str, Entry], blob_path: Callable[[str], Path]) -> list[tuple[str, list[str]]]:
    """For one directory of members: (label, part names) of every label a ``rawprogram*.xml`` there cuts into two or more
    sparse files that are all present."""
    out: list[tuple[str, list[str]]] = []
    for name in sorted(n for n in files if _is_rawprogram(n)):
        try:
            with open(blob_path(files[name].sha256), "rb") as f:
                text = f.read(MAX_XML).decode("utf-8-sig", "replace")
        except OSError:
            continue
        if not looks_like_flash_xml(text):
            continue
        by_label, _plain, _missing = groups_of(programs_of(text), set(files))
        for label, group in sorted(by_label.items()):
            if len(group) >= 2 and all(_sparse_file(blob_path(files[n].sha256)) for n in group):
                out.append((label, group))
    return out


def _sparse_file(path: Path) -> bool:
    return sparse.is_sparse(path)


class QcomFlashSet(Handler):
    name = "qcom-flash-set"
    fmt = "qcom-flash-xml"
    uses_source_name = True
    magics = QcomFlashXml.magics
    carvable = False
    priority = 31  # above qcom-flash-xml (30), whose tables and metadata it reproduces
    sibling_pattern = staticmethod(_pattern)

    def probe(self, f, offset, size):
        name = getattr(f, "name", None)
        if offset != 0 or not isinstance(name, str) or not _is_rawprogram(os.path.basename(name)):
            return None
        raw = read_at(f, 0, min(size, MAX_XML))
        if b"\0" in raw[:4096] or not looks_like_flash_xml(raw.decode("utf-8-sig", "replace")):
            return None
        return self.match(0, size)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        src = Path(src)
        QcomFlashXml().extract(src, offset, length, ctx, m)
        with open(src, "rb") as f:
            text = f.read(MAX_XML).decode("utf-8-sig", "replace")
        siblings = {n for n in m.info.get("siblings", ()) if isinstance(n, str)}
        by_label, plain, missing = groups_of(programs_of(text), siblings)
        ctx.meta["qcom_flash_missing"] = missing[:512]
        added = 0
        in_set: set[str] = set()
        for label, group in sorted(by_label.items()):
            if len(group) < 2:
                continue
            paths = [src.parent / n for n in group]
            try:
                if not all(sparse.is_sparse(p) for p in paths):
                    raise sparse.JoinError("a part is not a sparse image")
                plan, parts, gen = sparse.join_parts(paths, ctx.check)
                if plan.blocks * plan.blk > budget(ctx):
                    raise sparse.LimitExceeded("joined sparse image beyond the output budget")
                ctx.add_file(safe_name(label, "image") + ".raw", GenReader(gen),
                             meta={"sparse_set": sparse.describe(plan, parts, group)})
                in_set.update(group)
                added += 1
            except sparse.JoinError as e:
                ctx.warn(f"qcom-flash-set: {label}: sparse parts not joined: {e}")
        for name in [n for g in by_label.values() for n in g if n not in in_set] + plain:
            if added >= MAX_FILES:
                ctx.warn(f"qcom-flash-set: more than {MAX_FILES} files named; the rest are not added")
                break
            path = src.parent / name
            if not path.is_file() or path.is_symlink():
                continue
            ctx.add_file(safe_name(name, "file"), path)
            added += 1
        ctx.meta["qcom_flash_members"] = added


HANDLERS = [QcomFlashSet]
