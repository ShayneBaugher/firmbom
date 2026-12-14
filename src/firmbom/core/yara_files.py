"""YARA rule files: which files a list of files and directories names (the engine is analyze/yara_rules.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

SUFFIXES = (".yar", ".yara")


def rule_files(paths: Iterable[str | Path]) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            out += sorted(q for q in p.iterdir() if q.suffix.lower() in SUFFIXES and q.is_file())
        elif p.is_file():
            out.append(p)
    seen: set[str] = set()
    uniq = []
    for p in out:
        key = str(p.resolve()).lower()
        if key not in seen:
            seen.add(key)
            uniq.append(p)
    return uniq
