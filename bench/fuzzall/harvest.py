"""A pytest plugin that keeps the images the tests build: seeds for handlers no committed fixture covers.

    python -m pytest tests/test_fs_xfs.py -p bench.fuzzall.harvest --harvest-dir DIR -q

After each test, every regular file under its ``tmp_path`` of at most 4 MiB that starts with, or carries within its
first 4 KiB, a magic of a registered handler is copied to DIR under its sha256 (the content is the name, so a repeat
costs nothing). ``python -m bench.fuzzall ... --seed-dir DIR`` then cuts seeds from DIR. Nothing is kept from tests that
do not use ``tmp_path``."""

from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path

MAX = 4 << 20
_magics: list[bytes] | None = None


def pytest_addoption(parser):
    parser.addoption("--harvest-dir", default=None)


def _all_magics() -> list[bytes]:
    global _magics
    if _magics is None:
        from firmbom.extract.registry import handlers
        _magics = sorted({m for h in handlers() for _o, m in h.magics if len(m) >= 3})
    return _magics


def pytest_runtest_teardown(item):
    dest = item.config.getoption("--harvest-dir")
    tmp = item.funcargs.get("tmp_path") if hasattr(item, "funcargs") else None
    if not dest or tmp is None:
        return
    out = Path(dest)
    out.mkdir(parents=True, exist_ok=True)
    mags = _all_magics()
    for dp, _dn, fn in os.walk(tmp):
        for name in fn:
            p = Path(dp) / name
            try:
                if p.is_symlink() or not 64 <= p.stat().st_size <= MAX:
                    continue
                data = p.read_bytes()
            except OSError:
                continue
            # the filesystems keep their magic deep in the image (ext 0x438, xfs 0, udf 0x8000, hfs+ 0x400)
            if not any(m in data[:0x11000] for m in mags):
                continue
            sha = hashlib.sha256(data).hexdigest()[:24]
            target = out / f"{sha}.bin"
            if not target.exists():
                shutil.copyfile(p, target)
