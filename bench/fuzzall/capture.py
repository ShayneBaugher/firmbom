"""A pytest plugin that records the inputs the tests give to a handler's probe, as fuzz seeds.

    python -m pytest tests/test_fs_xfs.py -p bench.fuzzall.capture --capture-dir DIR [--capture-only NAME ...] -q

Every time a registered handler's ``probe`` accepts an input (a match whose offset is the probe's own offset), the
matched region (at most 8 MiB) is written to DIR/<handler>/<sha256-24>.bin. Unlike ``harvest.py`` (which copies files
the tests leave in ``tmp_path``) this also catches images built in memory or in temp files the test removes. The
content is the name, so a repeat costs nothing and the result does not depend on test order."""

from __future__ import annotations

import hashlib
from pathlib import Path

MAX = 8 << 20
_state: dict = {}


def pytest_addoption(parser):
    parser.addoption("--capture-dir", default=None)
    parser.addoption("--capture-only", nargs="*", default=[])


def _wrap(owner: type, only: set[str], out: Path) -> None:
    """Patch ``owner.probe`` (the class that defines it): tests often build a handler class themselves rather than
    use the registry's instance."""
    orig = owner.probe
    seen: set[str] = set()

    def probe(self, f, offset, size):
        m = orig(self, f, offset, size)
        if m is not None and m.offset == offset and (not only or self.name in only):
            h = self
            try:
                pos = f.tell()
                f.seek(offset)
                n = min(m.length if m.length is not None else MAX, MAX, max(size - offset, 0))
                data = f.read(n)
                f.seek(pos)
            except (OSError, ValueError, AttributeError):
                return m
            if data:
                sha = hashlib.sha256(data).hexdigest()[:24]
                if sha not in seen:
                    seen.add(sha)
                    d = out / h.name
                    d.mkdir(parents=True, exist_ok=True)
                    t = d / f"{sha}.bin"
                    if not t.exists():
                        t.write_bytes(data)
        return m

    owner.probe = probe


def pytest_configure(config):
    dest = config.getoption("--capture-dir")
    if not dest:
        return
    from firmbom.extract.registry import handlers

    only = set(config.getoption("--capture-only") or [])
    done: set[type] = set()
    for h in handlers():
        for cls in type(h).__mro__:
            if "probe" in cls.__dict__:
                if cls not in done and cls.__name__ != "Handler":
                    done.add(cls)
                    _wrap(cls, only, Path(dest))
                break
