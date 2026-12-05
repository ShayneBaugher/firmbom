"""A minimal extraction context for running one handler's extract() directly on bytes."""

from __future__ import annotations

import types
from pathlib import Path


class _Ctx:
    def __init__(self, budget: int = 1 << 30):
        self.files: dict[str, bytes] = {}
        self.fmeta: dict[str, dict | None] = {}
        self.warnings: list[str] = []
        self.meta: dict = {}
        self.limits = types.SimpleNamespace(max_file_bytes=1 << 30)
        self.budget_bytes, self.bytes_written = budget, 0
        self.consumed = None

    def check(self):
        pass

    def file_room(self):                                   # the context's: no ratio cap in this stand-in
        return max(0, min(self.limits.max_file_bytes, self.budget_bytes - self.bytes_written))

    def warn(self, msg):
        self.warnings.append(msg)

    def add_file(self, name, src, length=None, meta=None):
        self.files[name] = src.read(length) if length is not None else src.read()
        self.fmeta[name] = meta


def _run(tmp_path: Path, handler, data: bytes, **info) -> _Ctx:
    p = tmp_path / "img.bin"
    p.write_bytes(data)
    ctx = _Ctx()
    handler.extract(p, 0, None, ctx, types.SimpleNamespace(info=info))
    return ctx
