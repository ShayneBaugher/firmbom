"""A stand-in detection view over in-memory files, for container detector tests."""

from __future__ import annotations

import json
import types


class _View:
    def __init__(self, files: dict[str, object], sizes: dict[str, int] | None = None):
        self.files = files
        self.tree = types.SimpleNamespace(nodes=[
            types.SimpleNamespace(path=p, kind="file", size=(sizes or {}).get(p, 10)) for p in files])

    def read(self, node):
        v = self.files[node.path]
        if isinstance(v, Exception):
            raise v
        return v if isinstance(v, bytes) else json.dumps(v).encode()


def _by_name(cands):
    return {(c.name, c.version): c for c in cands}
