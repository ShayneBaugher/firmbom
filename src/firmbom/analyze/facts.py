"""Per-blob fact cache. Facts are computed once per unique content hash."""

from __future__ import annotations

import logging
from typing import Any

from ..model import Node
from .view import ScanView

log = logging.getLogger("firmbom.facts")

MAX_STRINGS_BYTES = 256 << 20


class FactCache:
    def __init__(self, view: ScanView):
        self.view = view
        self._elf: dict[str, dict[str, Any] | None] = {}
        self._pe: dict[str, dict[str, Any] | None] = {}
        self._macho: dict[str, dict[str, Any] | None] = {}
        self._strings: dict[tuple[str, int, int | None], list[tuple[int, str]]] = {}
        self.errors: list[dict[str, str]] = []

    def _guard(self, kind: str, node: Node, fn, *a):
        try:
            return fn(*a)
        except Exception as e:  # noqa: BLE001
            if len(self.errors) < 500:
                self.errors.append({"where": node.path, "fact": kind, "error": f"{type(e).__name__}: {e}"[:300]})
            return None

    def elf(self, node: Node) -> dict[str, Any] | None:
        if node.fmt != "elf" or not node.sha256:
            return None
        if node.sha256 not in self._elf:
            from .elf import elf_facts

            self._elf[node.sha256] = self._guard("elf", node, elf_facts, self.view.blob_path(node))
        return self._elf[node.sha256]

    def pe(self, node: Node) -> dict[str, Any] | None:
        if node.fmt not in ("pe", "mz") or not node.sha256:
            return None
        if node.sha256 not in self._pe:
            from .pe import pe_facts

            self._pe[node.sha256] = self._guard("pe", node, pe_facts, self.view.blob_path(node))
        return self._pe[node.sha256]

    def macho(self, node: Node) -> dict[str, Any] | None:
        if node.fmt not in ("macho", "macho-fat") or not node.sha256:
            return None
        if node.sha256 not in self._macho:
            from .macho import macho_facts

            self._macho[node.sha256] = self._guard("macho", node, macho_facts, self.view.blob_path(node))
        return self._macho[node.sha256]

    def strings(self, node: Node, offset: int = 0, length: int | None = None, min_len: int = 4) -> list[tuple[int, str]]:
        """ASCII and UTF-16LE strings as (offset, text). Cached per (blob, region)."""
        if not node.sha256:
            return []
        key = (node.sha256, offset, length)
        if key not in self._strings:
            from .strings import extract_strings

            res = self._guard("strings", node, extract_strings, self.view.blob_path(node), offset,
                              min(length, MAX_STRINGS_BYTES) if length else MAX_STRINGS_BYTES, min_len)
            self._strings[key] = res or []
            if len(self._strings) > 4096:  # bound memory: drop oldest
                self._strings.pop(next(iter(self._strings)))
        return self._strings[key]
