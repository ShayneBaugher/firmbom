"""Per-blob fact cache. Facts are computed once per unique content hash."""

from __future__ import annotations

import importlib
import logging
from typing import Any

from ..model import Node
from .view import ScanView

log = logging.getLogger("firmbom.facts")

MAX_STRINGS_BYTES = 256 << 20


def _call(module: str, fn: str, *args: Any) -> Any:
    return getattr(importlib.import_module(f"firmbom.analyze.{module}"), fn)(*args)


class FactCache:
    def __init__(self, view: ScanView):
        self.view = view
        self._cache: dict[tuple[str, str], Any] = {}
        self._strings: dict[tuple, list[tuple[int, str]]] = {}
        self.errors: list[dict[str, str]] = []
        # kernel configurations found in the image (detectors.kernel_config), for kernel configuration VEX
        self.kernel_configs: list[dict] = []
        # what the applicability checks read (firmbom.applic.facts): kernel export tables, platform, ...
        self.applicability: dict[str, Any] = {}
        # executables packed with a runtime packer (detectors.packers): their contents cannot be inspected
        self.packed: list[dict] = []
        # optional capabilities a detector could not use (name -> status): recorded in the scan's info
        self.optional_capabilities: dict[str, dict[str, Any]] = {}
        # wall-clock figures of detectors (kept out of the documents: the scan's timing channel)
        self.timing: dict[str, dict[str, Any]] = {}
        # extra code-level reference packs named on the command line (detectors.code_match)
        self.code_packs: list = []
        # --no-code-pack: the bundled code-level reference pack is not loaded
        self.no_code_pack: bool = False

    def _guard(self, kind: str, node: Node, *call: Any) -> Any:
        try:
            return _call(*call)
        except Exception as e:  # noqa: BLE001 - facts are best effort, never fatal
            if len(self.errors) < 500:
                self.errors.append({"where": node.path, "fact": kind, "error": f"{type(e).__name__}: {e}"[:300]})
            return None

    def _fact(self, kind: str, node: Node, module: str, fn: str) -> dict[str, Any] | None:
        key = (kind, node.sha256 or "")
        if key not in self._cache:
            self._cache[key] = self._guard(kind, node, module, fn, self.view.blob_path(node))
        return self._cache[key]

    def elf(self, node: Node) -> dict[str, Any] | None:
        if node.fmt != "elf" or not node.sha256:
            return None
        return self._fact("elf", node, "elf", "elf_facts")

    def pe(self, node: Node) -> dict[str, Any] | None:
        if node.fmt not in ("pe", "mz") or not node.sha256:
            return None
        return self._fact("pe", node, "pe", "pe_facts")

    def macho(self, node: Node) -> dict[str, Any] | None:
        if node.fmt not in ("macho", "macho-fat") or not node.sha256:
            return None
        return self._fact("macho", node, "macho", "macho_facts")

    def strings(self, node: Node, offset: int = 0, length: int | None = None, min_len: int = 4) -> list[tuple[int, str]]:
        """ASCII and UTF-16LE strings as (offset, text). Cached per (blob, region)."""
        if not node.sha256:
            return []
        key = (node.sha256, offset, length) if min_len == 4 else (node.sha256, offset, length, min_len)
        if key not in self._strings:
            n = min(length, MAX_STRINGS_BYTES) if length else MAX_STRINGS_BYTES
            res = self._guard("strings", node, "strings", "extract_strings", self.view.blob_path(node), offset, n, min_len)
            self._strings[key] = res or []
            if len(self._strings) > 64:  # bound memory: drop oldest
                self._strings.pop(next(iter(self._strings)))
        return self._strings[key]
