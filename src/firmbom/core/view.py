"""What the layers above detection may use of the image: the tree view and the per-file facts.

``TreeView`` is satisfied by ``analyze.view.ScanView`` and ``FileFacts`` by ``analyze.facts.FactCache``, unchanged.
The labeler (``compose``), ``knowledge`` and ``audit`` name these protocols instead of the classes, and use only
the members listed here: tests/test_view_protocols.py fails when they reach for another one. To give them more,
add the member here first (and to the class), so the hand-off stays written down.

Nodes and trees are the extractor's (``extract.engine``); they are typed ``Any`` here because ``core`` sits below
every layer.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterator, Protocol, runtime_checkable


@runtime_checkable
class TreeView(Protocol):
    tree: Any  # the extractor's Tree
    nodes: list[Any]  # every node, in tree order

    def read(self, node: Any, n: int | None = None, offset: int = 0) -> bytes: ...

    def blob_path(self, node: Any) -> Path: ...

    def files(self) -> Iterator[Any]: ...

    def leaf_files(self) -> Iterator[Any]: ...

    def unique_leaf_files(self) -> dict[str, list[Any]]: ...

    @property
    def fs_roots(self) -> list[Any]: ...  # the image's root filesystems (analyze.view.FsRoot)


@runtime_checkable
class FileFacts(Protocol):
    def elf(self, node: Any) -> dict[str, Any] | None: ...

    def pe(self, node: Any) -> dict[str, Any] | None: ...

    def strings(self, node: Any, offset: int = 0, length: int | None = None,
                min_len: int = 4) -> list[tuple[int, str]]: ...


# the members, for the usage test
TREE_VIEW_MEMBERS = frozenset({"tree", "nodes", "read", "blob_path", "files", "leaf_files", "unique_leaf_files",
                               "fs_roots"})
FILE_FACTS_MEMBERS = frozenset({"elf", "pe", "strings"})
