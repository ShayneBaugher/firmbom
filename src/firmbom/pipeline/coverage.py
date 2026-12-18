"""How much of the image the SBOM explains: owned, opaque and unexplained bytes."""

from __future__ import annotations

from typing import Any

from ..extract.entropy import window_summary
from ..analyze.view import ScanView
from ..extract.engine import Tree
from ..extract.identify import EXECUTABLE_FORMATS, HEAD as HEAD_BYTES, leaf_format
from ..model import Component


def _opaque_bytes(tree: Tree, leafs: list, min_size: int = 1 << 20, samples: int = 24, win: int = 1 << 16) -> int:
    """Bytes of leaf files with no recognised format (and at least 1 MiB) estimated to be high-entropy: the share of
    evenly spread 64 KiB windows at or above the entropy threshold, times the file size."""
    from ..extract.engine import HIGH_ENTROPY_BITS, shannon_entropy

    total = 0
    for n in leafs:
        if n.fmt not in (None, "data") or (n.size or 0) < min_size or not n.sha256:
            continue
        try:
            with open(tree.blob_path(n), "rb") as f:
                hi = 0
                step = max(win, n.size // samples)
                taken = 0
                for off in range(0, n.size - win + 1, step):
                    f.seek(off)
                    taken += 1
                    hi += shannon_entropy(f.read(win)) >= HIGH_ENTROPY_BITS
        except OSError:
            continue
        if taken:
            total += n.size * hi // taken
    return total


def coverage(tree: Tree, components: list[Component], file_owner: dict[str, str]) -> dict[str, Any]:
    leafs = [n for n in tree.nodes if n.kind == "file" and not n.extracted and not n.meta.get("false_carve")]
    execs = [n for n in leafs if n.fmt in EXECUTABLE_FORMATS]
    by_ref = {c.bom_ref: c for c in components}

    def identified(path: str) -> bool:
        ref = file_owner.get(path)
        c = by_ref.get(ref) if ref else None
        return c is not None and c.properties.get("firmbom:origin_basis") != "unattributed-binaries"

    # bytes of a carved container that no carve explains; when the container itself belongs to an identified
    # component (a kernel image with an embedded initramfs), the rest of it is that component's own content
    gap_bytes = sum(n.meta.get("gap_bytes", 0) for n in tree.nodes if not identified(n.path))
    # unrecognised data files that look compressed or encrypted, whoever claims them: a kernel's decompressed image
    # holding tens of megabytes of an unknown packed payload is not "the kernel's own content"
    opaque = _opaque_bytes(tree, leafs) + sum(n.meta.get("gap_high_entropy_bytes", 0) for n in tree.nodes)
    return {
        "opaque_high_entropy_bytes": opaque,
        "leaf_files": len(leafs),
        "leaf_files_attributed": sum(1 for n in leafs if n.path in file_owner),
        "executables": len(execs),
        "executables_identified": sum(1 for n in execs if identified(n.path)),
        "executables_unattributed_grouped": sum(1 for n in execs if n.path in file_owner and not identified(n.path)),
        "unexplained_bytes": gap_bytes,
        # of those, the bytes that look encrypted or compressed with a scheme no handler knows
        "unexplained_high_entropy_bytes": sum(n.meta.get("gap_high_entropy_bytes", 0) for n in tree.nodes
                                              if not identified(n.path)),
        "unextracted_containers": len(tree.stats.unextracted_containers),
        # files whose content could not be read back (an antivirus blocking a security tool): listed, not analysed
        "unreadable_files": sum(1 for n in leafs if n.fmt == "unreadable"),
    }


UNEXPLAINED_RATIO = 0.01  # an image with more unexplained (non-padding) bytes than this share is partial


UNEXPLAINED_MIN_BYTES = 4096  # ... and never for fewer bytes than this (headers, small trailers)


def _opaque_blob(view: ScanView, node) -> bool:
    """A container whose own format nothing names (a vendor firmware blob that was carved): the bytes between
    its carved parts are unexplained. A file of a known format whose streams were carved (a PDF's zlib
    objects, a zlib stream with its parent's tail) holds its own structure there instead."""
    if node.meta.get("carved_from") and node.parent is not None:
        # a carved stream's tail (past what its format consumed) is its parent's: unexplained when the parent
        # is an opaque blob, the parent format's own structure otherwise
        return _opaque_blob(view, view.tree.nodes[node.parent])
    if node.fmt not in (None, "data"):
        return False
    try:
        with open(view.tree.blob_path(node), "rb") as f:
            head = f.read(HEAD_BYTES)
    except (OSError, TypeError, AttributeError, AssertionError):
        return True
    return leaf_format(head) in (None, "text") if head else False


HIGH_ENTROPY_MIN = 7.5  # bits per byte: every 64 KiB window of an unexplained region at least this (uniform data)


def _unexplained_entropy(view: ScanView, node) -> dict | None:
    """Measured description of a blob's unexplained regions when every window of them is high-entropy (min window
    entropy at least HIGH_ENTROPY_MIN, no known magic in them: the callers only reach here for unexplained bytes).
    None when any window is lower, or nothing could be read. Reads are bounded by the entropy helper."""
    gaps = [(int(o), int(n)) for o, n in node.meta.get("gaps", []) if int(n) >= (64 << 10)]
    if not gaps or not node.sha256:
        return None
    total_bytes = 0
    lo, windows = None, 0
    budget = 16 << 20  # bytes examined across all the regions of one blob
    try:
        with open(view.tree.blob_path(node), "rb") as fh:
            for off, length in gaps:
                if budget <= 0:
                    break
                s = window_summary(fh, off, length, limit=min(length, budget))
                budget -= min(length, budget)
                if not s["windows"]:
                    continue
                windows += s["windows"]
                total_bytes += length
                lo = s["min"] if lo is None else min(lo, s["min"])
    except OSError:
        return None
    if lo is None or lo < HIGH_ENTROPY_MIN:
        return None
    return {"bytes": total_bytes, "min": lo, "windows": windows}


def _owned_by_identified(path: str, file_owner: dict[str, str], components: list[Component]) -> bool:
    ref = file_owner.get(path)
    if not ref:
        return False
    c = next((c for c in components if c.bom_ref == ref), None)
    return c is not None and c.properties.get("firmbom:origin_basis") != "unattributed-binaries"
