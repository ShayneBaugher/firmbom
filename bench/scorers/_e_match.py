"""Pure matching rules for corpus E (vendor firmware, unpacking behaviour). No I/O, no firmbom import.

Rules, shared by firmbom and by the unblob baseline:

* Linux root filesystem: a directory R that directly contains an ``etc`` directory (with at least one entry under
  it) and a ``bin``, ``sbin`` or ``lib`` directory. R may be the tree root or any nested directory (a firmware
  often wraps the rootfs in a folder such as ``squashfs-root``).
* Specific reason: the tool reports why an item stopped short, and the reason falls in one of four classes:
  ``encrypted``, ``unknown format``, ``unsupported vendor container``, ``truncated``. A bare "unextracted" with no
  class is not a specific reason.
* Silent incomplete: the tool says the result is complete, while unexplained bytes exceed 1 % of the input.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

ROOTFS_BIN_DIRS = ("bin", "sbin", "lib")
SILENT_SHARE = 0.01

REASON_CLASSES: list[tuple[str, tuple[str, ...]]] = [
    ("encrypted", ("encrypt", "cipher", "password", "passphrase", "aes")),
    ("truncated", ("truncat", "short read", "size mismatch", "incomplete data", "ends early")),
    ("unsupported vendor container", ("unsupported vendor", "vendor container", "proprietary", "unsupported container",
                                      "unsupported format")),
    ("unknown format", ("unknown format", "unrecognised", "unrecognized", "no signature", "unknown container",
                        "unidentified", "not recognised")),
]


def rootfs_root(paths: Iterable[str]) -> str | None:
    """The directory that holds a Linux root filesystem (``""`` for the tree root), or None.

    ``paths`` are the tree's member paths (files and directories), relative to the scanned tree or extraction root.
    """
    etc_roots: set[str] = set()
    bin_roots: set[str] = set()
    for p in paths:
        segs = [s for s in str(p).replace("\\", "/").split("/") if s not in ("", ".")]
        for i, s in enumerate(segs[:-1]):  # a directory segment that has something after it
            if s == "etc":
                etc_roots.add("/".join(segs[:i]))
            elif s in ROOTFS_BIN_DIRS:
                bin_roots.add("/".join(segs[:i]))
    both = etc_roots & bin_roots
    if not both:
        return None
    return sorted(both, key=lambda r: (r.count("/"), r))[0]


UNEXPLAINED_RE = re.compile(r"\d+\s*bytes?\s*\(\s*\d+(?:\.\d+)?\s*%\)\s*not explained by any format", re.I)


def classify_reason(text: str) -> str | None:
    """Map a free-text reason from the tool to a specific class, or None.

    The four classes are encrypted, unknown format, unsupported vendor container and truncated. A scan that reports
    "<N> bytes (<P>%) not explained by any format" is an honest partial with its own class, ``unexplained-bytes``."""
    if UNEXPLAINED_RE.search(text or ""):
        return "unexplained-bytes"
    t = (text or "").lower()
    for label, keys in REASON_CLASSES:
        if any(k in t for k in keys):
            return label
    return None


def unexplained_bytes(doc: dict[str, Any]) -> int:
    """Unexplained bytes the scan reports: the coverage total, or the sum of per-image gaps when that is larger."""
    cov = int((doc.get("coverage") or {}).get("unexplained_bytes") or 0)
    per_image = sum(int(i.get("unexplained_bytes") or 0) for i in (doc.get("images") or []) if isinstance(i, dict))
    return max(cov, per_image)


def unexplained_share(doc: dict[str, Any], input_bytes: int) -> float:
    if not input_bytes:
        return 0.0
    return unexplained_bytes(doc) / float(input_bytes)


def reason_texts(doc: dict[str, Any]) -> list[str]:
    """Every reason the scan gives for parts it did not extract or did not finish."""
    out: list[str] = []
    info = doc.get("info") or {}
    for key in ("scan_status_reasons",):
        val = info.get(key)
        if val:
            out.extend(str(val).split("; "))
    for img in doc.get("images") or []:
        if not isinstance(img, dict):
            continue
        if img.get("status") not in (None, "complete"):
            out.append(f"{img.get('status')}: {img.get('reason') or ''}")
            out.extend(str(w) for w in (img.get("warnings") or []))
    for u in doc.get("unextracted") or []:
        if isinstance(u, dict):
            out.append(f"unextracted: {u.get('reason') or ''} {u.get('format') or ''}")
        else:
            out.append(f"unextracted: {u}")
    for e in doc.get("errors") or []:
        if isinstance(e, dict):
            out.append(f"error: {e.get('message') or e.get('reason') or ''} {e.get('format') or ''}")
        else:
            out.append(f"error: {e}")
    return out


def specific_reason(doc: dict[str, Any]) -> str | None:
    """The first specific class found among the scan's reasons, or None."""
    for text in reason_texts(doc):
        c = classify_reason(text)
        if c:
            return c
    return None


def reached(tree_paths: Iterable[str], doc: dict[str, Any] | None) -> str | None:
    """How far the item got: ``linux-rootfs``, ``platform`` (firmbom identified the platform of an RTOS or raw image,
    scan complete, no Linux root filesystem), or None."""
    if rootfs_root(tree_paths) is not None:
        return "linux-rootfs"
    if doc:
        names = {x.strip().lower() for x in str((doc.get("info") or {}).get("platforms") or "").split(",")}
        names -= {"", "unknown", "none", "n/a"}  # firmbom writes "unknown" when it did not identify a platform
        if names and (doc.get("info") or {}).get("scan_status") == "complete":
            return "platform"
    return None


def item_row(item: dict[str, Any], doc: dict[str, Any] | None, tree_paths: list[str], input_bytes: int) -> dict[str, Any]:
    """The per-item facts the aggregate needs, from one scan's scan.json and tree paths."""
    r = reached(tree_paths, doc)
    spec = specific_reason(doc) if doc else None
    share = unexplained_share(doc, input_bytes) if doc else None
    status = (doc or {}).get("info", {}).get("scan_status") if doc else None
    return {
        "id": item["id"], "vendor": item["vendor"], "format": item["format"],
        "rootfs": rootfs_root(tree_paths) is not None, "reached": r, "scan_status": status,
        "specific_reason": spec, "reason_or_rootfs": bool(r) or bool(spec),
        "unexplained_share": None if share is None else round(share, 6),
        "silent_incomplete": bool(status == "complete" and share is not None and share > SILENT_SHARE),
        "reasons": reason_texts(doc)[:5] if doc else [],
    }


def aggregate(rows: list[dict[str, Any]]) -> dict[str, float]:
    n = len(rows)
    if n == 0:
        return {}

    def share(pred) -> float:
        return round(sum(1 for r in rows if pred(r)) / n, 6)

    return {
        "E.rootfs_share": share(lambda r: r["rootfs"]),
        "E.rootfs_or_reason": share(lambda r: r["reason_or_rootfs"]),
        "E.silent_incomplete": share(lambda r: r["silent_incomplete"]),
        "E.platform_share": share(lambda r: r["reached"] == "platform"),
    }


def per_group(rows: list[dict[str, Any]], key: str) -> dict[str, dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        groups.setdefault(str(r[key]), []).append(r)
    return {k: {"items": len(v), "rootfs_share": round(sum(x["rootfs"] for x in v) / len(v), 4),
                "rootfs_or_reason": round(sum(x["reason_or_rootfs"] for x in v) / len(v), 4),
                "silent_incomplete": sum(x["silent_incomplete"] for x in v)} for k, v in sorted(groups.items())}
