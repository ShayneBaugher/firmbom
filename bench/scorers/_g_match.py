"""Path matching and per-item scoring for corpus G. Pure functions, no firmbom import.

A tool's extraction is a list of rows ``{"path", "kind", "sha256", "size", "link_target"}`` whose paths carry
container components in front of the tree's own paths (``image.tar/data/x``, ``image.sqsh/squashfs-root/x``,
``p1/@0x40.uimage/x``). Truth paths are relative to the tree root.

The container prefix of an item is the prefix under which the most truth entries occur (ties: the shorter one).
Each truth entry then maps to exactly one virtual path, ``prefix + "/" + truth_path``. Choosing the prefix by
count rather than by longest suffix keeps a file like ``b`` from being matched under ``a/b`` when both exist.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterable


def normalize(path: str) -> str:
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.strip("/")


def choose_prefix(virtual: Iterable[str], truth: set[str]) -> str:
    """Container prefix (without trailing slash, '' for none) under which most truth paths occur."""
    counts: Counter[str] = Counter()
    for v in virtual:
        parts = v.split("/")
        for k in range(len(parts)):
            if "/".join(parts[k:]) in truth:
                counts["/".join(parts[:k])] += 1
    if not counts:
        return ""
    return max(counts.items(), key=lambda kv: (kv[1], -len(kv[0])))[0]


def map_truth(prefix: str, rel: str) -> str:
    return f"{prefix}/{rel}" if prefix else rel


def score_item(truth: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare one extraction with the truth of its item.

    Returns counts; ratios are computed by the aggregation. ``identical`` requires the SHA-256 of the extracted
    file to equal the truth SHA-256 (and the size to match when the tool reports one).
    """
    by_path: dict[str, dict[str, Any]] = {}
    for r in rows:
        by_path.setdefault(normalize(r["path"]), r)
    t_files = {normalize(f["path"]): f for f in truth["files"]}
    t_links = {normalize(s["path"]): s for s in truth["symlinks"]}
    t_dirs = {normalize(d) for d in truth["directories"]}
    prefix = choose_prefix(by_path.keys(), set(t_files) | set(t_links) | t_dirs)

    out = {"prefix": prefix, "truth_files": len(t_files), "found": 0, "identical": 0,
           "truth_symlinks": len(t_links), "symlinks_preserved": 0,
           "truth_dirs": len(t_dirs), "dirs_found": 0, "extra_files": 0, "extra_symlinks": 0,
           "missing_examples": [], "wrong_content_examples": []}
    matched: set[str] = set()
    for rel, t in t_files.items():
        v = map_truth(prefix, rel)
        matched.add(v)
        r = by_path.get(v)
        if r is None or r.get("kind") != "file":
            if len(out["missing_examples"]) < 5:
                out["missing_examples"].append(rel)
            continue
        out["found"] += 1
        size_ok = r.get("size") in (None, t["size"])
        if r.get("sha256") == t["sha256"] and size_ok:
            out["identical"] += 1
        elif len(out["wrong_content_examples"]) < 5:
            out["wrong_content_examples"].append(rel)
    for rel, t in t_links.items():
        v = map_truth(prefix, rel)
        matched.add(v)
        r = by_path.get(v)
        if r is not None and r.get("kind") == "symlink" and normalize_target(r.get("link_target")) == \
                normalize_target(t["target"]):
            out["symlinks_preserved"] += 1
    for rel in t_dirs:
        r = by_path.get(map_truth(prefix, rel))
        if r is not None and r.get("kind") == "dir":
            out["dirs_found"] += 1
    for v, r in by_path.items():
        if v in matched or (prefix and not v.startswith(prefix + "/")):
            continue
        if r.get("kind") == "file":
            out["extra_files"] += 1
        elif r.get("kind") == "symlink":
            out["extra_symlinks"] += 1
    return out


def normalize_target(t: str | None) -> str | None:
    return None if t is None else t.replace("\\", "/")


def aggregate(per_item: dict[str, dict[str, Any]], formats: dict[str, str]) -> dict[str, Any]:
    """Pool counts per format; the overall metric is the mean over formats (a format with many items cannot
    hide another). ``formats`` maps item id to format name."""
    pooled: dict[str, Counter] = {}
    for item, res in per_item.items():
        fmt = formats[item]
        c = pooled.setdefault(fmt, Counter())
        for k in ("truth_files", "found", "identical", "truth_symlinks", "symlinks_preserved", "truth_dirs",
                  "dirs_found", "extra_files", "extra_symlinks"):
            c[k] += res[k]
        c["items"] += 1
    per_format = {}
    for fmt, c in sorted(pooled.items()):
        per_format[fmt] = {
            "items": c["items"], "truth_files": c["truth_files"],
            "file_completeness": ratio(c["found"], c["truth_files"]),
            "content_identical": ratio(c["identical"], c["truth_files"]),
            "symlinks_preserved": ratio(c["symlinks_preserved"], c["truth_symlinks"]),
            "dirs_found": ratio(c["dirs_found"], c["truth_dirs"]),
            "extra_files": c["extra_files"], "extra_symlinks": c["extra_symlinks"],
        }
    fc = [v["file_completeness"] for v in per_format.values() if v["file_completeness"] is not None]
    ci = [v["content_identical"] for v in per_format.values() if v["content_identical"] is not None]
    return {
        "per_format": per_format,
        "file_completeness": sum(fc) / len(fc) if fc else None,
        "content_identical": sum(ci) / len(ci) if ci else None,
    }


def ratio(n: int, d: int) -> float | None:
    return None if d == 0 else round(n / d, 6)
