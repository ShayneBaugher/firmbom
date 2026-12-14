"""The distribution an image states (its os-release), for choosing the knowledge packs that describe it."""

from __future__ import annotations

from typing import Any

from ..core.ecosystems import ECOSYSTEM_FILES, ECOSYSTEM_OF_ID, is_package_db_candidate
from .detectors._util import SMALL_LIMIT, detection_roots, is_file, parse_kv, read_text


def image_distribution(view) -> dict[str, Any]:
    """The distribution the image's os-release states: {"namespace", "release"}, or a reason it cannot say."""
    stated: set[tuple[str, str]] = set()
    for root in detection_roots(view):
        for path in ("/etc/os-release", "/usr/lib/os-release"):
            text = read_text(root, path, SMALL_LIMIT)
            if text is None:
                continue
            kv = parse_kv(text)
            ident = (kv.get("ID") or "").strip().lower()
            if ident:
                stated.add((ident, (kv.get("VERSION_ID") or "").strip()))
            break
    if not stated:
        return {"namespace": None, "release": None, "reason": "no os-release names a distribution"}
    if len(stated) > 1:
        names = ", ".join(f"{i} {v}".strip() for i, v in sorted(stated))
        return {"namespace": None, "release": None, "reason": f"several distributions in the image: {names}"}
    (ident, version), = stated
    if not version:
        return {"namespace": ident, "release": None, "reason": "os-release has no VERSION_ID"}
    return {"namespace": ident, "release": version}


def image_ecosystems(view, others) -> set[str]:
    """The package ecosystems (purl types) the image itself shows: those of the package databases found in it
    (``others``: the scan's candidates) and those its os-release (ID, ID_LIKE) or release files name. Empty when
    the image shows none."""
    out = {c.purl_type for c in others if c.purl_type and is_package_db_candidate(c)}
    for root in detection_roots(view):
        for path in ("/etc/os-release", "/usr/lib/os-release"):
            text = read_text(root, path, SMALL_LIMIT)
            if text is None:
                continue
            kv = parse_kv(text)
            for ident in [(kv.get("ID") or ""), *(kv.get("ID_LIKE") or "").split()]:
                eco = ECOSYSTEM_OF_ID.get(ident.strip().lower())
                if eco:
                    out.add(eco)
            break
        out.update(eco for path, eco in ECOSYSTEM_FILES if is_file(root, path))
    return out