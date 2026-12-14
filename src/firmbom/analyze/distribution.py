"""The distribution an image states (its os-release), for choosing the knowledge packs that describe it."""

from __future__ import annotations

from typing import Any

from .detectors._util import SMALL_LIMIT, detection_roots, parse_kv, read_text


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
