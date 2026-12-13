"""Ubuntu releases' single-version packages (data/ubuntu_index.json.xz, built by tools/build_ubuntu_index.py).

A binary package that an Ubuntu release has only ever shipped in one version (listed once across the release's
suites: jammy, jammy-updates, jammy-security) has that version in every image of the release. Ubuntu's minimal
images drop the package database and the changelogs, so for a file whose binary package is known (the dwz debug
link names it) this is the version where nothing in the image states one. Packages updated after release are not
in the index: the list cannot say which of their versions an image holds.

``FIRMBOM_UBUNTU_INDEX``: a pack path to use instead of the bundled one; an empty value disables it.
"""
from __future__ import annotations

import json
import lzma
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

FORMAT = "firmbom-ubuntu-index/1"
PACK_ENV = "FIRMBOM_UBUNTU_INDEX"
BUNDLED = Path(__file__).resolve().parents[1] / "data" / "ubuntu_index.json.xz"
CONFIDENCE = 0.85


@lru_cache(maxsize=4)
def _load(path_str: str) -> dict[str, Any] | None:
    try:
        with lzma.open(path_str, "rt", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError, lzma.LZMAError):
        return None
    return data if isinstance(data, dict) and data.get("format") == FORMAT else None


def load() -> dict[str, Any] | None:
    env = os.environ.get(PACK_ENV)
    if env is not None and not env.strip():
        return None
    return _load(str(Path(env) if env else BUNDLED))


def lookup(release: str, package: str) -> tuple[str, str] | None:
    """(version, source package) of ``package`` in Ubuntu ``release`` (``22.04``) when the release has only ever
    shipped one version of it; None otherwise."""
    data = load()
    rel = (data or {}).get("releases", {}).get(release)
    hit = rel.get("packages", {}).get(package) if rel else None
    return (hit[0], hit[1]) if hit else None


def releases() -> list[str]:
    return sorted((load() or {}).get("releases", {}))
