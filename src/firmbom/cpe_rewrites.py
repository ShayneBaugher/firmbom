"""Corrections to the CPE vendor:product of generated data (the Debian/Yocto name map, the fingerprint pack).

Those files are built from public sources whose vendor names predate NVD's re-filing (``openssh:openssh`` is NVD's
``openbsd:openssh``); regenerating them would reintroduce the old names, so the corrections live in
data/cpe_map_rewrites.json and are applied when the generated data is read.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_FILE = Path(__file__).resolve().parent / "data" / "cpe_map_rewrites.json"


@lru_cache(maxsize=1)
def _table() -> dict[str, str]:
    raw = json.loads(_FILE.read_text(encoding="utf-8"))
    return {k.lower(): v.lower() for k, v in raw.items() if not k.startswith("_")}


def rewrite(cpe: str | None) -> str | None:
    """The vendor:product NVD files the project's CVEs under, for a generated vendor:product (None stays None:
    a generated pack project may have no CPE)."""
    if not cpe:
        return None
    return _table().get(cpe.lower(), cpe.lower())
