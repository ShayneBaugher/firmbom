"""The scan result's parts as JSON-ready dictionaries (scan.json, the HTML report)."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from ..model import Component

SUMMARY_LIST = 200  # unidentified entries kept in scan.json; the full list is --unidentified


def component_dict(c: Component) -> dict[str, Any]:
    d = asdict(c)
    d["evidence"] = [e.to_dict() for e in c.evidence]
    if len(d["files"]) > 500:
        d["file_count"] = len(d["files"])
        d["files"] = d["files"][:500]
    return d
