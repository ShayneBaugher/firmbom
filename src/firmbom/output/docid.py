"""Reproducible document identity: the same input and tool version give the same serial number,
namespace and timestamp, so two scans of one image are byte-identical.

- serial / namespace: UUIDv5 of (input file or directory manifest SHA-256, firmbom version, document kind);
- timestamp: ``SOURCE_DATE_EPOCH`` when set (the reproducible-builds convention), else the time
  recorded for the input (``root.properties["firmbom:input_mtime"]``), else the Unix epoch.
"""

from __future__ import annotations

import datetime as _dt
import os
import uuid

from .. import __version__
from ..model import Component

NAMESPACE = uuid.UUID("6f1c3d2e-8a4b-5c6d-9e0f-a1b2c3d4e5f6")


def _input_key(root: Component) -> str:
    return (root.hashes or {}).get("SHA-256") or root.name


def document_uuid(root: Component, kind: str) -> uuid.UUID:
    return uuid.uuid5(NAMESPACE, f"{kind}|{__version__}|{_input_key(root)}")


def document_time(root: Component) -> str:
    epoch = None
    sde = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if sde.isdigit():
        epoch = int(sde)
    elif str(root.properties.get("firmbom:input_mtime", "")).isdigit():
        epoch = int(root.properties["firmbom:input_mtime"])
    ts = _dt.datetime.fromtimestamp(epoch or 0, _dt.timezone.utc).replace(microsecond=0)
    return ts.isoformat().replace("+00:00", "Z")
