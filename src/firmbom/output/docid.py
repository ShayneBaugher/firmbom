"""Reproducible document identity: the same input and tool version give the same serial number,
namespace and timestamp, so two scans of one image are byte-identical.

- serial / namespace: UUIDv5 of (input file or directory manifest SHA-256, firmbom version, document kind,
  SHA-256 of the document's content without its identity fields);
- timestamp: ``SOURCE_DATE_EPOCH`` when set (the reproducible-builds convention), else the time
  recorded for the input (``root.properties["firmbom:input_mtime"]``: the file's modification time, or the
  newest file in a directory input), else the Unix epoch.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import uuid
from typing import Any

from .. import __version__
from ..model import Component

NAMESPACE = uuid.UUID("6f1c3d2e-8a4b-5c6d-9e0f-a1b2c3d4e5f6")


def input_key(root: Component) -> str:
    return (root.hashes or {}).get("SHA-256") or root.name


# acquisition metadata: how the input was obtained, not what it contains. It is reported, but kept out of the
# document's identity, so touching a file (a copy, a download) does not make a new document of the same content
ACQUISITION_PROPERTIES = frozenset({"firmbom:input_mtime"})


def _content_only(obj: Any) -> Any:
    if isinstance(obj, dict):
        if obj.get("name") in ACQUISITION_PROPERTIES and "value" in obj:
            return None  # a CycloneDX {"name": ..., "value": ...} property
        return {k: _content_only(v) for k, v in obj.items() if k not in ACQUISITION_PROPERTIES}
    if isinstance(obj, (list, tuple)):
        return [x for x in (_content_only(v) for v in obj) if x is not None]
    if isinstance(obj, str) and any(obj.startswith(p + ":") or obj.startswith(p + "=") for p in ACQUISITION_PROPERTIES):
        return None  # an SPDX annotation or comment line carrying it
    return obj


def document_uuid(root: Component, kind: str, content: Any = None) -> uuid.UUID:
    """The document's identity. ``content`` is the document without its identity fields: two documents about
    the same input that say different things (another option, another database, another release of firmbom's
    data) get different serial numbers, as CycloneDX and SPDX require; identical documents keep the same one.
    Acquisition metadata (the input's modification time) is not content and does not enter the identity."""
    digest = ""
    if content is not None:
        digest = hashlib.sha256(json.dumps(_content_only(content), sort_keys=True, separators=(",", ":"),
                                           default=str).encode("utf-8")).hexdigest()
    return uuid.uuid5(NAMESPACE, f"{kind}|{__version__}|{input_key(root)}|{digest}")


def reference_epoch(root: Component) -> int:
    """The document's reference time in Unix seconds: SOURCE_DATE_EPOCH when set, else the input's modification
    time, else 0. Judgements that depend on the date (certificate expiry) use this, never the wall clock."""
    sde = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if sde.isdigit():
        return int(sde)
    if str(root.properties.get("firmbom:input_mtime", "")).isdigit():
        return int(root.properties["firmbom:input_mtime"])
    return 0


def document_time(root: Component) -> str:
    ts = _dt.datetime.fromtimestamp(reference_epoch(root), _dt.timezone.utc).replace(microsecond=0)
    return ts.isoformat().replace("+00:00", "Z")


_input_key = input_key  # the old name, for callers
