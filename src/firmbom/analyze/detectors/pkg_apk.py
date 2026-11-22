"""Alpine apk database: /lib/apk/db/installed.

Single-letter fields per package, blank line between packages: P name, V version, L licence,
o origin (source package), m maintainer, a architecture. F: opens a directory and each R: line
names a file inside the most recent F directory.
"""

from __future__ import annotations

import logging

from ...model import Candidate
from ._util import build_package, detection_roots, node_at, read_text, token_relations

log = logging.getLogger("firmbom.detect.apk")

DB = "/lib/apk/db/installed"
NAMESPACE = "alpine"


def detect_apk(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for root in detection_roots(view):
        try:
            node = node_at(root, DB)
            if node is None or node.kind != "file":
                continue
            text = read_text(root, DB)
            if not text:
                continue
            for rec, files in parse_installed(text):
                try:
                    out.append(_package(root, rec, files))
                except Exception:  # noqa: BLE001
                    log.debug("skipping malformed apk record %r", rec.get("P"), exc_info=True)
        except Exception:  # noqa: BLE001
            log.exception("apk scan of %s failed", root.label)
    return out


DETECTORS = [detect_apk]


def parse_installed(text: str) -> list[tuple[dict[str, str], list[str]]]:
    """Return (fields, root-relative file paths) per package."""
    records: list[tuple[dict[str, str], list[str]]] = []
    cur: dict[str, str] = {}
    files: list[str] = []
    dirpath = ""

    def flush() -> None:
        if cur.get("P"):
            records.append((dict(cur), list(files)))

    for line in text.splitlines():
        if not line.strip():
            flush()
            cur, files, dirpath = {}, [], ""
            continue
        if len(line) < 2 or line[1] != ":":
            continue
        key, value = line[0], line[2:]
        if key == "F":
            dirpath = value
        elif key == "R":
            files.append("/" + "/".join(p for p in (dirpath.strip("/"), value.strip("/")) if p))
        elif key not in cur:
            cur[key] = value
    flush()
    return records


def _package(root, rec: dict[str, str], files: list[str]) -> Candidate:
    name = rec["P"].strip()
    return build_package(
        root, DB,
        name=name,
        version=rec.get("V") or None,
        purl_type="apk",
        namespace=NAMESPACE,
        method="package-db:apk",
        rel_paths=files,
        supplier=rec.get("m") or None,
        licenses=[rec.get("L")],
        source=rec.get("o") or None,
        arch=rec.get("a") or None,
        depends=token_relations((rec.get("D") or "").split()),
        provides=[n for g in token_relations((rec.get("p") or "").split()) for n in g],
    )
