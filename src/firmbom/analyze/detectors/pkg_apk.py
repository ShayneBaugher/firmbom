"""Alpine apk database: /lib/apk/db/installed (apk-tools 3: /usr/lib/apk/db/installed).

Single-letter fields per package, blank line between packages: P name, V version, L licence,
o origin (source package), m maintainer, a architecture. F: opens a directory and each R: line
names a file inside the most recent F directory.
"""

from __future__ import annotations

import base64
import binascii
import logging

from ...model import Candidate
from ._util import build_package, detection_roots, node_at, read_text, token_relations, verify_digests

log = logging.getLogger("firmbom.detect.apk")

DB = "/lib/apk/db/installed"
DBS = (DB, "/usr/lib/apk/db/installed")  # the second only counts when /lib does not link to /usr/lib
NAMESPACE = "alpine"


def detect_apk(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for root in detection_roots(view):
        try:
            seen: set[int] = set()
            for db in DBS:
                node = node_at(root, db)
                if node is None or node.kind != "file" or node.id in seen:
                    continue
                seen.add(node.id)
                text = read_text(root, db)
                if not text:
                    continue
                for rec, files in parse_installed(text):
                    try:
                        out.append(_package(root, rec, files, db))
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
    sums: dict[str, str] = {}
    dirpath = ""

    def flush() -> None:
        if cur.get("P"):
            rec = dict(cur)
            rec["\0sums"] = sums  # type: ignore[assignment]
            records.append((rec, list(files)))

    for line in text.splitlines():
        if not line.strip():
            flush()
            cur, files, sums, dirpath = {}, [], {}, ""
            continue
        if len(line) < 2 or line[1] != ":":
            continue
        key, value = line[0], line[2:]
        if key == "F":
            dirpath = value
        elif key == "R":
            files.append("/" + "/".join(p for p in (dirpath.strip("/"), value.strip("/")) if p))
        elif key == "Z" and files:
            sums[files[-1]] = value.strip()  # checksum of the R: line before it
        elif key not in cur:
            cur[key] = value
    flush()
    return records


def _package(root, rec: dict[str, str], files: list[str], db: str = DB) -> Candidate:
    name = rec["P"].strip()
    c = build_package(
        root, db,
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
    verify_digests(root, c, {path: d for path, z in (rec.get("\0sums") or {}).items()  # type: ignore[union-attr]
                             for d in [apk_digest(z)] if d})
    return c


def apk_digest(z: str) -> tuple[str, str] | None:
    """apk ``Z:`` checksum: "Q1" + base64 SHA-1 (apk-tools 2), "Q2" + base64 SHA-256; bare hex is MD5."""
    try:
        if z.startswith("Q1"):
            return "sha1", base64.b64decode(z[2:]).hex()
        if z.startswith("Q2"):
            return "sha256", base64.b64decode(z[2:]).hex()
    except (ValueError, binascii.Error):
        return None
    return ("md5", z.lower()) if len(z) == 32 else None
