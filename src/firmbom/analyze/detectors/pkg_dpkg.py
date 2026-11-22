"""Debian / Ubuntu dpkg database, plus distroless status.d fragments.

Licences are not in the dpkg status file: they come from the first ``License:`` line of
/usr/share/doc/<pkg>/copyright. Files come from /var/lib/dpkg/info/<pkg>[:arch].list.
"""

from __future__ import annotations

import logging
import re

from ...model import Candidate
from ._util import SMALL_LIMIT, build_package, detection_roots, is_file, node_at, os_id, parse_paragraphs, read_text

log = logging.getLogger("firmbom.detect.dpkg")

STATUS = "/var/lib/dpkg/status"
STATUS_D = "/var/lib/dpkg/status.d"
INFO = "/var/lib/dpkg/info"
DOC = "/usr/share/doc"

_LICENSE_RE = re.compile(r"^License:[ \t]*(.+?)[ \t]*$", re.M)


def detect_dpkg(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for root in detection_roots(view):
        try:
            out.extend(_scan_root(root))
        except Exception:  # noqa: BLE001
            log.exception("dpkg scan of %s failed", root.label)
    return out


DETECTORS = [detect_dpkg]


def _scan_root(root) -> list[Candidate]:
    ns = os_id(root) or ("debian" if is_file(root, "/etc/debian_version") else None)
    out: list[Candidate] = []
    seen: set[int] = set()

    node = node_at(root, STATUS)
    if node is not None and node.kind == "file":
        seen.add(node.id)
        text = read_text(root, STATUS)
        if text:
            out.extend(_records(root, STATUS, text, ns, "package-db:dpkg"))

    # distroless images keep one RFC822 paragraph per file in status.d
    try:
        names = sorted(root.listdir(STATUS_D))
    except Exception:  # noqa: BLE001
        names = []
    for n in names:
        path = f"{STATUS_D}/{n}"
        fn = node_at(root, path)
        if fn is None or fn.kind != "file" or fn.id in seen:
            continue
        seen.add(fn.id)
        text = read_text(root, path)
        if text:
            out.extend(_records(root, path, text, ns, "package-db:dpkg-distroless"))
    return out


def _records(root, db: str, text: str, ns: str | None, method: str) -> list[Candidate]:
    out: list[Candidate] = []
    for para in parse_paragraphs(text):
        try:
            cand = _package(root, db, para, ns, method)
        except Exception:  # noqa: BLE001
            log.debug("skipping malformed dpkg record in %s", db, exc_info=True)
            continue
        if cand is not None:
            out.append(cand)
    return out


def _package(root, db: str, para: dict[str, str], ns: str | None, method: str) -> Candidate | None:
    name = para.get("Package", "").strip()
    if not name:
        return None
    status = para.get("Status", "").split()
    if status and status[-1] != "installed":  # 'deinstall ok config-files', 'not-installed', ...
        return None
    arch = para.get("Architecture") or None
    source_raw = para.get("Source", "").split()
    return build_package(
        root, db,
        name=name,
        version=para.get("Version") or None,
        purl_type="deb",
        namespace=ns,
        method=method,
        rel_paths=_listed_files(root, name, arch),
        supplier=para.get("Maintainer") or None,
        licenses=[_copyright_license(root, name)],
        source=source_raw[0] if source_raw else None,
        arch=arch,
    )


def _listed_files(root, name: str, arch: str | None) -> list[str]:
    candidates = []
    if arch:
        candidates.append(f"{INFO}/{name}:{arch}.list")
    candidates.append(f"{INFO}/{name}.list")
    for p in candidates:
        t = read_text(root, p)
        if t is not None:
            return [ln.strip() for ln in t.splitlines() if ln.strip()]
    return []


def _copyright_license(root, name: str) -> str | None:
    t = read_text(root, f"{DOC}/{name}/copyright", SMALL_LIMIT)
    if not t:
        return None
    m = _LICENSE_RE.search(t)
    return m.group(1) if m else None
