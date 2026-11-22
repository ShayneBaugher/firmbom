"""pacman (ALPM) local database: /var/lib/pacman/local/<name>-<version>/{desc,files}.

Arch Linux ARM, Manjaro ARM and SteamOS images keep one directory per installed package. ``desc`` holds
``%SECTION%`` headers each followed by value lines and a blank line (%NAME%, %VERSION% as
[epoch:]pkgver-pkgrel, %BASE% the source package, %LICENSE%, %ARCH%, %PACKAGER%); ``files`` lists the
installed paths (relative, directories end in '/') under %FILES%.
"""

from __future__ import annotations

import logging

from ...model import Candidate
from ._util import build_package, detection_roots, node_at, os_namespace, read_text, token_relations

log = logging.getLogger("firmbom.detect.alpm")

DB = "/var/lib/pacman/local"
MAX_PACKAGES = 20000


def parse_sections(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    cur: list[str] | None = None
    for line in text.splitlines():
        s = line.strip()
        if len(s) > 2 and s.startswith("%") and s.endswith("%"):
            cur = out.setdefault(s[1:-1], [])
        elif not s:
            cur = None
        elif cur is not None:
            cur.append(s)
    return out


def detect_alpm(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for root in detection_roots(view):
        try:
            if node_at(root, DB) is None:
                continue
            ns = os_namespace(root, "arch")
            for d in sorted(root.listdir(DB))[:MAX_PACKAGES]:
                desc = read_text(root, f"{DB}/{d}/desc")
                if not desc:
                    continue
                try:
                    c = _package(root, d, parse_sections(desc), read_text(root, f"{DB}/{d}/files") or "", ns)
                except Exception:  # noqa: BLE001
                    log.debug("skipping malformed pacman record %s", d, exc_info=True)
                    continue
                if c is not None:
                    out.append(c)
        except Exception:  # noqa: BLE001
            log.exception("pacman scan of %s failed", root.label)
    return out


def _package(root, d: str, desc: dict[str, list[str]], files_text: str, ns: str | None) -> Candidate | None:
    name = (desc.get("NAME") or [""])[0]
    if not name:
        return None
    version = (desc.get("VERSION") or [None])[0]
    files = ["/" + p for p in parse_sections(files_text).get("FILES", []) if not p.endswith("/")]
    c = build_package(
        root, f"{DB}/{d}/desc", name=name, version=version, purl_type="alpm", namespace=ns,
        method="package-db:pacman", rel_paths=files, supplier=(desc.get("PACKAGER") or [None])[0],
        licenses=[" AND ".join(desc.get("LICENSE", []))] if desc.get("LICENSE") else [],
        source=(desc.get("BASE") or [None])[0], arch=(desc.get("ARCH") or [None])[0],
        depends=token_relations(desc.get("DEPENDS", [])),
        provides=[n for g in token_relations(desc.get("PROVIDES", [])) for n in g])
    return c


DETECTORS = [detect_alpm]
