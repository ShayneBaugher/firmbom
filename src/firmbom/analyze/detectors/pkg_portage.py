"""Gentoo portage installed-package database: /var/db/pkg/<category>/<name>-<version>/.

Used by Gentoo-based embedded systems and ChromiumOS/ChromeOS derivatives. Each package directory holds
small files: CATEGORY, PF (name-version[-rN]), LICENSE (Gentoo dependency syntax: space = AND,
``|| ( a b )`` = OR, ``flag? ( ... )`` = USE-conditional), SLOT, HOMEPAGE, and CONTENTS listing the
installed files (``obj <path> <md5> <mtime>``, ``sym <path> -> <target> <mtime>``, ``dir <path>``).
"""

from __future__ import annotations

import re

from ...model import Candidate
from ._util import build_package, detection_roots, item, node_at, read_text

DB = "/var/db/pkg"
MAX_PACKAGES = 20000
MAX_PF = 255  # PF is a directory name
MAX_LICENSE_TEXT = 64 << 10
MAX_GROUP_DEPTH = 32
_PF = re.compile(r"^(?P<name>.+?)-(?P<ver>\d+(?:\.\d+)*[a-z]?(?:_(?:alpha|beta|pre|rc|p)\d*)*(?:-r\d+)?)$")


def split_pf(pf: str) -> tuple[str, str | None]:
    m = _PF.match(pf)
    return (m.group("name"), m.group("ver")) if m else (pf, None)


def gentoo_license(text: str) -> str:
    """Gentoo LICENSE syntax -> 'A AND (B OR C)' (USE-conditional groups are kept: the build's flags are unknown)."""
    toks = text.replace("(", " ( ").replace(")", " ) ").split()
    pos = 0

    def group(op: str, depth: int) -> str:
        nonlocal pos
        parts: list[str] = []
        if depth > MAX_GROUP_DEPTH:
            raise ValueError("LICENSE groups nested too deeply")
        while pos < len(toks):
            t = toks[pos]
            pos += 1
            if t == ")":
                break
            if t == "||":
                if pos < len(toks) and toks[pos] == "(":
                    pos += 1
                    sub = group("OR", depth + 1)
                    if sub:
                        parts.append(f"({sub})" if " " in sub else sub)
            elif t == "(" or t.endswith("?"):
                if t.endswith("?") and pos < len(toks) and toks[pos] == "(":
                    pos += 1
                sub = group("AND", depth + 1)
                if sub:
                    parts.append(f"({sub})" if " " in sub else sub)
            else:
                parts.append(t)
        return f" {op} ".join(parts)

    return group("AND", 0)


def parse_contents(text: str) -> list[str]:
    files: list[str] = []
    for line in text.splitlines():
        kind, _, rest = line.partition(" ")
        if kind == "obj":
            # path may contain spaces: drop the trailing md5 and mtime
            p = rest.rsplit(" ", 2)[0]
        elif kind == "sym":
            p = rest.split(" -> ", 1)[0]
        else:
            continue
        if p.startswith("/"):
            files.append(p)
    return files


def detect_portage(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for root in detection_roots(view):
        with item(facts, f"{root.label}: portage database"):
            if node_at(root, DB) is None:
                continue
            count = 0
            for cat in sorted(root.listdir(DB)):
                for pf in sorted(root.listdir(f"{DB}/{cat}")):
                    if count >= MAX_PACKAGES:
                        break
                    d = f"{DB}/{cat}/{pf}"
                    if node_at(root, f"{d}/CONTENTS") is None and node_at(root, f"{d}/PF") is None:
                        continue
                    count += 1
                    with item(facts, f"{root.label}{d}: portage record"):
                        out.append(_package(root, facts, d, cat, pf))
    return out


def _package(root, facts, d: str, cat: str, pf: str) -> Candidate:
    pf = (read_text(root, f"{d}/PF", MAX_PF) or pf).strip() or pf
    name, version = split_pf(pf[:MAX_PF])
    lic = ""
    with item(facts, f"{root.label}{d}/LICENSE"):  # the package stays without it
        lic = gentoo_license(read_text(root, f"{d}/LICENSE", MAX_LICENSE_TEXT) or "")
    c = build_package(root, f"{d}/CONTENTS", name=name, version=version, purl_type="ebuild", namespace=cat,
                      method="package-db:portage", rel_paths=parse_contents(read_text(root, f"{d}/CONTENTS") or ""),
                      licenses=[lic] if lic else [])
    slot = (read_text(root, f"{d}/SLOT") or "").strip()
    if slot:
        c.properties["firmbom:portage_slot"] = slot
    return c


DETECTORS = [detect_portage]
