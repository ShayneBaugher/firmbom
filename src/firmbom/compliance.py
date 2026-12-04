"""Licence compliance: what each component's licence asks of the firmware's distributor, and licence
combinations that may conflict.

Every component's declared licences are combined into one SPDX expression (output.licenses) and classified:

- ``permissive`` (MIT, BSD, Apache-2.0, ISC, Zlib ...): keep the copyright and licence notices;
- ``weak-copyleft`` (LGPL, MPL, EPL, CDDL; GPL with a linking exception): source of the component itself,
  relinking for the LGPL;
- ``strong-copyleft`` (GPL, EUPL, OSL): the complete corresponding source of the component and of what it is
  combined into;
- ``network-copyleft`` (AGPL, SSPL): also to users who reach it over a network;
- ``proprietary`` and ``unknown`` (no licence, or one firmbom cannot classify): needs review.

``OR`` lets the distributor pick the least demanding operand, ``AND`` adds them up. Conflicts are reported as
*potential*: a dependency edge (a package dependency or a dynamic link) from a component to a library whose
licence its own cannot be combined with, the way commercial tools flag them for review.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .output.licenses import combine

RANK = {"permissive": 0, "weak-copyleft": 1, "strong-copyleft": 2, "network-copyleft": 3, "proprietary": 4,
        "unknown": 5}

_NETWORK = re.compile(r"^(?:AGPL-|SSPL-|RPL-)")
_STRONG = re.compile(r"^(?:GPL-|EUPL-|OSL-|Sleepycat$|QPL-|CPAL-|RPSL-|CECILL-2|GFDL-)")
_WEAK = re.compile(r"^(?:LGPL-|LGPLLR$|MPL-|EPL-|CDDL-|CPL-|MS-RL$|APSL-|Artistic-1|CECILL-C|ErlPL|IPL-|"
                   r"SPL-|NPL-|LPL-|OpenSSL-standalone)")
_PERMISSIVE = re.compile(
    r"^(?:MIT|MIT-.+|X11|BSD-.+|0BSD|Apache-.+|ISC|Zlib|zlib-acknowledgement|curl|OpenSSL|SSLeay-standalone|PSF-2\.0|"
    r"Python-2\.0(?:\.1)?|CNRI-Python|Unlicense|CC0-1\.0|BSL-1\.0|WTFPL|PHP-3\.0?1?|Artistic-2\.0|NCSA|Libpng|"
    r"libpng-2\.0|IJG|FTL|Beerware|Unicode-.+|bzip2-1\.0\.[56]|HPND.*|Info-ZIP|ICU|Ruby|OLDAP-.+|PostgreSQL|"
    r"Vim|W3C.*|AFL-.+|Xnet|ZPL-2\.[01]|Boost|BSD|NTP|MirOS|Spencer-.+|TCL|blessing|Fair|UPL-1\.0|"
    r"CC-BY-[0-9.]+|OFL-.+|ISC-Veillard|Sendmail|MulanPSL-2\.0|Intel|Imlib2|libtiff|X11-distribute-modifications-variant|"
    r"Xerox|SGI-B-2\.0|GPL-2\.0-with-.*|bzip2-.+|LicenseRef-PD|LicenseRef-public-domain)$")
# exceptions that let code under the licence be combined with anything (runtime and linking exceptions)
_LINK_EXC = re.compile(r"(?i)GCC-exception|Classpath-exception|Linux-syscall-note|LLVM-exception|"
                       r"Autoconf-exception|Bison-exception|libtool-exception|eCos-exception|FLTK-exception|"
                       r"u-boot-exception|Font-exception|OCaml-LGPL-linking|LGPL-3\.0-linking|Universal-FOSS")
_PROPRIETARY = re.compile(r"(?i)^LicenseRef-(?:.*proprietary.*|closed|commercial|.*eula.*|all-rights-reserved)$")

OBLIGATIONS = {
    "permissive": "keep the copyright and licence notices (attribution)",
    "weak-copyleft": "provide the source of this component (and of changes to it); LGPL: allow relinking with a "
                     "modified version",
    "strong-copyleft": "provide the complete corresponding source of this component and of works combined with "
                       "it; licence text with the distribution",
    "network-copyleft": "as strong copyleft, and offer the source to users interacting with it over a network",
    "proprietary": "check the distribution rights granted by its supplier",
    "unknown": "licence not stated or not recognised: identify it before distribution",
}


def classify_id(lid: str) -> str:
    """Category of one SPDX id (possibly ``id WITH exception``)."""
    base, _, exc = lid.partition(" WITH ")
    if exc and _LINK_EXC.search(exc):
        return "permissive" if "GCC-exception" in exc or "LLVM-exception" in exc or "syscall" in exc \
            else "weak-copyleft"
    if _NETWORK.match(base):
        return "network-copyleft"
    if _WEAK.match(base):
        return "weak-copyleft"
    if _STRONG.match(base) and not base.startswith("GPL-2.0-with-"):
        return "strong-copyleft"
    if _PERMISSIVE.match(base):
        return "permissive"
    if _PROPRIETARY.match(base):
        return "proprietary"
    return "unknown"


_TOK = re.compile(r"\(|\)|\bAND\b|\bOR\b|[^\s()]+(?:\s+WITH\s+[^\s()]+)?")


def classify(expr: str) -> tuple[str, list[str]]:
    """(category, licence ids) of an SPDX expression: OR takes the least demanding operand, AND the most."""
    toks = [t for t in _TOK.findall(expr or "") if t.strip()]
    ids: list[str] = []
    pos = 0

    def parse_or() -> int:
        nonlocal pos
        r = parse_and()
        while pos < len(toks) and toks[pos] == "OR":
            pos += 1
            r = min(r, parse_and())
        return r

    def parse_and() -> int:
        nonlocal pos
        r = parse_atom()
        while pos < len(toks) and toks[pos] == "AND":
            pos += 1
            r = max(r, parse_atom())
        return r

    def parse_atom() -> int:
        nonlocal pos
        if pos >= len(toks):
            return RANK["unknown"]
        t = toks[pos]
        pos += 1
        if t == "(":
            r = parse_or()
            if pos < len(toks) and toks[pos] == ")":
                pos += 1
            return r
        ids.append(t)
        return RANK[classify_id(t)]

    if not toks:
        return "unknown", []
    rank = parse_or()
    return next(k for k, v in RANK.items() if v == rank), ids


def _gpl2_only(ids: list[str]) -> bool:
    return any(i.split(" WITH ")[0] == "GPL-2.0-only" for i in ids) and \
        not any(i.split(" WITH ")[0] in ("GPL-2.0-or-later", "GPL-3.0-or-later", "GPL-3.0-only") for i in ids)


def _incompatible_with_gpl2(cat: str, ids: list[str]) -> str | None:
    """Why a library under ``ids`` cannot be combined with GPL-2.0-only code, or None."""
    for i in ids:
        base, _, exc = i.partition(" WITH ")
        if exc and _LINK_EXC.search(exc):
            continue
        if base == "Apache-2.0":
            return "Apache-2.0 (patent and indemnity terms) is incompatible with GPL-2.0-only"
        if base in ("GPL-3.0-only", "GPL-3.0-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "AGPL-3.0-only",
                    "AGPL-3.0-or-later"):
            return f"{base} is incompatible with GPL-2.0-only"
        if base in ("OpenSSL", "SSLeay-standalone", "BSD-4-Clause"):
            return f"{base} (advertising clause) is incompatible with the GPL"
        if base.startswith(("EPL-1", "MPL-1", "CDDL-")):
            return f"{base} is incompatible with the GPL"
    return None


def analyze(components: list[dict], dependencies: dict[str, list[str]]) -> dict[str, Any]:
    by_ref = {}
    rows = []
    for c in components:
        if c.get("type") in ("firmware", "cryptographic-asset", "device"):
            continue
        if c.get("type") == "operating-system" and not c.get("licenses"):
            continue  # a distribution's identity (OpenWrt 19.07), not a body of code with its own licence
        expr, _refs = combine(list(c.get("licenses") or []))
        cat, ids = classify(expr) if expr else ("unknown", [])
        row = {"ref": c.get("bom_ref"), "name": c.get("name"), "version": c.get("version"), "type": c.get("type"),
               "origin": c.get("origin"), "license": expr or None, "category": cat, "ids": ids}
        flags = []
        if any(re.match(r"^(?:GPL|LGPL|AGPL)-3\.0", i) and not _LINK_EXC.search(i) for i in ids) and \
                cat in ("weak-copyleft", "strong-copyleft", "network-copyleft"):
            flags.append("GPL-3.0 family in a device: installation information (the means to install a modified "
                         "version, e.g. signing keys) must be provided for user products")
        if any(i.split(" WITH ")[0] == "Apache-2.0" for i in ids):
            flags.append("Apache-2.0: ship the component's NOTICE file")
        if any(i.split(" WITH ")[0] in ("BSD-4-Clause", "OpenSSL", "SSLeay-standalone") for i in ids):
            flags.append("advertising clause: acknowledge the component in advertising materials")
        if flags:
            row["flags"] = flags
        rows.append(row)
        by_ref[row["ref"]] = row

    conflicts = []
    for src, targets in sorted(dependencies.items()):
        a = by_ref.get(src)
        if a is None:
            continue
        for t in targets:
            b = by_ref.get(t)
            if b is None or b["type"] != "library" or a is b:
                continue
            why = None
            if a["category"] == "proprietary" and b["category"] in ("strong-copyleft", "network-copyleft"):
                why = f"proprietary code depends on a {b['category']} library ({b['license']})"
            elif _gpl2_only(a["ids"]) and a["category"] == "strong-copyleft":
                why = _incompatible_with_gpl2(b["category"], b["ids"])
            if why:
                conflicts.append({"component": a["name"], "ref": a["ref"], "license": a["license"],
                                  "library": b["name"], "library_ref": b["ref"], "library_license": b["license"],
                                  "reason": why})
    counts = {k: 0 for k in RANK}
    for r in rows:
        counts[r["category"]] += 1
    by_license: dict[str, int] = {}
    for r in rows:
        by_license[r["license"] or "(none)"] = by_license.get(r["license"] or "(none)", 0) + 1
    return {"summary": {"components": len(rows), **counts, "potential_conflicts": len(conflicts),
                        "flagged": sum(1 for r in rows if r.get("flags"))},
            "by_license": dict(sorted(by_license.items(), key=lambda kv: (-kv[1], kv[0]))),
            "obligations": OBLIGATIONS, "components": rows, "conflicts": conflicts}


def notices(components: list[dict], title: str) -> str:
    """A third-party notices file (Markdown): every open-source component with its licence."""
    lines = [f"# Third-party software in {title}", "",
             "This product contains the following open-source software. Licence texts: https://spdx.org/licenses/", ""]
    seen = set()
    for c in sorted(components, key=lambda c: ((c.get("name") or "").lower(), c.get("version") or "")):
        if c.get("type") in ("firmware", "cryptographic-asset", "device") or c.get("origin") == "proprietary":
            continue
        expr, _ = combine(list(c.get("licenses") or []))
        key = (c.get("name"), c.get("version"), expr)
        if key in seen:
            continue
        seen.add(key)
        sup = f" — {c['supplier']}" if c.get("supplier") else ""
        lines.append(f"- **{c.get('name')}** {c.get('version') or ''}: {expr or 'licence not stated'}{sup}".replace("  ", " "))
    return "\n".join(lines) + "\n"


def load(path: Path) -> tuple[list[dict], dict[str, list[str]], str]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if doc.get("bomFormat") == "CycloneDX":
        comps = []

        def walk(cs):
            for c in cs or []:
                lics = []
                for item in c.get("licenses") or []:
                    if item.get("expression"):
                        lics.append(item["expression"])
                    elif item.get("license"):
                        lics.append(item["license"].get("id") or item["license"].get("name") or "")
                comps.append({"bom_ref": c.get("bom-ref"), "name": c.get("name"), "version": c.get("version"),
                              "type": c.get("type"), "licenses": [x for x in lics if x],
                              "supplier": (c.get("supplier") or {}).get("name")})
                walk(c.get("components"))
        walk(doc.get("components"))
        deps = {d["ref"]: list(d.get("dependsOn") or []) for d in doc.get("dependencies") or [] if d.get("ref")}
        title = ((doc.get("metadata") or {}).get("component") or {}).get("name") or Path(path).stem
        return comps, deps, title
    return doc.get("components") or [], doc.get("dependencies") or {}, (doc.get("root") or {}).get("name") or "firmware"
