"""License and copyright-holder extraction from text found in a blob.

``detect_licenses`` works on one text (a file, or the joined strings of a blob):
SPDX tags first, then key phrases of common licenses. ``copyright_holders`` works on
extracted strings and returns the holder names of copyright lines, used to name
suppliers of proprietary binaries.
"""

from __future__ import annotations

import re
from typing import Iterable

MAX_HOLDERS = 20
MAX_HOLDER_LEN = 100

_SPDX_TAG = re.compile(r"SPDX-License-Identifier:\s*([^\r\n*\"'<>]+)", re.IGNORECASE)
_LATER = re.compile(r"any later version|or later|or-later", re.IGNORECASE)


def _gpl(text: str, family: str, version: str) -> str:
    base = f"{family}-{version}"
    return base + ("-or-later" if _LATER.search(text) else "-only")


def _rules(text: str) -> list[str]:
    out: list[str] = []
    if re.search(r"GNU GENERAL PUBLIC LICENSE\s+Version 3", text, re.I):
        out.append(_gpl(text, "GPL", "3.0"))
    if re.search(r"GNU GENERAL PUBLIC LICENSE\s+Version 2", text, re.I):
        out.append(_gpl(text, "GPL", "2.0"))
    if re.search(r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 3", text, re.I):
        out.append(_gpl(text, "LGPL", "3.0"))
    if re.search(r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 2\.1", text, re.I):
        out.append(_gpl(text, "LGPL", "2.1"))
    if re.search(r"Permission is hereby granted, free of charge", text, re.I):
        out.append("MIT")
    bsd3 = re.search(r"Neither the name of .{0,200}?may be used to endorse", text, re.I | re.S)
    if bsd3:
        out.append("BSD-3-Clause")
    elif re.search(r"Redistribution and use in source and binary forms", text, re.I):
        out.append("BSD-2-Clause")
    if re.search(r"Apache License,?\s+Version 2\.0", text, re.I):
        out.append("Apache-2.0")
    if re.search(r"Mozilla Public License,?\s+(?:v\.?\s*|Version )?2\.0", text, re.I):
        out.append("MPL-2.0")
    if re.search(r"Permission to use, copy, modify, and/or distribute this software for any purpose "
                 r"with or without fee is hereby granted", text, re.I):
        out.append("ISC")
    if re.search(r"zlib License|Altered source versions must be plainly marked", text, re.I):
        out.append("Zlib")
    if re.search(r"This product includes software developed by the OpenSSL Project|OpenSSL License", text, re.I):
        out.append("OpenSSL")
    epl = re.search(r"Eclipse Public License\s*-?\s*v?\s*(2\.0|1\.0)", text, re.I)
    if epl:
        out.append("EPL-2.0" if epl.group(1) == "2.0" else "EPL-1.0")
    if re.search(r"Boost Software License", text, re.I):
        out.append("BSL-1.0")
    if re.search(r"This is free and unencumbered software released into the public domain", text, re.I):
        out.append("Unlicense")
    if re.search(r"CC0 1\.0 Universal|Creative Commons Legal Code\s+CC0", text, re.I):
        out.append("CC0-1.0")
    return out


def detect_licenses(text: str) -> list[str]:
    """Return SPDX identifiers found in ``text``, deduplicated, in discovery order."""
    if not text:
        return []
    found: list[str] = []
    for m in _SPDX_TAG.finditer(text):
        expr = " ".join(m.group(1).split()).rstrip(" /")[:120]
        if expr:
            found.append(expr)
    found.extend(_rules(text))
    seen: set[str] = set()
    out: list[str] = []
    for lic in found:
        if lic not in seen:
            seen.add(lic)
            out.append(lic)
    return out


_COPYRIGHT = re.compile(
    r"(?:\bcopyright\b|\(c\)|©)\s*(?:\(c\)\s*)?(?:\d{4}(?:\s*[-,]\s*\d{4})*)?\s*(?:by\s+)?"
    r"(?P<holder>[^\r\n]+)",
    re.IGNORECASE,
)
# "." ends the holder, except after an initial ("P.J. Plauger") or a company suffix ("Foo Inc. and ...")
_CUT = re.compile(r"(?i)all rights reserved|\s*<|\s*\(|;|(?<!\b[A-Z])(?<!\bInc)(?<!\bLtd)(?<!\bCo)(?<!\bCorp)\.\s|"
                  r"\.$|,?\s+e-?mail|\s+https?://")
_ORG = re.compile(r"(?i)\b(inc|ltd|llc|gmbh|corp|corporation|company|co|ag|s\.?a|b\.?v|n\.?v|plc|limited|kg|oy|ab|"
                  r"systems?|software|technolog(?:y|ies)|foundation|project|group|universit(?:y|ät)|institute|"
                  r"association|consortium|labs?|laboratories|electronics|automotive|semiconductors?|"
                  r"microsystems|networks|solutions|international|industries|holdings|team|developers|"
                  r"contributors|community)\b\.?")


def is_organization(holder: str) -> bool:
    """Organization-like copyright holder ("QNX Software Systems", "Acme GmbH") rather than a person.
    A person's name in a vendor binary is usually the author of an embedded open-source library."""
    return bool(_ORG.search(holder))
_BAD_FIRST = {"notice", "notices", "holder", "holders", "owner", "owners", "author", "authors",
              "this", "and", "or", "in", "of", "to", "license", "licence", "terms", "the program"}


def _clean_holder(raw: str) -> str | None:
    holder = _CUT.split(raw, maxsplit=1)[0]
    holder = holder.strip(" \t.,:;-\"'©")
    if not (2 <= len(holder) <= MAX_HOLDER_LEN):
        return None
    if not re.search(r"[A-Za-z]", holder):
        return None
    if not re.match(r"^(?:the\s+|The\s+)?[A-Z0-9]", holder):
        return None
    first = holder.split()[0].lower().rstrip(".,")
    if first in _BAD_FIRST or holder.lower() in _BAD_FIRST:
        return None
    if re.search(r"(?i)\bcopyright\b|\blicen[cs]e\b", holder):
        return None
    return holder


def copyright_holders(strings: Iterable[object]) -> list[str]:
    """Distinct copyright holder names found in strings.

    Accepts plain strings or ``(offset, text)`` pairs as produced by the string
    extractor. Years, "All rights reserved" and trailing punctuation are removed.
    """
    out: list[str] = []
    seen: set[str] = set()
    for item in strings:
        text = item[1] if isinstance(item, tuple) and len(item) == 2 else item
        if not isinstance(text, str) or not text:
            continue
        for m in _COPYRIGHT.finditer(text):
            holder = _clean_holder(m.group("holder"))
            if holder is None or holder.lower() in seen:
                continue
            seen.add(holder.lower())
            out.append(holder)
            if len(out) >= MAX_HOLDERS:
                return out
    return out
