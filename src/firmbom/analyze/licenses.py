"""License and copyright-holder extraction from text found in a blob.

``detect_licenses`` works on one text (a file, or the joined strings of a blob): SPDX tags and Debian
"License:" fields first, then the full texts of the SPDX License List (``license_match``), then key phrases
of common licenses where no full text is present. ``copyright_holders`` works on extracted strings and
returns the holder names of copyright lines, used to name suppliers of proprietary binaries.
"""

from __future__ import annotations

import re
from typing import Iterable

from .license_match import family, match_licences

MAX_HOLDERS = 20
MAX_HOLDER_LEN = 100

_SPDX_TAG = re.compile(r"SPDX-License-Identifier:\s*([^\r\n*\"'<>]+)", re.IGNORECASE)
_LATER = re.compile(r"any later version|or later|or-later", re.IGNORECASE)


# The GNU licence texts end with "How to Apply These Terms", whose sample notice says "any later
# version": that template is not the licensor's choice, so the or-later test ignores it.
_TEMPLATE = re.compile(r"END OF TERMS AND CONDITIONS|How to Apply These Terms to Your New", re.I)
# The terms themselves mention "any later version" too (GPLv2 section 9, LGPLv2.1 section 13, GPLv3 section
# 14: what applies when a program names a version "or any later version"). Only a notice outside the terms,
# the licensor's own statement, can make the licence "or later".
_TERMS_START = re.compile(r"TERMS\s+AND\s+CONDITIONS\s+FOR\s+COPYING|TERMS\s+AND\s+CONDITIONS\s+0\.\s+Definitions"
                          r"|TERMS\s+AND\s+CONDITIONS\s+0\."
                          # the revised-versions section of the terms, for copies that lost the heading
                          r"|Free\s+Software\s+Foundation\s+may\s+publish\s+revised"
                          r"|\d+\.\s+Revised\s+Versions\s+of\s+this\s+License", re.I)


def _gpl(text: str, family: str, version: str) -> str:
    base = f"{family}-{version}"
    start = _TERMS_START.search(text)
    if start:
        notice = text[:start.start()]  # the licensor's statement precedes the licence text it adopts
    else:
        m = _TEMPLATE.search(text)
        notice = text[:m.start()] if m else text  # a notice without the full terms (a file header)
    return base + ("-or-later" if _LATER.search(notice) else "-only")


_WS = r"\s+(?:(?:[*#;]+|//|--|!)\s+)*"  # whitespace, and comment leaders on wrapped lines


def _p(phrase: str) -> re.Pattern:
    """Phrase regex tolerant of line wrapping (any whitespace run between words)."""
    return re.compile(_WS.join(re.escape(w) for w in phrase.split()), re.I)


# (SPDX id, phrase) checked in order; each fixed phrase is specific to its licence text.
_PHRASES: tuple[tuple[str, re.Pattern], ...] = tuple((spdx, _p(ph)) for spdx, ph in (
    ("Artistic-2.0", "The Artistic License 2.0"),
    ("PHP-3.01", "The PHP License, version 3.01"),
    ("Python-2.0", "PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2"),
    ("OLDAP-2.8", "The OpenLDAP Public License Version 2.8"),
    ("libpng-2.0", "PNG Reference Library License version 2"),
    ("Libpng", "COPYRIGHT NOTICE, DISCLAIMER, and LICENSE: If you modify libpng"),
    ("IJG", "this software is based in part on the work of the Independent JPEG Group"),
    ("FTL", "The FreeType Project LICENSE"),
    ("X11", "X CONSORTIUM BE LIABLE FOR ANY CLAIM"),
    ("WTFPL", "DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE"),
    ("Unicode-DFS-2016", "UNICODE, INC. LICENSE AGREEMENT - DATA FILES AND SOFTWARE"),
    ("Unicode-3.0", "UNICODE LICENSE V3"),
    ("ICU", "ICU License - ICU 1.8.1 and later"),
    ("Sleepycat", "The Sleepycat License"),
    ("NCSA", "University of Illinois/NCSA Open Source License"),
    ("Vim", "VIM LICENSE"),
    ("OFL-1.1", "SIL OPEN FONT LICENSE Version 1.1"),
    ("MPL-1.1", "Mozilla Public License Version 1.1"),
    ("CDDL-1.0", "COMMON DEVELOPMENT AND DISTRIBUTION LICENSE (CDDL) Version 1.0"),
    ("EUPL-1.2", "European Union Public Licence v. 1.2"),
    ("EUPL-1.1", "European Union Public Licence V. 1.1"),
    ("EUPL-1.0", "European Union Public Licence V.1.0"),
    ("MPL-1.0", "MOZILLA PUBLIC LICENSE Version 1.0"),
    ("OFL-1.0", "SIL OPEN FONT LICENSE Version 1.0"),
    ("SSLeay", "This package is an SSL implementation written by Eric Young"),
    ("MirOS", "permission is granted to deal in this work without restriction"),
    ("BlueOak-1.0.0", "Blue Oak Model License Version 1.0.0"),
    ("Beerware", "\"THE BEER-WARE LICENSE\""),
    ("Ruby", "Ruby is copyrighted free software by Yukihiro Matsumoto"),
    ("HPND", "Permission to use, copy, modify, and distribute this software and its documentation for any "
             "purpose and without fee is hereby granted, provided that the above copyright notice appear in all "
             "copies and that both that copyright notice and this permission notice appear in supporting "
             "documentation"),
    ("NTP", "Permission to use, copy, modify, and distribute this software and its documentation for any "
            "purpose with or without fee is hereby granted, provided that the above copyright notice appears in "
            "all copies and that both the copyright notice and this permission notice appear in supporting "
            "documentation"),
    ("Zlib", "Permission is granted to anyone to use this software for any purpose, including commercial "
             "applications, and to alter it and redistribute it freely"),
    ("Apache-1.1", "The Apache Software License, Version 1.1"),
    ("MS-PL", "Microsoft Public License (Ms-PL)"),
    ("MS-RL", "Microsoft Reciprocal License (Ms-RL)"),
    ("CC-BY-4.0", "Creative Commons Attribution 4.0 International Public License"),
    ("CC-BY-SA-4.0", "Creative Commons Attribution-ShareAlike 4.0 International Public License"),
    ("ZPL-2.1", "Zope Public License (ZPL) Version 2.1"),
    ("W3C", "W3C SOFTWARE NOTICE AND LICENSE"),
    ("UPL-1.0", "The Universal Permissive License (UPL), Version 1.0"),
    ("AFL-3.0", "Academic Free License (\"AFL\") v. 3.0"),
    ("OSL-3.0", "Open Software License (\"OSL\") v. 3.0"),
    ("CPL-1.0", "Common Public License Version 1.0"),
    ("Info-ZIP", "of the Info-ZIP license"),
    ("bzip2-1.0.6", 'This program, "bzip2", the associated library "libbzip2"'),
    ("curl", "Permission to use, copy, modify, and distribute this software for any purpose with or without "
             "fee is hereby granted, provided that the above copyright notice and this permission notice "
             "appear in all copies"),
    ("PostgreSQL", "Permission to use, copy, modify, and distribute this software and its documentation for "
                   "any purpose, without fee, and without a written agreement is hereby granted"),
    ("MIT-0", "Permission is hereby granted, free of charge, to any person obtaining a copy of this software "
              "and associated documentation files (the \"Software\"), to deal in the Software without "
              "restriction, including without limitation the rights to use, copy, modify, merge, publish, "
              "distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the "
              "Software is furnished to do so. THE SOFTWARE IS PROVIDED"),
))
_GCC_EXC = _p("GCC RUNTIME LIBRARY EXCEPTION")
_CLASSPATH_EXC = _p("As a special exception, the copyright holders of this library give you permission to "
                    "link this library with independent modules")
_BSD4 = _p("All advertising materials mentioning features or use of this software must display")
_ISC = re.compile(_WS.join(map(re.escape, "Permission to use, copy, modify, and/or distribute this software for "
                                         "any purpose with or without fee is hereby granted".split()))
                  + r"(?P<tail>\s*[.,])?", re.I)


# SPDX identifiers written in a licence statement ("GPL-2.0+ OR Apache-2.0", "licensed under LGPL-2.1+")
_PROSE_ID = re.compile(r"(?<![\w.-])((?:A|L)?GPL-[123]\.[01](?:\+|-or-later|-only)?|Apache-[12]\.[01]|"
                       r"BSD-[234]-Clause|MPL-[12]\.[01]|EPL-[12]\.0)(?![\w.]|-(?!or-later|only))")
_PUBLIC_DOMAIN = re.compile(r"\b(?:is|are|been|placed|released|dedicated)\b(?:\s+\w+){0,3}?\s+(?:in|into|to)\s+the\s+"
                            r"public\s+domain\b"
                            r"|\bpublic\s+domain\s+software\b", re.I)


def _prose_id(tok: str) -> str:
    if tok.endswith("+"):
        return tok[:-1] + "-or-later"
    if "GPL-" in tok and not tok.endswith(("-only", "-or-later")):
        return tok + "-only"
    return tok


def _rules(text: str) -> list[str]:
    out: list[str] = []
    if re.search(r"GNU GENERAL PUBLIC LICENSE\s+Version 3", text, re.I):
        g = _gpl(text, "GPL", "3.0")
        out.append(f"{g} WITH GCC-exception-3.1" if _GCC_EXC.search(text) else g)
    if re.search(r"GNU GENERAL PUBLIC LICENSE\s+Version 2", text, re.I):
        g = _gpl(text, "GPL", "2.0")
        out.append(f"{g} WITH Classpath-exception-2.0" if _CLASSPATH_EXC.search(text) else g)
    if re.search(r"GNU GENERAL PUBLIC LICENSE\s+Version 1,", text, re.I):
        out.append(_gpl(text, "GPL", "1.0"))
    if re.search(r"GNU AFFERO GENERAL PUBLIC LICENSE\s+Version 3", text, re.I):  # not AGPL-3.0: deprecated
        out.append(_gpl(text, "AGPL", "3.0"))
    if re.search(r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 3", text, re.I):
        out.append(_gpl(text, "LGPL", "3.0"))
    if re.search(r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 2\.1", text, re.I):
        out.append(_gpl(text, "LGPL", "2.1"))
    if re.search(r"GNU LIBRARY GENERAL PUBLIC LICENSE\s+Version 2", text, re.I):
        out.append(_gpl(text, "LGPL", "2.0"))
    fdl = re.search(r"GNU Free Documentation License\s+Version (1\.[123])", text, re.I)
    if fdl:
        out.append(_gpl(text, "GFDL", fdl.group(1)))
    if re.search(r"Mulan\s+PSL\s+v2|Mulan Permissive Software License\s*[,\uFF0C]\s*Version 2", text, re.I):
        out.append("MulanPSL-2.0")
    phrased = [spdx for spdx, rx in _PHRASES if rx.search(text)]
    if not {"MIT-0", "X11"} & set(phrased) and _p("Permission is hereby granted, free of charge, to any person obtaining").search(text):
        out.append("MIT")
    if _BSD4.search(text):
        out.append("BSD-4-Clause")
    elif re.search(r"Neither the name of .{0,200}?may be used to endorse", text, re.I | re.S):
        out.append("BSD-3-Clause")
    elif re.search(r"Redistribution and use in source and binary forms", text, re.I):
        out.append("BSD-2-Clause")
    if re.search(r"Apache License,?\s+Version 2\.0", text, re.I):
        out.append("Apache-2.0")
    if re.search(r"Mozilla Public License,?\s+(?:v\.?\s*|Version )?2\.0", text, re.I):
        out.append("MPL-2.0")
    isc = _ISC.search(text)
    if isc:
        out.append("0BSD" if (isc.group("tail") or "").strip() == "." else "ISC")
    out.extend(phrased)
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
    for m in _PROSE_ID.finditer(_SPDX_TAG.sub(" ", text)):  # tags are read whole by detect_licenses
        out.append(_prose_id(m.group(1)))
    if _PUBLIC_DOMAIN.search(text) and not re.search(r"not (?:in|into) the public domain", text, re.I) \
            and not {"Unlicense", "CC0-1.0"} & set(out):
        out.append("LicenseRef-public-domain")
    lppl = re.search(r"LaTeX Project Public License\b.{0,60}?\b(1\.3c|1\.3a|1\.2|1\.1|1\.0)\b", text, re.I | re.S)
    if lppl:
        out.append("LPPL-" + lppl.group(1))
    cecill = re.search(r"CeCILL(-[BC])? FREE SOFTWARE LICENSE AGREEMENT\s+Version (\d\.\d)", text, re.I)
    if cecill:
        out.append("CECILL-" + (cecill.group(1)[1:] if cecill.group(1) else cecill.group(2)))
    return out


_TOKEN = re.compile(r"[A-Za-z0-9][\w.+-]*")
_OPERATORS = {"AND", "OR", "WITH"}

# Debian copyright files (DEP-5) name each licence in a "License:" field with the short names of the Debian
# licensing guidelines ("GPL-2+", "Expat", "BSD-3-clause"); the field's text is the declaration of the licence.
_DEP5_LICENCE = re.compile(r"(?m)^License:[ \t]*([^\r\n]+?)[ \t]*$")
_DEP5_SPLIT = re.compile(r"\s+(?:and/or|or|and)\s+|\s*[,|]\s*", re.IGNORECASE)
_DEP5_NAMES = {
    "Apache-2.0": "Apache-2.0", "Apache-1.1": "Apache-1.1", "Artistic": "Artistic-1.0",
    "Artistic-2.0": "Artistic-2.0", "BSD-2-clause": "BSD-2-Clause", "BSD-3-clause": "BSD-3-Clause",
    "BSD-4-clause": "BSD-4-Clause", "Expat": "MIT", "MIT": "MIT", "ISC": "ISC", "Zlib": "Zlib",
    "MPL-1.1": "MPL-1.1", "MPL-2.0": "MPL-2.0", "CC0-1.0": "CC0-1.0", "WTFPL": "WTFPL",
    "Python-2.0": "Python-2.0", "PSF-2": "PSF-2.0", "Boost-1.0": "BSL-1.0", "OpenSSL": "OpenSSL",
    "Vim": "Vim", "EPL-1.0": "EPL-1.0", "EPL-2.0": "EPL-2.0",
}
_DEP5_GPL = re.compile(r"(A|L)?GPL-(\d)(?:\.(\d))?(\+)?")


def _dep5_id(name: str) -> str | None:
    """SPDX id of one DEP-5 short licence name: "GPL-2+" is GPL-2.0-or-later, "GPL-2" is GPL-2.0-only."""
    m = _DEP5_GPL.fullmatch(name)
    if m:
        base = f"{m.group(1) or ''}GPL-{m.group(2)}.{m.group(3) or '0'}"
        return base + ("-or-later" if m.group(4) else "-only")
    return _DEP5_NAMES.get(name)


def _dep5_ids(value: str) -> list[str]:
    """SPDX ids of a DEP-5 License field value ("GPL-2+ or Artistic"); unknown names are left out."""
    out = []
    for part in _DEP5_SPLIT.split(value.strip().strip("()")):
        spdx = _dep5_id(part.strip())
        if spdx:
            out.append(spdx)
    return out


def _families(found: list[str]) -> set[str]:
    """Licence families named by the expressions in ``found`` ("GPL-2.0-or-later WITH x" and "GPL-2.0+" are
    both GPL-2.0; "MIT-0" is not MIT)."""
    out: set[str] = set()
    for expr in found:
        for tok in _TOKEN.findall(expr):
            if tok not in _OPERATORS:
                out.add(family(tok.rstrip("+")))
    return out


def detect_licenses(text: str) -> list[str]:
    """Return SPDX identifiers found in ``text``, deduplicated, in discovery order.

    Declarations come first (SPDX-License-Identifier tags, Debian "License:" fields). A licence family they name
    is not reported again. Then, if the text contains the full text of SPDX licences, those are the licences of
    the text, and the title and notice rules count only for their families (the rules keep deciding the GPL
    "-only" / "-or-later" choice). Without a full text, the rules are the evidence."""
    if not text:
        return []
    # Declarations: SPDX-License-Identifier tags and Debian copyright "License:" fields, which name the licence.
    found: list[str] = []
    for m in _SPDX_TAG.finditer(text):
        expr = " ".join(m.group(1).split()).rstrip(" /")[:120]
        if expr:
            found.append(expr)
    for m in _DEP5_LICENCE.finditer(text):
        found.extend(_dep5_ids(m.group(1)))
    named = _families(found)
    rules = [r for r in _rules(text) if not _families([r]) & named]
    full = match_licences(text)
    if full:
        # A whole licence text is in the file, and it names the licence. A phrase rule that fires on another
        # licence's text (a BSD clause, "public domain", a licence named in a CeCILL text) is not a licence of the
        # file, so the rules are only kept for the licence families the full texts name. A rule of such a
        # family chooses its "-only" / "-or-later" form.
        for spdx in full:
            fam = family(spdx)
            if fam in named:
                continue
            same = [r for r in rules if fam in _families([r])]
            found.extend(same or [spdx])
            named.add(fam)
    else:
        found.extend(rules)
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


_STATEMENT = re.compile(
    r"(?im)^[ \t#*/;\-]*(?P<s>(?:copyright\b|\(c\)\s*\d|©)[^\r\n]{3,300})$")
_STATEMENT_PLACEHOLDER = re.compile(
    r"(?i)copyright\s*(?:\(c\))?\s*(?:<?year>?|\[yyyy\]|yyyy|\{yyyy\}|\[year\])|"
    r"copyright\s+(?:notice|holders?|owners?|and\s+license|license|statement|file|laws?|\(c\)\s*$)|"
    r"copyright\s*:?\s*$|above copyright|this copyright|the copyright|copyright \(c\) <")
MAX_STATEMENTS = 20


def copyright_statements(text: str, limit: int = MAX_STATEMENTS) -> list[str]:
    """Copyright lines of a licence/notice text ("Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler"),
    whitespace-normalised, comment leaders stripped and templates ("Copyright [yyyy] [name of copyright
    owner]", "the above copyright notice") left out. Debian copyright files' "Copyright:" fields count."""
    out: list[str] = []
    seen: set[str] = set()
    for m in _STATEMENT.finditer(text):
        s = " ".join(m.group("s").split()).rstrip(" ,;")
        if s.lower().startswith("copyright:"):  # Debian machine-readable field
            s = s[10:].strip()
            if not s or s.lower() in ("none", "n/a"):
                continue
            if not re.match(r"(?i)copyright|\(c\)|©", s):
                s = "Copyright " + s
        if _STATEMENT_PLACEHOLDER.search(s) or not re.search(r"[A-Za-z]{2}", s[9:]):
            continue
        key = s.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(s)
        if len(out) >= limit:
            break
    return out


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
