"""License and copyright-holder extraction from text found in a blob.

``licence_findings`` works on one text (a file, or the joined strings of a blob) and returns each licence with the
basis it was concluded on: SPDX tags and Debian "License:" fields first, then the full texts of the SPDX License
List (``license_match``), then key phrases of common licenses where no full text is present. ``detect_licenses``
returns just the identifiers. ``copyright_holders`` works on extracted strings and returns the holder names of
copyright lines, used to name suppliers of proprietary binaries.

GNU licences: the "-only" / "-or-later" choice is the licensor's and the text alone does not state it. A bare
identifier ("GPL-2.0", "licensed under LGPL-2.1") is kept bare, with basis ``undetermined``, unless the text
decides (see ``_gpl``). ``GPL-2.0+`` and the Debian ``GPL-2+`` are explicit or-later statements; Debian ``GPL-2``
and distribution short names ("GPLv2") are version-2-only by their naming convention.
"""

from __future__ import annotations

import re
from typing import Iterable

from .license_match import family, match_licences

MAX_HOLDERS = 20
MAX_HOLDER_LEN = 100

_SPDX_TAG = re.compile(r"SPDX-License-Identifier:\s*([^\r\n*\"'<>]+)", re.IGNORECASE)
_LATER = re.compile(r"any later version|or later|or-later", re.IGNORECASE)

# Basis names recorded with each licence (see licence_findings).
B_TAG = "SPDX-License-Identifier tag"
B_DEP5 = "Debian copyright License field"
B_FULL = "full text of the SPDX licence"
B_PROSE = "licence named in text"
B_PHRASE = "key phrase of the licence text"
B_UNDET = "undetermined: no version choice stated"
B_DECL_BARE = "bare identifier as declared (no version choice stated)"
B_DIST = "distribution short name"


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
                          r"|(?<!\d)\d+\.\s+Revised\s+Versions\s+of\s+this\s+License", re.I)


def _gpl(text: str, family: str, version: str, title: bool = False) -> tuple[str, str]:
    """(SPDX id, basis) of a GNU licence named in ``text``.

    The licensor's notice decides the choice: "or (at your option) any later version" makes it -or-later; a notice
    that names the version and says nothing later ("version 2 of the License only") makes it -only. A licence as
    published (its full terms, or its title heading with no notice at all) carries no later-version notice, and
    SPDX gives that text as -only (the GPL-2.0-only and -or-later texts are identical, so the text cannot tell
    them apart; the basis says which evidence it was). Otherwise the bare identifier is returned: the choice is
    not stated, and nothing is guessed. ``title`` is set when the licence's own title names it (not a notice)."""
    base = f"{family}-{version}"
    start = _TERMS_START.search(text)
    if start:
        notice = text[:start.start()]  # the licensor's statement precedes the licence text it adopts
        terms = True
    else:
        m = _TEMPLATE.search(text)
        notice = text[:m.start()] if m else text  # a notice without the full terms (a file header)
        terms = m is not None
    if _LATER.search(notice):
        return base + "-or-later", "licensor's notice: or any later version"
    if terms:
        return base + "-only", "full licence text with no later-version notice"
    if title:
        return base + "-only", "licence title with no later-version notice"
    key = version[:-2] if version.endswith(".0") else version
    if re.search(rf"version\s+{re.escape(key)}(?:\.0)?\s+of\s+the\s+licen[cs]e", notice, re.I):
        return base + "-only", f"notice names version {key} of the licence and no later version"
    return base, B_UNDET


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
_CLASSPATH_EXC = _p("As a special exception, the copyright holders of this library give you permission to "
                    "link this library with independent modules")
_BSD4 = _p("All advertising materials mentioning features or use of this software must display")
_ISC = re.compile(_WS.join(map(re.escape, "Permission to use, copy, modify, and/or distribute this software for "
                                         "any purpose with or without fee is hereby granted".split()))
                  + r"(?P<tail>\s*[.,])?", re.I)

# Exceptions a GNU licence text names, as SPDX "WITH" expressions: (exception id, phrase that names it, the
# licence versions it is written for). The exception changes what the component's users may do with the code
# it is combined with, so the expression must carry it ("GPL-2.0-only WITH Classpath-exception-2.0").
_EXCEPTIONS: tuple[tuple[str, re.Pattern, frozenset[str]], ...] = (
    ("GCC-exception-3.1", _p("GCC RUNTIME LIBRARY EXCEPTION"), frozenset({"GPL-3.0"})),
    ("GCC-exception-2.0", re.compile(r"GCC\s+RUNTIME\s+LIBRARY\s+EXCEPTION,?\s+version\s+2\.0", re.I),
     frozenset({"GPL-2.0"})),
    ("Classpath-exception-2.0", _CLASSPATH_EXC, frozenset({"GPL-2.0"})),
    ("Linux-syscall-note", re.compile(r"NOTE!\s+This\s+copyright\s+does\s+\*?not\*?\s+cover\s+user\s+programs\s+"
                                      r"that\s+use\s+kernel\s+services", re.I), frozenset({"GPL-2.0"})),
    ("Bison-exception-2.2", _p("you may create a larger work that contains part or all of the Bison parser skeleton"),
     frozenset({"GPL-2.0", "GPL-3.0"})),
    ("Autoconf-exception-2.0", _p("gives unlimited permission to copy, distribute and modify the configure scripts"),
     frozenset({"GPL-2.0"})),
    ("Autoconf-exception-3.0", _p("gives unlimited permission to copy, distribute and modify the configure scripts"),
     frozenset({"GPL-3.0"})),
    ("Libtool-exception", _p("if you distribute this file as part of a program or library that is built using GNU "
                             "Libtool"), frozenset({"GPL-2.0", "GPL-3.0"})),
    ("Font-exception-2.0", _p("if you create a document which uses this font"), frozenset({"GPL-2.0"})),
    ("openvpn-openssl-exception", _p("link the code of portions of this program with the OpenSSL library"),
     frozenset({"GPL-2.0"})),
)
_LLVM_EXC = _p("LLVM Exceptions to the Apache 2.0 License")


# SPDX identifiers written in a licence statement ("GPL-2.0+ OR Apache-2.0", "licensed under LGPL-2.1+")
_PROSE_ID = re.compile(r"(?<![\w.-])((?:A|L)?GPL-[123]\.[01](?:\+|-or-later|-only)?|Apache-[12]\.[01]|"
                       r"BSD-[234]-Clause|MPL-[12]\.[01]|EPL-[12]\.0)(?![\w.]|-(?!or-later|only))")
_PUBLIC_DOMAIN = re.compile(r"\b(?:is|are|been|placed|released|dedicated)\b(?:\s+\w+){0,3}?\s+(?:in|into|to)\s+the\s+"
                            r"public\s+domain\b"
                            r"|\bpublic\s+domain\s+software\b", re.I)


def _prose_id(tok: str) -> str:
    """A GNU id named in prose: "+" is an explicit or-later; a bare "GPL-2.0" keeps no version choice."""
    if tok.endswith("+"):
        return tok[:-1] + "-or-later"
    return tok


def _exception_for(text: str, spdx: str) -> str | None:
    """The exception the text names for the GNU licence ``spdx`` (a -only / -or-later id), or None."""
    fam = family(spdx)
    for exc, rx, versions in _EXCEPTIONS:
        if fam in versions and rx.search(text):
            return exc
    return None


_GNU_VERSIONS = frozenset({"GPL-1.0", "GPL-2.0", "GPL-3.0", "LGPL-2.0", "LGPL-2.1", "LGPL-3.0"})
_GNU_NOTICE = re.compile(r"GNU\s+(General|Lesser)\s+Public\s+License.{0,300}?\bversion\s+(\d(?:\.\d)?)\s+of\s+the\s+"
                         r"(?:License|Licence)\b", re.I | re.S)


def _rules(text: str) -> list[tuple[str, str]]:
    """(SPDX expression, basis) for each licence the key phrases of ``text`` name."""
    out: list[tuple[str, str]] = []

    def gnu(fam: str, version: str, title: bool = True) -> None:
        spdx, basis = _gpl(text, fam, version, title)
        exc = _exception_for(text, spdx)
        if exc:
            out.append((f"{spdx} WITH {exc}", basis + "; the text names the exception"))
        else:
            out.append((spdx, basis))

    if re.search(r"GNU GENERAL PUBLIC LICENSE\s+Version 3", text, re.I):
        gnu("GPL", "3.0")
    if re.search(r"GNU GENERAL PUBLIC LICENSE\s+Version 2", text, re.I):
        gnu("GPL", "2.0")
    if re.search(r"GNU GENERAL PUBLIC LICENSE\s+Version 1,", text, re.I):
        gnu("GPL", "1.0")
    if re.search(r"GNU AFFERO GENERAL PUBLIC LICENSE\s+Version 3", text, re.I):  # not AGPL-3.0: deprecated
        gnu("AGPL", "3.0")
    if re.search(r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 3", text, re.I):
        gnu("LGPL", "3.0")
    if re.search(r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 2\.1", text, re.I):
        gnu("LGPL", "2.1")
    if re.search(r"GNU LIBRARY GENERAL PUBLIC LICENSE\s+Version 2", text, re.I):
        gnu("LGPL", "2.0")
    # a notice without the licence's title ("...under the terms of the GNU General Public License as published by the
    # Free Software Foundation; either version 2 of the License, or (at your option) any later version.")
    for m in _GNU_NOTICE.finditer(text):
        fam = "GPL" if m.group(1).lower() == "general" else "LGPL"
        ver = m.group(2) if "." in m.group(2) else m.group(2) + ".0"
        if f"{fam}-{ver}" not in _GNU_VERSIONS:  # "General ... version 2.1" is no GPL version
            continue
        if f"{fam}-{ver}" not in {family(s.split(" WITH ")[0]) for s, _ in out}:
            gnu(fam, ver, title=False)
    fdl =re.search(r"GNU Free Documentation License\s+Version (1\.[123])", text, re.I)
    if fdl:
        spdx, basis = _gpl(text, "GFDL", fdl.group(1), title=True)
        out.append((spdx, basis))
    if re.search(r"Mulan\s+PSL\s+v2|Mulan Permissive Software License\s*[,，]\s*Version 2", text, re.I):
        out.append(("MulanPSL-2.0", B_PHRASE))
    phrased = [spdx for spdx, rx in _PHRASES if rx.search(text)]
    if not {"MIT-0", "X11"} & set(phrased) and _p("Permission is hereby granted, free of charge, to any person obtaining").search(text):
        out.append(("MIT", B_PHRASE))
    if _BSD4.search(text):
        out.append(("BSD-4-Clause", B_PHRASE))
    elif re.search(r"Neither the name of .{0,200}?may be used to endorse", text, re.I | re.S):
        out.append(("BSD-3-Clause", B_PHRASE))
    elif re.search(r"Redistribution and use in source and binary forms", text, re.I):
        out.append(("BSD-2-Clause", B_PHRASE))
    if re.search(r"Apache License,?\s+Version 2\.0", text, re.I):
        out.append(("Apache-2.0 WITH LLVM-exception" if _LLVM_EXC.search(text) else "Apache-2.0", B_PHRASE))
    if re.search(r"Mozilla Public License,?\s+(?:v\.?\s*|Version )?2\.0", text, re.I):
        out.append(("MPL-2.0", B_PHRASE))
    isc = _ISC.search(text)
    if isc:
        out.append(("0BSD" if (isc.group("tail") or "").strip() == "." else "ISC", B_PHRASE))
    out.extend((spdx, B_PHRASE) for spdx in phrased)
    if re.search(r"zlib License|Altered source versions must be plainly marked", text, re.I):
        out.append(("Zlib", B_PHRASE))
    if re.search(r"This product includes software developed by the OpenSSL Project|OpenSSL License", text, re.I):
        out.append(("OpenSSL", B_PHRASE))
    epl = re.search(r"Eclipse Public License\s*-?\s*v?\s*(2\.0|1\.0)", text, re.I)
    if epl:
        out.append(("EPL-2.0" if epl.group(1) == "2.0" else "EPL-1.0", B_PHRASE))
    if re.search(r"Boost Software License", text, re.I):
        out.append(("BSL-1.0", B_PHRASE))
    if re.search(r"This is free and unencumbered software released into the public domain", text, re.I):
        out.append(("Unlicense", B_PHRASE))
    if re.search(r"CC0 1\.0 Universal|Creative Commons Legal Code\s+CC0", text, re.I):
        out.append(("CC0-1.0", B_PHRASE))
    for m in _PROSE_ID.finditer(_SPDX_TAG.sub(" ", text)):  # tags are read whole by licence_findings
        out.append((_prose_id(m.group(1)), B_PROSE))
    if _PUBLIC_DOMAIN.search(text) and not re.search(r"not (?:in|into) the public domain", text, re.I) \
            and not {"Unlicense", "CC0-1.0"} & {s for s, _ in out}:
        out.append(("LicenseRef-public-domain", B_PHRASE))
    lppl = re.search(r"LaTeX Project Public License\b.{0,60}?\b(1\.3c|1\.3a|1\.2|1\.1|1\.0)\b", text, re.I | re.S)
    if lppl:
        out.append(("LPPL-" + lppl.group(1), B_PHRASE))
    cecill = re.search(r"CeCILL(-[BC])? FREE SOFTWARE LICENSE AGREEMENT\s+Version (\d\.\d)", text, re.I)
    if cecill:
        out.append(("CECILL-" + (cecill.group(1)[1:] if cecill.group(1) else cecill.group(2)), B_PHRASE))
    return out


_TOKEN = re.compile(r"[A-Za-z0-9][\w.+-]*")
_OPERATORS = {"AND", "OR", "WITH"}

# Debian copyright files (DEP-5) name each licence in a "License:" field with the short names of the Debian
# licensing guidelines ("GPL-2+", "Expat", "BSD-3-clause"); the field's text is the declaration of the licence.
_DEP5_LICENCE = re.compile(r"(?m)^License:[ \t]*([^\r\n]+)")  # the readers strip the value
# (the look-behind: a run of blanks is tried once, not from each of its characters; the parts are stripped)
_DEP5_SPLIT = re.compile(r"(?<!\s)\s+(?:and/or|or|and)\s+|[,|]", re.IGNORECASE)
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
    """SPDX id of one DEP-5 short licence name: "GPL-2+" is GPL-2.0-or-later, "GPL-2" is GPL-2.0-only (the Debian
    licensing guidelines' convention for the short names)."""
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


def _families(found: Iterable[str]) -> set[str]:
    """Licence families named by the expressions in ``found`` ("GPL-2.0-or-later WITH x", "GPL-2.0+" and a bare
    "GPL-2.0" are all GPL-2.0; "MIT-0" is not MIT)."""
    out: set[str] = set()
    for expr in found:
        for tok in _TOKEN.findall(expr):
            if tok not in _OPERATORS:
                out.add(family(tok.rstrip("+")))
    return out


def _bare_gnu(spdx: str) -> bool:
    """A GNU id that states no version choice ("GPL-2.0", "LGPL-2.1"), in the form the SPDX text forms it."""
    return bool(re.fullmatch(r"(?:A|L)?GPL-\d\.\d", spdx))


def licence_findings(text: str) -> list[tuple[str, str]]:
    """(SPDX expression, basis) for each licence of ``text``, deduplicated, in discovery order.

    Declarations come first (SPDX-License-Identifier tags, Debian "License:" fields). A licence family they name
    is not reported again, except a bare GNU id, whose -only / -or-later choice the text's notice decides. Then, if
    the text contains the full text of SPDX licences, those are the licences of the text, and the title and notice
    rules count only for their families (the rules keep deciding the GPL choice). Without a full text, the rules
    are the evidence. ``basis`` says which evidence the licence rests on."""
    if not text:
        return []
    found: list[tuple[str, str]] = []
    for m in _SPDX_TAG.finditer(text):
        expr = " ".join(m.group(1).split()).rstrip(" /")[:120]
        if expr:
            found.append((expr, B_TAG))
    for m in _DEP5_LICENCE.finditer(text):
        found.extend((spdx, B_DEP5) for spdx in _dep5_ids(m.group(1)))
    # a bare GNU id is refined by the text's notice; any other declaration names its family for good
    named = _families(e for e, _ in found if not _bare_gnu(e))
    bare = [e for e, _ in found if _bare_gnu(e)]
    rules = [(e, b) for e, b in _rules(text) if not _families([e]) & named]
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
            same = [(e, b) for e, b in rules if fam in _families([e])]
            if same:
                found.extend(same)
            else:
                found.append((spdx, B_FULL))
            named.add(fam)
    else:
        found.extend(rules)
    # a bare GNU declaration stays only where no rule or full text settled its family
    settled = _families(e for e, _ in found)
    for e in bare:
        if family(e) not in settled:
            found.append((e, B_DECL_BARE))
            settled.add(family(e))
    seen: set[str] = set()
    out: list[tuple[str, str]] = []
    for lic, basis in found:
        if _bare_gnu(lic) and family(lic) in _families(x for x, _ in found if x != lic):
            continue  # the same family has a settled version: the bare id is not a second licence
        if lic not in seen:
            seen.add(lic)
            out.append((lic, basis))
    return out


def detect_licenses(text: str) -> list[str]:
    """SPDX expressions found in ``text``, deduplicated, in discovery order (see ``licence_findings``)."""
    return [lic for lic, _ in licence_findings(text)]


_COPYRIGHT = re.compile(
    r"(?:\bcopyright\b|\(c\)|©)\s*(?:\(c\)\s*)?(?:\d{4}(?:\s*[-,]\s*\d{4})*\s*)?(?:by\s+)?"
    r"(?P<holder>[^\r\n]+)",
    re.IGNORECASE,
)
# "." ends the holder, except after an initial ("P.J. Plauger") or a company suffix ("Foo Inc. and ...")
_CUT = re.compile(r"(?i)all rights reserved|\s*<|\s*\(|;|(?<!\b[A-Z])(?<!\bInc)(?<!\bLtd)(?<!\bCo)(?<!\bCorp)\.\s|"
                  r"(?<!\bInc)(?<!\bLtd)(?<!\bCo)(?<!\bCorp)\.$|,?\s+e-?mail|\s+https?://|\s*\$|\s*\||\s*\[")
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


def _clean_holder(raw: str, keep_dot: bool = False) -> str | None:
    """A holder name from the text after "Copyright ...". ``keep_dot`` keeps the period of a company suffix
    ("Free Software Foundation, Inc."), for statements; supplier names drop it."""
    raw = " ".join(raw[:4096].split())  # (_CUT's "\s*<" is quadratic on a long run of blanks)
    holder = _CUT.split(raw, maxsplit=1)[0]
    dotted = bool(re.search(r"(?i)\b(?:inc|ltd|co|corp)\.$", holder.rstrip()))
    holder = " ".join(w for w in holder.split() if "@" not in w)  # an address is not part of the name
    holder = holder.strip(" \t.,:;-\"'©")
    if keep_dot and dotted:
        holder += "."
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
    r"(?i)copyright\s*(?:\(c\)\s*)?(?:<?year>?|\[yyyy\]|yyyy|\{yyyy\}|\[year\])|"
    r"copyright\s+(?:notice|holders?|owners?|and\s+license|license|statement|file|laws?|\(c\)\s*$)|"
    r"copyright\s*:?\s*$|above copyright|this copyright|the copyright|copyright \(c\) <")
MAX_STATEMENTS = 20
# A copyright notice inside a binary's strings: "deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly". The notice is
# whatever follows the word; the holder is cut by _clean_holder.
_BIN_STATEMENT = re.compile(r"(?i)(?:\bcopyright\b|\(c\))\s*(?:\(c\)\s*)?(?P<years>(?:\d{4}(?:\s*[-,]\s*\d{4})*))"
                            r"\s*(?:by\s+)?(?P<holder>[A-Z][^\x00-\x1f]{1,200})")
_YEAR = re.compile(r"\b(\d{4})\b")


def copyright_statements(text: str, limit: int = MAX_STATEMENTS) -> list[str]:
    """Copyright lines of a licence/notice text ("Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler"),
    whitespace-normalised, comment leaders stripped and templates ("Copyright [yyyy] [name of copyright
    owner]", "the above copyright notice") left out. Debian copyright files' "Copyright:" fields count."""
    out: list[str] = []
    seen: set[str] = set()

    def add(s: str) -> bool:
        if _STATEMENT_PLACEHOLDER.search(s) or not re.search(r"[A-Za-z]{2}", s[9:]):
            return True
        key = s.lower()
        if key not in seen:
            seen.add(key)
            out.append(s)
        return len(out) < limit

    for m in _STATEMENT.finditer(text):
        s = " ".join(m.group("s").split()).rstrip(" ,;")
        if s.lower().startswith("copyright:"):  # Debian machine-readable field
            s = s[10:].strip()
            if not s or s.lower() in ("none", "n/a"):
                continue
            if not re.match(r"(?i)copyright|\(c\)|©", s):
                s = "Copyright " + s
        if not add(s):
            return out
    # a DEP-5 "Copyright:" field continues over indented lines, one statement each (" 2003 Foo Developers")
    for m in _DEP5_COPYRIGHT_FIELD.finditer(text):
        for part in [m.group(1), *m.group(2).splitlines()]:
            part = " ".join(part.split())
            if not part or part == "." or part.lower() in ("none", "n/a"):
                continue
            if not re.match(r"(?i)copyright|\(c\)|©", part):
                part = "Copyright " + part
            if not add(part):
                return out
    return out


# the first line of a Debian "Copyright:" field and its indented continuation lines
_DEP5_COPYRIGHT_FIELD = re.compile(r"(?m)^Copyright:[ \t]*([^\r\n]*)((?:\r?\n[ \t]+[^\r\n]*)*)")


def _year_range(years: list[int]) -> str:
    lo, hi = min(years), max(years)
    return str(lo) if lo == hi else f"{lo}-{hi}"


def normalise_statement(s: str) -> tuple[str, str, tuple[int, ...]] | None:
    """(holder, year range or "", years) of one copyright statement: "Copyright (C) 1995-2024, 2001 Jean-loup
    Gailly." -> ("Jean-loup Gailly", "1995-2024", (1995, 2024, 2001)). None when no holder is named."""
    body = " ".join(s.split()).replace("Â©", "©")  # a UTF-8 "©" read as Latin-1 in some notices
    body = re.sub(r"(?i)^\s*(?:copyright\b|\(c\)|©)\s*(?:\(c\)\s*)?", "", body)
    body = re.sub(r"(?i)^\s*(?:copyright\b|\(c\)|©)\s*", "", body)  # "Copyright © 2000" and "(c) ©" forms
    years = tuple(int(y) for y in _YEAR.findall(body))
    # one or more year groups ("1999-2009 1999-2001,2007-2009 Name": some notices repeat the range)
    body = re.sub(r"(?i)^(?:\d{4}(?:\s*[-,]\s*\d{4})*[\s,]*)+", "", body)
    body = re.sub(r"(?i)^by\s+", "", body)
    holder = _clean_holder(body, keep_dot=True)
    if holder is None or holder.lower().rstrip(".") in ("pd", "public domain"):
        return None
    return holder, _year_range(list(years)) if years else "", years


def merge_statements(statements: Iterable[str], limit: int = MAX_STATEMENTS) -> list[str]:
    """Copyright statements of one component, normalised: one line per holder ("Copyright 1995-2024 Jean-loup
    Gailly"), holders merged across their statements with the union of years, in first-seen order. Statements
    with no holder (templates, years alone) are dropped."""
    order: list[str] = []
    rec: dict[str, tuple[str, set[int]]] = {}
    for s in statements:
        n = normalise_statement(s)
        if n is None:
            continue
        holder, _, years = n
        key = holder.lower().rstrip(".")  # "Acme Ltd" and "Acme Ltd." are one holder
        if key not in rec:
            rec[key] = (holder, set())
            order.append(key)
        rec[key][1].update(years)
    out = []
    for key in order[:limit]:
        holder, years = rec[key]
        yrs = _year_range(sorted(years)) if years else ""
        out.append(("Copyright (c) " + (yrs + " " if yrs else "") + holder).strip())
    return out


def binary_copyright_statements(strings: Iterable[object], limit: int = MAX_STATEMENTS) -> list[str]:
    """Copyright notices in a binary's strings (a banner inside a string: "deflate 1.2.13 Copyright 1995-2022
    Jean-loup Gailly"), each returned as "Copyright <years> <holder>". Template and placeholder notices are
    dropped; order is the order of the strings."""
    out: list[str] = []
    for item in strings:
        text = item[1] if isinstance(item, tuple) and len(item) == 2 else item
        if not isinstance(text, str) or "copyright" not in (low := text.lower()) and "(c)" not in low:
            continue
        for m in _BIN_STATEMENT.finditer(text):
            s = "Copyright (c) " + m.group("years") + " " + m.group("holder")
            if _STATEMENT_PLACEHOLDER.search(s):
                continue
            n = normalise_statement(s)
            if n is None:
                continue
            out.append(s)
            if len(out) >= limit * 4:
                return merge_statements(out, limit)
    return merge_statements(out, limit)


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
