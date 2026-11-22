"""Licence strings -> SPDX license expressions for the SBOM writers.

Detectors report what a package declares: SPDX ids ("GPL-2.0-only"), expressions ("MIT OR Apache-2.0"),
LicenseRefs, or free text ("Apache 2.0", "Proprietary"). Writers need valid SPDX expressions: known ids and
exceptions, ``LicenseRef-`` references, operators and parentheses. Free text that names exactly one licence is
mapped to its id; any other text becomes ``LicenseRef-<text>`` and is declared with its original wording.
"""

from __future__ import annotations

import re

SPDX_IDS = frozenset("""
0BSD AAL AFL-1.1 AFL-1.2 AFL-2.0 AFL-2.1 AFL-3.0 AGPL-1.0-only AGPL-1.0-or-later AGPL-3.0-only AGPL-3.0-or-later
AMDPLPA AML AMPAS ANTLR-PD APAFML APL-1.0 APSL-1.0 APSL-1.1 APSL-1.2 APSL-2.0 Apache-1.0 Apache-1.1 Apache-2.0
Artistic-1.0 Artistic-1.0-Perl Artistic-1.0-cl8 Artistic-2.0 BSD-1-Clause BSD-2-Clause BSD-2-Clause-Patent
BSD-2-Clause-Views BSD-3-Clause BSD-3-Clause-Attribution BSD-3-Clause-Clear BSD-3-Clause-LBNL
BSD-3-Clause-No-Nuclear-License BSD-3-Clause-Open-MPI BSD-4-Clause BSD-4-Clause-UC BSD-Protection BSD-Source-Code
BSL-1.0 BUSL-1.1 Beerware BlueOak-1.0.0 CAL-1.0 CATOSL-1.1 CC-BY-1.0 CC-BY-2.0 CC-BY-2.5 CC-BY-3.0 CC-BY-4.0
CC-BY-NC-4.0 CC-BY-NC-ND-4.0 CC-BY-NC-SA-4.0 CC-BY-ND-4.0 CC-BY-SA-2.0 CC-BY-SA-3.0 CC-BY-SA-4.0 CC-PDDC CC0-1.0
CDDL-1.0 CDDL-1.1 CDLA-Permissive-1.0 CDLA-Permissive-2.0 CDLA-Sharing-1.0 CECILL-2.0 CECILL-2.1 CECILL-B CECILL-C
CNRI-Python CPAL-1.0 CPL-1.0 CUA-OPL-1.0 ClArtistic ECL-1.0 ECL-2.0 EFL-1.0 EFL-2.0 EPL-1.0 EPL-2.0 EUDatagrid
EUPL-1.0 EUPL-1.1 EUPL-1.2 Entessa FSFAP FSFUL FSFULLR FTL Fair Frameworx-1.0 GFDL-1.1-only GFDL-1.1-or-later
GFDL-1.2-only GFDL-1.2-or-later GFDL-1.3-only GFDL-1.3-or-later GPL-1.0-only GPL-1.0-or-later GPL-2.0-only
GPL-2.0-or-later GPL-3.0-only GPL-3.0-or-later HPND HPND-sell-variant ICU IJG IPA IPL-1.0 ISC ImageMagick Info-ZIP
Intel JSON JasPer-2.0 LGPL-2.0-only LGPL-2.0-or-later LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0-only
LGPL-3.0-or-later LGPLLR LPL-1.0 LPL-1.02 LPPL-1.3c LiLiQ-P-1.1 LiLiQ-R-1.1 LiLiQ-Rplus-1.1 Libpng MIT MIT-0 MIT-CMU
MIT-Modern-Variant MIT-advertising MIT-enna MIT-feh MITNFA MPL-1.0 MPL-1.1 MPL-2.0 MPL-2.0-no-copyleft-exception
MS-PL MS-RL MirOS Motosoto MulanPSL-1.0 MulanPSL-2.0 Multics NASA-1.3 NCSA NGPL NLOD-1.0 NPL-1.0 NPL-1.1 NPOSL-3.0
NTP Naumen Nokia OCLC-2.0 ODbL-1.0 OFL-1.0 OFL-1.1 OGTSL OLDAP-2.8 OPL-1.0 OSET-PL-2.1 OSL-1.0 OSL-2.0 OSL-2.1
OSL-3.0 OpenSSL PDDL-1.0 PHP-3.0 PHP-3.01 PSF-2.0 PostgreSQL Python-2.0 Python-2.0.1 QPL-1.0 RPL-1.1 RPL-1.5
RPSL-1.0 RSCPL Ruby SGI-B-2.0 SISSL SMLNJ SPL-1.0 SSPL-1.0 Sleepycat Spencer-86 Spencer-94 Spencer-99 TCL TCP-wrappers
UCL-1.0 UPL-1.0 Unicode-3.0 Unicode-DFS-2015 Unicode-DFS-2016 Unicode-TOU Unlicense VSL-1.0 Vim W3C W3C-19980720
W3C-20150513 WTFPL X11 XFree86-1.1 Xnet YPL-1.1 ZPL-2.0 ZPL-2.1 Zed Zend-2.0 Zlib blessing bzip2-1.0.6 curl
libpng-2.0 libtiff zlib-acknowledgement GPL-2.0 GPL-2.0+ GPL-3.0 GPL-3.0+ LGPL-2.0 LGPL-2.0+ LGPL-2.1 LGPL-2.1+
LGPL-3.0 LGPL-3.0+ GPL-1.0 GPL-1.0+ AGPL-3.0 eCos-2.0 wxWindows StandardML-NJ BSD-2-Clause-FreeBSD
BSD-2-Clause-NetBSD
""".split())

EXCEPTIONS = frozenset("""
389-exception Autoconf-exception-2.0 Autoconf-exception-3.0 Bison-exception-2.2 Bootloader-exception
Classpath-exception-2.0 DigiRule-FOSS-exception FLTK-exception Font-exception-2.0 GCC-exception-2.0
GCC-exception-3.1 LLVM-exception LZMA-exception Libtool-exception Linux-syscall-note Nokia-Qt-exception-1.1
OCaml-LGPL-linking-exception OpenJDK-assembly-exception-1.0 Qt-GPL-exception-1.0 Qt-LGPL-exception-1.1
Qwt-exception-1.0 Swift-exception Universal-FOSS-exception-1.0 WxWindows-exception-3.1 eCos-exception-2.0
freertos-exception-2.0 gnu-javamail-exception i2p-gpl-java-exception openvpn-openssl-exception u-boot-exception-2.0
""".split())

# free text that names exactly one licence
ALIASES = {
    "apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "apache2": "Apache-2.0", "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0", "apache license version 2.0": "Apache-2.0", "asl 2.0": "Apache-2.0",
    "apache software license 2.0": "Apache-2.0", "mit license": "MIT", "the mit license": "MIT", "expat": "MIT",
    "mit/expat": "MIT", "isc license": "ISC", "zlib license": "Zlib", "zlib/libpng": "Zlib", "boost": "BSL-1.0",
    "boost software license 1.0": "BSL-1.0", "mpl 2.0": "MPL-2.0", "mozilla public license 2.0": "MPL-2.0",
    "public domain": "LicenseRef-public-domain", "proprietary": "LicenseRef-proprietary", "bsd-3": "BSD-3-Clause",
    "3-clause bsd": "BSD-3-Clause", "new bsd": "BSD-3-Clause", "bsd 3-clause": "BSD-3-Clause",
    "bsd-2": "BSD-2-Clause", "2-clause bsd": "BSD-2-Clause", "simplified bsd": "BSD-2-Clause",
    "bsd 2-clause": "BSD-2-Clause", "psf": "PSF-2.0", "python software foundation license": "PSF-2.0",
    "unlicense": "Unlicense", "cc0": "CC0-1.0", "wtfpl": "WTFPL", "openssl": "OpenSSL",
    "lgplv2.1+": "LGPL-2.1-or-later", "lgpl-2.1+": "LGPL-2.1-or-later", "gplv2+": "GPL-2.0-or-later",
    "gpl-2.0+": "GPL-2.0-or-later", "gplv3+": "GPL-3.0-or-later", "gpl-3.0+": "GPL-3.0-or-later",
    "lgplv3+": "LGPL-3.0-or-later", "lgpl-3.0+": "LGPL-3.0-or-later",
}
# deprecated SPDX ids and their current equivalents (SPDX license list)
DEPRECATED = {
    "GPL-1.0": "GPL-1.0-only", "GPL-1.0+": "GPL-1.0-or-later", "GPL-2.0": "GPL-2.0-only",
    "GPL-2.0+": "GPL-2.0-or-later", "GPL-3.0": "GPL-3.0-only", "GPL-3.0+": "GPL-3.0-or-later",
    "LGPL-2.0": "LGPL-2.0-only", "LGPL-2.0+": "LGPL-2.0-or-later", "LGPL-2.1": "LGPL-2.1-only",
    "LGPL-2.1+": "LGPL-2.1-or-later", "LGPL-3.0": "LGPL-3.0-only", "LGPL-3.0+": "LGPL-3.0-or-later",
    "AGPL-3.0": "AGPL-3.0-only", "eCos-2.0": "GPL-2.0-or-later WITH eCos-exception-2.0",
    "wxWindows": "GPL-2.0-or-later WITH WxWindows-exception-3.1", "StandardML-NJ": "SMLNJ",
    "BSD-2-Clause-FreeBSD": "BSD-2-Clause", "BSD-2-Clause-NetBSD": "BSD-2-Clause",
}
_REF = re.compile(r"^LicenseRef-[A-Za-z0-9.-]+$")
_TOKEN = re.compile(r"\(|\)|[^\s()]+")


def is_expression(text: str) -> bool:
    """Valid SPDX license expression (known ids/exceptions, LicenseRefs, AND/OR/WITH, balanced parentheses)."""
    toks = _TOKEN.findall(text)
    if not toks:
        return False
    depth = 0
    want_operand = True
    after_with = False
    for t in toks:
        if t == "(":
            if not want_operand:
                return False
            depth += 1
        elif t == ")":
            depth -= 1
            if depth < 0 or want_operand:
                return False
        elif t in ("AND", "OR"):
            if want_operand:
                return False
            want_operand = True
        elif t == "WITH":
            if want_operand:
                return False
            want_operand, after_with = True, True
        else:
            if not want_operand:
                return False
            if after_with:
                if t not in EXCEPTIONS:
                    return False
                after_with = False
            elif t not in SPDX_IDS and not _REF.match(t):
                return False
            want_operand = False
    return depth == 0 and not want_operand


def _deprecated(tok: str) -> str:
    new = DEPRECATED.get(tok, tok)
    return f"({new})" if " " in new else new


def ref_for(text: str) -> str:
    """Deterministic LicenseRef for free text."""
    s = re.sub(r"[^A-Za-z0-9.]+", "-", text.strip()).strip("-.")[:60] or "unknown"
    return "LicenseRef-" + s


def normalize(text: str) -> tuple[str, str | None]:
    """(expression, free text or None): an SPDX expression for one declared licence string; the second item
    is the original text when it had to become a LicenseRef (so a writer can declare it)."""
    t = " ".join(text.split())
    if not t:
        return "", None
    if is_expression(t):
        if any(tok in DEPRECATED for tok in _TOKEN.findall(t)):
            t = " ".join(_deprecated(tok) for tok in _TOKEN.findall(t)).replace("( ", "(").replace(" )", ")")
        return t, None
    al = ALIASES.get(t.lower().rstrip("."))
    if al:
        return al, (t if al.startswith("LicenseRef-") else None)
    if t.startswith("LicenseRef-"):
        ref = ref_for(t[len("LicenseRef-"):])
        return ref, None if ref == t else t
    return ref_for(t), t


def combine(lics: list[str]) -> tuple[str, dict[str, str]]:
    """One SPDX expression for all declared licences (AND), and {LicenseRef: original text} to declare."""
    parts: list[str] = []
    refs: dict[str, str] = {}
    for lic in lics:
        expr, text = normalize(lic)
        if not expr:
            continue
        if text is not None:
            refs.setdefault(expr, text)
        if expr not in parts:
            parts.append(expr)
    if not parts:
        return "", refs
    if len(parts) == 1:
        return parts[0], refs
    return " AND ".join(f"({p})" if (" OR " in p or " AND " in p) else p for p in parts), refs
