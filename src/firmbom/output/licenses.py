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
GFDL-1.1-invariants-only GFDL-1.1-invariants-or-later GFDL-1.1-no-invariants-only GFDL-1.1-no-invariants-or-later
GFDL-1.2-invariants-only GFDL-1.2-invariants-or-later GFDL-1.2-no-invariants-only GFDL-1.2-no-invariants-or-later
GFDL-1.3-invariants-only GFDL-1.3-invariants-or-later GFDL-1.3-no-invariants-only GFDL-1.3-no-invariants-or-later
GD Linux-OpenIB Sendmail BSD-3-Clause-Modification MIT-Wu Xfig HPND-Markus-Kuhn ISC-Veillard Bitstream-Vera
CMU-Mach Caldera BSD-Advertising-Acknowledgement Unicode-3.0 SSH-OpenSSH SSH-short OpenSSL-standalone SSLeay-standalone
Linux-man-pages-copyleft MIT-open-group BSD-3-Clause-HP Pixar ImageMagick FreeImage GL2PS Latex2e Mup NAIST-2003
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
    "apache 2": "Apache-2.0", "apache license 2": "Apache-2.0", "mit/x11": "MIT", "x11/mit": "MIT",
    "apache license, version 2": "Apache-2.0", "bsd 3-clause license": "BSD-3-Clause", "bsd 2-clause license": "BSD-2-Clause",
}
# deprecated SPDX ids and their current equivalents (SPDX license list). A bare GNU id ("GPL-2.0", "LGPL-2.1",
# "AGPL-3.0") names no version choice: it is NOT rewritten to -only or -or-later here (the licence text's notice
# decides it, see analyze/licenses.py); "+" is the explicit or-later form.
DEPRECATED = {
    "GPL-1.0+": "GPL-1.0-or-later", "GPL-2.0+": "GPL-2.0-or-later", "GPL-3.0+": "GPL-3.0-or-later",
    "LGPL-2.0+": "LGPL-2.0-or-later", "LGPL-2.1+": "LGPL-2.1-or-later", "LGPL-3.0+": "LGPL-3.0-or-later",
    "eCos-2.0": "GPL-2.0-or-later WITH eCos-exception-2.0",
    "wxWindows": "GPL-2.0-or-later WITH WxWindows-exception-3.1", "StandardML-NJ": "SMLNJ",
    "BSD-2-Clause-FreeBSD": "BSD-2-Clause", "BSD-2-Clause-NetBSD": "BSD-2-Clause",
    "GPL-2.0-with-GCC-exception": "GPL-2.0-or-later WITH GCC-exception-2.0",
    "GPL-3.0-with-GCC-exception": "GPL-3.0-or-later WITH GCC-exception-3.1",
    "GPL-2.0-with-classpath-exception": "GPL-2.0-only WITH Classpath-exception-2.0",
    "GPL-2.0-with-autoconf-exception": "GPL-2.0-only WITH Autoconf-exception-2.0",
    "GPL-3.0-with-autoconf-exception": "GPL-3.0-only WITH Autoconf-exception-3.0",
    "GPL-2.0-with-bison-exception": "GPL-2.0-or-later WITH Bison-exception-2.2",
    "GPL-2.0-with-font-exception": "GPL-2.0-only WITH Font-exception-2.0",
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


_SPDX_LOWER = {i.lower(): i for i in SPDX_IDS}
_EXC_LOWER = {i.lower(): i for i in EXCEPTIONS}
# distro short names: Yocto (GPLv2, LGPLv2.1+), Fedora/RPM (GPLv2+, ASL 2.0), Arch (GPL2, LGPL2.1), Gentoo (GPL-2)
_GNU = re.compile(r"(?i)^(a|l)?gpl[- ]?(?:v|version)?[- ]?(\d)(?:\.(\d))?(\+|-or-later|-only)?$")
_FDL = re.compile(r"(?i)^(?:g?fdl)[- ]?v?(1\.[123])(\+|-or-later|-only)?$")
_SHORT = {
    "gpl+": "GPL-1.0-or-later", "perlartistic": "Artistic-1.0-Perl", "artistic-1.0-perl": "Artistic-1.0-Perl",
    "artistic": "Artistic-1.0", "artistic2.0": "Artistic-2.0", "artistic-2": "Artistic-2.0", "asl-2.0": "Apache-2.0",
    "apache-2": "Apache-2.0", "apachev2": "Apache-2.0", "apache2.0": "Apache-2.0", "mplv2.0": "MPL-2.0", "mpl-2": "MPL-2.0",
    "mplv1.1": "MPL-1.1", "mpl2": "MPL-2.0", "bsd-3": "BSD-3-Clause", "bsd3": "BSD-3-Clause", "bsd-2": "BSD-2-Clause",
    "bsd2": "BSD-2-Clause", "bsd-4": "BSD-4-Clause", "bsd4": "BSD-4-Clause", "psfv2": "PSF-2.0", "psf-2": "PSF-2.0",
    "openldap": "OLDAP-2.8", "zlib": "Zlib", "libpng": "Libpng", "pd": "LicenseRef-public-domain",
    "publicdomain": "LicenseRef-public-domain", "public-domain": "LicenseRef-public-domain", "cc0": "CC0-1.0", "unicode": "Unicode-DFS-2016", "vim": "Vim",
    "isc": "ISC", "mit-x": "X11", "x11": "X11", "ofl": "OFL-1.1", "ofl-1.1": "OFL-1.1", "epl": "EPL-1.0", "cddl": "CDDL-1.0",
    "ruby": "Ruby", "python-2.0": "Python-2.0", "tcl": "TCL", "bzip2": "bzip2-1.0.6", "sleepycat": "Sleepycat",
    "w3c": "W3C", "wxwindows": "wxWindows", "ijg": "IJG", "ntp": "NTP", "hpnd": "HPND", "ssleay": "LicenseRef-SSLeay",
}
_GNU_VERSIONS = {("", "1"): "1.0", ("", "2"): "2.0", ("", "3"): "3.0", ("l", "2"): "2.0", ("l", "3"): "3.0",
                 ("a", "1"): "1.0", ("a", "3"): "3.0"}
_REFABLE = re.compile(r"(?=[^ ]*[A-Z0-9-])[A-Za-z][A-Za-z0-9.+_-]{0,59}")  # an identifier, not a plain word
_NAME_WORDS = re.compile(r"[A-Za-z][A-Za-z0-9.+_-]*(?: [A-Za-z0-9][A-Za-z0-9.+_-]*){1,5}")  # 2-6 words, a name
_LICENCE_WORD = re.compile(r"(?i)\b(?:licen[cs]e|terms|eula|agreement|proprietary|commercial)\b")
_OR_LATER = re.compile(r"(?i)\s+or\s+(?:any\s+)?(?:later|newer)(?:\s+versions?)?\b")
_OPS = re.compile(r"(\(|\)|\s+&\s+|&|\s+\|\s+|\|\s*|\s+(?:AND|and|And)\s+|\s+(?:OR|or|Or)\s+|\s+(?:WITH|with)\s+)")


def _operand(s: str) -> str | None:
    """SPDX id for one licence name as packages write it; None when it is not recognised."""
    s = s.strip().rstrip(".,;")
    if not s:
        return None
    if s in SPDX_IDS or s in DEPRECATED or _REF.match(s):
        return DEPRECATED.get(s, s)
    low = s.lower()
    hit = _SPDX_LOWER.get(low) or ALIASES.get(low) or _SHORT.get(low) or _SHORT.get(low.replace(" ", ""))
    if hit:
        return DEPRECATED.get(hit, hit)
    m = _GNU.match(s.replace(" ", ""))
    if m:
        kind, major, minor, suffix = (m.group(1) or "").lower(), m.group(2), m.group(3), m.group(4) or ""
        ver = f"{major}.{minor}" if minor else _GNU_VERSIONS.get((kind, major))
        lid = f"{kind.upper()}GPL-{ver}" if ver else None
        if lid and f"{lid}-only" in SPDX_IDS:
            return f"{lid}-or-later" if suffix in ("+", "-or-later") else f"{lid}-only"
        return None
    m = _FDL.match(s.replace(" ", ""))
    if m:
        return f"GFDL-{m.group(1)}-{'or-later' if m.group(2) in ('+', '-or-later') else 'only'}"
    return None


def _compound(t: str) -> str | None:
    """A licence field with operators (Yocto ``&``/``|``, RPM ``and``/``or``, SPDX) whose every operand is
    recognised, as an SPDX expression; None otherwise."""
    t = _OR_LATER.sub("+", t)
    parts = [p for p in _OPS.split(t) if p and p.strip()]
    out: list[str] = []
    after_with = False
    # a short multi-word name ("Custom Vendor Licence") is its own LicenseRef when another operand is a licence
    # firmbom knows: "GPL-2.0+ & Custom Vendor Licence" keeps its GPL part instead of collapsing into one ref
    known = sum(1 for p in parts if p.strip().upper() not in ("(", ")", "&", "|", "AND", "OR", "WITH")
                and _operand(p) is not None)
    for p in parts:
        op = p.strip().upper()
        if op in ("(", ")"):
            out.append(op)
        elif op in ("&", "AND"):
            out.append("AND")
        elif op in ("|", "OR"):
            out.append("OR")
        elif op == "WITH":
            out.append("WITH")
            after_with = True
        else:
            if after_with:
                exc = _EXC_LOWER.get(p.strip().lower())
                if exc is None:
                    return None
                out.append(exc)
                after_with = False
                continue
            lid = _operand(p)
            if lid is None and _REFABLE.fullmatch(p.strip()):
                lid = ref_for(p.strip())  # a custom licence name (Yocto LICENSE: Firmware-xyz, CLOSED, PD)
            if lid is None and known and _NAME_WORDS.fullmatch(p.strip()) and (
                    _LICENCE_WORD.search(p) or all(w[:1].isupper() or w[:1].isdigit() for w in p.split())):
                lid = ref_for(p.strip())  # reads as a licence's name, not prose ("and some words")
            if lid is None:
                return None
            out.append(f"({lid})" if " " in lid else lid)
    expr = " ".join(out).replace("( ", "(").replace(" )", ")")
    return expr if is_expression(expr) else None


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
    expr = _operand(t) or _compound(t)
    if expr:
        return expr, (t if expr.startswith("LicenseRef-") and " " not in expr else None)
    if t.startswith("LicenseRef-"):
        ref = ref_for(t[len("LicenseRef-"):])
        return ref, None if ref == t else t
    return ref_for(t), t


_BARE_GNU = re.compile(r"(?:A|L)?GPL-\d\.\d")
_SETTLED_GNU = re.compile(r"((?:A|L)?GPL-\d\.\d)-(?:only|or-later)")


def _drop_bare_gnu(parts: list[str]) -> list[str]:
    """A bare GNU id ("GPL-2.0") beside a settled id of its family ("GPL-2.0-only") is the same licence: dropped."""
    settled = {m.group(1) for p in parts for m in _SETTLED_GNU.finditer(p)}
    return [p for p in parts if not (_BARE_GNU.fullmatch(p) and p in settled)]


def combine(lics: list[str]) -> tuple[str, dict[str, str]]:
    """One SPDX expression for all declared licences (AND), and {LicenseRef: original text} to declare: every
    LicenseRef the expression uses, with the declared wording when it stood alone, else its own name."""
    parts: list[str] = []
    refs: dict[str, str] = {}
    for lic in lics:
        expr, text = normalize(lic)
        if not expr:
            continue
        for tok in _TOKEN.findall(expr):
            if tok.startswith("LicenseRef-"):
                refs.setdefault(tok, text if text is not None and tok == expr else tok[len("LicenseRef-"):])
        if expr not in parts:
            parts.append(expr)
    parts = _drop_bare_gnu(parts)
    if not parts:
        return "", refs
    if len(parts) == 1:
        return parts[0], refs
    return " AND ".join(f"({p})" if (" OR " in p or " AND " in p) else p for p in parts), refs
