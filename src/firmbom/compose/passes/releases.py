"""Release readers: where a component's own files state its release (version strings, own-format headers, about dialogs, metainfo, Perl XS, PHP extensions, Qt and Rust markers)."""

from __future__ import annotations
import functools
import re
import struct
from ...model import (Node)
from ...core.names import (norm as _norm)
from ..purl_cpe import (_PHP_EXT_PATH)


# Debian multiarch library directories (/usr/lib/x86_64-linux-gnu, /lib/arm-linux-gnueabihf): as generic as lib/
_MULTIARCH_DIR = re.compile(r"^[a-z0-9_]+-(?:[a-z0-9_]+-)?(?:linux|kfreebsd|hurd|gnu|none)(?:-[a-z0-9_]+)*$")


_NOT_ALNUM = re.compile(r"[^a-z0-9]")


@functools.lru_cache(maxsize=1 << 16)
def _alnum_lower(s: str) -> str:
    return _NOT_ALNUM.sub("", s.lower())


def _identity_releases(low: str, cstrs: list[tuple[int, int, str]], adjacent, bare_name: bool = True) -> set[str]:
    """Releases stored beside the program's identity, the way an application's about data is laid out
    (KAboutData, AdwAboutDialog): its name ("dconf Editor"), its home page ("https://cantor.kde.org/"), its
    application ID ("org.kde.elisa") or its icon in its Qt resources (":/buho.png"), next to the release or with a short description between them
    ("http://cervisia.kde.org", "A CVS frontend", "25.04.2"). ``bare_name``: the name alone counts (not in a
    plugin, which keeps its own name beside its host's release)."""
    key = re.sub(r"[^a-z0-9]", "", low)
    out: set[str] = set()
    if len(key) < 4:
        return out

    def identity(s: str) -> bool:
        # (every way to be the program's identity below compares the string, or a part of it, to the key after
        # dropping what is not a letter or digit: a string that does not hold the key in that form is none)
        if key not in _alnum_lower(s):
            return False
        t = s.strip()
        if len(t) > 120:
            return False
        url = re.fullmatch(r"https?://([^/\s]+)(/\S*)?", t)
        if url:
            # (the host, or a project page's last path segment: "https://gitlab.gnome.org/neithern/g4music")
            last = (url.group(2) or "").rstrip("/").rsplit("/", 1)[-1]
            return key in re.sub(r"[^a-z0-9]", "", url.group(1).lower()) \
                or re.sub(r"[^a-z0-9]", "", last.lower()) == key
        if re.fullmatch(r"(?:org|com|net|io|de|cc|dev|app|page)\.[\w-]+(?:\.[\w-]+)+", t):
            return re.sub(r"[^a-z0-9]", "", t.rsplit(".", 1)[-1].lower()) == key
        # a libpurple plugin's ID ("core-riba-carbons", "prpl-mm-sms"): its info struct stores the ID, the name
        # and the release together
        pid = re.fullmatch(r"(?:core|prpl|gtk|gnt)-([a-z0-9][\w-]{2,60})", t)
        if pid:
            return re.sub(r"[^a-z0-9]", "", pid.group(1).lower()).endswith(key)
        # the program's own icon in its Qt resources (":/buho.png", "://communicator.svg", ":/img/iaito.svg")
        res = re.fullmatch(r"(?:qrc)?:/{1,2}(?:[\w.-]+/)*([\w.-]+)\.(?:png|svgz?|ico|xpm)", t)
        if res:
            return bare_name and re.sub(r"[^a-z0-9]", "", res.group(1).lower()) == key
        return bare_name and len(t) <= 40 and re.sub(r"[^a-z0-9]", "", t.lower()) == key and not re.search(r"[%/\\]", t)

    def describes(s: str) -> bool:  # a short description between them
        return 8 <= len(s) <= 80 and " " in s and "%" not in s and not re.search(r"\d+\.\d", s)

    for i, c in enumerate(cstrs):
        if not identity(c[2]):
            continue
        for step in (-1, 1):
            j = i + step
            if not (0 <= j < len(cstrs) and (adjacent(cstrs[j], c) if step < 0 else adjacent(c, cstrs[j]))):
                continue
            rel = _neighbour_release(cstrs[j][2], v_prefix=True) if re.fullmatch(r"v?\d[\d.]*", cstrs[j][2]) else None
            # (or the program's name with a short suffix: "://assets/index.png", "index-fm", "4.0.0")
            variant = bare_name and re.fullmatch(rf"{re.escape(low)}[-_][a-z0-9]{{1,6}}", cstrs[j][2].lower())
            if rel is None and (describes(cstrs[j][2]) or identity(cstrs[j][2]) or variant):
                k = j + step
                if 0 <= k < len(cstrs) and (adjacent(cstrs[k], cstrs[j]) if step < 0 else adjacent(cstrs[j], cstrs[k])) \
                        and re.fullmatch(r"v?\d[\d.]*", cstrs[k][2]):
                    rel = _neighbour_release(cstrs[k][2], v_prefix=True)
            if rel and "." in rel and not re.fullmatch(r"[12]\.0", rel):
                out.add(rel)
    return out


_GEAR_COMPACT = re.compile(r"\d+\.\d+\.(1[4-9]|[23]\d)(04|08|12)(\d)")


_GEAR = r"(?:1[4-9]|[23]\d)\.(?:04|08|12)\.\d{1,2}"


_GEAR_STRING = re.compile(rf" ?({_GEAR})|\d+\.\d+(?:\.\d+)? \(({_GEAR})\)")


def _gear_release(v: str) -> str:
    """A KDE Gear application's version that ends in the release service's compact form, "<app>.<YYMMP>"
    (konversation "1.10.25042", kompare "4.2.25042"): the Gear release it ships in, "25.04.2" -- the release
    its source tarball, distribution package and advisories name. Gear releases in April, August and December."""
    m = _GEAR_COMPACT.fullmatch(v)
    return f"{m.group(1)}.{m.group(2)}.{m.group(3)}" if m else v


_REPORT_FIRST = re.compile(r"v?(\d+\.\d+(?:\.\d+)?)")


_REPORT_LINE = re.compile(r"[A-Za-z][\w.+-]* +(v?\d+\.\d+[\w.]*)? *")


def _wide_about_releases(low: str, wide: list[tuple[int, int, str]], data: bytes, bare_name: bool = True) -> set[str]:
    """Releases in a Qt 6 program's about data, held as UTF-16 literals: beside its identity (as
    _identity_releases; there a three-letter name counts too, "kdf" beside "25.04.2"), or -- in a program whose
    wide strings name it -- beside an e-mail address, the bug address or an author's ("25.04.2",
    "montel@kde.org"), the KAboutData fields set together."""
    def adjacent(a, b):
        return 0 < b[0] - a[1] <= 8 and not data[a[1]:b[0]].strip(b"\x00")
    key = re.sub(r"[^a-z0-9]", "", low)
    rels = _identity_releases(low, wide, adjacent, bare_name=bare_name)
    if rels or not bare_name:
        return rels
    # a version report: the release alone on its first line, then the libraries it runs with ("2.2.1\nliblxqt
    # 2.2.0\nQt      ", the Qt release filled in at run time) -- the first line is the program's own
    for w in wide:
        lines = w[2].split("\n")
        m = _REPORT_FIRST.fullmatch(lines[0]) if len(lines) >= 2 else None
        rest = [_REPORT_LINE.fullmatch(x) for x in lines[1:]]
        if m and all(rest) and any(x.group(1) for x in rest) and not re.fullmatch(r"[12]\.0", m.group(1)):
            rels.add(m.group(1))
    if rels or len(key) < 3:
        return rels
    names = {re.sub(r"[^a-z0-9]", "", w[2].lower()) for w in wide if len(w[2]) <= 40 and not re.search(r"[%/\\@]", w[2])}
    ids = {w[2].rsplit(".", 1)[-1].lower() for w in wide if re.fullmatch(r"(?:org|com|net|io|de|cc|dev|app)\.[\w-]+(?:\.[\w-]+)+", w[2])}
    if len(key) == 3:
        # (a three-letter name only right beside the release)
        for i, w in enumerate(wide):
            if w[2] == low:
                for j in (i - 1, i + 1):
                    if 0 <= j < len(wide) and (adjacent(wide[j], w) if j < i else adjacent(w, wide[j])) \
                            and re.fullmatch(r"\d[\d.]*", wide[j][2]):
                        rel = _neighbour_release(wide[j][2])
                        if rel and "." in rel and not re.fullmatch(r"[12]\.0", rel):
                            rels.add(rel)
        return rels
    if key not in names and key not in ids:
        return rels
    for i, w in enumerate(wide):
        if not re.fullmatch(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", w[2]):
            continue
        for j in (i - 1, i + 1):
            if 0 <= j < len(wide) and (adjacent(wide[j], w) if j < i else adjacent(w, wide[j])) \
                    and re.fullmatch(r"\d[\d.]*", wide[j][2]):
                rel = _neighbour_release(wide[j][2])
                if rel and "." in rel and not re.fullmatch(r"[12]\.0", rel):
                    rels.add(rel)
    return rels


_PLAIN_VERSION_LINE = re.compile(r"[ \t]*Version[ \t]*:[ \t]*v?(\d+\.\d+(?:\.\d+){0,2}[a-z]?)"
                                 r"(?:[ \t]+\([^()]{4,30}\))?[ \t]*")


def _plain_version_lines(cstrs: list[tuple[int, int, str]], adjacent) -> set[str]:
    """Releases a program states without its name: a line that is only "Version: 0.14.2" (its usage or about
    text: "Global key shortcuts daemon\\n\\nVersion: 2.2.0\\nLicense: ..."), or the release stored right before
    the "%s, git version: %s" that prints it."""
    out: set[str] = set()
    for i, (_, _, s) in enumerate(cstrs):
        for line in s.split("\n"):
            m = _PLAIN_VERSION_LINE.fullmatch(line)
            if m:
                out.add(m.group(1))
        if s.startswith("%s, git version: %s") and i > 0 and adjacent(cstrs[i - 1], cstrs[i]):
            rel = _neighbour_release(cstrs[i - 1][2])
            if rel:
                out.add(rel)
    return {r for r in out if "." in r and not re.fullmatch(r"\d+\.0", r) and not _not_a_release(r)}


def _subject_names(subject: str, low: str) -> bool:
    """A version format's subject that names the program: its name ("acmed version %s"), a word of its name
    ("USB mode daemon version: %s" for usb_moded) or its name's initials ("X File Write Version %s" for xfw)
    -- fig2dev's "Driver version: %s" names another thing."""
    sub = subject.lower()
    if low in sub:
        return True
    words = re.findall(r"[a-z0-9]+", sub)
    if len(words) >= 2 and "".join(w[0] for w in words) == re.sub(r"[^a-z0-9]", "", low):
        return True
    return any(t in words for t in re.split(r"[^a-z0-9]+", low) if len(t) >= 3)


_SOURCE_PATH = re.compile(r"(?:^|/)([A-Za-z][\w+-]{3,})\.(?:c|cc|cpp)$")
SOURCE_NEAR = 3  # C strings on either side of a release looked at for a source file name


def _beside_other_source(low: str, cstrs: list[tuple[int, int, str]], k: int) -> bool:
    """Whether a string near ``cstrs[k]`` is the source file of another known project than the program ``low``."""
    from .unowned import _known_project_names
    own = _norm(low)
    for _, _, s in cstrs[max(0, k - SOURCE_NEAR):k + SOURCE_NEAR + 1]:
        m = _SOURCE_PATH.search(s)
        if m:
            stem = _norm(m.group(1))
            if stem in _known_project_names() and stem not in own and own not in stem:
                return True
    return False


def _distant_own_release(low: str, cstrs: list[tuple[int, int, str]], data: bytes) -> str | None:
    """The file's only standalone release, when a format elsewhere prints a release under the program's own
    name: yara's "4.2.0" two strings away from "YARA %s, the pattern matching swiss army knife.", redis-server's
    "6.2.6" and "Redis server v=%s sha=%s:%d". Without such a format a lone number proves nothing."""
    from ..inputs import lone_release_bytes
    name = re.compile(r"(?<![\w-])%s(?![\w-])" % re.escape(low).replace(r"\-", "[ _-]"), re.I)
    named = False
    # ... or a program taking "--version" whose only standalone release it must be (astyle's "3.6.12")
    version_option = any(s == "--version" for _, _, s in cstrs)
    for _, _, s in cstrs:
        if "%s" not in s or len(s) > 400:
            continue
        slot = _OWN_VERSION_SLOT.search(s) or _NAMED_V_SLOT.search(s)
        if slot is None:
            continue
        who = next((g for g in ("who", "who2", "who3") if g in slot.re.groupindex and slot.group(g)), None)
        text = slot.group(who) if who else ""
        # (any slot of the format: "started version %s (acme-glib version %s)" names it in the second)
        if any(name.fullmatch(t) for m in _OWN_VERSION_SLOT.finditer(s)
               for t in (m.group("who"), m.group("who2"), m.group("who3")) if t and t != "%s"):
            named = True
            break
        if name.match(s.lstrip()) and (not text or text == "%s" or name.search(text)) \
                and re.search(r"(?i)\bv(?:er(?:sion)?)?\b|\bv%s", slot.group(0)):
            named = True  # "Redis server v=%s": the format opens with the name
            break
    if not named and not version_option:
        # ... or the lone release stored right after a bare "Version:" label (appstream-util's "Version:"
        # "0.8.3" printed through "%s\t%s\n")
        rel = lone_release_bytes(data)
        if not rel or not any(s.strip() in ("Version:", "Version") and k + 1 < len(cstrs) and cstrs[k + 1][2] == rel
                              and 0 < cstrs[k + 1][0] - b <= 8 for k, (_, b, s) in enumerate(cstrs)):
            return None
    # a version printed from numbers ("Version: %u.%u.%u %s\n" in hev-socks5-server) is not stored as a string:
    # the lone one is some library's (its static libyaml's "0.2.2"). Only a line opening with the version word,
    # or with the program's name and then it: "Detected lrzip version %d.%d file." reads a file header and
    # "Runtime WebKit version: %d.%d.%d" another product's
    for _, _, s in cstrs:
        m = _NUMERIC_VERSION_FORMAT.search(s)
        if m is None:
            # ... or the name and the numbers alone ("qperf %d.%d.%d\n", its "2.5" an InfiniBand link rate)
            nm = re.match(r"\s*([A-Za-z][\w.+-]*)\s+v?%[udi]\.%[udi](?:\.%[udi])?\s*$", s)
            if nm and name.fullmatch(nm.group(1)):
                return None
            continue
        head = s[:m.start()].strip(" \t\n:-")
        if not head or name.fullmatch(head):  # ("  %s v%u.%u.%u\n" lists other things' versions)
            return None
    # a program "based on" another prints that one's release beside its own numbers ("%sBased on GNU Make %s:\n"
    # in kBuild's kmk, whose own version is "kBuild version %d.%d.%d"): the lone release is the base's
    for _, _, s in cstrs:
        m = re.search(r"(?:\b[Bb]|B)ased on ([A-Za-z][\w .+-]{1,40}?) v?%s", s)  # ("%sBased": no \b)
        if m and not name.search(m.group(1)):
            return None
    rel = lone_release_bytes(data)
    if not (rel and _STANDALONE_RELEASE.fullmatch(rel) and rel.strip("0.")) or _not_a_release(rel):
        return None
    # a release stored between two long options ("--version", "6.4.1", "--getconfigfile") is a value in an option
    # list passed to another program (dhcpcd-ui's minimum dhcpcd)
    for k in range(1, len(cstrs) - 1):
        if cstrs[k][2] == rel and cstrs[k - 1][2].startswith("--") and cstrs[k + 1][2].startswith("--") \
                and not data[cstrs[k - 1][1]:cstrs[k][0]].strip(b"\x00") \
                and not data[cstrs[k][1]:cstrs[k + 1][0]].strip(b"\x00"):
            return None
    # the same release inside another project's text is that project's ("deflate 1.2.13 Copyright 1995-2022
    # Jean-loup Gailly" beside zlib's standalone "1.2.13" in tincd, whose own "1.1pre18" is no dotted release)
    tok = re.compile(r"(?<![\w.])%s(?![\w.])" % re.escape(rel))
    if any(s != rel and tok.search(s) and not name.search(s) for _, _, s in cstrs):
        return None
    # stored right after a product token ("cpp-httplib/" "0.15.3"): that product's release
    if any(s == rel and k > 0 and 0 < a - cstrs[k - 1][1] <= 8 and _PRODUCT_TOKEN.fullmatch(cstrs[k - 1][2])
           and not name.fullmatch(cstrs[k - 1][2].rstrip("/v")) for k, (a, _, s) in enumerate(cstrs)):
        return None
    # ... or beside another project's source file name ("./protobuf-c.c", its assertion, then the "1.3.3" that
    # protobuf_c_version() returns inside sudo): the release of the library compiled in there
    if any(s == rel and _beside_other_source(low, cstrs, k) for k, (_, _, s) in enumerate(cstrs)):
        return None
    # ... or beside another thing's version label ("6.8.2" beside "Qt version" in spotify-qt's about page)
    for k, (a, b, s) in enumerate(cstrs):
        if s != rel:
            continue
        for o in (cstrs[k - 1] if k > 0 else None, cstrs[k + 1] if k + 1 < len(cstrs) else None):
            if o is None or not 0 < (a - o[1] if o[1] <= a else o[0] - b) <= 8:
                continue
            # (a label, not a format: "found version %d.%d error base %d" in metacity prints numbers of its own)
            vw = "%" not in o[2] and _VERSION_WORD.fullmatch(o[2].strip())
            if vw and vw.group(1) and not name.search(vw.group(1)):
                return None
            # ... or a format printing another thing's version: fig2dev's Gerber driver keeps "0.1.1" beside
            # "Driver version: %s"
            fv = "%" in o[2] and re.match(r"\s*([A-Za-z][\w .+-]{0,40}?)\s+[Vv]ersion:?\s*%s", o[2])
            if fv and not name.search(o[2]) and not _subject_names(fv.group(1), low):
                return None
            # ... or "With ncurses %s\n" (a68g lists the libraries it was built with, each beside its release)
            wf = "%" in o[2] and _BUILT_WITH_FORMAT.match(o[2])
            if wf and not name.search(wf.group(1)):
                return None
    # a pre-release elsewhere ("1.1pre18") makes it two; a call that passes a library's header version
    # (zlib's inflateInit_/deflateInit_ take ZLIB_VERSION, libpng's png_create_*_struct PNG_LIBPNG_VER_STRING)
    # puts that library's release among the program's strings (tincd's "1.2.13")
    if any(_PRE_RELEASE_STR.fullmatch(s) or s in _VERSION_CHECKED_CALLS for _, _, s in cstrs):
        return None
    major = rel.split(".", 1)[0]
    if any(major in _CHECK_VERSION_SERIES.get(s, ()) for _, _, s in cstrs):
        return None
    return rel


_PHP_EXT_VERSION = re.compile(rb"\x00(\d+\.\d+(?:\.\d+){0,2}(?:[-.]?(?:alpha|beta|RC|rc|dev)\d*)?)\x00{1,8}"
                              rb"API\d{8},N?TS(?:,debug)?\x00")


_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]{0,16}[A-Za-z]")


_ANSI_RESIDUE = re.compile(r"\[\d{1,3}(?:;\d{1,3}){0,3}m")


# "Name <user@host.org>" (the last of CARGO_PKG_AUTHORS) running straight into CARGO_PKG_VERSION
_RUST_AUTHOR_RELEASE = re.compile(rb"<[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+>"
                                  rb"(\d{1,4}\.\d{1,4}\.\d{1,5}(?:-(?:alpha|beta|rc)[.\d]*)?)(?![\d.])")


_PYO3_VERSION = re.compile(rb"__version__(\d{1,4}\.\d{1,4}\.\d{1,5})(?![\d.])")


_RUST_RELEASE_AUTHOR = re.compile(rb"(?<=[A-Za-z)\n])(?<!IPv)(\d{1,4}\.\d{1,4}\.\d{1,5})(?![\d.])[A-Z][\w.'\x80-\xff-]{0,30}"
                                  rb"(?: [A-Za-z][\w.'\x80-\xff-]{0,30}){0,4} "
                                  rb"<[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+>")


_QT_VERSION_FORMAT = re.compile(rb"\bQt (?:version )?%[1s\d]")


# (not a help text ending in a number, "Defaults to IPv4" + "0.1.17", nor an error message after a constant:
# "bwrap for version check0.3.0Failed to create base directory")
_RUST_ABOUT_RELEASE = re.compile(rb"(?<=[A-Za-z)\n])(?<!IPv)(\d{1,4}\.\d{1,4}\.\d{1,5})(?![\d.])"
                                 rb"(?!Failed|Unable|Could|Cannot|Can't|Error|Invalid|Unexpected|Missing|No |Not )"
                                 rb"[A-Z][a-z]{0,20}(?:,? [A-Za-z][\w'-]{0,30}){2,}")


_BUILT_WITH_FORMAT = re.compile(r"\s*(?:(?:[Bb]uilt|[Cc]ompiled|[Ll]inked)\s+(?:with|against)|[Ww]ith|[Uu]sing)\s+"
                                r"([A-Za-z][\w .+-]{0,40}?)\s+(?:[Vv]ersion:?\s*)?v?%s")


_POSITIONAL_ARG = re.compile(r"%\d{1,2}\$(?=[-+ #0-9.]*s)")


_NUMERIC_VERSION_FORMAT = re.compile(r"(?i)\bv(?:er(?:sion)?)?:?\s*v?%[udi]\.%[udi]")


# "System: %s %s", "ncurses: %s (compiled with %s)": a line labelled with what it prints
_LABELLED_LINE = re.compile(r"\s*([A-Za-z][\w+-]{1,40}):\s")


_VERSION_WORDS = frozenset({"version", "ver", "release", "build", "revision", "rev"})


# (and PulseAudio's/libcanberra's property list: "application.name", "48.1", "application.version")
_ABOUT_VERSION_PROPS = frozenset({"version", "Version", "application-version", "application.version"})


# the other properties of GTK's and libadwaita's about dialogs
_ABOUT_DIALOG_PROPS = frozenset({"program-name", "application-name", "copyright", "comments", "website",
                                 "website-label", "authors", "developers", "documenters", "artists", "designers",
                                 "translator-credits", "logo-icon-name", "application-icon", "license-type",
                                 "wrap-license", "developer-name", "issue-url", "support-url"})


# a library's own version call: dvdnav_version, gsasl_check_version, cdio_version_string, avifVersion
_VERSION_CALL = re.compile(r"(?i)([a-z][a-z0-9]*(?:_[a-z0-9]+)??)_?(?:get_?|check_?)?version(?:_?string|_str)?")


_ABI_VERSION_CALL = re.compile(r"(?i)(?:get_?|_)(?:lib|abi|api|so|server|protocol|proto)_?version")


_VERSION_CHECKED_CALLS = frozenset({"inflateInit_", "inflateInit2_", "deflateInit_", "deflateInit2_",
                                    "inflateBackInit_", "png_create_read_struct", "png_create_write_struct",
                                    "png_create_read_struct_2", "png_create_write_struct_2",
                                    })


# the minimum release a program asks of a library (vpnc's "1.1.90" for gcry_check_version): only a number in
# that library's own series is its (gsad's "24.2.2" beside gnutls_check_version is gsad's)
_CHECK_VERSION_SERIES = {"gcry_check_version": ("1",), "gpgme_check_version": ("1", "2"),
                         "gnutls_check_version": ("2", "3"), "gpg_error_check_version": ("1",),
                         "ksba_check_version": ("1",), "assuan_check_version": ("2", "3")}


# a dated snapshot, optionally with its commit: "2022-05-17-5c0ea6a3"
_SNAPSHOT_RELEASE = re.compile(r"(?:19|20)\d\d-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])(?:-[0-9a-f]{7,40})?")


_PRE_RELEASE_WORD = re.compile(r"\.(?:alpha|beta|rc|pre)\d+$")


_PRE_RELEASE_STR = re.compile(r"v?\d+\.\d+(?:\.\d+)*[-~.+]?(?:pre|rc|alpha|beta|dev|git)[\w.+-]*", re.I)


_PROTOCOL_NAMES = frozenset({"http", "https", "ftp", "ftps", "sftp", "tftp", "rtsp", "rtp", "sip", "sdp", "smtp",
                             "imap", "pop3", "ssh", "tls", "ssl", "dtls", "mqtt", "coap", "ldap", "snmp", "ntp",
                             "spdy", "quic", "http2", "http3", "websocket", "xmpp", "amqp", "stomp", "nfs", "smb"})


# where a printf format prints a program's own release: "<who> version %s", "<who> v%s", "%s-%s\n"
_OWN_VERSION_SLOT = re.compile(r"(?i)(?:^|[\s(\[])(?P<who>%s|[a-z][\w.+-]*)?(?:\s*\([^)]*\))?[ :]*(?:version|ver\.?|release)"
                               r"\s*:?\s*%s|(?:^|[\s(\[])(?P<who2>%s|[a-z][\w.+-]*)[ -]v?%s(?:\.?(?:\s|$)|[,;)]|%s)|^%s[ -]v?%s\n?$"
                               r"|(?:^|[\s(\[])(?P<who3>[a-z][\w.+-]*)/v?%s(?:\s|$)")


# a product token awaiting its release ("cpp-httplib/", "Mozilla/"), stored apart from the number
# (the base64 alphabet "ABC...789+/" ends in a slash too: a product name is short)
_PRODUCT_TOKEN = re.compile(r"[A-Za-z][\w.+-]{0,40}/v?")


# "Redis server v=%s sha=%s": a key-value release slot after the program's name
_NAMED_V_SLOT = re.compile(r"(?i)\b(?:v|ver|version)=%s\b")


# a dotted release, or a date release (20250221) as some projects number theirs
def _neighbour_release(text: str, v_prefix: bool = False) -> str | None:
    """A stored string that is a release: "1.2.0", "1.1.0." (a sentence's stop), "1.2-r3" (the packager's
    revision appended to the release: Alpine's abuild sets VERSION to pkgver-rpkgrel), "1.5beta7", and with
    ``v_prefix`` "v1.9.0"."""
    rel = text.strip().rstrip(".")
    if v_prefix and rel[:1] == "v":
        rel = rel[1:]
    rel = re.sub(r"(?<=\d)-r\d{1,3}$", "", rel)
    rel = re.sub(r"(?<=\d)-stable$", "", rel)  # GNOME Boxes' "48.0-stable": the stable branch's release
    # "3.1.0-" before "Bim %s%s": the release and the joint to a suffix printed by the second slot
    rel = re.sub(r"(?<=\d)-$", "", rel)
    from ..inputs import TIMESTAMP
    if TIMESTAMP.fullmatch(rel.encode()):
        return None  # a build stamp ("2023.06.07.143001")
    if (_STANDALONE_RELEASE.fullmatch(rel) or _PRE_RELEASE.fullmatch(rel)) and rel.strip("0."):
        return rel
    return None


_VERSION_WORD = re.compile(r"(?i)(?:([a-z][\w.+-]*(?: [a-z][\w.+-]*)?)\s+)?(?:version|ver\.)(?::?\s+v?(\S+))?:?")


_PRE_RELEASE = re.compile(r"\d+\.\d+(?:\.\d+){0,2}(?:alpha|beta|rc|pre)\d*")


_STANDALONE_RELEASE = re.compile(r"\d+\.\d+(?:\.\d+){0,2}[a-z]?|(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])")


# "%s version 3.0.3\n", "%s v1.4.2": the program's name printed through %s, its release written into the format
_LITERAL_OWN_RELEASE = re.compile(r"(?:^|\s)%s:? (?:version |v)(\d+\.\d+(?:\.\d+){0,2}[a-z]?)(?![\w.])")


# (UTF-8 text counts: "%s %s, Copyright \xc2\xa9 2001-2022" is a format like any other)
_C_STRING = re.compile(rb"(?<=\x00)(?:[\x20-\x7e\t\r\n]|[\xc2-\xf4][\x80-\xbf]{1,3}){3,400}(?=\x00)")


_LONG_HEAD_FORMAT = re.compile(rb"(?<=\x00)\n*[A-Za-z][\w.+-]{1,40}(?:(?: -)? (?:%s|\(%s\))"
                               rb"|(?::|\s+-)\s[\x20-\x24\x26-\x7e]{0,80}\b[Vv](?:ersion:?\s*)?%s\.?)\n(?:[\x20-\x7e\t\r\n]|[\xc2-\xf4][\x80-\xbf]{1,3}){0,8000}(?=\x00)")


# ... and a UTF-16 one (Qt 6's QStringLiteral data: printable ASCII code points, two NUL bytes on each side)
_WIDE_C_STRING = re.compile(rb"(?<=\x00\x00)(?:[\x20-\x7e\t\r\n]\x00){3,200}(?=\x00)")


MAX_OWN_FORMAT_READ = 64 << 20


_PERL_XS_PATH = re.compile(r"/auto/(?:[\w]+/)*([\w]+)/\1\.so$")


# its XS_VERSION followed by the perl API version (XS_VERSION_BOOTCHECK / xs_handshake): "\0002.46\000v5.28.0\000"
_PERL_XS_VERSION = re.compile(rb"\x00(v?\d+\.\d+(?:\.\d+)?(?:_\d+)?)\x00v5\.\d+\.\d+\x00")


# CBOR: the text key "Version" (0x67), then a text value of up to 23 bytes (0x61-0x77) holding a release
# (three parts or more: a hand-written plugin version, "0.1" or "1.0", is the plugin's interface, not a release)
_METAINFO_RELEASES = re.compile(rb"<releases>\s*<release\b[^>]{0,200}?\bversion=\"(\d+(?:\.\d+){1,3})\"")


_QT_META_VERSION = re.compile(rb"gVersion([\x61-\x77])(\d+(?:\.\d+){2,3})")


_HEADER_FORMAT = re.compile(r"[A-Z][A-Za-z]*(?:-[A-Za-z]+)+: %s")


_SYMVER_NODE = re.compile(r"^(?:[A-Z][A-Z0-9_]*|[a-z][a-z0-9]*)_\d+(?:\.\d+)*$")  # GLIB_2.0, libnuma_1.1


_PROSE_BEFORE = re.compile(r"(?i)\b(?:post|pre|since|before|after|prior\s+to|than|until|as\s+of|from|in|with|for|requires?|"
                           r"needs?|(?:deprecated|removed|added|introduced)(?:\s+in)?"  # "(Deprecated NumPy 1.23)"
                           # another release the text is about: "Fixes building Merkaartor 0.14", "based on
                           # Simutrans 84.22.1", "an appearance similar to SpeedCrunch 0.12"
                           r"|building|based\s+on|similar\s+to|compatible\s+with|like)"
                           # (a product word may stand between: "will be removed in Dart Sass 2.0.0")
                           r"\s+(?-i:[A-Z][\w-]*\s+)?$"
                           r"|(?:>=?|<=?)\s*$"  # "devices >= MMC 4.5": a comparison names a spec level
                           r"|\d(?:\s*,|\s+(?:and|or|&))\s+$")  # "ElementTree 1.3 and lxml 2.0": a list of APIs


_PROSE_AFTER = re.compile(r"(?i)\s*(?:and|or)\s+(?:greater|later|newer|higher|above|up|earlier|older|below|lower)\b|\s*\+(?!\w)"
                          r"|\s+(?:removed|added|introduced|deprecated|dropped|changed|fixed)\b"  # changelog prose
                          # (release notes: "GNOME Calls 41.1 release brings updated translations", in the AppStream
                          # metainfo a program compiles in, describe past releases)
                          r"|\s+release\s+(?:brings|adds|includes|contains|fixes|features|is|was|has)\b"
                          r"|\s+(?:to|through|thru)\s+v?\d")  # a range: "libisofs-1.2.4 to 1.2.8 had a bug"


_RCS_ID = re.compile(r"\$\w+: [^$]*,v \d")


_QML_IMPORT = re.compile(r"(?:^|[\s;{])import\s+[\w.]*$")


_QMLDIR_ENTRY = re.compile(r"[ \t]+[\w./-]+\.(?:qml|m?js)(?![\w])")


_WHAT_VERSION = re.compile(r"(?<![\w.])v?(\d+\.\d+(?:\.\d+){0,3}(?:-?(?:rc|alpha|beta|pre)\d*|p\d+)?)(?![\w.])")


# loopback, link-local, private and multicast prefixes: no real four-part release starts so (Windows' 10.0.x.y
# and usb_moded's 0.86.0.68 do, so 10 and 0 count only with a range, prefix length or port after them)
_ADDRESS_QUAD = re.compile(r"(?:127|169|172|192|224|255)\.\d{1,3}\.\d{1,3}\.\d{1,3}")


_NEEDED_SERIES = re.compile(r"lib[a-z_+]*?[a-z](?:(\d+\.\d+)|(\d)(\d))\.so(?:\.|$)")


def _needed_series(so: str) -> str | None:
    """The release series a linked library's name carries: libpng16.so.16 is libpng 1.6, liblua5.4.so is
    Lua 5.4 (one digit, libxml2.so.2, names no series)."""
    m = _NEEDED_SERIES.fullmatch(so) or _NEEDED_SERIES.match(so)
    if not m:
        return None
    return m.group(1) or f"{m.group(2)}.{m.group(3)}"


def _not_a_release(v: str | None, after: str = "") -> bool:
    """A number that reads as a release but is not one: "0.0.0" (an unpublished crate's or a Go (devel)
    module's placeholder), or an IPv4 address in a usage text ("127.0.0.1", "192.168.1.25-137")."""
    if not v:
        return False
    v = v.lstrip("vV")
    if re.fullmatch(r"0(?:\.0)+", v):
        return True
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", v) and (_ADDRESS_QUAD.fullmatch(v) or after in ("-", "/", ":")):
        return True
    # an IEEE 802 standard ("802.1x" among iwlist's authentication suites, "802.11")
    if re.fullmatch(r"802\.\d{1,2}[a-zA-Z]{0,2}", v):
        return True
    # an "always newer" placeholder (gettext-tiny's msgfmt claims GNU gettext "99.9999.9999")
    if re.fullmatch(r"9+(?:\.9+)+", v) and v.count("9") >= 6:
        return True
    return False


_VERSION_ETC = re.compile(r"%s \((?:GNU )?%s\) %s\n?")


class ReleaseReaders:
    """`Composer` methods that read a component's release from its own files (moved unchanged)."""

    @staticmethod
    def _guess_version(label: str, strs: list[str]) -> str | None:
        if not label or len(label) < 3 or label.lower() in _PROTOCOL_NAMES:
            return None  # a program named after its protocol (apt's methods/http): "HTTP/1.1" is the protocol's
        # the version may carry a release suffix (1.2.3a, 1.2-rc1, 9.6p1) but not a file extension
        # ("libpython3.12.so" names a file, not version "3.12.so"); a development build's ".git" suffix
        # ("collectd 5.12.0.git") is no extension
        # ("acmethumb version: 2.2.3", "acmetop, version 0.17", 'This is acme2text, version "2.2.3"')
        # a hyphenated program name is written with a space in its banner ("claws-mail": "Claws Mail 4.3.1")
        spaced = re.escape(label).replace(r"\-", r"[\s_-]")
        # ("nm-acme-service (version 1.3.2) starting", and a project named in parentheses the GNU way:
        # "jsvc (Apache Commons Daemon) 1.6.1", "acme_command (ACME) 4.2.0")
        # ("Trick or Treat Daemon (totd) version 1.5.3": the program's short name in parentheses after its long one)
        pat = re.compile(rf"(?i)\b{spaced}(?:[\s_/-]*|,\s(?=version)|\s\((?=version\s)|\s\([A-Za-z][A-Za-z .&+-]{{1,40}}\)\s|(?<=\({spaced})\)\s(?=version\s))"
                         rf"(?:version:?\s*\"?|v)?"
                         rf"(\d+\.\d+(?:\.\d+){{0,3}}(?:-?(?:rc|alpha|beta|pre)\d*|p\d+|[a-z])?)"
                         rf"(?!(?!\.git(?![a-z0-9]))\.?[a-z0-9])")
        first = label.split("-", 1)[0].lower()
        for s in strs[:200000]:
            if first in s.lower():
                if _SYMVER_NODE.match(s):  # an ELF symbol-version node (LIBSELINUX_1.0, GLIB_2.0), not a release
                    continue
                if "\x1b" in s:  # a coloured banner: "\x1b[1;36macmetest version 1.10.0"
                    s = _ANSI_ESCAPE.sub("", s)
                elif s.startswith("[") and _ANSI_RESIDUE.match(s):
                    s = _ANSI_RESIDUE.sub("", s)  # ... whose escape byte the strings split off: "[1;36macmetest ..."
                for m in pat.finditer(s):
                    # prose about other releases: "only supported in Python 3.6 and greater", "post GDB 6.8"
                    if _PROSE_BEFORE.search(s, 0, m.start()) or _PROSE_AFTER.match(s, m.end()):
                        continue
                    # a QML import ("import org.kde.filelight 1.0"): the module's API version, not a release
                    if _QML_IMPORT.search(s, 0, m.start()):
                        continue
                    # ... or a qmldir type entry ("Iconexplorer 254.0 Iconexplorer.qml": Qt's any-version
                    # marker for a module type), not a release
                    if _QMLDIR_ENTRY.match(s, m.end()):
                        continue
                    # a hidden config directory's series (".liferea_1.4"), not the release
                    if s[m.start() - 1:m.start()] == ".":
                        continue
                    # an example value in a command's help ('/account set me clientid "Acme 0.42 (Dev)"')
                    if re.search(r"(?i)\bset\b[^\"]*\"$", s[:m.start()]):
                        continue
                    # a path component ("lib/python2.5/site-packages", "include/glib-2.0/") or an API series
                    # glued to the name ("gstreamer-1.0", "libapt-pkg6.0"), not a release
                    if s[m.start() - 1:m.start()] == "/" or s[m.end():m.end() + 1] == "/":
                        continue
                    if re.fullmatch(r"\d+\.0", m.group(1)) and s[m.start(1) - 1:m.start(1)] != " ":
                        continue
                    # a string that is only the name glued to a two-part number ("vte-2.91", the program
                    # installed under its API series) names the series -- when the series names other things
                    # too ("libvte-2.91.so.0", "vte-2.91.debug"); fio's lone "fio-3.34" is its release
                    if re.fullmatch(r"\d+\.\d+", m.group(1)) and s[m.start(1) - 1:m.start(1)] == "-" \
                            and m.start() == 0 and m.end() == len(s):
                        glued = re.compile(re.escape(s) + r"[./_-]")
                        if any(glued.search(o) for o in strs[:200000] if s in o and o != s):
                            continue
                    # "name/X.Y" that the program writes as a line or expects quoted is a file format's header
                    # (masscan's 'expeced "masscan/1.1"' and "masscan/1.1\ns:%u\n"), not the release
                    if re.fullmatch(r"\d+\.\d+", m.group(1)) and s[m.start(1) - 1:m.start(1)] == "/":
                        tok = s[m.start():m.end()]
                        if any(o != s and (f'"{tok}"' in o or (f"{tok}\n" in o and "%" in o)) for o in strs[:200000]
                               if tok in o):
                            continue
                    if _not_a_release(m.group(1), s[m.end(1):m.end(1) + 1]):
                        continue  # "iaxmodem 127.0.0.1", "nbtscan 192.168.1.25-137": an address
                    # an 8-byte immediate in x86-64 code ("butt 1.4" loaded by movabs) read on into the next
                    # instruction's REX prefix (0x48 "H", 0x49 "I", 0x4c "L"): "butt 1.4H" is a split banner
                    if m.group(1)[-1] in "HIL" and (m.end(1) - 1) % 8 == 0:
                        continue
                    return m.group(1)
        # the program's own versioned install directory: "/usr/share/groff/1.23.0/font"
        # (or a Haskell package's, which Cabal's Paths module compiles in: "/usr/lib/x86_64-linux-ghc-9.8.2/
        # alex-3.5.0.0-<unit hash>-alex", "/usr/libexec/x86_64-linux-ghc-9.8.2/alex-3.5.0.0")
        own_dir = re.compile(rf"/(?:share|lib|lib64|libexec)/{re.escape(label)}/(\d+\.\d+(?:\.\d+)?)(?=[/:]|$)"
                             rf"|/(?:share|lib|lib64|libexec)/[\w.-]+-ghc-[\d.]+/{re.escape(label)}-(\d+(?:\.\d+){{1,3}})"
                             rf"(?:-[A-Za-z0-9]{{16,}}(?:-[\w-]+)?)?$")
        for s in strs[:200000]:
            if "/" in s and label in s:
                m = own_dir.search(s)
                if m:
                    return m.group(1) or m.group(2)
        # the distribution's build directory of the program's own package, named for it: Alpine's
        # "/aports/community/gnome-tour/src/gnome-tour-48.1/" (an aport's other unpacked sources are named
        # otherwise; "j4-dmenu-desktop-r3.2" tags its releases with an "r")
        aport = re.compile(rf"/aports/(?:main|community|testing)/{re.escape(label)}/src/(?i:{re.escape(label)})"
                           rf"[-_][vr]?(\d+(?:\.\d+){{1,3}}[a-z]?)(?=[/~+]|$)")
        rels = {m.group(1) for s in strs[:200000] if "/aports/" in s for m in aport.finditer(s)}
        if len(rels) == 1:
            return rels.pop()
        # an SCCS what-string ("@(#)acmed build 4.2.1 (2026-10-01)") that names the program: the first
        # release after the name
        name_rx = re.compile(rf"(?i)(?<![\w.-]){re.escape(label)}(?![\w.-])")
        for s in strs[:200000]:
            if s.startswith("@(#)") and not _RCS_ID.search(s):  # "$File: file.c,v 1.215": a file revision
                m = name_rx.search(s)
                v = _WHAT_VERSION.search(s, m.end()) if m else None
                if v:
                    return v.group(1)
        # the program's own source tree in a __FILE__ path: "czmq-4.2.1/src/zactor.c" (not a header include
        # directory named by an API series, "include/glib-2.0/glib/gtypes.h")
        tree = re.compile(rf"(?i)(?:^|/)(?<!include/){re.escape(label)}-(\d+\.\d+(?:\.\d+){{0,3}}[a-z]?)"
                          rf"/(?:[\w.+-]+/)*[\w.+-]+\.(?:c|cc|cpp|cxx|h|hh|hpp|rs|go|s|S)$")
        for s in strs[:200000]:
            # (a Cargo registry's sources are dependencies: "registry/src/index.crates.io-*/comrak-0.54.0/src/..."
            # in comrak.abi3.so is the comrak crate the Python binding wraps)
            if label.lower() in s.lower() and "/" in s and "/registry/src/" not in s:
                m = tree.search(s)
                if m and not re.fullmatch(r"\d+\.0", m.group(1)):
                    return m.group(1)
        return None

    def _own_format_release(self, n: Node, labels: list[str], own_project: bool = False,
                            tool_labels: set[str] | frozenset = frozenset()) -> str | None:
        """_release_by_own_format over the file's C strings (NUL-terminated, newlines kept, 3+ characters),
        for the first label that gives one."""
        if n.fmt != "elf" or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        cstrs: list[tuple[int, int, str]] = [(m.start(), m.end(), m.group().decode("utf-8", "replace"))
                                             for m in _C_STRING.finditer(data)]
        # (a longer one only when its first line is a name and a version slot: "Xsct (%s)\nUsage: ..." opening
        # a long usage text)
        long_heads = [(m.start(), m.end(), m.group().decode("utf-8", "replace"))
                      for m in _LONG_HEAD_FORMAT.finditer(data) if m.end() - m.start() > 400]
        if long_heads:
            cstrs = sorted(cstrs + long_heads)
        # a plugin keeps its own name beside its host's version (exim's lookups/passwd.so: "passwd", "4.98")
        plugin = bool(re.search(r"\.so(?:\.[\d.]+)?$", n.path))
        needed = [x.lower() for x in (self.facts.elf(n) or {}).get("needed") or ()]
        linked = {r for so in needed for r in self._linked_releases().get(so, ())}
        wide: list[tuple[int, int, str]] | None = None
        kde = any(so.startswith(("libkf5", "libkf6")) for so in needed)
        for label in labels:
            if own_project or not self._links_project(n, label):
                v = self._release_by_own_format(label, cstrs, data, name_constant=not plugin, linked=linked,
                                                tool=label in tool_labels)
                if v and kde:
                    v = _gear_release(v)
                # a bare "2.0" that is the API series of a library the file links (libglib-2.0.so.0: GLib's
                # typelib namespace version in libgirepository) is that series, not the file's release
                if v and re.fullmatch(r"\d+\.0", v) and any(f"-{v}." in so for so in needed):
                    return None
                # a Qt program that prints the Qt it was compiled with ("Compiled with Qt %1 (using %2)") stores
                # QT_VERSION_STR ("5.15.7") among its about-box literals: a release of the linked Qt's major is Qt's
                if v and any(so.startswith(f"libqt{v.split('.', 1)[0]}core.so") for so in needed) \
                        and _QT_VERSION_FORMAT.search(data):
                    return None
                if v:
                    return v
                # a Qt 6 program's about data is QStringLiteral text, stored as UTF-16: kcalc keeps "25.04.2"
                # beside "kcalc", kate beside "org.kde.kate" -- the same identity layout, in wide strings
                if label not in tool_labels:
                    if wide is None:
                        wide = [(m.start(), m.end(), m.group().decode("utf-16-le"))
                                for m in _WIDE_C_STRING.finditer(data)]
                    if wide:
                        rels = _wide_about_releases(label.lower(), wide, data, bare_name=not plugin)
                        if len(rels) == 1:
                            return _gear_release(rels.pop()) if kde else rels.pop()
        # a KDE Gear program's about data states the Gear release as a QStringLiteral of its own ("25.04.2"), or
        # after the app's own version (KDE PIM's "6.4.2 (25.04.2)"); the file's only such string is its release
        if kde and labels:
            if wide is None:
                wide = [(m.start(), m.end(), m.group().decode("utf-16-le")) for m in _WIDE_C_STRING.finditer(data)]
            gear = {m.group(1) or m.group(2) for w in wide for m in [_GEAR_STRING.fullmatch(w[2])] if m}
            if len(gear) == 1:
                return gear.pop()
        return None

    def _rust_author_release(self, n: Node) -> str | None:
        """A Rust program's command-line metadata (clap's author and version, from CARGO_PKG_AUTHORS and
        CARGO_PKG_VERSION) stored back to back in its read-only data: "... <orhun@archlinux.org>0.4.4get-..." -- the
        package's release, when it is the only one so stored."""
        if n.fmt != "elf" or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        if b"/.cargo/registry/" not in data and b"rust_panic" not in data:
            return None
        # (a PyO3 extension module's attribute name packed beside its value: "unpackb__version__1.13.1Msgpack...")
        rels = {m.group(1).decode() for m in _PYO3_VERSION.finditer(data)}
        if not rels:
            rels = {m.group(1).decode() for m in _RUST_AUTHOR_RELEASE.finditer(data)}
        if not rels:
            # (the version first, then the author: "...openapi-tui0.10.2Hamed Zaghaghi <hamed@...>")
            rels = {m.group(1).decode() for m in _RUST_RELEASE_AUTHOR.finditer(data)}
        if not rels:
            # (no author: the version runs straight into clap's about text, "...Cli0.20.4Static site generator")
            rels = {m.group(1).decode() for m in _RUST_ABOUT_RELEASE.finditer(data)}
        return rels.pop() if len(rels) == 1 else None

    def _real_name_release(self, n: Node) -> str | None:
        """A shared library whose real name carries a release (libGLEW.so.2.2.0) and which also stores that
        release as a string of its own: the two agree, so it is the library's release and not a libtool
        interface number (libnetfilter_acct.so.1.0.0 stores no "1.0.0")."""
        m = re.search(r"\.so\.(\d+\.\d+(?:\.\d+){0,2})$", n.path)
        parent = n.path.rsplit("/", 2)[-2].lower() if n.path.count("/") >= 2 else ""
        # a Debian multiarch directory's real names are ABI numbers, and libapt-pkg.so.6.0.0 stores "6.0.0"
        # for its ABI check
        if n.fmt != "elf" or not m or re.fullmatch(r"[01](?:\.0)+", m.group(1)) or _MULTIARCH_DIR.match(parent) \
                or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        rel = re.escape(m.group(1).encode())
        if b"\x00" + m.group(1).encode() + b"\x00" not in data:
            return None
        # stored beside another release ("0.5.0" "0.2.2" in libjaylink.so.0.2.2: the package's release, then
        # the library's interface version that its real name also carries): the real name's number is the ABI's
        if re.search(rb"\x00\d+\.\d+(?:\.\d+){0,2}\x00{1,8}" + rel + rb"\x00|\x00" + rel + rb"\x00{1,8}\d+\.\d+(?:\.\d+){0,2}\x00",
                     data):
            return None
        return m.group(1)

    def _qt_plugin_release(self, n: Node) -> str | None:
        """A Qt 6 plugin's metadata (CBOR after the "QTMETADATA" marker) with the project's release under
        "Version": KDE's KPlugin block ("Version": "25.04.2"), a Designer plugin's ("Vendor", "Version")."""
        if n.fmt != "elf" or not re.search(r"\.so(?:\.\d+)*$", n.path) or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        # (Qt 6.3+ on ELF keeps it in a note owned by "qt-project!"; earlier, after a "QTMETADATA" string)
        at = data.find(b"qt-project!\x00")
        if at < 0:
            at = data.find(b"QTMETADATA")
        if at < 0:
            return None
        found = {m.group(2).decode() for m in _QT_META_VERSION.finditer(data, at, at + 65536)
                 if len(m.group(2)) == m.group(1)[0] - 0x60}
        if len(found) != 1:
            return None
        v = found.pop()
        needed = [x.lower() for x in (self.facts.elf(n) or {}).get("needed") or ()]
        return _gear_release(v) if any(so.startswith(("libkf5", "libkf6")) for so in needed) else v

    def _metainfo_release(self, n: Node, labels: list[str]) -> str | None:
        """The AppStream metainfo a program compiles into its resources: the first ``<release version=...>``
        of the document whose ``<id>`` names the program (org.sigxcpu.Livi for livi, org.gnome.Usage for
        gnome-usage)."""
        if n.fmt != "elf" or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        if b"<releases>" not in data:
            return None
        keys = {re.sub(r"[^a-z0-9]", "", lab.lower()) for lab in labels}
        found = set()
        for m in _METAINFO_RELEASES.finditer(data):
            start = data.rfind(b"\x00", max(0, m.start() - 65536), m.start())
            doc = data[start + 1:m.start()]
            # (older metainfo ids end in ".desktop": org.gnome.Polari.desktop is Polari's)
            ids = [re.sub(r"[^a-z0-9]", "", re.sub(rb"\.desktop$", b"", i).rsplit(b".", 1)[-1]
                          .decode("ascii", "replace").lower())
                   for i in re.findall(rb"<id>([\w.-]{3,100})</id>", doc)]
            if any(len(i) >= 4 and any(k == i or k.endswith(i) for k in keys) for i in ids):
                found.add(m.group(1).decode())
        return found.pop() if len(found) == 1 else None

    def _xorg_module_release(self, n: Node) -> str | None:
        """An X.org server module's XF86ModuleVersionInfo: after the two MODINFOSTRING magic words and the
        server ABI word, the module's own major, minor (one byte each) and patch level (two bytes): a driver's
        release (savage_drv.so 2.4.1). Only drivers: the server's other modules number themselves (libglx.so
        1.0.0, libexa.so 2.6.0), not the server's release."""
        if n.fmt != "elf" or not re.search(r"/modules/(?:drivers|input)/[^/]+_drv\.so$", n.path) \
                or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        found = set()
        for magic, order in ((b"\xc5\xfd\x23\xef\x3a\x02\xdc\x10", "<"), (b"\xef\x23\xfd\xc5\x10\xdc\x02\x3a", ">")):
            at = data.find(magic)
            while at >= 0 and len(found) < 2:
                if at + 16 <= len(data):
                    major, minor, patch = struct.unpack_from(order + "BBH", data, at + 12)
                    if major or minor or patch:
                        found.add(f"{major}.{minor}.{patch}")
                at = data.find(magic, at + 8)
        return found.pop() if len(found) == 1 else None

    def _version_function_release(self, n: Node, labels: list[str]) -> str | None:
        """A shared library that exports its own version call (dvdnav_version, gsasl_check_version,
        cdio_version_string, avifVersion) and stores a single release: the string that call returns."""
        if n.fmt != "elf" or not re.search(r"\.so(?:\.\d+)*$", n.path) or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        stems = {re.sub(r"^lib", "", _norm(x)) for x in labels if x}
        stems = {s for s in stems if len(s) >= 3}
        syms = (self.facts.elf(n) or {}).get("defined_symbols") or ()
        own = other = False
        for sym in syms:
            m = _VERSION_CALL.fullmatch(sym)
            # a call that returns the library's interface number (gpm's Gpm_GetLibVersion: "2.1.0" for
            # libgpm.so.2.1.0, release 1.20.7) is no release
            if m and not _ABI_VERSION_CALL.search(sym):
                pre = re.sub(r"^lib", "", _norm(m.group(1)))
                # (a longer name glued on is another component's call: libsass exports sass2scss_version,
                # the bundled converter's "1.1.1")
                raw = re.sub(r"^lib", "", m.group(1).lower())
                if pre and any(s.startswith(pre) or (raw.startswith(s) and raw[len(s):len(s) + 1] in ("", "_"))
                               for s in stems):
                    own = True
                elif pre and len(pre) >= 4 and any(pre.startswith(s) for s in stems):
                    other = True
        # ... whose lone stored release may be that component's, not the library's
        if other:
            return None
        if not own:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        from ..inputs import lone_release_bytes
        # a pre-release that spells the real name's numbers ("0.99.beta20" in libcaca.so.0.99.20): that one
        rn_nums = re.search(r"\.so\.(\d+(?:\.\d+){2,})$", n.path)
        if rn_nums:
            want = rn_nums.group(1).split(".")
            for mm in re.finditer(rb"(?<=\x00)v?(\d+(?:\.[a-z]*\d+){2,})(?=\x00)", data):
                s = mm.group(1).decode()
                if re.search(r"[a-z]", s) and re.findall(r"\d+", s) == want and _PRE_RELEASE_WORD.search(s):
                    return s
        rel = lone_release_bytes(data)
        # a bare "1.0" is more often a format or protocol version than a release (libglib holds one)
        if not rel or not _STANDALONE_RELEASE.fullmatch(rel) or _not_a_release(rel) or re.fullmatch(r"\d\.0", rel):
            return None
        # a shader or table float ("127.9961" in libFNA3D's GLSL source), not the library's release
        if re.fullmatch(r"\d+\.\d{4,}", rel):
            return None
        # a real name in GNOME libtool numbering (libglib-2.0.so.0.8400.4 is 2.84.4) must agree
        from ..inputs import realname_encodes
        base = n.path.rsplit("/", 1)[-1]
        rn = re.search(r"\.so\.\d+\.(\d+)(?:\.\d+)?$", base)
        if rn and int(rn.group(1)) >= 100 and not realname_encodes(base, rel):
            return None
        needed = [x.lower() for x in (self.facts.elf(n) or {}).get("needed") or ()]
        if any(rel in self._linked_releases().get(so, ()) for so in needed):
            return None  # a linked library's header constant (zlib's "1.2.13")
        # ... of a release in the series a linked library's name carries (libpng16.so.16: libsox passes
        # libpng's header "1.6.47" to png_create_write_struct), whatever release the image itself holds
        if any(rel.startswith(s + ".") for so in needed for s in [_needed_series(so)] if s):
            return None
        # ... or a call that takes the callee's header release (libffms2 passes zlib's "1.3.2" to inflateInit_):
        # with one imported, a lone release proves nothing
        # (imported: zlib and libpng define them)
        if any(c not in syms and b"\x00" + c.encode() + b"\x00" in data for c in _VERSION_CHECKED_CALLS):
            return None
        # the value of a named field the library writes ("ScriptType" "4.00" in libass, the subtitle format's
        # script version), not the release
        for fm in re.finditer(rb"([A-Z][a-z]+(?:[A-Z][a-z]+)+):?\x00{1,8}" + re.escape(rel.encode()) + rb"\x00", data):
            if b"Version" not in fm.group(1) and b"Release" not in fm.group(1):
                return None
        return rel

    def _perl_xs_modules(self) -> dict[str, dict[str, Node]]:
        """Perl library tree (the path before /auto/) -> the XS modules it holds (Encode, Encode::CN) -> the
        module's XS file."""
        if getattr(self, "_perl_xs_cache", None) is None:
            out: dict[str, dict[str, Node]] = {}
            for x in self.view.leaf_files():
                m = _PERL_XS_PATH.search(x.path)
                if m:
                    out.setdefault(x.path[:m.start()], {}).setdefault(
                        m.group(0)[len("/auto/"):].rsplit("/", 1)[0].replace("/", "::"), x)
            self._perl_xs_cache = out
        return self._perl_xs_cache

    def _rpm_build(self, n: Node) -> tuple[str, str, str] | None:
        """(version, release, arch) of the RPM build an ELF file's .gnu_debuglink names, if it names one."""
        from ..inputs import parse_rpm_debuglink
        try:
            link = (self.facts.elf(n) or {}).get("debuglink") if self.facts is not None else None
        except Exception:  # noqa: BLE001 - an unreadable file names no build
            return None
        return parse_rpm_debuglink(link, (n.rel or n.path).rsplit("/", 1)[-1]) if link else None

    def _perl_xs_version(self, n: Node) -> str | None:
        """A Perl XS module (auto/Text/CharWidth/CharWidth.so) checks its own XS_VERSION against the .pm at
        load time: the version string sits right before the perl API version it was built for ("0.04",
        "v5.40.0"), two adjacent C strings."""
        if n.fmt != "elf" or not _PERL_XS_PATH.search(n.path) or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        # (a dotted-decimal XS_VERSION is written with its "v": "v0.910.0" is release 0.910.0)
        found = {m.group(1).decode("ascii").lstrip("v") for m in _PERL_XS_VERSION.finditer(data)}
        return found.pop() if len(found) == 1 else None

    def _php_ext_version(self, n: Node) -> str | None:
        """A PHP extension's zend_module_entry holds its version right before the build ID PHP checks at load
        time ("8.3.37", "API20230831,NTS"): PHP's release for a bundled extension (gd.so), the extension's own
        for a PECL one (imagick.so's "3.7.0")."""
        if n.fmt != "elf" or not _PHP_EXT_PATH.search(n.path) or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        found = {m.group(1).decode("ascii") for m in _PHP_EXT_VERSION.finditer(data)}
        return found.pop() if len(found) == 1 else None

    def _linked_releases(self) -> dict[str, set[str]]:
        """soname -> the releases its real names in the image carry (libz.so.1 -> {"1.2.13"} from
        libz.so.1.2.13). A program linking it carries that number as the library's header constant."""
        if getattr(self, "_linked_rel_cache", None) is None:
            out: dict[str, set[str]] = {}
            for n in self.view.leaf_files():
                base = n.path.rsplit("/", 1)[-1].lower()
                m = re.match(r"^(.+?\.so\.\d+)\.(\d+(?:\.\d+)*)$", base)
                if m:
                    major = m.group(1).rsplit(".", 1)[-1]
                    out.setdefault(m.group(1), set()).update({f"{major}.{m.group(2)}", m.group(2)})
            self._linked_rel_cache = out
        return self._linked_rel_cache

    @staticmethod
    def _release_by_format_line(adjacent, cstrs, found, i, low, name_constant, s, tokened, tool) -> None:
        """One string's formats that print a release (a bare slot, a version slot, a product token): the releases shown beside it go into found."""
        # (a first line that is only the name and the slot: "\nGWSocket - %s\n\n", "Xsct (%s)\nUsage: ...", which
        # may open a long usage text)
        first = s.strip().split("\n", 1)[0]
        head = re.fullmatch(r"%s(?: -)? (?:%%s|\(%%s\))" % re.escape(low), first, re.I) \
            if "%s" in s else None
        # (or a first line headed by the name that ends in a version slot, opening the usage text:
        # "fprobe: a NetFlow probe. Version %s\nUsage: fprobe [options] ...")
        headed = "%s" in s and len(first) < 120 and bool(re.fullmatch(
            r"\W*%s(?::|\s+-)\s[^%%]*\b[Vv](?:ersion:?\s*)?%%s\.?" % re.escape(low), first, re.I))
        if "%s" not in s or (len(s) > 400 and not head and not headed):
            return
        # "%s 1.9.2": the whole format is the program's name and its release written in
        # (or opening a longer text: "%s 0.16.2\nCopyright (c) 2016-2021 ...")
        # (not a member tool's: netpbm's fiascotopnm prints FIASCO's own "%s 1.0")
        lit = re.match(r"%s:? v?(\d+\.\d+(?:\.\d+){0,2}[a-z]?)(?:\n|$)", s) if name_constant and not tool else None
        if lit and lit.group(1).strip("0."):
            found.add(lit.group(1))
            return
        lit = _LITERAL_OWN_RELEASE.search(s)
        if lit and lit.group(1).strip("0."):
            found.add(lit.group(1))
            return
        # "%s from %s %s\n" (iputils: "arping from iputils 20211215"): the program's name, its package and the
        # package's release, stored side by side just before the format
        if re.fullmatch(r"%s from %s %s\n?", s) and i >= 3:
            run = cstrs[i - 3:i + 1]
            if all(adjacent(a, b) for a, b in zip(run, run[1:])) and run[2][2].strip().lower() == low \
                    and re.fullmatch(r"[A-Za-z][\w+.-]{1,40}", run[1][2]):
                rel = _neighbour_release(run[0][2])
                if rel:
                    found.add(rel)
            return
        # gnulib's version_etc: "%s (GNU %s) %s\n" ("csv2rec (GNU recutils) 1.9") beside the release it is given
        # "t1ascii (LCDF t1utils) %s\n": a tool's banner naming its package in parentheses; "sassc: %s\n"
        # (the program's name labelling the line, its release beside)
        # (and "fbgrab - takes screenshots using the framebuffer, v%s\n": headed by the name, a "v%s" slot)
        # (and a first line that is only the name and the slot: "head")
        # (the tool's name may be a slot too: harfbuzz's "%s (HarfBuzz) %s\n" beside "15.2.0")
        if name_constant and (re.fullmatch(r"(?:[\w.+-]+|%%s) \((?:[\w.+-]+ )*%s\) %%s\n?" % re.escape(low), s,
                                           re.I)
                              or re.fullmatch(r"%s: %%s\n?" % re.escape(low), s, re.I) or head
                              or (re.match(r"\W*%s(?::|,|\s+-)\s" % re.escape(low), s, re.I)
                                  and re.search(r"[\s,(]v%s(?![\w%])", s) and s.count("%") == 1)):
            for j in (i - 1, i + 1):
                if 0 <= j < len(cstrs):
                    o = cstrs[j]
                    rel = _neighbour_release(o[2], v_prefix=bool(head))  # ("v2.4" beside "RTMPDump %s")
                    if (adjacent(o, cstrs[i]) if j < i else adjacent(cstrs[i], o)) and rel and not tokened(j):
                        found.add(rel)
            return
        if _VERSION_ETC.fullmatch(s) and name_constant:
            for j in (i - 1, i + 1):
                if 0 <= j < len(cstrs):
                    o = cstrs[j]
                    rel = _neighbour_release(o[2])
                    if (adjacent(o, cstrs[i]) if j < i else adjacent(cstrs[i], o)) and rel and not tokened(j):
                        found.add(rel)
            return
        slot = _OWN_VERSION_SLOT.search(s)
        if slot is None:
            return
        # a nameless version line commented into a file the program writes ("# Version %s\n" beside "0.4"
        # after "# FGFS Scenery\n") is that file format's version
        if s.startswith("#") and not (slot.group("who") or slot.group("who2") or slot.group("who3")):
            return
        # "%s version %s (ICU version %s)": a later slot names the project, so the stored release beside the
        # format is the tool's own number (derb's "1.1"), not the project's
        # (for one member program's name, a later slot naming anything means the format tells the tool's
        # number from the project's: derb in ICU's tools)
        if (slot.group("who") or slot.group("who2") or "").lower() != low and any(
                (w := (m.group("who") or m.group("who2") or m.group("who3") or "").lower()) == low
                or (tool and w and w != "%s")
                for m in _OWN_VERSION_SLOT.finditer(s, slot.end())):
            return
        lab = _LABELLED_LINE.match(s)
        if lab and lab.end() <= slot.start() + 1 and lab.group(1).lower() not in _VERSION_WORDS \
                and lab.group(1).lower() != low:
            return  # mutt's "System: %s %s" (uname) and "ncurses: %s": another thing's release
        if slot.group("who3") is not None:  # a product token ("ChaosVPN/%s") must be the program's own name
            if low not in slot.group("who3").lower():
                return
        else:
            who = (slot.group("who") or slot.group("who2") or "").lower()
            # "Joe's Own Editor v%s": the word before the slot is not the name, but the format opens with it
            # (only for "<words> v%s"; "acmectl uses zlib version %s" names zlib's version)
            # (or the format is headed by the name: "fprobe: a NetFlow probe. Version %s")
            if who and who != "%s" and not (low in who or who in low) \
                    and not (slot.group("who2") and re.search(r"^\W*%s(?![\w-])" % re.escape(low),
                                                              s[:slot.start("who2")], re.I)) \
                    and not re.match(r"\W*%s(?::|\s+-)\s" % re.escape(low), s, re.I):
                return
            # a nameless "Version: %s\n" among header formats ("User-Agent: %s/%s\n") is a message header
            # (an abuse report's "Version: 0.1"), not the program's banner
            if not who and any(_HEADER_FORMAT.match(cstrs[k][2]) for k in range(max(0, i - 2), i + 3)
                               if k != i and k < len(cstrs)):
                return
            # ... or beside a format printing another thing's version: fig2dev's Gerber driver writes
            # "Version: %s" and "Driver version: %s" around its "0.1.1"
            if not who and any((fv := re.match(r"\s*([A-Za-z][\w .+-]{0,40}?)\s+[Vv]ersion:?\s*%s", cstrs[k][2]))
                               and not _subject_names(fv.group(1), low)
                               for k in range(max(0, i - 2), i + 3) if k != i and k < len(cstrs)):
                return
            # "version: %s from %s (%s)": a helper's own number within another package's release
            # (keyutils' key.dns_resolver says 1.0 "from keyutils-1.6.3")
            if not who and re.match(r"\s*from\s+%s", s[slot.end():]):
                return
            # "VER %s [%s-%s %s (%s)]\r\n": a CRLF-ended line is a protocol message sent to a server (ez-ipupdate's
            # "1.0" beside it is the protocol's version), not the program's banner
            if not who and s.endswith("\r\n"):
                return
        for j in (i - 1, i + 1):
            if not 0 <= j < len(cstrs):
                continue
            o = cstrs[j]
            # ("v2.4" beside "RTMPDump %s": the release as printed)
            rel = _neighbour_release(o[2], v_prefix=True)
            if (adjacent(o, cstrs[i]) if j < i else adjacent(cstrs[i], o)) and rel and not tokened(j):
                found.add(rel)


    @staticmethod
    def _option_releases(i: int, s: str, cstrs: list[tuple[int, int, str]], data: bytes, adjacent, tokened
                         ) -> set[str]:
        """The releases stored right beside a "--version" option string (the release it prints)."""
        out: set[str] = set()
        for j in (i - 1, i + 1):
            if not 0 <= j < len(cstrs):
                continue
            o = cstrs[j]
            gap = data[o[1]:cstrs[i][0]] if j < i else data[cstrs[i][1]:o[0]]
            # (a short option, too short for a string of its own, may sit between: "\0-v\0")
            # ("v1.9.0" beside "--version": the release as printed; X servers' "-version" beside
            # "Version 24.1.9")
            vo = re.fullmatch(r"(?i)version:? v?(\S+)", o[2].strip())
            rel = _neighbour_release(vo.group(1) if vo else o[2], v_prefix=True)
            if s == "-version" and not vo:
                continue
            # (a release between two long options, "--version", "6.4.1", "--getconfigfile", is a value
            # in another program's option list: dhcpcd-ui's minimum dhcpcd, not its own release)
            k = j - 1 if j < i else j + 1
            if 0 <= k < len(cstrs) and cstrs[k][2].startswith("--") \
                    and (adjacent(cstrs[k], o) if k < j else adjacent(o, cstrs[k])):
                continue
            if 0 < len(gap) <= 8 and re.fullmatch(rb"\x00+(?:-[A-Za-z]\x00+)?", gap) \
                    and rel and "." in rel and not tokened(j):
                out.add(rel)
        return out

    @staticmethod
    def _release_by_own_format(label: str, cstrs: list[tuple[int, int, str]], data: bytes,
                               name_constant: bool = True, linked: set[str] | frozenset = frozenset(),
                               tool: bool = False) -> str | None:
        """A standalone release string next to the format that prints it: "2.8.5" beside "auditctl version
        %s\\n", "1.12" beside "%s version %s\\n" (the program's name and its release), "5.44" beside
        "%s-%s\\n"; or the release written into the format after the program's name ("%s version 3.0.3\\n").
        A format naming another project's version ("libasound version %s") does not count, and the release
        must be the only one so placed. Neighbours are C strings separated only by alignment padding.
        ``tool``: the label is one member program's name in a project of several, so only a format printing the
        release counts (the tool's name stored beside a number is the tool's own release)."""
        low = label.lower()
        if not low or low in _PROTOCOL_NAMES:
            return None
        found = set()
        named: set[str] = set()
        stated_other = False

        def adjacent(a: tuple[int, int, str], b: tuple[int, int, str]) -> bool:
            return 0 < b[0] - a[1] <= 8 and not data[a[1]:b[0]].strip(b"\x00")

        def tokened(j: int) -> bool:
            # "cpp-httplib/" then "0.15.3": a product token's release, joined at run time into a User-Agent,
            # is that product's (zerotier-one's own is not stored as a string)
            return j > 0 and adjacent(cstrs[j - 1], cstrs[j]) and bool(_PRODUCT_TOKEN.fullmatch(cstrs[j - 1][2])) \
                and cstrs[j - 1][2].lower().rstrip("/v") != low

        own_line = re.compile(r"%s:? (?:version |v)(\d+\.\d+(?:\.\d+){0,2}[a-z]?)(?![\w.])" % re.escape(low),
                              re.I)
        # ("version" itself is often tail-merged into a longer literal ending in it, so no string of its own)
        # (a plugin's own about dialog too: an Xfce panel plugin's "program-name", "1.1.6", "website" -- unlike a
        # lone number beside its name, the dialog's properties describe the plugin itself)
        about_dialog = b"version\x00" in data and sum(c[2] in _ABOUT_DIALOG_PROPS for c in cstrs) >= 2
        ident = set() if tool else _identity_releases(low, cstrs, adjacent, bare_name=name_constant)
        for i, (start, end, s) in enumerate(cstrs):
            if "$" in s:  # positional arguments ("%1$s %2$s\n", for translators) print like "%s %s\n"
                s = _POSITIONAL_ARG.sub("%", s)
            # "at version 3.2.2\nPlease report bugs...": a string opening with the program's name and release
            own = None if tool else own_line.match(s)
            if own and own.group(1).strip("0."):
                found.add(own.group(1))
                continue
            # "44.1" beside "version": a GObject property pair, the program's about dialog
            # (gtk_show_about_dialog (..., "version", VERSION, ...))
            # (the literals of one call are laid out in no fixed order: "copyright", "1.28.0", "program-name" -- any
            # about-dialog property beside a lone release, in a file that sets the dialog's "version")
            # (and a Python extension's module attribute: PyModule_AddStringConstant(m, "__version__", "1.5.1"))
            if (s in _ABOUT_VERSION_PROPS and name_constant) or (s in _ABOUT_DIALOG_PROPS and about_dialog) \
                    or (s == "__version__" and not tool):
                for j in (i - 1, i + 1):
                    if 0 <= j < len(cstrs):
                        o = cstrs[j]
                        # ("v4.3.1" beside bluealsa's D-Bus property "Version")
                        rel = _neighbour_release(o[2], v_prefix=True) if re.fullmatch(r"v?[\d.]+(?:-stable)?", o[2]) else None
                        if (adjacent(o, cstrs[i]) if j < i else adjacent(cstrs[i], o)) \
                                and rel and not re.fullmatch(r"[12]\.0", rel) and not tokened(j):
                            found.add(rel)
                continue
            # "--version" beside "0.4.4": the option and the release it prints (also across its short form:
            # "1.2.0", "-v", "--version")
            if s in ("--version", "-version") and name_constant and not tool:
                found |= ReleaseReaders._option_releases(i, s, cstrs, data, adjacent, tokened)
                continue
            # "clazy version " then "1.15"; "aspcud" then " version " then "1.9.6"; "anytun-controld" then
            # " version 0.3.8": a version word joined at run time to the program's name and its release
            vw = _VERSION_WORD.fullmatch(s.strip()) if name_constant and len(s) < 80 and not tool else None
            if vw:
                who = (vw.group(1) or "").lower()
                named_here = (who == low or low.startswith(who + "-") or who.endswith(" " + low)) if who else \
                    (i > 0 and adjacent(cstrs[i - 1], cstrs[i]) and cstrs[i - 1][2].strip().lower() == low)
                if named_here:
                    rel = vw.group(2)
                    if rel is None and i + 1 < len(cstrs) and adjacent(cstrs[i], cstrs[i + 1]):
                        rel = cstrs[i + 1][2].strip()
                    # (or stored before it: "4.13" then " highlight version ")
                    if not _neighbour_release(rel or "", v_prefix=True) and vw.group(2) is None and who \
                            and i > 0 and adjacent(cstrs[i - 1], cstrs[i]):
                        rel = cstrs[i - 1][2].strip()
                    rel = _neighbour_release(rel or "", v_prefix=True)
                    if rel:
                        named.add(rel)
                        continue
                    if vw.group(2) and re.match(r"\d", vw.group(2)):
                        # "vpnc version 2022-05-17-5c0ea6a3": the program states a release that is no dotted
                        # number, so a lone number elsewhere (libgcrypt's minimum, "1.1.90") is not its own;
                        # a dated snapshot so stated is the release
                        stated_other = True
                        if _SNAPSHOT_RELEASE.fullmatch(vw.group(2)):
                            named.add(vw.group(2))
            # "esniper" beside "2.35.0": the package name and version constants side by side
            # (and "bspwm [-h|-v|-c CONFIG_PATH]": the usage synopsis printed beside the release)
            # (and gnulib's version_etc: "1.9" beside "GNU datamash")
            if s.strip().lower() in (low, "gnu " + low) or s.lower().startswith(low + " [-"):  # ("pdnsutil ")
                if not name_constant or tool:
                    continue
                for j in (i - 1, i + 1):
                    if 0 <= j < len(cstrs):
                        o = cstrs[j]
                        # (a pre-release or a sentence's full stop may follow: "1.5beta7", "1.1.0.")
                        rel = _neighbour_release(o[2])
                        if (adjacent(o, cstrs[i]) if j < i else adjacent(cstrs[i], o)) and rel and not tokened(j):
                            named.add(rel)
                continue
            # "fastd (Fast and Secure Tunnelling Daemon) v23 usage:": the name, what it is, and its release written
            # in (a whole number too, after the "v")
            lit = re.match(r"%s \([^()%%]{3,80}\) v(\d+(?:\.\d+){0,3}[a-z]?)(?=[\s:,]|$)"
                           % re.escape(low), s, re.I) if name_constant and not tool else None
            if lit and lit.group(1).strip("0."):
                found.add(lit.group(1))
                continue
            ReleaseReaders._release_by_format_line(adjacent, cstrs, found, i, low, name_constant, s, tokened, tool)
        # (an address is no release: "IAXmodem" beside "127.0.0.1", the default listen address)
        named = {r for r in named if not _not_a_release(r)}
        found = {r for r in found if not _not_a_release(r)}
        # the program's name stored beside a release outranks formats that print some release
        if len(named) == 1:
            return next(iter(named))
        found |= named
        # "5.2.0" and "2.3.3" on either side of "MOST version %s (S-Lang version %s)\n": the one that is a
        # linked library's release (libslang.so.2.3.3) is that library's
        if len(found) > 1 and found - set(linked):
            found -= set(linked)
        ident = {r for r in ident if not _not_a_release(r) and r not in linked}
        if not found and len(ident) == 1 and not stated_other:
            return next(iter(ident))
        if not found and not ident and name_constant and not tool and not stated_other:
            plain = _plain_version_lines(cstrs, adjacent) - set(linked)
            if len(plain) == 1:
                return next(iter(plain))
        if not found and name_constant and not tool and not stated_other:
            rel = _distant_own_release(low, cstrs, data)
            # a linked library's header constant (zlib's "1.2.13" for inflateInit_ beside libz.so.1.2.13)
            return None if rel in linked else rel
        return next(iter(found)) if len(found) == 1 else None
