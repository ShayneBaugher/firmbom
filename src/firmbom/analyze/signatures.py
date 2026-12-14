"""Signature database: loads the ``data/signatures/`` shards and scans extracted strings.

Each entry has regex ``patterns`` that are searched in single strings. A pattern
may contain a named group ``version``. ``anchors`` are plain substrings: a string
is only tried against an entry when it contains one of them (entries without
anchors are tried on every string). ``file_hints`` are basename substrings used by
detectors to raise confidence. ``requires_version`` drops hits without a version.
"""

from __future__ import annotations

import json
import logging
import os
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from ..core.names import norm
from ..model import ORIGIN_OSS

log = logging.getLogger("firmbom.signatures")

# one JSON list per category (data/signatures/<category>.json), read in file-name order
DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "signatures"
ORIGINS = ("open-source", "proprietary", "unknown")
MAX_TEXT = 200
NEAR = 2
# No generic left word boundary: strings carved from raw firmware often carry a stray printable byte in
# front ("xU-Boot 2022.01", "1OpenSSL 1.1.1"). A pattern that must not match inside another name says so
# itself (curl: not after "<name>-", as in "git2-curl 0.19.0").


def _spdx_lower() -> frozenset[str]:
    from ..core.licenses import SPDX_IDS
    return frozenset(i.lower() for i in SPDX_IDS)


_SPDX: frozenset[str] | None = None


def is_license_id(text: str) -> bool:
    """A whole string that is an SPDX licence identifier ("bzip2-1.0.6", "Python-2.0", "OpenSSL"): licence
    tables (AppStream, SPDX tooling) carry them as data, not as the component's code."""
    global _SPDX
    if _SPDX is None:
        _SPDX = _spdx_lower()
    return text.strip().lower() in _SPDX


YARA_TEXT = "yara: "  # the start of the text of a hit a YARA rule made (see Database.yara_hits)
YARA_DETAIL = "YARA rule match (no release stated)"  # the evidence detail of such a hit without a release


@dataclass(frozen=True)
class Hit:
    sig: str
    version: str | None
    offset: int
    text: str
    # the project's own package banner in a program that links the project's shared library: the program
    # was built from the project's tree (see Signature.own_banner)
    own: bool = False


@dataclass
class Signature:
    id: str
    name: str
    supplier: str | None
    cpe: str | None
    purl_type: str | None
    license: str
    type: str
    category: str | None
    origin: str
    patterns: list[re.Pattern] = field(repr=False)
    anchors: list[str]
    file_hints: list[str]
    requires_version: bool
    markers: list[str] = field(default_factory=list)
    markers_min: int = 2
    exports: list[str] = field(default_factory=list)
    exports_min: int = 3
    # C++ namespaces the component's code defines ("asio", "openvpn::ClientAPI"; counted over global and weak
    # definitions, ``elf_facts["cxx_namespaces"]``): at least ``namespaces_min`` symbols in them identify a header-only
    # or statically linked C++ library whose symbols are weak (COMDAT) copies, which ``exports`` never sees
    namespaces: list[str] = field(default_factory=list)
    namespaces_min: int = 10
    # Release-identifying keys that are not version numbers (a build's source/check-in id): a pattern
    # with a named group ``vkey`` maps it through this table when it has no ``version`` group value.
    version_keys: dict[str, str] = field(default_factory=dict)
    # the project's library real-name number -> its release, from the project's own published table (FreeType's
    # libfreetype.so.6.20.2 is 2.13.3): libtool numbers that follow no rule but are fixed per release
    real_name_releases: dict[str, str] = field(default_factory=dict)
    # Regex fully matching defined symbol names; at least ``exports_min`` distinct matches identify the
    # component. An optional ``version`` group gives the release (ICU renames every API symbol
    # "ucol_open_58"); C++ libraries are matched by their mangled namespace ("_ZN7log4cxx...").
    export_pattern: re.Pattern | None = field(default=None, repr=False)
    # Patterns over a window of neighbouring strings joined by "\n" (the string with the anchor and up to
    # NEAR strings on each side): for programs that keep name and version as separate strings, e.g.
    # GNU tools ("3.10" next to "GNU diffutils", assembled by version_etc at run time).
    near_patterns: list[re.Pattern] = field(default_factory=list, repr=False)
    # how many strings either side of an anchor a near pattern spans (a GStreamer plugin descriptor puts its
    # release four strings before its package name)
    near_window: int = 2
    title: str | None = None  # human-readable product name ("Apache Portable Runtime")
    # Projects this one forked and stays API-compatible with (BoringSSL and LibreSSL keep OpenSSL's
    # OPENSSL_ names and version macro): in a file identified as this project, their hits are this one.
    variant_of: list[str] = field(default_factory=list)
    # the fork keeps its parent's release banner and states its own release there (Redict's server strings are
    # Redis's): the parent's release found in the fork's file is the fork's. BoringSSL's "OpenSSL 1.1.1" is not.
    parent_release: bool = False
    # Patterns tried only in files whose name matches ``file_hints``: a package-name string ("bzip2-1.0.5")
    # that any program may quote identifies the release inside the component's own program or library.
    hint_patterns: list[re.Pattern] = field(default_factory=list, repr=False)
    # File names (full match on the basename) the hint patterns are limited to, where a substring hint is not
    # enough: "libz" is also the start of libzstd.so.1.5.5, whose "1.5.5" is not zlib's release.
    hint_files: list[re.Pattern] = field(default_factory=list, repr=False)
    # File names (full match on the basename) that only this project ships, such as its dynamic loader: a
    # package that owns one and whose own name gives no product (OpenWrt "libc" from "toolchain") is it.
    owner_files: list[re.Pattern] = field(default_factory=list, repr=False)
    # Files the project ships besides the one the signature identifies (its other programs, libraries and
    # plugin modules: e2fsprogs' badblocks, libxml2's xmllint): full match on the file name, or on the path's
    # tail when the pattern has a "/". An otherwise unattributed file joins the project when it was found.
    members: list[re.Pattern] = field(default_factory=list, repr=False)
    # Member patterns (as written in ``members``) the project ships as scripts, never compiled: an ELF file of
    # that name is another project's program (Alpine's C c_rehash from ca-certificates, not OpenSSL's Perl one).
    scripts: list[str] = field(default_factory=list)
    # Strings compiled only from the project's own sources, never its headers (libvorbis's vendor string in
    # info.c): a file holding one carries a copy even when it also links the project's shared library.
    copy_patterns: list[re.Pattern] = field(default_factory=list, repr=False)
    # Regexes fully matching a file's own name, for opaque blobs (encrypted or packed controller firmware, chip
    # patches) whose only identity is the vendor's naming scheme; an optional ``version`` group gives the release.
    name_patterns: list[re.Pattern] = field(default_factory=list, repr=False)
    # Strings the project's headers compile into each program that includes them (a template's type name):
    # matched like ``patterns``; such a sighting says nothing of which release's headers the program used.
    instantiation_patterns: list[re.Pattern] = field(default_factory=list, repr=False)
    # Whole strings that are the project's autoconf PACKAGE_NAME ("GNU coreutils"). GNU programs print
    # "<prog> (<PACKAGE_NAME>) <VERSION>" through gnulib's version_etc, keeping name and release as separate
    # strings far apart; in a file with that format string, the package name identifies the project and
    # the file's only standalone release-shaped string is its version.
    package_strings: list[str] = field(default_factory=list)
    # printf formats (full match) with which the program prints its own release ("lzop %s", "GNU gperf %s");
    # the release itself is the file's only standalone release string
    version_formats: list[re.Pattern] = field(default_factory=list, repr=False)
    # Full match on every release the project prints through its version formats (iproute2's "6.9.0"): a lone
    # string of another shape in the program (tc's "0.1", ip's "802.1q") is not its release
    release_form: re.Pattern | None = field(default=None, repr=False)
    # The version patterns match the project's package banner from its own build configuration (autoconf
    # PACKAGE_STRING, "util-linux 2.39.3"), which no public header carries: a program that holds it and
    # links the project's shared library is one of the project's programs, not merely a user of the library.
    own_banner: bool = False
    # Every hit is the file's own identity: the strings only ever sit in the project's own files (a GStreamer
    # plugin descriptor naming its module's package), so the file is the project's, not a copy inside it.
    own_identity: bool = False
    # Imported functions whose header macros pass the library's header release as a string (zlib's
    # inflateInit_ gets ZLIB_VERSION): a program importing one holds a lone release (full match on
    # ``header_release``) that is the library's, not the program's own.
    header_imports: list[str] = field(default_factory=list)
    header_release: re.Pattern | None = field(default=None, repr=False)
    # Version formats (full match, also in version_formats) whose release is no dotted number, with its shape
    # (full match): iproute2's "ip utility, iproute2-ss%s" prints the snapshot date "111010". The file's only
    # NUL-delimited string of that shape is the release.
    shaped_formats: list[tuple[re.Pattern, re.Pattern]] = field(default_factory=list, repr=False)
    # Signatures of the whole project this one is a part of: in a file where one of them is found, this part's
    # own numbering is not reported beside it (FFmpeg's libavformat "Lavf58.12.100" next to "FFmpeg version 4.0.2")
    superseded_by: list[str] = field(default_factory=list)
    # Names the project took later for the same source tree (PolarSSL became mbed TLS in 2015): a feature fingerprint
    # of the later name in a file that states this project's release is this project's code, read as its successor.
    renamed_to: list[str] = field(default_factory=list)
    # The Linux kernel tree carries its own copy (lib/zlib_inflate, lib/xz, lib/lz4, lib/zstd, lib/lzo): in the
    # kernel image itself the project's version-less markers are the kernel's code, reported with the kernel
    in_kernel_tree: bool = False
    # Patterns too plain to stand alone ("U-Boot 1.1.3", which tools that write U-Boot images also print) that
    # count in a file holding at least ``markers_min`` of the signature's markers (the boot loader's own console
    # messages)
    marker_patterns: list[re.Pattern] = field(default_factory=list, repr=False)
    # Small text files the project installs that state its release (Bitdefender's guster/sav/sav.version holds
    # "1.0.1.396"): path pattern (full match on the path's last components) -> content pattern with a
    # ``version`` group. The release is the project's in the image when its own files are identified there.
    version_files: list[tuple[re.Pattern, re.Pattern]] = field(default_factory=list, repr=False)

    def release_shape(self, format_text: str) -> re.Pattern | None:
        return next((shape for fmt, shape in self.shaped_formats if fmt.fullmatch(format_text)), None)


# gnulib version_etc's format: the file prints "<prog> (<package>) <version>"
VERSION_ETC_FORMAT = "%s (%s) %s"
_LONE_VERSION = re.compile(r"\d+\.\d+(?:\.\d+){0,2}[a-z]?")
# a printf format that prints a version ("version: %s", "%s version %s"): the string stored after it is its argument
_VERSION_FORMAT = re.compile(r"(?i)\bversion\b[^%]{0,8}%s\s*$")


def _str_list(value, key: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise ValueError(f"{key} must be a list of strings")
    return [x for x in value if x]


def _str_map(value, key: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
        raise ValueError(f"{key} must be an object of strings")
    return dict(value)


def _build(entry: dict, problems: list[dict]) -> Signature:
    if not isinstance(entry, dict):
        raise ValueError("entry is not an object")
    for key in ("id", "name", "license", "origin"):
        if key not in entry:
            raise ValueError(f"missing {key}")
    sid = entry["id"]
    if not isinstance(sid, str) or not sid:
        raise ValueError("id must be a non-empty string")
    origin = entry["origin"]
    if origin not in ORIGINS:
        raise ValueError(f"origin {origin!r} not one of {ORIGINS}")
    raw_patterns = _str_list(entry.get("patterns"), "patterns")
    compiled: list[re.Pattern] = []
    for p in raw_patterns:
        try:
            compiled.append(re.compile(p))
        except re.error as exc:
            problems.append({"id": sid, "pattern": p, "error": str(exc)})
    # An entry may identify its component only by markers or exported symbols (libraries without a
    # version banner); it then needs no patterns.
    near: list[re.Pattern] = []
    for p in _str_list(entry.get("near_patterns"), "near_patterns"):
        try:
            near.append(re.compile(p, re.M))
        except re.error as exc:
            problems.append({"id": sid, "pattern": p, "error": str(exc)})
    hinted: list[re.Pattern] = []
    for p in _str_list(entry.get("hint_patterns"), "hint_patterns"):
        try:
            hinted.append(re.compile(p))
        except re.error as exc:
            problems.append({"id": sid, "pattern": p, "error": str(exc)})
    owner_files: list[re.Pattern] = []
    for p in _str_list(entry.get("owner_files"), "owner_files"):
        try:
            owner_files.append(re.compile(p))
        except re.error as exc:
            problems.append({"id": sid, "pattern": p, "error": str(exc)})
    members: list[re.Pattern] = []
    for p in _str_list(entry.get("members"), "members"):
        try:
            members.append(re.compile(p))
        except re.error as exc:
            problems.append({"id": sid, "pattern": p, "error": str(exc)})
    vformats: list[re.Pattern] = []
    for p in _str_list(entry.get("version_formats"), "version_formats"):
        try:
            vformats.append(re.compile(p))
        except re.error as exc:
            problems.append({"id": sid, "pattern": p, "error": str(exc)})
    shaped: list[tuple[re.Pattern, re.Pattern]] = []
    for p, shape in _str_map(entry.get("shaped_formats"), "shaped_formats").items():
        try:
            shaped.append((re.compile(p), re.compile(shape)))
            vformats.append(shaped[-1][0])
        except re.error as exc:
            problems.append({"id": sid, "pattern": p, "error": str(exc)})
    hint_files: list[re.Pattern] = []
    for p in _str_list(entry.get("hint_files"), "hint_files"):
        try:
            # matched against the lowercased file name: "libliveMedia\.so" must still apply
            hint_files.append(re.compile(p, re.I))
        except re.error as exc:
            problems.append({"id": sid, "pattern": p, "error": str(exc)})
    copy_patterns: list[re.Pattern] = []
    for p in _str_list(entry.get("copy_patterns"), "copy_patterns"):
        try:
            copy_patterns.append(re.compile(p))
        except re.error as exc:
            problems.append({"id": sid, "pattern": p, "error": str(exc)})
    name_patterns: list[re.Pattern] = []
    for p in _str_list(entry.get("name_patterns"), "name_patterns"):
        try:
            name_patterns.append(re.compile(p))
        except re.error as exc:
            problems.append({"id": sid, "pattern": p, "error": str(exc)})
    instantiation_patterns: list[re.Pattern] = []
    for p in _str_list(entry.get("instantiation_patterns"), "instantiation_patterns"):
        try:
            instantiation_patterns.append(re.compile(p))
        except re.error as exc:
            problems.append({"id": sid, "pattern": p, "error": str(exc)})
    release_form = None
    if entry.get("release_form"):
        try:
            release_form = re.compile(entry["release_form"])
        except re.error as exc:
            problems.append({"id": sid, "pattern": entry["release_form"], "error": str(exc)})
    if hinted and not entry.get("file_hints"):
        raise ValueError("hint_patterns need file_hints")
    if near and not entry.get("anchors"):
        raise ValueError("near_patterns need anchors")
    ev = entry.get("export_pattern") or entry.get("export_version")
    export_pattern = None
    if ev:
        try:
            export_pattern = re.compile(ev)
        except re.error as exc:
            problems.append({"id": sid, "pattern": ev, "error": str(exc)})
    if not compiled and not (near or entry.get("markers") or entry.get("exports") or export_pattern
                             or entry.get("namespaces") or entry.get("package_strings") or vformats or hinted or entry.get("members")
                             or name_patterns or entry.get("yara")):
        # (a YARA rule's entry: the rule itself is its pattern, see yara_rules)
        # (a members-only entry names a project's files: KDE Frameworks' libKF6ConfigCore.so is kconfig's)
        raise ValueError("no valid patterns, markers or exports")
    return Signature(
        id=sid,
        name=str(entry["name"]),
        supplier=entry.get("supplier"),
        cpe=entry.get("cpe") or None,
        purl_type=entry.get("purl_type") or None,
        license=str(entry["license"]),
        type=str(entry.get("type") or "library"),
        category=entry.get("category"),
        origin=origin,
        patterns=compiled,
        anchors=_str_list(entry.get("anchors"), "anchors"),
        file_hints=[h.lower() for h in _str_list(entry.get("file_hints"), "file_hints")],
        requires_version=bool(entry.get("requires_version", False)),
        markers=_str_list(entry.get("markers"), "markers"),
        markers_min=max(2, int(entry.get("markers_min", 2))),
        exports=_str_list(entry.get("exports"), "exports"),
        exports_min=max(2, int(entry.get("exports_min", 3))),
        namespaces=_str_list(entry.get("namespaces"), "namespaces"),
        namespaces_min=max(2, int(entry.get("namespaces_min", 10))),
        version_keys=_str_map(entry.get("version_keys"), "version_keys"),
        real_name_releases=_str_map(entry.get("real_name_releases"), "real_name_releases"),
        export_pattern=export_pattern,
        near_patterns=near,
        near_window=max(1, min(8, int(entry.get("near_window", NEAR)))),
        title=entry.get("title") or None,
        variant_of=_str_list(entry.get("variant_of"), "variant_of"),
        parent_release=bool(entry.get("parent_release", False)),
        hint_patterns=hinted,
        hint_files=hint_files,
        owner_files=owner_files,
        members=members,
        scripts=_str_list(entry.get("scripts"), "scripts"),
        copy_patterns=copy_patterns,
        name_patterns=name_patterns,
        instantiation_patterns=instantiation_patterns,
        package_strings=_str_list(entry.get("package_strings"), "package_strings"),
        version_formats=vformats,
        release_form=release_form,
        own_banner=bool(entry.get("own_banner", False)),
        own_identity=bool(entry.get("own_identity", False)),
        header_imports=_str_list(entry.get("header_imports"), "header_imports"),
        header_release=re.compile(entry["header_release"]) if entry.get("header_release") else None,
        shaped_formats=shaped,
        superseded_by=_str_list(entry.get("superseded_by"), "superseded_by"),
        renamed_to=_str_list(entry.get("renamed_to"), "renamed_to"),
        in_kernel_tree=bool(entry.get("in_kernel_tree", False)),
        marker_patterns=[re.compile(p) for p in _str_list(entry.get("marker_patterns"), "marker_patterns")],
        version_files=[(re.compile(p), re.compile(c, re.M))
                       for p, c in _str_map(entry.get("version_files"), "version_files").items()],
    )


def shaped_release(data: bytes, shape: re.Pattern) -> str | None:
    """The file's only NUL-delimited string of a signature's release shape, or None (none, or several)."""
    found = {m.group(1).decode("latin-1") for m in re.finditer(rb"(?<=\x00)([\x21-\x7e]{1,40})(?=\x00)", data)
             if shape.fullmatch(m.group(1).decode("latin-1"))}
    return next(iter(found)) if len(found) == 1 else None


_UNDERSCORED = re.compile(r"\d+(?:_\d+)+")
_BARE_NUMBER = re.compile(r"v?\d+(?:\.\d+)+")
# a pre-release marker right after the release a pattern captured ("wpa_supplicant v2.11-devel", "3.12.0rc1",
# "1.4~beta2"): part of the version - without it a snapshot reads as the final release and its fixes
# (a snapshot of the development tree may say so too: libpcap's "1.9.0-PRE-GIT")
_PRERELEASE = re.compile(r"[-~.]?(?:devel|rc\d*|alpha\d*|beta\d*|pre\d*)(?:-(?:git|svn))?(?![A-Za-z0-9])", re.I)


def _version(m: re.Match) -> str | None:
    if "date" in m.re.groupindex and "commit" in m.re.groupindex and m.group("date") and m.group("commit"):
        # a git snapshot of a project that makes no releases, stated as its commit and commit date ("c5dccea9...
        # (2021-01-31)"): named the way distributions name such snapshots, the date then the abbreviated commit
        # (OpenWrt's PKG_SOURCE_DATE-<8 hex>: "2021-01-31-c5dccea9")
        return f"{m.group('date')}-{m.group('commit')[:8].lower()}"
    if "major" in m.re.groupindex and "minor" in m.re.groupindex:
        # a packed release number ("21503": LIBXML_VERSION 2.15.3): the groups give the parts
        parts = [m.group(k) for k in ("major", "minor", "patch") if k in m.re.groupindex and m.group(k)]
        return ".".join(str(int(x)) for x in parts) if parts else None
    if "version" in m.re.groupindex:
        v = m.group("version") or None
        if v and _UNDERSCORED.fullmatch(v):  # "bios_6_35_03_47", "boost_1_74" -> dotted
            v = v.replace("_", ".")
        if v and "suffix" in m.re.groupindex and m.group("suffix"):
            # a release letter the banner spells out ("ID3 Tag Library 0.15.1 (beta)" is release 0.15.1b)
            return v + m.group("suffix")
        if v and v[-1].isdigit() and isinstance(m.string, str):
            pre = _PRERELEASE.match(m.string, m.end("version"))
            if pre:
                v += pre.group()
        return v
    return None


class Database:
    """Compiled signatures plus the anchor index used to preselect strings."""

    yara = None  # a yara_rules.RuleSet once attach_yara found rule files

    def attach_yara(self, paths: list | None = None) -> None:
        """Compile the YARA rule files (bundled, store, --yara-rules) and register the signatures they define.
        Without yara-python installed, rule files are reported as a problem and skipped."""
        from . import yara_rules as yr
        files = yr.rule_files(paths) if paths is not None else yr.configured_paths()
        if not files:
            return
        if not yr.available():
            self.problems.append({"id": None, "error": f"{len(files)} YARA rule file(s) skipped: yara-python is "
                                                       "not installed"})
            return
        rs = yr.compile_files(files, self.signatures, self.problems)  # a bad file or rule is skipped and recorded
        if rs is None:
            return
        for entry in rs.entries():
            try:
                self.signatures[entry["id"]] = _build(entry, self.problems)
            except (ValueError, TypeError) as exc:
                self.problems.append({"id": entry["id"], "error": str(exc)})
        self.yara = rs

    def yara_hits(self, data: bytes) -> list["Hit"]:
        """The YARA rules' hits in a file's bytes (none without rules)."""
        if self.yara is None:
            return []
        # (the text is marked: a rule's matched message is no release statement; compose reads the release of a
        # versionless rule sighting from the file's own strings, as it does for a fingerprint sighting)
        return [Hit(sid, v, off, YARA_TEXT + text[:MAX_TEXT]) for sid, v, off, text in self.yara.match_data(data)
                if sid in self.signatures]

    def __init__(self, entries: Iterable[dict]):
        self.signatures: dict[str, Signature] = {}
        # problems: invalid entries and invalid regexes, recorded instead of raised
        self.problems: list[dict] = []
        self._bare_names: dict[str, set[str]] | None = None  # normalised project name -> signature ids
        for entry in entries:
            try:
                sig = _build(entry, self.problems)
            except (ValueError, TypeError) as exc:
                ident = entry.get("id") if isinstance(entry, dict) else None
                self.problems.append({"id": ident, "error": str(exc)})
                continue
            if sig.id in self.signatures:
                self.problems.append({"id": sig.id, "error": "duplicate id"})
                continue
            self.signatures[sig.id] = sig
        # base signature id -> ids of its API-compatible variants
        self.variants: dict[str, tuple[str, ...]] = {}
        for sig in self.signatures.values():
            for base in sig.variant_of:
                if base in self.signatures:
                    self.variants[base] = tuple(sorted({*self.variants.get(base, ()), sig.id}))
                else:
                    self.problems.append({"id": sig.id, "error": f"variant_of unknown signature {base}"})
        owners: dict[str, list[str]] = {}
        unanchored: list[str] = []
        for sig in self.signatures.values():
            if not sig.anchors and sig.patterns:  # marker/export-only entries are never tried per string
                unanchored.append(sig.id)
            for anchor in sig.anchors:
                owners.setdefault(anchor, []).append(sig.id)
        self._unanchored = tuple(sorted(unanchored))
        # Entries without an anchor (sqlite's source id, "2024-01-30 16:01:20 e876e51a0e..."): a pass per
        # pattern over the NUL-joined strings marks the strings where one of their patterns can start, instead
        # of trying them on every string. The pass is only a prefilter (each marked string is then matched
        # per string), so a "^"/"$" at a pattern's ends is dropped: a pattern that starts with a literal keeps
        # the regex engine's fast literal search, which a combined alternation or a leading bound loses.
        # A pattern the translation cannot carry (inline flags) keeps the per-string trial.
        self._unanchored_la: list[re.Pattern] | None = None
        if self._unanchored:
            passes = []
            try:
                for sid in self._unanchored:
                    for p in self.signatures[sid].patterns:
                        src = re.sub(r"\(\?P<\w+>", "(?:", p.pattern)
                        if src.startswith("^"):
                            src = src[1:]
                        if src.endswith("$") and not src.endswith("\\$"):
                            src = src[:-1]
                        passes.append(re.compile(src))
                self._unanchored_la = passes
            except re.error:
                self._unanchored_la = None
        # Entries whose only version reading is a marker_pattern (no anchor, no pattern: the ESP8266 NONOS SDK's
        # bare "3.0.5(b29dcd3)"): such a reading counts only in a file that holds the entry's markers, so its
        # strings are looked for only after the markers are counted, by one pass per pattern over the joined
        # strings. An anchor as common as "(" made every such string a candidate in every file.
        self._marker_gated: dict[str, list[re.Pattern]] = {}
        for sig in self.signatures.values():
            if sig.anchors or sig.patterns or not sig.marker_patterns or not sig.markers:
                continue
            try:
                self._marker_gated[sig.id] = [re.compile(re.sub(r"\(\?P<\w+>", "(?:", p.pattern).removeprefix("^")
                                                         .removesuffix("$")) for p in sig.marker_patterns]
            except re.error:
                self.problems.append({"id": sig.id, "error": "marker_patterns cannot be searched over joined strings"})
        self._package_ids: dict[str, list[str]] = {}
        for sig in self.signatures.values():
            for p in sig.package_strings:
                self._package_ids.setdefault(p, []).append(sig.id)
        self._format_sigs = [s for _, s in sorted(self.signatures.items()) if s.version_formats]
        # identity strings that sit beside the release without printing it ("GStreamer Good Plug-ins source
        # release" in a plugin descriptor next to "1.20.5"): collected with one combined pattern
        plain = [rx.pattern for s in self._format_sigs for rx in s.version_formats if "%" not in rx.pattern]
        self._plain_formats = re.compile("|".join(f"(?:{p})" for p in plain)) if plain else None
        # every entry's version formats in one pattern: a file's format strings that none of them takes are
        # dropped before each entry tries its own (most "%" strings are nobody's version format)
        allf = [re.sub(r"\(\?P<\w+>", "(?:", rx.pattern) for s in self._format_sigs for rx in s.version_formats]
        try:
            self._any_format = re.compile("|".join(f"(?:{p})" for p in allf)) if allf else None
        except re.error:
            self._any_format = None
        # The regex reports the longest anchor starting at each position; shorter
        # anchors that are prefixes of it are added through this map.
        self._anchor_ids: dict[str, tuple[str, ...]] = {
            a: tuple(sorted({sid for b, sids in owners.items() if a.startswith(b) for sid in sids}))
            for a in owners
        }
        self._anchor_re: re.Pattern | None = None
        if owners:
            self._anchor_re = re.compile(_trie_regex(owners))
            self._anchor_la = re.compile("(?=(" + _trie_regex(owners) + "))")
        # Presence markers: distinctive identifiers (function names, error texts) of a component.
        # Enough distinct markers in one blob report the component without a version.
        self._marker_ids: dict[str, list[str]] = {}
        for sig in self.signatures.values():
            for mk in sig.markers:
                self._marker_ids.setdefault(mk, []).append(sig.id)
        self._marker_re: re.Pattern | None = None
        if self._marker_ids:
            self._marker_re = re.compile(_trie_regex(self._marker_ids))
        # Exported-symbol fingerprints: API names a library defines (ELF symbol tables).
        self._export_ids: dict[str, list[str]] = {}
        for sig in self.signatures.values():
            for name in sig.exports:
                self._export_ids.setdefault(name, []).append(sig.id)
        self._export_versioned = [s for _, s in sorted(self.signatures.items()) if s.export_pattern is not None]
        # One alternation over all export patterns: a single C-level match per symbol picks the candidate
        # entry; that entry's own pattern then extracts the version.
        self._export_any: re.Pattern | None = None
        if self._export_versioned:
            alts = []
            for i, sig in enumerate(self._export_versioned):
                body = re.sub(r"\(\?P<\w+>", "(?:", sig.export_pattern.pattern)
                alts.append(f"(?P<_x{i}>{body})")
            try:
                self._export_any = re.compile("|".join(alts))
            except re.error as exc:  # pragma: no cover - patterns compiled individually above
                self.problems.append({"id": None, "error": f"export patterns: {exc}"})
        self._aho = None
        try:  # Aho-Corasick (C) when available: one pass for anchors and markers
            import ahocorasick

            aho = ahocorasick.Automaton()
            for w in set(owners) | set(self._marker_ids):
                aho.add_word(w, w)
            if len(aho):
                aho.make_automaton()
                self._aho = aho
        except ImportError:
            pass

    def __len__(self) -> int:
        return len(self.signatures)

    def match_exports(self, defined: Iterable[str]) -> list[Hit]:
        """Signatures whose ``exports`` occur (at least ``exports_min`` distinct) among ``defined`` symbols."""
        defined = list(defined)
        hits = []
        versioned: set[str] = set()
        found: dict[int, list[str]] = {}
        if self._export_any is not None:
            any_rx = self._export_any
            for name in defined:
                m = any_rx.fullmatch(name)
                if m is not None and m.lastgroup:
                    found.setdefault(int(m.lastgroup[2:]), []).append(name)
        for i in sorted(found):
            sig = self._export_versioned[i]
            rx = sig.export_pattern
            has_version = "version" in rx.groupindex
            by_version: dict[str, set[str]] = {}
            for name in found[i]:
                m = rx.fullmatch(name)
                if m:  # "4_8" (ICU < 49 suffix) -> "4.8"
                    v = (m.group("version") or "").replace("_", ".") if has_version else ""
                    by_version.setdefault(v, set()).add(name)
            for version in sorted(by_version, key=lambda v: (v == "", v)):
                names = by_version[version]
                if len(names) >= sig.exports_min and not (version == "" and sig.id in versioned):
                    versioned.add(sig.id)
                    hits.append(Hit(sig.id, version or None, 0,
                                    ("exports: " + ", ".join(sorted(names)[:8]))[:MAX_TEXT]))
        if not self._export_ids:
            return hits
        seen: dict[str, set[str]] = {}
        for name in defined:
            for sid in self._export_ids.get(name, ()):
                if sid not in versioned:
                    seen.setdefault(sid, set()).add(name)
        for sid in sorted(seen):
            names = seen[sid]
            if len(names) >= self.signatures[sid].exports_min:
                hits.append(Hit(sid, None, 0, ("exports: " + ", ".join(sorted(names)))[:MAX_TEXT]))
        return hits

    def match_namespaces(self, counts: dict[str, int]) -> list[Hit]:
        """Signatures whose ``namespaces`` hold at least ``namespaces_min`` definitions in ``counts``
        (``elf_facts["cxx_namespaces"]``: symbols per leading C++ namespace)."""
        if not counts:
            return []
        sigs = self.__dict__.get("_ns_sigs")
        if sigs is None:
            sigs = self._ns_sigs = tuple(s for s in self.signatures.values() if s.namespaces)
        hits = []
        for sig in sigs:
            seen = {ns: counts[ns] for ns in sig.namespaces if counts.get(ns)}
            if sum(seen.values()) >= sig.namespaces_min:
                hits.append(Hit(sig.id, None, 0, ("namespaces: " + ", ".join(f"{k} ({v})" for k, v in sorted(seen.items())))[:MAX_TEXT]))
        return hits

    def match_name(self, basename: str) -> list[Hit]:
        """Signatures whose ``name_patterns`` fully match a file's name ("1_9_2" in a name reads "1.9.2")."""
        hits = []
        named = self.__dict__.get("_named")
        if named is None:
            named = self._named = tuple(s for s in self.signatures.values() if s.name_patterns)
        for sig in named:
            for rx in sig.name_patterns:
                m = rx.fullmatch(basename)
                if m:
                    v = (m.groupdict().get("version") or "").replace("_", ".")
                    hits.append(Hit(sig.id, v or None, 0, f"file name: {basename}"[:MAX_TEXT]))
                    break
        return hits

    def has_hinted(self, basename: str) -> bool:
        """Whether any signature's ``hint_patterns`` apply to a file of this name."""
        from ..core.names import hint_in_name
        base = basename.lower()
        return any(s.hint_patterns and _hint_applies(s, base, hint_in_name) for s in self.signatures.values())

    def scan_hinted(self, strings: Iterable[tuple[int, str]], basename: str,
                    others: Iterable[str] = ()) -> list[Hit]:
        """Hits of ``hint_patterns`` of the signatures whose ``file_hints`` match ``basename``. ``others`` are the
        releases other components found in the same file state (zlib's "1.2.13" in ttyd): not this one's."""
        from ..core.names import hint_in_name
        base = basename.lower()
        sigs = [s for s in self.signatures.values() if s.hint_patterns and _hint_applies(s, base, hint_in_name)]
        hits: list[Hit] = []
        if not sigs:
            return hits
        taken = set(others)
        printed: dict[str, set] = {}  # releases stored straight after the format that prints them
        prev = ""
        seq = list(strings)
        for i, (off, text) in enumerate(seq):
            for s in sigs:
                for rx in s.hint_patterns:
                    m = rx.search(text)
                    if not m or (text.strip() == _version(m) and _version(m) in taken):
                        continue
                    if text.strip() == _version(m) and not realname_encodes(basename, _version(m)) and sum(
                            1 for _o, t in seq[max(0, i - 2):i] + seq[i + 1:i + 3]
                            if _BARE_NUMBER.fullmatch(t.strip())) >= 2:
                        # a bare number in a run of three or more is a table entry (iw's bitrate steps "0.8",
                        # "1.6", "3.2"), not the release the program states; one neighbour is common (a library's
                        # interface version stored beside its release)
                        continue
                    hits.append(Hit(s.id, _version(m), off, text[:200]))
                    if _VERSION_FORMAT.search(prev):
                        printed.setdefault(s.id, set()).add(_version(m))
            prev = text
        # a program states its own release once: a file where a signature's hint patterns find two different
        # releases (a bare "2.11" and a protocol "1.0") gives none of them
        versions: dict[str, set] = {}
        for h in hits:
            versions.setdefault(h.sig, set()).add(h.version)
        # ... unless exactly one of them is the release the library's real name encodes
        named = {sid: [v for v in vs if v and realname_encodes(basename, v)] for sid, vs in versions.items()}
        # ... or one of two is the real name's own number, the library's interface version stored beside the
        # package's release (libjaylink.so.0.2.2 keeps "0.5.0" and "0.2.2"): the other one
        rn = re.search(r"\.so\.(\d+(?:\.\d+)+)$", basename)
        for sid, vs in versions.items():
            if not named[sid] and rn and len(vs) == 2 and rn.group(1) in vs and None not in vs:
                named[sid] = [v for v in vs if v != rn.group(1)]
        # ... or the one release a string states with context around it (gdb-multiarch's "(Ubuntu 15.1-1ubuntu1)
        # " beside the bare "10.0" and "8.4" of other targets): context says what the number is, a bare one not
        stated: dict[str, set] = {}
        for h in hits:
            if h.version and h.text.strip() != h.version:
                stated.setdefault(h.sig, set()).add(h.version)
        # ... or the one stored right after the format that prints the program's version (sdparm's "version: %s"
        # then "1.02 20071008", beside the "1.37 20071005" of the sg3_utils sources compiled in)
        return [h for h in hits if len(versions[h.sig]) == 1
                or (len(named[h.sig]) == 1 and h.version == named[h.sig][0])
                or (not named[h.sig] and len(stated.get(h.sig, ())) == 1 and h.version in stated[h.sig])
                or (not named[h.sig] and len(stated.get(h.sig, ())) != 1 and len(printed.get(h.sig, ())) == 1
                    and h.version in printed[h.sig])]

    def scan(self, strings: Iterable[tuple[int, str]]) -> list[Hit]:
        hits: list[Hit] = []
        pending: dict[str, Hit] = {}  # marker_patterns hits, kept when the file holds the markers too
        seen_markers: dict[str, dict[str, int]] = {}
        marker_re = self._marker_re
        marker_ids = self._marker_ids
        anchor_re = self._anchor_re
        anchor_ids = self._anchor_ids
        signatures = self.signatures
        unanchored = self._unanchored
        items = _join_product_tokens([(o, t) for o, t in strings if t])
        if not items:
            return hits
        # One regex pass over all strings joined by NUL (strings never contain NUL) is far
        # cheaper than a regex call per string; matches are mapped back by position.
        joined = "\x00".join(t for _, t in items)
        starts: list[int] = []
        pos = 0
        for _, t in items:
            starts.append(pos)
            pos += len(t) + 1
        cand_at: dict[int, set[str]] = {}
        if self._aho is not None:
            spans: dict[str, list[tuple[int, int, str, int]]] = {}
            for end, word in self._aho.iter(joined):
                i = bisect_right(starts, end - len(word) + 1) - 1
                if word in anchor_ids:
                    cand_at.setdefault(i, set()).update(anchor_ids[word])
                if word in marker_ids and _bounded(joined, end - len(word) + 1, end + 1, word):
                    for sid in marker_ids[word]:
                        spans.setdefault(sid, []).append((end - len(word) + 1, end + 1, word, items[i][0]))
            # Aho-Corasick reports every match, also one marker inside another ("wolfSSL_CTX" inside
            # "wolfSSL_CTX_new"); the regex path below reports the longest. A marker seen only inside a longer
            # marker of the same signature is the same text, not a second piece of evidence.
            for sid, occ in spans.items():
                for s, e, word, off in occ:
                    if any(s2 <= s and e <= e2 and (e2 - s2) > (e - s) for s2, e2, _w, _o in occ):
                        continue
                    seen_markers.setdefault(sid, {}).setdefault(word, off)
            anchor_re = marker_re = None
        if anchor_re is not None:
            for m in self._anchor_la.finditer(joined):  # lookahead: every start position, overlaps kept
                i = bisect_right(starts, m.start()) - 1
                cand_at.setdefault(i, set()).update(anchor_ids[m.group(1)])
        if marker_re is not None:
            for mm in marker_re.finditer(joined):
                if not _bounded(joined, mm.start(), mm.end(), mm.group(0)):
                    continue
                i = bisect_right(starts, mm.start()) - 1
                for sid in marker_ids.get(mm.group(0), ()):
                    seen_markers.setdefault(sid, {}).setdefault(mm.group(0), items[i][0])
        if unanchored and self._unanchored_la is not None:
            for rx in self._unanchored_la:
                m = rx.search(joined)
                while m is not None:  # (each start position once, overlaps kept)
                    i = bisect_right(starts, m.start()) - 1
                    cand_at.setdefault(i, set()).update(unanchored)
                    m = rx.search(joined, m.start() + 1)
            unanchored = ()
        for sid, passes in self._marker_gated.items():
            if len(seen_markers.get(sid, ())) < signatures[sid].markers_min:
                continue  # its reading would not count in this file: look for none
            for rx in passes:
                for m in rx.finditer(joined):
                    cand_at.setdefault(bisect_right(starts, m.start()) - 1, set()).add(sid)
        indices: Iterable[int] = range(len(items)) if unanchored else sorted(cand_at)
        for i in indices:
            offset, text = items[i]
            cand: Iterable[str] | None = cand_at.get(i)
            if unanchored:
                cand = unanchored if cand is None else {*cand, *unanchored}
            if not cand or is_license_id(text) or ":CL_TYPE_" in text or "/registry/src/" in text:
                # (a ClamAV file-type row, "...:Python 3.5.1- byte-compiled (.pyc):CL_TYPE_...", describes
                # another format the scanner recognises, like libmagic's database; a Cargo registry path,
                # ".../registry/src/index.crates.io-.../keyutils-0.2.3/", is a Rust crate of that name, which
                # the crate-path detector reports)
                continue
            for sid in cand:
                sig = signatures[sid]
                for pat in sig.patterns:
                    m = next((x for x in pat.finditer(text)
                              if not _binding(text, x.start()) and not _reference(text, x.start(), x.end())), None)
                    if m is None or _info_row_value(items, i) or _doctest_output(items, i):
                        continue
                    version = _version(m)
                    if version is None and sig.version_keys and "vkey" in m.re.groupindex:
                        version = sig.version_keys.get(m.group("vkey") or "")
                    if sig.requires_version and version is None:
                        continue
                    if version is None and m.group(0) == text.strip() and self._in_name_list(items, i, sid):
                        continue
                    hits.append(Hit(sid, version, offset, m.group(0)[:MAX_TEXT]))
                    break
                else:
                    for pat in sig.marker_patterns:
                        m = pat.search(text)
                        if m is not None and _version(m):
                            pending.setdefault(sid, Hit(sid, _version(m), offset, m.group(0)[:MAX_TEXT]))
                            break
                    if sig.near_patterns:
                        lo, hi = max(0, i - sig.near_window), min(len(items), i + sig.near_window + 1)
                        window = "\n".join(t for _, t in items[lo:hi])
                        for pat in sig.near_patterns:
                            m = pat.search(window)
                            if m is None:
                                continue
                            version = _version(m)
                            if sig.requires_version and version is None:
                                continue
                            hits.append(Hit(sid, version, offset, m.group(0).replace("\n", " | ")[:MAX_TEXT]))
                            break
        hits.extend(self._package_hits(items, {h.sig for h in hits if h.version}))
        versioned = {h.sig for h in hits if h.version}
        for sid, h in pending.items():
            if sid not in versioned and len(seen_markers.get(sid, ())) >= signatures[sid].markers_min:
                hits.append(h)
        found = {h.sig for h in hits}
        for sid, mk in seen_markers.items():
            sig = signatures[sid]
            if sid in found or len(mk) < sig.markers_min:
                continue
            first = min(mk.values())
            hits.append(Hit(sid, None, first, ("markers: " + ", ".join(sorted(mk)))[:MAX_TEXT]))
        return hits


    NAME_LIST_SPAN = 3

    def _in_name_list(self, items: list[tuple[int, str]], i: int, sid: str) -> bool:
        """Is the bare name at ``items[i]`` one entry of a list of projects (strongSwan's curl plugin naming
        libcurl's TLS backends: "OpenSSL", "LibreSSL", "GnuTLS", "NSS", "BoringSSL")? At least two neighbouring
        strings are, whole, the names of other projects the signatures know."""
        if self._bare_names is None:
            names: dict[str, set[str]] = {}
            for s in self.signatures.values():
                for n in (s.name, s.id):
                    k = re.sub(r"[^a-z0-9]", "", (n or "").lower())
                    if len(k) >= 3:
                        names.setdefault(k, set()).add(s.id)
            self._bare_names = names
        lo, hi = max(0, i - self.NAME_LIST_SPAN), min(len(items), i + self.NAME_LIST_SPAN + 1)
        peers = 0
        for j in range(lo, hi):
            if j == i:
                continue
            ids = self._bare_names.get(re.sub(r"[^a-z0-9]", "", items[j][1].lower()))
            if ids and sid not in ids:
                peers += 1
        return peers >= 2

    def _package_hits(self, items: list[tuple[int, str]], versioned: set[str]) -> list[Hit]:
        """Programs that print their release from a separate string (see Signature.package_strings and
        version_formats). The hit's text starts with RELEASE_FORMAT; its version is the file's only
        standalone release string, which the caller may recompute from the raw file (lone_release_bytes)."""
        out: list[Hit] = []
        done: set[str] = set(versioned)
        pkg = self._package_ids
        found = [(o, t) for o, t in items if t in pkg] if pkg else []
        plain = self._plain_formats
        formats = [(o, t) for o, t in items if "%" in t or (plain is not None and plain.fullmatch(t))] \
            if (found or self._format_sigs) else []
        version = None
        if found:
            # the release printed next to the package name: gnulib's "%s (%s) %s", or "killall (PSmisc) %s"
            own = re.compile("|".join(rf"\({re.escape(t)}\) %s" for t in {t for _, t in found}), re.I)
            if any(t == VERSION_ETC_FORMAT or own.search(t) for _, t in formats):
                version = lone_release(items)
                for o, t in found:
                    for sid in pkg[t]:
                        if sid not in done:
                            done.add(sid)
                            out.append(Hit(sid, version, o, f"{RELEASE_FORMAT}{t}"))
        if self._any_format is not None:
            taken = [(o, t) for o, t in formats if self._any_format.fullmatch(t)]
        else:
            taken = formats
        for sig in self._format_sigs if taken else ():
            if sig.id in done:
                continue
            m = next(((o, t) for o, t in taken if any(rx.fullmatch(t) for rx in sig.version_formats)), None)
            if m is not None:
                done.add(sig.id)
                out.append(Hit(sig.id, lone_release(items, sig.release_form), m[0], f"{RELEASE_FORMAT}{m[1]}"))
        return out


RELEASE_FORMAT = "release format: "
_NUL_RELEASE = re.compile(rb"(?<=\x00)\d+\.\d+(?:\.\d+){0,2}[a-z]?(?=\x00)")
_DATA_RELEASE = re.compile(rb"(?<![\x20-\x7e])\d+\.\d+\.\d+[a-z]?(?=\x00)")


def _hint_applies(sig: Signature, base: str, hint_in_name) -> bool:
    if sig.hint_files:
        return any(rx.fullmatch(base) for rx in sig.hint_files)
    return any(hint_in_name(h, base) for h in sig.file_hints)


_NAME_SERIES = re.compile(r"[a-z](\d+\.\d+)(?:\.so[\d.]*|\.dll|\.a)?$")
_REALNAME = re.compile(r"\.so\.(\d+)\.(\d+)(?:\.(\d+))?$")


def realname_encodes(basename: str, version: str) -> bool:
    """Whether a shared library's real name encodes release ``X.Y.Z`` the way GNOME-style libtool numbering
    does: "libgtk-3.so.0.2409.32" (binary age 100*Y+Z = 2409+32: x.24.41), "libglib-2.0.so.0.8000.0" (x.80.0),
    or "libcairo.so.2.11800.0" (10000*X+100*Y+Z: 1.18.0); or names the release series itself ("python3.12")."""
    parts = version.split(".")
    # the release series in the file's own name: "python3.12", "libpython3.12.so.1.0" hold 3.12.x
    series = _NAME_SERIES.search(basename)
    if series and len(parts) == 3 and version.startswith(series.group(1) + "."):
        return True
    m = _REALNAME.search(basename)
    if not m or len(parts) != 3 or not all(p.isdigit() for p in parts):
        return False
    x, y, z = (int(p) for p in parts)
    a, b = int(m.group(2)), int(m.group(3) or 0)
    if y == 0 and z == 0:
        return False
    return (a >= 100 and a + b == 100 * y + z) or a == 10000 * x + 100 * y + z


def lone_release(items: Iterable[tuple[int, str]], shape: re.Pattern | None = None) -> str | None:
    """The file's only standalone release-shaped string ("9.4"), or None when it has none or several
    (only strings ``shape`` fully matches count when given)."""
    releases = {t for _, t in items if _LONE_VERSION.fullmatch(t) and t.strip("0.")
                and not _IEEE.fullmatch(t.encode()) and (shape is None or shape.fullmatch(t))}
    return next(iter(releases)) if len(releases) == 1 else None


def lone_release_bytes(data: bytes, near: int | None = None, shape: re.Pattern | None = None) -> str | None:
    """lone_release over the file's NUL-terminated strings of any length ("9.4" is shorter than the usual
    string minimum; a release-shaped run of code bytes is not NUL-delimited). When no string is NUL-delimited
    on both sides, one that follows other data directly (flex's "\xff\xff\xff\xff2.6.4\0") counts.

    With several, ``near`` (the offset of the string that prints the release) picks the one stored beside it:
    within RELEASE_NEAR bytes while every other is RELEASE_FAR away (a GStreamer plugin's descriptor holds
    "1.20.5" a few strings from "GStreamer Good Plug-ins source release"; libpng's "1.6.39" sits 300 bytes on).

    ``shape`` (the signature's release_form) keeps only the strings of the project's release form: iproute2's
    tc holds a NUL-delimited "0.1" and its "6.9.0" after other data; an IEEE 802 standard ("802.1q") is never a
    release."""
    def fits(t: bytes) -> bool:
        if _IEEE.fullmatch(t):
            return False
        return shape is None or bool(shape.fullmatch(t.decode("ascii", "replace")))

    if near is not None:
        fused = {t for t in _fused_releases(data, near) if fits(t)}
        if len(fused) == 1:
            own = next(iter(fused))
            if all(m.group(0) == own or abs(m.start() - near) >= RELEASE_FAR for m in _NUL_RELEASE.finditer(data)):
                return own.decode()
    for rx in (_NUL_RELEASE, _DATA_RELEASE):
        found = [(m.start(), m.group(0)) for m in rx.finditer(data) if m.group(0).strip(b"0.")  # not "0.0.0.0"
                 and not _ADDRESS.fullmatch(m.group(0)) and not TIMESTAMP.fullmatch(m.group(0))
                 and not _in_number_list(data, m.start(), m.end())
                 and not _beside_requirement(data, m.start(), m.end()) and fits(m.group(0))]
        releases = {t for _, t in found}
        if not releases:
            continue
        if len(releases) == 1:
            return next(iter(releases)).decode()
        if near is not None:
            close = {t for o, t in found if abs(o - near) <= RELEASE_NEAR}
            if len(close) == 1 and all(abs(o - near) >= RELEASE_FAR for o, t in found if t not in close):
                return next(iter(close)).decode()
        return None
    return None


_REQUIREMENT = re.compile(rb"(?i)>= ?%s|at least (?:version )?%s|version mismatch|requires? (?:version )?%s"
                          rb"|minimum (?:version )?%s|needs (?:version )?%s")


def _beside_requirement(data: bytes, start: int, end: int) -> bool:
    """A release stored beside the format that checks a dependency against it ("1.2.0" then "Libgcrypt version
    mismatch: Gwen needs GCrypt >= %s"): the minimum another library must have, not the file's release."""
    j = end
    while j < len(data) and j - end <= 8 and data[j] == 0:
        j += 1
    if 0 < j - end <= 8:
        nxt = data.find(b"\x00", j, j + 400)
        if nxt > j and _REQUIREMENT.search(data[j:nxt]):
            return True
    k = start
    while k > 0 and start - k <= 8 and data[k - 1] == 0:
        k -= 1
    if 0 < start - k <= 8:
        prev = data.rfind(b"\x00", max(0, k - 400), k)
        if prev >= 0 and _REQUIREMENT.search(data[prev + 1:k]):
            return True
    return False


RELEASE_NEAR = 128
RELEASE_FAR = 256
# a well-known address, never a release: loopback, private ranges, link-local, multicast, broadcast
_ADDRESS = re.compile(rb"(?:127|10|169|172|192|224|239|255)\.\d{1,3}\.\d{1,3}\.\d{1,3}")
# a build stamp, date then time of day (cdrskin's "2023.06.07.143001"), is no release
TIMESTAMP = re.compile(rb"(?:19|20)\d\d\.(?:0[1-9]|1[0-2])\.(?:0[1-9]|[12]\d|3[01])\.[0-2]\d[0-5]\d[0-5]\d")
_FUSED = re.compile(rb"(?<![\d.])\d+\.\d+\.\d+[a-z]?(?=\x00)")
# an IEEE 802 standard ("802.1q", "802.11"), not a release
_IEEE = re.compile(rb"802\.\d{1,2}[a-z]{0,2}")


def _fused_releases(data: bytes, near: int) -> set[bytes]:
    """Releases within RELEASE_NEAR of ``near`` that start a string glued to the end of a pointer: a GStreamer
    plugin descriptor's "\\x18\\xf5@1.20.5\\0" (0x40f518 little-endian, its top byte a printable "@") beside
    "GStreamer Good Plug-ins source release", while the file's only NUL-delimited release is a Speex header's
    "1.1.12" kilobytes away. At most three printable bytes may precede, after a non-printable one."""
    lo = max(0, near - RELEASE_NEAR)
    out = set()
    for m in _FUSED.finditer(data, lo, near + RELEASE_NEAR):
        k = m.start()
        run = 0
        while k > 0 and 0x20 <= data[k - 1] <= 0x7e and run < 4:
            k -= 1
            run += 1
        if run <= 3 and k > 0:
            out.add(m.group(0))
    return out


_NUMBER = re.compile(rb"\d+(?:\.\d+)+[a-z]?")


def _in_number_list(data: bytes, start: int, end: int) -> bool:
    """A string beside another dotted number is an entry of a table of values (iw's guard intervals
    "0.8\\0" "1.6\\0" "3.2\\0", a list of supported format versions), not the program's release. An all-zero
    neighbour ("0.0.0.0", an address placeholder) is no such table."""
    def number(s: bytes) -> bool:
        return bool(s) and bool(_NUMBER.fullmatch(s)) and bool(s.strip(b"0."))
    if start >= 2 and data[start - 1] == 0 and number(data[max(0, start - 18):start - 1].rsplit(b"\x00", 1)[-1]):
        return True
    return end < len(data) and data[end] == 0 and number(data[end + 1:end + 18].split(b"\x00", 1)[0])


def _binding(text: str, start: int) -> bool:
    """A library name with "py" glued in front is the Python binding's banner (pyOpenSSL 17.1.0,
    pycairo/1.26.0, PyQt5), whose version is the binding's own. Two specific letters, unlike a single
    stray byte that string carving glues onto a real banner ("xU-Boot 2022.01")."""
    return start >= 2 and text[start - 2:start].lower() == "py" and (start == 2 or not text[start - 3].isalpha())


_REF_BEFORE = re.compile(r"(?:\bsince|\bbefore|\bprior to|\buntil|\bthan|\bat least|\brequires?|\brequired|"
                         r"\bminimum|>=?|<=?|\b(?:compiled|built|linked) against|\bexpected|\bneeds?|\bneeded|"
                         r"\btested with|\bcompatible with|\bworks with|\bsupports?|\bupgrade to|\bupdate to|"
                         r"\brecommended) (?:version )?$", re.I)
_REF_AFTER = re.compile(r"(?:\+(?![\w.~-])|\.x\b|%[-+ #0]*[\d*]*(?:\.[\d*]+)?[a-zA-Z]"  # "libsndfile-1.0.2%-*.*s": cut
                        r"| or (?:higher|later|newer|above|greater|older|earlier|lower)\b"
                        r"| and (?:higher|later|newer|above|older|earlier)\b"
                        r"| (?:is|are) (?:required|needed|expected)\b)", re.I)


def _reference(text: str, start: int, end: int) -> bool:
    """A release named in prose about compatibility is another release than the program's own: "not supported
    any more since HAProxy version 2.5.", "(OpenVPN 2.6.0+)", "peers running OpenVPN 2.6.0 or higher"."""
    return bool(_REF_BEFORE.search(text[max(0, start - 24):start]) or _REF_AFTER.match(text, end)
                or _REF_KEY.search(text[max(0, start - 40):start]) or _DOCTEST.search(text, 0, start)
                or (_LATER_PRODUCT.search(text[max(0, start - 48):start]) and "UPnP/" not in text[:start]))


_DOCTEST_LINES = 8


_TOKEN_STR = re.compile(r"[A-Za-z][\w.+-]*/v?")
_TOKEN_RELEASE = re.compile(r"\d+\.\d+(?:\.\d+){0,2}")
_TOKEN_GAP = 8


def _join_product_tokens(items: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """A product token stored apart from its release and joined at run time ("cpp-httplib/" then "0.15.3",
    a User-Agent built as std::string("cpp-httplib/") + CPPHTTPLIB_VERSION) reads as the one string
    "cpp-httplib/0.15.3". The release keeps its own item too."""
    out = list(items)
    for k in range(len(items) - 1):
        (o, t), (o2, t2) = items[k], items[k + 1]
        if 0 < o2 - (o + len(t)) <= _TOKEN_GAP and _TOKEN_STR.fullmatch(t) and _TOKEN_RELEASE.fullmatch(t2):
            out[k] = (o, t + t2)
    return out


def _doctest_output(items: list[tuple[int, str]], i: int) -> bool:
    """``items[i]`` is a line of a documentation text (lines split at newlines, one byte apart) that follows an
    interactive prompt line ("    >>> pycurl.version_info()") within a few lines: an example's printed answer."""
    for j in range(i - 1, max(-1, i - 1 - _DOCTEST_LINES), -1):
        if items[j + 1][0] - (items[j][0] + len(items[j][1])) > 1:
            return False
        if _DOCTEST.match(items[j][1]):
            return True
    return False


# a later product in a product list: "PECL_HTTP/4.2.3 PHP/8.2.29 libcurl/8.7.1" is the extension's user agent,
# whose first token is the program and whose later ones name the PHP and libcurl it runs with. A UPnP SERVER
# header lists the platform first and the product last ("Linux/4.4 UPnP/1.0 MiniDLNA/1.2.1").
_LATER_PRODUCT = re.compile(r"(?<![\w./-])[A-Za-z][\w.+-]*/v?\d+\.\d[\w.~+-]*\s+$")
# an interactive session quoted in documentation: pycurl's docstring shows ">>> pycurl.version_info()" answering
# "(3, '7.33.0', ..., 'OpenSSL/0.9.8x', ...)", an example from somebody's FreeBSD machine
_DOCTEST = re.compile(r"(?m)^[ \t]*>>> ")
# a value in a module information table, labelled as the library it was built against: php's krb5 extension
# prints "Library version" | "Kerberos 5 release 1.21.3", the krb5 headers it was compiled with
_LIBRARY_ROW = re.compile(r"(?i)(?:[\w-]+ )?(?:library|header|compiled|built|linked)(?: against| with)? version")
_ROW_GAP = 9


def _info_row_value(items: list[tuple[int, str]], i: int) -> bool:
    """The string at ``items[i]`` is stored directly beside (NUL padding only) a "Library version" label."""
    off, text = items[i]
    if i + 1 < len(items) and items[i + 1][0] - (off + len(text)) <= _ROW_GAP and _LIBRARY_ROW.fullmatch(items[i + 1][1]):
        return True
    if i > 0:
        po, pt = items[i - 1]
        return off - (po + len(pt)) <= _ROW_GAP and bool(_LIBRARY_ROW.fullmatch(pt))
    return False


# a build-configuration report's key naming a dependency: kea's ";;;;   CRYPTO_VERSION:  OpenSSL 3.0.16" is the
# OpenSSL it was built against (linked, not embedded)
_REF_KEY = re.compile(r"\b[A-Z][A-Z0-9]*_VERSION\s*[:=]\s*$")


def _trie_regex(words: Iterable[str]) -> str:
    """Regex matching the longest of ``words`` at a position, built as a prefix trie.

    A trie keeps the per-position cost near the length of the shared prefix instead
    of the number of words, which matters when scanning millions of strings.
    """
    root: dict = {}
    for word in words:
        node = root
        for ch in word:
            node = node.setdefault(ch, {})
        node[""] = {}

    def render(node: dict) -> str:
        ends = "" in node
        children = sorted(ch for ch in node if ch != "")
        if not children:
            return ""
        alts = "|".join(re.escape(ch) + render(node[ch]) for ch in children)
        return "(?:" + alts + ")" + ("?" if ends else "")

    return render(root)


def read_entries(path: str | Path | None = None) -> list[dict[str, Any]]:
    """The signature entries: the shards of a directory (default: the packaged ``data/signatures/``) concatenated
    in file-name order, or one JSON list file."""
    src = Path(path) if path else DATA_DIR
    files = sorted(src.glob("*.json")) if src.is_dir() else [src]
    out: list[dict[str, Any]] = []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RuntimeError(f"cannot load signature data {f}: {exc}") from exc
        if not isinstance(data, list):
            raise RuntimeError(f"signature data {f} must be a JSON list")
        out.extend(data)
    return out


@lru_cache(maxsize=None)
def load_database(path: str | None = None, rules: str | None = None, digests: str = "") -> Database:
    """Load and compile signature data (default: the packaged shards; see ``read_entries``), with the bundled YARA
    rules and the rule files ``rules`` names (``os.pathsep``-separated; None: the ``FIRMBOM_YARA_RULES`` environment).
    ``digests`` (the rule files' SHA-256s) is part of the cache key only: changed rules compile afresh."""
    db = Database(read_entries(path))
    from . import yara_rules as yr
    extra = os.environ.get(yr.ENV, "") if rules is None else rules
    db.attach_yara([yr.BUNDLED, *[x for x in extra.split(os.pathsep) if x.strip()]])
    for problem in db.problems:
        log.warning("signature problem: %s", problem)
    return db


def get_database() -> Database:
    """The signatures with the YARA rules currently configured: the running scan's rule files (keyed by their
    digests), else the ``FIRMBOM_YARA_RULES`` environment."""
    from .yara_rules import ENV, scan_rules
    cfg = scan_rules()
    if cfg is not None:
        return load_database(None, cfg[0], cfg[1])
    return load_database(None, os.environ.get(ENV, ""))


def _bounded(text: str, start: int, end: int, word: str) -> bool:
    """A marker counts only where an identifier starts: "f_open" inside "nf_open" is not FatFs. On the right
    only a letter breaks it, so "esp_timer" still matches "esp_timer_create" and "IDLE" matches "IDLE0"."""
    if word[:1].isalnum() and start > 0 and (text[start - 1].isalnum() or text[start - 1] == "_"):
        return False
    if word[-1:].isalpha() and end < len(text) and text[end].isalpha():
        return False
    return True


def scan_strings(strings: list[tuple[int, str]]) -> list[Hit]:
    """Run every signature over ``(offset, text)`` pairs and return the hits."""
    return get_database().scan(strings)


@lru_cache(maxsize=1)
def oss_signature_names() -> frozenset[str]:
    """Normalised names (and ids) of the open-source projects the signature database knows, with and
    without a "lib" prefix."""
    out = set()
    for sid, sig in get_database().signatures.items():
        if sig.origin == ORIGIN_OSS:
            for x in (sig.name, sid.replace("_", "-")):
                out.update({norm(x), norm(re.sub(r"^lib(?=[a-z0-9]{2})", "", x.lower()))})
    return frozenset(out)
