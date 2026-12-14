"""Turn detector sightings into an SBOM component list.

1. Package-database entries (and other file-owning sightings) become components that own their files.
2. Signature/metadata sightings merge into the owning package when the names agree, otherwise they become
   their own component, recorded as embedded in the file's owner (statically linked or vendored copies).
3. Every executable no one claims becomes a proprietary (or unidentified open-source) component, grouped
   by vendor directory and copyright holder, so proprietary software is listed too, not silently dropped.
4. ELF DT_NEEDED edges become component dependencies.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import posixpath
import re
import struct
import zlib
from functools import lru_cache
from itertools import islice
from pathlib import Path
from typing import Any, Iterable

from ..analyze.facts import FactCache
from ..analyze.view import ScanView
from ..extract.identify import EXECUTABLE_FORMATS
from ..analyze.changelog import PROPERTY as CHANGELOG_CVES, debian_fixed_cves, is_debian_changelog
from ..analyze.signatures import oss_signature_names as _oss_signature_names
from ..core.vercmp import cmp_dpkg
from ..tiers import CONFIRMED_MIN, LEAD, tier_of
from ..model import (ORIGIN_OSS, ORIGIN_PROPRIETARY, ORIGIN_UNKNOWN, YIELDS_NAME_ONLY, YIELDS_TO_IDENTIFIED,
                     Candidate, Component, Evidence, Node)
# moved to firmbom.core unchanged; bound here under their old names for callers that import them from compose
from ..core.names import (ALIASES, ALIAS_PREFIXES, base_name as _base, norm as _norm, hint_in_name,
                          meaningful_name)
from ..core.versions import (SO_RELEASE as _SO_RELEASE, major_in_name_release as _major_in_name_release,
                             release_named as _release_named, release_off_series as _release_off_series,
                             soname_is_release as _soname_is_release, strip_epoch_rev as _strip_epoch_rev,  # noqa: F401
                             filename_version, upstream_version, versions_agree)  # noqa: F401
# moved to compose.comp and compose.purl_cpe unchanged; bound here under their old names for callers
from .comp import VERSION_CONF_MARGIN, _Comp, _pooled, _recipe_of  # noqa: F401
from .purl_cpe import (_PHP_EXT_PATH, _SERVICE_PACK, _cpe_by_name, _cpe_index, _cpe_map_products,  # noqa: F401
                       _enrich_cpes, _kernel_versions, _known_project, _mapped, _owner_file_signature, _pq,
                       _purl_keyed, _snapshot_release, cpe_unmapped, make_cpe, make_purl)
from .passes.releases import (MAX_OWN_FORMAT_READ, _ABI_VERSION_CALL, _ABOUT_DIALOG_PROPS, _ABOUT_VERSION_PROPS,
                              _ADDRESS_QUAD, _ANSI_ESCAPE, _ANSI_RESIDUE, _BUILT_WITH_FORMAT, _CHECK_VERSION_SERIES,
                              _C_STRING, _GEAR, _GEAR_COMPACT, _GEAR_STRING, _HEADER_FORMAT, _LABELLED_LINE,
                              _LITERAL_OWN_RELEASE, _LONG_HEAD_FORMAT, _METAINFO_RELEASES, _MULTIARCH_DIR,
                              _NAMED_V_SLOT, _NEEDED_SERIES, _NUMERIC_VERSION_FORMAT, _OWN_VERSION_SLOT,
                              _PERL_XS_PATH, _PERL_XS_VERSION, _PHP_EXT_VERSION, _PLAIN_VERSION_LINE,
                              _POSITIONAL_ARG, _PRE_RELEASE, _PRE_RELEASE_STR, _PRE_RELEASE_WORD, _PRODUCT_TOKEN,
                              _PROSE_AFTER, _PROSE_BEFORE, _PROTOCOL_NAMES, _PYO3_VERSION, _QMLDIR_ENTRY,
                              _QML_IMPORT, _QT_META_VERSION, _QT_VERSION_FORMAT, _RCS_ID, _REPORT_FIRST,
                              _REPORT_LINE, _RUST_ABOUT_RELEASE, _RUST_AUTHOR_RELEASE, _RUST_RELEASE_AUTHOR,
                              _SNAPSHOT_RELEASE, _STANDALONE_RELEASE, _SYMVER_NODE, _VERSION_CALL,
                              _VERSION_CHECKED_CALLS, _VERSION_WORD, _VERSION_WORDS, _WHAT_VERSION, _WIDE_C_STRING,
                              _distant_own_release, _gear_release, _identity_releases, _needed_series,
                              _neighbour_release, _not_a_release, _plain_version_lines, _subject_names,
                              _wide_about_releases)

from .passes.releases import ReleaseReaders
from .passes.unowned import (CODE_EXT, DATA, FIRMWARE_DIR, FIRMWARE_SKIP, FIRMWARE_VENDORS, LIB_EXT, PKG_STATE_DIR,
                             VENDOR_DIR, _ALPINE_BUILD_DIR, _ARCH_BUILD_DIR, _ARCH_DEBUG_ARCHES, _BARE_RELEASE,
                             _BIN_DIRS, _COMMUNITY_HOLDER, _DEB_BUILD_DIRS, _DWZ_PACKAGE, _ERLANG_APP, _EXEC_FMTS,
                             _FOREIGN, _FW_VERSION, _GENERIC_DIRS, _GHC_LIBRARY, _INTERPRETER_LIB, _LANG_MODULE_DIR,
                             _LANG_RUNTIME_SRCS, _LANG_RUNTIME_TOOLS, _LIBRETRO_CORE, _LIB_NAME, _LIB_PROJECT_BIN,
                             _LOADER_RELEASE, _LUA_SUBMODULE, _MESON_SOURCE_DIR, _MODULE_METADATA, _NAME_VERSION,
                             _NGINX_MODULE, _NOT_PROJECT_DIRS, _OWRT_BUILD_DIR, _PERL_AUTO_DIR, _PLATFORM_DIRS,
                             _PY_ABI_TAG, _PY_EXTENSION, _RELEASE_DIR, _RELEASE_IN_DIR, _ROOT_GENERIC, _ROOT_MARKERS,
                             _RPM_DEBUG_DIR, _RUBY_GEM, _SO_NAME_RELEASE, _SO_SUFFIX, _SRC_PATH, _TCL_PACKAGE_DIR,
                             _UNREADABLE_PROGRAM, _XBPS_BUILD_DIR, _XORG_DRIVER, _app_dir, _build_dir_version,
                             _deb_stem, _known_project_names, _py_imports, _stem, _under_any, build_root,
                             firmware_vendor)


from .passes.unowned import UnownedCode
# licence texts per package: Yocto/Fedora/Arch /usr/share/licenses/<pkg>/, Debian /usr/share/doc/<pkg>/copyright
_LICENSE_FILE = re.compile(r"^/usr/share/(?:licenses|doc|licences)/(?P<pkg>[^/]+)/(?:[^/]+/)?"
                           r"(?:COPYING|LICEN[CS]E|NOTICE|COPYRIGHT|copyright|license|licence|generic_[^/]*)"
                           r"(?:[._-][^/]*)?$")
MAX_LICENSE_TEXT = 1 << 20
# a Debian-family package's own changelog: /usr/share/doc/<binary>/changelog.Debian.gz, whose first entry is
# "<source> (<version>) <suite>; urgency=..."; only the head of the file is read
_DOC_DEBIAN_CHANGELOG = re.compile(r"^/usr/share/doc/(?P<binary>[^/]+)/changelog\.Debian\.gz$")
_CHANGELOG_HEAD = re.compile(r"^(?P<src>[a-z0-9][a-z0-9+.\-]*) \((?P<ver>[^()\s]+)\) [^;]+; urgency=")
MAX_CHANGELOG_SIZE = 4 << 20
MAX_CHANGELOG_HEAD = 512
# copyright notices in binaries: the first files of a component, each scanned up to this size and string count
MAX_BINARY_COPYRIGHT_FILES = 16
MAX_BINARY_SCAN = 64 << 20
MAX_BINARY_STRINGS = 200000
_ART_OUT = re.compile(r"\.(?:odex|vdex|oat|art)$")
_ANDROID_ABI = re.compile(r"\.(?:apk|aab|xapk|apks|apex)/(?:[^/]+/)*?lib/(arm64-v8a|armeabi-v7a|armeabi|x86_64|x86|"
                          r"mips64|mips|riscv64)/[^/]+\.so$")
_ART_DEX = re.compile(r"^(?P<d>.*)/oat/[^/]+/(?P<x>[^/@]+)\.(?:odex|vdex|art)$")
_ART_BOOT = re.compile(r"^(?P<d>.*/framework)/(?:[^/]+/)?boot-(?P<x>[^/@]+)\.(?:oat|vdex|art)$")
_ART_APEX = re.compile(r"/apex@(?P<m>[^@/]+)@[^/]*$")


_APEX_JAVALIB = re.compile(r"/javalib/[^/]+\.jar$")
_ART_APEX_JAR = re.compile(r"/apex@(?P<m>[^@/]+)@(?P<inner>(?:[^@/]+@)*[^@/]+\.jar)@classes\.(?:odex|vdex|art)$")


def _art_apex_jars(rel: str, javalib: dict[str, list[str]]) -> list[str]:
    """Jars inside APEX payloads an ART output was compiled from: ``apex@<module>@javalib@X.jar@classes.odex``
    (the jar of that module) and ``boot-X.oat`` (the boot-classpath jar X, when one APEX ships it)."""
    m = _ART_APEX_JAR.search(rel)
    if m:
        mod = m.group("m")
        return [p for p in javalib.get(m.group("inner").replace("@", "/"), [])
                if f"/{mod}.apex/" in p or f"/{mod}.capex/" in p or f"/{mod}/" in p]
    m = _ART_BOOT.match(rel)
    if m:
        hits = javalib.get(f"javalib/{m.group('x')}.jar", [])
        return hits if len(hits) == 1 else []
    return []


def _art_sources(rel: str) -> list[str]:
    """Shipped files an ART output file was compiled from, most specific first."""
    m = _ART_APEX.search(rel)
    if m:
        mod = m.group("m")
        return [f"/system/apex/{mod}.apex", f"/system/apex/{mod}.capex", f"/system/apex/{mod}_compressed.apex"]
    m = _ART_DEX.match(rel)
    if m:
        return [f"{m.group('d')}/{m.group('x')}.jar", f"{m.group('d')}/{m.group('x')}.apk"]
    m = _ART_BOOT.match(rel)
    if m:
        return [f"{m.group('d')}/{m.group('x')}.jar"]
    return []


# Package ecosystems whose identity is (namespace, name, version) wherever the package sits in the image.
LANG_PURLS = frozenset({"maven", "npm", "pypi", "gem", "nuget", "cargo", "golang", "composer", "hex", "cocoapods",
                        "pub", "swift", "conan", "luarocks"})

# Facts a sighting carries about the software itself (build configuration, applets, boot security):
# they stay with whatever component the sighting merges into. Identity properties (signature id,
# file hints) do not.
FACT_PROPS = ("firmbom:kernel_", "firmbom:busybox_", "firmbom:avb_", "firmbom:secure_boot", "firmbom:fit_",
              "firmbom:uboot_", "firmbom:version_floor", "firmbom:vxworks_")


def _facts(c: Candidate) -> dict[str, str]:
    return {k: v for k, v in c.properties.items() if k.startswith(FACT_PROPS)}


def _series_only(c: Candidate) -> bool:
    """The candidate's version is a release series, not a release (firmbom:version_basis says "series")."""
    return "series" in str(c.properties.get("firmbom:version_basis", ""))


def _note_series(c: Candidate) -> None:
    """Drop a series version in favour of the full release; the series stays as a property."""
    c.properties["firmbom:release_series"] = str(c.version)
    c.properties.pop("firmbom:version_basis", None)
    c.version = None


def _add_prop(comp: "_Comp", key: str, value: str) -> None:
    vals = [v for v in comp.properties.get(key, "").split(", ") if v]
    if value not in vals:
        vals.append(value)
    comp.properties[key] = ", ".join(vals[:10])


def _soname_agrees(binary: str, files: Iterable[str]) -> bool:
    """False when the binary package's name ends in a SONAME major (libnsl2 -> .so.2) and the component's shared
    objects carry only other majors (libnsl.so.1). Components without shared objects, and binary packages whose
    name has no trailing number, agree."""
    m = re.search(r"(\d+)$", binary)
    if not m:
        return True
    majors = {mm.group(1) for f in files for mm in re.finditer(r"\.so\.(\d+)(?=\.|$)", str(f).rsplit("/", 1)[-1])}
    return not majors or m.group(1) in majors


def _changelog_entry(path: Path) -> tuple[str, str] | None:
    """(source package, version) named by the first entry of a Debian changelog (gzip), or None without such an
    entry. The source is the package the changelog belongs to: a binary package's documentation directory carries
    its source's changelog (libaudit1 ships the "audit" changelog)."""
    try:
        with gzip.open(path, "rb") as f:
            head = f.read(MAX_CHANGELOG_HEAD).decode("utf-8", "replace")
    except (OSError, EOFError, zlib.error):  # a valid gzip header over a corrupt deflate body raises zlib.error
        return None
    m = _CHANGELOG_HEAD.match(head.splitlines()[0]) if head.strip() else None
    return (m.group("src"), m.group("ver")) if m else None


KNOWLEDGE_BASIS = "knowledge-base"


@lru_cache(maxsize=1)
def _knowledge_licences() -> dict[str, tuple[str, str]]:
    """lower-case project name -> (licence, project) for the open-source projects firmbom's knowledge base names:
    the signature pack's open-source entries and the fingerprint pack's projects (the signature entry wins)."""
    import lzma

    from ..analyze.signatures import read_entries

    PACK_FILE = Path(__file__).resolve().parents[1] / "data" / "fingerprints.json.xz"
    out: dict[str, tuple[str, str]] = {}
    for p in json.loads(lzma.decompress(PACK_FILE.read_bytes()).decode("utf-8")).get("projects", []):
        if p.get("license") and p.get("name"):
            out.setdefault(str(p["name"]).lower(), (p["license"], p["name"]))
    for s in read_entries():
        if s.get("origin") != "open-source" or not s.get("license"):
            continue
        for key in {str(s.get("name") or "").lower(), str(s.get("id") or "").lower()} - {""}:
            out[key] = (s["license"], s.get("name") or key)
    return out


def _add_basis(comp: "_Comp", lic: str, basis: str) -> None:
    """Record on which evidence a licence found in the image rests: ``firmbom:licence_basis`` lists
    "<licence>: <basis>" entries. A licence from package metadata has no entry: its basis is the database."""
    key = "firmbom:licence_basis"
    entry = f"{lic}: {basis}"
    vals = [v for v in comp.properties.get(key, "").split(" | ") if v]
    if entry not in vals:
        vals.append(entry)
    comp.properties[key] = " | ".join(vals)


def _note_upstream(comp, version: str) -> None:
    """The upstream release a merged sighting states, for the CPE: only when it agrees with the package's own
    version (libglib-2.0-0 1:2.78.6-r0 is not release "2.0"; a disagreeing sighting is another copy or noise)."""
    own = getattr(comp, "version", None)
    if own:
        up = upstream_version(own)
        if re.match(r"^\d{4}-\d{2}-\d{2}", up) and re.match(r"^v?\d+\.\d", version) and \
                not re.match(r"^\d{4}[-.]\d{2}[-.]\d{2}", version):
            # a package versioned by the date of the commit it was built from (OpenWrt wpad 2018-05-21-62566bc2):
            # vulnerability data names releases, so the release the program states ("hostapd v2.7-devel") keys the
            # CPE; the package version stays the component's version
            if "firmbom:upstream_version" not in comp.properties:
                comp.properties["firmbom:upstream_version"] = version.lstrip("v")
                comp.properties["firmbom:upstream_version_basis"] = "release stated by the program (snapshot package)"
            return
        if not versions_agree(up, version):
            return
        if up.startswith(version) and re.match(r"(?:\.\d|p\d|[a-z]\b|[a-z]\d)", up[len(version):]):
            return  # the package states the release more precisely (9.6p1-r0 against a sighting "OpenSSH_9.6")
    comp.properties.setdefault("firmbom:upstream_version", version)


def _below_floor(version: str, c: Candidate) -> bool:
    """``version`` is older than the release the sighting's own symbol versions require
    (``firmbom:version_floor``): it cannot be this copy's release."""
    floor = c.properties.get("firmbom:version_floor")
    if not floor or not version:
        return False
    from ..analyze.detectors.symbol_versions import vkey
    return _older(vkey(upstream_version(version)), vkey(floor))


def _older(have: tuple, need: tuple) -> bool:
    """have < need on their common prefix only ("1.2" is not older than "1.2.12": it may be abbreviated);
    a letter against a number ends the comparison."""
    for a, b in zip(have, need):
        if type(a) is not type(b):
            return False
        if a != b:
            return a < b
    return False


def _variant_names(sid: str | None) -> tuple[str, ...]:
    """Names of the API-compatible forks of signature ``sid`` (data: ``variant_of``)."""
    if not sid:
        return ()
    from ..analyze.signatures import get_database
    db = get_database()
    out: set[str] = set()
    for v in db.variants.get(sid, ()):
        out.update((v, db.signatures[v].name))
    return tuple(sorted(out))


def _two_projects(a: str, b: str) -> bool:
    """Two different names that are each a project the signatures know: open2300 is not open62541 and gnupg1
    is not gnupg, though their names agree once trailing digits are dropped."""
    na, nb = _norm(a), _norm(b)
    known = _oss_signature_names()
    return na != nb and na in known and nb in known


def names_match(sig_name: str, pkg: _Comp) -> bool:
    s = _base(sig_name)
    if not s:
        return False
    names = {pkg.name, *pkg.other_names}
    src = pkg.properties.get("firmbom:source_package")
    if src:
        names.add(_recipe_of(src) or src)
    for n in names:
        b = _base(n)
        if not b:
            continue
        lang = _RECIPE_PREFIX.match(n.lower())
        if lang and _base(n.split("-", 1)[0]) == s:
            continue  # python3-requests is a Python module, not Python (python3-core's recipe "python3" is)
        if (b == s or (len(s) >= 4 and (b.startswith(s) or s.startswith(b) and len(b) >= 4))) and not \
                _two_projects(sig_name, n):
            return True
        al = ALIASES.get(sig_name) or ALIASES.get(s)
        if al and (b in al or _norm(n) in al):
            return True
        pre = ALIAS_PREFIXES.get(sig_name) or ()
        if pre and n.lower().startswith(pre):
            return True
    return False


_PLAIN_EXT = re.compile(r"\.(img|bin|elf|gz|xz|lzma|bz2|zst|lz4|lzo|ub|uimage|raw|fw|hex|srec|s19|axf|out)$", re.I)


_RECIPE_PREFIX = re.compile(r"^(?:python3?|perl|ruby|nodejs|node|lua|php|rust|go)-(.+)$")


def _own_banner(c: Candidate) -> bool:
    return c.properties.get("firmbom:identity_basis") == "own-banner"


def _kernel_part(c: Candidate) -> bool:
    """An in-tree kernel module attributed to the kernel: a loadable piece of the kernel build itself, not a copy
    of the kernel compiled into another program, so the kernel release the image states (its module tree, boot
    files) is the module's release too."""
    return c.cpe == "linux:linux_kernel" and bool(c.properties.get("firmbom:kernel_module"))


def file_relates(sig: Candidate, path: str) -> bool:
    """Does the file's name say it *is* this component (rather than embedding it)?"""
    if sig.properties.get("firmbom:identity_basis") == "own-banner":
        return True  # the project's package banner in a program linked to the project's own library
    base = meaningful_name(path).lower()
    stem = _base(_PLAIN_EXT.sub("", LIB_EXT.sub("", base)))
    s = _base(sig.name)
    if not stem or not s:
        return False
    if stem == s or (len(s) >= 4 and stem.startswith(s)):
        return True
    al = ALIASES.get(sig.name) or set()
    if stem in al:
        return True
    hints = sig.properties.get("firmbom:file_hints", "")
    return any(hint_in_name(h, base) for h in hints.split(","))


_SO_FULL_RELEASE = re.compile(r"/lib[\w+-]+\.so\.((\d+)\.(\d+)\.\d+)$")
_SHARED_LIB_NAME = re.compile(r"\.(?:so|dll|dylib)(?:\.[\d.]+)?$|\.so\.", re.I)
_SO_NUMBER = re.compile(r"(lib[\w+-]+?)\.so\.(\d+)(?:\.[\d.]+)?$")
_MAJOR_ONLY = re.compile(r"\d{2,3}")
_HEADER_BYTES = 64


def _soname_release_line(files: Iterable[str], lst: list[Candidate]) -> "str | bool | None":
    """The release of a versionless sighting's libraries read off a sibling build whose soname number is its
    release major (ICU: libicudata.so.58 is ICU 58, so libicuuc.so.58 is 58 and libicuuc.so.49 is not): that
    release when exactly one sibling line matches, False when the family is there but on other lines only,
    None when nothing says."""
    mine = [m for f in files for m in [_SO_NUMBER.search(f.rsplit("/", 1)[-1])] if m]
    if not mine:
        return None
    family = False
    found: set[str] = set()
    for o in lst:
        if not o.version:
            continue
        major = o.version.split(".", 1)[0]
        if len(major) < 2 or not major.isdigit():
            continue
        for f in o.files:
            m = _SO_NUMBER.search(f.rsplit("/", 1)[-1])
            if not m or m.group(2) != major:
                continue
            for x in mine:
                if len(posixpath.commonprefix([x.group(1), m.group(1)])) >= 6:
                    family = True
                    if x.group(2) == major:
                        found.add(o.version)
    if len(found) == 1:
        return found.pop()
    return False if family and not found else None


def _other_soname(files: Iterable[str], path: str) -> bool:
    """``path`` is a shared library whose name another of ``files`` has with a different soname number."""
    m = re.fullmatch(r"(.+?\.so)\.(\d+)(?:\.[\d.]+)?", path.rsplit("/", 1)[-1])
    if not m:
        return False
    for f in files:
        o = re.fullmatch(r"(.+?\.so)\.(\d+)(?:\.[\d.]+)?", f.rsplit("/", 1)[-1])
        if o and o.group(1) == m.group(1) and o.group(2) != m.group(2):
            return True
    return False


def _signature_lists(c: Candidate, path: str) -> bool:
    """The sighting's signature names the file as one of the project's own (a member or hint file: pfctl for
    pf, awk for gawk), however unlike the project's name the file name is."""
    sid = c.properties.get("firmbom:signature")
    if not sid:
        return False
    from ..analyze.signatures import get_database
    sig = get_database().signatures.get(sid)
    if sig is None:
        return False
    base = path.rsplit("/", 1)[-1]
    return Composer._is_member_file(sig, path) or any(rx.fullmatch(base.lower()) for rx in sig.hint_files)


def _combine_conf(evs: Iterable[Evidence]) -> float:
    p = 1.0
    for e in evs:
        p *= 1.0 - max(0.0, min(0.99, e.confidence))
    return round(1.0 - p, 3)


# Identity bases that name a file's package exactly (the file's own bytes or build id match a recorded release).
EXACT_BASES = frozenset({"known-file hash", "build-id (debuginfod)"})
# Properties a fingerprint sighting states about its own evidence; recounted when that evidence changes.
FINGERPRINT_PROPS = ("firmbom:fingerprint", "firmbom:fingerprint_score", "firmbom:fingerprint_margin",
                     "firmbom:fingerprint_matched", "firmbom:fingerprint_unique", "firmbom:fingerprint_shared",
                     "firmbom:possible_versions", "firmbom:fingerprint_version", "firmbom:fingerprint_family",
                     "firmbom:fingerprint_literal_near")


def _is_exact(comp: "_Comp") -> bool:
    """A component whose files an exact identity names: a recorded file hash or build id, or a package database."""
    if comp.properties.get("firmbom:identity_basis") in EXACT_BASES:
        return True
    return any(e.method == "known-file" or e.method.startswith("package-db") for e in comp.evidence)


def _fingerprint_only(x: "Candidate | _Comp") -> bool:
    """A sighting made by feature fingerprints (it names a project, but not a release). A component keeps the mark
    when other sightings of the same project joined it (a signature's sighting of its library file); the mark
    goes when the fingerprint evidence does (``_recount``)."""
    return x.properties.get("firmbom:fingerprint") == "true"


def _identified_by_more(c: "_Comp") -> bool:
    """A component some other kind of sighting names too (a signature, a package record, a version string), not
    a fingerprint sighting alone."""
    return not _fingerprint_only(c) or any(not e.method.startswith("binary:fingerprint:") for e in c.evidence)


def _same_upstream(a: "_Comp", b: "_Comp") -> bool:
    """Two components of one upstream project: the same CPE vendor and product (libxtables, a part of the
    netfilter iptables source, is "netfilter:iptables" like iptables itself)."""
    def vp(c: "_Comp") -> tuple[str, str] | None:
        # (a full CPE name "cpe:2.3:a:vendor:product:...", or the signature pack's "vendor:product")
        parts = (c.cpe or "").split(":")
        if parts[0] == "cpe":
            parts = parts[3:]
        return (parts[0], parts[1]) if len(parts) > 1 and parts[0] and parts[1] not in ("", "*") else None
    x, y = vp(a), vp(b)
    return x is not None and x == y


# A fingerprint sighting whose coverage of its project is below this is a weak resemblance (HTTP reason phrases,
# option names): on a file another component already names it adds nothing (libmicrohttpd in lighttpd).
WEAK_FINGERPRINT = 0.15
# Below this a fingerprint is a partial resemblance: it yields a file that a package record of another project
# names exactly (the package database is the better reading of what that file is).
PARTIAL_FINGERPRINT = 0.3
# The version bases of a release read from the fingerprinted file's own version literal (fingerprints.
# _version_from_literals): one of the releases the features allow, a release of the project the pack knows, a release
# on one of its lines next to what the features allow. The first and last tie the literal to the features' releases.
_LITERAL_BASES = ("fingerprint-and-version-string", "fingerprint-project-and-version-string",
                  "fingerprint-project-line-and-version-string")


def _static_copy(c) -> bool:
    """A fingerprint that covers most of its project (PARTIAL_FINGERPRINT) with features mostly its own: an embedded
    copy of the project, not a resemblance through code it shares with another one."""
    p = c.properties
    try:
        score = float(p.get("firmbom:fingerprint_score", ""))
        matched, unique = int(p.get("firmbom:fingerprint_matched", "")), int(p.get("firmbom:fingerprint_unique", ""))
    except ValueError:
        return False
    return score >= PARTIAL_FINGERPRINT and matched > 0 and unique >= 0.5 * matched


def _evidence_file(e: Evidence) -> str:
    """The file an evidence item is located in ("path#0x<offset>" or "path")."""
    return (e.location or "").split("#0x", 1)[0]


class Composer(ReleaseReaders, UnownedCode):
    def __init__(self, view: ScanView, facts: FactCache, options: dict[str, Any] | None = None):
        self.view = view
        self.facts = facts
        self.opts = options or {}
        self.comps: dict[tuple[str, str], _Comp] = {}
        self.file_owner: dict[str, tuple[str, str]] = {}
        self.nodes_by_path: dict[str, Node] = {n.path: n for n in view.nodes}
        self.file_compilers: dict[str, set[str]] = {}
        self.declared: list[Candidate] = []  # packages listed by SBOMs shipped in the image
        # a build/name group that gave files to an identified project -> that project's component key
        self._yielded_to: dict[tuple[str, str], tuple[str, str]] = {}
        self._doc_dirs: dict[tuple[str, str], set[str]] = {}  # component -> /usr/share/doc/<pkg> it was linked to
        self._changelogs: dict[str, list[Node]] = {}  # /usr/share/doc/<pkg> -> its changelog.Debian[.<arch>].gz
        self._listers: dict[str, list[tuple[str, str]]] | None = None  # path -> the packages listing it

    # --------------------------------------------------------------- helpers
    def _key(self, c: Candidate) -> tuple[str, str]:
        return (c.group_key or f"name:{_norm(c.name)}", (c.version or "").strip())

    def _in_code(self, c: Candidate) -> bool:
        """Whether a sighting was made in an executable."""
        return any((n := self.nodes_by_path.get(f)) is not None and n.fmt in _EXEC_FMTS for f in c.files)

    def _header_statement(self, c: Candidate) -> bool:
        """Whether a sighting is only a statement in the first bytes of non-executable files."""
        if not c.evidence or self._in_code(c):
            return False
        for e in c.evidence:
            off = (e.location or "").rpartition("#0x")[2]
            if not off or not re.fullmatch(r"[0-9a-f]+", off) or int(off, 16) >= _HEADER_BYTES:
                return False
        return True

    def _new(self, c: Candidate, owner: bool) -> _Comp:
        k = self._key(c)
        comp = _Comp(key=k, name=c.name, version=c.version, type=c.type, origin=c.origin, supplier=c.supplier,
                     licenses=list(dict.fromkeys(x for x in c.licenses if x)), purl_type=c.purl_type,
                     namespace=c.namespace, cpe=c.cpe, files=set(c.files), evidence=list(c.evidence),
                     properties=dict(c.properties), owner=owner, group_key=k[0], description=c.description)
        self.comps[k] = comp
        return comp

    # ----------------------------------------------------------------- phases
    def run(self, cands: list[Candidate]) -> list[_Comp]:
        for c in cands:
            src = c.properties.get("firmbom:source_package")
            if src and "/" in src:  # OpenWrt "package/libs/ustream-ssl" -> "ustream-ssl"
                c.properties["firmbom:source_path"] = src
                c.properties["firmbom:source_package"] = src.rstrip("/").rsplit("/", 1)[-1]
        owners = [c for c in cands if c.owns_files]
        others = [c for c in cands if not c.owns_files]
        # 1. owners
        for c in sorted(owners, key=lambda c: -max((e.confidence for e in c.evidence), default=0)):
            if c.properties.pop("firmbom:only_if_unowned", None) and c.files:
                # a fallback identity (a .NET assembly's own name, the Android platform for AOSP interface
                # libraries): it takes only the files no stronger owner listed
                free = [f for f in c.files if f not in self.file_owner]
                if not free:
                    if c.properties.pop("firmbom:nested_if_owned", None):
                        # its own identity inside the package that ships it (a Wi-Fi firmware blob of a
                        # firmware package): reported as a component embedded in that package
                        others.append(Candidate(**{**c.__dict__, "owns_files": False}))
                    continue
                c.properties.pop("firmbom:nested_if_owned", None)
                c = Candidate(**{**c.__dict__, "files": free})
            k = self._key(c)
            comp = self.comps.get(k)
            if comp is None:
                comp = self._new(c, owner=True)
            else:
                comp.absorb(c)
            for f in c.files:
                self.file_owner.setdefault(f, k)
        # 1b. files unpacked from an owned file (members of libfoo.a, entries of an .apk/.jar, a kernel
        #     image's decompressed payload) belong to the same component
        self._inherit_ownership()
        self._derived_ownership()
        self._regroup_member_libraries(others)
        gone = {id(c) for c in self._drop_other_projects_literals(others)}
        others = [c for c in others if id(c) not in gone]
        # 2. versionless sightings merge into a single versioned sibling (an owner's version counts too)
        by_group: dict[str, list[Candidate]] = {}
        for c in others:
            by_group.setdefault(c.group_key or f"name:{_norm(c.name)}", []).append(c)
        owner_versions: dict[str, set[str]] = {}
        for c in owners:
            if c.version:
                owner_versions.setdefault(c.group_key or f"name:{_norm(c.name)}", set()).add(c.version)
        for g, lst in by_group.items():
            full = {c.version for c in lst if c.version and not _series_only(c)} | owner_versions.get(g, set())
            for c in lst:
                if c.version and _series_only(c) and any(v.startswith(c.version + ".") for v in full):
                    # a release series read off an ABI marker ("6" from QNX's libc.so.3) beside the full release
                    # of the same series stated elsewhere: one component, the full release
                    _note_series(c)
            for c in lst:
                if c.version and _MAJOR_ONLY.fullmatch(c.version):
                    # a release major read off a data-file name or soname ("58" from icudt58l) beside the one
                    # full release of that major stated elsewhere ("58.2"): the full release
                    longer = {v for v in full if v.startswith(c.version + ".")}
                    if len(longer) == 1:
                        c.properties.setdefault("firmbom:release_series", c.version)
                        c.version = longer.pop()
            code = {c.version for c in lst if c.version and self._in_code(c)}
            if len(code) == 1 and g.startswith("sig:"):
                main = next(iter(code))
                for c in lst:
                    if c.version and c.version != main and self._header_statement(c):
                        # a release in the header of a data file (a configuration image the project's tool
                        # wrote) beside the one release the project's code states: the code's component; the
                        # data file's statement says which tool release wrote it, not a second release of the
                        # project, and is kept as a property
                        c.properties["firmbom:data_file_version"] = f"{c.version} (header of {c.files[0]})"
                        c.version = main
            line_blocked: set[int] = set()
            for c in lst:
                if not c.version:
                    line = _soname_release_line(c.files, lst)
                    if isinstance(line, str):
                        c.version = line
                    elif line is False:
                        line_blocked.add(id(c))
            same_file: set[int] = set()  # releases taken from a sibling in the same file: never a banner's own
            for c in lst:
                if c.version or not c.files or \
                        c.properties.get("firmbom:identity_basis") == "header-instantiation":
                    continue
                # the release a sibling sighting states in the very same files: one copy of the project seen
                # twice (bzip2's fingerprint and its "1.0.5, 10-Dec-2007" in one static program), not a second,
                # unversioned component; taken only when every file of it carries one release. A fingerprint's
                # possible releases do not veto it: the pack's feature sets come from distribution builds, and a
                # static build of another configuration misses or adds features (corpus C: libjpeg-turbo 3.0.4
                # and 2.1.5.1, Mbed TLS 3.6.5 all read as a neighbouring release the pack also holds)
                same = [o for o in lst if o.version and o is not c and set(o.files) & set(c.files)]
                rels = {o.version for o in same}
                if len(rels) != 1 or not all(any(f in o.files for o in same) for f in c.files):
                    continue
                c.version = next(iter(rels))
                c.properties["firmbom:version_basis"] = "release stated in the same file"
                same_file.add(id(c))
            versions = {c.version for c in lst if c.version} | owner_versions.get(g, set())
            # a program identified by its own version format takes a sibling's release only from the same
            # kind of evidence: "GCC: (...) 12.4.0" in some file says what compiled that file, not which
            # gcc an unversioned gcc driver elsewhere in the image is
            own_versions = {c.version for c in lst if c.version and _own_banner(c) and id(c) not in same_file} | \
                owner_versions.get(g, set())
            if len(versions) != 1:
                continue  # several releases of it in the image (gcc 12 and 13): which one is unknown
            # (a library of another ABI series is another release line: libssl.so.3 beside the "OpenSSL 1.1.1w"
            # of libssl.so.1.1)
            versioned = [f for c in lst if c.version for f in c.files]
            # the one release is stated by a file the project installs beside its programs (detect_version_files,
            # found only where the image holds the project's own files): its unversioned sightings take it
            release_file = any(c.version and c.properties.get("firmbom:version_basis") == "release file" for c in lst)
            for c in lst:
                if c.properties.get("firmbom:identity_basis") == "header-instantiation":
                    continue  # headers compiled into this program: another file's release is not this one's
                if _fingerprint_only(c):
                    continue  # a fingerprint names the project only: a sibling's release is not read into it
                if not c.version and c.files and self._in_code(c) and not release_file and not _kernel_part(c) and \
                        not any(file_relates(c, f) for f in c.files):
                    continue  # a copy compiled into another program: the system library's release is not its own
                if not c.version and (own_versions == versions or not _own_banner(c)):
                    if (_other_series(self._with_sonames(c.files), self._with_sonames(versioned))
                            or id(c) in line_blocked):
                        continue
                    if _below_floor(next(iter(versions)), c):
                        # its own symbol versions need a later release (Bitdefender's bundled libgcc_s defines
                        # GCC_7.0.0 beside the system's gcc 4.5.3): another build of the project
                        continue
                    c.version = next(iter(versions))
                    if c.files and not set(c.files) & set(versioned):
                        # (a fileless sighting, facts about the project such as kernel module signing, has no
                        # file of its own to be another build: it keeps only facts, so it can join a package)
                        # the release was seen in other files only: a statically linked copy can be another
                        # release than the shared library next to it, so say how this version was reached
                        c.properties["firmbom:version_basis"] = "inferred-from-sibling-file"
        # 3. non-owning sightings; those that state a release first, so that an unversioned sighting of the
        #    same file folds into it instead of the release spreading to every unversioned file of the group
        #    (among those, the better-evidenced first: a tie used to fall to detector module order, so a soname
        #    guess could win over a build path; the sort is stable, so equal evidence keeps its order)
        for c in sorted(others, key=lambda c: (not c.version, -max((e.confidence for e in c.evidence), default=0.0))):
            self._place(c)
        self._merge_module_twins()
        self._merge_kernel_module_signatures()
        self._releases_in_member_names()
        self._merge_same_package()
        self._merge_signature_into_maven()
        self._fork_over_parent()
        self._merge_renamed_packages()
        self._merge_distro_language_twins()
        self._merge_archive_members()
        self._derived_ownership(listed=True)  # again: sources placed in step 3 (a jar named by its own manifest)
        self._members_leave_build_groups()
        self._yield_to_exact()  # W4: a generic sighting never keeps a file an exact identity names
        self._yield_fingerprints()
        self._yield_instantiations()
        self._yield_code_matches()
        # a versionless sighting in the project's own library joins the project's one other component before
        # sightings read releases of their own
        self._fold_fingerprint_members()
        self._read_fingerprint_releases()
        self._realname_release_versions()
        # again: a fingerprint sighting that held a file outside the archive (libcurl.a's url.o beside ookla) is
        # left with archive members only once the fingerprints yielded
        self._merge_archive_members()
        # (one component per identified project before unattributed files look for their project's component)
        self._merge_split_projects()
        # 4. unattributed executables
        self._proprietary()
        self._merge_split_projects()  # W4: one project's files sighted apart in one place are one component
        for f, labels in self.file_compilers.items():
            k = self.file_owner.get(f)
            if k in self.comps:
                for label in sorted(labels):
                    _add_prop(self.comps[k], "firmbom:compiler", label)
        # 5. finalize
        for comp in self.comps.values():
            if comp.owner:
                for f in comp.files:
                    self.file_owner.setdefault(f, comp.key)
        # 6. licence texts shipped in the image (/usr/share/licenses/<pkg>/COPYING ...)
        self._license_files()
        self._debian_changelog_versions()
        self._binary_copyright()
        self._knowledge_declared()
        self._doc_changelogs()
        self._changelog_fixes()
        # 7. SBOMs shipped in the image: corroborate what was detected, report what was not
        self._reconcile_declared()
        # 8. a version below the release its own symbol versions require cannot be right
        self._check_version_floors()
        # 9. a package's library whose file name states another release of the same series
        self._file_name_releases()
        # 10. a framework's own component directories are parts of the framework
        self._nest_framework_parts()
        return list(self.comps.values())

    def _nest_framework_parts(self) -> None:
        """ESP-IDF's own component directories (hal, esp_wifi, nvs_flash: idf-component:* sightings) are parts of
        the framework, not projects of their own. Each sits in the one esp-idf component that shares its file or
        its host, so the SBOM nests it there (CycloneDX containment, firmbom:part_of) instead of listing it beside
        the framework as a separate identity. Upstream projects IDF vendors (lwip, mbedtls, freertos) keep their
        own identity and place."""
        frameworks = [c for c in self.comps.values() if c.group_key == "sig:esp_idf"]
        if not frameworks:
            return
        for c in self.comps.values():
            if not c.group_key.startswith("idf-component:"):
                continue
            hosts = [h for h in frameworks if (h.files & c.files) or (h.embedded_in & c.embedded_in)]
            if len(hosts) != 1:
                continue
            c.embedded_in = {hosts[0].key}
            c.properties["firmbom:part_of"] = hosts[0].name

    def _realname_release_versions(self) -> None:
        """An identified project without a release (found by its code or symbols, not a version string) owning its
        own shared libraries whose real names state a full release (libmbedtls.so.2.28.9): that release, when the
        project is one that names its libraries by release (data/so_release.json: Mbed TLS, zlib, ncurses) and
        every such library agrees. Most projects put an ABI number there instead (libmnl.so.0.2.0 is libmnl 1.0.5,
        libxml2.so.16.1.3 is libxml2 2.15.3), so a real name says nothing of the release for a project not listed;
        a two-part number (libfoo.so.1.3) may be a soname series and is not used either."""
        from ..analyze.signatures import get_database
        db = get_database()
        named: dict[str, list[_Comp]] = {}
        for c in self.comps.values():
            named.setdefault(_norm(c.name), []).append(c)
        for comp in list(self.comps.values()):
            if comp.version or comp.type == "cryptographic-asset" or not comp.files or \
                    any(o.version for o in named.get(_norm(comp.name), ()) if o is not comp):
                continue
            sid = comp.properties.get("firmbom:signature")
            sigs = [s for s in db.signatures.values() if s.id == sid or _norm(s.name) == _norm(comp.name)]
            if not sigs:
                continue
            releases: dict[str, str] = {}
            for f in sorted(comp.files):
                if comp.owner and self.file_owner.get(f, comp.key) != comp.key:
                    continue  # listed, but another component owns it
                base = f.rsplit("/", 1)[-1]
                m = _SO_RELEASE.search(base)
                if m is None or base.startswith("ld-"):
                    continue
                rel = _major_in_name_release(base) or (
                    m.group(1) if _release_named(base.split(".so", 1)[0], m.group(1)) else None)
                if rel is None or rel.count(".") < 2:
                    continue
                low = base.lower()
                # the library is the project's own by name: a member or hint file, or a file hint in its name
                if any(self._is_member_file(s, f) or any(rx.fullmatch(low) for rx in s.hint_files)
                       or any(hint_in_name(h, low) for h in s.file_hints) for s in sigs):
                    releases[f] = rel
            if len(set(releases.values())) != 1:
                continue
            f, rel = min(releases.items())
            comp.version = rel
            comp.properties["firmbom:version_basis"] = "library file name"
            comp.evidence.append(Evidence("filename-version", "release in the real name of the project's library",
                                          location=f, quote=f.rsplit("/", 1)[-1], confidence=0.5))

    def _file_name_releases(self) -> None:
        """A package database entry (libmbedtls 2.14.1-1) owning a library whose file name states a full release
        of the same major but another minor (libmbedcrypto.so.2.12.0): the file was not built from the recorded
        release (a stale or hand-copied file); the conflict is recorded, the package version stays."""
        for comp in self.comps.values():
            if not comp.owner or not comp.version or not any(e.method.startswith("package-db")
                                                              for e in comp.evidence):
                continue
            up = upstream_version(comp.version).split(".")
            if len(up) < 2 or not (up[0].isdigit() and up[0] != "0"):
                continue
            for f in sorted(comp.files):
                m = _SO_FULL_RELEASE.search(f)
                if not m:
                    continue
                major, minor = m.group(2), m.group(3)
                rel = m.group(1)
                if major == up[0] and minor != re.match(r"\d*", up[1]).group(0) and \
                        not versions_agree(rel, upstream_version(comp.version)):
                    comp.conflicts.add(rel)
                    comp.evidence.append(Evidence("filename:soname", "library file name states another release",
                                                  f, rel, 0.3))


    def _merge_module_twins(self) -> None:
        """A build-module listing (Android NOTICE: ``curl_v_curl-8_0_1`` owning /system/bin/curl) and the
        signature component of the same project and version found in other files (a static copy inside
        another binary) are one component with several occurrences."""
        sigs: dict[tuple[str, str], list[_Comp]] = {}
        for comp in self.comps.values():
            # signature sightings and bundled-class sightings (classes.dex): same version, or neither versioned
            if comp.group_key.startswith("sig:") or (comp.evidence and all(
                    e.method.startswith("java-classes") for e in comp.evidence)):
                sigs.setdefault((_norm(comp.name), comp.version or ""), []).append(comp)
        moved: dict[tuple[str, str], tuple[str, str]] = {}
        modules: dict[str, list[_Comp]] = {}
        for comp in list(self.comps.values()):
            if not comp.group_key.startswith("android-module:"):
                continue
            modules.setdefault(_norm(comp.name), []).append(comp)
            for twin in sigs.get((_norm(comp.name), comp.version or ""), []):
                if twin.key not in self.comps or twin.key == comp.key:
                    continue
                self._fold(comp, twin)
                moved[twin.key] = comp.key
        # A platform build compiles every copy of a project from one source tree: when the build-module
        # listing gives the project a single version, the unversioned signature sightings of it (static copies
        # whose strings carry no version) and the versioned ones that agree with it are that module.
        for name, mods in modules.items():
            versions = {m.version for m in mods if m.version}
            if len(versions) != 1:
                continue
            v = next(iter(versions))
            comp = next(m for m in mods if m.version == v)
            for (sname, sver), twins in sigs.items():
                if sname != name or (sver and (sver == v or not versions_agree(sver.lstrip("rR"), v.lstrip("rR")))):
                    continue
                for twin in twins:
                    if twin.key not in self.comps or twin.key == comp.key or twin.key in moved:
                        continue
                    if not sver:
                        _add_prop(comp, "firmbom:version_basis", "build-module listing (unversioned copies)")
                    self._fold(comp, twin)
                    moved[twin.key] = comp.key
        # An unversioned module listing and the one versioned identification of the same name elsewhere
        # (a library's own version file, "firebase-messaging 21.0.1") are one component: the listing's files
        # and licences join the versioned one.
        by_name: dict[str, list[_Comp]] = {}
        for comp in self.comps.values():
            if comp.version and comp.type != "cryptographic-asset" and not comp.group_key.startswith("android-module:"):
                by_name.setdefault(_norm(comp.name), []).append(comp)
        for name, mods in modules.items():
            if any(m.version for m in mods):
                continue
            versioned = [c for c in by_name.get(name, []) if c.key not in moved]
            if len({c.version for c in versioned}) != 1 or len(versioned) != 1:
                continue
            target = versioned[0]
            for m in mods:
                if m.key in self.comps and m.key not in moved:
                    self._fold(target, m)
                    moved[m.key] = target.key
        self._redirect(moved)

    def _merge_kernel_module_signatures(self) -> None:
        """An out-of-tree module reported from its modinfo (kmod-tfat 3015.1.29.5_1) and the signature of the
        project that names that module file among its members (Tuxera FAT: tfat.ko) are one component under
        the project's name. The modinfo release may carry a "v" the project's banner does not (lctserial's
        "v0.03"); a release that disagrees keeps them apart. A library compiled into a module (zlib inside a
        vendor driver) does not list the module as its member and stays a component of its own."""
        from ..analyze.signatures import get_database
        db = get_database()
        by_file: dict[str, list[_Comp]] = {}
        for comp in self.comps.values():
            if comp.group_key.startswith("sig:") and comp.group_key != "sig:linux_kernel":
                for f in comp.files:
                    by_file.setdefault(f, []).append(comp)
        moved: dict[str, str] = {}
        for comp in list(self.comps.values()):
            if not comp.group_key.startswith("kmod:") or comp.key in moved or not comp.files:
                continue
            twins = {t.key: t for f in comp.files for t in by_file.get(f, ())
                     if t.key in self.comps and t.key not in moved}
            owners = []
            for t in twins.values():
                sig = db.signatures.get(t.group_key[4:])
                if sig is not None and sig.members and all(self._is_member_file(sig, f) for f in comp.files):
                    owners.append(t)
            if len(owners) != 1:
                continue
            target = owners[0]
            mine, theirs = (comp.version or "").lstrip("vV"), (target.version or "").lstrip("vV")
            if mine and theirs and mine != theirs and not versions_agree(mine, theirs):
                continue
            if not target.version and comp.version:
                target.version = mine
            self._fold(target, comp)
            moved[comp.key] = target.key
        self._redirect(moved)

    def _releases_in_member_names(self) -> None:
        """A project that installs its libraries under their release (uClibc's libuClibc-0.9.33.2.so,
        ld-uClibc-0.9.33.2.so, libm-0.9.33.2.so) states the release in the file names its signature lists as
        members. An unversioned component whose release-named members all name one release is that release.
        Files of other content without a release name beside them (the system's libc.so.0 next to an add-on
        package's libuClibc-0.9.28.so) are another build: the release-named ones become a component of their
        own. Several releases among the names say nothing."""
        from ..analyze.signatures import get_database
        db = get_database()
        for comp in list(self.comps.values()):
            if comp.version or not comp.group_key.startswith("sig:") or comp.key not in self.comps:
                continue
            sig = db.signatures.get(comp.group_key[4:])
            if sig is None or not sig.members:
                continue
            named: dict[str, str] = {}
            for f in comp.files:
                m = _MEMBER_RELEASE_SO.search(f.rsplit("/", 1)[-1])
                if m and self._is_member_file(sig, f):
                    named[f] = m.group(1)
            # the project's own library must be among them (libuClibc-0.9.28.so): a vendor SDK that suffixes its
            # libraries with its toolchain's C library release (Ralink's libnvram-0.9.28.so) states no release
            # of its own
            if len(set(named.values())) != 1 or not any(
                    rx.fullmatch(f.rsplit("/", 1)[-1]) for f in named for rx in sig.owner_files):
                continue
            release = next(iter(named.values()))
            sha = {f: getattr(self.nodes_by_path.get(f), "sha256", None) for f in comp.files}
            named_sha = {sha[f] for f in named} - {None}
            rest = [f for f in comp.files if f not in named and not (sha[f] and sha[f] in named_sha)]
            ev = Evidence("filename-version", "release in the file names of the project's libraries",
                          location=min(named), quote=min(named).rsplit("/", 1)[-1], confidence=0.6)
            if not rest:
                comp.version = release
                comp.properties["firmbom:version_basis"] = "library file name"
                comp.evidence.append(ev)
                continue
            moved = set(named) | {f for f in comp.files if sha[f] and sha[f] in named_sha}
            key = (comp.group_key, release)
            twin = self.comps.get(key)
            if twin is None:
                twin = _Comp(key=key, name=comp.name, version=release, type=comp.type, origin=comp.origin,
                             supplier=comp.supplier, licenses=list(comp.licenses), purl_type=comp.purl_type,
                             namespace=comp.namespace, cpe=comp.cpe, owner=comp.owner, group_key=comp.group_key,
                             description=comp.description, cpe_part=comp.cpe_part,
                             properties={k: v for k, v in comp.properties.items()
                                         if k in ("firmbom:signature", "firmbom:category", "firmbom:origin")})
                self.comps[key] = twin
            twin.files |= moved
            twin.evidence += [e for e in comp.evidence if (e.location or "").split("#", 1)[0] in moved] + [ev]
            twin.properties["firmbom:version_basis"] = "library file name"
            comp.files -= moved
            comp.evidence = [e for e in comp.evidence if (e.location or "").split("#", 1)[0] not in moved]
            for f in moved:
                if self.file_owner.get(f) == comp.key:
                    self.file_owner[f] = key

    def _with_sonames(self, files: Iterable[str]) -> list[str]:
        """The paths plus the ELF sonames of the libraries among them and the libraries they link: a
        release-named file states its ABI series only in its soname (ld-uClibc-1.0.22.so is ld-uClibc.so.1),
        and a library of one build links that build's own loader (uClibc 0.9's libc.so.0 needs ld-uClibc.so.0,
        uClibc-ng's libc.so.0 needs ld-uClibc.so.1)."""
        out = list(files)
        for f in out[:]:
            n = self.nodes_by_path.get(f)
            if n is not None and n.fmt == "elf":
                ef = self.facts.elf(n) or {}
                so = ef.get("soname")
                if so and so != f.rsplit("/", 1)[-1]:
                    out.append(str(so))
                out.extend(str(x) for x in ef.get("needed") or () if x)
        return out

    def _fold(self, comp: "_Comp", twin: "_Comp") -> None:
        """``twin`` is another listing of ``comp``: its occurrences and facts join ``comp``."""
        comp.files |= twin.files
        comp.evidence.extend(twin.evidence)
        comp.embedded_in |= twin.embedded_in
        for lic in twin.licenses:
            if lic not in comp.licenses:
                comp.licenses.append(lic)
        for k, v in twin.properties.items():
            comp.properties.setdefault(k, v)
        comp.cpe = comp.cpe or twin.cpe
        comp.supplier = comp.supplier or twin.supplier
        if (comp.purl_type or "generic") == "generic" and (twin.purl_type or "generic") != "generic":
            # the build-module listing names no ecosystem; the classes or crate found say which one it is
            comp.purl_type, comp.namespace = twin.purl_type, twin.namespace
        comp.namespace = comp.namespace or twin.namespace
        comp.conflicts |= twin.conflicts
        if comp.origin == ORIGIN_UNKNOWN:
            comp.origin = twin.origin
        comp.owner = comp.owner or twin.owner
        del self.comps[twin.key]

    def _merge_same_package(self) -> None:
        """One language-ecosystem package (same type, name and version) found in several places (a jar in one
        app, the same classes dexed into another) is one component with several occurrences. A listing
        without a namespace (a jar manifest has no Maven group) joins the namespaced one when there is
        exactly one; different namespaces stay apart."""
        groups: dict[tuple[str, str, str], list[_Comp]] = {}
        for comp in self.comps.values():
            if comp.purl_type in LANG_PURLS and not comp.properties.get("firmbom:origin_basis"):
                groups.setdefault((comp.purl_type, comp.name.lower(), comp.version or ""), []).append(comp)
        moved: dict = {}
        for _, comps in sorted(groups.items()):
            if len(comps) < 2:
                continue
            spaces = sorted({(c.namespace or "").lower() for c in comps} - {""})
            for space in spaces or [""]:
                members = [c for c in comps if (c.namespace or "").lower() == space or
                           (not c.namespace and len(spaces) <= 1)]
                if len(members) < 2:
                    continue
                members.sort(key=lambda c: (not c.namespace, not c.owner, -len(c.files), str(c.key)))
                for twin in members[1:]:
                    if twin.key in self.comps:
                        self._fold(members[0], twin)
                        moved[twin.key] = members[0].key
        self._redirect(moved)

    def _merge_signature_into_maven(self) -> None:
        """An app's Java classes and its native libraries can name the same project (React Native: the
        ``com/facebook/react`` classes in classes.dex and the signature of ``libreactnative.so``). A generic
        signature sighting and a Maven listing of the same name, one release at most between them, are one
        component with both sets of files, not a listing and a duplicate."""
        maven: dict[str, list[_Comp]] = {}
        for comp in self.comps.values():
            # (an iOS framework's Info.plist names the library the app's executable also links by module name)
            if (comp.purl_type == "maven" and not comp.owner) or (comp.group_key or "").startswith("ios-framework:"):
                maven.setdefault(_norm(comp.name), []).append(comp)
        moved: dict = {}
        for comp in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if comp.key not in self.comps or not (comp.group_key or "").startswith("sig:") or comp.owner:
                continue
            twins = maven.get(_norm(comp.name), [])
            if len(twins) != 1 or twins[0].key not in self.comps or twins[0].key == comp.key:
                continue
            twin = twins[0]
            if comp.version and twin.version and comp.version != twin.version:
                continue
            twin.version = twin.version or comp.version
            self._fold(twin, comp)
            moved[comp.key] = twin.key
        self._redirect(moved)

    def _fork_over_parent(self) -> None:
        """BoringSSL keeps OpenSSL's algorithm tables and API names, so a fingerprint of OpenSSL's code matches the
        same file that carries BoringSSL's own markers (Conscrypt's libconscrypt_jni.so). The release-less
        OpenSSL sighting of a file a BoringSSL sighting names is that fork, not a second library."""
        forks = [c for c in self.comps.values() if c.group_key == "sig:boringssl"]
        if not forks:
            return
        own = set().union(*(c.files for c in forks))
        moved: dict = {}
        for comp in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if comp.group_key != "sig:openssl" or comp.version or comp.owner or not (comp.files & own):
                continue
            comp.files -= own
            if not comp.files:
                moved[comp.key] = forks[0].key
                del self.comps[comp.key]
        self._redirect(moved)

    def _yield_to_exact(self) -> None:
        """W4, one component per real thing: a generic sighting (fingerprint or signature, versionless or not) of a
        project gives up every file that an exact identity of the same project names, with the evidence located in
        that file. Its fingerprint statistics and release are then recounted from the evidence that remains, and
        the sighting is removed when nothing remains of it."""
        ordered = sorted(self.comps.values(), key=lambda c: str(c.key))
        # exact identities are never removed here (only generic sightings are), so one list serves every sighting
        exact = [e for e in ordered if _is_exact(e) and e.files]
        if not exact:
            return
        for g in ordered:
            if g.key not in self.comps or g.owner or _is_exact(g):
                continue
            for e in exact:
                if not names_match(g.name, e):
                    continue
                own = set(e.files)
                if not (g.files & own) and not any(_evidence_file(ev) in own for ev in g.evidence):
                    continue
                g.files -= own
                g.evidence = [ev for ev in g.evidence if _evidence_file(ev) not in own]
                self._recount(g)
                if g.key not in self.comps:
                    break

    def _yield_fingerprints(self) -> None:
        """A fingerprint sighting claims the files nothing else names. It gives up a file that
        (a) another identified component of the same project holds (openssl's 1.0.2a copy found by its version
            string beside the fingerprint of OpenSSL in the same file),
        (b) is a library named for the sighted project that another identified component owns or lists as its
            member (Debian's iptables package ships libxtables.so.10; a kernel module is no member file of
            "zlib" for being listed by the kernel's signature, so only a file named for the project counts), or
        (c) is not named for the sighted project, when the fingerprint is a weak resemblance (coverage below
            WEAK_FINGERPRINT): a few shared strings make no embedded copy (libxtables in the iptables program,
            libmicrohttpd in lighttpd), and the file is left to the project that ships it.
        A sighting left with no file is removed. A fingerprint on a file nothing else names, or a strong one in
        another project's file (a static copy of readline in bash), stays."""
        from ..analyze.signatures import get_database
        db = get_database()
        sightings = [g for g in sorted(self.comps.values(), key=lambda c: str(c.key))
                     if _fingerprint_only(g)]
        if not sightings:
            return
        identified = [h for h in self.comps.values() if _identified_by_more(h) and h.type != "cryptographic-asset"]
        for g in sightings:
            if g.key not in self.comps:
                continue
            try:
                weak = float(g.properties.get("firmbom:fingerprint_score", "1")) < WEAK_FINGERPRINT
            except ValueError:
                weak = False
            # a release the binary states, which the features allow or which lies on a release line next to theirs,
            # is a second reading: not a weak resemblance (a static xz 5.4.6 in a program covers 0.07 of the pack's
            # xz builds and states "5.4.6" on xz's 5.4 line). A literal that is merely some release of the project,
            # however far from what the features allow, is not: OpenSSH's sshd resembles libssh2 (0.09, the SSH
            # protocol's names) and carries zlib's ZLIB_VERSION "1.2.8", a libssh2 release too
            basis = g.properties.get("firmbom:version_basis", "")
            stated = basis.startswith("fingerprint-and-version-string") or (
                g.properties.get("firmbom:fingerprint_literal_near") == "true" and basis.startswith(_LITERAL_BASES))
            weak = weak and not stated
            # a partial resemblance (libksba's ASN.1 code read as a fifth of libtasn1) or a sibling family's strings
            # only: no claim on a file a package record names exactly. A static copy covers most of its project.
            try:
                partial = float(g.properties.get("firmbom:fingerprint_score", "1")) < PARTIAL_FINGERPRINT
            except ValueError:
                partial = False
            ambiguous = not stated and (partial or g.properties.get("firmbom:fingerprint_shared") == "true")
            # files another kind of sighting also names (a signature's sighting merged into this component) stay
            solid = {_evidence_file(e) for e in g.evidence if not e.method.startswith("binary:fingerprint:")}
            give_up: set[str] = set()
            files = sorted(g.files | {_evidence_file(e) for e in g.evidence})
            for f in files:
                if f in solid:
                    continue
                named = file_relates(Candidate(name=g.name), f)
                if not named and not weak and not stated and 1 < len(files) <= 200:
                    # the sighting's coverage is its best file's; this file alone may be a weak resemblance
                    # (the iptables program beside the libxtables library)
                    from ..analyze.detectors import fingerprints
                    try:
                        own = fingerprints.reidentify(self.view, self.facts, [f], g.name)
                        file_weak = not own or float(
                            own[0].properties.get("firmbom:fingerprint_score", "1")) < WEAK_FINGERPRINT
                    except Exception:  # noqa: BLE001 - the file's own coverage is unknown: the sighting's stands
                        file_weak = False
                    if file_weak:
                        give_up.add(f)
                        continue
                if weak and not named:
                    give_up.add(f)
                    continue
                holder = self.comps.get(self.file_owner.get(f))
                if named and holder is not None and holder is not g and _identified_by_more(holder) \
                        and holder.type != "cryptographic-asset":
                    give_up.add(f)
                    continue
                if ambiguous and holder is not None and holder is not g and _is_exact(holder):
                    give_up.add(f)
                    continue
                for h in identified:
                    if h is g:
                        continue
                    sig = db.signatures.get(h.group_key[4:]) if h.group_key.startswith("sig:") else None
                    # (a project's later name: mbed TLS features in a file stating "PolarSSL 1.2.3")
                    renamed = sig is not None and h.version is not None and any(
                        names_match(n, g) for n in sig.renamed_to)
                    if (names_match(g.name, h) or _same_upstream(g, h) or renamed) and (
                            f in h.files or any(_evidence_file(e) == f for e in h.evidence)):
                        give_up.add(f)
                        break
                    if sig is not None and sig.members and not names_match(g.name, h) \
                            and self._is_member_file(sig, f) and named:
                        give_up.add(f)
                        break
            if not give_up:
                continue
            g.files -= give_up
            g.evidence = [ev for ev in g.evidence if _evidence_file(ev) not in give_up]
            for f in give_up:
                if self.file_owner.get(f) == g.key:
                    del self.file_owner[f]
            self._recount(g)

    def _yield_instantiations(self) -> None:
        """A versionless header-instantiation sighting (Boost's templates compiled into a program) gives up a file
        that a sighting of the same project with a release names (ookla's "re_detail_106900" is Boost 1.69.0): the
        file's headers are that release's. A sighting left with no file is removed."""
        inst = [g for g in sorted(self.comps.values(), key=lambda c: str(c.key))
                if not g.version and g.properties.get("firmbom:identity_basis") == "header-instantiation"]
        if not inst:
            return
        versioned = [h for h in self.comps.values() if h.version]
        for g in inst:
            held: set[str] = set()
            for h in versioned:
                if h is not g and names_match(g.name, h):
                    held |= h.files | {_evidence_file(e) for e in h.evidence}
            gone = (g.files | {_evidence_file(e) for e in g.evidence}) & held
            if not gone:
                continue
            g.files -= gone
            g.evidence = [ev for ev in g.evidence if _evidence_file(ev) not in gone]
            for f in gone:
                if self.file_owner.get(f) == g.key:
                    del self.file_owner[f]
            self._recount(g)

    def _yield_code_matches(self) -> None:
        """A sighting made by code-level matching alone does not claim a shared library that is named for another
        project and held by an identified component of it: lz4's liblz4.so.1.8.3 matched zstd's hash and match
        functions (both projects carry xxHash) and was reported as zstd (closed-source bench, ASUS and Ubiquiti).
        A code match in a program, or in a library named for the matched project, stays. A sighting left with no
        file is removed."""
        def code_only(c: "_Comp") -> bool:
            return bool(c.evidence) and all(e.method.startswith("binary:code:") for e in c.evidence)

        for g in [c for c in sorted(self.comps.values(), key=lambda c: str(c.key)) if code_only(c)]:
            if g.key not in self.comps:
                continue
            gone: set[str] = set()
            for f in sorted(g.files | {_evidence_file(e) for e in g.evidence}):
                if not _SHARED_LIB_NAME.search(f.rsplit("/", 1)[-1]) or file_relates(Candidate(name=g.name), f):
                    continue
                if any(h is not g and h.type != "cryptographic-asset" and not code_only(h) and _identified_by_more(h)
                       and (f in h.files or any(_evidence_file(e) == f for e in h.evidence))
                       and (file_relates(Candidate(name=h.name), f) or _is_exact(h))
                       for h in self.comps.values()):
                    gone.add(f)
            if not gone:
                continue
            g.files -= gone
            g.evidence = [ev for ev in g.evidence if _evidence_file(ev) not in gone]
            for f in gone:
                if self.file_owner.get(f) == g.key:
                    del self.file_owner[f]
            if not g.files and not g.evidence:
                del self.comps[g.key]
                self.file_owner = {f: k for f, k in self.file_owner.items() if k != g.key}

    def _read_fingerprint_releases(self) -> None:
        """A fingerprint names the project, not its release (the pack holds one distribution's releases). When the
        project's own strings state the release beside its name ("SSH-2.0-libssh2_1.6.0"), the sighting has that
        release: what the binary says outranks a feature count."""
        for g in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if g.version or not g.files or not _fingerprint_only(g) or g.key not in self.comps:
                continue
            labels = [g.name]
            for f in sorted(g.files)[:20]:
                n = self.nodes_by_path.get(f)
                so = (self.facts.elf(n) or {}).get("soname") if n is not None and n.fmt == "elf" else None
                base = f.rsplit("/", 1)[-1]
                # a library's file name is the project's (libssh2.so.1.0.1); a program's is its own: bash holding a
                # static readline states "Bash version 5.2.15", which is no release of readline
                lib = so or _SHARED_LIB_NAME.search(base)
                for alt in (_stem(so) if so else None, _stem(base) if lib else None):
                    if alt and alt not in labels:
                        labels.append(alt)
            found: tuple[str, str, str] | None = None
            for f in sorted(g.files)[:20]:
                n = self.nodes_by_path.get(f)
                if n is None or (n.size or 0) >= (256 << 20):
                    continue
                strs = [s for _, s in self.facts.strings(n)][:200000]
                for lab in labels:
                    v = self._guess_version(lab, strs)
                    if v:
                        quote = next((s for s in strs if v in s and lab.split("-", 1)[0].lower() in s.lower()), "")
                        found = (v, f, quote[:200])
                        break
                if found:
                    break
            method, basis, why = "version-string", "version-string", \
                "release stated next to the project's name in its strings"
            if found is None:
                # the library files' own names state one release the features allow (libmbedtls.so.2.13.0)
                allowed = set(g.properties.get("firmbom:possible_versions", "").split(","))
                named = {m.group(1): f for f in sorted(g.files) for m in [_SO_FULL_RELEASE.search(f)] if m}
                if len(named) != 1 or next(iter(named)) not in allowed:
                    continue
                v = next(iter(named))
                found = (v, named[v], named[v].rsplit("/", 1)[-1])
                method, basis, why = "filename-version", "library file name", \
                    "release in the file name of the project's library, one the features allow"
            version, path, quote = found
            old, new = g.key, (g.group_key, version)
            g.version = version
            g.properties["firmbom:version_basis"] = basis
            g.evidence.append(Evidence(method, why, location=path, quote=quote, confidence=0.5))
            twin = self.comps.get(new)
            if twin is not None and twin is not g:
                self._fold(twin, g)
            else:
                del self.comps[old]
                g.key = new
                self.comps[new] = g
            self._redirect({old: new})

    def _fold_fingerprint_members(self) -> None:
        """A versionless fingerprint sighting of a project in the project's own library (libgssapi_krb5.so named
        krb5 by its features) beside the project's one other component (krb5 from its soname and changelog) is
        that component, not a second build: it folds in. Left apart, the image held two krb5 components and the
        project's other libraries (libk5crypto, libkrb5support) joined neither. Only the project's own files move
        (a member file its signature lists, or a shared library named for the project, libtirpc.so.3 for
        libtirpc): a copy compiled into another program can be another release and stays apart."""
        from ..analyze.signatures import get_database

        def fingerprint_only(c: "_Comp") -> bool:
            return (not c.version and not c.owner and bool(c.files)
                    and any(e.method.startswith("binary:fingerprint:") for e in c.evidence)
                    and all(e.method.startswith("binary:fingerprint:") or e.method == "project-member"
                            for e in c.evidence))

        sigs_by_name: dict[str, list] = {}
        for sid, sig in sorted(get_database().signatures.items()):
            sigs_by_name.setdefault(_norm(sig.name), []).append(sig)

        def own_file(name: str, sigs: list, path: str) -> bool:
            if any(sig.members and self._is_member_file(sig, path) for sig in sigs):
                return True
            base = path.rsplit("/", 1)[-1].lower()
            m = re.fullmatch(r"(.+?)(?:-[\d.]+)?\.so(?:\.\d+)*", base)
            return bool(m) and _norm(m.group(1)) in (_norm(name), "lib" + _norm(name))

        moved: dict = {}
        for c in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if c.key not in self.comps or not fingerprint_only(c):
                continue
            sigs = sigs_by_name.get(_norm(c.name), [])
            ids = {s.id for s in sigs}
            rest = [o for o in self.comps.values() if o.key != c.key and o.type != "cryptographic-asset"
                    and o.purl_type not in LANG_PURLS and not fingerprint_only(o)
                    and (_norm(o.name) == _norm(c.name) or o.properties.get("firmbom:signature") in ids)]
            if len(rest) != 1:
                continue
            target = rest[0]
            own = {f for f in c.files if own_file(c.name, sigs, f)}
            if own:
                if own == c.files:
                    self._fold(target, c)
                    moved[c.key] = target.key
                    continue
                # the project's own files go to its component; the sighting keeps the rest (libtirpc's features
                # also in glibc's libc.so.6, which carries Sun RPC code) and is recounted from what it keeps
                target.files |= own
                target.evidence.extend(e for e in c.evidence if _evidence_file(e) in own)
                for f in own:
                    if self.file_owner.get(f) == c.key:
                        self.file_owner[f] = target.key
                c.files -= own
                c.evidence = [e for e in c.evidence if _evidence_file(e) not in own]
                self._recount(c)
        if moved:
            self._redirect(moved)
            self._members = None  # the member index lists components that are gone

    def _recount(self, g: "_Comp") -> None:
        """Recount a generic sighting from the evidence it keeps (see ``_yield_to_exact``)."""
        from ..analyze.detectors import fingerprints
        fp = [ev for ev in g.evidence if ev.method.startswith("binary:fingerprint:")]
        other = [ev for ev in g.evidence if not ev.method.startswith("binary:fingerprint:")]
        if fp:
            paths = sorted({_evidence_file(ev) for ev in fp})
            cands = fingerprints.reidentify(self.view, self.facts, paths, g.name)
            best = min(cands, key=lambda c: (-len(c.files), c.version or "")) if cands else None
            if g.properties.get("firmbom:version_basis", "").startswith(_LITERAL_BASES):
                g.version = best.version if best else None  # the release rested on the removed evidence
            for k in FINGERPRINT_PROPS:
                g.properties.pop(k, None)
            if best is not None:
                g.properties.update({k: v for k, v in best.properties.items() if k in FINGERPRINT_PROPS
                                     or k == "firmbom:version_basis"})
                g.evidence = other + list(best.evidence)
            else:
                g.evidence = other
                g.properties.pop("firmbom:version_basis", None)
        if not g.files and not g.evidence:
            del self.comps[g.key]
            self.file_owner = {f: k for f, k in self.file_owner.items() if k != g.key}
            for other_comp in self.comps.values():
                other_comp.embedded_in.discard(g.key)

    def _merge_renamed_packages(self) -> None:
        """A shipped package a vendor renamed (ASUS's ipk "asuslibcurl" 7.24.0-1 holding curl 7.24.0's program
        and library) is the project its files identify: one component, the project's, with the package's name and
        version kept as properties. Only when the package name contains the project's, exactly one project
        identified in its files has a release, and that release is the package's upstream version."""
        sigs = [c for c in self.comps.values() if c.group_key.startswith("sig:") and c.version and c.files]
        moved: dict = {}
        for pkg in list(self.comps.values()):
            if not pkg.group_key.startswith("pkgfile:") or not pkg.version or not pkg.files:
                continue
            pname, up = _norm(pkg.name), upstream_version(pkg.version)
            inside = [s for s in sigs if s.key in self.comps and s.files <= pkg.files]
            hits = [s for s in inside if _norm(s.name) != pname and _norm(s.name) in pname
                    and (s.version == up or up.startswith(s.version + "."))]
            if len(hits) != 1 or len({s.version for s in inside if _norm(s.name) in pname}) != 1:
                continue
            sig = hits[0]
            purl = (sig.purl_type, sig.namespace)
            self._fold(sig, pkg)
            sig.purl_type, sig.namespace = purl
            sig.properties["firmbom:package_name"] = pkg.name
            sig.properties["firmbom:package_version"] = pkg.version
            moved[pkg.key] = sig.key
        self._redirect(moved)

    def _merge_distro_language_twins(self) -> None:
        """A distribution package of a language library (Debian's python-beaker 1.8.1-1) and the library's own
        metadata inside it (Beaker-1.8.1.egg-info) are one component: the distribution's, which says how it was
        built and patched, with the ecosystem's name and version kept as properties. Only when the package's
        name is the library's under the ecosystem prefix, the package lists the metadata, and the versions
        agree."""
        listers: dict[str, list[_Comp]] = {}
        for comp in self.comps.values():
            if comp.owner and comp.group_key.startswith("pkg:") and comp.purl_type not in LANG_PURLS:
                for f in comp.files:
                    listers.setdefault(f, []).append(comp)
        moved: dict = {}
        for lang in list(self.comps.values()):
            if lang.purl_type not in LANG_PURLS or not lang.files or lang.key not in self.comps:
                continue
            found = {id(p): p for f in lang.files for p in listers.get(f, ())
                     if p.key in self.comps and (m := _RECIPE_PREFIX.match(p.name.lower()))
                     and _norm(m.group(1)) == _norm(lang.name)
                     and (not lang.version or not p.version or versions_agree(p.version, lang.version))}
            if len(found) != 1:
                continue
            pkg = next(iter(found.values()))
            purl = (pkg.purl_type, pkg.namespace)
            name, version = lang.name, lang.version
            self._fold(pkg, lang)
            pkg.purl_type, pkg.namespace = purl
            pkg.properties["firmbom:ecosystem_package"] = f"{lang.purl_type}:{name}@{version or ''}".rstrip("@")
            moved[lang.key] = pkg.key
        self._redirect(moved)

    _ARCHIVE_MEMBER = re.compile(r"^(?P<archive>.*?\.a)/[^/]+$")

    def _merge_archive_members(self) -> None:
        """The members of one static library archive are one build of one project: a project found without a
        release in some members (libcurl.a's url.o, strerror.o) is the release another member of the same archive
        states (version.o's "libcurl/7.36.0"), when exactly one is stated there."""
        versioned: dict[tuple[str, str], set] = {}
        for c in self.comps.values():
            if c.group_key.startswith("sig:") and c.version:
                for f in c.files:
                    m = self._ARCHIVE_MEMBER.match(f)
                    if m:
                        versioned.setdefault((c.group_key, m.group("archive")), set()).add(c.key)
        moved: dict = {}
        for c in list(self.comps.values()):
            if not c.group_key.startswith("sig:") or c.version or not c.files:
                continue
            found = [self._ARCHIVE_MEMBER.match(f) for f in c.files]
            if not all(found):
                continue  # some file is not an archive member
            archives = {m.group("archive") for m in found}
            if not all(versioned.get((c.group_key, a)) for a in archives):
                continue
            targets = set().union(*(versioned[(c.group_key, a)] for a in archives))
            if len(targets) == 1:
                target = self.comps.get(next(iter(targets)))
                if target is not None and target.key != c.key:
                    self._fold(target, c)
                    moved[c.key] = target.key
        self._redirect(moved)

    def _redirect(self, moved: dict) -> None:
        if not moved:
            return
        for f, k in list(self.file_owner.items()):
            if k in moved:
                self.file_owner[f] = moved[k]
        for other in self.comps.values():
            hit = {k for k in other.embedded_in if k in moved}
            if hit:
                other.embedded_in = (other.embedded_in - hit) | {moved[k] for k in hit}
                other.embedded_in.discard(other.key)

    # properties that describe how a component was found, not the software: a split sighting folded into its
    # project's component does not bring them along
    _SIGHTING_PROPS = ("firmbom:origin_basis", "firmbom:grouping", "firmbom:version_basis", "firmbom:identity_basis",
                       "firmbom:abi_version", "firmbom:cpe_basis", "firmbom:version_ambiguous", *FINGERPRINT_PROPS)

    def _install_root(self, f: str) -> str:
        """Where a file is installed, for telling copies apart: the filesystem it is in, and a self-contained
        application tree under it (/opt/<app>, /srv/<app>, /home/<user>) as a place of its own."""
        n = self.nodes_by_path.get(f)
        rel = (n.rel or "").strip("/") if n is not None else ""
        if not rel or not f.endswith(rel):
            return f.rsplit("/", 1)[0]
        parts = rel.split("/")
        root = f[:len(f) - len(rel)]
        if parts[0] in ("opt", "srv", "home", "app") and len(parts) > 2:
            return root + "/".join(parts[:2])
        return root

    @staticmethod
    def _lone_release(comp: "_Comp") -> bool:
        """The component's release rests only on lone strings its signature read: a release-shaped string its
        version format prints ("tc utility, iproute2-%s" with the file's only "0.1") or a bare release string in its
        own file; not a banner that states the project and its release together, a package database, a file hash,
        a fingerprint or a library's real name."""
        from ..analyze.signatures import RELEASE_FORMAT
        if not comp.version or _is_exact(comp):
            return False
        if str(comp.properties.get("firmbom:version_basis", "")).startswith(("fingerprint", "build-module")):
            return False  # matched against a recorded release's code, or a platform build's module listing
        lone = False
        for e in comp.evidence:
            q = (e.quote or "").strip()
            if not e.method.startswith("signature:") or comp.version not in q:
                continue
            if q.startswith(RELEASE_FORMAT) or q == comp.version or re.fullmatch(r"v?[\d.]+[a-z]?", q):
                lone = True
                continue
            return False
        # (a release read another way, from a library's real name or a release directory, is no lone string)
        return lone

    def _merge_split_projects(self) -> None:
        """W4, one component per real thing: one project's files in one place of an image are one component, though
        they were sighted apart (iproute2's ip and tc unversioned beside the other iproute2 programs at 6.9.0, the
        file group "perl" of /usr/bin/perl beside perl 5.38.5 identified in perl5.38.5 and libperl.so, the iproute2
        programs a debug link names beside those its signature found).

        Components merge when they have the same name, are installed in the same place (see ``_install_root``) and
        are no copy inside other software (embedded in another component or file). Their releases are voted on: a
        release that rests only on a lone string (see ``_lone_release``) and contradicts the release the project's
        other files state is rejected when those files are more (tc's lone "0.1" against "6.9.0"); releases that
        both rest on more evidence are two builds and stay apart. Unversioned sightings then join the one release
        left, unless their libraries are another soname series of it (libnsl.so.1 is not libnsl.so.2's build). A
        toolchain is left alone: "GCC: (...) 12.3.0" in some file says what compiled it, not which gcc ships. A
        sighting found only by its file name (an unattributed group) joins only when its files are the project's
        own by name (a member, hint file or file hint of the project's signature)."""
        from ..analyze.signatures import get_database
        sigs = get_database().signatures
        groups: dict[tuple[str, str], list[_Comp]] = {}
        for c in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if c.type in ("cryptographic-asset", "firmware", "operating-system") or not c.files or c.embedded_in \
                    or c.purl_type in LANG_PURLS or c.properties.get(YIELDS_TO_IDENTIFIED) \
                    or c.properties.get("firmbom:declared_only") or c.cpe == "linux:linux_kernel" \
                    or c.properties.get("firmbom:identity_basis") == "header-instantiation":
                continue
            if any(self.file_owner.get(f, c.key) != c.key for f in c.files):
                continue  # a sighting in files another component owns
            roots = {self._install_root(f) for f in c.files}
            if len(roots) != 1:
                continue
            groups.setdefault((_norm(c.name), roots.pop()), []).append(c)
        moved: dict[tuple[str, str], tuple[str, str]] = {}
        for (_name, _root), comps in sorted(groups.items()):
            if len(comps) < 2 or not any(c.version for c in comps):
                continue
            toolchain = any(c.properties.get("firmbom:category") == "toolchain" or getattr(
                sigs.get(c.properties.get("firmbom:signature") or ""), "category", None) == "toolchain" for c in comps)
            if toolchain:
                # a compiler's release seen in a file may say what compiled it: only sightings that state the
                # same release merge, and no unversioned one takes it
                comps = [c for c in comps if c.version]
                if len(comps) < 2:
                    continue
            # release clusters: releases that agree ("5.15.0", "5.15.0-1ubuntu2") are one
            clusters: list[list[_Comp]] = []
            for c in sorted((c for c in comps if c.version), key=lambda c: (-len(c.files), str(c.key))):
                for cl in clusters:
                    if versions_agree(upstream_version(cl[0].version), upstream_version(c.version)):
                        cl.append(c)
                        break
                else:
                    clusters.append([c])
            if len(clusters) > 1 and toolchain:
                continue
            if len(clusters) > 1:
                strong = [cl for cl in clusters if any(not self._lone_release(c) for c in cl)]
                size = sorted(((len(set().union(*(c.files for c in cl))), i) for i, cl in enumerate(clusters)),
                              reverse=True)
                if len(strong) == 1:
                    # (lone strings that agree in more files than the banner's are no minority to reject)
                    n_win = len(set().union(*(c.files for c in strong[0])))
                    # (strictly more: one file's lone "6.29" against one kernel module's build path "ipset-6.30" is
                    # two builds, the userland tool and the module, not a minority to reject)
                    lone_files = len(set().union(*(c.files for cl in clusters if cl is not strong[0] for c in cl)))
                    win = strong[0] if n_win >= size[0][0] and n_win > lone_files else None
                elif not strong:
                    win = clusters[size[0][1]] if size[0][0] >= 2 and size[0][0] > size[1][0] else None
                else:
                    win = None
                if win is None:
                    continue  # several builds of the project, or no majority: nothing is merged
                for cl in clusters:
                    if cl is win:
                        continue
                    for c in cl:  # (every other cluster rests on lone strings only)
                        c.properties["firmbom:rejected_version"] = (
                            f"{c.version} (a lone string in {sorted(c.files)[0].rsplit('/', 1)[-1]}; the project's "
                            f"other files state {win[0].version})")
                        c.conflicts.add(c.version)
                        c.version = None
                clusters = [win]
            cl = clusters[0]
            target = min(cl, key=lambda c: (not _is_exact(c), not c.owner, -len(c.files),
                                            c.properties.get("firmbom:origin_basis") is not None, str(c.key)))
            sig = sigs.get(target.properties.get("firmbom:signature") or "")
            for c in comps:
                if c is target or c.key not in self.comps:
                    continue
                if not c.version:
                    if _other_series(c.files, target.files):
                        continue
                    if c.properties.get("firmbom:origin_basis") and not c.properties.get("firmbom:signature") and \
                            not all(self._named_own_file(sig, target, f) for f in c.files):
                        continue
                elif not any(c is x for x in cl):
                    continue
                for p in self._SIGHTING_PROPS:
                    c.properties.pop(p, None)
                if c.version and c.version != target.version and not versions_agree(c.version, target.version or ""):
                    c.conflicts.add(c.version)
                self._fold(target, c)
                target.other_names.update(c.other_names)
                moved[c.key] = target.key
                target.evidence.append(Evidence("project-member", f"files of {target.name} sighted apart, in the same "
                                                "place of the image", location=sorted(c.files)[0],
                                                quote=sorted(c.files)[0].rsplit("/", 1)[-1], confidence=0.5))
        for k, v in list(moved.items()):
            while v in moved:
                v = moved[v]
            moved[k] = v
        self._redirect(moved)

    @staticmethod
    def _named_own_file(sig: Any, comp: "_Comp", path: str) -> bool:
        """``path`` is one of the project's own files by name: a member, hint file or file hint of its signature,
        or (without one) a file named exactly as the component."""
        base = path.rsplit("/", 1)[-1].lower()
        if sig is None:
            return _base(_SO_SUFFIX.sub("", base)) == _base(comp.name)
        return Composer._is_member_file(sig, path) or any(rx.fullmatch(base) for rx in sig.hint_files) or \
            any(h and _base(_SO_SUFFIX.sub("", base)) == _base(h) for h in sig.file_hints)

    def _check_version_floors(self) -> None:
        """A version below the release the component's own symbol versions require cannot be its release. A
        package database's version, or a release the component's own evidence states, stays (the conflict is
        recorded); a release taken from elsewhere (gcc 11.4.0 from other files' compiler banners, given to a
        libgcc_s.so.1 that defines GCC_12.0.0) is dropped for the one other stated release that satisfies the
        floor, or for none."""
        from ..analyze.detectors.symbol_versions import vkey
        for comp in self.comps.values():
            floor = comp.properties.get("firmbom:version_floor")
            if not floor or not comp.version:
                continue
            if _older(vkey(upstream_version(comp.version)), vkey(floor)):
                comp.properties["firmbom:version_conflict"] = (
                    f"{comp.version} is older than {floor}, the release its symbol versions require "
                    f"({comp.properties.get('firmbom:version_floor_basis', 'ELF version node')})")
                if _is_exact(comp) or any(comp.version in (e.quote or "") for e in comp.evidence):
                    # (a release the component's own files state stays: a distribution backports symbol versions,
                    # Ubuntu's OpenSSL 3.0.2 defines OPENSSL_3.0.3)
                    continue
                ok = sorted(v for v in comp.conflicts if not _older(vkey(upstream_version(v)), vkey(floor)))
                comp.properties["firmbom:rejected_version"] = comp.version
                comp.conflicts.add(comp.version)
                comp.version = ok[0] if len(ok) == 1 else None
                if comp.version:
                    comp.conflicts.discard(comp.version)
                    comp.properties["firmbom:version_basis"] = "the one stated release at or above the symbol-version floor"
                else:
                    comp.properties.pop("firmbom:upstream_version", None)
                    comp.properties.pop("firmbom:version_basis", None)

    def _reconcile_declared(self) -> None:
        if not self.declared:
            return
        index: dict[str, list[_Comp]] = {}
        for comp in self.comps.values():
            names = {comp.name, *comp.other_names}
            src = comp.properties.get("firmbom:source_package")
            if src:
                names.add(_recipe_of(src))
            for n in names:
                index.setdefault(_base(n), []).append(comp)
        for c in self.declared:
            c.properties.pop("firmbom:declared", None)
            where = c.properties.get("firmbom:declared_in", "")
            matches = [m for m in index.get(_base(c.name), []) if m.type != "cryptographic-asset"
                       and names_match(c.name, m)
                       and (not c.version or not m.version
                            or versions_agree(upstream_version(c.version), upstream_version(m.version)))]
            if c.version and any(m.version for m in matches):
                # the record is the versioned package; unversioned sightings of the same name are other
                # copies (static zlib inside the bootloader), not what the manifest lists
                matches = [m for m in matches if m.version]
            if matches:
                for m in sorted(matches, key=lambda m: m.key):
                    m.evidence.extend(c.evidence)
                    _add_prop(m, "firmbom:declared_in", where)
                    if c.cpe and not m.cpe:
                        m.cpe = c.cpe
                if len(matches) == 1 and c.version and not matches[0].version:
                    # one detected component of that name that states no release: the vendor's declaration gives it
                    matches[0].version = c.version
                    matches[0].properties["firmbom:version_basis"] = f"declared in {where}"
                continue
            if c.version:
                # the same package detected with another release than the one declared: the two disagree, and a
                # reader must see both, not a declared-only entry beside a detected one that look unrelated
                for m in index.get(_base(c.name), []):
                    if m.type != "cryptographic-asset" and names_match(c.name, m) and m.version:
                        _add_prop(m, "firmbom:declared_version_conflict", f"{c.version} (declared in {where})")
            k = self._key(c)
            if k in self.comps:
                self.comps[k].absorb(c)
            else:
                comp = self._new(c, owner=False)
                comp.properties["firmbom:declared_only"] = "true"

    def _license_files(self) -> None:
        try:
            from ..analyze.licenses import MAX_STATEMENTS, copyright_statements, licence_findings, merge_statements
        except Exception:  # noqa: BLE001
            return
        index: dict[str, list[Node]] = {}
        for n in self.view.leaf_files():
            m = _LICENSE_FILE.search(n.rel or "")
            if m and 0 < (n.size or 0) <= MAX_LICENSE_TEXT:
                index.setdefault(_base(m.group("pkg")), []).append(n)
            elif 0 < (n.size or 0) <= MAX_LICENSE_TEXT:
                cm = _DOC_CHANGELOG.search(n.path)  # the .gz, or the file unpacked from it
                if cm:
                    self._changelogs.setdefault(n.path[:cm.start("log")].rstrip("/"), []).append(n)
        if not index:
            return
        cache: dict[str, tuple[list[str], list[str]]] = {}
        for comp in self.comps.values():
            if comp.type in ("cryptographic-asset", "firmware") or comp.embedded_in:
                continue  # a copy inside another program: the package's licence directory documents the package
            declared = list(comp.licenses)
            keys = [_base(comp.name), _base(comp.properties.get("firmbom:source_package", "") or "")]
            nodes = next((index[k] for k in keys if k and k in index), None)
            if not nodes:
                continue
            for n in sorted(nodes, key=lambda n: n.path):
                if n.path not in cache:
                    try:
                        text = self.view.blob_path(n).read_bytes()[:MAX_LICENSE_TEXT].decode("utf-8", "replace")
                    except OSError:
                        text = ""
                    # Debian's machine-readable copyright file in the package's doc directory: packaging of a
                    # Debian-family distribution, which built the package
                    dep5 = bool(_DOC_COPYRIGHT.search(n.path)) and text.lstrip().startswith("Format:") and \
                        "copyright-format" in text[:300]
                    cache[n.path] = (licence_findings(text), copyright_statements(text), dep5)
                found, statements, dep5 = cache[n.path]
                if _DOC_COPYRIGHT.search(n.path):
                    self._doc_dirs.setdefault(comp.key, set()).add(posixpath.dirname(n.path))
                if dep5:
                    comp.properties.setdefault("firmbom:distro_copyright", n.path)
                if statements:
                    comp.copyright = merge_statements(comp.copyright + statements, MAX_STATEMENTS)
                if not found:
                    continue
                _add_prop(comp, "firmbom:license_file", n.path)
                for lic, basis in found:
                    if declared:  # a declared licence stays; the shipped text is reported beside it
                        if lic not in declared:
                            _add_prop(comp, "firmbom:license_file_licenses", lic)
                    elif lic not in comp.licenses:
                        comp.licenses.append(lic)
                    _add_basis(comp, lic, f"{basis} in {n.path}")
                comp.evidence.append(Evidence("license:file", "licence text shipped in the image", n.path,
                                              ", ".join(lic for lic, _ in found)[:200], 0.6))

    def _debian_changelog_versions(self) -> None:
        """A Debian-family package whose dpkg database is absent still states its release in its own changelog: the
        first entry of /usr/share/doc/<binary>/changelog.Debian.gz, which names the source package and its version.
        A versionless component named as that source (base name, as the licence pass matches: libcap-ng0 ships
        "libcap-ng", the component "libcap-ng") takes the release of the first entry (evidence method
        ``debian:changelog``). A source with several releases in the image (gcc-12 and gcc-13) gives no release.
        Only versionless components take it; no component is added, and a component with a release from any other
        evidence keeps it."""
        # source base name -> [(release, binary package name, node)]
        releases: dict[str, list[tuple[str, str, Node]]] = {}
        # the changelog is a gzip file the scan unpacks (extracted): its own blob is the compressed file, read here
        for n in self.view.files():
            m = _DOC_DEBIAN_CHANGELOG.search(n.rel or "")
            if not m or not 0 < (n.size or 0) <= MAX_CHANGELOG_SIZE:
                continue
            entry = _changelog_entry(self.view.blob_path(n))
            if entry:
                src, ver = entry
                releases.setdefault(_base(src), []).append((ver, m.group("binary"), n))
        if not releases:
            return
        for comp in self.comps.values():
            if comp.version or comp.type in ("cryptographic-asset", "firmware") or comp.embedded_in:
                continue
            keys = [_base(comp.name), _base(comp.properties.get("firmbom:source_package", "") or "")]
            entries = next((releases[k] for k in keys if k and k in releases), None)
            if not entries:
                continue
            # a binary package named by its SONAME ("libnsl2" ships libnsl.so.2): a component whose shared objects
            # all carry another major is not that package's library
            shown = [e for e in entries if _soname_agrees(e[1], comp.files)]
            versions = {ver for ver, _, _ in shown}
            if len(versions) != 1:
                continue  # no changelog of that source, several releases of it, or no agreeing package
            release, _, n = shown[0]
            comp.version = release
            comp.evidence.append(Evidence("debian:changelog", "release of the first entry in the source package's "
                                          "Debian changelog", n.path, release, 0.7))

    def _binary_copyright(self) -> None:
        """Copyright notices inside the executables a component owns ("deflate 1.2.13 Copyright 1995-2022 Jean-loup
        Gailly" in its strings) name the component's copyright holders: merged per holder into its statements."""
        try:
            from ..analyze.licenses import MAX_STATEMENTS, binary_copyright_statements, merge_statements
        except Exception:  # noqa: BLE001
            return
        for comp in self.comps.values():
            if comp.type in ("cryptographic-asset", "firmware") or comp.embedded_in or \
                    len(comp.copyright) >= MAX_STATEMENTS:
                continue
            found: list[str] = []
            for f in sorted(comp.files)[:MAX_BINARY_COPYRIGHT_FILES]:
                n = self.nodes_by_path.get(f)
                if n is None or n.fmt not in EXECUTABLE_FORMATS or not (0 < (n.size or 0) <= MAX_BINARY_SCAN):
                    continue
                found.extend(binary_copyright_statements(
                    s for _, s in islice(self.facts.strings(n), MAX_BINARY_STRINGS)))
            if found:
                comp.copyright = merge_statements(comp.copyright + found, MAX_STATEMENTS)

    def _knowledge_declared(self) -> None:
        """An identified open-source component with no licence from its metadata or its shipped text gets the
        licence of its project in firmbom's knowledge base, as declared (evidence method ``knowledge-base``), so it
        is told apart from a licence concluded from text found in the image (see ``_add_basis``)."""
        kb = _knowledge_licences()
        for comp in self.comps.values():
            if comp.licenses or comp.origin != ORIGIN_OSS or comp.type in ("firmware", "cryptographic-asset"):
                continue
            hit = kb.get(comp.name.lower()) or (kb.get(_base(comp.name)) if comp.name else None)
            if hit is None:
                continue
            lic, project = hit
            comp.licenses.append(lic)
            comp.evidence.append(Evidence(KNOWLEDGE_BASIS, f"licence of the {project} project in firmbom's knowledge base",
                                          comp.name, lic, 0.5))
            _add_basis(comp, lic, f"{KNOWLEDGE_BASIS}: licence of project {project}, not read from the image")

    def _doc_changelogs(self) -> None:
        """No package database, but a Debian-family package's doc directory keeps its changelog: the first entry
        of ``/usr/share/doc/<pkg>/changelog.Debian.gz`` ("dash (0.5.12-12) unstable; ...") names the source
        package and the exact version of the binary package (a binNMU's ``changelog.Debian.<arch>.gz`` the
        rebuilt one). A component tied to that directory by its copyright file, whose names agree with the source
        package and whose stated release (if any) is the one packaged, is that distribution package."""
        if not self._doc_dirs or not self._changelogs:
            return
        os_ids = {c.properties["firmbom:os_id"].lower() for c in self.comps.values()
                  if c.type == "operating-system" and c.properties.get("firmbom:os_id")}
        if len(os_ids) != 1 or next(iter(os_ids)) not in _DEBIAN_FAMILY:
            return
        ns = next(iter(os_ids))
        entries: dict[str, tuple[str, str, str, str] | None] = {}
        for key, dirs in sorted(self._doc_dirs.items()):
            comp = self.comps.get(key)
            if comp is None or (comp.purl_type or "generic") != "generic" or \
                    comp.type in ("cryptographic-asset", "operating-system", "firmware"):
                continue
            found = {}
            for d in sorted(dirs):
                if d not in entries:
                    entries[d] = self._changelog_entry(d)
                if entries[d]:
                    found[d] = entries[d]
            if len({(e[0], e[1]) for e in found.values()}) != 1:
                continue  # none, or directories of two source packages: which one is unknown
            src, version, where, line = next(iter(found.values()))
            names = {_base(x) for x in (comp.name, *comp.other_names,
                                        comp.properties.get("firmbom:source_package") or "") if x}
            if _base(src) not in names | ALIASES.get(comp.name, set()):
                continue
            if comp.version:
                # the binaries state a release: the package is theirs only when it packages that release
                # (OpenSSH_10.0p2 is no build of 1:10.0p1-7); then its version carries the distribution's
                # backported fixes, which the tracker knows and the NVD's upstream ranges do not
                if not versions_agree(comp.version, upstream_version(version)):
                    continue
                comp.properties.setdefault("firmbom:binary_version", comp.version)
            pkgs = sorted(posixpath.basename(d) for d in found)
            pkg = next((p for p in pkgs if _base(p) in names), pkgs[0])
            comp.version = version
            comp.purl_type, comp.namespace = "deb", ns
            comp.properties.setdefault("firmbom:source_package", src)
            comp.properties["firmbom:upstream_version"] = upstream_version(version)
            comp.properties["firmbom:version_basis"] = "distribution package changelog"
            comp.properties["firmbom:purl"] = f"pkg:deb/{_pq(ns)}/{_pq(pkg)}@{_pq(version)}"
            comp.evidence.append(Evidence("package-doc:debian-changelog", "first entry of the distribution "
                                          "package's changelog: source package and package version", where,
                                          line[:200], 0.85))

    def _changelog_fixes(self) -> None:
        """The CVEs each Debian-family package's own changelog says it fixed (firmbom.analyze.changelog)."""
        import gzip
        import zlib
        if not self._changelogs:
            return
        by_pkg: dict[str, list[Node]] = {}
        for doc_dir, nodes in self._changelogs.items():
            by_pkg.setdefault(posixpath.basename(doc_dir), []).extend(nodes)
        for comp in self.comps.values():
            if comp.purl_type != "deb":
                continue
            text = []
            for n in by_pkg.get(comp.name, [])[:3]:
                try:
                    with self.view.blob_path(n).open("rb") as fh:
                        if n.path.endswith(".gz"):
                            with gzip.GzipFile(fileobj=fh) as gz:
                                raw = gz.read(MAX_CHANGELOG)
                        else:
                            raw = fh.read(MAX_CHANGELOG)
                except (OSError, EOFError, zlib.error):
                    continue
                text.append(raw.decode("utf-8", "replace"))
            # the Debian-format changelog, tied to this package's release: its newest entry must be the installed
            # version (or its source's); an upstream ChangeLog beside it states nothing about this build
            versions = {comp.version or "", comp.properties.get("firmbom:source_version", "")}
            deb = next((t for t in text if is_debian_changelog(t)), None)
            ids = debian_fixed_cves(deb, versions, cmp_dpkg) if deb else []
            if ids:
                comp.properties[CHANGELOG_CVES] = " ".join(ids)

    def _changelog_entry(self, doc_dir: str) -> tuple[str, str, str, str] | None:
        import gzip
        import zlib
        # the binNMU changelog first: it carries the version of the rebuilt package
        nodes = sorted(self._changelogs.get(doc_dir, ()),
                       key=lambda n: (_DOC_CHANGELOG.search(n.path).group("log") == "changelog.Debian.gz", n.path))
        for n in nodes[:1]:
            try:
                with self.view.blob_path(n).open("rb") as fh:
                    if n.path.endswith(".gz"):  # not unpacked
                        with gzip.GzipFile(fileobj=fh) as gz:
                            head = gz.read(4096)
                    else:
                        head = fh.read(4096)
            except (OSError, EOFError, zlib.error):
                return None
            head = head.decode("utf-8", "replace")
            line = head.split("\n", 1)[0].strip()
            m = _CHANGELOG_HEAD.match(line)
            if m:
                return m.group("src"), m.group("ver"), n.path, line
        return None

    def _derived_ownership(self, listed: bool = False) -> None:
        """Files compiled on the device image from another shipped file belong to that file's owner:
        Android ART output (``oat/<isa>/X.odex|vdex|art`` from ``X.jar``/``X.apk``, ``boot-X.oat`` from
        ``framework/X.jar``, ``apex@<module>@...`` from the APEX package)."""
        by_rel: dict[tuple[int | None, str], str] = {}
        javalib: dict[str, list[str]] = {}  # "javalib/X.jar" -> jars inside APEX payloads
        art: list[Node] = []
        for n in self.view.files():  # sources are often containers (a jar is unpacked), outputs are leaves
            if n.rel:
                by_rel[(n.root, n.rel)] = n.path
                if not n.extracted and n.path not in self.file_owner and _ART_OUT.search(n.rel):
                    art.append(n)
            j = _APEX_JAVALIB.search(n.path)
            if j:
                javalib.setdefault(j.group(0).lstrip("/"), []).append(n.path)
        lister: dict[str, tuple[str, str]] = {}
        if listed:  # after placement: a component that lists the source file (a jar named by its own manifest)
            for comp in self.comps.values():
                # a sighting embedded in another component is a copy inside it, not the file's identity
                if comp.type != "cryptographic-asset" and all(k[0] == "file" for k in comp.embedded_in):
                    for f in comp.files:
                        lister.setdefault(f, comp.key)
        for n in art:
            paths = [by_rel.get((n.root, src)) for src in _art_sources(n.rel or "")]
            paths += _art_apex_jars(n.rel or "", javalib)
            for p in paths:
                k = (self.file_owner.get(p) or lister.get(p)) if p else None
                if k is not None and k in self.comps:
                    self.file_owner[n.path] = k
                    self.comps[k].files.add(n.path)
                    break

    def _inherit_ownership(self) -> None:
        nodes = self.view.tree.nodes
        memo: dict[int, tuple[str, str] | None] = {}

        def owner_of(nid: int) -> tuple[str, str] | None:
            chain = []
            cur: int | None = nid
            found = None
            while cur is not None:
                if cur in memo:
                    found = memo[cur]
                    break
                n = nodes[cur]
                k = self.file_owner.get(n.path)
                if k is not None and n.kind == "file":
                    found = k
                    break
                chain.append(cur)
                cur = n.parent
            for c in chain:
                memo[c] = found
            return found

        for n in self.view.leaf_files():
            if n.path in self.file_owner or n.parent is None:
                continue
            k = owner_of(n.parent)
            if k is not None and k in self.comps:
                self.file_owner[n.path] = k  # the component lists the container file, not every member

    def _place(self, c: Candidate) -> None:
        if c.properties.get("firmbom:declared"):
            self.declared.append(c)  # reconciled once everything detected is in place
            return
        if c.properties.pop("firmbom:only_if_unowned", None) and c.files and all(
                f in self.file_owner for f in c.files):
            return  # build metadata of a package that is already listed (pkg-config files of a -dev package)
        recipe = c.properties.pop("firmbom:build_recipe", None)
        built_by = bool(recipe)  # the files were built from this component's sources
        if recipe and c.files:
            rest = self._place_by_recipe(c, recipe)
            if not rest:
                return
            c = Candidate(**{**c.__dict__, "files": rest})
        if not c.files:
            # Image-level facts (OS release, build identity): keep as their own component.
            k = self._key(c)
            if k in self.comps:
                self.comps[k].absorb(c)
                return
            # Facts about software a package lists (module signing on a "kernel" package) go to it.
            twin = self._matching_owner(c) if c.properties and len(_facts(c)) == len(c.properties) else None
            if twin is not None:
                twin.absorb(Candidate(name=c.name, version=c.version, files=[], evidence=c.evidence,
                                      type=twin.type, properties=_facts(c)))
            else:
                self._new(c, owner=False)
            return
        if c.type == "cryptographic-asset":
            # certificates and keys are content of the files that hold them: they never own a file, so a
            # bundle compiled into /usr/bin/node does not take the node.js identity (or vice versa)
            k = self._key(c)
            comp = self.comps.get(k)
            if comp is None:
                comp = self._new(Candidate(**{**c.__dict__, "files": []}), owner=False)
            else:
                comp.absorb(Candidate(**{**c.__dict__, "files": []}))
            comp.files.update(c.files)
            for f in c.files:
                ok = self.file_owner.get(f)
                comp.embedded_in.add(ok if ok is not None else ("file", f))
            return
        owned: dict[tuple[str, str], list[str]] = {}
        unowned: list[str] = []
        for f in c.files:
            k = self.file_owner.get(f)
            if k is None:
                unowned.append(f)
            else:
                owned.setdefault(k, []).append(f)
        merged_somewhere = False
        separate_files: list[str] = []
        embedded_in: set[tuple[str, str]] = set()
        yielded_by: set[str] = set()
        yielded: set[str] = set()
        variants = _variant_names(c.properties.get("firmbom:signature"))
        if not variants:
            owned = self._to_named_lister(c, owned)
        for k, files in owned.items():
            pkg = self.comps[k]
            if variants and any(names_match(v, pkg) for v in variants):
                continue  # OpenSSL's API names inside BoringSSL's libcrypto are BoringSSL
            if pkg.properties.get(YIELDS_TO_IDENTIFIED) and not names_match(c.name, pkg):
                # an aggregate build-system group (every binary a platform vendor's build system stamped, QNX's
                # TAGID) lists third-party ports it built too: a file the sighting names as the project's own
                # library or program (libcurl.so for curl) is that project's, not the platform's
                mine = [f for f in files if file_relates(c, f) or _signature_lists(c, f)]
                for f in mine:
                    pkg.files.discard(f)
                    self.file_owner.pop(f, None)
                if mine:
                    unowned.extend(mine)
                    if pkg.properties[YIELDS_TO_IDENTIFIED] != YIELDS_NAME_ONLY:
                        yielded_by.add(pkg.name)
                    yielded.update(mine)
                    self._yielded_to.setdefault(pkg.key, self._key(c))
                    files = [f for f in files if f not in mine]
                    if not files:
                        continue
            # an image identified by its container header (MCUboot) is the whole application: a library or
            # RTOS sighted inside it stays a component of its own even when the image file shares its name
            # (a Rust/Go/Python package is never the same as a C project of a similar name: the xz2 crate is
            # not xz)
            if (names_match(c.name, pkg) or self._binding_recipe_of(c, pkg, files)) \
                    and pkg.properties.get("firmbom:identity_basis") != "image-header" \
                    and not (c.purl_type in LANG_PURLS and pkg.purl_type != c.purl_type):
                pkg.absorb(Candidate(name=c.name, version=c.version, licenses=c.licenses, supplier=None,
                                     origin=c.origin, cpe=c.cpe, files=[], evidence=c.evidence,
                                     properties=_facts(c), type=c.type, namespace=c.namespace,
                                     purl_type=c.purl_type))
                if c.cpe and not pkg.cpe:
                    pkg.cpe = c.cpe
                if c.version:
                    _note_upstream(pkg, c.version)
                merged_somewhere = True
            else:
                separate_files.extend(files)
                embedded_in.add(k)
        own_now: list[str] = []
        for f in unowned:
            # a language binding's extension module bundling a C library (YAML::XS's auto/.../LibYAML.so holds
            # libyaml, pycares' _cares.so c-ares) is the binding, not the library's own file, whatever its name
            binding = c.purl_type not in LANG_PURLS and bool(_BINDING_MODULE.search(f))
            # a crate compiled in from the Cargo registry is a dependency: the C-API library named for it whose
            # file name states another release (librustls.so.0.15.7 holding the rustls 0.23.46 crate) is the
            # binding project's own library, not the crate's
            fm = _FILE_RELEASE.search(f) if c.purl_type == "cargo" and c.version else None
            if fm and fm.group(1) != c.version:
                binding = True
            # ... and a Python extension module named for a registry crate (comrak.abi3.so holding the comrak
            # crate) is the Python binding: maturin builds the module's own crate from its source tree
            if c.purl_type == "cargo" and c.properties.get("firmbom:embedded") and _BINDING_MODULE.search(f):
                binding = True
            if (built_by or file_relates(c, f) or f in yielded) and not binding:
                own_now.append(f)
            else:
                separate_files.append(f)
                embedded_in.add(("file", f))
        if not own_now and not separate_files:
            return
        if c.properties.get("firmbom:category") == "toolchain" and not own_now:
            # "GCC: (...) 12.3.0" says what built the file, not what ships in it.
            label = f"{c.name} {c.version or ''}".strip()
            for k in embedded_in:
                if k[0] == "file":
                    self.file_compilers.setdefault(k[1], set()).add(label)
                elif k in self.comps:
                    _add_prop(self.comps[k], "firmbom:compiler", label)
            return
        if not own_now and c.type == "operating-system":
            # An OS kernel inside a firmware/boot image is the OS itself, not a vendored copy: when the
            # rootfs package DB lists it ("kernel" package), report it there.
            twin = self._matching_owner(c)
            if twin is not None:
                twin.absorb(Candidate(name=c.name, version=c.version, licenses=c.licenses, origin=c.origin,
                                      cpe=c.cpe, files=[], evidence=c.evidence, type=c.type,
                                      properties=_facts(c)))
                if c.version:
                    _note_upstream(twin, c.version)
                for f in separate_files:
                    n = self.nodes_by_path.get(f)
                    if n is not None and n.id != 0:  # never let the kernel claim the whole input image
                        twin.files.add(f)
                        self.file_owner.setdefault(f, twin.key)
                return
        if own_now:
            # The same software may already be listed by a package DB elsewhere in the image
            # (e.g. the boot-partition kernel image vs. the rootfs "kernel" package).
            twin = self._matching_owner(c)
            if (twin is not None and not c.version and twin.version and _own_banner(c)
                    and twin.properties.get("firmbom:identity_basis") != "own-banner"):
                # a program identified by its own version format, release unknown: the one release of the
                # project identified elsewhere in the image by other evidence (another toolchain's dated
                # version string) is not known to be this program's
                twin = None
            if twin is not None and not c.version and twin.version and _other_series(
                    self._with_sonames(own_now), self._with_sonames(twin.files)):
                twin = None  # libssl.so.3 is not the "OpenSSL 1.1.1w" of libssl.so.1.1 beside it
            if twin is not None and not c.version and twin.version and _below_floor(twin.version, c):
                twin = None  # a libgcc_s defining GCC_7.0.0 is not the gcc 4.5.3 build beside it
            if twin is not None:
                twin.absorb(Candidate(name=c.name, version=c.version, licenses=c.licenses, origin=c.origin,
                                      cpe=c.cpe, files=own_now, evidence=c.evidence, type=c.type,
                                      properties=_facts(c)))
                if c.version:
                    _note_upstream(twin, c.version)
                for f in own_now:
                    self.file_owner.setdefault(f, twin.key)
                own_now = []
                if not separate_files:
                    return
        k = self._key(c)
        comp = self.comps.get(k)
        if comp is None:
            comp = self._new(Candidate(**{**c.__dict__, "files": []}), owner=bool(own_now))
        else:
            comp.absorb(Candidate(**{**c.__dict__, "files": []}))
        comp.files.update(own_now)
        comp.files.update(separate_files)
        comp.embedded_in.update(embedded_in)
        if yielded_by and own_now:
            # the port keeps who built it: the platform's build system stamped these files
            _add_prop(comp, "firmbom:built_by", ", ".join(sorted(yielded_by)))
        if own_now:
            comp.owner = True
            for f in own_now:
                self.file_owner.setdefault(f, comp.key)
        if merged_somewhere and not own_now and not separate_files:
            self.comps.pop(k, None)

    def _to_named_lister(self, c: Candidate, owned: dict[tuple[str, str], list[str]]) -> dict[tuple[str, str], list[str]]:
        """Two installed packages may list one path (Ubiquiti's busybox package lists /bin/sed as an applet link,
        Debian's sed lists /bin/sed): the file on disk is one of them, and a signature naming the file's project
        says which. Files whose first lister is another project move to the package of that project's name that
        lists them too; the other package keeps no claim on them."""
        if not any(not names_match(c.name, self.comps[k]) for k in owned):
            return owned
        if self._listers is None:
            self._listers = {}
            for comp in self.comps.values():
                if comp.owner and comp.group_key.startswith(("pkg:", "pkgfile:")):
                    for f in comp.files:
                        self._listers.setdefault(f, []).append(comp.key)
        out: dict[tuple[str, str], list[str]] = {}
        for k, files in owned.items():
            for f in files:
                dest = k
                if not names_match(c.name, self.comps[k]):
                    named = [o for o in self._listers.get(f, ()) if o != k and o in self.comps
                             and names_match(c.name, self.comps[o])
                             and (not c.version or not self.comps[o].version
                                  or versions_agree(self.comps[o].version, c.version))]
                    if len(named) == 1:
                        dest = named[0]
                        self.file_owner[f] = dest
                        self.comps[k].files.discard(f)
                out.setdefault(dest, []).append(f)
        return out

    def _place_by_recipe(self, c: Candidate, recipe: str) -> list[str]:
        """A binary whose build path names source recipe R was built by R: installed packages built from R
        (package-DB source field) take the binary when no package owns it yet, and the sighting folds into
        them. Returns the files that belong to other packages (R statically linked into their code)."""
        want = recipe.lower()
        pkgs = [p for p in self.comps.values()
                if p.owner and _recipe_of(p.properties.get("firmbom:source_package") or "") == want
                and (not c.version or not p.version or versions_agree(p.version, c.version))]
        if not pkgs:
            if all(self._same_project(self.comps.get(self.file_owner.get(f)), want, c.version) for f in c.files):
                for k in sorted({self.file_owner[f] for f in c.files}):
                    self.comps[k].absorb(Candidate(name=c.name, version=c.version, files=[], evidence=c.evidence,
                                                   type=self.comps[k].type, properties=_facts(c)))
                return []
            return list(c.files)
        pkgs.sort(key=lambda p: (p.name.lower() != want, len(p.name), p.name, p.version or ""))
        rest: list[str] = []
        used: list[_Comp] = []
        for f in c.files:
            k = self.file_owner.get(f)
            if k is not None:
                if self.comps.get(k) in pkgs or self._same_project(self.comps.get(k), want, c.version):
                    used.append(self.comps[k])
                else:
                    rest.append(f)
                continue
            named = [p for p in pkgs if file_relates(Candidate(name=p.name), f)]
            p = max(named, key=lambda p: (len(p.name), p.name)) if named else pkgs[0]
            p.files.add(f)
            self.file_owner[f] = p.key
            used.append(p)
        for p in {id(p): p for p in used}.values():
            p.absorb(Candidate(name=c.name, version=c.version, licenses=c.licenses, origin=c.origin, cpe=c.cpe,
                               files=[], evidence=c.evidence, type=p.type, properties=_facts(c)))
            if c.cpe and not p.cpe:
                p.cpe = c.cpe
            if c.version:
                _note_upstream(p, c.version)
        return rest

    @staticmethod
    def _same_project(owner: "_Comp | None", recipe: str, version: str | None) -> bool:
        """Is ``owner`` (a language-ecosystem package such as pip ``cryptography``) the project that build
        recipe ``recipe`` (Yocto ``python3-cryptography``) packages? Same name after the ecosystem prefix, and
        the same version."""
        if owner is None or not owner.owner:
            return False
        m = _RECIPE_PREFIX.match(recipe)
        if not m or _norm(m.group(1)) != _norm(owner.name):
            return False
        return bool(version and owner.version and versions_agree(owner.version, version))

    def _matching_owner(self, c: Candidate) -> _Comp | None:
        best: tuple[int, _Comp] | None = None
        tied: set[str | None] = set()
        for comp in self.comps.values():
            if not comp.owner or comp.properties.get("firmbom:origin_basis"):
                continue
            basis = comp.properties.get("firmbom:identity_basis") or ""
            if basis in ("known-file hash", "build-id (debuginfod)") or basis.startswith("distribution file list"):
                # a package known only by the hashes of its files owns exactly those files: xxd, identified
                # so, is not where the unlisted vim binaries of the same source go, and clang-18 so known
                # is not where an unlisted libLLVM-17 goes; likewise a package a distribution's file list
                # names (OpenWrt's ppp-mod-pppoe ships pppoe.so, not the pppd that two packages list)
                continue
            if c.version and comp.version and not versions_agree(comp.version, c.version):
                continue
            # exact name or exact alias only (prefix aliases like kmod-* would pick a module package);
            # a package's own name beats its source-package name (kmod-* all come from source "linux")
            want = {_base(c.name)} | ALIASES.get(c.name, set())
            if _two_projects(c.name, comp.name):
                continue
            if _base(comp.name) == _base(c.name):
                score = 3
            elif _base(comp.name) in want:
                score = 2
            elif _base(comp.properties.get("firmbom:source_package", "") or "") in want:
                score = 1
            else:
                continue
            tied.add(upstream_version(comp.version) if comp.version else None)
            if best is None or score > best[0]:
                best = (score, comp)
        if best and not c.version and len(tied) > 1:
            return None  # several releases of it are installed (gcc-12, gcc-13): which one is unknown
        return best[1] if best else None

    def _join_archive_siblings(self, groups: dict[tuple[str, str], list[Node]]) -> dict[tuple[str, str], list[Node]]:
        """The members of one static library are one build of one project: the unidentified members of an
        archive whose other members exactly one identified component lists (liblzo2.a: lzo_util.o states "2.06",
        lzo1x_1.o states nothing) join that component."""
        out: dict[tuple[str, str], list[Node]] = {}
        by_dir: dict[str, set] | None = None
        for (kind, label), nodes in groups.items():
            archives = {n.path.rsplit("/", 1)[0] for n in nodes}
            if kind != "static-library" or len(archives) != 1:
                out[(kind, label)] = nodes
                continue
            if by_dir is None:
                by_dir = {}
                for f, k in self.file_owner.items():
                    by_dir.setdefault(f.rsplit("/", 1)[0], set()).add(k)
                for c in self.comps.values():
                    if c.version and c.group_key.startswith("sig:"):
                        for f in c.files:
                            by_dir.setdefault(f.rsplit("/", 1)[0], set()).add(c.key)
            owners = {k for k in by_dir.get(next(iter(archives)), ()) if k in self.comps}
            if len(owners) != 1:
                out[(kind, label)] = nodes
                continue
            comp = self.comps[next(iter(owners))]
            for n in nodes:
                comp.files.add(n.path)
                self.file_owner.setdefault(n.path, comp.key)
            comp.evidence.append(Evidence("archive-member", "another member of the static library this component "
                                          "was identified in", location=next(iter(archives)),
                                          quote=f"{len(nodes)} further member(s)", confidence=0.6))
        return out

    def _join_identified_copies(self, groups: dict[tuple[str, str], list[Node]]) -> dict[tuple[str, str], list[Node]]:
        """Another copy of an identified module (an Android vendor partition building the same library as
        system): a group named like an identified component, every one of whose files has the file name of a
        file that component already owns, joins that component as a further occurrence."""
        by_base: dict[str, set[str]] = {}
        for comp in self.comps.values():
            if comp.type == "cryptographic-asset":
                continue
            for f in comp.files:
                by_base.setdefault(f.rsplit("/", 1)[-1], set()).add(comp.key)
        out: dict[tuple[str, str], list[Node]] = {}
        for (kind, label), nodes in groups.items():
            keys = {k for n in nodes for k in by_base.get(n.path.rsplit("/", 1)[-1], {""})}
            comp = self.comps.get(next(iter(keys))) if len(keys) == 1 else None
            if kind not in ("soname", "file") or comp is None or _norm(comp.name) != _norm(label.split("#", 1)[0]):
                out[(kind, label)] = nodes
                continue
            for n in nodes:
                comp.files.add(n.path)
                self.file_owner.setdefault(n.path, comp.key)
            comp.evidence.append(Evidence("filename", "another copy of a file this component owns",
                                          location=nodes[0].path, quote=nodes[0].path.rsplit("/", 1)[-1],
                                          confidence=0.6))
        return out

    def _member_index(self) -> list[tuple[Any, list["_Comp"]]]:
        """(signature, its components in this image) for the signatures that list member files."""
        idx = getattr(self, "_members", None)
        if idx is None:
            from ..analyze.signatures import get_database
            idx = []
            for sid, sig in sorted(get_database().signatures.items()):
                if not sig.members:
                    continue
                comps = [c for c in self.comps.values() if c.type != "cryptographic-asset" and (
                    c.properties.get("firmbom:signature") == sid or _norm(c.name) == _norm(sig.name))
                    # a Rust/Go/Python package of the same name (the "iptables" crate inside netavark) is
                    # another project
                    and c.purl_type not in LANG_PURLS
                    # a sighting inside other software ("Apache/1.3.4 (Unix)" in ckermit) is in none of the
                    # project's own files: the project's other files are not that copy's
                    and self._in_own_file(sig, c)]
                idx.append((sig, comps))
            self._members = idx
        return idx

    @staticmethod
    def _binding_recipe_of(c: Candidate, pkg: "_Comp", files: list[str]) -> bool:
        """A distribution's language-module recipe ("python3-lxml") packaging the module a signature names
        ("lxml"), sighted in the module's own files (lxml/etree.so): the same component. A binding that
        bundles some C library (python3-zstd with libzstd inside) is not, since the library's signature does
        not list the binding's files."""
        sid = c.properties.get("firmbom:signature")
        if not sid:
            return False
        from ..analyze.signatures import get_database
        sig = get_database().signatures.get(sid)
        if sig is None or not sig.members or not all(Composer._is_member_file(sig, f) for f in files):
            return False
        names = {pkg.name, *pkg.other_names, pkg.properties.get("firmbom:source_package") or ""}
        return any((m := _RECIPE_PREFIX.match(x.lower())) and _norm(m.group(1)) == _norm(c.name) for x in names)

    def _in_own_file(self, sig: Any, c: "_Comp") -> bool:
        """The component owns a file, or was seen in a file that is the project's own by name (a member or a
        hint file: Apache's mod_ssl.so)."""
        for f in c.files:
            if self.file_owner.get(f) == c.key or self._is_member_file(sig, f):
                return True
            base = f.rsplit("/", 1)[-1].lower()
            if any(rx.fullmatch(base) for rx in sig.hint_files):
                return True
        return False

    @staticmethod
    def _is_member_file(sig: Any, path: str) -> bool:
        parts = path.split("/")
        return any(rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):])) for rx in sig.members)

    def _links_other_build(self, n: Node, sig: Any) -> bool:
        """``n`` links a library named for ``sig``'s project (a file hint in its name) that ``sig``'s members do
        not list but another signature's do: another project's build of the same names."""
        if n.fmt != "elf":
            return False
        from ..analyze.signatures import get_database
        libs = [x for x in (self.facts.elf(n) or {}).get("needed") or ()
                if any(hint_in_name(h, x) for h in sig.file_hints)
                and not any(rx.fullmatch(x) for rx in sig.members)]
        if not libs:
            return False
        return any(other.id != sig.id and any(rx.fullmatch(x) for rx in other.members for x in libs)
                   for other in get_database().signatures.values() if other.members)

    def _other_runtime(self, n: Node, sig: Any) -> bool:
        """``sig`` is a C runtime (its owner files name a dynamic loader) and ``n``'s program interpreter is
        another runtime's loader (ld-musl-x86_64.so.1 is musl's, not glibc's): ``n`` was built against that
        other runtime, so it is none of ``sig``'s programs."""
        if not sig.owner_files:
            return False
        interp = ((self.facts.elf(n) or {}).get("interp") or "").rsplit("/", 1)[-1]
        if not interp or any(rx.fullmatch(interp) for rx in (*sig.owner_files, *sig.members)):
            return False
        runtimes = getattr(self, "_runtime_sigs", None)
        if runtimes is None:
            from ..analyze.signatures import get_database
            runtimes = self._runtime_sigs = [o for o in get_database().signatures.values() if o.owner_files]
        return any(o.id != sig.id and any(rx.fullmatch(interp) for rx in o.owner_files) for o in runtimes)

    def _comps_in_file(self, path: str) -> list["_Comp"]:
        """Components with evidence located in ``path`` (indexed once, when first asked)."""
        idx = getattr(self, "_comps_by_loc", None)
        if idx is None:
            idx = {}
            for c in self.comps.values():
                for e in c.evidence:
                    loc = (e.location or "").split("#", 1)[0]
                    if loc and c not in idx.get(loc, ()):
                        idx.setdefault(loc, []).append(c)
            self._comps_by_loc = idx
        return idx.get(path, [])

    def _sibling_members(self, n: Node, sig: Any) -> set[str]:
        """Names of the ELF programs in ``n``'s directory that ``sig`` lists as member programs (not libraries)."""
        by_dir = getattr(self, "_elf_by_dir", None)
        if by_dir is None:
            by_dir = {}
            for x in self.view.leaf_files():
                if x.fmt == "elf":
                    d, _, b = x.path.rpartition("/")
                    by_dir.setdefault(d, set()).add(b)
            self._elf_by_dir = by_dir
        d = n.path.rpartition("/")[0]
        progs = [rx for rx in sig.members if "/" not in rx.pattern and r"\.so" not in rx.pattern]
        return {b for b in by_dir.get(d, ()) if any(rx.fullmatch(b) for rx in progs)}

    def _names_project(self, n: Node, sig: Any) -> bool:
        """``n``'s own text names ``sig``'s project as a word ("FUSE exfat %s" for fuse-exfat); symbol names
        (lowercase identifiers: libiconv_open) are another project's interface, not this program's text."""
        toks = [t for t in re.split(r"[-_ .]+", sig.name.lower()) if t]
        if len("".join(toks)) < 4 or (n.size or 0) >= (256 << 20):
            return False
        rx = re.compile(r"(?<![a-z0-9])" + r"[-_ ]?".join(map(re.escape, toks)) + r"(?![a-z0-9])")
        return any(rx.search(s.lower()) for _, s in self.facts.strings(n)
                   if not _SYMBOL_NAME.fullmatch(s))

    @staticmethod
    def _ships_programs(sid: str) -> bool:
        """The signature's project lists programs among its member files, or, without a member list, is no
        library."""
        from ..analyze.signatures import get_database
        sig = get_database().signatures.get(sid)
        if sig is None:
            return True
        if not sig.members:
            return sig.type != "library"
        return any(r"\.so" not in rx.pattern for rx in sig.members)

    def _members_leave_build_groups(self) -> None:
        """A file of a platform's aggregate build group (every binary its build system stamped, QNX's TAGID) that
        an identified project lists among its own files (omshell beside the isc-dhcp identified in dhclient) is
        that project's: it leaves the platform group, which is kept as the build that made it. A library of the
        project's name with another soname (libexpat.so.2 beside an identified libexpat.so.7) is another build: the
        project at an unknown release, not the identified one."""
        groups = sorted((c for c in self.comps.values() if c.properties.get(YIELDS_TO_IDENTIFIED)),
                        key=lambda c: c.key)
        for g in groups:
            for f in sorted(g.files):
                n = self.nodes_by_path.get(f)
                if n is None or self.file_owner.get(f) != g.key:
                    continue
                del self.file_owner[f]
                if self._join_project_member(n, any_series=True) is True:
                    comp = self.comps.get(self.file_owner.get(f, ""))
                    if comp is not None and comp is not g and not names_match(comp.name, g):
                        g.files.discard(f)
                        if _other_soname(comp.files - {f}, f):
                            # another build of the project's library: the project, release unknown
                            comp.files.discard(f)
                            ev = comp.evidence.pop() if comp.evidence and \
                                comp.evidence[-1].method == "project-member" else None
                            comp = self._unversioned_twin(comp)
                            comp.files.add(f)
                            if ev is not None:
                                comp.evidence.append(ev)
                            self.file_owner[f] = comp.key
                        if g.properties[YIELDS_TO_IDENTIFIED] != YIELDS_NAME_ONLY:
                            _add_prop(comp, "firmbom:built_by", g.name)
                        self._yielded_to.setdefault(g.key, comp.key)
                        continue
                    if comp is not None and comp is not g:  # undo the join
                        comp.files.discard(f)
                        if comp.evidence and comp.evidence[-1].method == "project-member":
                            comp.evidence.pop()
                self.file_owner[f] = g.key
        gone: dict[Any, Any] = {}
        for g in groups:
            if not g.files and g.type != "operating-system":
                # a product line whose every file was a port (a database line made only of an ICU build) is
                # not in the image; the platform itself stays
                self.comps.pop(g.key, None)
                gone[g.key] = self._yielded_to.get(g.key)
        if gone:
            # what was seen inside a group that gave all its files away is inside the component that took them
            for c in self.comps.values():
                hit = c.embedded_in & set(gone)
                if hit:
                    c.embedded_in -= hit
                    c.embedded_in |= {gone[k] for k in hit if gone[k] in self.comps and gone[k] != c.key}

    def _unversioned_twin(self, comp: "_Comp") -> "_Comp":
        """The component of ``comp``'s project with no known release (created when absent)."""
        k = (comp.key[0], "")
        twin = self.comps.get(k)
        if twin is None:
            props = {p: comp.properties[p] for p in ("firmbom:signature", "firmbom:category")
                     if p in comp.properties}
            twin = self._new(Candidate(name=comp.name, type=comp.type, supplier=comp.supplier, origin=comp.origin,
                                       licenses=list(comp.licenses), purl_type=comp.purl_type,
                                       namespace=comp.namespace, cpe=comp.cpe, group_key=comp.key[0],
                                       properties=props), owner=True)
        return twin

    @staticmethod
    def _drop_other_projects_literals(cands: list[Candidate]) -> list[Candidate]:
        """A release a fingerprint took from a bare version literal ("1.1.1") in a file where a sighting of another
        project states that same release is the other project's number: libnftables.so.1.1.0 fingerprints weakly
        as libnftnl and holds nftables' "1.1.1", which is not libnftnl's 1.2.8. The sighting stays, unversioned."""
        by_file: dict[str, list[Candidate]] = {}
        for c in cands:
            # another project identified in the file by its own strings or features (a signature or a
            # fingerprint), not a package entry: the file's own package (Debian's libnghttp3-9 1.8.0) states the
            # file's release, which agrees with the literal rather than taking it away
            if c.version and (c.group_key or "").startswith(("sig:", "fp:")):
                for f in c.files:
                    by_file.setdefault(f, []).append(c)
        from ..analyze.signatures import get_database
        sigs = get_database().signatures

        def same_project(o: Candidate, c: Candidate) -> bool:
            # the other sighting's project ships the fingerprinted library (iptables lists libxtables.so)
            s = sigs.get((o.group_key or "")[4:]) if (o.group_key or "").startswith("sig:") else None
            return bool(s) and any(rx.fullmatch(f"{c.name}.so") for rx in s.members)

        withdrawn: list[Candidate] = []
        for c in cands:
            basis = c.properties.get("firmbom:version_basis") or ""
            if not c.version or not (basis.startswith("fingerprint-") and basis.endswith("version-string")):
                continue
            taken = {f: o for f in c.files for o in by_file.get(f, ())
                     if o is not c and o.group_key != c.group_key and _norm(o.name) != _norm(c.name)
                     and o.version and o.version.strip().lower() == c.version.strip().lower()
                     and not same_project(o, c)}  # (o's literal may itself have been withdrawn above)
            # (the very release string: OpenSSL's "1.0.2a" in dcd is not protobuf-c's literal "1.0.2", though the
            # two agree as a less and a more precise form of one release elsewhere)
            if not taken:
                continue
            # the file is the other project's: the features shared with it (nghttp3's code beside nghttp2's,
            # libnftables beside libnftnl) named the wrong project there, and the literal was that project's.
            # A static copy is not: most of the project's features, mostly its own, name it whatever release
            # number the file also holds (ASUS bin/booster: protobuf-c at 0.53 with 24 features of its own, beside
            # PolarSSL's version string "1.2.3"); only the release was the other project's.
            other = next(iter(taken.values()))
            c.properties["firmbom:literal_of_other_project"] = (
                f"{c.version}: the release {other.name} states in {', '.join(sorted(taken))}")
            c.properties["firmbom:version_basis"] = "fingerprint (literal belongs to another project)"
            c.version = None
            if not _static_copy(c):
                c.files = [f for f in c.files if f not in taken]
            if not c.files:
                withdrawn.append(c)
        return withdrawn

    @staticmethod
    def _regroup_member_libraries(cands: list[Candidate]) -> None:
        """A shared library a fingerprint names by its distribution binary package (libxtables, from Debian's
        libxtables12) that exactly one project's member list ships (iptables' libxtables.so.12) is a sighting of
        that project: it groups with the project, so an identified release of it (xtables-nft-multi's 1.8.10)
        covers the library too. A sighting the pack already names as a signature project keeps its group."""
        from ..analyze.signatures import get_database
        sigs = get_database().signatures
        lib_members: list[tuple[str, re.Pattern]] | None = None
        for c in cands:
            # (versioned too: Alpine 3.22's libxtables fingerprint reads "1.8.11", iptables' release, and is
            # iptables' library either way)
            if not (c.group_key or "").startswith("fp:") or not c.files:
                continue
            if lib_members is None:
                lib_members = [(sid, rx) for sid, s in sorted(sigs.items()) for rx in s.members
                               if r"\.so" in rx.pattern and "/" not in rx.pattern]
            owners: set[str] = set()
            for f in c.files:
                base = f.rsplit("/", 1)[-1]
                if not base.startswith("lib") or ".so" not in base:
                    owners = set()
                    break
                hit = {sid for sid, rx in lib_members if rx.fullmatch(base)}
                if len(hit) != 1:
                    owners = set()
                    break
                owners |= hit
            if len(owners) != 1:
                continue
            sig = sigs[owners.pop()]
            if _norm(sig.name) == _norm(c.name):
                continue
            c.properties["firmbom:fingerprint_name"] = c.name
            c.name, c.group_key = sig.name, f"sig:{sig.id}"
            c.cpe = sig.cpe or c.cpe
            c.supplier = sig.supplier or c.supplier

    def _join_project_member(self, n: Node, any_series: bool = False) -> "bool | tuple[str, str] | None":
        """An unowned file that one project ships (its member file list names it): True when it joined that
        project's component (the image holds exactly one); a ("project", name) group key when the project
        was not identified but the file is one of its shared libraries (sonames are distinctive, program
        names such as "locale" are not); None otherwise. ``any_series``: a library of another ABI series
        joins too (the caller moves it to the project's unversioned twin itself)."""
        parts = n.path.split("/")
        # a panel or effect plugin directory (xfce4/panel/plugins/libcpufreq.so is xfce4-cpufreq-plugin) holds
        # plugins of many projects: a library name there is the plugin's, not that of a project's shared library
        plugin_dir = bool(_HOST_PLUGIN_DIR.search(n.path.rsplit("/", 1)[0]))
        hits = []
        for sig, comps in self._member_index():
            if plugin_dir:
                own = [rx for rx in sig.members if "/" in rx.pattern
                       and rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):]))]
                if own:
                    hits.append((sig, comps, max(own, key=lambda rx: rx.pattern.count("/"))))
                continue
            # each signature's most specific matching pattern ("security/pam_oath.so" over "pam_oath.so")
            own = [rx for rx in sig.members if rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):]))]
            if own:
                hits.append((sig, comps, max(own, key=lambda rx: rx.pattern.count("/"))))
        if hits and n.fmt == "elf":
            # a name the project ships only as a script: a compiled program of that name is someone else's
            hits = [h for h in hits if h[2].pattern not in h[0].scripts]
        if hits and n.fmt == "elf":
            # a program loaded by one C library's dynamic loader (Alpine's getconf, run by ld-musl-x86_64.so.1)
            # is not a program of another C library that names the same files (glibc's getconf)
            hits = [h for h in hits if not self._other_runtime(n, h[0])]
        if hits:  # a pattern naming the directory ("lighttpd/mod_x.so") beats a bare file name ("mod_x.so")
            depth = max(h[2].pattern.count("/") for h in hits)
            hits = [h for h in hits if h[2].pattern.count("/") == depth]
        if len(hits) > 1:
            # a project sighted in the file itself (collectd-apk's "registering plugin apk 0.2.0" in
            # collectd/apk.so, which collectd's own plugin pattern also lists)
            here = self._comps_in_file(n.path)
            sighted = [h for h in hits if any(c in here for c in h[1])]
            if len(sighted) == 1:
                hits = sighted
        if len(hits) > 1 and n.fmt == "elf" and r"\.so" not in hits[0][2].pattern:
            # a dynamically linked program whose name several projects ship (bgpd: FRRouting, Quagga, and
            # OpenBGPD, which lists none) is one of theirs only when it links that project's library
            # (FRRouting's daemons need libfrr.so.0, Quagga's libzebra.so); the standalone babeld links neither
            needed = (self.facts.elf(n) or {}).get("needed") or ()
            if needed:
                linking = [h for h in hits if any(
                    r"\.so" in m.pattern and m.fullmatch(x) for m in h[0].members for x in needed)]
                if linking:
                    hits = linking
                elif any(r"\.so" in m.pattern and m.pattern.startswith("lib") for h in hits for m in h[0].members):
                    # (a plugin a project ships, pptpd's pptpd-logwtmp.so, is no library its programs link)
                    return None
        if len(hits) > 1:
            # projects that ship the same program names (Quagga and its fork FRRouting both have ripngd): the
            # one identified in this image
            present = [h for h in hits if h[1]]
            if len(present) == 1:
                hits = present
            elif n.fmt == "elf":
                # ... or the one whose library the program links (MIT krb5's kinit needs libkrb5.so.3,
                # Heimdal's libkrb5.so.26)
                needed = (self.facts.elf(n) or {}).get("needed") or ()
                linking = [h for h in (present or hits) if any(
                    r"\.so" in m.pattern and m.fullmatch(x) for m in h[0].members for x in needed)]
                if len(linking) == 1:
                    hits = linking
        if len(hits) != 1:
            return None
        sig, comps, rx = hits[0]
        if not comps:
            # the project is here under a distribution package's name (glib as "libglib2.0-0t64", identified
            # by file content): this member is another package of the same build, at the same release
            sib = [c for c in self.comps.values() if c.version and c.type != "cryptographic-asset"
                   and any(e.method == f"signature:{sig.id}" for e in c.evidence)
                   and c.purl_type not in LANG_PURLS and self._in_own_file(sig, c)]
            lib = r"\.so" in rx.pattern and parts[-1].startswith("lib")
            # a program name ("locale", "gresource") is not distinctive: it is the project's own only when a
            # distribution built it (its debug link names a Debian binary package), not a vendor's binary
            distro_built = bool((self.facts.elf(n) or {}).get("debugaltlink")) if n.fmt == "elf" else False
            if sib and len({c.version for c in sib}) == 1 and (lib or distro_built):
                self._sibling_release = getattr(self, "_sibling_release", {})
                self._sibling_release[n.path] = (min(sib, key=lambda c: c.key), sig)
                if not (r"\.so" in rx.pattern and parts[-1].startswith("lib")):
                    return None
            # one of the project's programs ("named") that links one of its libraries (libisc-9.18.41.so) is
            # the project's too: a bare program name is not distinctive, the linked project library is
            needed = (self.facts.elf(n) or {}).get("needed") or () if n.fmt == "elf" else ()
            if (r"\.so" in rx.pattern and parts[-1].startswith("lib")) or any(
                    r"\.so" in m.pattern and m.pattern.startswith("lib") and m.fullmatch(x)
                    for m in sig.members for x in needed):
                self._project_sigs = getattr(self, "_project_sigs", {})
                self._project_sigs[sig.name] = sig
                # libraries whose real names are the project's release (libKF5Attica.so.5.116.0 beside
                # libKF6Attica.so.6.13.0) group by that release: two builds, not one
                rm = _SO_RELEASE.search(parts[-1])
                if rm and _release_named(parts[-1].split(".so", 1)[0], rm.group(1)):
                    return ("project", f"{sig.name}@{rm.group(1)}")
                return ("project", sig.name)
            # a member under a folder named for the project (usr/lib/heirloom-doctools/bin/col,
            # usr/lib/klibc-x86_64/bin/cat) is distinctive however generic its file name
            head = re.sub(r"\\(.)", r"\1", rx.pattern.split("/", 1)[0]).lower()
            if "/" in rx.pattern and len(sig.name) >= 4 and head.startswith(sig.name.lower()) \
                    and not self._links_other_build(n, sig):
                self._project_sigs = getattr(self, "_project_sigs", {})
                self._project_sigs[sig.name] = sig
                return ("project", sig.name)
            # several of the project's programs side by side (acpibin, acpidump and acpiexec in one bin
            # directory): one program name alone is not distinctive, a set of the project's names is
            # (or one program that names its project in its own text: hh's "HSTR configuration", monitor-sensor's
            # "iio-sensor-proxy appeared")
            if n.fmt == "elf" and (len(self._sibling_members(n, sig)) >= 2 or self._names_project(n, sig)):
                # ... unless the file states another identified project (Heimdal's kadmin and kdestroy print
                # "Heimdal 7.8.0"; MIT krb5 ships programs of the same names)
                # (a project with programs of its own; a library compiled in, apache-orc's tools' static zlib,
                # says nothing about whose program it is)
                if any(e.method.startswith("signature:") and e.method != f"signature:{sig.id}" and c.version
                       and (e.location or "").split("#", 1)[0] == n.path
                       and self._ships_programs(e.method.split(":", 1)[1])
                       for c in self._comps_in_file(n.path) for e in c.evidence):
                    return None
                # ... or links a library named for this project that another project's member list owns
                # (Heimdal's kadmin needs libkrb5.so.26; MIT krb5's is libkrb5.so.3)
                if self._links_other_build(n, sig):
                    return None
                self._project_sigs = getattr(self, "_project_sigs", {})
                self._project_sigs[sig.name] = sig
                return ("project", sig.name)
            return None
        # a member pattern naming the release series in the file name (libQt6Charts against Qt 5.15.10):
        # the file joins only a build of that series
        mm = rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):]))
        major = mm.groupdict().get("major") if mm else None
        rm = _SO_RELEASE.search(parts[-1])
        rel = rm.group(1) if rm and _release_named(parts[-1].split(".so", 1)[0], rm.group(1)) else None
        if rm and rel is None and _release_off_series(parts[-1].split(".so", 1)[0], rm.group(1)):
            # a library of the family's name whose real name states a release outside the family's series
            # (libQt5Usb.so.0.7.0, libQt5Feedback.so.0.0.0): an add-on module with its own numbering, not a
            # library of the project's build
            return None

        def other_build() -> "tuple[str, str] | None":
            # no identified build of this series or release: a library named by its release is that release's
            # build of the project (Qt 6 modules beside an identified Qt 5), grouped by release
            if rel and parts[-1].startswith("lib"):
                self._project_sigs = getattr(self, "_project_sigs", {})
                self._project_sigs[sig.name] = sig
                return ("project", f"{sig.name}@{rel}")
            return None

        if major:
            comps = [c for c in comps if not c.version or c.version.split(".", 1)[0] == major]
            if not comps:
                return other_build()
        # a library whose real name is its project's release (libKF6Attica.so.6.13.0) joins only a build at that
        # release: KDE Frameworks 5 and 6 side by side are two builds of the same names
        if rel and comps:
            same = [c for c in comps if not c.version or c.version == rel]
            if not same:
                # the one identified build's own minor line, at or before its release (apk-tools 2.14.4 ships
                # libapk.so.2.14.0): the real name keeps the line's first release, the file is this build's
                same = [c for c in comps if _same_line_not_newer(rel, c.version)] if len(comps) == 1 else []
            comps = same
            if not comps:
                # another release of the same series (libQt5Contacts.so.5.0.0 of a qtpim snapshot beside Qt
                # 5.15.10) is a module's own number, not a second build of the project
                return None
        named = _DASH_RELEASE_SO.search(parts[-1])
        if named and len(comps) > 1 and any(c.version == named.group(1) for c in comps):
            # a library whose file name states the release (libthread_db-1.0.22.so) joins that build
            comps = [c for c in comps if c.version == named.group(1)]
        if len(comps) > 1:
            # the project installed, beside sightings of it inside other files (glibc's code in a loader that
            # an unattributed group owns): the installed one
            installed = [c for c in comps if not c.embedded_in]
            if len(installed) == 1:
                comps = installed
        if len(comps) > 1 and n.fmt == "elf":
            # several builds of the project in the image (cross binutils next to the native one): the one
            # whose library this file links (libctf needs libbfd-2.42-system.so) is the file's build
            needed = set((self.facts.elf(n) or {}).get("needed") or ())
            linked = [c for c in comps if needed and any(f.rsplit("/", 1)[-1] in needed for f in c.files)]
            if not linked:
                # one build is the project installed (Apache's own mod_*.so), the others are sightings of it
                # inside other programs (a server banner in domoticz): the file is the installed build's
                linked = [c for c in comps if any(self._is_member_file(sig, f) for f in c.files)]
            comps = linked
        if comps and n.fmt == "elf" and not any_series:
            # a library of another ABI series than the identified build's (uClibc 0.9's ld-uClibc.so.0 beside
            # uClibc-ng 1.0.22, whose loader is ld-uClibc.so.1) is another build of the project
            mine = self._with_sonames([n.path])
            comps = [c for c in comps if not _other_series(mine, self._with_sonames(c.files))]
        if len(comps) > 1:
            # two builds of one series (the system's uClibc in lib/, an add-on package's uClibc 0.9.28 in its
            # own lib/): the file joins the build installed in its own directory
            here = n.path.rsplit("/", 1)[0]
            near = [c for c in comps if any(f.rsplit("/", 1)[0] == here for f in c.files)]
            if len(near) == 1:
                comps = near
        if len(comps) != 1:
            return None
        comp = comps[0]
        comp.files.add(n.path)
        self.file_owner.setdefault(n.path, comp.key)
        comp.evidence.append(Evidence("project-member", f"a file {sig.name} ships, in an image where {sig.name} "
                                      "was identified", location=n.path, quote=parts[-1], confidence=0.6))
        return True

    def _join_stated_project(self, label: str, nodes: list[Node], package: bool = True) -> bool:
        """The files of one distribution package (their debug link names it) are one build of one project.
        When the only project that states itself in them is an identified program ("free from procps-ng
        4.0.4" in the package procps), or a library these files are named after, the package is that
        project at that release: its files join it instead of forming an unversioned twin. A program banner
        counts only for a project of several programs (member list or own banner) that every file of the
        package states: one binary with "Mongoose 7.x" inside is a static copy. A library banner in a file
        named otherwise may be a linked or embedded copy and decides nothing. Without a package
        (``package`` False) only a file the project's signature names exactly ("ping" for iputils) joins."""
        from ..analyze.signatures import get_database
        idx = getattr(self, "_stated", None)
        if idx is None:
            idx = {}
            for c in self.comps.values():
                if not c.version or c.type == "cryptographic-asset":
                    continue
                for sid in sorted({e.method[10:] for e in c.evidence if e.method.startswith("signature:")}):
                    for f in c.files:
                        idx.setdefault(f, []).append((sid, c))
            self._stated = idx
        sigs = get_database().signatures
        found: dict[str, Any] = {}
        named: set = set()
        stated: dict[Any, set] = {}
        for n in nodes:
            base = n.path.rsplit("/", 1)[-1].lower()
            for sid, c in idx.get(n.path, ()):
                sig = sigs.get(sid)
                if sig is None:
                    continue
                if sig.purl_type not in LANG_PURLS and _BINDING_MODULE.search(n.path):
                    continue  # a binding's extension module is not the C library it bundles (YAML::XS, libyaml)
                if any(rx.fullmatch(base) for rx in sig.hint_files) or (package and any(
                        hint_in_name(h, base) for h in sig.file_hints)):
                    found[c.key] = c
                    named.add(c.key)
                elif package and sig.type == "application" and (sig.own_banner or sig.members):
                    found[c.key] = c  # a multi-program project (procps, util-linux), not an embeddable server
                else:
                    continue
                stated.setdefault(c.key, set()).add(n.path)
        if not found and package:
            # the project's own files elsewhere carry the same debug link (coreutils.debug for both /usr/bin/ls,
            # which states "GNU coreutils 9.7", and /usr/bin/test, which states nothing) and it is named as the
            # package: one binary package, so the rest of its files are that project's too
            for c in self._dwz_projects().get(label, ()):
                if _base(c.name) == _base(label):
                    found[c.key] = c
                    named.add(c.key)
        if not found and package:
            # dwz factored out only some of the package's programs (lessecho and lesskey link less.debug, less
            # itself does not): the package's namesake program, identified by its own strings as the project of
            # the package's name, is the rest of it
            root = nodes[0].path[: len(nodes[0].path) - len(nodes[0].rel or "")] if nodes[0].rel else None
            for c in sorted(self.comps.values(), key=lambda c: c.key):
                if c.version and c.type != "cryptographic-asset" and _norm(c.name) == _norm(label) and root and any(
                        f.startswith(root) and f.rsplit("/", 1)[-1] == label and (e.location or "").split("#", 1)[0] == f
                        for f in c.files for e in c.evidence if e.method.startswith("signature:")):
                    found[c.key] = c
                    named.add(c.key)
        if len(found) != 1:
            return False
        comp = next(iter(found.values()))
        if comp.key not in named and len(stated[comp.key]) != len(nodes):
            return False  # one program of the package states it (a static copy inside): not the package
        for n in nodes:
            comp.files.add(n.path)
            self.file_owner.setdefault(n.path, comp.key)
        if package:
            comp.properties.setdefault("firmbom:distro_package", label)
            comp.evidence.append(Evidence("debug-link", f"the files of the distribution package {label}, which "
                                          f"state {comp.name} {comp.version}", location=nodes[0].path, quote=label,
                                          confidence=0.6))
        return True

    def _dwz_projects(self) -> dict[str, list]:
        """Distribution binary package (dwz debug link) -> the versioned, signature-identified components with a
        file of that package."""
        idx = getattr(self, "_dwz_idx", None)
        if idx is None:
            idx = {}
            for c in sorted(self.comps.values(), key=lambda c: c.key):
                if not c.version or c.type == "cryptographic-asset" or \
                        not any(e.method.startswith("signature:") for e in c.evidence):
                    continue
                labels = set()
                for f in c.files:
                    n = self.nodes_by_path.get(f)
                    if n is not None and n.fmt == "elf":
                        m = _DWZ_PACKAGE.match((self.facts.elf(n) or {}).get("debugaltlink") or "")
                        if m:
                            labels.add(m.group(1))
                for lab in labels:
                    idx.setdefault(lab, []).append(c)
            self._dwz_idx = idx
        return idx

    def _join_unreadable(self, n: Node) -> bool:
        """A file whose content could not be read, named exactly as one identified component (aircrack-ng's
        own aircrack-ng beside its besside-ng that states 1.7): that component's file."""
        base = n.path.rsplit("/", 1)[-1]
        name = _SO_SUFFIX.sub("", base).lower()
        comps = [c for c in self.comps.values() if c.version and c.type != "cryptographic-asset"
                 and c.name.lower() == name]
        # (one release spelt twice before the merge, "1.7" and "1.7.0", is one component)
        if not comps or len({re.sub(r"(?:\.0)+$", "", c.version) for c in comps}) != 1:
            return False
        comp = max(comps, key=lambda c: (len(c.version), str(c.key)))
        comp.files.add(n.path)
        self.file_owner.setdefault(n.path, comp.key)
        comp.evidence.append(Evidence("filename", f"a file named {comp.name}, whose content could not be read",
                                      location=n.path, quote=base, confidence=0.4))
        comp.properties["firmbom:unreadable_files"] = str(int(comp.properties.get("firmbom:unreadable_files", "0")) + 1)
        return True


_BINDING_MODULE = re.compile(r"/auto/(?:\w+/)*(\w+)/\1\.so$|\.cpython-\d+[^/]*\.so$|\.abi3\.so$"
                             r"|/lib(?:64)?/php[\w.-]*/(?:modules/|extensions/(?:[\w-]+-\d{8}/)?|\d{8}/)[^/]+\.so$")
_SO_SERIES = re.compile(r"((?:lib|ld-)[\w+-]+)\.so\.(\d+)")
_DASH_RELEASE_SO = re.compile(r"-(\d+(?:\.\d+)+)\.so$")
# a release of three or more numbers in a library's file name (libm-0.9.33.2.so); "libfoo-2.0.so" is an API series
_MEMBER_RELEASE_SO = re.compile(r"-(\d+\.\d+\.\d+(?:\.\d+)?)\.so$")
_FILE_RELEASE = re.compile(r"/lib[\w+-]+(?:\.so\.|-)(\d+\.\d+\.\d+)(?:\.so)?$")


def _so_series(path: str) -> tuple[str, str] | None:
    """A shared library's name and ABI major from its file name: "libssl.so.1.1" -> ("libssl", "1")."""
    m = _SO_SERIES.match(path.rsplit("/", 1)[-1])
    return (m.group(1), m.group(2)) if m else None


def _other_series(files, versioned_files) -> bool:
    """A library among ``files`` of another ABI series than a library of the same name among
    ``versioned_files`` (libssl.so.3 against libssl.so.1.1): another release line of the project."""
    theirs = {s for f in versioned_files for s in [_so_series(f)] if s}
    return any(b == ob and v != ov for f in files for s in [_so_series(f)] if s for b, v in [s] for ob, ov in theirs)


_HOST_PLUGIN_DIR = re.compile(r"/(?:xfce4/panel/plugins|lib(?:64)?/(?:ladspa|dssi|libretro|frei0r-1|thunarx-\d))$")
_SYMBOL_NAME = re.compile(r"_Z\w+|[a-z_][A-Za-z0-9_]*(?:@@?[\w.]+)?")


# ------------------------------------------------------------------ public api


_DISTRO_PURLS = {"opkg", "deb", "rpm", "apk", "alpm", "ebuild"}
_DOC_COPYRIGHT = re.compile(r"/usr/share/doc/[^/]+/copyright$")
_DOC_CHANGELOG = re.compile(r"/usr/share/doc/[^/]+/(?P<log>changelog\.Debian(?:\.[a-z0-9-]+)?\.gz)(?:/[^/]+)?$")
# Debian policy 4.4: "package (version) distribution(s); urgency=urgency"
_CHANGELOG_HEAD = re.compile(r"^(?P<src>[a-z0-9][a-z0-9+.-]+) \((?P<ver>(?:\d+:)?\d[A-Za-z0-9.+~-]*)\) "
                             r"[A-Za-z0-9 .-]+;")
_DEBIAN_FAMILY = {"debian", "ubuntu", "raspbian", "devuan", "kali", "linuxmint", "pop", "pureos", "trisquel"}
# purl namespace of distribution packages -> the organisation that distributes them
DISTRIBUTORS = {"openwrt": "OpenWrt", "lede": "OpenWrt", "debian": "Debian", "ubuntu": "Canonical Ltd.",
                "raspbian": "Raspberry Pi Ltd", "alpine": "Alpine Linux", "fedora": "Fedora Project",
                "centos": "CentOS Project", "rhel": "Red Hat, Inc.", "redhat": "Red Hat, Inc.",
                "rocky": "Rocky Enterprise Software Foundation", "almalinux": "AlmaLinux OS Foundation",
                "opensuse": "openSUSE Project", "sles": "SUSE LLC", "suse": "SUSE LLC", "arch": "Arch Linux",
                "archlinux": "Arch Linux", "amzn": "Amazon Web Services", "gentoo": "Gentoo Foundation",
                "photon": "VMware (Photon OS)", "mariner": "Microsoft (CBL-Mariner)", "azurelinux": "Microsoft (Azure Linux)",
                "wolfi": "Chainguard (Wolfi)", "postmarketos": "postmarketOS"}


def _hardening_summary(comp: Composer, files: Iterable[str]) -> str | None:
    """checksec-style counts over the component's own ELF executables and shared libraries."""
    rows = []
    for f in sorted(files):
        n = comp.nodes_by_path.get(f)
        if n is None or n.fmt != "elf" or n.extracted:
            continue
        h = (comp.facts.elf(n) or {}).get("hardening")
        if h:
            rows.append(h)
    if not rows:
        return None
    total = len(rows)

    def count(pred) -> int:
        return sum(1 for r in rows if pred(r))
    def known(key: str, label: str) -> None:
        # binaries that cannot show the mitigation (None) are left out of the denominator, not counted as lacking it
        sel = [r for r in rows if r.get(key) is not None]
        if sel:
            parts.append(f"{label} {sum(1 for r in sel if r[key])}/{len(sel)}")
    parts: list[str] = []
    known("nx", "NX")
    known("pie", "PIE")
    parts.append(f"RELRO full {count(lambda r: r['relro'] == 'full')}/{total}, "
                 f"partial {count(lambda r: r['relro'] == 'partial')}/{total}")
    known("canary", "canary")
    known("fortify", "FORTIFY")
    for key, label in (("cet_ibt", "CET-IBT"), ("cet_shstk", "CET-SHSTK"), ("bti", "BTI"), ("pac", "PAC")):
        applicable = [r for r in rows if key in r]  # only binaries of the architecture that has the feature
        if applicable:
            parts.append(f"{label} {sum(1 for r in applicable if r[key])}/{len(applicable)}")
    tr = count(lambda r: r["textrel"])
    if tr:
        parts.append(f"TEXTREL {tr}/{total}")
    weak = count(lambda r: r.get("insecure_rpath"))
    if weak:
        parts.append(f"insecure RPATH {weak}/{total}")
    return ", ".join(parts)


def _fingerprint_versions(raw) -> None:
    """The lowest tier of version evidence, applied last: one release of upstream's full release list explains the
    binary's features (fingerprints.py). Only where nothing else gave the component a version, and only while the
    release is still among the candidates the remaining evidence allows."""
    for c in raw:
        fv = c.properties.get("firmbom:fingerprint_version")
        if fv and not c.version and fv in str(c.properties.get("firmbom:possible_versions", "")).split(","):
            c.version = fv
            c.properties["firmbom:version_basis"] = "fingerprint-single-release"


def build_components(view: ScanView, facts: FactCache, cands: list[Candidate],
                     options: dict[str, Any] | None = None, *, image: str = "") -> tuple[list[Component], dict[str, Any]]:
    comp = Composer(view, facts, options)
    raw = comp.run(cands)
    for c in raw:
        if c.type != "cryptographic-asset" and _not_a_release(c.version):
            c.properties["firmbom:stated_version"] = c.version
            c.version = None
    # versions without a package database: Debian doc-directory changelogs, RPM debug-link names
    from ..analyze.distro_versions import apply as _distro_versions
    _distro_versions(comp, raw)
    # the lowest tier: a fingerprint's single release, for components still without a version
    _fingerprint_versions(raw)
    _enrich_cpes(raw)
    _kernel_versions(raw)
    refs: dict[tuple[str, str], str] = {}
    out: list[Component] = []
    used: set[str] = set()
    os_ids = {c.properties["firmbom:os_id"].lower() for c in raw
              if c.type == "operating-system" and c.properties.get("firmbom:os_id")}
    for c in sorted(raw, key=lambda c: (c.name.lower(), c.version or "", c.key)):
        if c.type == "cryptographic-asset":  # certificates and keys: no package identity
            purl = None
            ref = f"crypto:{c.group_key}"
        else:
            purl = c.properties.pop("firmbom:purl", None) or make_purl(c)
            ref = purl or f"{c.name}@{c.version or 'unknown'}"
        if image:
            ref += "#image-" + hashlib.sha256(image.encode("utf-8", "surrogatepass")).hexdigest()[:16]
        base_ref, i = ref, 2
        while ref in used:
            ref = f"{base_ref}#{i}"
            i += 1
        used.add(ref)
        refs[c.key] = ref
        props = dict(c.properties)
        if image:
            props["firmbom:image"] = image
        props.pop("firmbom:file_hints", None)
        props.pop(YIELDS_TO_IDENTIFIED, None)
        dep5_doc = props.pop("firmbom:distro_copyright", None)
        for k in _DECLARED_PROPS:
            props.pop(k, None)
        hard = _hardening_summary(comp, c.files) if c.type != "cryptographic-asset" else None
        if hard:
            props["firmbom:binary_hardening"] = hard
        if c.other_names:
            props["firmbom:also_seen_as"] = ", ".join(sorted(c.other_names))
        supplier = c.supplier
        if not supplier and c.purl_type in _DISTRO_PURLS and (c.namespace or "").lower() in DISTRIBUTORS:
            # a distribution package whose metadata names no maintainer: the distribution supplies it
            supplier = DISTRIBUTORS[(c.namespace or "").lower()]
            props["firmbom:supplier_basis"] = "distribution"
        elif not supplier and len(os_ids) == 1 and next(iter(os_ids)) in DISTRIBUTORS and (
                props.get("firmbom:distro_package")
                or (dep5_doc and next(iter(os_ids)) in _DEBIAN_FAMILY)):
            # no package database, but the debug link names the distribution's binary package (coreutils.debug
            # in Debian's .dwz directory), or the package's doc directory holds Debian's machine-readable
            # copyright file: the image's one distribution built and supplies it
            supplier = DISTRIBUTORS[next(iter(os_ids))]
            props["firmbom:supplier_basis"] = "distribution package (" + (
                "debug link)" if props.get("firmbom:distro_package") else "packaging copyright file)")
        if supplier:
            supplier, email, url = split_contact(supplier)
            if email:
                props["firmbom:supplier_email"] = email
            if url:
                props["firmbom:supplier_url"] = url
        hashes = {}
        if len(c.files) == 1 and not c.embedded_in:  # an embedded copy is part of its host file, not that file
            n = comp.nodes_by_path.get(next(iter(c.files)))
            if n is not None and n.sha256:
                hashes["SHA-256"] = n.sha256
        combined = _combine_conf(c.evidence)
        # firmbom:tier (tiers.py): a lead names a file or a grouping, not an identity; it gets no findings
        props["firmbom:tier"] = tier_of([e.method for e in c.evidence], combined,
                                        shared_fingerprint=props.get("firmbom:fingerprint_shared") == "true")
        release = _snapshot_release(c) if c.cpe else None
        if release:
            props["firmbom:upstream_version"] = release
            props["firmbom:cpe_version_basis"] = "release stated by the files; the package version is a git snapshot"
        out.append(Component(bom_ref=ref, name=c.name, version=c.version or None, type=c.type, origin=c.origin,
                             supplier=supplier, licenses=c.licenses, purl=purl, cpe=make_cpe(c), files=sorted(c.files),
                             hashes=hashes, evidence=_dedupe_evidence(c.evidence), confidence=combined,
                             properties=props, description=c.description, version_conflicts=sorted(c.conflicts),
                             copyright=list(c.copyright)))
    by_ref = {o.bom_ref: o for o in out}
    # embedded-in relationships
    contains: dict[str, set[str]] = {}
    for c in raw:
        for k in c.embedded_in:
            if k[0] == "file":
                continue
            parent = refs.get(k)
            if parent and parent != refs[c.key]:
                contains.setdefault(parent, set()).add(refs[c.key])
    for parent, kids in contains.items():
        by_ref[parent].contains = sorted(kids)
    for c in raw:
        if c.embedded_in:
            names = sorted({by_ref[refs[k]].name for k in c.embedded_in if k in refs and k[0] != "file"} |
                           {k[1] for k in c.embedded_in if k[0] == "file"})
            if names:
                by_ref[refs[c.key]].properties["firmbom:embedded_in"] = ", ".join(names[:20])
    # A native library an Android app ships once per ABI (lib/arm64-v8a/libx.so, lib/x86/libx.so) is one
    # component with all its files; the ABIs it is present for are said once
    for placed in by_ref.values():
        abis = sorted({m.group(1) for f in placed.files if (m := _ANDROID_ABI.search(f))})
        if abis:
            placed.properties["firmbom:android_abis"] = ",".join(abis)
    # W3 (tiers.py): a library claimed inside a file an exact identity names (a package database entry, a recorded
    # file hash) is a lead unless it is strong, its combined confidence at tiers.CONFIRMED_MIN (94% right on tuning).
    # The host's package does not state what it bundles here: no Built-Using or Static-Built-Using field is read
    # from the package databases or the known-file index, so the strength bar is the only way above lead.
    for c in raw:
        if not c.embedded_in or c.type == "cryptographic-asset" or c.key not in refs:
            continue
        if not any(k[0] != "file" and k in comp.comps and _is_exact(comp.comps[k]) for k in c.embedded_in):
            continue
        out_c = by_ref[refs[c.key]]
        if out_c.confidence < CONFIRMED_MIN and out_c.properties.get("firmbom:tier") != LEAD:
            out_c.properties["firmbom:tier"] = LEAD
            out_c.properties["firmbom:tier_basis"] = "embedded in an exactly identified file, below the strong bar"
    deps, unresolved, ambiguous = _dependencies(view, facts, comp, refs)
    for ref, libs in ambiguous.items():
        # libraries of one name that several components ship, none on the binary's loader search path: no edge
        # is guessed (a wrong edge invents a licence conflict); the alternatives are listed
        by_ref[ref].properties["firmbom:ambiguous_needed"] = "; ".join(
            f"{lib}: {' | '.join(sorted(alts))}" for lib, alts in sorted(libs.items())[:30])
    for ref, libs in unresolved.items():
        # shared libraries this component's binaries load that the image does not ship (another partition
        # or the platform provides them): the scan covers only part of the system
        by_ref[ref].properties["firmbom:unresolved_needed"] = ", ".join(sorted(libs)[:30]) + (
            f" (+{len(libs) - 30} more)" if len(libs) > 30 else "")
    for src, dsts in _declared_dependencies(raw, refs).items():
        deps[src] = sorted(set(deps.get(src, [])) | dsts)
    file_owner = {f: refs[k] for f, k in comp.file_owner.items() if k in refs}
    # a file a reported component lists is owned by it when no claim survived (the claimant was merged away or
    # the file was added to the component's list without a claim): component files and ownership agree. A
    # cryptographic asset (an algorithm's constant tables, a certificate) is content of the file, never its owner
    # while a software component lists the file: it comes last
    for c in sorted(raw, key=lambda c: (c.type == "cryptographic-asset", bool(c.embedded_in), refs.get(c.key, ""))):
        if c.key in refs:
            for f in sorted(c.files):
                file_owner.setdefault(f, refs[c.key])
    return out, {"dependencies": deps, "file_owner": file_owner}


def _dedupe_evidence(evs: list[Evidence]) -> list[Evidence]:
    seen = set()
    out = []
    for e in sorted(evs, key=lambda e: -e.confidence):
        k = (e.method, e.location, e.quote)
        if k in seen:
            continue
        seen.add(k)
        out.append(e)
        if len(out) >= 50:
            break
    return out


def _dependencies(view: ScanView, facts: FactCache, comp: Composer, refs: dict[tuple[str, str], str]
                  ) -> tuple[dict[str, list[str]], dict[str, set[str]], dict[str, dict[str, set[str]]]]:
    """(component edges from DT_NEEDED / PE imports, ELF libraries each component needs that no file provides,
    ELF libraries several components ship that the loader search path does not decide between).

    An ELF import resolves as the dynamic loader would: libraries of the binary's class and machine only, first
    in the directories of its RUNPATH (else RPATH, with $ORIGIN), then the default and multiarch library
    directories. Off that path, one owning component decides; several are reported, not guessed."""
    deps: dict[str, set[str]] = {}
    unresolved: dict[str, set[str]] = {}
    ambiguous: dict[str, dict[str, set[str]]] = {}
    # a library another partition of the same image ships (vendor -> system) is not missing
    anywhere = {posixpath.basename(n.path) for n in view.nodes if n.kind in ("file", "symlink")}
    # ELF libraries of every filesystem: a vendor partition links system libraries, /system links the bionic
    # libraries inside the runtime APEX. Used when the library is not in the binary's own filesystem, and
    # only a library of the same ELF class and machine counts.
    elf_libs: dict[str, list[Node]] = {}
    for root in view.fs_roots:
        for p, n in root.files():
            if n.fmt == "elf":
                elf_libs.setdefault(posixpath.basename(p), []).append(n)
    for lst in elf_libs.values():
        lst.sort(key=lambda x: x.path)

    def elsewhere(src: Node, lib: str) -> list[str]:
        se = facts.elf(src) or {}
        out = []
        for t in elf_libs.get(lib, ()):
            te = facts.elf(t) or {}
            if te.get("class") == se.get("class") and te.get("machine") == se.get("machine"):
                out.append(t.path)
        return out

    def compatible(src: Node, t: Node) -> bool:
        se, te = facts.elf(src) or {}, facts.elf(t) or {}
        if not se.get("class") or not te.get("class"):
            return True  # an unparsed header decides nothing
        return te.get("class") == se.get("class") and te.get("machine") == se.get("machine")

    for root in view.fs_roots:
        by_base: dict[str, list[str]] = {}
        # basename -> (directory it is found in, the file it is): the loader looks a name up per directory
        located: dict[str, list[tuple[str, Node]]] = {}
        for p, n in root.files():
            by_base.setdefault(posixpath.basename(p), []).append(n.path)
            located.setdefault(posixpath.basename(p), []).append((posixpath.dirname(p), n))
        for p, n in root.nodes():
            if n.kind == "symlink":
                tgt = root.get(p)
                if tgt is not None and tgt.kind == "file":
                    by_base.setdefault(posixpath.basename(p), []).append(tgt.path)
                    located.setdefault(posixpath.basename(p), []).append((posixpath.dirname(p), tgt))

        def resolve_elf(src_rel: str, src: Node, lib: str) -> tuple[str | None, set[str] | None]:
            """(the owning component ref the loader's choice gives, or None; the alternatives when ambiguous)."""
            found = [(d, t) for d, t in located.get(lib, ()) if t.fmt == "elf" and compatible(src, t)]
            if not found:
                return None, None  # none of this class and machine here: another filesystem may ship it
            order = _loader_dirs(src_rel, facts.elf(src) or {})
            rank = {d: i for i, d in enumerate(order)}
            # multiarch directories (/usr/lib/x86_64-linux-gnu) are searched after the default ones
            on_path = sorted((rank.get(d, len(order)), t.path) for d, t in found if d in rank or _multiarch_dir(d))
            if on_path:
                k = comp.file_owner.get(on_path[0][1])  # the loader takes the first; an unowned first is no edge
                return (refs[k] if k and k in refs else None), set()
            owners = {refs[k] for _, t in found for k in [comp.file_owner.get(t.path)] if k and k in refs}
            if len(owners) == 1:
                return next(iter(owners)), set()
            return None, owners
        by_lower: dict[str, list[str]] | None = None
        for p, n in root.files():
            if n.fmt not in ("elf", "pe", "mz"):
                continue
            src_k = comp.file_owner.get(n.path)
            if src_k is None or src_k not in refs:
                continue
            if n.fmt == "elf":
                index, libs = by_base, list((facts.elf(n) or {}).get("needed") or [])
            else:
                # PE imports and .NET assembly references resolve case-insensitively by file name
                if by_lower is None:
                    by_lower = {}
                    for base, paths in by_base.items():
                        by_lower.setdefault(base.lower(), []).extend(paths)
                pf = facts.pe(n) or {}
                index = by_lower
                libs = [d.lower() for d in pf.get("imports") or []]
                for r in (pf.get("dotnet") or {}).get("refs") or ():
                    libs += [f"{r['name'].lower()}.dll", f"{r['name'].lower()}.exe"]
            for lib in libs:
                if n.fmt == "elf" and lib not in index and lib not in anywhere:
                    unresolved.setdefault(refs[src_k], set()).add(lib)
                if n.fmt == "elf" and any(t.fmt == "elf" for _, t in located.get(lib, ())):
                    dst, alts = resolve_elf(p, n, lib)
                    if alts is not None:
                        alts.discard(refs[src_k])
                        if dst and dst != refs[src_k]:
                            deps.setdefault(refs[src_k], set()).add(dst)
                        elif len(alts) > 1:
                            ambiguous.setdefault(refs[src_k], {})[lib] = alts
                        continue
                targets = (index.get(lib) if n.fmt != "elf" else None) or \
                    (elsewhere(n, lib) if n.fmt == "elf" and lib in elf_libs else [])
                for target in targets[:3]:
                    dst_k = comp.file_owner.get(target)
                    if dst_k and dst_k in refs and dst_k != src_k:
                        deps.setdefault(refs[src_k], set()).add(refs[dst_k])
                        break
    return {k: sorted(v) for k, v in deps.items()}, unresolved, ambiguous


_DEFAULT_LIB_DIRS = ("/lib", "/usr/lib", "/lib64", "/usr/lib64", "/lib32", "/usr/lib32", "/usr/local/lib",
                     "/system/lib64", "/system/lib", "/vendor/lib64", "/vendor/lib", "/apex/com.android.runtime/lib64",
                     "/apex/com.android.runtime/lib")
_MULTIARCH = re.compile(r"/(?:usr/)?lib/[a-z0-9_]+-linux-[a-z0-9_]+")


def _multiarch_dir(d: str) -> bool:
    return bool(_MULTIARCH.fullmatch(d))


def _loader_dirs(src_rel: str, ef: dict) -> list[str]:
    """The directories the dynamic loader searches for a binary's DT_NEEDED names, in order: RUNPATH (or, without
    one, RPATH) with $ORIGIN expanded, then the default directories (multiarch ones are matched apart)."""
    origin = posixpath.dirname(src_rel) or "/"
    raw = ef.get("runpath") or ef.get("rpath") or ""
    out: list[str] = []
    for d in raw.split(":"):
        d = d.replace("${ORIGIN}", origin).replace("$ORIGIN", origin).strip()
        if d.startswith("/"):
            out.append(posixpath.normpath(d))
    return out + [d for d in _DEFAULT_LIB_DIRS if d not in out]


_DECLARED_PROPS = ("firmbom:pkg_depends", "firmbom:pkg_provides", "firmbom:pkg_scope")


def _declared_dependencies(raw: list, refs: dict[tuple[str, str], str]) -> dict[str, set[str]]:
    """Edges from what package databases declare (Depends, D:, %DEPENDS%, requires). Names resolve against
    the packages and virtual provides of the same database; for alternatives (``a | b``) the first one
    installed wins, as the package manager would have chosen it. Unresolved names add nothing."""
    scopes: dict[str, dict[str, str]] = {}
    for c in raw:
        scope = c.properties.get("firmbom:pkg_scope")
        if not scope or c.key not in refs:
            continue
        idx = scopes.setdefault(scope, {})
        idx.setdefault(c.name, refs[c.key])
        for p in (c.properties.get("firmbom:pkg_provides") or "").split(","):
            if p:
                idx.setdefault(p, refs[c.key])
    out: dict[str, set[str]] = {}
    for c in raw:
        scope, depends = c.properties.get("firmbom:pkg_scope"), c.properties.get("firmbom:pkg_depends")
        if not scope or not depends or c.key not in refs:
            continue
        idx = scopes.get(scope, {})
        src = refs[c.key]
        for group in depends.split(","):
            for alt in group.split("|"):
                dst = idx.get(alt)
                if dst:
                    if dst != src:
                        out.setdefault(src, set()).add(dst)
                    break
    return out


_LINE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?(?![\d.])")


def _same_line_not_newer(rel: str, version: str | None) -> bool:
    """``rel`` (a library real name's release) is on ``version``'s major.minor line and not past it: 2.14.0 for
    2.14.4, not 2.14.5 or 2.15.0."""
    a, b = _LINE.match(rel or ""), _LINE.match(version or "")
    if not a or not b or a.group(1, 2) != b.group(1, 2):
        return False
    return int(a.group(3) or 0) <= int(b.group(3) or 0)


_CONTACT_EMAIL = re.compile(r"\s*<\s*([^<>\s]+@[^<>\s]+)\s*>")
_CONTACT_URL = re.compile(r"\s*\(\s*(https?://[^()\s]+)\s*\)|\s*<\s*(https?://[^<>\s]+)\s*>")
_BARE_EMAIL = re.compile(r"^\s*([\w.+-]+@[\w-]+(?:\.[\w-]+)+)\s*$")


def split_contact(person: str) -> tuple[str, str | None, str | None]:
    """npm/PyPI/gem author strings "Name <email> (url)" -> (name, email, url). A bare email is kept as
    the name when nothing else names the supplier."""
    s = " ".join(person.split())
    email = url = None
    m = _CONTACT_URL.search(s)
    if m:
        url = m.group(1) or m.group(2)
        s = (s[:m.start()] + s[m.end():]).strip()
    m = _CONTACT_EMAIL.search(s)
    if m:
        email = m.group(1)
        s = (s[:m.start()] + s[m.end():]).strip()
    s = s.strip(" ,;")
    if email is None and _BARE_EMAIL.match(s):
        email = s.strip()
    if not s:
        s = email or url or person.strip()
    return s, email, url


MAX_CHANGELOG = 4 << 20


