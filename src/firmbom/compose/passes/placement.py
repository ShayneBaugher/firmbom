"""Placement: which component each file belongs to, by package recipe, member lists, shared archives, identified copies and the projects a binary's sightings name."""

from __future__ import annotations
import posixpath
import re
from typing import Any, Iterable
from ..inputs import YARA_DETAIL
from ...model import (YIELDS_NAME_ONLY, YIELDS_TO_IDENTIFIED,
                     Candidate, Evidence, Node)
from ...core.names import (ALIASES, base_name as _base, norm as _norm, hint_in_name,
                          meaningful_name)
from ...core.versions import (SO_RELEASE as _SO_RELEASE, release_named as _release_named, release_off_series as _release_off_series,
                             upstream_version, versions_agree)
from ..comp import _Comp, _recipe_of
from ..passes.unowned import (LIB_EXT, _DWZ_PACKAGE, _SO_SUFFIX)
from ..passes.notices import (_RECIPE_PREFIX, _add_prop, _two_projects, names_match)

_SLASHES: dict[Any, int] = {}


def _member_hits(index, parts: list[str], plugin_dir: bool) -> list:
    """Each project signature whose member list names the file: ``(signature, its components, its most specific
    matching pattern)`` ("security/pam_oath.so" over "pam_oath.so"). In a plugin directory only the patterns that name
    a directory count. The file's last ``k + 1`` path parts are joined once per ``k``, not per pattern."""
    hits = []
    tails: dict[int, str] = {}
    slashes = _slash_counts
    for sig, comps in index:
        own = []
        for rx in sig.members:
            k = slashes(rx)
            if plugin_dir and not k:
                continue
            tail = tails.get(k)
            if tail is None:
                tail = tails[k] = "/".join(parts[-(k + 1):])
            if rx.fullmatch(tail):
                own.append(rx)
        if own:
            hits.append((sig, comps, max(own, key=slashes)))
    return hits


def _slash_counts(rx) -> int:
    """The number of ``/`` in a member pattern, counted once per pattern (it is read for every unowned file)."""
    try:
        return _SLASHES[rx]
    except KeyError:
        count = _SLASHES[rx] = rx.pattern.count("/")
        return count


_ART_OUT = re.compile(r"\.(?:odex|vdex|oat|art)$")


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
    from ..inputs import vkey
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
    from ..inputs import get_database
    db = get_database()
    out: set[str] = set()
    for v in db.variants.get(sid, ()):
        out.update((v, db.signatures[v].name))
    return tuple(sorted(out))


_PLAIN_EXT = re.compile(r"\.(img|bin|elf|gz|xz|lzma|bz2|zst|lz4|lzo|ub|uimage|raw|fw|hex|srec|s19|axf|out)$", re.I)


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
    from ..inputs import get_database
    sig = get_database().signatures.get(sid)
    if sig is None:
        return False
    base = path.rsplit("/", 1)[-1]
    return PlacementPasses._is_member_file(sig, path) or any(rx.fullmatch(base.lower()) for rx in sig.hint_files)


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


def _yara_marker_only(x: "_Comp") -> bool:
    """A sighting only YARA rules made, none of whose hits states a release (analyze.rules.index.YARA_DETAIL): like a
    fingerprint sighting it names a project, and the release its file states next to the name is still to be read."""
    return bool(x.evidence) and all(_yara_marker(e) for e in x.evidence)


def _yara_marker(e: "Evidence") -> bool:
    """Evidence of a YARA rule's match that states no release."""
    return e.method.startswith("signature:") and e.detail.startswith(YARA_DETAIL)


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


_LINE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?(?![\d.])")


def _same_line_not_newer(rel: str, version: str | None) -> bool:
    """``rel`` (a library real name's release) is on ``version``'s major.minor line and not past it: 2.14.0 for
    2.14.4, not 2.14.5 or 2.15.0."""
    a, b = _LINE.match(rel or ""), _LINE.match(version or "")
    if not a or not b or a.group(1, 2) != b.group(1, 2):
        return False
    return int(a.group(3) or 0) <= int(b.group(3) or 0)


class PlacementPasses:
    """`Composer` methods that place files and sightings into components (moved unchanged)."""

    def _split_by_owner(
            self,
            built_by,
            c,
            embedded_in,
            merged_somewhere,
            owned,
            separate_files,
            unowned,
            variants,
            yielded,
            yielded_by,
    ):
        """Which of the sighting's files go to an owning component (merged, embedded, yielded) and which it owns now."""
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
        return merged_somewhere, own_now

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
        merged_somewhere, own_now = self._split_by_owner(
            built_by,
            c,
            embedded_in,
            merged_somewhere,
            owned,
            separate_files,
            unowned,
            variants,
            yielded,
            yielded_by,
        )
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
            if comp.stated_apart_from(c.version, [e.method for e in c.evidence]):
                continue  # a pre-release and its final release, each stated by its own file's banner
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
            from ..inputs import get_database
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
        from ..inputs import get_database
        sig = get_database().signatures.get(sid)
        if sig is None or not sig.members or not all(PlacementPasses._is_member_file(sig, f) for f in files):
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
        from ..inputs import get_database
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
            from ..inputs import get_database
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
        from ..inputs import get_database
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
        from ..inputs import get_database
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
        from ..inputs import get_database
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

    def _join_unlisted_build(self, n: Node, sig, rx, parts: list[str]) -> "bool | tuple[str, str] | None":
        """A member of a project that is here under no component of its own (no build of it is listed):
        joins a sibling package's release, or names the project when the file is distinctive."""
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
        hits = _member_hits(self._member_index(), parts, plugin_dir)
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
            return self._join_unlisted_build(n, sig, rx, parts)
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
        from ..inputs import get_database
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
