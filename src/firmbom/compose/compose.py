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

from .inputs import YARA_DETAIL
from ..core.view import FileFacts, TreeView
from ..extract.identify import EXECUTABLE_FORMATS
from .inputs import CHANGELOG_PROPERTY as CHANGELOG_CVES, debian_fixed_cves, is_debian_changelog
from .inputs import oss_signature_names as _oss_signature_names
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


from .passes.groups import GroupProposals
from .passes.unowned import UnownedCode
from .passes.notices import (KNOWLEDGE_BASIS, MAX_BINARY_COPYRIGHT_FILES, MAX_BINARY_SCAN, MAX_BINARY_STRINGS,
                             MAX_CHANGELOG, MAX_CHANGELOG_HEAD, MAX_CHANGELOG_SIZE, MAX_LICENSE_TEXT,
                             _CHANGELOG_HEAD, _DEBIAN_FAMILY, _DOC_CHANGELOG, _DOC_COPYRIGHT, _DOC_DEBIAN_CHANGELOG,
                             _LICENSE_FILE, _RECIPE_PREFIX, _add_basis, _add_prop, _changelog_entry,
                             _knowledge_licences, _soname_agrees, _two_projects, names_match)
from .passes.notices import NoticePasses
from .passes.placement import (EXACT_BASES, FACT_PROPS, FINGERPRINT_PROPS, LANG_PURLS, PARTIAL_FINGERPRINT,
                               WEAK_FINGERPRINT, _APEX_JAVALIB, _ART_APEX, _ART_APEX_JAR, _ART_BOOT, _ART_DEX,
                               _ART_OUT, _BINDING_MODULE, _DASH_RELEASE_SO, _FILE_RELEASE, _HEADER_BYTES,
                               _HOST_PLUGIN_DIR, _LINE, _LITERAL_BASES, _MAJOR_ONLY, _MEMBER_RELEASE_SO, _PLAIN_EXT,
                               _SHARED_LIB_NAME, _SO_FULL_RELEASE, _SO_NUMBER, _SO_SERIES, _SYMBOL_NAME,
                               _art_apex_jars, _art_sources, _below_floor, _evidence_file, _facts, _fingerprint_only,
                               _identified_by_more, _is_exact, _kernel_part, _note_series, _note_upstream, _older,
                               _other_series, _other_soname, _own_banner, _same_line_not_newer, _same_upstream,
                               _series_only, _signature_lists, _so_series, _soname_release_line, _static_copy,
                               _variant_names, _yara_marker, _yara_marker_only, file_relates)
from .passes.placement import PlacementPasses
from .passes.merges import MergePasses
from .passes.stated import StatedReleases
from .passes.twins import TwinPasses
_ANDROID_ABI = re.compile(r"\.(?:apk|aab|xapk|apks|apex)/(?:[^/]+/)*?lib/(arm64-v8a|armeabi-v7a|armeabi|x86_64|x86|"
                          r"mips64|mips|riscv64)/[^/]+\.so$")


def _combine_conf(evs: Iterable[Evidence]) -> float:
    p = 1.0
    for e in evs:
        p *= 1.0 - max(0.0, min(0.99, e.confidence))
    return round(1.0 - p, 3)



# The labeler's passes after placement (Composer.run step 3), in the order they run. A name listed twice runs
# twice, for the reason its comment gives. Each entry: (method name, keyword arguments).
PASSES: tuple[tuple[str, dict[str, Any]], ...] = (
    ("_merge_module_twins", {}),
    ("_merge_kernel_module_signatures", {}),
    ("_releases_in_member_names", {}),
    ("_merge_same_package", {}),
    ("_merge_signature_into_maven", {}),
    ("_fork_over_parent", {}),
    ("_merge_renamed_packages", {}),
    ("_merge_distro_language_twins", {}),
    ("_merge_archive_members", {}),
    ("_derived_ownership", {"listed": True}),  # again: sources placed in step 3 (a jar named by its own manifest)
    ("_members_leave_build_groups", {}),
    ("_yield_to_exact", {}),  # W4: a generic sighting never keeps a file an exact identity names
    ("_yield_fingerprints", {}),
    ("_yield_instantiations", {}),
    ("_yield_code_matches", {}),
    # a versionless sighting in the project's own library joins the project's one other component before
    # sightings read releases of their own
    ("_fold_fingerprint_members", {}),
    ("_read_fingerprint_releases", {}),
    ("_realname_release_versions", {}),
    # again: a fingerprint sighting that held a file outside the archive (libcurl.a's url.o beside ookla) is
    # left with archive members only once the fingerprints yielded
    ("_merge_archive_members", {}),
    # (one component per identified project before unattributed files look for their project's component)
    ("_merge_split_projects", {}),
    # 4. unattributed executables
    ("_proprietary", {}),
    ("_merge_split_projects", {}),  # W4: one project's files sighted apart in one place are one component
    # one real thing once, under its project's name (passes/twins.py)
    ("_map_vendor_feed_packages", {}),
    ("_fold_module_files", {}),
    ("_fold_statements", {}),
    ("_fold_unversioned_twins", {}),
    ("_nest_source_packages", {}),
    ("_nest_c_library_parts", {}),
    ("_nest_compiler_runtime", {}),
    ("_nest_bundled_parts", {}),
    ("_record_compilers", {}),
    # 5. finalize
    ("_finalize_owners", {}),
    # 6. licence texts shipped in the image (/usr/share/licenses/<pkg>/COPYING ...)
    ("_license_files", {}),
    ("_debian_changelog_versions", {}),
    ("_binary_copyright", {}),
    ("_knowledge_declared", {}),
    ("_doc_changelogs", {}),
    ("_changelog_fixes", {}),
    # 7. SBOMs shipped in the image: corroborate what was detected, report what was not
    ("_reconcile_declared", {}),
    # (releases stated beside a component: its vendor's package, a source directory, a licence file's name)
    ("_stated_releases", {}),
    # 8. a version below the release its own symbol versions require cannot be right
    ("_check_version_floors", {}),
    # 9. a package's library whose file name states another release of the same series
    ("_file_name_releases", {}),
    # 10. a framework's own component directories are parts of the framework
    ("_nest_framework_parts", {}),
)


class Composer(ReleaseReaders, UnownedCode, GroupProposals, NoticePasses, PlacementPasses, MergePasses,
               StatedReleases, TwinPasses):
    def __init__(self, view: TreeView, facts: FileFacts, options: dict[str, Any] | None = None):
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
        self._own_files(owners, others)
        # 1b. files unpacked from an owned file (members of libfoo.a, entries of an .apk/.jar, a kernel
        #     image's decompressed payload) belong to the same component
        self._inherit_ownership()
        self._derived_ownership()
        self._regroup_member_libraries(others)
        gone = {id(c) for c in self._drop_other_projects_literals(others)}
        others = [c for c in others if id(c) not in gone]
        # 2. versionless sightings merge into a single versioned sibling (an owner's version counts too)
        self._share_sibling_releases(owners, others)
        # 3. non-owning sightings; those that state a release first, so that an unversioned sighting of the
        #    same file folds into it instead of the release spreading to every unversioned file of the group
        #    (among those, the better-evidenced first: a tie used to fall to detector module order, so a soname
        #    guess could win over a build path; the sort is stable, so equal evidence keeps its order)
        for c in sorted(others, key=lambda c: (not c.version, -max((e.confidence for e in c.evidence), default=0.0))):
            self._place(c)
        for name, kw in PASSES:
            getattr(self, name)(**kw)
        return list(self.comps.values())

    def _record_compilers(self) -> None:
        """Each component's compilers, from the files it owns."""
        for f, labels in self.file_compilers.items():
            k = self.file_owner.get(f)
            if k in self.comps:
                for label in sorted(labels):
                    _add_prop(self.comps[k], "firmbom:compiler", label)

    def _finalize_owners(self) -> None:
        """An owning component's files are its own (they may have been placed elsewhere meanwhile)."""
        for comp in self.comps.values():
            if comp.owner:
                for f in comp.files:
                    self.file_owner.setdefault(f, comp.key)

    def _own_files(self, owners: list[Candidate], others: list[Candidate]) -> None:
        """Step 1 of `run`: owners take their files, the most confident first (a fallback identity takes
        only the files left; one nested in an owned package joins `others`)."""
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

    def _share_sibling_releases(self, owners: list[Candidate], others: list[Candidate]) -> None:
        """Step 2 of `run`: within each group of sightings of one project, versionless ones take the one
        release their siblings (and owners) state, where that release can be theirs."""
        by_group: dict[str, list[Candidate]] = {}
        for c in others:
            by_group.setdefault(c.group_key or f"name:{_norm(c.name)}", []).append(c)
        owner_versions: dict[str, set[str]] = {}
        for c in owners:
            if c.version:
                owner_versions.setdefault(c.group_key or f"name:{_norm(c.name)}", set()).add(c.version)
        for g, lst in by_group.items():
            self._share_group_release(g, lst, owner_versions.get(g, set()))

    def _share_group_release(self, g: str, lst: list[Candidate], owner_releases: set[str]) -> None:
        full = {c.version for c in lst if c.version and not _series_only(c)} | owner_releases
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
        versions = {c.version for c in lst if c.version} | owner_releases
        # a program identified by its own version format takes a sibling's release only from the same
        # kind of evidence: "GCC: (...) 12.4.0" in some file says what compiled that file, not which
        # gcc an unversioned gcc driver elsewhere in the image is
        own_versions = {c.version for c in lst if c.version and _own_banner(c) and id(c) not in same_file} | \
            owner_releases
        if len(versions) != 1:
            return  # several releases of it in the image (gcc 12 and 13): which one is unknown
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


# ------------------------------------------------------------------ public api


_DISTRO_PURLS = {"opkg", "deb", "rpm", "apk", "alpm", "ebuild"}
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


def build_components(view: TreeView, facts: FileFacts, cands: list[Candidate],
                     options: dict[str, Any] | None = None, *, image: str = "") -> tuple[list[Component], dict[str, Any]]:
    comp = Composer(view, facts, options)
    raw = comp.run(cands)
    for c in raw:
        if c.type != "cryptographic-asset" and _not_a_release(c.version):
            c.properties["firmbom:stated_version"] = c.version
            c.version = None
    # versions without a package database: Debian doc-directory changelogs, RPM debug-link names
    from .inputs import apply_distro_versions as _distro_versions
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


def _dependencies(view: TreeView, facts: FileFacts, comp: Composer, refs: dict[tuple[str, str], str]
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


# (the look-behinds: a long run of blanks is tried once, not from each of its characters)
_CONTACT_EMAIL = re.compile(r"(?<!\s)\s*<\s*([^<>\s]+@[^<>\s]+)\s*>")
_CONTACT_URL = re.compile(r"(?<!\s)\s*(?:\(\s*(https?://[^()\s]+)\s*\)|<\s*(https?://[^<>\s]+)\s*>)")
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


