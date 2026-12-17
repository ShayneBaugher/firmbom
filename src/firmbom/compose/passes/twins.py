"""One real component once, under its project's name: the merges that need the whole placed image.

- a vendor feed's renamed build of a project ("cameo-proftpd", "mtk-wireless-tools") is that project; the package
  names and version stay as properties
- a kernel module file that a package lists is that package's; a module of another release, and a bus-glue module
  ("lrdmwl_sdio" beside "lrdmwl"), is a part of it
- an unversioned sighting of a project joins the project's versioned component where the files say both are the
  same build
- the packages built from one project's source are parts of the project identified in them, and the C library's
  split packages are parts of the C library
- a library that another library's release files carry (Sizzle in jQuery) is a part of it

Nothing is dropped: a listing is folded (files, evidence and facts) or nested (``firmbom:part_of``), and two
releases are never merged."""

from __future__ import annotations

import json
import posixpath
import re
from typing import Any, Iterable

from ...core.data import DATA
from ...core.names import ALIASES, base_name as _base, norm as _norm
from ...core.versions import upstream_version, versions_agree
from ..comp import _Comp
from ..inputs import get_database
from .placement import LANG_PURLS, _is_exact, _other_series
from .unowned import _SO_SUFFIX

_RULES: dict[str, Any] = json.loads((DATA / "package_grouping.json").read_text(encoding="utf-8"))

# a package version that states a release ("29", "20080615", "1.3.4b"), not a packaging placeholder ("1")
_RELEASE = re.compile(r"\d+(?:\.\d+)+[a-z]?\d*|\d{8}|\d{2,4}")
_NOT_A_TWIN_TYPE = ("cryptographic-asset", "firmware", "operating-system")


def _keys(c: _Comp) -> set[str]:
    """The names a component's project goes by (its own, its other sightings' and their aliases)."""
    names = [c.name, *c.other_names]
    out = {_norm(n) for n in names}
    bases = {_base(n) for n in names}
    for key, aliases in ALIASES.items():
        if key != "linux_kernel" and (_norm(key) in out or bases & aliases):
            out.add(_norm(key))
    return out


def _is_package(c: _Comp) -> bool:
    return any(e.method.startswith("package-db") for e in c.evidence)


def _is_group(c: _Comp) -> bool:
    """A group formed from unattributed files: it names files, not a project."""
    return bool(c.properties.get("firmbom:origin_basis"))


def _same_kind(twin: _Comp, comp: _Comp) -> bool:
    """``twin`` can be another listing of ``comp``: not across the application/library split (an ESP-IDF
    descriptor's application and an IDF component of its name are two things), and never a statement the firmware
    makes about its own application (``firmware:`` evidence). A package record may list either kind."""
    if any(e.method.startswith("firmware:") for e in (*comp.evidence, *twin.evidence)):
        return False
    return twin.type == comp.type or _is_package(comp)


def _source(c: _Comp) -> str:
    return c.properties.get("firmbom:source_path") or c.properties.get("firmbom:source_package") or ""


def _named_for(path: str, project: str) -> bool:
    """A file named for the project ("pam_google_authenticator.so" for google-authenticator-libpam)."""
    stem = _SO_SUFFIX.sub("", path.rsplit("/", 1)[-1].lower())
    a, b = _norm(stem), _norm(project)
    if len(a) >= 4 and len(b) >= 4 and (a in b or b in a):
        return True
    words = [{t for t in re.split(r"[^a-z0-9]+", s.lower()) if len(t) >= 3} for s in (stem, project)]
    return len(words[0] & words[1]) >= 2


def _same_release_file(path: str, versioned: Iterable[str], version: str) -> bool:
    """``path`` states the release the way the versioned component's own files do: the same "-2.19.so" ending, or
    a place in the same release directory (".../pppd/2.4.8/")."""
    if "." not in version:
        return False
    ending = re.compile(rf"-{re.escape(version)}\.so(?:\.\d+)*$")
    if ending.search(path) and any(ending.search(t) for t in versioned):
        return True
    at = path.rfind(f"/{version}/")
    return at >= 0 and any(t.startswith(path[:at + len(version) + 2]) for t in versioned)


def _source_builds(source: str, project: str) -> bool:
    """The source package is the project's ("gst1-plugins-base-rtk" builds gst-plugins-base): the project's words,
    then at most one more (a vendor's suffix). A release number in a word is no part of the name."""
    def words(s: str) -> list[str]:
        return [re.sub(r"(?<=[a-z])\d+$", "", w) for w in re.split(r"[-_]", s.lower()) if w]
    have, want = words(source.rstrip("/").rsplit("/", 1)[-1]), words(project)
    return bool(want) and have[:len(want)] == want and len(have) - len(want) <= 1


def _feed_project(source_path: str) -> str | None:
    """"wireless-tools" for "mtk/feeds/user/mtk-wireless-tools": what a vendor's feed package is named after its
    vendor's prefix. None for another layout and for a vendor's own programs (an "own" feed)."""
    parts = source_path.lower().split("/")
    if len(parts) < 3 or parts[1] != "feeds" or "own" in parts or not parts[-1].startswith(parts[0] + "-"):
        return None
    return parts[-1][len(parts[0]) + 1:]


def _join_prop(comp: _Comp, key: str, values: Iterable[str | None], sep: str) -> None:
    have = [v for v in (comp.properties.get(key) or "").split(sep) if v]
    for value in values:
        have.extend(v for v in (value or "").split(sep) if v and v not in have)
    if have:
        comp.properties[key] = sep.join(dict.fromkeys(have))


class TwinPasses:
    """`Composer` methods that give one real component one entry, under its project's name."""

    def _nest(self, child: _Comp, parent: _Comp) -> None:
        child.embedded_in = {parent.key}
        child.properties["firmbom:part_of"] = parent.name
        parent.embedded_in.discard(child.key)

    # ------------------------------------------------------------- vendor feeds
    def _map_vendor_feed_packages(self) -> None:
        feeds: dict[str, list[_Comp]] = {}
        for c in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if _is_package(c) and _feed_project(c.properties.get("firmbom:source_path") or ""):
                feeds.setdefault(c.properties["firmbom:source_path"], []).append(c)
        sightings = [c for c in self.comps.values() if c.group_key.startswith("sig:") and c.files]
        moved: dict = {}
        for source, packages in sorted(feeds.items()):
            self._map_feed_source(_feed_project(source) or "", packages, sightings, moved)
        self._redirect(moved)

    def _map_feed_source(self, short: str, packages: list[_Comp], sightings: list[_Comp], moved: dict) -> None:
        """The packages of one feed source become the one project component, when a sighting in their own files
        names the project (or the data does) and their release does not contradict it."""
        versions = {p.version for p in packages}
        if len(versions) != 1:
            return
        package_version = next(iter(versions)) or ""
        release = upstream_version(package_version) if package_version else ""
        release = release if _RELEASE.fullmatch(release) else None
        known = _RULES["feed_projects"].get(short)
        names = {_norm(short), _norm(known or short)}
        files = set().union(*(p.files for p in packages))
        hits = [s for s in sightings if s.key in self.comps and s.files <= files and _keys(s) & names]
        if len(hits) > 1 or (not hits and not known):
            return
        if hits:
            project, rest = hits[0], packages
            if project.version and release and not versions_agree(project.version, release):
                return
        else:
            project, rest = packages[0], packages[1:]
        names_were = [p.name for p in packages]
        depends = [p.properties.get("firmbom:pkg_depends") for p in packages]
        purl = (project.purl_type, project.namespace)
        for package in rest:
            self._fold(project, package)
            moved[package.key] = project.key
        if hits:
            project.purl_type, project.namespace = purl  # the project's identity, not the vendor feed's package
            project.embedded_in -= {p.key for p in packages}
        else:
            project.name, project.version = known, None
            project.purl_type, project.namespace = "generic", None
        if not project.version and release:
            project.version = release
            project.properties["firmbom:version_basis"] = "release the vendor feed's package states"
        project.properties["firmbom:package_name"] = ", ".join(names_were)
        if package_version:
            project.properties["firmbom:package_version"] = package_version
        _join_prop(project, "firmbom:pkg_depends", depends, ",")
        _join_prop(project, "firmbom:pkg_provides", [n for n in names_were if n != project.name], ",")

    # ----------------------------------------------------------- kernel modules
    def _fold_module_files(self) -> None:
        listers: dict[str, list[_Comp]] = {}
        for c in self.comps.values():
            if _is_package(c):
                for f in c.files:
                    listers.setdefault(f, []).append(c)
        modules = sorted((c for c in self.comps.values() if c.group_key.startswith("kmod:") and c.files),
                         key=lambda c: str(c.key))
        moved: dict = {}
        loose: list[_Comp] = []
        for module in modules:
            hosts = {p.key: p for f in module.files for p in listers.get(f, ())
                     if p.key in self.comps and module.files <= p.files}
            if len(hosts) != 1:
                loose.append(module)
                continue
            package = next(iter(hosts.values()))
            name = module.properties.get("firmbom:kernel_module") or ""
            another = module.version and not (package.version
                                              and versions_agree(upstream_version(package.version), module.version))
            if another or _norm(package.name.removeprefix("kmod-")) != _norm(name):
                # a driver of its own release, or a module the package ships under another name (mali_kbase in
                # kmod-lib-mali): it keeps its identity, inside the package
                self._nest(module, package)
                continue
            # not firmbom:kernel_module: that marks a component that is one module of the kernel
            _join_prop(package, "firmbom:kernel_modules", [module.properties.pop("firmbom:kernel_module", None)], " ")
            for p in self._SIGHTING_PROPS:
                module.properties.pop(p, None)
            module.embedded_in = set()
            self._fold(package, module)
            moved[module.key] = package.key
        self._redirect(moved)
        self._nest_glue_modules(loose)

    def _nest_glue_modules(self, modules: list[_Comp]) -> None:
        """"lrdmwl_sdio.ko" beside "lrdmwl.ko" is the bus part of that driver."""
        by_name = {(posixpath.dirname(f), c.properties.get("firmbom:kernel_module")): c
                   for c in modules for f in c.files}
        for module in modules:
            name = module.properties.get("firmbom:kernel_module") or ""
            heads = [name[:m.start()] for m in re.finditer(r"[_-]", name)]
            found = {id(h): h for f in module.files for head in heads
                     if (h := by_name.get((posixpath.dirname(f), head))) is not None and h is not module}
            if len(found) == 1 and not module.embedded_in:
                self._nest(module, next(iter(found.values())))

    # -------------------------------------------------------- unversioned twins
    def _fold_statements(self) -> None:
        """An entry with no files of its own that only restates one found in the files (an installer's metadata
        naming the program its own executable's version block names) is that entry."""
        found: dict[tuple[str, str, str, str], list[_Comp]] = {}
        for c in self.comps.values():
            if c.files and not _is_package(c):
                found.setdefault((_norm(c.name), c.version or "", c.purl_type or "generic", c.type), []).append(c)
        moved: dict = {}
        for c in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if c.files or _is_package(c) or c.type in ("cryptographic-asset", "operating-system") or not c.evidence:
                continue
            where = {(e.location or "").rsplit("#", 1)[0] for e in c.evidence}
            hits = [h for h in found.get((_norm(c.name), c.version or "", c.purl_type or "generic", c.type), ())
                    if h is not c and h.key in self.comps and h.key not in moved and _same_kind(c, h)
                    and where <= h.files | {(e.location or "").rsplit("#", 1)[0] for e in h.evidence}]
            if len(hits) == 1:
                self._fold(hits[0], c)
                moved[c.key] = hits[0].key
        self._redirect(moved)

    def _fold_unversioned_twins(self) -> None:
        versioned: dict[str, list[_Comp]] = {}
        for c in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if c.version and c.type not in _NOT_A_TWIN_TYPE and c.purl_type not in LANG_PURLS and not _is_group(c) \
                    and not c.properties.get("firmbom:declared_only") and c.cpe != "linux:linux_kernel":
                for k in _keys(c):
                    versioned.setdefault(k, []).append(c)
        moved: dict = {}
        for twin in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if twin.version or not twin.files or twin.type in _NOT_A_TWIN_TYPE or twin.purl_type in LANG_PURLS \
                    or _is_exact(twin) or _is_group(twin) or twin.cpe == "linux:linux_kernel" \
                    or twin.properties.get("firmbom:declared_only") or twin.group_key.startswith("kmod:"):
                continue
            found = {c.key: c for k in _keys(twin) for c in versioned.get(k, ())
                     if c.key in self.comps and c.key != twin.key and _same_kind(twin, c)
                     and self._twin_of(twin, c)}
            if not found:
                continue
            first = next(iter(found.values()))
            if not all(versions_agree(upstream_version(first.version), upstream_version(c.version))
                       for c in found.values()):
                continue  # two releases: which one the sighting is cannot be told
            target = min(found.values(), key=lambda c: (-len(c.files & twin.files), not _is_exact(c), -len(c.files),
                                                        str(c.key)))
            self._fold_twin(target, twin)
            moved[twin.key] = target.key  # (a target states a release, so it is never a twin itself)
        self._redirect(moved)

    def _fold_twin(self, target: _Comp, twin: _Comp) -> None:
        for p in self._SIGHTING_PROPS:
            twin.properties.pop(p, None)
        # a file another package lists stays listed there only
        twin.files -= {f for f in twin.files
                       if (k := self.file_owner.get(f)) not in (None, twin.key, target.key)
                       and k in self.comps and _is_package(self.comps[k])}
        twin.embedded_in = set()
        self._fold(target, twin)

    def _twin_of(self, twin: _Comp, comp: _Comp) -> bool:
        """Every file of the unversioned ``twin`` is shown to be of ``comp``'s build."""
        sig = twin.properties.get("firmbom:signature")
        toolchain = "toolchain" in (twin.properties.get("firmbom:category"), comp.properties.get("firmbom:category"))
        if twin.files <= comp.files:
            return True
        if toolchain or _other_series(twin.files, comp.files):
            return False
        if not {self._install_root(f) for f in twin.files} <= {self._install_root(f) for f in comp.files}:
            return False
        source = _source(comp)
        release = upstream_version(comp.version or "")
        hosted = self._hosted_elsewhere(twin, comp)
        same_sighting = bool(sig) and sig == comp.properties.get("firmbom:signature") \
            and not self._copy_inside(twin) and not self._copy_inside(comp)
        for f in twin.files - comp.files:
            owner = self.comps.get(self.file_owner.get(f))
            if owner is not None and owner.key != twin.key and source and _source(owner) == source:
                continue  # another package of the same source build ships the file
            if not hosted and _same_release_file(f, comp.files, release):
                continue
            if same_sighting and self._own_name(comp, f):
                continue
            if not hosted and owner in (None, twin) and _is_package(comp) and self._ships(twin, f):
                continue  # a file the project ships that no package lists (glibc's ldd script beside its packages)
            return False
        return True

    def _ships(self, c: _Comp, path: str) -> bool:
        sig = get_database().signatures.get(c.properties.get("firmbom:signature") or _norm(c.name))
        return sig is not None and self._is_member_file(sig, path)

    def _own_name(self, c: _Comp, path: str) -> bool:
        """``path`` is named for the component's project, or is a file its signature says the project ships."""
        if _named_for(path, c.name):
            return True
        sig = get_database().signatures.get(c.properties.get("firmbom:signature") or "")
        return sig is not None and self._named_own_file(sig, c, path)

    def _hosted_elsewhere(self, twin: _Comp, comp: _Comp) -> bool:
        """The twin sits inside some other component (not a project's, a source's or a file group's)."""
        return any(k[0] != "file" and (h := self.comps.get(k)) is not None and not _is_group(h)
                   and not _keys(h) & _keys(comp) and not (_source(comp) and _source(h) == _source(comp))
                   for k in twin.embedded_in)

    def _copy_inside(self, c: _Comp) -> bool:
        """The component is a copy inside other software: found in a file or component not named for it."""
        for k in c.embedded_in:
            if k[0] == "file":
                paths = [k[1]]
            elif (host := self.comps.get(k)) is None or _keys(host) & _keys(c):
                continue
            elif _is_group(host):
                paths = sorted(host.files & c.files or host.files)
            else:
                return True
            if not all(self._own_name(c, p) for p in paths):
                return True
        return False

    # ----------------------------------------------------------- source and parts
    def _nest_source_packages(self) -> None:
        """A project identified in the files of the packages one source builds is what those packages are parts of
        (gst1-mod-*-rtk of gst-plugins-base), when none of them is the project's own package."""
        by_source: dict[str, list[_Comp]] = {}
        for c in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if _is_package(c) and c.properties.get("firmbom:source_path"):
                by_source.setdefault(c.properties["firmbom:source_path"], []).append(c)
        for project in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if not project.group_key.startswith("sig:") or not project.version:
                continue
            hosts = [self.comps[k] for k in project.embedded_in if k[0] != "file" and k in self.comps]
            sources = {h.properties.get("firmbom:source_path") for h in hosts if _is_package(h)}
            if not hosts or len(sources) != 1 or not all(_is_package(h) for h in hosts):
                continue
            source = sources.pop()
            if not source or not _source_builds(source, project.name):
                continue
            members = by_source[source]
            if any(_norm(m.name) in _keys(project) for m in members) or \
                    not all(versions_agree(upstream_version(h.version or ""), project.version) for h in hosts):
                continue
            for member in members:
                if member.version and versions_agree(upstream_version(member.version), project.version):
                    self._nest(member, project)

    def _nest_c_library_parts(self) -> None:
        libraries = {(_source(c), c.version): c for c in self.comps.values() if _is_package(c) and c.name == "libc"}
        parts = set(_RULES["c_library_parts"])
        for c in self.comps.values():
            source = _source(c)
            if c.name in parts and _is_package(c) and source.rsplit("/", 1)[-1] == "toolchain" \
                    and (library := libraries.get((source, c.version))) is not None:
                self._nest(c, library)

    def _nest_compiler_runtime(self) -> None:
        """The toolchain's runtime library packages (libgcc "4.9-linaro-1", libstdcpp) are parts of the compiler
        found in the image, when it is of their release series (4.9.4)."""
        parts = set(_RULES["compiler_runtime"])
        compilers = [c for c in self.comps.values() if _norm(c.name) == "gcc" and c.version]
        for c in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if c.name not in parts or not _is_package(c) or _source(c).rsplit("/", 1)[-1] != "toolchain":
                continue
            series = re.match(r"\d+\.\d+", c.version or "")
            fit = [g for g in compilers if series and f"{g.version}.".startswith(series.group(0) + ".")]
            if len(fit) == 1:
                self._nest(c, fit[0])

    def _nest_bundled_parts(self) -> None:
        """A sub-library whose files are all a host library's (data/package_grouping.json) is a part of it."""
        for host_name, names in sorted(_RULES["bundled_parts"].items()):
            wanted = {_norm(n) for n in names}
            hosts = [h for h in self.comps.values()
                     if h.files and (_norm(h.name) == _norm(host_name) or
                                     (_is_package(h) and _source(h).rsplit("/", 1)[-1] == host_name))]
            for part in sorted(self.comps.values(), key=lambda c: str(c.key)):
                if _norm(part.name) not in wanted or not part.files:
                    continue
                fit = [h for h in hosts if h is not part and (part.files <= h.files or h.key in part.embedded_in)]
                if len(fit) == 1:
                    self._nest(part, fit[0])
