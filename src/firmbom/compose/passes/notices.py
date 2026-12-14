"""Notices and declared data: licence files, copyright notices, Debian and upstream changelogs, and SBOMs or knowledge the image itself declares, reconciled with what was detected."""

from __future__ import annotations
import gzip
import json
import posixpath
import re
import zlib
from functools import lru_cache
from itertools import islice
from pathlib import Path
from typing import Iterable
from ...extract.identify import EXECUTABLE_FORMATS
from ...analyze.changelog import PROPERTY as CHANGELOG_CVES, debian_fixed_cves, is_debian_changelog
from ...analyze.rules.index import oss_signature_names as _oss_signature_names
from ...core.vercmp import cmp_dpkg
from ...model import (ORIGIN_OSS, Evidence, Node)
from ...core.names import (ALIASES, ALIAS_PREFIXES, base_name as _base, norm as _norm)
from ...core.versions import (upstream_version, versions_agree)
from ..comp import _Comp, _recipe_of
from ..purl_cpe import (_pq)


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

    from ...analyze.rules.index import read_entries

    PACK_FILE = Path(__file__).resolve().parents[2] / "data" / "fingerprints.json.xz"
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


_RECIPE_PREFIX = re.compile(r"^(?:python3?|perl|ruby|nodejs|node|lua|php|rust|go)-(.+)$")


_DOC_COPYRIGHT = re.compile(r"/usr/share/doc/[^/]+/copyright$")


_DOC_CHANGELOG = re.compile(r"/usr/share/doc/[^/]+/(?P<log>changelog\.Debian(?:\.[a-z0-9-]+)?\.gz)(?:/[^/]+)?$")


# Debian policy 4.4: "package (version) distribution(s); urgency=urgency"
_CHANGELOG_HEAD = re.compile(r"^(?P<src>[a-z0-9][a-z0-9+.-]+) \((?P<ver>(?:\d+:)?\d[A-Za-z0-9.+~-]*)\) "
                             r"[A-Za-z0-9 .-]+;")


_DEBIAN_FAMILY = {"debian", "ubuntu", "raspbian", "devuan", "kali", "linuxmint", "pop", "pureos", "trisquel"}


MAX_CHANGELOG = 4 << 20


class NoticePasses:
    """`Composer` methods that read licences, notices, changelogs and declared SBOMs (moved unchanged)."""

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
            from ...analyze.licenses import MAX_STATEMENTS, copyright_statements, licence_findings, merge_statements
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
            from ...analyze.licenses import MAX_STATEMENTS, binary_copyright_statements, merge_statements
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
