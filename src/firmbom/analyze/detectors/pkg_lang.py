"""Language ecosystems found in leaf files: Python, npm, Maven (pom.properties and jar manifests),
Ruby gems, PHP Composer, NuGet (deps.json), npm lockfiles, pkg-config, LuaRocks, conda environments and
ISO/IEC 19770-2 SWID tags.

Walks ``view.leaf_files()`` by path pattern. Jar and apk members appear as
``<archive>.jar/META-INF/...`` because the engine unpacks zips, so a jar's own file node is the
owner of its metadata.
"""

from __future__ import annotations

import csv
import io
import json
import posixpath
import re

from ...model import ORIGIN_OSS, ORIGIN_UNKNOWN, Candidate, Evidence, Node
from ..licenses import detect_licenses
from ._util import SMALL_LIMIT, classify_origin, declared_relations, dep_name, item, parse_kv, parse_paragraphs


MAX_RECORD_ROWS = 100_000
_PY_LIB_DIR = re.compile(r"/(?:site|dist)-packages/[^/]+\.egg-info$")
# the innermost node_modules package directory of a path (greedy prefix: nested packages win)
_NPM_PKG_DIR = re.compile(r"^(?P<dir>.*/node_modules/(?:@[^/]+/)?[^/@][^/]*)/")
# an `npm pack` tarball shipped as is (its root directory is "package/")
_NPM_TARBALL = re.compile(r"\.(?:tgz|tar)/package/package\.json$")
_NPM_TARBALL_DIR = re.compile(r"\.(?:tgz|tar)/package/")
# a file's top-level import name below site-/dist-packages: "<base>/<top>/..." or the module "<base>/<mod>.py|.so"
_PY_TOP = re.compile(r"^(?P<base>.*/(?:site|dist)-packages)/(?:(?P<top>[A-Za-z_][\w]*)/.+|"
                     r"(?P<mod>[A-Za-z_][\w]*)(?:\.[\w.-]+)?\.(?:py|pyc|so|pyd))$")


def _python_by_top_level(view, c: Candidate, meta_path: str, index: dict[str, Node],
                         modules: dict[tuple[str, str], list[str]]) -> None:
    """A Python package without a file list (no RECORD / installed-files.txt) owns its top-level import
    packages: the names in top_level.txt, or else its project name as an import name."""
    m = re.match(r"^(?P<base>.*/(?:site|dist)-packages)/[^/]+\.(?:dist|egg)-info(?:/|$)", meta_path)
    if not m:
        return
    base = m.group("base")
    meta_dir = meta_path if meta_path.endswith(".egg-info") else posixpath.dirname(meta_path)
    tops: list[str] = []
    tl = index.get(meta_dir + "/top_level.txt")
    if tl is not None:
        tops = [t.strip() for t in _text(view, tl).splitlines() if re.fullmatch(r"[A-Za-z_]\w*", t.strip())]
    if not tops:
        tops = [re.sub(r"[-.]+", "_", c.name)]
    files: list[str] = []
    for t in tops:
        files.extend(modules.get((base, t.lower()), []))
    if files:
        owned = set(files)
        if meta_path in index:
            owned.add(meta_path)
        c.files = sorted(owned)
        c.owns_files = True


def detect_lang(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    index: dict[str, Node] | None = None
    pom_jars: set[str] = set()
    manifests: list[Node] = []

    def paths() -> dict[str, Node]:
        nonlocal index
        if index is None:
            index = {n.path: n for n in view.tree.nodes if n.kind in ("file", "symlink")}
        return index

    pkg_dirs: dict[str, list[str]] | None = None
    lib_dirs: dict[str, list[str]] | None = None

    def npm_files() -> dict[str, list[str]]:
        """node_modules/<name> (or @scope/<name>) directory -> its files, nested node_modules excluded."""
        nonlocal pkg_dirs
        if pkg_dirs is None:
            pkg_dirs = {}
            for n in view.leaf_files():
                with item(facts, n.path):
                    m = _NPM_PKG_DIR.match(n.path)
                    if m:
                        t = _NPM_TARBALL_DIR.search(n.path, m.end("dir"))
                        # a shipped `npm pack` tarball is a package of its own: its files are not the outer one's
                        pkg_dirs.setdefault(n.path[:t.end()] if t else m.group("dir"), []).append(n.path)
            for v in pkg_dirs.values():
                v.sort()
        return pkg_dirs

    py_mods: dict[tuple[str, str], list[str]] | None = None

    def py_modules() -> dict[tuple[str, str], list[str]]:
        """(site-packages dir, top-level import name) -> files: a package directory's files, or a
        single-file module (foo.py, foo.cpython-312-arm-linux-gnueabihf.so)."""
        nonlocal py_mods
        if py_mods is None:
            py_mods = {}
            for n in view.leaf_files():
                with item(facts, n.path):
                    m = _PY_TOP.match(n.path)
                    if m:
                        top = m.group("top") or m.group("mod")
                        py_mods.setdefault((m.group("base"), top.lower()), []).append(n.path)
            for v in py_mods.values():
                v.sort()
        return py_mods

    for node in view.leaf_files():
        path = node.path
        with item(facts, path):  # one bad file must not stop the others
            if path.endswith("/METADATA") and ".dist-info/" in path:
                c = _python(view, facts, node, paths(), dist_info=True)
            elif path.endswith("/PKG-INFO") and (".egg-info/" in path or path.endswith(".egg/EGG-INFO/PKG-INFO")):
                c = _python(view, facts, node, paths(), dist_info=False)
            elif path.endswith(".egg-info") and _PY_LIB_DIR.search(path):
                c = _python(view, facts, node, paths(), dist_info=False)  # setuptools/distutils: a single file
            else:
                c = False
            if c is not False:
                if c is not None and not c.owns_files:
                    _python_by_top_level(view, c, node.path, paths(), py_modules())
                if c is not None:
                    out.append(c)
                continue
            if path.endswith("/package.json"):
                c = _npm(view, node, paths())
                if c is not None:
                    own = npm_files().get(posixpath.dirname(path) + "/" if _NPM_TARBALL.search(path)
                                          else posixpath.dirname(path))
                    if own:  # an installed package owns its directory (native addons, prebuilds, sources)
                        c.files, c.owns_files = own, True
            elif path.endswith("/pom.properties") and "/META-INF/maven/" in path:
                c = _maven_pom(view, node, paths())
                if c is not None and _jar_of(path):
                    pom_jars.add(_jar_of(path))  # type: ignore[arg-type]
            elif path.endswith("/META-INF/MANIFEST.MF") and _jar_of(path):
                manifests.append(node)
                continue
            elif path.endswith(".gemspec") and "/specifications/" in path:
                c = _gemspec(view, node)
            elif path.endswith("/vendor/composer/installed.json"):
                out.extend(_composer(view, node))
                continue
            elif path.endswith(".deps.json"):
                out.extend(_deps_json(view, node, paths()))
                continue
            elif path.endswith("/package-lock.json"):
                out.extend(_npm_lock(view, node, paths()))
                continue
            elif path.endswith(".pc") and "/pkgconfig/" in path:
                if lib_dirs is None:
                    lib_dirs = _lib_dirs(paths())
                c = _pkgconfig(view, node, lib_dirs)
            elif _ROCK_MANIFEST.search(path):
                c = _rock_manifest(view, node)
            elif path.endswith(".rockspec"):
                c = _rockspec(view, node)
            elif "/conda-meta/" in path and path.endswith(".json"):
                c = _conda(view, node, paths())
            elif path.endswith(".swidtag"):
                c = _swidtag(view, node)
            elif path.endswith(".version") and "/META-INF/" in path:
                c = _gradle_version_file(view, node)
            elif path.endswith(".properties") and _GMS_PROPS.search(path):
                c = _gms_properties(view, node)
            else:
                continue
            if c is not None:
                out.append(c)

    for node in manifests:
        with item(facts, node.path):
            jar = _jar_of(node.path)
            if jar in pom_jars:  # the pom.properties of the same jar already gave a better identity
                continue
            c = _manifest(view, node, jar, paths())
            if c is not None:
                out.append(c)
    return out


DETECTORS = [detect_lang]


# --- Android libraries bundled into an APK/AAR ------------------------------------------
# AndroidX/Jetpack/Material write META-INF/<group>_<artifact>.version (content: the version);
# kotlinx libraries write META-INF/kotlinx_coroutines_core.version style names.
_VERSION_FILE = re.compile(r"/META-INF/(?P<base>[A-Za-z0-9_.-]+)\.version$")
_GRADLE_VERSION = re.compile(r"^\d+(?:\.\d+){1,3}(?:-[A-Za-z0-9.]+)?$")
_GMS_PROPS = re.compile(r"\.(?:apk|aar|jar)/(?:play-services|firebase|google-|transport-|play-)[\w-]*\.properties$")


def _archive_of(path: str) -> str:
    i = path.find("/META-INF/")
    return path[:i] if i >= 0 else posixpath.dirname(path)


# Maven groups whose every artifact is published under one licence (AOSP Jetpack, Kotlin): the version file
# carries no licence, the group does. Groups with mixed licences (Play services) are left undeclared.
_KNOWN_GROUPS = {
    "androidx": ("The Android Open Source Project", "Apache-2.0"),
    "org.jetbrains.kotlinx": ("JetBrains s.r.o.", "Apache-2.0"),
    "org.jetbrains.kotlin": ("JetBrains s.r.o.", "Apache-2.0"),
    "com.google.android.material": ("Google LLC", "Apache-2.0"),
}


def _gradle_version_file(view, node: Node) -> Candidate | None:
    m = _VERSION_FILE.search(node.path)
    if not m:
        return None
    version = _text(view, node, 256).strip()
    if not _GRADLE_VERSION.match(version):
        return None
    base = m.group("base")
    if "_" not in base:
        return None
    if base.startswith("kotlinx_"):
        group, artifact = "org.jetbrains.kotlinx", base.replace("_", "-")
    else:
        group, artifact = base.split("_", 1)
        if "." not in group:
            return None
    supplier, lic = _KNOWN_GROUPS.get(group.split(".", 1)[0] if group.startswith("androidx.") else group,
                                      (None, None))
    c = _candidate(name=artifact, version=version, purl_type="maven", namespace=group, supplier=supplier,
                   licenses=[lic] if lic else [], method="package-metadata:gradle-version-file", location=node.path,
                   quote=f"{posixpath.basename(node.path)}: {version}", files=[node.path])
    c.properties["firmbom:bundled_in"] = _archive_of(node.path)
    return c


def _gms_properties(view, node: Node) -> Candidate | None:
    kv = parse_kv(_text(view, node, 4096))
    client, version = kv.get("client", "").strip(), kv.get("version", "").strip()
    if not client or not _GRADLE_VERSION.match(version):
        return None
    group = "com.google.firebase" if client.startswith("firebase-") else (
        "com.google.android.datatransport" if client.startswith("transport-") else "com.google.android.gms")
    c = _candidate(name=client, version=version, purl_type="maven", namespace=group, supplier="Google LLC",
                   licenses=[], method="package-metadata:play-services-properties", location=node.path,
                   quote=f"client={client}\nversion={version}", files=[node.path])
    c.properties["firmbom:bundled_in"] = posixpath.dirname(node.path)
    return c


def _jar_of(path: str) -> str | None:
    # the innermost jar: a nested jar (Spring Boot's BOOT-INF/lib/x.jar) is its own component, not its outer jar
    i = path.rfind(".jar/")
    return path[: i + 4] if i >= 0 else None


def _text(view, node: Node, limit: int = SMALL_LIMIT) -> str:
    return view.read(node, limit).decode("utf-8", "replace")


def _candidate(*, name: str, version: str | None, purl_type: str, namespace: str | None, supplier: str | None,
               licenses: list[str], method: str, location: str, quote: str, files: list[str] | None = None,
               owns: bool = False, ctype: str = "library", confidence: float = 0.9) -> Candidate:
    lic = [x for x in licenses if x]
    # the version is part of the component key already; leaving it out of the group lets versionless
    # sightings of the same package (classes in a DEX) take the version a manifest gives
    key = f"{namespace + '/' if namespace else ''}{name}"
    return Candidate(
        name=name,
        version=version or None,
        type=ctype,
        supplier=supplier or None,
        origin=classify_origin(lic),
        licenses=lic,
        purl_type=purl_type,
        namespace=namespace,
        files=list(files or []),
        evidence=[Evidence(method=method, detail=f"{name} {version or ''} from {location}".strip(),
                           location=location, quote=quote, confidence=confidence)],
        group_key=f"pkg:{purl_type}:{key}",
        owns_files=owns,
    )


# --- Python ----------------------------------------------------------------------------

def _python(view, facts, node: Node, index: dict[str, Node], dist_info: bool) -> Candidate | None:
    paras = parse_paragraphs(_text(view, node))
    if not paras:
        return None
    head = paras[0]
    name = head.get("Name", "").strip()
    if not name:
        return None
    version = head.get("Version", "").strip() or None
    raw = _text(view, node)
    lic = head.get("License-Expression", "") or head.get("License", "")
    if lic.strip().upper() in ("UNKNOWN", ""):
        lic = ""
    if len(lic) > 200:  # the whole licence text pasted into the field
        lic = " AND ".join(detect_licenses(lic)) or lic
    if not lic:
        lic = _classifier_license(raw) or ""
    if not lic:
        with item(facts, node.path):  # an unreadable licence file: the package stays, without it
            lic = _license_files(view, node, index, raw)
    supplier = (head.get("Author", "") or _email_names(head.get("Author-email", "")) or head.get("Maintainer", "")
                or _email_names(head.get("Maintainer-email", "")) or None)
    if supplier and supplier.strip().upper() in ("UNKNOWN", "NONE"):
        supplier = None
    files: list[str] = []
    owns = False
    if dist_info:
        dist_dir = posixpath.dirname(node.path)
        base = posixpath.dirname(dist_dir)  # site-packages
        rec = index.get(dist_dir + "/RECORD")
        if rec is not None:
            with item(facts, rec.path):  # an unreadable file list: the package stays, owning nothing
                owns = True
                files = _record_files(view, rec, base, index)
                if node.path not in files:
                    files.insert(0, node.path)
    elif node.path.endswith("/PKG-INFO"):
        # pip-installed egg-info directory: installed-files.txt lists the files relative to it
        egg_dir = posixpath.dirname(node.path)
        lst = index.get(egg_dir + "/installed-files.txt")
        if lst is not None:
            listed: dict[str, None] = {}
            with item(facts, lst.path):
                for line in _text(view, lst).splitlines()[:MAX_RECORD_ROWS]:
                    p = posixpath.normpath(posixpath.join(egg_dir, line.strip())) if line.strip() else ""
                    n = index.get(p) if p else None
                    if n is not None and n.kind == "file":
                        listed[n.path] = None
            files = list(listed)
            owns = bool(files)
            if owns and node.path not in files:
                files.insert(0, node.path)
    quote = f"Name: {name}\nVersion: {version or ''}"
    c = _candidate(
        name=name, version=version, purl_type="pypi", namespace=None, supplier=supplier,
        licenses=[lic] if lic else [], method="package-metadata:pypi", location=node.path, quote=quote,
        files=files, owns=owns,
    )
    if c.origin == ORIGIN_UNKNOWN and _OSI_CLASSIFIER.search(raw):
        c.origin = ORIGIN_OSS  # "License :: OSI Approved :: BSD License": open source, licence not exact
    # dependencies resolve within one site-packages directory, by PEP 503 normalised name
    site = posixpath.dirname(posixpath.dirname(node.path)) if node.path.endswith(("/METADATA", "/PKG-INFO")) \
        else posixpath.dirname(node.path)
    reqs = [[pep503(n)] for n in (dep_name(m.group(1)) for m in _REQUIRES_DIST.finditer(raw)
                                   if "extra ==" not in m.group(1) and "extra==" not in m.group(1)) if n]
    declared_relations(c.properties, f"pypi:{site}", reqs, [pep503(name)])
    return c


# (a value is matched greedily from its first character and stripped: "(.+?)\s*$" is quadratic on long blanks)
_REQUIRES_DIST = re.compile(r"(?m)^Requires-Dist:[ \t]*(\S.*)")


def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


_OSI_CLASSIFIER = re.compile(r"(?m)^Classifier:\s*License :: OSI Approved\b")
_LICENSE_FILE = re.compile(r"(?m)^License-File:[ \t]*(\S.*)")


def _license_files(view, node: Node, index: dict[str, Node], raw: str) -> str:
    """SPDX ids found in the licence files the metadata declares (License-File: under <dist-info>/licenses/
    since Metadata 2.4, beside METADATA before)."""
    d = posixpath.dirname(node.path)
    found: list[str] = []
    for rel in _LICENSE_FILE.findall(raw)[:8]:
        for p in (f"{d}/licenses/{rel.rstrip()}", f"{d}/{rel.rstrip()}"):
            n = index.get(posixpath.normpath(p))
            if n is not None and n.kind == "file":
                for x in detect_licenses(_text(view, n, 65536)):
                    if x not in found:
                        found.append(x)
                break
    return " AND ".join(found)


def _email_names(text: str) -> str:
    """'Ann Lee <ann@x.org>, Bo <bo@y.org>' -> 'Ann Lee, Bo' (addresses are not supplier names)."""
    names = [re.sub(r"<[^<>]*>", "", p).strip().strip('"') for p in text.split(",")]
    return ", ".join(n for n in names if n and "@" not in n)


# Trove classifiers ("Classifier: License :: OSI Approved :: MIT License"): the licence of packages whose
# License field is empty. Only classifiers that name one SPDX licence are mapped.
_TROVE_LICENSE = {
    "MIT License": "MIT", "MIT No Attribution License (MIT-0)": "MIT-0",
    "Apache Software License": "Apache-2.0", "ISC License (ISCL)": "ISC",
    "GNU General Public License v2 (GPLv2)": "GPL-2.0-only",
    "GNU General Public License v2 or later (GPLv2+)": "GPL-2.0-or-later",
    "GNU General Public License v3 (GPLv3)": "GPL-3.0-only",
    "GNU General Public License v3 or later (GPLv3+)": "GPL-3.0-or-later",
    "GNU Lesser General Public License v2 (LGPLv2)": "LGPL-2.0-only",
    "GNU Lesser General Public License v2 or later (LGPLv2+)": "LGPL-2.0-or-later",
    "GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0-only",
    "GNU Lesser General Public License v3 or later (LGPLv3+)": "LGPL-3.0-or-later",
    "GNU Affero General Public License v3": "AGPL-3.0-only",
    "GNU Affero General Public License v3 or later (AGPLv3+)": "AGPL-3.0-or-later",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0", "Mozilla Public License 1.1 (MPL 1.1)": "MPL-1.1",
    "Python Software Foundation License": "PSF-2.0", "The Unlicense (Unlicense)": "Unlicense",
    "Eclipse Public License 2.0 (EPL-2.0)": "EPL-2.0", "Eclipse Public License 1.0 (EPL-1.0)": "EPL-1.0",
    "Boost Software License 1.0 (BSL-1.0)": "BSL-1.0", "zlib/libpng License": "Zlib",
    "Universal Permissive License (UPL)": "UPL-1.0", "European Union Public Licence 1.2 (EUPL 1.2)": "EUPL-1.2",
}
_CLASSIFIER = re.compile(r"^Classifier:\s*License\s*::\s*(?:OSI Approved\s*::\s*)?(?P<lic>[^\s][^\r\n]*)", re.M)


def _classifier_license(text: str) -> str | None:
    found = []
    for m in _CLASSIFIER.finditer(text):
        lic = _TROVE_LICENSE.get(m.group("lic").rstrip())
        if lic and lic not in found:
            found.append(lic)
    return " OR ".join(found) if found else None  # several licence classifiers: the package offers each


def _record_files(view, rec: Node, base: str, index: dict[str, Node]) -> list[str]:
    out: dict[str, None] = {}
    text = _text(view, rec, 64 << 20)
    for line in text.splitlines()[:MAX_RECORD_ROWS]:
        try:
            row = next(csv.reader([line]), None)
        except csv.Error:  # one unreadable row (a field over csv's size limit) costs that file only
            continue
        if not row or not row[0].strip():
            continue
        p = posixpath.normpath(posixpath.join(base, row[0].strip()))
        n = index.get(p)
        if n is not None and n.kind == "file":
            out[n.path] = None
    return list(out)


# --- npm -------------------------------------------------------------------------------

_PKG_LICENSE_FILES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "LICENCE.md", "license", "license.md",
                      "License.md", "LICENSE-MIT", "LICENSE-MIT.txt", "COPYING", "COPYING.md")
_SEE_LICENSE = re.compile(r"(?i)^SEE LICEN[CS]E IN\s+(\S+)")


def _dir_license(view, directory: str, index: dict[str, Node], named: str | None = None) -> list[str]:
    """SPDX ids of the licence text in a package directory (npm "SEE LICENSE IN <file>", else LICENSE...)."""
    for f in ((named,) if named else _PKG_LICENSE_FILES):
        n = index.get(posixpath.normpath(f"{directory}/{f}"))
        if n is not None and n.kind == "file":
            found = detect_licenses(_text(view, n, 65536))
            if found or named:
                return found
    return []


def _npm_person(p) -> str | None:
    """A package.json person: {"name": ...} or the "Name <email> (url)" shorthand (kept whole: the supplier's
    contact is read from it later)."""
    if isinstance(p, dict):
        p = p.get("name")
    return p.strip() or None if isinstance(p, str) else None


def _npm(view, node: Node, index: dict[str, Node] | None = None) -> Candidate | None:
    in_modules = "/node_modules/" in node.path
    if in_modules:
        # only node_modules/<name>/package.json (or @scope/<name>) describes a package; deeper ones are
        # entry-point stubs of the package they sit in ("rxjs/operators/package.json")
        m = _NPM_PKG_DIR.match(node.path)
        if (m is None or posixpath.dirname(node.path) != m.group("dir")) and not _NPM_TARBALL.search(node.path):
            return None
    try:
        data = json.loads(_text(view, node, 2 << 20))
    except (ValueError, UnicodeError):
        return None
    if not isinstance(data, dict):
        return None
    name = data.get("name")
    version = data.get("version")
    if not isinstance(name, str) or not name.strip():
        return None
    if not in_modules and not isinstance(version, str):
        return None  # a stray package.json outside node_modules needs both name and version
    lic = _npm_license(data)
    see = _SEE_LICENSE.match(lic[0]) if len(lic) == 1 else None
    if index is not None and (not lic or see):
        found = _dir_license(view, posixpath.dirname(node.path), index, see.group(1) if see else None)
        if found:
            lic = [" AND ".join(found)]
    supplier = _npm_person(data.get("author"))
    for key in ("contributors", "maintainers"):  # Node-RED's @node-red/* name contributors, no author
        people = data.get(key)
        if not supplier and isinstance(people, list) and people:
            supplier = _npm_person(people[0])
    c = _candidate(
        name=name.strip(), version=version if isinstance(version, str) else None, purl_type="npm", namespace=None,
        supplier=supplier if isinstance(supplier, str) else None, licenses=lic,
        method="package-metadata:npm", location=node.path,
        quote=f'"name": "{name}"' + (f', "version": "{version}"' if isinstance(version, str) else ""),
    )
    # resolution walks up nested node_modules; the outermost tree is the scope (first install wins)
    i = node.path.find("/node_modules/")
    scope = node.path[:i] if i >= 0 else posixpath.dirname(node.path)
    deps = []
    for key in ("dependencies", "optionalDependencies"):
        d = data.get(key)
        if isinstance(d, dict):
            deps += [[k] for k in sorted(d) if isinstance(k, str) and k]
    declared_relations(c.properties, f"npm:{scope}", deps, [name.strip()])
    return c


def _npm_license(data: dict) -> list[str]:
    lic = data.get("license")
    if isinstance(lic, dict):
        lic = lic.get("type")
    if isinstance(lic, str):
        return [lic]
    out = []
    many = data.get("licenses")
    for entry in many if isinstance(many, list) else []:
        if isinstance(entry, dict) and isinstance(entry.get("type"), str):
            out.append(entry["type"])
    return out


# --- shared JSON helpers -----------------------------------------------------------------

def _json_doc(view, node: Node, limit: int = 8 << 20):
    try:
        return json.loads(_text(view, node, limit))
    except ValueError:  # not JSON; nesting too deep for the parser is left to the caller's record
        return None


def _str_list(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [x for x in value if isinstance(x, str)]
    return []


# --- conda ------------------------------------------------------------------------------
# <prefix>/conda-meta/<name>-<version>-<build>.json: name, version, build, channel, license, files (relative to
# the environment prefix). The package owns its files.

_CONDA_META = re.compile(r"^(?P<prefix>.*)/conda-meta/(?P<file>[^/]+)\.json$")


def _conda(view, node: Node, index: dict[str, Node]) -> Candidate | None:
    m = _CONDA_META.match(node.path)
    # <name>-<version>-<build>.json (one regex for the three parts is cubic in a name of many dashes)
    if m and not all(parts := m.group("file").rsplit("-", 2)) or m and len(parts) != 3:
        m = None
    data = _json_doc(view, node) if m else None
    if not isinstance(data, dict) or not isinstance(data.get("name"), str) or not isinstance(data.get("version"), str):
        return None
    prefix = m.group("prefix")  # type: ignore[union-attr]
    files = sorted({f"{prefix}/{f}" for f in _str_list(data.get("files"))[:MAX_RECORD_ROWS]} & index.keys())
    channel = data.get("channel") if isinstance(data.get("channel"), str) else ""
    c = _candidate(name=data["name"], version=data["version"], purl_type="conda", namespace=None, supplier=None,
                   licenses=_str_list(data.get("license")), method="package-metadata:conda",
                   location=node.path, quote=f'"name": "{data["name"]}", "version": "{data["version"]}"',
                   files=files, owns=bool(files))
    for key, val in (("firmbom:conda_build", data.get("build")), ("firmbom:conda_channel", channel.rstrip("/")),
                     ("firmbom:conda_subdir", data.get("subdir"))):
        if isinstance(val, str) and val:
            c.properties[key] = val
    return c


# --- ISO/IEC 19770-2 software identification (SWID) tags ----------------------------------
# <SoftwareIdentity name= version= tagId= [corpus|patch|supplemental]=><Entity name= regid= role="... softwareCreator
# ..."/>. Linux distributions install them under /usr/lib/swidtag/<regid>/, Windows under ProgramData/regid.*.
# Corpus tags describe installers and supplemental tags extend another tag: neither is an installed product.

# ([^<>], not [^>]: a run of unclosed tags must not be scanned to the end once per tag)
_SWID_ROOT = re.compile(r"<(?:\w+:)?SoftwareIdentity\b(?P<attrs>[^<>]*)>", re.S)
_SWID_ENTITY = re.compile(r"<(?:\w+:)?Entity\b(?P<attrs>[^<>]*?)/?>", re.S)
_XML_ATTR = re.compile(r"""(?<![\w:.-])([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")


def _xml_attrs(s: str) -> dict[str, str]:
    import html
    return {k.split(":")[-1]: html.unescape(a if a or not b else b) for k, a, b in _XML_ATTR.findall(s)}


def _swidtag(view, node: Node) -> Candidate | None:
    text = _text(view, node, 1 << 20)
    m = _SWID_ROOT.search(text)
    if not m:
        return None
    a = _xml_attrs(m.group("attrs"))
    if not a.get("name") or a.get("corpus") == "true" or a.get("supplemental") == "true":
        return None
    supplier = regid = None
    for e in _SWID_ENTITY.finditer(text):
        ea = _xml_attrs(e.group("attrs"))
        roles = ea.get("role", "").split()
        if "softwareCreator" in roles or (supplier is None and "tagCreator" in roles):
            supplier = ea.get("name") or ea.get("regid") or supplier
            regid = ea.get("regid") or regid
            if "softwareCreator" in roles:
                break
    version = a.get("version") if a.get("version") not in (None, "", "0.0") else None
    c = _candidate(name=a["name"], version=version, purl_type="swid", namespace=regid, supplier=supplier,
                   licenses=[], method="package-metadata:swid", location=node.path,
                   quote=m.group(0)[:200], confidence=0.85, ctype="application")
    for key in ("tagId", "versionScheme", "patch"):
        if a.get(key):
            c.properties[f"firmbom:swid_{key.lower()}"] = a[key]
    return c


# --- Ruby gems -------------------------------------------------------------------------

# (indentation is [^\S\n]*, not \s*: from every line of a run of blank lines \s* reaches its end again)
_GEM_NAME = re.compile(r"""^[^\S\n]*\w+\.name\s*=\s*["']([^"']+)["']""", re.M)
_GEM_VERSION = re.compile(r"""^[^\S\n]*\w+\.version\s*=\s*["']([^"']+)["']""", re.M)
_GEM_LICENSES = re.compile(r"""^[^\S\n]*\w+\.licenses\s*=\s*\[([^\]\[]*)\]""", re.M)
_GEM_LICENSE = re.compile(r"""^[^\S\n]*\w+\.license\s*=\s*["']([^"']+)["']""", re.M)


def _stem_name_version(stem: str) -> tuple[str, str | None]:
    """'rake-13.0.6' -> ('rake', '13.0.6'): the version is the last dash-separated part starting with a digit."""
    parts = stem.split("-")
    for i in range(len(parts) - 1, 0, -1):
        if parts[i][:1].isdigit():
            return "-".join(parts[:i]), parts[i]
    return stem, None


def _gemspec(view, node: Node) -> Candidate | None:
    base = posixpath.basename(node.path)[: -len(".gemspec")]
    fname, fver = _stem_name_version(base)
    text = _text(view, node)
    nm = _GEM_NAME.search(text)
    vm = _GEM_VERSION.search(text)
    name = nm.group(1).strip() if nm else fname
    version = vm.group(1).strip() if vm else fver
    if not name:
        return None
    lic: list[str] = []
    lm = _GEM_LICENSES.search(text)
    if lm:
        lic = re.findall(r"""["']([^"']+)["']""", lm.group(1))
    else:
        l1 = _GEM_LICENSE.search(text)
        if l1:
            lic = [l1.group(1)]
    return _candidate(
        name=name, version=version, purl_type="gem", namespace=None, supplier=None, licenses=lic,
        method="package-metadata:gem", location=node.path, quote=f's.name = "{name}"' + (
            f'\ns.version = "{version}"' if version else ""),
        files=[node.path],
    )


# --- PHP Composer ----------------------------------------------------------------------

def _composer(view, node: Node) -> list[Candidate]:
    data = _json_doc(view, node)
    if isinstance(data, dict):
        data = data.get("packages")  # Composer 2: {"packages": [...]}; Composer 1 is a bare list
    if not isinstance(data, list):
        return []
    out: list[Candidate] = []
    for p in data:
        if not isinstance(p, dict):
            continue
        full = p.get("name")
        if not isinstance(full, str) or not full.strip():
            continue
        full = full.strip()
        ver = p.get("version")
        version = re.sub(r"^v(?=\d)", "", ver.strip()) if isinstance(ver, str) and ver.strip() else None
        out.append(_candidate(  # "vendor/package"; the purl splits the vendor into its namespace
            name=full, version=version, purl_type="composer", namespace=None, supplier=None,
            licenses=_str_list(p.get("license")), method="package-metadata:composer", location=node.path,
            quote=f'"name": "{full}"' + (f', "version": "{ver}"' if isinstance(ver, str) else ""),
            files=[node.path],
        ))
    return out


# --- NuGet (deps.json) -----------------------------------------------------------------

_DEPS_FLAT = ("runtime", "native")  # deployed beside the application under their base name
_DEPS_KEEP = ("resources", "runtimeTargets")  # deployed under their relative path


def _deps_files(data: dict, key: str, app_dir: str, index: dict[str, Node]) -> list[str]:
    """The application-directory files a deps.json package contributed (its targets' runtime, native,
    resource and runtime-specific assets that exist in the image)."""
    found: set[str] = set()
    targets = data.get("targets")
    for tgt in (targets.values() if isinstance(targets, dict) else ()):
        entry = tgt.get(key) if isinstance(tgt, dict) else None
        if not isinstance(entry, dict):
            continue
        for kind in _DEPS_FLAT + _DEPS_KEEP:
            assets = entry.get(kind)
            for rel in (assets if isinstance(assets, dict) else ()):
                if not isinstance(rel, str) or ".." in rel.split("/"):
                    continue
                path = f"{app_dir}/{rel.rsplit('/', 1)[-1] if kind in _DEPS_FLAT else rel}"
                if path in index:
                    found.add(path)
    return sorted(found)


def _deps_json(view, node: Node, index: dict[str, Node]) -> list[Candidate]:
    data = _json_doc(view, node)
    libs = data.get("libraries") if isinstance(data, dict) else None
    if not isinstance(libs, dict):
        return []
    app_dir = node.path.rsplit("/", 1)[0]
    out: list[Candidate] = []
    for key in sorted(libs):
        info = libs[key]
        if not isinstance(info, dict) or info.get("type") != "package":
            continue  # "project" entries are the application itself
        name, sep, version = key.partition("/")
        name = name.strip()
        if not name or not sep:
            continue
        owned = _deps_files(data, key, app_dir, index)
        out.append(_candidate(
            name=name, version=version.strip() or None, purl_type="nuget", namespace=None, supplier=None,
            licenses=[], method="package-metadata:nuget-deps", location=node.path, quote=f'"{key}"',
            files=owned or [node.path], owns=bool(owned),
        ))
    return out


# --- npm lockfiles ---------------------------------------------------------------------

def _npm_lock(view, node: Node, index: dict[str, Node]) -> list[Candidate]:
    data = _json_doc(view, node)
    if not isinstance(data, dict):
        return []
    base = posixpath.dirname(node.path)
    out: list[Candidate] = []

    def add(rel_key: str, name: str, entry: dict) -> None:
        version = entry.get("version")
        if not isinstance(version, str) or not version.strip() or not name:
            return
        # node_modules/<name>/package.json in the image is reported by the npm detector: no duplicate
        if index.get(posixpath.join(base, rel_key, "package.json")) is not None:
            return
        c = _candidate(  # full "@scope/x" name, as the npm detector reports it
            name=name, version=version.strip(), purl_type="npm", namespace=None, supplier=None,
            licenses=_npm_license(entry), method="package-lock:npm", location=node.path,
            quote=f'"{rel_key}": "version": "{version.strip()}"', files=[node.path],
        )
        if entry.get("dev") is True:  # development-only: npm states it per entry
            c.properties["firmbom:scope"] = "dev"
        out.append(c)

    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2 and 3; the "" root entry is not a package
        for key in sorted(packages):
            entry = packages[key]
            if not key.startswith("node_modules/") or not isinstance(entry, dict):
                continue
            add(key, key.rsplit("node_modules/", 1)[1], entry)
        return out

    def walk(deps: dict, prefix: str) -> None:  # lockfileVersion 1: nested "dependencies"
        for name in sorted(deps):
            entry = deps[name]
            if not isinstance(entry, dict):
                continue
            rel = f"{prefix}node_modules/{name}"
            add(rel, name, entry)
            nested = entry.get("dependencies")
            if isinstance(nested, dict):
                walk(nested, rel + "/")

    deps = data.get("dependencies")
    if isinstance(deps, dict):
        walk(deps, "")
    return out


# --- pkg-config ------------------------------------------------------------------------

_PC_FIELD = re.compile(r"^(Name|Version|Libs)[ \t]*:(.*)", re.M)  # values are stripped by the reader
_PC_VAR = re.compile(r"^([A-Za-z_][\w.]*)[ \t]*=(.*)", re.M)
_PC_REF = re.compile(r"\$\{([A-Za-z_][\w.]*)\}")
# the licence header of a module file stating the project it belongs to (systemd's .pc files)
_PC_PART_OF = re.compile(r"^#\s*This file is part of ([A-Za-z][\w.+-]{1,40}?)\.?\s*$", re.M)


MAX_PC_VALUE = 4096  # variables that repeat each other would otherwise grow without bound


def _pc_expand(value: str, variables: dict[str, str]) -> str:
    for _ in range(6):  # Version: ${version} with version=1.2 defined above; libdir=${exec_prefix}/lib
        if len(value) > MAX_PC_VALUE:
            return ""
        if "${" not in value:
            break
        value = _PC_REF.sub(lambda m: variables.get(m.group(1), m.group(0)), value)
    return "" if "${" in value else value


# libraries of the C library and the compiler runtime: a module's Libs name them as what it links with
_PC_SYSTEM_LIBS = frozenset({"c", "m", "dl", "rt", "pthread", "util", "resolv", "crypt_r", "stdc++", "gcc", "gcc_s",
                             "atomic", "intl", "iconv", "nsl", "anl"})
_PC_LIB = re.compile(r"(?:^|\s)-l(\S+)")


def _lib_dirs(paths: dict[str, Node]) -> dict[str, list[str]]:
    """Directory -> the lib*.so* / lib*.a files in it."""
    out: dict[str, list[str]] = {}
    for p, nd in paths.items():
        d, _, b = p.rpartition("/")
        if nd.kind == "file" and b.startswith("lib") and (".so" in b or b.endswith(".a")):
            out.setdefault(d, []).append(p)
    return out


def _pc_libraries(module: str, title: str, libs: str, libdir: str, node: Node,
                  lib_dirs: dict[str, list[str]]) -> list[str]:
    """The library files of the module itself: ``Libs: -L${libdir} -lcrypt`` in libxcrypt.pc names
    libcrypt.so.* and libcrypt.a in libdir. Libraries the module only links with (-lm, -lpthread, another
    project's -lz) are not its own: a -l name counts only when it is part of the module's name or title."""
    if not libdir.startswith("/") or not node.rel or not node.path.endswith(node.rel):
        return []
    prefix = node.path[: len(node.path) - len(node.rel)]
    names = {re.sub(r"[^a-z0-9]", "", x.lower()) for x in (module, title) if x}
    out: list[str] = []
    for lib in list(dict.fromkeys(_PC_LIB.findall(libs)))[:64]:
        n = re.sub(r"[^a-z0-9]", "", lib.lower())
        if lib in _PC_SYSTEM_LIBS or len(n) < 3 or not any(n in x for x in names):
            continue
        d = prefix + posixpath.normpath(libdir)
        pat = re.compile(re.escape(d + "/lib" + lib) + r"(?:\.so(?:\.\d+)*|\.a)$")
        out += sorted(p for p in lib_dirs.get(d, ()) if pat.match(p))
    return out


def _pkgconfig(view, node: Node, lib_dirs: dict[str, list[str]] | None = None) -> Candidate | None:
    """A pkg-config module, named by its file (``gio-2.0.pc`` is module ``gio-2.0``) as pkg-config itself
    does; the Name field is a display title. Reported only when no package owns the file: in an image with a
    package database the .pc files are build metadata of packages already listed. Its own libraries (Libs)
    are its files too."""
    text = _text(view, node)
    variables = {m.group(1): m.group(2).strip() for m in _PC_VAR.finditer(text)}
    vals: dict[str, str] = {}
    for m in _PC_FIELD.finditer(text):
        vals.setdefault(m.group(1), m.group(2).strip())
    module = posixpath.basename(node.path)[: -len(".pc")]
    if not module or "Name" not in vals:
        return None
    version = _pc_expand(vals.get("Version", ""), variables)
    libs = _pc_libraries(module, vals["Name"], _pc_expand(vals.get("Libs", ""), variables),
                         _pc_expand(variables.get("libdir", ""), variables), node, lib_dirs or {})
    # a module whose own header names the project it is part of (systemd's udev.pc and libudev.pc: "This file
    # is part of systemd.", Version 255) is that project's module: udev 255 is no release of udev
    part = _PC_PART_OF.search(text)
    project = part.group(1) if part and part.group(1).lower() != module.lower() else None
    c = _candidate(
        name=project or module, version=version or None, purl_type="generic", namespace=None, supplier=None, licenses=[],
        method="package-metadata:pkg-config", location=node.path,
        quote=f"Name: {vals['Name']}" + (f"\nVersion: {version}" if version else ""), files=[node.path, *libs],
    )
    c.properties["firmbom:only_if_unowned"] = "true"
    if project:
        c.properties["firmbom:pkg_config_module"] = module
    if vals["Name"] and vals["Name"] != module:
        c.properties["firmbom:pkg_config_name"] = vals["Name"][:120]
    return c


# --- LuaRocks --------------------------------------------------------------------------

_ROCK_MANIFEST = re.compile(r"(?:^|/)rocks[^/]*/([^/]+)/([^/]+)/rock_manifest$")
_ROCKSPEC_FILE = re.compile(r"^(.+)-([^-]+-\d+)\.rockspec$")
_ROCK_PACKAGE = re.compile(r"""^\s*package\s*=\s*["']([^"']+)["']""", re.M)
_ROCK_VERSION = re.compile(r"""^\s*version\s*=\s*["']([^"']+)["']""", re.M)


def _rock_manifest(view, node: Node) -> Candidate | None:
    m = _ROCK_MANIFEST.search(node.path)
    if m is None:
        return None
    name, version = m.group(1), m.group(2)
    return _candidate(
        name=name, version=version, purl_type="luarocks", namespace=None, supplier=None, licenses=[],
        method="package-metadata:luarocks", location=node.path, quote=f"{name} {version}", files=[node.path],
    )


def _rockspec(view, node: Node) -> Candidate | None:
    base = posixpath.basename(node.path)[: -len(".rockspec")]
    fm = _ROCKSPEC_FILE.match(base + ".rockspec")
    fname, fver = (fm.group(1), fm.group(2)) if fm else (base, None)
    text = _text(view, node)
    pm = _ROCK_PACKAGE.search(text)
    vm = _ROCK_VERSION.search(text)
    name = pm.group(1).strip() if pm else fname
    version = vm.group(1).strip() if vm else fver
    if not name:
        return None
    return _candidate(
        name=name, version=version, purl_type="luarocks", namespace=None, supplier=None, licenses=[],
        method="package-metadata:luarocks", location=node.path,
        quote=f'package = "{name}"' + (f'\nversion = "{version}"' if version else ""), files=[node.path],
    )


# --- Maven -----------------------------------------------------------------------------

def _maven_pom(view, node: Node, index: dict[str, Node]) -> Candidate | None:
    props = parse_kv(_text(view, node))
    group, artifact, version = props.get("groupId"), props.get("artifactId"), props.get("version")
    if not artifact:
        return None
    jar = _jar_of(node.path)
    files = []
    if jar and jar in index:
        files = [jar]
    return _candidate(
        name=artifact, version=version, purl_type="maven", namespace=group or None, supplier=None,
        licenses=[], method="package-metadata:maven-pom", location=node.path,
        quote=f"groupId={group or ''}\nartifactId={artifact}\nversion={version or ''}",
        files=files, owns=bool(files), ctype="library",
    )


def _manifest(view, node: Node, jar: str | None, index: dict[str, Node]) -> Candidate | None:
    paras = parse_paragraphs(_text(view, node))
    if not paras:
        return None
    head = paras[0]
    bsn = head.get("Bundle-SymbolicName", "").split(";")[0].strip()
    title = head.get("Implementation-Title", "").strip()
    version = head.get("Implementation-Version", "").strip() or head.get("Bundle-Version", "").strip() or None
    stem = posixpath.basename(jar)[:-4] if jar else ""
    name = bsn or title or stem
    if not name:
        return None
    if version is None and stem:  # "commons-io-2.11.0.jar" without version headers
        fname, fver = _stem_name_version(stem)
        if fver and fver[:1].isdigit() and "." in fver:
            version = fver
            if name == stem:
                name = fname
    namespace = None
    if bsn and name == bsn and "." in bsn:
        # an OSGi symbolic name that is the root package of a library the class table knows ("com.google.gson" in
        # gson-2.1.jar) names that library's Maven artifact, as its classes do (java_classes: gson)
        from .java_classes import _table
        entries, index = _table()
        i = index.get(bsn.replace(".", "/") + "/")
        if i is not None and entries[i].get("artifact"):
            name, namespace = entries[i]["artifact"], entries[i].get("group") or None
    if not (bsn or title or version or head.get("Implementation-Vendor")):
        return None  # a bare manifest (Manifest-Version, Created-By) says nothing the file name does not
    files = [jar] if jar and jar in index else []
    quote_keys = [k for k in ("Implementation-Title", "Implementation-Version", "Implementation-Vendor",
                              "Bundle-SymbolicName", "Bundle-Version") if head.get(k)]
    quote = "\n".join(f"{k}: {head[k]}" for k in quote_keys)
    return _candidate(
        name=name, version=version, purl_type="maven", namespace=namespace,
        supplier=head.get("Implementation-Vendor") or None, licenses=[],
        method="package-metadata:jar-manifest", location=node.path, quote=quote,
        files=files, owns=bool(files), ctype="library", confidence=0.8,
    )
