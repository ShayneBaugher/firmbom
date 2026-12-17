"""Releases the image states beside a component rather than in its code, for components already identified:

* a licence directory's file names (usr/share/license/firmware/opendoas-6.8.1.txt);
* a source directory in a configure argument or a build path recorded in its binaries
  ("--with-pcre=/src/pcre-8.20/", ".../BUILD/libpwquality-1.4.5/src/.libs");
* a vendor's package around it (mtk-wireless-tools 29-5 ships wireless-tools 29).

Each only gives a release to a component that has none; none of them adds a component. A statement that does
not name the component, or two statements that disagree, give nothing.
"""

from __future__ import annotations

import mmap
import re
from collections.abc import Iterator
from itertools import islice

from ...core.names import norm as _norm
from ...core.versions import upstream_version
from ...extract.identify import EXECUTABLE_FORMATS
from ...model import Evidence, Node
from ..comp import _Comp
from .unowned import _known_project_names

_NO_RELEASE_TYPES = frozenset({"cryptographic-asset", "firmware", "data", "device", "operating-system", "file"})

# --- licence directories ---------------------------------------------------------------
_LICENCE_DIR = re.compile(r"(?i)(?:^|/)(?:licen[cs]es?|legal|oss[-_]?licen[cs]es|open[-_]?source[-_]?licen[cs]es)/"
                          r"(?:[^/]+/)?[^/]+$")
_NOT_PACKAGE_DIRS = re.compile(r"(?i)/(?:common-licen[cs]es|spdx|node_modules)/")
_LICENCE_PREFIX = re.compile(r"(?i)^(?:licen[cs]e|copying|notice|copyright)[._-]")
_LICENCE_SUFFIX = re.compile(r"(?i)(?:\.(?:txt|lic|license|licence|md|html)$)|"
                             r"(?:[-_.](?:apache|l?gpl|mit|bsd|mpl|licen[cs]e|copying|copyright|notice)"
                             r"(?:[-_]?v?\d+(?:\.\d+)?\+?)?$)")
_PACKAGE_RELEASE = re.compile(r"^(?P<name>[A-Za-z][A-Za-z0-9+._-]{0,60}?)[-_]v?"
                              r"(?P<version>(?:\d{1,8}(?:\.\d+)+|20\d{6})(?:[-.]?[A-Za-z]+\d*|-\d+){0,4})$")
# words that name a licence as often as a program: "Apache-2.0" is a licence, "apache-2.4.57" a release
_LICENCE_WORDS = frozenset({"apache", "python", "php", "openldap", "ruby", "artistic", "gpl", "lgpl", "agpl", "gfdl",
                            "bsd", "mpl", "epl", "cddl", "eupl", "ofl", "afl", "osl", "zpl", "cecill", "cc", "ccby",
                            "ccbysa", "cc0", "mit", "sleepycat", "unicode", "w3c"})
MIN_MANIFEST = 3  # name-release files a directory holds before it reads as a list of the image's packages

# --- source directories ------------------------------------------------------------------
_SOURCE_PARENT = r"(?:BUILD|build|build-target|build_dir|builddir|work|src|thirdParty|third_party|thirdparty)"
MAX_PATH_FILES = 32
MAX_PATH_BYTES = 256 << 20
MAX_PATH_HITS = 64  # occurrences of "<name>-<digit>" looked at per file
MAX_PATH_STRING = 512

# --- vendor packages ----------------------------------------------------------------------
_ROLE_SUFFIX = re.compile(r"-(?:client|server|relay|control|daemon|utils|bin|cli)$")
MIN_VENDOR_PACKAGES = 3


def _licence_entry(path: str) -> tuple[str, str, str] | None:
    """(name, release, listing directory) a file of a licence directory states by its name, or its package
    directory's ("licenses/zlib-1.3.1/COPYING": listed in licenses/)."""
    parts = path.split("/")
    for i, part in enumerate((parts[-1], parts[-2] if len(parts) > 1 else "")):
        if i and not re.match(r"(?i)^(?:copying|licen[cs]e|notice|copyright)\b", parts[-1]):
            break  # a directory names the package only of the licence texts in it
        stem = part
        for _ in range(3):
            stem = _LICENCE_SUFFIX.sub("", stem)
        m = _PACKAGE_RELEASE.match(_LICENCE_PREFIX.sub("", stem))
        if m:
            name, version = m.group("name"), m.group("version")
            if _norm(name) in _LICENCE_WORDS and (version.count(".") < 2 or version.endswith(".0.0")):
                return None
            return name, version, "/".join(parts[:-1 - i])
    return None


def _names(comp: _Comp) -> set[str]:
    """The names a statement may call a component by."""
    names = {comp.name, *comp.other_names, comp.properties.get("firmbom:source_package") or ""}
    return {n for n in names if len(_norm(n)) >= 3}


def _source_dir_rx(name: str) -> re.Pattern[str]:
    n = re.escape(name)
    release = rf"(?<![\w.-]){n}-(\d+(?:\.\d+){{1,3}}[a-z]?)"
    return re.compile(rf"(?i)(?:--with-{n}(?:-src)?=[^\s'\"]*?{release}(?=$|[/\s'\"])"
                      rf"|(?:^|/){_SOURCE_PARENT}/(?:[\w.+~-]+/){{0,3}}?{release}(?=/))")


def _release_like(v: str) -> bool:
    """"8.20" and "1.4.5" are releases; "2.0" in a path is an interface series."""
    return v.count(".") >= 2 or not v.endswith(".0")


class StatedReleases:
    """`Composer` methods that give a versionless component the release stated beside it."""

    def _stated_releases(self) -> None:
        self._vendor_package_releases()
        self._source_dir_releases()
        self._licence_name_releases()

    def _versionless(self) -> Iterator[_Comp]:
        for key in sorted(self.comps):
            comp = self.comps[key]
            if not comp.version and comp.type not in _NO_RELEASE_TYPES:
                yield comp

    def _state_release(self, comp: _Comp, version: str, method: str, detail: str, where: str, quote: str,
                       confidence: float) -> None:
        comp.version = version
        comp.properties["firmbom:version_basis"] = detail
        comp.evidence.append(Evidence(method, detail, where, quote[:200], confidence))

    # ------------------------------------------------------------- licence directories
    def _licence_manifest(self) -> dict[str, dict[str, str]]:
        """Normalized name -> {release: file} from the licence directories that list packages by release."""
        by_dir: dict[str, list[tuple[str, str, str]]] = {}
        for n in self.view.files():
            rel = n.rel or ""
            if not _LICENCE_DIR.search(rel) or _NOT_PACKAGE_DIRS.search(rel):
                continue
            entry = _licence_entry(rel)
            if entry:
                name, version, parent = entry
                by_dir.setdefault(f"{n.root}:{parent}", []).append((name, version, n.path))
        out: dict[str, dict[str, str]] = {}
        for entries in by_dir.values():
            if len({(name, v) for name, v, _ in entries}) < MIN_MANIFEST:
                continue
            for name, version, path in entries:
                out.setdefault(_norm(name), {}).setdefault(version, path)
        return out

    def _licence_name_releases(self) -> None:
        manifest = self._licence_manifest()
        if not manifest:
            return
        # a listed release describes the copy that has one: another, versionless copy may be of any release
        versioned = {_norm(n) for c in self.comps.values() if c.version for n in _names(c)}
        for comp in list(self._versionless()):
            keys = {_norm(n) for n in _names(comp)}
            if keys & versioned:
                continue
            found = {v: path for k in keys for v, path in manifest.get(k, {}).items()}
            if len(found) == 1:
                version, path = next(iter(found.items()))
                self._state_release(comp, version, "license:file-name", "named by the package's licence file",
                                    path, path.rsplit("/", 1)[-1], 0.6)

    # ------------------------------------------------------------- source directories
    def _dependents(self) -> dict[str, list[str]]:
        """Soname -> the executables that need it."""
        out: dict[str, list[str]] = {}
        for path, n in self.nodes_by_path.items():
            if n.fmt == "elf":
                for so in (self.facts.elf(n) or {}).get("needed") or ():
                    out.setdefault(so, []).append(path)
        return out

    def _source_dir_releases(self) -> None:
        dependents: dict[str, list[str]] | None = None
        for comp in list(self._versionless()):
            names = sorted(_names(comp))
            if not names:
                continue
            files = [(f, False) for f in sorted(comp.files)]
            sonames = {(self.facts.elf(n) or {}).get("soname") for f in comp.files
                       if (n := self.nodes_by_path.get(f)) is not None and n.fmt == "elf"} - {None, ""}
            if sonames:
                # a program that links the library may record the directory it was built in (libtool's
                # run path ".../libfoo-1.2.3/src/.libs")
                if dependents is None:
                    dependents = self._dependents()
                files += [(f, True) for so in sorted(sonames) for f in sorted(dependents.get(so, ()))]
            found = self._source_dir_hits(files[:MAX_PATH_FILES], names)
            if len(found) == 1:
                version, (path, quote) = next(iter(found.items()))
                self._state_release(comp, version, "build-path", "source directory recorded in a binary", path,
                                    quote, 0.7)

    def _source_dir_hits(self, files: list[tuple[str, bool]], names: list[str]) -> dict[str, tuple[str, str]]:
        """{release: (file, string)} of the source directories named for one of ``names`` in ``files``; in a file
        that only links the library (the flag), only its libtool build directory counts."""
        found: dict[str, tuple[str, str]] = {}
        for f, linked in files:
            node = self.nodes_by_path.get(f)
            if node is None or node.fmt not in EXECUTABLE_FORMATS or not 0 < (node.size or 0) <= MAX_PATH_BYTES:
                continue
            for s in self._strings_naming(node, names):
                low = s.lower()
                # (an include directory says what was included, a crate registry names Rust crates)
                if (linked and "/.libs" not in s) or "/include/" in low or "/registry/" in low:
                    continue
                for name in names:
                    for m in _source_dir_rx(name).finditer(s):
                        version = m.group(1) or m.group(2)
                        if _release_like(version):
                            found.setdefault(version, (f, s))
        return found

    def _strings_naming(self, node: Node, names: list[str]) -> list[str]:
        """The C strings of a file that hold "<name>-<digit>" for one of ``names``."""
        rx = re.compile(rb"(?i)(?:" + b"|".join(re.escape(n.encode()) for n in names) + rb")-\d")
        out: dict[str, None] = {}
        try:
            with open(self.view.blob_path(node), "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
                for m in islice(rx.finditer(data), MAX_PATH_HITS):
                    lo = max(0, m.start() - MAX_PATH_STRING)
                    start = data.rfind(b"\x00", lo, m.start())
                    end = data.find(b"\x00", m.end(), m.end() + MAX_PATH_STRING)
                    raw = data[lo if start < 0 else start + 1:m.end() + MAX_PATH_STRING if end < 0 else end]
                    out.setdefault(raw.decode("latin-1"), None)
        except (OSError, ValueError):
            return []
        return list(out)

    # ------------------------------------------------------------- vendor packages
    def _vendor_package_releases(self) -> None:
        """A component inside a vendor's own build of it ("mtk-wireless-tools", "cameo-radvd-server") takes that
        package's upstream release: the prefix is a vendor's when several packages carry it and it names no
        project (not "php7-mod-curl", "python-yaml", a kmod)."""
        prefixes: dict[str, int] = {}
        for comp in self.comps.values():
            if "-" in comp.name and self._from_database(comp):
                prefixes[comp.name.split("-", 1)[0].lower()] = prefixes.get(comp.name.split("-", 1)[0].lower(), 0) + 1
        known = _known_project_names()
        vendors = {p for p, count in prefixes.items() if count >= MIN_VENDOR_PACKAGES and p != "kmod"
                   and _norm(p) not in known and _norm(p.rstrip("0123456789.")) not in known}
        if not vendors:
            return
        for comp in list(self._versionless()):
            want = _norm(comp.name)
            owners = [self.comps.get(self.file_owner.get(f)) for f in sorted(comp.files)]
            if len(want) < 4 or not owners or any(o is None or o is comp or not o.version or
                                                  not self._from_database(o) for o in owners):
                continue
            releases = set()
            for owner in owners:
                prefix, _, rest = owner.name.lower().partition("-")
                if prefix not in vendors or want not in (_norm(rest), _norm(_ROLE_SUFFIX.sub("", rest))):
                    break
                releases.add(upstream_version(owner.version))
            else:
                version = releases.pop() if len(releases) == 1 else ""
                if "." in version or (version.isdigit() and len(version) >= 2):  # not a packaging count ("1")
                    owner = owners[0]
                    self._state_release(comp, version, "package:vendor-build",
                                        f"release of the vendor package {owner.name} that ships it",
                                        sorted(comp.files)[0], f"{owner.name} {owner.version}", 0.6)

    @staticmethod
    def _from_database(comp: _Comp) -> bool:
        return any(e.method.startswith("package-db:") for e in comp.evidence)
