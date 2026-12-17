"""Distribution package versions of composed components, read without a package database.

Two sources, applied after composition to the components that own ELF files:

* Debian family: every binary package ships ``/usr/share/doc/<package>/changelog.Debian.gz`` (a binNMU also
  ``changelog.Debian.<arch>.gz``; a native package ``changelog.gz``). Its first line,
  ``<source> (<version>) <distribution>; urgency=...``, names the source package and the exact version of the
  package that was built. A file is linked to its binary package's doc directory by

  a. the library package name Debian Policy derives from the SONAME (libfoo.so.1 -> libfoo1, libfoo-2.5.so.0 ->
     libfoo-2.5-0, libfoo2.so.1 -> libfoo2-1, and the 64-bit time_t transition's ``t64`` variants),
  b. the binary package dwz named the file's shared debug file after (.gnu_debugaltlink
     ``/usr/lib/debug/.dwz/<triplet>/<package>.debug``), or the program's own file name when a doc directory has
     that name (/usr/bin/dash -> dash),

  and a component with no linked file by its own name (a doc directory of that name, or changelogs whose source
  package has that name and one version).

  The changelog version becomes the version of a component that has none; a component whose own version agrees
  keeps it (``firmbom:distro_version`` records the package version); a disagreeing version is replaced only when
  the component's own symbol versions already contradict it (``firmbom:version_conflict``) and the changelog's
  release satisfies them, otherwise the disagreement is recorded as a property. An identified project is linked
  only to changelogs of a related source or binary package name (a bundled copy in another package's files is not
  that package's release); a group of unattributed files takes their package's version. The component keeps its name and
  CPE (keyed on the upstream release); it gains a ``pkg:deb`` purl naming the binary package and the source package
  property, so vulnerability matching uses the distribution's security tracker as for a package database.

* RPM builds: every ELF file carries ``.gnu_debuglink`` ``<file>-<version>-<release>.<arch>.debug``. A component
  without a version whose owned ELF files agree on one version takes it; the releases are kept as a property.

Doc directories are indexed once per filesystem; only the first line of each changelog is decompressed.
"""

from __future__ import annotations

import logging
import posixpath
import re
import zlib
from collections import Counter
from typing import Any, Iterable

from ..core.clean import utf8
from ..model import Evidence

log = logging.getLogger("firmbom.distro_versions")

DOC = "/usr/share/doc"
_CHANGELOG_HEAD = re.compile(r"^([a-z0-9][a-z0-9+.\-]*) \(([0-9A-Za-z.+~:\-]+)\) ([^;()]*);\s*urgency=", re.I)
_ARCH_CHANGELOG = re.compile(r"^changelog\.Debian\.([a-z0-9\-]+)\.gz$")
_UPSTREAM_NAME = re.compile(rb"^Upstream-Name:[ \t]*(\S[^\r\n]*)", re.M)
_UPSTREAM_SOURCE = re.compile(rb"^Source:[ \t]*(\S[^\r\n]*)", re.M)
# the copyright template's unfilled field (debhelper's dh_make writes these)
_PLACEHOLDER_NAMES = {"package", "<package>", "<name>", "name", "upstream", "#upstream_name#"}
_DWZ_PACKAGE = re.compile(r"/usr/lib/debug/\.dwz/[^/]+/([a-z0-9][a-z0-9+.\-]+)\.debug$")
# a Perl XS module's shared object: perl5/<version>/auto/<Module path>/<last part>.so
_PERL_XS = re.compile(r"/perl5?/(?:[\d.]+/)?(?:vendor_perl/|site_perl/)?auto/((?:[A-Za-z]\w*/)*[A-Za-z]\w*)/(\w+)\.so$")
_EXEC_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/games/", "/usr/libexec/")
_SKIP_TYPES = frozenset({"cryptographic-asset", "operating-system", "file", "data", "device"})
# dpkg architecture of the multiarch library directory
_TRIPLETS = {"x86_64-linux-gnu": "amd64", "i386-linux-gnu": "i386", "aarch64-linux-gnu": "arm64",
             "arm-linux-gnueabihf": "armhf", "arm-linux-gnueabi": "armel", "powerpc64le-linux-gnu": "ppc64el",
             "s390x-linux-gnu": "s390x", "riscv64-linux-gnu": "riscv64", "mips64el-linux-gnuabi64": "mips64el",
             "mipsel-linux-gnu": "mipsel", "loongarch64-linux-gnu": "loong64"}
_RPM_ARCHES = frozenset({"x86_64", "aarch64", "i386", "i586", "i686", "armv7hl", "armv7hnl", "armv6hl", "ppc64le",
                         "ppc64", "s390x", "riscv64", "noarch", "loongarch64", "mips64el", "ia64", "x86_64_v2"})
_RPM_FIELD = re.compile(r"^[0-9A-Za-z._+~^]+$")
_HEAD_BYTES = 64 << 10


# ---- parsers -------------------------------------------------------------------------------------------

def changelog_head(line: str) -> tuple[str, str, str] | None:
    """(source, version, distribution) of a Debian changelog's first line, or None."""
    m = _CHANGELOG_HEAD.match(line.strip())
    if not m:
        return None
    return m.group(1).lower(), m.group(2), m.group(3).strip()


def gzip_first_line(data: bytes, cap: int = 4096) -> str | None:
    """First line of a gzip stream from its leading bytes (the rest of the file is not needed)."""
    try:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = d.decompress(data, cap)
    except zlib.error:
        return None
    if not out:
        return None
    return out.split(b"\n", 1)[0].decode("utf-8", "replace")


def policy_package_names(soname: str) -> list[str]:
    """Binary package names Debian Policy 8.1 gives a shared library of SONAME ``soname``: the library name with
    the SONAME version appended (a hyphen between them when the name ends in a digit), then the t64 variants and the
    "g" names of the 2005 C++ ABI transition that some libraries kept (libpam.so.0 -> libpam0g).
    libfoo.so.1 -> libfoo1; libfoo-2.5.so.0 -> libfoo-2.5-0 (and libfoo2.5-0, the form glib uses);
    libfoo2.so.1 -> libfoo2-1; libfoo-1.2.so -> libfoo-1.2."""
    base = posixpath.basename(soname or "").strip()
    m = re.match(r"^(lib[A-Za-z0-9_+.\-]*?)\.so(?:\.([0-9][0-9A-Za-z.]*))?$", base)
    if not m:
        return []
    stem, ver = m.group(1).lower().replace("_", "-"), m.group(2) or ""
    stems = [stem]
    collapsed = re.sub(r"-(\d[\d.]*)$", r"\1", stem)
    if collapsed != stem:
        stems.append(collapsed)
    out: list[str] = []
    for s in stems:
        name = (s + ("-" if s[-1].isdigit() else "") + ver) if ver else s
        # "g": the names the C++ ABI transition of 2005 gave libraries, kept since (libpam.so.0 is libpam0g)
        for n in (name, name + "t64") + ((name + "g",) if ver else ()):
            if n not in out:
                out.append(n)
    return out


def _sonames_of_file(base: str) -> list[str]:
    """SONAME candidates from a library's real file name when its SONAME is not known: libfoo.so.1.2.3 ->
    libfoo.so.1, libfoo.so.1.2, libfoo.so.1.2.3."""
    m = re.match(r"^(lib.+?\.so)((?:\.\d+)+)$", base)
    if not m:
        return []
    parts = m.group(2).lstrip(".").split(".")
    return [m.group(1) + "." + ".".join(parts[:i]) for i in range(1, len(parts) + 1)]


def parse_rpm_debuglink(link: str | None, basename: str | None = None) -> tuple[str, str, str] | None:
    """(version, release, arch) of an RPM build's .gnu_debuglink ``<file>-<version>-<release>.<arch>.debug``.
    RPM forbids '-' in version and release, so the file name (which may hold '-' and digits) is the prefix: the
    known basename anchors it, else the two last '-' separate the fields."""
    if not link or not link.endswith(".debug") or "/" in link:
        return None
    stem = link[:-len(".debug")]
    head, _, arch = stem.rpartition(".")
    if arch not in _RPM_ARCHES or not head:
        return None
    if basename and head.startswith(basename + "-"):
        rest = head[len(basename) + 1:]
        if rest.count("-") != 1:
            return None
        version, release = rest.split("-")
    else:
        parts = head.rsplit("-", 2)
        if len(parts) != 3 or not parts[0]:
            return None
        _, version, release = parts
    if not (_RPM_FIELD.match(version) and _RPM_FIELD.match(release)) or not re.search(r"\d", version) \
            or not version[0].isalnum():
        return None
    return version, release, arch


def debian_upstream(v: str) -> str:
    """Upstream release of a Debian version: epoch and Debian revision dropped, then a repack marker
    ('+dfsg', '+ds', '~repack'); '+really<X>' gives X. '1:3.0.9-1' -> '3.0.9'."""
    v = v.split(":", 1)[1] if re.match(r"^\d+:", v) else v
    if "-" in v:
        v = v.rsplit("-", 1)[0]
    m = re.search(r"\+really([0-9][^+~]*)", v)
    if m:
        return m.group(1)
    v = re.sub(r"[+~.](?:dfsg|ds|repack)\d*.*$", "", v, flags=re.I)
    return v


def _num_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v.split("-", 1)[0])[:6])


def _key(name: str | None) -> str:
    n = (name or "").strip().lower().replace("_", "-").replace(".", "-")
    if n.startswith("lib") and len(n) > 4:
        n = n[3:]
    return re.sub(r"-?\d+(-\d+)*(t64)?$", "", n)


def _tokens(k: str) -> list[str]:
    return [t for t in (re.sub(r"\d+$", "", x) for x in k.split("-")) if t]


def _sub(short: list[str], long_: list[str]) -> bool:
    """``short`` is a contiguous run of ``long_``'s tokens."""
    n = len(short)
    return 0 < n <= len(long_) and any(long_[i:i + n] == short for i in range(len(long_) - n + 1))


def related(comp_name: str, *names: str | None) -> bool:
    """Whether a component name and a source/binary package name speak of the same project: equal after the
    usual normalisation, one a '-'-bounded part of the other (xz / xz-utils, linux-pam / pam), or aliases."""
    a = _key(comp_name)
    if not a:
        return False
    try:
        from ..core.names import ALIASES, base_name as _base
        aliases = {_base(x) for x in ALIASES.get(comp_name, set()) | ALIASES.get(comp_name.lower(), set())}
    except Exception:  # noqa: BLE001
        _base, aliases = None, set()
    ta = _tokens(a)
    for n in names:
        b = _key(n)
        if not b:
            continue
        tb = _tokens(b)
        if a == b or _sub(ta, tb) or _sub(tb, ta):
            return True
        short, long_ = sorted((a, b), key=len)
        if len(short) >= 4 and long_.startswith(short) and "-" not in short:
            return True  # an abbreviated library name: libonig / oniguruma
        if _base is not None and _base(n) in aliases:
            return True
    return False


# ---- doc directory index -------------------------------------------------------------------------------

class DocIndex:
    """/usr/share/doc of one filesystem: entries, symlinks between them and the changelog file names."""

    def __init__(self, root: Any):
        self.root = root
        self.entries: dict[str, Any] = {}
        self.changelogs: dict[str, list[str]] = {}
        pre = DOC + "/"
        for p, n in root.nodes():
            if not p.startswith(pre):
                continue
            parts = p[len(pre):].split("/")
            if len(parts) == 1 and parts[0]:
                self.entries[parts[0]] = n
            elif len(parts) == 2 and parts[1].startswith("changelog") and parts[1].endswith(".gz"):
                self.changelogs.setdefault(parts[0], []).append(parts[1])
        self.debian = any(f.startswith("changelog.Debian") for fs in self.changelogs.values() for f in fs)
        self._heads: dict[str, tuple[str, str, str, str] | None] = {}
        self.arch = self._arch() if self.debian else None

    def _arch(self) -> str | None:
        arches = Counter(m.group(1) for fs in self.changelogs.values() for f in fs
                         if (m := _ARCH_CHANGELOG.match(f)))
        if arches:
            top, n = arches.most_common(1)[0]
            if n * 2 > sum(arches.values()):
                return top
        found = {a for t, a in _TRIPLETS.items() if self.root.lget(f"/usr/lib/{t}") is not None}
        return found.pop() if len(found) == 1 else None

    def resolve(self, name: str) -> str | None:
        """The doc directory a package name leads to (symlinked doc directories followed within /usr/share/doc)."""
        seen = set()
        while name in self.entries and name not in seen:
            seen.add(name)
            n = self.entries[name]
            if n.kind != "symlink":
                return name if n.kind == "dir" or name in self.changelogs else None
            tgt = posixpath.normpath(posixpath.join(DOC, n.link_target or ""))
            if posixpath.dirname(tgt) != DOC:
                return None
            name = posixpath.basename(tgt)
        return None

    def head(self, package: str) -> tuple[str, str, str, str] | None:
        """(source, version, changelog path, first line) for a binary package's doc directory, or None."""
        d = self.resolve(package)
        if d is None:
            return None
        if d not in self._heads:
            self._heads[d] = self._read_head(d)
        return self._heads[d]

    def _read_head(self, d: str) -> tuple[str, str, str, str] | None:
        files = self.changelogs.get(d) or []
        arch_specific = sorted(f for f in files if _ARCH_CHANGELOG.match(f))
        if self.arch:
            arch_specific.sort(key=lambda f: f != f"changelog.Debian.{self.arch}.gz")
        order = arch_specific + [f for f in ("changelog.Debian.gz", "changelog.gz") if f in files]
        for f in order:
            path = f"{DOC}/{d}/{f}"
            try:
                data = self.root.read(path, _HEAD_BYTES)
            except Exception:  # noqa: BLE001
                data = None
            line = gzip_first_line(data) if data else None
            h = changelog_head(line) if line else None
            if h:
                if self._copyright_disowns(d, h[0]):
                    return None
                return h[0], h[1], path, line.strip()[:200]
        return None

    def _copyright_disowns(self, d: str, source: str) -> bool:
        """The doc directory's own machine-readable copyright names another upstream project than the changelog's
        source package (Upstream-Name: acmeutil beside "acmeother (5.0-1)"): the directory is inconsistent and
        its changelog is not taken. A name of several words ("GNU C Library") is not compared."""
        try:
            data = self.root.read(f"{DOC}/{d}/copyright", 4096)
        except Exception:  # noqa: BLE001
            return False
        if not data or not data.startswith(b"Format:"):
            return False
        m = _UPSTREAM_NAME.search(data)
        if m is None:
            return False
        name = m.group(1).decode("utf-8", "replace").strip()
        if not name or " " in name or name.lower() in _PLACEHOLDER_NAMES:
            return False
        if related(name, source) or related(source, name):
            return False
        # a Source: URL naming the package's source ("Upstream-Name: package" left from the template beside
        # "Source: https://sourceforge.net/projects/libtirpc/") owns the directory
        s = _UPSTREAM_SOURCE.search(data)
        return not (s and source.lower().encode() in s.group(1).lower())

    def all_heads(self) -> dict[str, tuple[str, str, str, str]]:
        out = {}
        for name in sorted(set(self.entries) | set(self.changelogs)):
            h = self.head(name)
            if h:
                out[name] = h
        return out


# ---- application ---------------------------------------------------------------------------------------

class _Roots:
    """Maps a node to its filesystem root and caches the doc index and distribution id of each root."""

    def __init__(self, view: Any):
        self.roots = list(getattr(view, "fs_roots", []) or [])
        self._docs: dict[int, DocIndex | None] = {}
        self._ns: dict[int, str | None] = {}

    def root_of(self, n: Any) -> tuple[Any, str] | None:
        best = None
        for r in self.roots:
            if r.container.id != n.root or n.rel is None:
                continue
            if r.prefix and not (n.rel == r.prefix or n.rel.startswith(r.prefix + "/")):
                continue
            if best is None or len(r.prefix) > len(best.prefix):
                best = r
        if best is None:
            return None
        return best, n.rel[len(best.prefix):] or "/"

    def docs(self, r: Any) -> DocIndex | None:
        k = id(r)
        if k not in self._docs:
            try:
                idx = DocIndex(r)
                self._docs[k] = idx if idx.debian else None
            except Exception:  # noqa: BLE001
                log.debug("doc index of %s failed", getattr(r, "label", r), exc_info=True)
                self._docs[k] = None
        return self._docs[k]

    def namespace(self, r: Any) -> str:
        k = id(r)
        if k not in self._ns:
            from .detectors._util import os_id
            try:
                self._ns[k] = os_id(r)
            except Exception:  # noqa: BLE001
                self._ns[k] = None
        return self._ns[k] or "debian"


def _owned_elves(comp: Any, file_owner: dict, nodes_by_path: dict) -> list[Any]:
    out = []
    for f in sorted(comp.files):
        k = file_owner.get(f)
        if k != comp.key and (k is not None or comp.embedded_in):
            continue  # another component's file (an embedded copy's host file is never the copy's)
        n = nodes_by_path.get(f)
        if n is not None and n.kind == "file" and n.fmt == "elf":
            out.append(n)
    return out


def _file_packages(n: Any, rel: str, ef: dict, idx: DocIndex) -> list[tuple[str, str]]:
    """(binary package, how) candidates for one ELF file, best first."""
    base = posixpath.basename(rel)
    out: list[tuple[str, str]] = []
    sonames = [ef["soname"]] if ef.get("soname") else _sonames_of_file(base)
    for so in sonames:
        for p in policy_package_names(so):
            out.append((p, f"library package name of SONAME {so} (Debian Policy)"))
    m = _DWZ_PACKAGE.search(ef.get("debugaltlink") or "")
    if m:
        out.append((m.group(1), "binary package named by the dwz debug link"))
    if rel.startswith(_EXEC_DIRS) and base in idx.entries:
        out.append((base, "doc directory named after the program"))
    mods = _PERL_XS.search(rel)
    if mods and mods.group(2) == mods.group(1).rsplit("/", 1)[-1]:
        # a Perl XS module (auto/Text/CharWidth/CharWidth.so is Text::CharWidth): the Debian Perl Policy names
        # its package lib<module, "::" as "-", lower case>-perl (libtext-charwidth-perl)
        out.append((f"lib{mods.group(1).replace('/', '-').lower()}-perl",
                    f"Perl module package name of {mods.group(1).replace('/', '::')} (Debian Perl Policy)"))
    return out


def _version_bump_ok(new_up: str, comp: Any) -> bool:
    """A changelog release may replace a component's version only when the component's symbol versions already
    contradict that version and the changelog's release satisfies them, or when the component's own fingerprint
    candidates hold the changelog's release and not the component's version (two sources against one), or when no file of the`n    component states its version (inferred from the project's other sightings)."""
    if comp.properties.get("firmbom:version_basis") == "inferred-from-sibling-file":
        # the version no file of the component states, taken from the project's other sightings (the system
        # compiler's gcc 11.4.0 for libgcc_s from gcc-12 on Ubuntu 22.04 arm64): the changelog of the files' own
        # binary package says more
        floor = comp.properties.get("firmbom:version_floor")
        return not floor or _num_tuple(new_up) >= _num_tuple(floor)
    possible = [v.strip() for v in (comp.properties.get("firmbom:possible_versions") or "").split(",") if v.strip()]
    if possible and new_up in possible and comp.version not in possible:
        return True
    if not comp.properties.get("firmbom:version_conflict"):
        return False
    floor = comp.properties.get("firmbom:version_floor")
    return bool(floor) and _num_tuple(new_up) >= _num_tuple(floor)


def _apply_debian(comp: Any, hits: list[tuple[str, str, str, str, str, str]], ns: str, arch: str | None,
                  route: str) -> str | None:
    """Set the component's distribution version from changelog hits (file, package, how, source, version, line,
    path); returns what was done ("filled", "confirmed", "replaced", "conflict", "ambiguous") or None."""
    from ..core.versions import versions_agree
    versions = Counter(h[4] for h in hits)
    if len({re.sub(r"\+b\d+$", "", v) for v in versions}) > 1:
        # several package versions: the ones of the component's own project, if they are one
        own = [h for h in hits if related(comp.name, h[3], h[1])]
        if own and len({re.sub(r"\+b\d+$", "", h[4]) for h in own}) == 1:
            hits = own
            versions = Counter(h[4] for h in hits)
        else:
            comp.properties["firmbom:distro_versions_seen"] = ", ".join(
                f"{v} ({', '.join(sorted({h[1] for h in hits if h[4] == v})[:3])})" for v in sorted(versions))[:500]
            return "ambiguous"
    version = max(versions, key=lambda v: (versions[v], len(v), v))
    chosen = [h for h in hits if h[4] == version]
    source = Counter(h[3] for h in chosen).most_common(1)[0][0]
    pkgs = Counter(h[1] for h in chosen)
    package = max(pkgs, key=lambda p: (pkgs[p], p == comp.name, -len(p), p))
    up = debian_upstream(version)
    identified = comp.properties.get("firmbom:origin_basis") != "unattributed-binaries"
    if identified and not related(comp.name, source, *pkgs):
        # an identified project in files of another source package (a bundled copy, a wrong identification):
        # the package's release is not the project's
        comp.properties["firmbom:distro_package_of_files"] = f"{package} {version} (source {source})"
        return "conflict"
    old = comp.version
    action = "filled"
    if old:
        if versions_agree(old, up) or versions_agree(old, version):
            action = "confirmed"
        elif _version_bump_ok(up, comp):
            action = "replaced"
        else:
            comp.properties["firmbom:distro_version_conflict"] = (
                f"Debian changelog of {package} states {version} (source {source}); the component states {old}")
            return "conflict"
    path, line = chosen[0][6], chosen[0][5]
    if action == "replaced":
        why = comp.properties.pop("firmbom:version_conflict", None) or (
            "no file of the component states it: inferred from the project's other sightings"
            if comp.properties.get("firmbom:version_basis") == "inferred-from-sibling-file" else
            f"not among the fingerprint candidates {comp.properties.get('firmbom:possible_versions')}")
        comp.properties["firmbom:superseded_version"] = f"{old} ({why})"
        comp.properties["firmbom:upstream_version"] = up
    elif action == "confirmed":
        # the component's own statement of the release stays its version (it may be more precise: ncurses'
        # patch date); the package version is recorded and keys the purl
        comp.properties.setdefault("firmbom:upstream_version", old)
    else:
        comp.properties["firmbom:upstream_version"] = up
    if action != "confirmed":
        comp.version = version
        comp.properties["firmbom:version_basis"] = f"distribution changelog ({route})"
    comp.properties["firmbom:distro_version"] = version
    comp.properties["firmbom:source_package"] = source
    comp.properties["firmbom:distro_packages"] = ", ".join(sorted(pkgs)[:20])
    comp.properties["firmbom:purl"] = f"pkg:deb/{_pq(ns)}/{_pq(package)}@{_pq(version)}" + (
        f"?arch={_pq(arch)}" if arch else "")
    comp.evidence.append(Evidence(
        "distro-changelog",
        f"first entry of the Debian changelog of binary package {package} ({chosen[0][2]}): source {source}, "
        f"version {version}", location=path, quote=line, confidence=0.85))
    return action


def _apply_ubuntu_index(comp: Any, elves: list[Any], roots: "_Roots", facts: Any) -> bool:
    """Give an unversioned component the version of its files' binary package (named by their dwz debug links, all
    one package) when the image is an Ubuntu release that has only ever shipped one version of that package
    (ubuntu_index). True when the version was set."""
    from . import ubuntu_index
    from .detectors._util import os_release
    pkgs, root = set(), None
    for n in elves:
        rr = roots.root_of(n)
        m = _DWZ_PACKAGE.search((facts.elf(n) or {}).get("debugaltlink") or "")
        if rr is None or not m:
            return False  # every file must name its package
        pkgs.add(m.group(1))
        root = root or rr[0]
    if len(pkgs) != 1 or root is None:
        return False
    osr = os_release(root)
    if (osr.get("ID") or "").lower() != "ubuntu" or not osr.get("VERSION_ID"):
        return False
    package = next(iter(pkgs))
    hit = ubuntu_index.lookup(osr["VERSION_ID"], package)
    if hit is None:
        return False
    version, source = hit
    identified = comp.properties.get("firmbom:origin_basis") != "unattributed-binaries"
    if identified and not related(comp.name, source, package):
        comp.properties["firmbom:distro_package_of_files"] = f"{package} {version} (source {source})"
        return False
    comp.version = version
    comp.properties["firmbom:version_basis"] = f"Ubuntu {osr['VERSION_ID']} package list (the only version shipped)"
    comp.properties["firmbom:upstream_version"] = debian_upstream(version)
    comp.properties["firmbom:distro_version"] = version
    comp.properties["firmbom:source_package"] = source
    comp.properties["firmbom:distro_packages"] = package
    comp.properties["firmbom:purl"] = f"pkg:deb/ubuntu/{_pq(package)}@{_pq(version)}"
    comp.evidence.append(Evidence(
        "distro-index", f"binary package {package} (named by the files' dwz debug links) is listed in only one version "
        f"across Ubuntu {osr['VERSION_ID']}'s suites: {version}, source {source}",
        location=elves[0].path, quote=f"Package: {package}\nVersion: {version}", confidence=ubuntu_index.CONFIDENCE))
    return True


_PURL_SAFE = re.compile(r"[^A-Za-z0-9.\-_~]")


def _pq(s: str) -> str:
    return _PURL_SAFE.sub(lambda m: "%" + "%".join(f"{b:02X}" for b in utf8(m.group(0))), s)


def apply(composer: Any, comps: Iterable[Any]) -> dict[str, int]:
    """Fill or confirm component versions from Debian changelogs and RPM debug links (module docstring).
    ``composer`` gives ``view``, ``facts``, ``file_owner`` and ``nodes_by_path``. Never raises."""
    stats: Counter = Counter()
    try:
        _apply(composer, list(comps), stats)
    except Exception:  # noqa: BLE001
        log.exception("distribution versions failed")
        stats["error"] += 1
    return dict(stats)


def _eligible(c: Any) -> bool:
    if c.type in _SKIP_TYPES:
        return False  # (a copy embedded in another file is never linked by that file: only owned files count)
    if (c.purl_type or "generic").lower() not in ("generic",) or c.properties.get("firmbom:purl"):
        return False  # a package database or ecosystem identity already names it
    return True


def _apply(composer: Any, comps: list[Any], stats: Counter) -> None:
    roots = _Roots(composer.view)
    facts, file_owner, nodes = composer.facts, composer.file_owner, composer.nodes_by_path
    all_heads: dict[int, dict[str, tuple]] = {}
    for c in comps:
        if not _eligible(c):
            continue
        elves = _owned_elves(c, file_owner, nodes)
        # --- Debian changelogs: (file, package, how, source, version, first line, changelog path) per file
        hits = []
        idx = r = None
        for n in elves:
            rr = roots.root_of(n)
            i_ = roots.docs(rr[0]) if rr else None
            if i_ is None:
                continue
            if idx is None:
                r, idx = rr[0], i_
            ef = facts.elf(n) or {}
            for pkg, how in _file_packages(n, rr[1], ef, i_):
                h = i_.head(pkg)
                if h:
                    hits.append((n.path, pkg, how, h[0], h[1], h[3], rr[0].label + h[2]))
                    break
        route = "doc directory of the files' binary package"
        if not hits and idx is not None and not c.version:
            for nm in (c.name, "lib" + c.name, c.properties.get("firmbom:distro_package")):
                h = idx.head(nm.lower()) if nm and nm != "lib" else None
                if h:
                    hits.append(("", nm.lower(), "doc directory of the component's name", h[0], h[1], h[3],
                                 r.label + h[2]))
                    route = "doc directory of the component's name"
                    break
            if not hits:
                if id(r) not in all_heads:
                    all_heads[id(r)] = idx.all_heads()
                same = {p: h for p, h in all_heads[id(r)].items() if h[0] == c.name.lower()}
                if len({re.sub(r"\+b\d+$", "", h[1]) for h in same.values()}) == 1:
                    for p, h in sorted(same.items()):
                        hits.append(("", p, "changelog source package of the component's name", h[0], h[1], h[3],
                                     r.label + h[2]))
                    route = "changelog source package of the component's name"
        if hits:
            act = _apply_debian(c, hits, roots.namespace(r), idx.arch, route)
            if act:
                stats[f"debian:{act}"] += 1
                if act in ("filled", "confirmed", "replaced"):
                    continue
        # --- Ubuntu: the one version the release has ever shipped of the files' binary package
        if not c.version and elves and _apply_ubuntu_index(c, elves, roots, facts):
            stats["ubuntu-index:filled"] += 1
            continue
        # --- RPM debug links
        if not elves:
            continue
        found = []
        for n in elves:
            ef = facts.elf(n) or {}
            p = parse_rpm_debuglink(ef.get("debuglink"), posixpath.basename(n.rel or n.path))
            if p:
                found.append((n, ef["debuglink"], *p))
        if not found:
            continue
        versions = {f[2] for f in found}
        if c.version:
            # a version read elsewhere (a release beside the program's name in its strings: shadow's chage) that the
            # files' RPM build states too is confirmed by it -- for a component a known project's member list names
            # (the debug link names a file and its build, not a project: gcc-ar, passwd and vipw named by their own
            # file names stay as they were)
            named = c.properties.get("firmbom:grouping") == "project" and c.properties.get("firmbom:signature")
            if named and versions == {c.version} and not any(e.method == "elf:debuglink" for e in c.evidence):
                for n, link, *_ in found[:3]:
                    c.evidence.append(Evidence("elf:debuglink", f"RPM build's debug file name states version "
                                               f"{c.version}", location=n.path, quote=link, confidence=0.8))
                c.properties.setdefault("firmbom:distro_release", ", ".join(sorted({f[3] for f in found})[:5]))
                stats["rpm:confirmed"] += 1
            continue
        if len(versions) != 1:
            c.properties["firmbom:distro_versions_seen"] = ", ".join(sorted(versions)[:10])
            stats["rpm:ambiguous"] += 1
            continue
        version = versions.pop()
        c.version = version
        c.properties["firmbom:version_basis"] = "RPM debug link (.gnu_debuglink)"
        c.properties["firmbom:distro_release"] = ", ".join(sorted({f[3] for f in found})[:5])
        c.properties.setdefault("firmbom:upstream_version", version)
        for n, link, *_ in found[:3]:
            c.evidence.append(Evidence("elf:debuglink", f"RPM build's debug file name states version {version}",
                                       location=n.path, quote=link, confidence=0.8))
        stats["rpm:filled"] += 1
