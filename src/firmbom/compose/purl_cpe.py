"""Package URLs and CPE names for composed components: the purl from the component's ecosystem and name, the CPE
from the signature, the curated and generated product maps (data/cpe_products.json), and the kernel's own numbering."""

from __future__ import annotations

import json
import lzma
import re
from functools import lru_cache
from typing import Any, Iterable

from ..analyze.rules.index import oss_signature_names as _oss_signature_names
from ..core.data import DATA
from ..core import product_map
from ..core.names import ALIASES, ALIAS_PREFIXES, base_name as _base, norm as _norm
from ..core.versions import release_named as _release_named, upstream_version, versions_agree
from ..model import ORIGIN_OSS, ORIGIN_PROPRIETARY
from .comp import _Comp, _recipe_of

_LUA_MODULE_FILE = re.compile(r"/(?:lua/\d+\.\d+|lualib|luajit[\w.-]*/lib)/(?:[\w.-]+/)*[\w.-]+\.so$")
_PHP_EXT_PATH = re.compile(r"/lib(?:64)?/php[\w.-]*/(?:modules/|extensions/(?:[\w-]+-\d{8}/)?|\d{8}/)[^/]+\.so$")


_PURL_SAFE = re.compile(r"[^A-Za-z0-9.\-_~]")


def _pq(s: str) -> str:
    return _PURL_SAFE.sub(lambda m: "%" + "%".join(f"{b:02X}" for b in m.group(0).encode()), s)


def make_purl(c: _Comp) -> str | None:
    t = (c.purl_type or "generic").lower()
    name = c.name
    if t in ("golang", "swift") and not c.namespace and "/" in name:
        # Go modules and Swift packages (repository paths) are named by their full path; the purl namespace is every segment but the last
        ns_raw, _, name = name.rpartition("/")
        ns = "/".join(_pq(p) for p in ns_raw.split("/"))
    elif t in ("golang",) and c.namespace:
        ns = "/".join(_pq(p) for p in c.namespace.split("/"))
    elif t == "maven" and c.namespace:
        ns = _pq(c.namespace)
    else:
        ns = _pq(c.namespace) if c.namespace else ""
    if t == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif not ns and "/" in name and (t == "composer" or (t == "npm" and name.startswith("@"))):
        # components keep the full ecosystem name ("@scope/x", "vendor/pkg"); the purl splits it
        scope, _, name = name.partition("/")
        ns = _pq(scope)
    s = f"pkg:{t}/" + (ns + "/" if ns else "") + _pq(name)
    if c.version:
        s += "@" + _pq(c.version)
    arch = c.properties.get("firmbom:arch")
    qualifiers = []
    if arch and t in ("deb", "rpm", "opkg", "apk", "alpm"):
        qualifiers.append("arch=" + _pq(arch))
    source = c.properties.get("firmbom:source_package")
    source_version = c.properties.get("firmbom:source_version")
    if t in ("deb", "rpm") and source and source_version and (source != c.name or source_version != c.version):
        qualifiers.append("upstream=" + _pq(f"{source}@{source_version}"))
    if qualifiers:
        s += "?" + "&".join(qualifiers)
    return s


# Ecosystems whose vulnerability databases key on the purl, not a CPE.
_PURL_KEYED = frozenset({"npm", "pypi", "gem", "cargo", "golang", "nuget", "maven", "composer", "luarocks", "hex",
                         "pub", "cocoapods", "swift", "conan", "cpan", "hackage"})


# Packaging splits of one upstream project (Yocto/Debian/OpenWrt): "curl-dev", "hostapd-common", "openssh-client"
_SPLIT_SUFFIX = re.compile(r"-(?:dev|dbg|doc|staticdev|src|ptest|lic|locale(?:-[\w.@-]+)?|common|bin|data|client|server|"
                           r"daemon|libs?)$")


_CPE_INDEX: tuple[dict[str, str], dict[str, str], list[tuple[str, str]]] | None = None


_NO_CPE: set[str] = set()  # names cpe_products.json maps to null


_OS_CPES: set[str] = set()  # products NVD lists as operating systems (cpe part "o": the Linux kernel, QNX)


_CLAIMED: set[str] = set()  # names the signatures or cpe_products.json map (the generated map never overrides them)


def _cpe_index() -> tuple[dict[str, str], dict[str, str], list[tuple[str, str]]]:
    """Package-name keys -> CPE vendor:product, from the signature data and the package aliases: by exact
    normalised name ("pcre2", "libidn2"), then by base name (lib prefix and trailing digits dropped). Keys
    that point at two different products ("libc": glibc, musl, uClibc; base "pcre") are dropped."""
    global _CPE_INDEX
    if _CPE_INDEX is None:
        from ..analyze.rules.index import get_database
        exact: dict[str, set[str]] = {}
        base: dict[str, set[str]] = {}
        prefixes: dict[str, set[str]] = {}
        for sid, s in get_database().signatures.items():
            if not s.cpe or s.cpe.count(":") != 1:
                continue
            cpe = s.cpe.lower()
            if s.type == "operating-system":
                _OS_CPES.add(cpe)
            for k in {_norm(sid), _norm(s.name)}:
                if k:
                    exact.setdefault(k, set()).add(cpe)
            for k in {_base(sid), _base(s.name), *ALIASES.get(sid, ())}:
                if k:
                    base.setdefault(k, set()).add(cpe)
            for p in ALIAS_PREFIXES.get(sid, ()):
                prefixes.setdefault(p, set()).add(cpe)

        for k, cpe in json.loads((DATA / "cpe_products.json").read_text(encoding="utf-8")).items():
            if k.startswith("_") or not _norm(k):
                continue
            if cpe is None:  # a distinct project whose name a lookup would otherwise map to another one
                _NO_CPE.add(_norm(k))
            else:
                exact.setdefault(_norm(k), set()).add(cpe.lower())

        def unique(d: dict[str, set[str]]) -> dict[str, str]:
            return {k: next(iter(v)) for k, v in d.items() if len(v) == 1}
        _CLAIMED.update(exact)  # names the signatures or the curated list name, even ambiguously: the map leaves them
        # (a one-letter base names nothing: x265's "x" is not libX11's)
        _CPE_INDEX = (unique(exact), {k: v for k, v in unique(base).items() if len(k) >= 2},
                      sorted((p, next(iter(v))) for p, v in prefixes.items() if len(v) == 1))
    return _CPE_INDEX


def _mapped(name: str) -> str | None:
    """The generated map's CPE for a package name (exact, or without a "lib" prefix), unless the signatures or
    the curated list already name it."""
    _cpe_index()
    m = _cpe_map_products()
    for k in (_norm(name), _norm(re.sub(r"^lib(?=[a-z0-9]{2})", "", name))):
        if k and k not in _CLAIMED and k in m:
            return m[k]
    return None


@lru_cache(maxsize=1)
def _cpe_map_products() -> dict[str, str]:
    """Reviewed public mappings (data/cpe_map.json.xz, built by tools/build_cpe_map.py): normalised name -> CPE, for
    the names whose sources agree. Two names that normalise alike with different CPEs are left out."""
    with lzma.open(DATA / "cpe_map.json.xz", "rt", encoding="utf-8") as f:
        products = json.load(f)["products"]
    # the sources' vendor names predate NVD's re-filing: data/cpe_map_rewrites.json maps them to what NVD uses
    from ..cpe_rewrites import rewrite
    seen: dict[str, set[str]] = {}
    for name, entry in products.items():
        if _norm(name):
            seen.setdefault(_norm(name), set()).add(rewrite(entry["cpe"]))
    return {k: next(iter(v)) for k, v in seen.items() if len(v) == 1}


def _known_project(name: str) -> bool:
    """A library name that the signature data, aliases or curated CPE list know as an open-source project
    ("libxml2", "libpcre2-8", "libnl-3") whose real file name carries an ABI version, not its release
    (data/so_release.json lists the projects where it is the release: libreadline.so.8.3, libz.so.1.3.1)."""
    exact, base, _ = _cpe_index()
    n = name.lower()
    if _release_named(n):
        return False
    oss = _oss_signature_names()
    for k in (n, re.sub(r"-(?:\d+|posix)$", "", n)):  # libpcre2-8, libpcre2-posix, libnl-3
        bare = re.sub(r"^lib(?=[a-z0-9]{2})", "", k)
        if exact.get(_norm(k)) or exact.get(_norm(bare)) or base.get(_base(k)):
            return True
        if _norm(k) in oss or _norm(bare) in oss:  # an open-source project NVD has no CPE for (libnftnl)
            return True
    return False


def _cpe_by_name(c: _Comp) -> str | None:
    """The CPE vendor:product of a package-database component, by its source recipe or package name."""
    exact, base, prefixes = _cpe_index()
    # a Lua C module is named by what it is required as ("cjson", "yaml", "zlib"): lua-cjson is not cJSON
    files = getattr(c, "files", None)
    if files and not c.properties.get("firmbom:source_package") and "lua" not in c.name.lower() \
            and all(_LUA_MODULE_FILE.search(f) for f in files):
        return None
    # ... and a PHP extension is named by its module ("gd.so", "tidy.so"): PHP's gd, not libgd
    if files and not c.properties.get("firmbom:source_package") and "php" not in c.name.lower() \
            and all(_PHP_EXT_PATH.search(f) for f in files):
        return None
    names = []
    src = c.properties.get("firmbom:source_package")
    if src:
        names.append(_recipe_of(src))
    names.append(c.name)
    # the generated map (Debian source packages, Yocto recipes) names packages: it is used only for a component a
    # package database declares, never for one named from a file ("builder", "mdns" are not those projects)
    pkgdb = bool(src) or any(getattr(e, "method", "").startswith("package-db:") for e in getattr(c, "evidence", ()))
    for n in names:
        n = n.lower()
        if _norm(n) in _NO_CPE:
            return None
        for _ in range(3):
            # the reviewed product map (V1) follows the same gate as the generated map: a package-database component
            # only, so a name taken from a file ("builder") is never named by it
            hit = exact.get(_norm(n)) or exact.get(_norm(re.sub(r"^lib(?=[a-z0-9]{2})", "", n))) \
                or (pkgdb and (product_map.cpe_for(n) or _mapped(n))) or base.get(_base(n))
            if hit:
                return hit
            stripped = _SPLIT_SUFFIX.sub("", n)
            if stripped == n or not stripped:
                break
            n = stripped
    if src:
        return None  # "kernel-module-8192eu" from the rtl8192eu recipe is not the kernel: the recipe decides
    vm = c.properties.get("firmbom:vermagic")
    if vm and c.version and not versions_agree(vm.split(" ")[0], c.version):
        return None  # an out-of-tree module with its own release (8192eu v5.6.4_...) is not the kernel
    if vm and not c.version:
        # a module found in the binaries (no package) that is not in-tree: in-tree modules are attributed to
        # the linux_kernel component itself; this one would only carry a versionless kernel CPE
        return None
    for p, cpe in prefixes:
        if c.name.lower().startswith(p):
            return cpe
    return None


def _enrich_cpes(comps: Iterable[_Comp]) -> None:
    for c in comps:
        if c.cpe or c.type == "cryptographic-asset" or c.origin == ORIGIN_PROPRIETARY:
            continue
        if (c.purl_type or "generic").lower() in _PURL_KEYED:
            continue
        cpe = _cpe_by_name(c)
        if cpe:
            c.cpe = cpe
            if cpe in _OS_CPES:
                c.cpe_part = "o"
            c.properties["firmbom:cpe_basis"] = "package-name"
        elif c.owner and c.files and _norm(c.name) not in _NO_CPE:
            sig = _owner_file_signature(c.files)
            if sig is not None:
                c.cpe = sig.cpe.lower()
                c.properties["firmbom:cpe_basis"] = "owned-file"
                c.properties.setdefault("firmbom:upstream_name", sig.name)
                if sig.license and sig.license not in c.licenses:
                    # the package declares its own build's licence (OpenWrt "toolchain": libgcc's); the C
                    # library it ships is under its project's licence
                    c.properties.setdefault("firmbom:upstream_license", sig.license)


def _purl_keyed(purl: str | None) -> bool:
    return bool(purl) and purl.lower().startswith("pkg:") and purl[4:].split("/", 1)[0] in _PURL_KEYED


def cpe_unmapped(comps: Iterable[Any]) -> dict[str, Any]:
    """The open-source components with neither a CPE nor a purl-keyed identity (npm, PyPI, ...): the gaps in the
    CPE data. ``count`` covers every such component; ``names`` lists the first 200 unique names, sorted."""
    oss = [c for c in comps if c.origin == ORIGIN_OSS and c.type != "cryptographic-asset"]
    gaps = [c for c in oss if not c.cpe and not _purl_keyed(c.purl)]
    names = sorted({c.name for c in gaps})
    return {"open_source": len(oss), "with_cpe": sum(1 for c in oss if c.cpe), "count": len(gaps),
            "names": names[:200]}


def _owner_file_signature(files: Iterable[str]):
    """The one signature with ``owner_files`` and a CPE whose file names the package ships, if exactly one."""
    from ..analyze.rules.index import get_database
    sigs = [s for s in get_database().signatures.values() if s.owner_files and s.cpe and s.cpe.count(":") == 1]
    if not sigs:
        return None
    names = {f.rsplit("/", 1)[-1] for f in files}
    hit = {s.id: s for s in sigs for n in names if any(rx.fullmatch(n) for rx in s.owner_files)}
    return next(iter(hit.values())) if len(hit) == 1 else None


# (a localversion may follow the release directly: Broadcom's "2.6.36.4brcmarm+")
_KVER = re.compile(r"^(?P<up>\d+\.\d+(?:\.\d+){0,2}(?:-rc\d+)?)(?P<local>(?:[-+_~]|[a-z])[\w.+~-]*)$")


_GKI = re.compile(r"-android(?P<rel>\d+)-(?P<kmi>\d+)(?:-|$)")


def _kernel_versions(comps: Iterable[_Comp]) -> None:
    """A kernel release string is "<upstream><localversion>": "6.1.23-android14-4-00257-g7e35917775b8".
    The upstream part keys vulnerability lookups (CPE); the localversion is kept, and an Android GKI kernel
    also gets its branch ("android14-6.1") and KMI generation."""
    for c in comps:
        if c.cpe != "linux:linux_kernel" or not c.version:
            continue
        m = _KVER.match(c.version)
        if not m:
            continue
        c.properties.setdefault("firmbom:upstream_version", m.group("up"))
        c.properties.setdefault("firmbom:kernel_localversion", m.group("local"))
        g = _GKI.search(m.group("local"))
        if g:
            major_minor = ".".join(m.group("up").split("-")[0].split(".")[:2])
            c.properties.setdefault("firmbom:android_kernel_branch", "android" + g.group("rel") + "-" + major_minor)
            c.properties.setdefault("firmbom:android_kmi_generation", g.group("kmi"))


_GIT_SNAPSHOT = re.compile(r"\d{4}-\d{2}-\d{2}[-~][0-9a-f]{7,}")


_NUMBERED_RELEASE = re.compile(r"\d{1,3}(?:\.\d{1,4}){1,3}[a-z]?")


def _snapshot_release(c: "_Comp") -> str | None:
    """The numbered release behind a package's git-snapshot version: OpenWrt packages hostapd as
    "2022-01-16-cff80b4f-3" while the binary states "2.10". The package version stays the component's; NVD's ranges are
    in upstream releases, so the CPE takes the one release the files state (none when they state several)."""
    if not c.version or not _GIT_SNAPSHOT.match(c.version):
        return None
    releases = {v for v in c.conflicts if _NUMBERED_RELEASE.fullmatch(v)}
    return releases.pop() if len(releases) == 1 else None


def make_cpe(c: _Comp) -> str | None:
    if not c.cpe:
        return None
    parts = c.cpe.split(":")
    if len(parts) != 2:
        return None
    # CPE 2.3 escapes other punctuation with a backslash (NVD's apache:xerces-c\+\+, mariadb:connector\/c): an
    # escaped character stays, anything else outside the unreserved set becomes "_"
    vendor, product = (re.sub(r"(\\[^a-z0-9])|[^a-z0-9_.\-]", lambda m: m.group(1) or "_", p.lower()) for p in parts)
    part = c.cpe_part or ("o" if c.type == "operating-system" else ("h" if c.type == "device" else "a"))
    v = (_snapshot_release(c) or c.properties.get("firmbom:upstream_version")
         or (upstream_version(c.version) if c.version else None))
    if v and product == "sqlite" and re.fullmatch(r"3\d{6}", v):
        # SQLite packages carry its numeric release (3410200 = 3.41.2.0); NVD lists 3.41.2
        major, minor, patch, build = v[0], int(v[1:3]), int(v[3:5]), int(v[5:7])
        v = f"{major}.{minor}.{patch}" + (f".{build}" if build else "")
    # CPE 2.3 formatted string: printable characters other than letters, digits, "_", "-" and "." are quoted with
    # a backslash ("1.0~rc1" -> "1.0\~rc1"); whitespace and control characters cannot be bound and become "_"
    ver = re.sub(r"[^\x21-\x7e]", "_", re.sub(r"([^A-Za-z0-9._\-\s])", r"\\\1", v)) if v else "*"
    update = "*"
    sp = _SERVICE_PACK.match(ver)
    if sp:
        # NVD keeps a service pack in the update field (qnx_neutrino_rtos:6.5.0:sp1), not in the version
        ver, update = sp.group(1), sp.group(2).lower()
    return f"cpe:2.3:{part}:{vendor}:{product}:{ver}:{update}:*:*:*:*:*:*"


_SERVICE_PACK = re.compile(r"^(\d+(?:\.\d+)+)[-_.]?(sp\d+)$", re.I)
