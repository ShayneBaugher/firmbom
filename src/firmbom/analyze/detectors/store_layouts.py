"""Package stores whose directory layout names what they hold.

- Nix and Guix: ``/nix/store/<hash>-<name>-<version>[-<output>]/`` and ``/gnu/store/...``. The hash is 32
  characters of Nix base32; the name/version split follows Nix's ``parseDrvName`` (the version starts at
  the first ``-`` followed by a digit). Multiple-output derivations add ``-bin``, ``-lib``, ``-dev``... after
  the version. Derivations (``.drv``), sources, single-file entries and generated versionless entries (``etc``,
  ``unit-*.service``) are not reported.
- vcpkg: ``installed/vcpkg/status`` (dpkg-style paragraphs: Package, Version, Port-Version, Architecture =
  triplet, Feature, Status) and ``installed/vcpkg/info/<port>_<version>_<triplet>.list`` (files relative to
  ``installed/``).
- Conan: the 1.x cache ``.conan/data/<name>/<version>/<user>/<channel>/package/<id>/`` and the
  ``full_deploy`` deployer's ``full_deploy/host/<name>/<version>/<build_type>/<arch>/``.

Every store directory owns its files, so signature hits inside it merge into the package.
"""

from __future__ import annotations

import logging
import posixpath
import re

from ...model import Candidate, Evidence, Node
from ._util import SMALL_LIMIT, classify_origin, guess_type, parse_paragraphs

log = logging.getLogger("firmbom.detect.stores")

MAX_ENTRIES = 50_000

_NIX32 = "0123456789abcdfghijklmnpqrsvwxyz"
_STORE = re.compile(rf"^(?P<dir>(?:.*/)?(?P<kind>nix|gnu)/store/(?P<hash>[{_NIX32}]{{32}})-(?P<entry>[^/]+))/.")
_OUTPUTS = frozenset({"bin", "lib", "dev", "out", "man", "doc", "info", "devdoc", "static", "debug", "py",
                      "python", "data", "modules", "terminfo", "sbin", "libexec", "lib32", "lib64", "share",
                      "tex", "qch", "dist", "fixup", "sdk", "test"})
_NOT_INSTALLED = re.compile(r"(?:\.drv|\.patch|\.diff|\.tar(?:\.\w+)?|\.tgz|\.zip|\.lock|-source|-src|-patches)$")
_VERSION_START = re.compile(r"-(?=\d)")

_CONAN_CACHE = re.compile(r"^(?P<dir>.*/\.conan/data/(?P<name>[^/]+)/(?P<version>[^/]+)/(?P<user>[^/]+)/"
                          r"(?P<channel>[^/]+)/package/[0-9a-f]{40})/.")
_CONAN_DEPLOY = re.compile(r"^(?P<dir>.*/full_deploy/host/(?P<name>[^/]+)/(?P<version>[^/]+)/[^/]+/[^/]+)/.")


def parse_store_entry(entry: str) -> tuple[str, str | None, str | None] | None:
    """(name, version, output) of a store entry name without its hash, or None for non-installed entries."""
    if _NOT_INSTALLED.search(entry):
        return None
    m = _VERSION_START.search(entry)
    if not m:
        return entry, None, None
    name, rest = entry[:m.start()], entry[m.end():]
    if not name:
        return None
    output = None
    head, sep, tail = rest.rpartition("-")
    if sep and tail in _OUTPUTS:
        rest, output = head, tail
    return name, rest or None, output


def detect_stores(view, facts) -> list[Candidate]:
    stores: dict[str, list[str]] = {}
    conan: dict[str, list[str]] = {}
    vcpkg: list[Node] = []
    index: dict[str, Node] = {}
    for n in view.tree.nodes:
        if n.kind not in ("file", "symlink"):
            continue
        p = n.path
        index[p] = n
        if "/store/" in p:
            m = _STORE.match(p)
            if m and (m.group("dir") in stores or len(stores) < MAX_ENTRIES):
                stores.setdefault(m.group("dir"), []).append(p)
                continue
        if "/.conan/data/" in p or "/full_deploy/host/" in p:
            m = _CONAN_CACHE.match(p) or _CONAN_DEPLOY.match(p)
            if m:
                conan.setdefault(m.group("dir"), []).append(p)
                continue
        if p.endswith("/installed/vcpkg/status") and n.kind == "file":
            vcpkg.append(n)
    out: list[Candidate] = []
    for d in sorted(stores):
        try:
            c = _store_candidate(d, sorted(stores[d]))
        except Exception:  # noqa: BLE001
            log.debug("skipping store entry %s", d, exc_info=True)
            continue
        if c is not None:
            out.append(c)
    for d in sorted(conan):
        m = _CONAN_CACHE.match(d + "/x") or _CONAN_DEPLOY.match(d + "/x")
        if m is None:
            continue
        out.append(_conan_candidate(d, m, sorted(conan[d])))
    for node in vcpkg:
        try:
            out.extend(_vcpkg(view, node, index))
        except Exception:  # noqa: BLE001
            log.debug("skipping vcpkg status %s", node.path, exc_info=True)
    return out


def _owner(*, name: str, version: str | None, purl_type: str, namespace: str | None, method: str,
           location: str, quote: str, files: list[str], props: dict[str, str], confidence: float,
           base: str | None = None) -> Candidate:
    return Candidate(
        name=name, version=version, type=guess_type(f[len(base or location):] for f in files),
        origin=classify_origin([]), purl_type=purl_type, namespace=namespace, files=files,
        evidence=[Evidence(method=method, detail=f"{name} {version or ''} at {location} ({len(files)} files)"
                           .replace("  ", " "), location=location, quote=quote, confidence=confidence)],
        properties=props, group_key=f"pkg:{purl_type}:{namespace + '/' if namespace else ''}{name}",
        owns_files=True)


def _store_candidate(d: str, files: list[str]) -> Candidate | None:
    m = _STORE.match(d + "/x")
    if m is None:
        return None
    parsed = parse_store_entry(m.group("entry"))
    if parsed is None:
        return None
    name, version, output = parsed
    if version is None:
        return None  # generated entries (etc, unit-*.service, system-path, source) are not components
    kind = m.group("kind")
    props = {"firmbom:store_path": posixpath.basename(d)}
    if output:
        props["firmbom:store_output"] = output
    return _owner(name=name, version=version, purl_type="nix" if kind == "nix" else "generic",
                  namespace=None if kind == "nix" else "guix", method=f"package-db:{kind}-store", location=d,
                  quote=posixpath.basename(d), files=files, props=props, confidence=0.9)


def _conan_candidate(d: str, m: re.Match, files: list[str]) -> Candidate:
    props: dict[str, str] = {}
    user = m.groupdict().get("user")
    if user and user != "_":
        props["firmbom:conan_user"] = user
        props["firmbom:conan_channel"] = m.group("channel")
    return _owner(name=m.group("name"), version=m.group("version"), purl_type="conan", namespace=None,
                  method="package-db:conan", location=d, quote=f"{m.group('name')}/{m.group('version')}",
                  files=files, props=props, confidence=0.9)


def _vcpkg(view, node: Node, index: dict[str, Node]) -> list[Candidate]:
    text = view.read(node, SMALL_LIMIT * 8).decode("utf-8", "replace")
    installed = node.path[: -len("vcpkg/status")]  # ".../installed/"
    info = installed + "vcpkg/info/"
    lists: dict[tuple[str, str], str] = {}
    for p in index:
        if p.startswith(info) and p.endswith(".list"):
            stem = posixpath.basename(p)[:-5]
            parts = stem.split("_")
            if len(parts) >= 3:
                lists[("_".join(parts[:-2]), parts[-1])] = p
    out: list[Candidate] = []
    seen: set[tuple[str, str]] = set()
    for para in parse_paragraphs(text):
        name, version, triplet = para.get("Package"), para.get("Version"), para.get("Architecture", "")
        if not name or para.get("Feature") or "installed" not in para.get("Status", "").split():
            continue  # feature paragraphs describe options of a port, not another component
        if (name, triplet) in seen:
            continue
        seen.add((name, triplet))
        pv = para.get("Port-Version", "")
        files: list[str] = []
        lst = lists.get((name, triplet))
        if lst is not None:
            body = view.read(index[lst], SMALL_LIMIT * 8).decode("utf-8", "replace")
            for rel in body.splitlines():
                rel = rel.strip()
                if rel and not rel.endswith("/") and installed + rel in index:
                    files.append(installed + rel)
        props = {"firmbom:arch": triplet} if triplet else {}
        if pv and pv != "0":
            props["firmbom:port_version"] = pv
        c = _owner(name=name, version=version, purl_type="generic", namespace="vcpkg", method="package-db:vcpkg",
                   location=node.path, quote=f"Package: {name}\nVersion: {version}", files=sorted(files),
                   props=props, confidence=0.95, base=installed)
        if para.get("Description"):
            c.description = para["Description"].split("\n")[0][:300]
        out.append(c)
    return out


DETECTORS = [detect_stores]
