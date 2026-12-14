"""ROS 1 and ROS 2 packages installed without a package manager: <prefix>/share/<pkg>/package.xml.

Source-built catkin and colcon install trees copy each package's manifest into ``share/<pkg>/package.xml``
under the install prefix: ``/opt/ros/<distro>`` (a system install), ``<workspace>/install/<pkg>`` or
``install`` (colcon), or ``/usr`` (a source install into the system prefix). ROS 2 also writes an empty
ament index marker at ``share/ament_index/resource_index/packages/<pkg>``, which names a package without a
manifest. Read fields (manifest format 1, REP 127; format 2, REP 140; format 3, REP 149): ``name``,
``version`` (as written), ``license`` (every tag), ``maintainer`` and ``author`` (text), ``url`` (the
website, else the first), and the runtime dependencies ``depend``, ``exec_depend``, ``run_depend``.
A manifest is accepted only when its root is ``<package>`` with format 1 to 3 and its ``name`` equals the
directory name, so unrelated ``package.xml`` files are not taken.

Formats: https://www.ros.org/reps/rep-0127.html (format 1), https://www.ros.org/reps/rep-0140.html (format 2),
https://www.ros.org/reps/rep-0149.html (format 3); ament index: https://github.com/ament/ament_index.

Packages installed as dpkg packages (``ros-<distro>-<name>``) list the same files; those candidates are
flagged ``firmbom:only_if_unowned`` so the package database keeps ownership. The purl is
``pkg:generic/<name>@<version>``; the distro (from ``/opt/ros/<distro>``) is recorded as
``firmbom:ros_distro`` because a generic purl has no qualifier support in the composer.
"""

from __future__ import annotations

import logging
import re
import xml.etree.ElementTree as ET

from ...model import Candidate, Node
from ._util import SMALL_LIMIT, declared_relations
from .pkg_lang import _candidate

log = logging.getLogger("firmbom.detect.ros")

MAX_PACKAGES = 20000
MAX_FIELD = 512
MAX_LIST = 32
MAX_DEPENDS = 512
_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,127}$")  # a package directory name
_DEP = re.compile(r"^[A-Za-z][A-Za-z0-9_.+-]{0,127}$")  # a dependency: rosdep keys may hold "-" ("python3-catkin-pkg")
_VERSION = re.compile(r"^[0-9][A-Za-z0-9._+~-]{0,63}$")
_MANIFEST = re.compile(r"^(?P<prefix>.*)/share/(?P<pkg>[^/]+)/package\.xml$")
_AMENT = re.compile(r"^(?P<prefix>.*)/share/ament_index/resource_index/packages/(?P<pkg>[^/]+)$")
_DISTRO = re.compile(r"(?:^|/)opt/ros/(?P<distro>[^/]+)$")
_COLCON = re.compile(r"(?:^|/)install(?:/[^/]+)?$")
_SYSTEM = re.compile(r"^$|(?:^|/)usr(?:/local)?$")
_DTD = re.compile(rb"<!(?:DOCTYPE|ENTITY)", re.I)
_RUNTIME_TAGS = ("depend", "exec_depend", "run_depend")


def _squash(text: str | None) -> str:
    return " ".join((text or "").split())


def _prefix_distro(prefix: str) -> tuple[bool, str | None]:
    """(is an install prefix ROS uses, the distro when the prefix names one)."""
    m = _DISTRO.search(prefix)
    if m:
        return True, m.group("distro")
    return bool(_COLCON.search(prefix) or _SYSTEM.search(prefix)), None


def parse_package_xml(data: bytes, dir_name: str) -> dict | None:
    """Fields of one package.xml (any format), or None when it is not a ROS manifest for ``dir_name``."""
    if _DTD.search(data):
        return None  # no DTD or entities: a manifest never needs them, and they are the XML attack
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return None  # empty, truncated, binary or mis-encoded
    fmt = root.get("format", "1")  # format 1 manifests carry no format attribute
    if root.tag != "package" or fmt not in ("1", "2", "3"):
        return None
    name = _squash(root.findtext("name"))
    version = _squash(root.findtext("version"))
    if name != dir_name or not _NAME.match(name) or not _VERSION.match(version):
        return None
    urls = [(u.get("type", ""), _squash(u.text)) for u in root.findall("url")]
    urls = [u for u in urls if u[1] and len(u[1]) <= MAX_FIELD]
    homepage = next((t for k, t in urls if k == "website"), urls[0][1] if urls else None)
    depends: list[str] = []
    for tag in _RUNTIME_TAGS:
        for e in root.findall(tag):
            dep = _squash(e.text)
            if _DEP.match(dep) and dep not in depends and len(depends) < MAX_DEPENDS:
                depends.append(dep)
    return {
        "name": name,
        "version": version,
        "format": fmt,
        "licenses": [_squash(e.text) for e in root.findall("license")
                     if _squash(e.text) not in ("", "TODO") and len(_squash(e.text)) <= MAX_FIELD][:MAX_LIST],
        "maintainers": [_squash(e.text) for e in root.findall("maintainer")
                        if _squash(e.text) and len(_squash(e.text)) <= MAX_FIELD][:MAX_LIST],
        "authors": [_squash(e.text) for e in root.findall("author")
                    if _squash(e.text) and len(_squash(e.text)) <= MAX_FIELD][:MAX_LIST],
        "homepage": homepage,
        "depends": depends,
    }


def detect_ros(view, facts) -> list[Candidate]:
    manifests: dict[tuple[str, str], Node] = {}  # (prefix, package) -> package.xml
    markers: dict[tuple[str, str], Node] = {}  # (prefix, package) -> ament index marker
    for n in view.leaf_files():
        try:
            m = _MANIFEST.match(n.path)
            if m and _prefix_distro(m.group("prefix"))[0]:
                manifests[(m.group("prefix"), m.group("pkg"))] = n
                continue
            m = _AMENT.match(n.path)
            if m and _prefix_distro(m.group("prefix"))[0] and _NAME.match(m.group("pkg")):
                markers[(m.group("prefix"), m.group("pkg"))] = n
        except Exception:  # noqa: BLE001
            log.debug("ros path check failed for %s", n.path, exc_info=True)

    out: list[Candidate] = []
    for (prefix, pkg), node in sorted(manifests.items())[:MAX_PACKAGES]:
        try:
            marker = markers.get((prefix, pkg))
            c = _package(view, node, pkg, prefix, marker.path if marker is not None else None)
        except Exception:  # noqa: BLE001
            log.debug("skipping malformed ROS manifest %s", node.path, exc_info=True)
            continue
        if c is not None:
            out.append(c)
    for (prefix, pkg), node in sorted(markers.items())[:MAX_PACKAGES]:
        if (prefix, pkg) in manifests:
            continue  # the manifest names the version; the marker is its evidence
        try:
            out.append(_marker_only(node, pkg, _prefix_distro(prefix)[1]))
        except Exception:  # noqa: BLE001
            log.debug("skipping ament marker %s", node.path, exc_info=True)
    return out


def _package(view, node, pkg: str, prefix: str, marker: str | None) -> Candidate | None:
    data = view.read(node, SMALL_LIMIT)
    rec = parse_package_xml(data, pkg)
    if rec is None:
        return None
    distro = _prefix_distro(prefix)[1]
    files = [node.path] + ([marker] if marker else [])
    c = _candidate(name=rec["name"], version=rec["version"], purl_type="generic", namespace=None,
                   supplier=rec["maintainers"][0] if rec["maintainers"] else None, licenses=rec["licenses"],
                   method="manifest:ros-package-xml", location=node.path,
                   quote=f"<name>{rec['name']}</name> <version>{rec['version']}</version>",
                   files=files, owns=True, confidence=0.6)
    c.properties["firmbom:only_if_unowned"] = "true"
    c.properties["firmbom:ros_package_format"] = rec["format"]
    if distro:
        c.properties["firmbom:ros_distro"] = distro
    if rec["maintainers"]:
        c.properties["firmbom:maintainers"] = "; ".join(rec["maintainers"][:MAX_LIST])
    if rec["authors"]:
        c.properties["firmbom:authors"] = "; ".join(rec["authors"][:MAX_LIST])
    if rec["homepage"]:
        c.properties["firmbom:homepage"] = rec["homepage"]
    declared_relations(c.properties, node.path, [[d] for d in rec["depends"]])
    return c


def _marker_only(node, pkg: str, distro: str | None) -> Candidate:
    """An ament index marker without a manifest: the package is installed, its version is not stated."""
    c = _candidate(name=pkg, version=None, purl_type="generic", namespace=None, supplier=None, licenses=[],
                   method="package-db:ament-index", location=node.path, quote=f"Package: {pkg}",
                   files=[node.path], owns=True, confidence=0.5)
    c.properties["firmbom:only_if_unowned"] = "true"
    if distro:
        c.properties["firmbom:ros_distro"] = distro
    return c


DETECTORS = [detect_ros]
