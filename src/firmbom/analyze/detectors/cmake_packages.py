"""CMake package version files left in images and SDKs: <prefix>/lib/cmake/<Pkg>/<Pkg>ConfigVersion.cmake, also
<pkg>-config-version.cmake, <Pkg>Config-version.cmake (OpenCV), under lib/, lib64/, share/cmake/ or lib/<triplet>/cmake/.

CMake writes them with write_basic_package_version_file() (CMakePackageConfigHelpers,
https://cmake.org/cmake/help/latest/module/CMakePackageConfigHelpers.html) and find_package() reads them for the
version selection (https://cmake.org/cmake/help/latest/command/find_package.html). Fields read: the package name from
the file name, and the first ``set(PACKAGE_VERSION ...)`` of the file. Quoted and unquoted literals are both
accepted; a computed value (``set(PACKAGE_VERSION ${OpenCV_VERSION})``) is not reported.

Owned files: the version file itself only, never the libraries next to it. The sighting carries
``firmbom:only_if_unowned``: when a package database already lists the file, the database owns it and this is dropped.
purl ``pkg:generic/<name>@<version>``; the file states no licence or supplier.
"""

from __future__ import annotations

import logging
import posixpath
import re

from ...model import Candidate, Evidence
from ._util import SMALL_LIMIT

log = logging.getLogger("firmbom.detect.cmake")

MAX_FILES = 20000
_NAME = re.compile(r"^(?P<name>[A-Za-z0-9_.+-]+?)(?:ConfigVersion|Config-version|-config-version)\.cmake$")
# the first assignment starting a line; "PACKAGE_VERSION_COMPATIBLE" does not match (no blank after the name)
_SET_VERSION = re.compile(r"^[ \t]*(?i:set)[ \t]*\([ \t]*PACKAGE_VERSION[ \t]+(?:\"(?P<q>[^\"\n]*)\"|(?P<u>[^\s\")]+))"
                          r"[ \t]*\)", re.M)
_LITERAL = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+~-]{0,63}$")


def package_name(path: str) -> str | None:
    """``<Pkg>`` of a ``.../cmake/...`` config-version file name, None for any other file."""
    if "/cmake/" not in path:
        return None
    m = _NAME.match(posixpath.basename(path))
    return m.group("name") if m else None


def package_version(text: str) -> tuple[str, str] | None:
    """(version, matched text) of the first PACKAGE_VERSION assignment when it is a literal, else None."""
    m = _SET_VERSION.search(text)
    if m is None:
        return None
    value = m.group("q") if m.group("q") is not None else m.group("u")
    if not value or not _LITERAL.match(value):
        return None  # computed ("${...}"), empty or not a plain version
    return value, m.group(0).strip()[:200]


def detect_cmake_packages(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    seen = 0
    for node in view.leaf_files():
        path = node.path
        name = package_name(path)
        if name is None:
            continue
        seen += 1
        if seen > MAX_FILES:
            break
        try:
            text = view.read(node, SMALL_LIMIT).decode("utf-8", "replace")
            found = package_version(text)
            if found is None:
                continue
            version, quote = found
            out.append(Candidate(
                name=name,
                version=version,
                type="library",
                purl_type="generic",
                files=[path],
                evidence=[Evidence(
                    method="package-metadata:cmake-config-version",
                    detail=f"{name} {version} from the CMake package version file {path}",
                    location=path, quote=quote, confidence=0.9)],
                properties={"firmbom:only_if_unowned": "true"},
                group_key=f"pkg:generic:{name}",
            ))
        except Exception:  # noqa: BLE001 - one bad file must not stop the others
            log.debug("skipping cmake version file %s", path, exc_info=True)
    return out


DETECTORS = [detect_cmake_packages]
