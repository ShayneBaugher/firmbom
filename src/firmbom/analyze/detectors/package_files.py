"""Package files shipped inside the image, not installed from it: ``.rpm``, ``.deb`` and ``.ipk``.

Update repositories, offline installers, SDK payloads and staged packages carry complete packages whose
identity is in the package itself, while no package database lists them. Each becomes a component that owns
the files of its payload (unpacked by the extractor):

- RPM: the header the ``rpm`` handler records (name, epoch, version-release, arch, license, vendor, source rpm);
- Debian/opkg: the ``control`` file inside ``control.tar.*`` (Package, Version, Architecture, Maintainer,
  Source, License for opkg), owning the files of ``data.tar.*``.

``firmbom:package_file`` names the package file, so the component reads as shipped, not installed.
"""

from __future__ import annotations

import bisect
import re

from ...model import Candidate, Evidence
from ._util import classify_origin, guess_type, item, parse_paragraphs, SMALL_LIMIT

_CONTROL = re.compile(r"^(?P<pkg>.*\.(?P<ext>deb|ipk|udeb|opk))/(?:[^/]*/)*?control\.tar(?:\.\w+)?(?:/control\.tar)?/"
                      r"(?:\./)?control$")
_DATA = re.compile(r"/data\.tar(?:\.\w+)?/")


class _Paths:
    """Sorted leaf paths: the files below a prefix by binary search (a repository holds thousands of packages)."""

    def __init__(self, view):
        self.paths = sorted(n.path for n in view.leaf_files())

    def under(self, prefix: str) -> list[str]:
        i = bisect.bisect_left(self.paths, prefix)
        j = bisect.bisect_left(self.paths, prefix[:-1] + chr(ord(prefix[-1]) + 1)) if prefix else len(self.paths)
        return self.paths[i:j]


def _rpm(view, node, paths: _Paths) -> Candidate | None:
    info = (node.meta or {}).get("format_info") or {}
    name = info.get("rpm_name")
    if not name or info.get("rpm_type") == "source":
        return None
    version = info.get("rpm_version")
    if version and info.get("rpm_release"):
        version = f"{version}-{info['rpm_release']}"
    if version and info.get("rpm_epoch") not in (None, "", "0"):
        version = f"{info['rpm_epoch']}:{version}"
    files = paths.under(node.path + "/")
    payload = [f for f in files if not f.endswith((".cpio", ".cpio.gz", ".cpio.xz", ".cpio.zst", ".cpio.bz2",
                                                     ".cpio.lzma"))]
    lic = [info["rpm_license"]] if info.get("rpm_license") else []
    props = {"firmbom:package_file": node.path}
    for k in ("arch", "sourcerpm", "distribution", "packager", "url"):
        if info.get(f"rpm_{k}"):
            props[f"firmbom:rpm_{k}"] = info[f"rpm_{k}"]
    return Candidate(
        name=name, version=version, type=guess_type(f.rsplit(".rpm/", 1)[-1] for f in payload),
        supplier=info.get("rpm_vendor") or None, origin=classify_origin(lic), licenses=lic, purl_type="rpm",
        files=payload or files, owns_files=True, group_key=f"pkgfile:{node.path}", properties=props,
        description=info.get("rpm_summary") or None,
        evidence=[Evidence("package-file:rpm", "RPM package header", node.path,
                           f"Name: {name}\nVersion: {version or ''}"[:200], 0.95)])


def _control(view, node, m: re.Match, paths: _Paths) -> Candidate | None:
    recs = parse_paragraphs(view.read(node, SMALL_LIMIT).decode("utf-8", "replace"))
    rec = recs[0] if recs else {}
    name, version = rec.get("Package"), rec.get("Version")
    if not name:
        return None
    pkg = m.group("pkg")
    files = [f for f in paths.under(pkg + "/") if _DATA.search(f[len(pkg):])]
    lic = [rec["License"]] if rec.get("License") else []
    maint = rec.get("Maintainer")
    props = {"firmbom:package_file": pkg}
    if rec.get("Architecture"):
        props["firmbom:architecture"] = rec["Architecture"]
    if rec.get("Source") and rec["Source"].split(" ")[0] != name:
        props["firmbom:source_package"] = rec["Source"].split(" ")[0]
    ext = m.group("ext")
    return Candidate(
        name=name, version=version or None, type=guess_type(_DATA.split(f, 1)[-1] for f in files),
        supplier=re.sub(r"\s*<[^>]*>\s*$", "", maint) if maint else None, origin=classify_origin(lic),
        licenses=lic, purl_type="deb" if ext in ("deb", "udeb") else "opkg", files=files, owns_files=bool(files),
        group_key=f"pkgfile:{pkg}", properties=props, description=(rec.get("Description") or "").split("\n")[0] or None,
        evidence=[Evidence(f"package-file:{ext}", f"control file of a shipped .{ext} package", node.path,
                           f"Package: {name}\nVersion: {version or ''}"[:200], 0.95)])


def detect_package_files(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    paths: _Paths | None = None
    for node in view.tree.nodes:
        with item(facts, node.path):
            if node.fmt == "rpm" or ((node.meta or {}).get("format_info") or {}).get("rpm_name"):
                paths = paths or _Paths(view)
                c = _rpm(view, node, paths)
                if c:
                    out.append(c)
    for node in view.leaf_files():
        with item(facts, node.path):
            m = _CONTROL.match(node.path)
            if m:
                paths = paths or _Paths(view)
                c = _control(view, node, m, paths)
                if c:
                    out.append(c)
    return out


DETECTORS = [detect_package_files]
