"""Perl modules installed from CPAN (ExtUtils::MakeMaker / Module::Build / cpanminus), outside the distro
package manager.

- ``auto/<Module/Path>/.packlist`` lists the files ``make install`` wrote (one absolute path per line,
  optionally followed by ``key=value`` attributes). The module's version is its ``$VERSION``.
- cpanminus writes ``.meta/<Dist>-<ver>/install.json`` (name, dist, version) and ``MYMETA.json``
  (licenses).

Both are reported as ``pkg:cpan/<Dist-Name>@<version>`` and give way to a system package that already
owns the files (Yocto/Debian builds of the same module).
"""

from __future__ import annotations

import json
import logging
import posixpath
import re

from ...model import Candidate, Evidence
from ._util import classify_origin, item

log = logging.getLogger(__name__)

MAX_TEXT = 1 << 20
MAX_PACKLIST = 20000
_PACKLIST = re.compile(r"/auto/(?P<mod>[A-Za-z_]\w*(?:/\w+)*)/\.packlist$")
_INSTALL_JSON = re.compile(r"/\.meta/(?P<dist>[^/]+)/install\.json$")
# (indentation is [^\S\n]*, not \s*: from every line of a run of blank lines \s* reaches its end again)
_VERSION = re.compile(r"""^[^\S\n]*(?:our\s+)?\$(?:[\w:]*::)?VERSION\s*=\s*(?:qv\(\s*)?['"]?v?(\d[\w.]*?)['"]?\s*"""
                      r"""(?:\)\s*)?;""", re.M)
_PACKAGE_VERSION = re.compile(r"^[^\S\n]*package\s+([\w:]+)\s+v?(\d[\d._]*)\s*[;{]", re.M)
MAX_BASES = 64  # directory prefixes of a .packlist's own path tried as the root its absolute paths are under
# CPAN::Meta::Spec license strings -> SPDX
META_LICENSES = {
    "perl_5": "Artistic-1.0-Perl OR GPL-1.0-or-later", "apache_1_1": "Apache-1.1", "apache_2_0": "Apache-2.0",
    "artistic_1": "Artistic-1.0", "artistic_2": "Artistic-2.0", "bsd": "BSD-3-Clause", "freebsd": "BSD-2-Clause",
    "gfdl_1_2": "GFDL-1.2-or-later", "gfdl_1_3": "GFDL-1.3-or-later", "gpl_1": "GPL-1.0-only",
    "gpl_2": "GPL-2.0-only", "gpl_3": "GPL-3.0-only", "lgpl_2_1": "LGPL-2.1-only", "lgpl_3_0": "LGPL-3.0-only",
    "mit": "MIT", "mozilla_1_0": "MPL-1.0", "mozilla_1_1": "MPL-1.1", "mozilla_2_0": "MPL-2.0",
    "openssl": "OpenSSL", "qpl_1_0": "QPL-1.0", "ssleay": "LicenseRef-SSLeay", "sun": "SISSL", "zlib": "Zlib",
    "artistic": "Artistic-1.0", "gpl": "GPL-1.0-or-later", "lgpl": "LGPL-2.0-or-later", "apache": "Apache-2.0",
}


def module_version(text: str, module: str | None = None) -> str | None:
    for m in _PACKAGE_VERSION.finditer(text):
        if module is None or m.group(1) == module:
            return m.group(2)
    m = _VERSION.search(text)
    return m.group(1).rstrip(".") if m else None


def _base(node_path: str, targets: list[str], index) -> str:
    """Path prefix under which the listed absolute target paths exist: the directory prefix of the list's
    own path that resolves the most of them (rootfs may be wrapped in an archive or a partition)."""
    sample = targets[:50]
    best, hits = "", -1
    i = node_path.find("/")
    for _ in range(MAX_BASES):
        if i < 0:
            break
        base = node_path[:i]
        h = sum(posixpath.normpath(base + p) in index for p in sample)
        if h > hits:
            best, hits = base, h
        i = node_path.find("/", i + 1)
    return best


def _cand(dist: str, version: str | None, licenses: list[str], files: list[str], method: str, location: str,
          quote: str, module: str | None) -> Candidate:
    props = {"firmbom:only_if_unowned": "true"}
    if module:
        props["firmbom:perl_module"] = module
    return Candidate(
        name=dist, version=version, type="library", supplier=None, origin=classify_origin(licenses),
        licenses=licenses, purl_type="cpan", files=files, owns_files=bool(files),
        group_key=f"pkg:cpan:{dist}@{version}",
        evidence=[Evidence(method, f"{dist} {version or ''} from {location}".strip(), location, quote, 0.9)],
        properties=props)


def detect_perl(view, facts) -> list[Candidate]:
    index = None
    out: list[Candidate] = []
    for node in view.leaf_files():
        path = node.path
        m = _PACKLIST.search(path) if path.endswith("/.packlist") else None
        j = None if m else _INSTALL_JSON.search(path)
        if not m and not j:
            continue
        if index is None:
            index = {n.path: n for n in view.tree.nodes if n.kind in ("file", "symlink")}
        with item(facts, path, expected=ValueError):
            if m:
                c = _packlist(view, node, m.group("mod").replace("/", "::"), index)
            else:
                c = _install_json(view, node, index)
            if c is not None:
                out.append(c)
    return out


def _packlist(view, node, module: str, index) -> Candidate | None:
    targets = [p for p in (ln.split(" ", 1)[0].strip() for ln in
                           view.read(node, MAX_TEXT).decode("utf-8", "replace").splitlines()[:MAX_PACKLIST])
               if p.startswith("/")]
    base = _base(node.path, targets, index)
    files: list[str] = []
    pm_suffix = "/" + module.replace("::", "/") + ".pm"
    version = None
    for p in targets:
        n = index.get(posixpath.normpath(base + p))
        if n is None:
            continue
        files.append(n.path)
        if version is None and n.path.endswith(pm_suffix) and n.kind == "file":
            version = module_version(view.read(n, MAX_TEXT).decode("utf-8", "replace"), module)
    files.append(node.path)
    return _cand(module.replace("::", "-"), version, [], sorted(set(files)), "package-metadata:cpan-packlist",
                 node.path, f"{module} .packlist, {len(files) - 1} files", module)


def _install_json(view, node, index) -> Candidate | None:
    data = json.loads(view.read(node, MAX_TEXT).decode("utf-8", "replace"))
    if not isinstance(data, dict):
        return None
    dist_ver = str(data.get("dist") or posixpath.basename(posixpath.dirname(node.path)))
    version = str(data["version"]) if data.get("version") not in (None, "") else None
    dist = dist_ver[: -len(version) - 1] if version and dist_ver.endswith("-" + version) else dist_ver.rsplit("-", 1)[0]
    meta_dir = posixpath.dirname(node.path)
    licenses: list[str] = []
    mm = index.get(meta_dir + "/MYMETA.json")
    if mm is not None:
        try:
            meta = json.loads(view.read(mm, MAX_TEXT).decode("utf-8", "replace"))
            lic = meta.get("license") if isinstance(meta, dict) else None
            for x in lic if isinstance(lic, list) else [lic] if isinstance(lic, str) else []:
                spdx = META_LICENSES.get(str(x).lower())
                if spdx:
                    licenses.append(spdx)
        except (ValueError, RecursionError) as e:  # the module stays, without the licence this file states
            log.debug("%s: %s", mm.path, e)
    files =[node.path] + ([mm.path] if mm is not None else [])
    return _cand(dist, version, licenses, sorted(files), "package-metadata:cpanm", node.path,
                 f"{data.get('name') or dist} {version or ''}".strip(), str(data.get("name") or "") or None)


DETECTORS = [detect_perl]
