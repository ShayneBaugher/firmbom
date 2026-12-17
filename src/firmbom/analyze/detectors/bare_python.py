"""Python packages installed without metadata: site-packages directories that hold a package (or a single-file
module) but no .dist-info / .egg-info describing it. Vendor firmware often ships Python 2 site-packages this way, as
bytecode only.

A package is reported when its import name identifies one PyPI project (data/py_bare_imports.json, and the frozen-
Python table of import names), or when its own version module states one release: ``__version__`` in a
``__version__``, ``version``, ``_version``, ``__about__`` or ``__init__`` module (source or bytecode). Packages that
a metadata directory in the same site-packages already describes are left to that metadata. Standard-library modules
and generic directory names are skipped; anything else unversioned may be the vendor's own code and is not reported.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from ...model import Candidate, Evidence
from .frozen_python import DIST_NAMES, STDLIB
from ._util import item

# "<base>/<top>/<rest>" or the single-file module "<base>/<mod>.py|.pyc|.pyo|.so"
_PY_TOP = re.compile(r"^(?P<base>.*/(?:site|dist)-packages)/(?:(?P<top>[A-Za-z_]\w*)/(?P<rest>.+)|"
                     r"(?P<mod>[A-Za-z_]\w*)(?:\.[\w.-]+)?\.(?:py|pyc|pyo|so))$")
_META = re.compile(r"^(?P<base>.*/(?:site|dist)-packages)/(?P<dir>[^/]+\.(?:dist|egg)-info)(?:/(?P<rest>.*))?$")
_VERSION_MODULES = ("__version__", "version", "_version", "__about__", "__init__")
_VERSION = re.compile(r"^\d+\.\d+(?:\.\d+){0,2}(?:(?:a|b|rc|\.post|\.dev)\d+)?$")
# an IPv4 address among a module's constants ("127.0.0.1", "0.0.0.0" in CherryPy and ipaddr) is not a release
_ADDRESS = re.compile(r"^(?:0|127|255|10|192|169)\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
_SRC_VERSION = re.compile(r"""^__version__\s*=\s*['"]([^'"\n]{1,40})['"]""", re.M)
_GENERIC = frozenset({"test", "tests", "testing", "example", "examples", "doc", "docs", "build", "scripts", "bin",
                      "lib", "src", "utils", "util", "common", "config", "site", "setup", "easy_install",
                      "pkg_resources", "setuptools", "pip", "_markerlib"})
_PY2_STDLIB = frozenset({"cPickle", "cStringIO", "StringIO", "ConfigParser", "Queue", "SocketServer", "urllib2",
                         "urlparse", "httplib", "commands", "md5", "sha", "sets", "exceptions", "thread",
                         "_version"})
_SOURCE_LIMIT = 256 << 10


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


@lru_cache(maxsize=1)
def _known() -> dict[str, str]:
    p = Path(__file__).resolve().parent.parent.parent / "data" / "py_bare_imports.json"
    table = {k: v for k, v in json.loads(p.read_text(encoding="utf-8")).items() if not k.startswith("_")}
    return {**{k: v for k, v in DIST_NAMES.items() if "." not in k}, **table}


def _strings(code: bytes) -> list[str]:
    """Short ASCII string constants of a marshalled code object, Python 2 or 3 (types s/t/u/a/A with a 4-byte length,
    z/Z with a 1-byte length)."""
    out: list[str] = []
    i, n = 0, len(code)
    while i < n:
        t = code[i] & 0x7F
        if t in (0x7A, 0x5A) and i + 1 < n:  # 'z' 'Z'
            ln = code[i + 1]
            if 0 < ln < 40:
                out.append(code[i + 2:i + 2 + ln].decode("latin-1"))
                i += 2 + ln
                continue
        elif t in (0x73, 0x74, 0x75, 0x61, 0x41) and i + 5 <= n:  # 's' 't' 'u' 'a' 'A'
            ln = int.from_bytes(code[i + 1:i + 5], "little")
            if 0 < ln < 40:
                out.append(code[i + 5:i + 5 + ln].decode("latin-1"))
                i += 5 + ln
                continue
        i += 1
    return out


def module_release(data: bytes, source: bool) -> str | None:
    """The release a version module states: ``__version__ = "x.y"`` in source; in bytecode, the one version-like
    string constant, when ``__version__`` is among its names."""
    if source:
        m = _SRC_VERSION.search(data.decode("utf-8", "replace"))
        return m.group(1) if m and _VERSION.match(m.group(1)) else None
    strings = _strings(data)
    if "__version__" not in strings:
        return None
    vs = {s for s in strings if _VERSION.match(s) and not _ADDRESS.match(s)}
    return vs.pop() if len(vs) == 1 else None


def detect_bare_python(view, facts) -> list[Candidate]:
    groups: dict[tuple[str, str], dict] = {}
    claimed: dict[str, set[str]] = {}
    tops_files: list[tuple[str, object]] = []
    for n in view.leaf_files():
        with item(facts, n.path):
            meta = _META.match(n.path)
            if meta:
                names = claimed.setdefault(meta.group("base"), set())
                names.add(re.split(r"-\d", meta.group("dir"), maxsplit=1)[0].split(".")[0].lower().replace("-", "_"))
                if meta.group("rest") == "top_level.txt":
                    tops_files.append((meta.group("base"), n))
                continue
            m = _PY_TOP.match(n.path)
            if not m:
                continue
            top = m.group("top") or m.group("mod")
            g = groups.setdefault((m.group("base"), top), {"files": [], "version": {}, "single": True})
            g["files"].append(n.path)
            if m.group("top") is not None:
                g["single"] = False
            ext = n.path.rpartition(".")[2]
            if ext not in ("py", "pyc", "pyo"):
                continue
            if m.group("top") is None:  # a single-file module: its own constants
                g["version"].setdefault("__init__", []).append((n, ext == "py"))
            elif "/" not in m.group("rest"):  # a module directly in the package directory
                stem = m.group("rest").rpartition(".")[0]
                if stem in _VERSION_MODULES:
                    g["version"].setdefault(stem, []).append((n, ext == "py"))
    for base, n in tops_files:
        with item(facts, n.path):
            text = view.read(n, 64 << 10).decode("utf-8", "replace")
            claimed.setdefault(base, set()).update(t.strip().lower() for t in text.splitlines() if t.strip())
    known = _known()
    # import names of one project in one site-packages (googleapiclient and apiclient) are one component
    projects: dict[tuple[str, str], list[tuple[str, dict, str | None]]] = {}
    for (base, top), g in sorted(groups.items()):
        if (top in STDLIB or top in _PY2_STDLIB or top.lower() in _GENERIC or top.startswith("_")
                or top.lower() in claimed.get(base, ()) or top.lower() in {c.replace("_", "") for c in claimed.get(base, ())}):
            continue
        name = known.get(top)
        if name is None and g["single"]:
            continue  # a single-file module the table does not know (libxml2's drv_libxml2.py) is no project's
        version = None
        for vm in _VERSION_MODULES:
            for node, source in sorted(g["version"].get(vm, ()), key=lambda x: x[1]):  # bytecode first
                with item(facts, node.path):
                    version = module_release(view.read(node, _SOURCE_LIMIT), source)
                if version:
                    break
            if version:
                break
        if name is None and version is None:
            continue  # unversioned and not a known project: possibly the vendor's own code
        projects.setdefault((base, name or top), []).append((top, g, version))
    out: list[Candidate] = []
    for (base, name), parts in sorted(projects.items()):
        # the release of the import named like the project (configobj.py, not its validate.py helper), else any
        own = [v for t, _, v in parts if _norm(t) == _norm(name)]
        versions = {v for v in (own if own else [v for _, _, v in parts]) if v}
        version = versions.pop() if len(versions) == 1 else None
        top = parts[0][0]
        files = sorted(f for _, g, _ in parts for f in g["files"])
        out.append(Candidate(
            name=name, version=version, type="library", supplier=None, origin="open-source", licenses=[],
            purl_type="pypi", files=files, owns_files=True, group_key=f"bare-py:{base}:{name.lower()}",
            evidence=[Evidence("python:bare-package",
                               f"Python package '{top}' in {base.rsplit('/', 1)[-1]} without metadata"
                               + (f", __version__ {version}" if version else ""), files[0], top, 0.8)],
            properties={"firmbom:import_name": top}))
    return out


DETECTORS = [detect_bare_python]
