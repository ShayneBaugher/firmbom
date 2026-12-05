"""Dependency lockfiles shipped in an image: Cargo.lock, poetry.lock, Pipfile.lock, yarn.lock (v1 and Berry),
pnpm-lock.yaml, composer.lock, Gemfile.lock and Go's vendor/modules.txt.

A lockfile states what the application was built against, not what is installed: its entries are declared
components (confidence 0.6) and they merge with the same package found installed (same purl group). Workspace
members and path/git dependencies without a registry version are not listed. npm's package-lock.json is read by
pkg_lang."""

from __future__ import annotations

import json
import logging
import posixpath
import re

from ...model import Candidate, Node
from .pkg_lang import _candidate

log = logging.getLogger("firmbom.detect.lock")

MAX_ENTRIES = 20_000
_LOCK_NAMES = {"Cargo.lock", "poetry.lock", "Pipfile.lock", "yarn.lock", "pnpm-lock.yaml", "composer.lock",
               "Gemfile.lock"}


def _text(view, node: Node) -> str:
    return view.read(node, 8 << 20).decode("utf-8", "replace")


def _cand(name, version, purl_type, namespace, method, node, quote):
    return _candidate(name=name, version=version, purl_type=purl_type, namespace=namespace, supplier=None,
                      licenses=[], method=method, location=node.path, quote=quote, files=[node.path],
                      confidence=0.6)


_TOML_FIELD = re.compile(r'^(name|version|source)\s*=\s*"([^"]*)"\s*$')


def _toml_packages(text: str):
    """[[package]] tables of a Cargo.lock / poetry.lock as dicts of their name, version and source."""
    cur = None
    for line in text.splitlines():
        s = line.strip()
        if s == "[[package]]":
            if cur:
                yield cur
            cur = {}
        elif s.startswith("[") and cur is not None:
            yield cur
            cur = None
        elif cur is not None:
            m = _TOML_FIELD.match(s)
            if m:
                cur[m.group(1)] = m.group(2)
    if cur:
        yield cur


def _cargo(view, node):
    out = []
    for p in _toml_packages(_text(view, node)):
        # a crate without a source is a workspace member: the application's own code
        if p.get("name") and p.get("version") and p.get("source"):
            out.append(_cand(p["name"], p["version"], "cargo", None, "lockfile:cargo", node,
                             f'name = "{p["name"]}" version = "{p["version"]}"'))
    return out


def _poetry(view, node):
    out = []
    for p in _toml_packages(_text(view, node)):
        if p.get("name") and p.get("version"):
            name = re.sub(r"[-_.]+", "-", p["name"]).lower()
            out.append(_cand(name, p["version"], "pypi", None, "lockfile:poetry", node,
                             f'name = "{p["name"]}" version = "{p["version"]}"'))
    return out


def _pipfile(view, node):
    try:
        d = json.loads(_text(view, node))
    except ValueError:
        return []
    out = []
    for name, e in sorted((d.get("default") or {}).items()):
        v = e.get("version") if isinstance(e, dict) else None
        if isinstance(v, str) and v.startswith("=="):
            out.append(_cand(re.sub(r"[-_.]+", "-", name).lower(), v[2:], "pypi", None, "lockfile:pipfile", node,
                             f'"{name}": version "{v}"'))
    return out


_YARN_HEAD = re.compile(r'^"?((?:@[^/@"]+/)?[^@"\s,][^@"\s,]*)@')
_YARN_VER = re.compile(r'^\s+version:?\s+"?([^"\s]+)"?\s*$')


def _yarn(view, node):
    out, seen, name = [], set(), None
    for line in _text(view, node).splitlines():
        if line and not line[0].isspace() and not line.startswith("#") and line.rstrip().endswith(":"):
            m = _YARN_HEAD.match(line)
            name = m.group(1) if m else None
        elif name:
            m = _YARN_VER.match(line)
            if m:
                if (name, m.group(1)) not in seen and len(seen) < MAX_ENTRIES:
                    seen.add((name, m.group(1)))
                    out.append(_cand(name, m.group(1), "npm", None, "lockfile:yarn", node,
                                     f'{name}: version {m.group(1)}'))
                name = None
    return out


_PNPM_KEY = re.compile(r"^\s{2}'?/?((?:@[^/@\s']+/)?[^/@\s'][^/@\s']*)[@/](\d[^:'(\s_]*)[^:']*'?:\s*$")


def _pnpm(view, node):
    out, seen, in_pk = [], set(), False
    for line in _text(view, node).splitlines():
        if line.startswith("packages:"):
            in_pk = True
            continue
        if in_pk and line and not line[0].isspace():
            in_pk = False
        if in_pk:
            m = _PNPM_KEY.match(line)
            if m and (m.group(1), m.group(2)) not in seen and len(seen) < MAX_ENTRIES:
                seen.add((m.group(1), m.group(2)))
                out.append(_cand(m.group(1), m.group(2), "npm", None, "lockfile:pnpm", node,
                                 line.strip()))
    return out


def _composer(view, node):
    try:
        d = json.loads(_text(view, node))
    except ValueError:
        return []
    out = []
    for p in d.get("packages") or []:
        if not isinstance(p, dict) or not p.get("name") or not p.get("version"):
            continue
        vendor, _, name = p["name"].partition("/")
        out.append(_cand(name or vendor, str(p["version"]).lstrip("v"), "composer", vendor if name else None,
                         "lockfile:composer", node, f'{p["name"]} {p["version"]}'))
    return out


_GEM = re.compile(r"^ {4}([A-Za-z0-9_.-]+) \((\d[^)\s]*)\)\s*$")


def _gemfile(view, node):
    out, in_gem = [], False
    for line in _text(view, node).splitlines():
        if line in ("GEM", "PATH", "GIT"):
            in_gem = line == "GEM"  # PATH/GIT gems are not registry releases
        elif in_gem:
            m = _GEM.match(line)
            if m:
                out.append(_cand(m.group(1), m.group(2), "gem", None, "lockfile:bundler", node, line.strip()))
    return out


_GO_MOD = re.compile(r"^# (\S+) (v\d\S*)(?: => .*)?$")


def _go_vendor(view, node):
    out = []
    for line in _text(view, node).splitlines():
        m = _GO_MOD.match(line)
        if m and "=>" not in line:
            path, ver = m.groups()
            ns, _, name = path.rpartition("/")
            out.append(_cand(name, ver, "golang", ns or None, "lockfile:go-vendor", node,
                             line.strip()))
    return out


_PARSERS = {"Cargo.lock": _cargo, "poetry.lock": _poetry, "Pipfile.lock": _pipfile, "yarn.lock": _yarn,
            "pnpm-lock.yaml": _pnpm, "composer.lock": _composer, "Gemfile.lock": _gemfile}


def detect_lockfiles(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for node in view.leaf_files():
        base = posixpath.basename(node.path)
        fn = _PARSERS.get(base)
        if fn is None and base == "modules.txt" and node.path.endswith("/vendor/modules.txt"):
            fn = _go_vendor
        if fn is None:
            continue
        try:
            out.extend(fn(view, node)[:MAX_ENTRIES])
        except Exception:  # noqa: BLE001 - one bad lockfile must not stop the others
            log.debug("skipping %s", node.path, exc_info=True)
    return out


DETECTORS = [detect_lockfiles]
