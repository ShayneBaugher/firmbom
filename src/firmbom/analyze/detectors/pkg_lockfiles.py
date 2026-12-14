"""Lock files and manifests that pin language packages, and NuGet .nuspec files.

yarn.lock (Yarn 1 and Berry), pnpm-lock.yaml, Gemfile.lock, composer.lock, Cargo.lock, go.sum and go.mod
require blocks, poetry.lock, Pipfile.lock, packages.lock.json (NuGet), Package.resolved (Swift Package
Manager) and pubspec.lock (Dart and Flutter). A .nupkg is a zip the engine unpacks, so its ``<id>.nuspec``
is a leaf file here.

Each format is read by its documented structure with the standard library: JSON with ``json``, XML with
ElementTree (a file declaring a DTD or entities is refused), TOML by a table reader for the shapes these
files use (``[[package]]`` tables with string and string-array values), and YAML by a reader for the
indentation-based block mappings that pnpm and Pub write. A file that does not parse yields nothing.

Entries a format marks as development-only carry ``firmbom:scope=dev``. Formats that do not state a scope
(yarn, Gemfile.lock, Cargo.lock, go.sum) carry none.
"""

from __future__ import annotations

import logging
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from ...model import Candidate
from ._util import TEXT_LIMIT
from .pkg_lang import _candidate, _json_doc, _text

log = logging.getLogger("firmbom.detect.lockfiles")

# evidence method per ecosystem (output/cyclonedx.py maps the "package-lock" and "package-metadata" prefixes)
_LOCK = "package-lock:"
_META = "package-metadata:"


def _unq(s: str) -> str:
    s = s.strip()
    return s[1:-1] if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"" else s


# --- shared row handling -----------------------------------------------------------------

Row = tuple[str | None, str, str | None, bool, str, list[str]]  # (namespace, name, version, dev, quote, licences)


def _build(path: str, purl_type: str, method: str, rows: list[Row]) -> list[Candidate]:
    """One component per (namespace, name, version) with the lock file as its evidence. A package listed as
    both production and development in one file is production."""
    seen: dict[tuple[str | None, str, str], list] = {}
    for ns, name, version, dev, quote, lic in rows:
        if not name or not version:
            continue  # a line without a version is not a sighting of a version
        key = (ns, name, version)
        if key in seen:
            seen[key][0] = seen[key][0] and dev
            for x in lic:
                if x not in seen[key][2]:
                    seen[key][2].append(x)
        else:
            seen[key] = [dev, quote, list(lic)]
    out: list[Candidate] = []
    for (ns, name, version), (dev, quote, lic) in seen.items():
        c = _candidate(name=name, version=version, purl_type=purl_type, namespace=ns, supplier=None,
                       licenses=lic, method=method, location=path, quote=quote[:200], files=[path])
        if dev:
            c.properties["firmbom:scope"] = "dev"
        out.append(c)
    return out


# --- YAML (block mappings only: pnpm-lock.yaml, pubspec.lock) ------------------------------

def _yaml_children(text: str, section: str) -> list[tuple[str, list[str]]]:
    """(key, stripped body lines) for each direct child of the top-level mapping ``section:``."""
    lines = text.splitlines()
    start = next((i for i, ln in enumerate(lines) if ln.rstrip() == section + ":"), None)
    if start is None:
        return []
    out: list[tuple[str, list[str]]] = []
    key: str | None = None
    body: list[str] = []
    indent: int | None = None
    for ln in lines[start + 1:]:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        if ind == 0:
            break  # the next top-level mapping
        if indent is None:
            indent = ind
        if ind == indent and s.endswith(":"):
            if key is not None:
                out.append((key, body))
            key, body = _unq(s[:-1]), []
        elif key is not None:
            body.append(s)
    if key is not None:
        out.append((key, body))
    return out


def _yaml_value(body: list[str], field: str) -> str | None:
    for s in body:
        if s.startswith(field + ":"):
            return _unq(s[len(field) + 1:])
    return None


def _pnpm_key(key: str) -> tuple[str, str] | None:
    """packages: keys are "/name@version" (v6), "name@version" (v9) or "/name/version" (v5), with an optional
    "(peer)" suffix and quotes."""
    k = _unq(key)
    if k.startswith("/"):
        k = k[1:]
    k = k.split("(", 1)[0]
    # v5 "/name/version" may carry a peer suffix "_peer@peerversion", whose "@" is not the name's separator
    v5 = _PNPM_V5_KEY.match(k)
    if v5:
        return v5.group(1), v5.group(2)
    if "@" in k[1:]:
        name, _, ver = k.rpartition("@")
    elif "/" in k:
        name, _, ver = k.rpartition("/")
    else:
        return None
    return (name, ver) if name and ver else None


_PNPM_V5_KEY = re.compile(r"^(@?[^@/]+(?:/[^@/]+)?)/(\d[^/_@]*)(?:_.*)?$")


def _pnpm(text: str, path: str) -> list[Candidate]:
    rows: list[Row] = []
    for key, body in _yaml_children(text, "packages"):
        parsed = _pnpm_key(key)
        if parsed is None:
            continue
        name, ver = parsed
        dev = _yaml_value(body, "dev") == "true"
        rows.append((None, name, ver, dev, f"{key}:", []))
    return _build(path, "npm", _LOCK + "pnpm", rows)


def _pub_lock(text: str, path: str) -> list[Candidate]:
    rows: list[Row] = []
    for name, body in _yaml_children(text, "packages"):
        ver = _yaml_value(body, "version")
        dep = _yaml_value(body, "dependency") or ""
        rows.append((None, name, ver, "dev" in dep.split(), f"{name} {ver or ''} ({dep})", []))
    return _build(path, "pub", _LOCK + "pub", rows)


# --- Yarn --------------------------------------------------------------------------------

_YARN_NON_REGISTRY = ("file:", "link:", "git", "github:", "http", "workspace:", "portal:", "patch:", "exec:", "gitlab:")


def _yarn_name(header: str) -> str | None:
    """The package name of a yarn.lock entry header ("lodash@^4.17.0, lodash@^4.17.21" or berry's
    "lodash@npm:^4.17.21"). None for a local or patched source."""
    for spec in header.split(","):
        # berry quotes the whole comma-joined header once, so a piece can carry one unbalanced quote
        spec = spec.strip().strip("\"'")
        idx = spec.rfind("@")
        if idx <= 0:
            continue
        name, rng = spec[:idx], spec[idx + 1:]
        if "@workspace:" in spec or "@patch:" in spec or rng.startswith(_YARN_NON_REGISTRY):
            return None
        return name
    return None


def _yarn(text: str, path: str) -> list[Candidate]:
    rows: list[Row] = []
    name: str | None = None
    version: str | None = None
    header = ""

    def flush() -> None:
        if name and version:
            rows.append((None, name, version, False, f"{header} version {version}", []))

    for ln in text.splitlines():
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        if not ln[0].isspace():  # an entry header: "spec, spec:"
            flush()
            name, version, header = None, None, ln.rstrip()
            if not header.endswith(":") or header.startswith("__metadata"):
                name = None
                continue
            name = _yarn_name(header[:-1])
        elif name and version is None and ln.startswith("  ") and not ln.startswith("   "):
            m = re.match(r'^version:?\s+"?([^"\s]+)"?$', ln.strip())
            if m:
                version = m.group(1)
    flush()
    return _build(path, "npm", _LOCK + "yarn", rows)


# --- Bundler -----------------------------------------------------------------------------

_GEM_SPEC = re.compile(r"^ {4}([A-Za-z0-9_.-]+) \(([^)\s]+)\)\s*$")
_GEM_PLATFORM = re.compile(r"-(?:x86|x64|arm|aarch|java|mingw|mswin|universal|darwin|linux|i386|x86_64).*$")


def _gemfile_lock(text: str, path: str) -> list[Candidate]:
    rows: list[Row] = []
    section = ""
    in_gem = False
    for ln in text.splitlines():
        if ln and not ln[0].isspace():
            section = ln.strip()
            in_gem = section == "GEM"
            continue
        if not in_gem:
            continue
        m = _GEM_SPEC.match(ln)
        if m:  # a spec is four spaces deep; its requirements are six
            ver = _GEM_PLATFORM.sub("", m.group(2))
            rows.append((None, m.group(1), ver, False, f"{m.group(1)} ({m.group(2)})", []))
    return _build(path, "gem", _LOCK + "bundler", rows)


# --- Composer ----------------------------------------------------------------------------

def _composer_lock(data, path: str) -> list[Candidate]:
    rows: list[Row] = []
    if not isinstance(data, dict):
        return []
    for key, dev in (("packages", False), ("packages-dev", True)):
        items = data.get(key)
        for p in items if isinstance(items, list) else ():
            if not isinstance(p, dict) or not isinstance(p.get("name"), str):
                continue
            ver = p.get("version")
            version = re.sub(r"^v(?=\d)", "", ver.strip()) if isinstance(ver, str) and ver.strip() else None
            lic = p.get("license")
            lic_list = [x for x in lic if isinstance(x, str)] if isinstance(lic, list) else (
                [lic] if isinstance(lic, str) else [])
            rows.append((None, p["name"].strip(), version, dev, f'"{p["name"]}" {ver or ""}', lic_list))
    return _build(path, "composer", _LOCK + "composer", rows)


# --- Cargo and Poetry (TOML [[package]] tables) ----------------------------------------------

def _toml_packages(text: str) -> list[dict]:
    """The [[package]] tables of a TOML document: their plain string and string-array values. Other tables
    (dependency lists, sources, metadata) are skipped, and so are multi-line arrays."""
    pkgs: list[dict] = []
    cur: dict | None = None
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("["):
            if s == "[[package]]":
                cur = {}
                pkgs.append(cur)
            else:
                cur = None
            continue
        if cur is None:
            continue
        m = re.match(r"^([A-Za-z_][\w-]*)\s*=\s*(.+)$", s)
        if not m:
            continue
        key, raw = m.group(1), m.group(2).strip()
        if len(raw) >= 2 and raw[0] == raw[-1] == '"':
            cur[key] = raw[1:-1]
        elif raw.startswith("[") and raw.endswith("]"):
            cur[key] = re.findall(r'"([^"]*)"', raw)
    return pkgs


def _cargo(text: str, path: str) -> list[Candidate]:
    rows: list[Row] = []
    for p in _toml_packages(text):
        if "source" not in p:  # a workspace member or a path dependency is not a registry or git package
            continue
        rows.append((None, p.get("name", ""), p.get("version"), False, f'name = "{p.get("name", "")}"', []))
    return _build(path, "cargo", _LOCK + "cargo", rows)


def _poetry(text: str, path: str) -> list[Candidate]:
    rows: list[Row] = []
    for p in _toml_packages(text):
        groups = p.get("groups") if isinstance(p.get("groups"), list) else []
        dev = p.get("category") == "dev" or (bool(groups) and not {"main", "default"} & set(groups))
        rows.append((None, p.get("name", ""), p.get("version"), dev, f'name = "{p.get("name", "")}"', []))
    return _build(path, "pypi", _LOCK + "poetry", rows)


# --- Go ----------------------------------------------------------------------------------

def _go_sum(text: str, path: str) -> list[Candidate]:
    rows: list[Row] = []
    for ln in text.splitlines():
        parts = ln.split()
        if len(parts) != 3 or parts[1].endswith("/go.mod"):  # "<module> <version>/go.mod <hash>" is a go.mod line
            continue
        rows.append((None, parts[0], parts[1], False, f"{parts[0]} {parts[1]}", []))
    return _build(path, "golang", _LOCK + "go", rows)


def _go_mod(text: str, path: str) -> list[Candidate]:
    rows: list[Row] = []
    in_block = False
    for raw in text.splitlines():
        s = raw.split("//", 1)[0].strip()  # "// indirect" is a comment, not a scope
        if s.startswith("require (") or s == "require(":
            in_block = True
            continue
        if in_block and s == ")":
            in_block = False
            continue
        if in_block:
            parts = s.split()
        elif s.startswith("require "):
            parts = s[len("require "):].split()
        else:
            continue
        if len(parts) >= 2:
            rows.append((None, parts[0], parts[1], False, f"{parts[0]} {parts[1]}", []))
    return _build(path, "golang", _META + "go-mod", rows)


# --- Python (Pipfile.lock) ----------------------------------------------------------------

def _pipfile_lock(data, path: str) -> list[Candidate]:
    rows: list[Row] = []
    if not isinstance(data, dict):
        return []
    for section, dev in (("default", False), ("develop", True)):
        pkgs = data.get(section)
        for name, spec in (pkgs.items() if isinstance(pkgs, dict) else ()):
            ver = spec.get("version") if isinstance(spec, dict) else None
            if isinstance(ver, str) and ver.startswith("=="):
                rows.append((None, name, ver[2:].strip(), dev, f'"{name}": "{ver}"', []))
    return _build(path, "pypi", _LOCK + "pipenv", rows)


# --- NuGet -------------------------------------------------------------------------------

def _packages_lock(data, path: str) -> list[Candidate]:
    """packages.lock.json: per target framework, each package with its resolved version (project references
    have none)."""
    rows: list[Row] = []
    frameworks = data.get("dependencies") if isinstance(data, dict) else None
    for deps in (frameworks.values() if isinstance(frameworks, dict) else ()):
        for name, info in (deps.items() if isinstance(deps, dict) else ()):
            if not isinstance(info, dict) or info.get("type") == "Project":
                continue
            ver = info.get("resolved")
            if isinstance(ver, str):
                rows.append((None, name, ver.strip(), False, f'"{name}" resolved {ver}', []))
    return _build(path, "nuget", _LOCK + "nuget", rows)


def _nuspec(text: str, node_path: str) -> list[Candidate]:
    """The package a nuspec describes: its id and version, and its licence expression when it has one. Its
    dependency list describes other packages and is not read."""
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        return []  # no DTD: entity expansion is not needed for a nuspec and is the usual attack
    root = ET.fromstring(text)
    md = root.find("{*}metadata")
    if md is None:
        return []
    pid = (md.findtext("{*}id") or "").strip()
    ver = (md.findtext("{*}version") or "").strip()
    if not pid or not ver:
        return []
    lic_el = md.find("{*}license")
    lic = [lic_el.text.strip()] if lic_el is not None and lic_el.text and lic_el.text.strip() else []
    c = _candidate(name=pid, version=ver, purl_type="nuget", namespace=None, supplier=None, licenses=lic,
                   method=_META + "nuget-nuspec", location=node_path, quote=f"<id>{pid}</id> <version>{ver}",
                   files=[node_path])
    return [c]


def _swift_resolved(data, path: str) -> list[Candidate]:
    """Package.resolved: version 1 keeps its pins under object.pins with "package"; version 2 and 3 under pins
    with "identity" and "location". Pins without a version (branch or revision) are not versions."""
    if not isinstance(data, dict):
        return []
    pins = data.get("pins")
    if not isinstance(pins, list):
        obj = data.get("object")
        pins = obj.get("pins") if isinstance(obj, dict) else None
    rows: list[Row] = []
    for pin in pins if isinstance(pins, list) else ():
        if not isinstance(pin, dict):
            continue
        state = pin.get("state")
        ver = state.get("version") if isinstance(state, dict) else None
        if not isinstance(ver, str) or not ver.strip():
            continue
        loc = pin.get("location") or pin.get("repositoryURL") or ""
        name = pin.get("identity") or pin.get("package") or ""
        if isinstance(loc, str) and loc:
            # the repository path is the package name (as a Go module path is): "github.com/owner/repo"
            sp = urlsplit(loc)
            parts = [p for p in (sp.path or "").strip("/").split("/") if p]
            if sp.hostname and len(parts) >= 2:
                parts[-1] = parts[-1].removesuffix(".git")
                name = f"{sp.hostname}/" + "/".join(parts)
        if not isinstance(name, str) or not name:
            continue
        rows.append((None, name, ver.strip(), False, f'"{name}" {ver}', []))
    return _build(path, "swift", _LOCK + "swiftpm", rows)


# --- detector ----------------------------------------------------------------------------

_NAME_FOR = {
    "yarn.lock": _yarn,
    "pnpm-lock.yaml": _pnpm,
    "Gemfile.lock": _gemfile_lock,
    "Cargo.lock": _cargo,
    "poetry.lock": _poetry,
    "go.sum": _go_sum,
    "go.mod": _go_mod,
}


def _text_of(view, node) -> str:
    return _text(view, node, TEXT_LIMIT)


def detect_lockfiles(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for node in view.leaf_files():
        path = node.path
        base = path.rsplit("/", 1)[-1]
        try:
            if base in _NAME_FOR:
                out.extend(_NAME_FOR[base](_text_of(view, node), path))
            elif base == "composer.lock":
                out.extend(_composer_lock(_json_doc(view, node, TEXT_LIMIT), path))
            elif base == "Pipfile.lock":
                out.extend(_pipfile_lock(_json_doc(view, node, TEXT_LIMIT), path))
            elif base == "packages.lock.json":
                out.extend(_packages_lock(_json_doc(view, node, TEXT_LIMIT), path))
            elif base == "Package.resolved":
                out.extend(_swift_resolved(_json_doc(view, node, TEXT_LIMIT), path))
            elif base == "pubspec.lock":
                out.extend(_pub_lock(_text_of(view, node), path))
            elif base.endswith(".nuspec"):
                out.extend(_nuspec(_text_of(view, node), path))
            else:
                continue
        except Exception:  # noqa: BLE001 - one malformed file must not stop the others
            log.debug("skipping %s", path, exc_info=True)
    return out


DETECTORS = [detect_lockfiles]
