"""Shared helpers for the package-database and metadata detectors.

Leading underscore: ``detectors()`` does not load this module as a detector.
Everything here is defensive: lookups return None instead of raising.
"""

from __future__ import annotations

import logging
import re
from contextlib import contextmanager
from typing import Iterable, Iterator

from ...model import Candidate, Evidence, Node, ORIGIN_OSS, ORIGIN_PROPRIETARY, ORIGIN_UNKNOWN
from ...core.clean import MAX_NAME, MAX_TEXT, MAX_VERSION, block, one_line
from ...core.textscan import (parse_kv, parse_paragraphs)

log = logging.getLogger("firmbom.detect.meta")

TEXT_LIMIT = 32 << 20
SMALL_LIMIT = 1 << 20
EXEC_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/")

_PROPRIETARY_RE = re.compile(r"proprietary|\bclosed\b|commercial|all rights reserved", re.I)
_OSS_RE = re.compile(
    r"(?<![a-z])(?:l?gpl|agpl|mit|bsd|apache|mpl|isc|zlib|openssl|artistic|epl|cddl|unlicense|bsl|curl|x11|psf|ofl|cc0|gfdl)"
    r"(?=[^a-z]|v?\d|$)"
    r"|(?<![a-z])pd(?![a-z])|public[ -]domain",
    re.I,
)


# --- licence / origin -------------------------------------------------------------

# SPDX-listed licences that are not open source: source-available, non-commercial, no-derivatives
_NOT_OSS = re.compile(r"(?i)^(?:BUSL-|SSPL-|Elastic-|Commons-Clause|PolyForm-|Hippocratic-|JSON$|"
                      r"CC-BY(?:-[A-Z]+)*-(?:NC|ND)\b)")


def _spdx_origin(text: str) -> str | None:
    """open-source for a licence the normaliser maps entirely to SPDX-listed ids ("Python-2.0", "CC-BY-4.0",
    "GPLv2"), unknown when one of them is source-available only; None when it is not recognised."""
    from ...core.licenses import EXCEPTIONS, SPDX_IDS, normalize
    expr, free = normalize(text)
    if free is not None:
        return None
    ids = [t for t in re.findall(r"[A-Za-z0-9.+-]+", expr) if t not in ("AND", "OR", "WITH")]
    if not ids or any(t.startswith("LicenseRef-") for t in ids):
        return None
    if not all(t.removesuffix("+") in SPDX_IDS or t in EXCEPTIONS for t in ids):
        return None
    return ORIGIN_UNKNOWN if any(_NOT_OSS.match(t) for t in ids) else ORIGIN_OSS


def _leaf_origin(text: str) -> str:
    if _PROPRIETARY_RE.search(text):
        return ORIGIN_PROPRIETARY
    spdx = _spdx_origin(text)
    if spdx is not None:
        return spdx
    if _OSS_RE.search(text):
        return ORIGIN_OSS
    return ORIGIN_UNKNOWN


_WORD_OP = r"(?<!\S)(?:OR|AND|or|and)(?!\S)"  # only free-standing words: "GPL-2.0-or-later" is one licence
_TOKEN = re.compile(rf"\(|\)|\||&|,|{_WORD_OP}|(?:(?!{_WORD_OP})[^()|&,])+")


def _expr_origin(text: str) -> str | None:
    """Origin of a licence expression, with choice respected: an alternative ("|", OR) is open source
    when any branch is ("The-Qt-Company-Commercial | GPL-3.0-only" ships under the GPL too); a
    conjunction ("&", AND, ",") is proprietary when any part is. None when the text does not parse."""
    toks = [t.strip() for t in _TOKEN.findall(text) if t.strip()]
    pos = 0

    def combine(vals: list[str], any_wins: str) -> str:
        other = ORIGIN_PROPRIETARY if any_wins == ORIGIN_OSS else ORIGIN_OSS
        if any_wins in vals:
            return any_wins
        return other if other in vals else ORIGIN_UNKNOWN

    def parse_or() -> str:
        vals = [parse_and()]
        nonlocal pos
        while pos < len(toks) and toks[pos] in ("|", "OR", "or"):
            pos += 1
            vals.append(parse_and())
        return combine(vals, ORIGIN_OSS)

    def parse_and() -> str:
        vals = [parse_atom()]
        nonlocal pos
        while pos < len(toks) and toks[pos] in ("&", "AND", "and", ","):
            pos += 1
            vals.append(parse_atom())
        return combine(vals, ORIGIN_PROPRIETARY)

    def parse_atom() -> str:
        nonlocal pos
        if pos >= len(toks):
            raise ValueError("unexpected end")
        t = toks[pos]
        pos += 1
        if t == "(":
            v = parse_or()
            if pos < len(toks) and toks[pos] == ")":
                pos += 1
            return v
        if t in (")", "|", "&", ",", "OR", "AND", "or", "and"):
            raise ValueError("unexpected operator")
        return _leaf_origin(t)

    try:
        v = parse_or()
    except (ValueError, RecursionError):
        return None
    return v if pos == len(toks) else None


def classify_origin(licenses: Iterable[str]) -> str:
    """origin from the licence strings as written: proprietary > open-source > unknown, except that a
    licence expression offering an open-source alternative is open source."""
    texts = [x for x in licenses if x and x.strip()]
    if not texts:
        return ORIGIN_UNKNOWN
    vals = []
    for t in texts:
        v = _expr_origin(t)
        vals.append(v if v is not None else _leaf_origin(t))
    if ORIGIN_PROPRIETARY in vals:
        return ORIGIN_PROPRIETARY
    if ORIGIN_OSS in vals:
        return ORIGIN_OSS
    return ORIGIN_UNKNOWN


# --- filesystem roots ---------------------------------------------------------------

NESTED_DB_SUFFIXES = ("/var/lib/dpkg/status", "/usr/lib/opkg/status", "/var/lib/opkg/status", "/lib/apk/db/installed",
                      "/usr/share/opkg/status",
                      "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages", "/var/lib/rpm/Packages.db",
                      "/usr/share/rpm/rpmdb.sqlite", "/usr/share/rpm/Packages",
                      "/usr/lib/sysimage/rpm/rpmdb.sqlite", "/var/lib/pacman/local/ALPM_DB_VERSION")
MAX_NESTED_ROOTS = 256
OVERLAY_LAYERS = frozenset({"/rom", "/overlay", "/overlay/upper"})


def detection_roots(view) -> list:
    """``view.fs_roots`` plus wrapped roots that ScanView does not find.

    ScanView._effective_prefix() calls FsRoot.listdir("/"), which returns nothing when the
    root directory has no index entry (tar and directory scans never create one), so a
    rootfs wrapped as ``rootfs/etc/...`` is reported with an empty prefix. Here the top-level
    directories of such a root are probed directly and a prefixed FsRoot is added.
    """
    cached = getattr(view, "_pkgdb_roots", None)
    if cached is not None:
        return cached
    from ..view import ROOT_MARKERS, FsRoot

    out: list = []
    for root in view.fs_roots:
        out.append(root)
        if root.prefix:
            continue
        try:
            kids_of: dict[str, set[str]] = {}
            for p in root.paths():
                parts = p.split("/")
                if len(parts) > 1 and parts[1]:
                    kids = kids_of.setdefault(parts[1], set())
                    if len(parts) > 2:
                        kids.add(parts[2])
            if len(set(kids_of) & ROOT_MARKERS) >= 2:
                continue  # the root is the filesystem itself
            for name in sorted(kids_of):
                if len(kids_of[name] & ROOT_MARKERS) >= 2:
                    out.append(FsRoot(view.tree, root.container, "/" + name))
                    break
        except Exception:  # noqa: BLE001
            log.debug("wrapped-root probe failed for %s", root.label, exc_info=True)
    # Systems inside the system: chroots, LXC/machinectl rootfs, container layers (docker overlay2 .../diff,
    # containerd snapshots .../fs) keep their own package database below the top level.
    seen = {(id(r.container), r.prefix or "") for r in out}
    for root in list(out):
        try:
            for p in root.paths():
                for suffix in NESTED_DB_SUFFIXES:
                    if p.endswith(suffix) and len(p) > len(suffix):
                        sub = p[: -len(suffix)]
                        if sub in OVERLAY_LAYERS:
                            continue  # OpenWrt /rom and /overlay: the package detectors read those themselves
                        prefix = (root.prefix or "") + sub
                        key = (id(root.container), prefix)
                        if key not in seen and len(out) < MAX_NESTED_ROOTS:
                            seen.add(key)
                            out.append(FsRoot(view.tree, root.container, prefix))
        except Exception:  # noqa: BLE001
            log.debug("nested-root probe failed for %s", root.label, exc_info=True)
    try:
        view._pkgdb_roots = out  # type: ignore[attr-defined]
    except AttributeError:
        pass
    return out


# --- one bad file or record ---------------------------------------------------------

MAX_FAILURES = 500  # scan errors kept for unreadable files and records (the scan is partial from the first one)


def record_failure(facts, where: str, e: BaseException) -> None:
    """A file or record a detector could not read: a scan error, so what it held is not silently missing."""
    log.debug("%s: could not be read", where, exc_info=(type(e), e, e.__traceback__))
    errors = getattr(facts, "errors", None)
    if errors is not None and len(errors) < MAX_FAILURES:
        errors.append({"where": where, "error": f"{type(e).__name__}: {e}"[:300]})


@contextmanager
def item(facts, where: str, expected: type[BaseException] | tuple = ()) -> Iterator[None]:
    """One file or record of a detector: an exception costs only it, not the detector's other results.

    ``expected`` exceptions say the file is not what its name suggests (a ``package.json`` that is a template):
    they are only logged. Everything else is recorded in the scan's errors (:func:`record_failure`)::

        for node in view.leaf_files():
            with item(facts, node.path, expected=ValueError):
                out.append(_read(node))
    """
    try:
        yield
    except expected:
        log.debug("%s: skipped", where, exc_info=True)
    except Exception as e:  # noqa: BLE001 - recorded; a RecursionError or MemoryError from hostile input included
        record_failure(facts, where, e)


# --- what a detector hands over ------------------------------------------------------


def well_formed(c: Candidate) -> Candidate | None:
    """``c`` with every field a document shows made safe (core/clean.py): one line, bounded, no lone surrogates.
    Paths (``files``, evidence locations) stay as the tree spells them. A version longer than MAX_VERSION is no
    version. None: no name is left."""
    c.name = one_line(str(c.name))[:MAX_NAME].strip()
    if not c.name:
        return None
    if c.version is not None:
        version = one_line(str(c.version)).strip()
        c.version = version if version and len(version) <= MAX_VERSION else None
    for field in ("supplier", "namespace", "cpe", "purl_type"):
        value = getattr(c, field)
        if value is not None:
            setattr(c, field, one_line(str(value))[:MAX_NAME])
    if c.group_key is not None:
        c.group_key = one_line(str(c.group_key))
    if c.description is not None:
        c.description = block(str(c.description))[:MAX_TEXT]
    c.type = one_line(str(c.type))[:64] or "library"
    c.licenses = [x for x in (one_line(str(v))[:MAX_TEXT].strip() for v in c.licenses) if x]
    c.properties = {one_line(str(k)): block(str(v)) for k, v in c.properties.items()}
    for e in c.evidence:
        e.method = one_line(str(e.method))[:128]
        e.detail = block(str(e.detail))[:MAX_TEXT]
        if e.quote is not None:
            e.quote = block(str(e.quote))[:MAX_TEXT]
        if not isinstance(e.confidence, (int, float)) or not 0 <= e.confidence <= 1:
            e.confidence = 0.5
    return c


# --- tree access (never raise) ----------------------------------------------------

def node_at(root, path: str, follow: bool = True) -> Node | None:
    try:
        return root.get(path, follow=follow)
    except Exception:  # noqa: BLE001
        return None


def is_file(root, path: str) -> bool:
    n = node_at(root, path)
    return n is not None and n.kind == "file"


def read_text(root, path: str, limit: int = TEXT_LIMIT) -> str | None:
    try:
        return root.text(path, limit)
    except Exception as e:  # noqa: BLE001
        log.debug("read %s failed: %s", path, e)
        return None


def read_records(root, path: str, facts=None, limit: int = TEXT_LIMIT, sep: str = "\n\n") -> str | None:
    """``read_text`` for a database of ``sep``-separated records (dpkg status, apk installed): a file larger than
    ``limit`` is read up to its last whole record, and the truncation is recorded as a scan error (the scan is
    partial: packages after the cut are not in the SBOM), never dropped silently."""
    text = read_text(root, path, limit)
    n = node_at(root, path)
    size = (n.size or 0) if n is not None else 0
    if text is None or size <= limit:
        return text
    cut = text.rfind(sep)
    text = text[:cut + len(sep)] if cut >= 0 else ""
    errors = getattr(facts, "errors", None)
    if errors is not None:
        errors.append({"where": location(root, path), "error": f"package database of {size} bytes read only to "
                       f"its last whole record within {limit} bytes: later packages are missing"})
    return text


def location(root, path: str) -> str:
    n = node_at(root, path)
    return n.path if n is not None else path


def owned_paths(root, rel_paths: Iterable[str]) -> list[str]:
    """Virtual paths of the listed files that exist (files or symlinks); missing and dirs are skipped."""
    out: list[str] = []
    seen: set[str] = set()
    for rel in rel_paths:
        if not rel or "\x00" in rel:
            continue
        n = node_at(root, rel, follow=False)
        if n is None or n.kind not in ("file", "symlink") or n.path in seen:
            continue
        seen.add(n.path)
        out.append(n.path)
    return out


def guess_type(rel_paths: Iterable[str]) -> str:
    """'application' when the package installs anything into an executable directory, else 'library'."""
    for r in rel_paths:
        p = "/" + r.lstrip("/")
        if any(d in p for d in EXEC_DIRS):
            return "application"
    return "library"


# --- text parsers ------------------------------------------------------------------


# --- OS identity -------------------------------------------------------------------

def os_release(root) -> dict[str, str]:
    for p in ("/etc/os-release", "/usr/lib/os-release"):
        t = read_text(root, p, SMALL_LIMIT)
        if t is not None:
            return parse_kv(t)
    return {}


def os_id(root) -> str | None:
    v = os_release(root).get("ID", "").strip().lower()
    return v or None


def os_namespace(root, default: str | None = None) -> str | None:
    """purl namespace for the root's distribution: 'openwrt' when openwrt_release exists, else os-release ID."""
    if is_file(root, "/etc/openwrt_release"):
        return "openwrt"
    return os_id(root) or default


# --- package candidates -----------------------------------------------------------

def build_package(root, db_path: str, *, name: str, version: str | None, purl_type: str,
                  namespace: str | None, method: str, rel_paths: Iterable[str],
                  supplier: str | None = None, licenses: Iterable[str | None] = (),
                  source: str | None = None, source_version: str | None = None, arch: str | None = None,
                  confidence: float = 0.95, depends: list[list[str]] | None = None,
                  provides: Iterable[str] = ()) -> Candidate:
    """A package-database sighting: owns the files it lists (those that exist in this root)."""
    rel_paths = list(rel_paths)
    files = owned_paths(root, rel_paths)
    lic = [x.strip() for x in licenses if x and x.strip()]
    props: dict[str, str] = {}
    if source:
        props["firmbom:source_package"] = source
    if source_version:
        props["firmbom:source_version"] = source_version
    if arch:
        props["firmbom:arch"] = arch
    where = location(root, db_path)
    declared_relations(props, where, depends, provides)
    quote = f"Package: {name}\nVersion: {version}" if version else f"Package: {name}"
    ev = Evidence(
        method=method,
        detail=f"{name} {version or ''} recorded in {where} ({len(files)} files present)".replace("  ", " "),
        location=where,
        quote=quote,
        confidence=confidence,
    )
    return Candidate(
        name=name,
        version=version or None,
        type=guess_type(rel_paths),
        supplier=supplier or None,
        origin=classify_origin(lic),
        licenses=lic,
        purl_type=purl_type,
        namespace=namespace,
        files=files,
        evidence=[ev],
        properties=props,
        group_key=f"pkg:{purl_type}:{name}",
        owns_files=True,
    )


# --- declared package relationships -------------------------------------------------
# Detectors record what a package database says a package needs and provides; the composer resolves the
# names against packages of the same database and adds dependency edges. Internal properties, removed
# before output.
DEPENDS_PROP, PROVIDES_PROP, SCOPE_PROP = "firmbom:pkg_depends", "firmbom:pkg_provides", "firmbom:pkg_scope"
_DEP_NAME = re.compile(r"^\s*([^\s(\[<>=!~,|;]+)")


def declared_relations(props: dict[str, str], scope: str, depends: list[list[str]] | None,
                       provides: Iterable[str] = ()) -> None:
    groups = [[a for a in g if a] for g in (depends or [])]
    groups = [g for g in groups if g]
    prov = sorted({p for p in provides if p})
    props[SCOPE_PROP] = scope  # every package of a database is a possible target, declared relations or not
    if groups:
        props[DEPENDS_PROP] = ",".join("|".join(g) for g in groups)
    if prov:
        props[PROVIDES_PROP] = ",".join(prov)


def dep_name(token: str) -> str | None:
    """The package name of one relation token: ``libssl3 (>= 3.0)``, ``libc6:any``, ``openssl>=3``."""
    m = _DEP_NAME.match(token)
    if not m:
        return None
    name = m.group(1)
    if ":" in name and not name.startswith(("so:", "cmd:", "pc:", "py3.", "ocaml")):
        name = name.split(":", 1)[0]  # Debian multiarch qualifier
    return name or None


def deb_relations(*fields: str | None) -> list[list[str]]:
    """Debian/opkg Depends-style fields: ``a (>= 1), b | c, d:any`` -> [[a], [b, c], [d]]."""
    out: list[list[str]] = []
    for text in fields:
        for group in (text or "").split(","):
            alts = [n for n in (dep_name(a) for a in group.split("|")) if n]
            if alts:
                out.append(alts)
    return out


def token_relations(tokens: Iterable[str]) -> list[list[str]]:
    """Whitespace/line lists (apk ``D:``, pacman %DEPENDS%, rpm requires): one name each; ``!x`` is a
    conflict, not a need."""
    out: list[list[str]] = []
    for tok in tokens:
        tok = tok.strip()
        if not tok or tok.startswith("!") or tok.startswith("rpmlib(") or tok.startswith("/"):
            continue
        n = dep_name(tok)
        if n:
            out.append([n])
    return out

# --- package integrity ---------------------------------------------------------------
# Package databases record a digest per installed file (dpkg *.md5sums, apk Z: sha1, rpm FILEDIGESTS).
# A shipped file whose content differs was changed after the package was installed: patched,
# reconfigured, or tampered with. Configuration (/etc) is expected to change and is counted apart.
MAX_VERIFY_FILES = 20000
MAX_VERIFY_BYTES = 256 << 20


def verify_digests(root, cand: Candidate, digests: dict[str, tuple[str, str]]) -> None:
    """Compare ``{root-relative path: (hashlib algorithm, lowercase hex)}`` with the files present and
    record ``firmbom:modified_files`` / ``firmbom:modified_config_files`` (and how many were checked)."""
    import hashlib

    if not digests:
        return
    changed: list[str] = []
    changed_cfg: list[str] = []
    checked = 0
    for rel, (algo, want) in sorted(digests.items())[:MAX_VERIFY_FILES]:
        n = node_at(root, rel, follow=False)
        if n is None or n.kind != "file" or not n.sha256 or not want:
            continue
        if (n.size or 0) > MAX_VERIFY_BYTES:
            continue
        if algo == "sha256":
            got = n.sha256
        else:
            try:
                h = hashlib.new(algo)
                with open(root.tree.blob_path(n), "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        h.update(chunk)
                got = h.hexdigest()
            except (OSError, ValueError):
                continue
        checked += 1
        if got != want.lower():
            (changed_cfg if rel.startswith("/etc/") else changed).append(rel)
    if not checked:
        return
    cand.properties["firmbom:integrity_checked_files"] = str(checked)
    if changed:
        cand.properties["firmbom:modified_files"] = ", ".join(changed[:20]) + (
            f" (+{len(changed) - 20} more)" if len(changed) > 20 else "")
    if changed_cfg:
        cand.properties["firmbom:modified_config_files"] = ", ".join(changed_cfg[:20]) + (
            f" (+{len(changed_cfg) - 20} more)" if len(changed_cfg) > 20 else "")
