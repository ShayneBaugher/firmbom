"""Synology DSM packages: the installed package registry and ``.spk`` packages shipped as files.

DSM installs each package below ``/var/packages/<package>/``, and that directory's ``INFO`` file is the package's
metadata as ``key="value"`` lines (https://help.synology.com/developer-guide/synology_package/INFO.html). A shipped
``.spk`` is a tar archive holding ``INFO``, ``package.tgz`` (the payload: the files the package installs), ``scripts/``
and icons. The extractor unpacks the tar, so its INFO appears as ``<file>.spk/INFO`` and the payload below
``<file>.spk/package.tgz/``.

Fields read: ``package`` (the package identity, the component name), ``version`` (``[feature]-[build]``, kept as
written), ``displayname``, ``description``, ``maintainer``, ``arch`` and ``firmware`` or ``os_min_ver`` (the minimum
DSM build). Each component is an application with the purl ``pkg:generic/<package>@<version>``. INFO does not list
installed files, so an installed package owns none; a shipped package owns the files of its payload. The ``.pat``
update packages are handled by the extractor (synology_pat) and are not read here.
"""

from __future__ import annotations

import bisect
import logging
import re

from ...model import Candidate, Evidence
from ._util import SMALL_LIMIT, detection_roots, location, node_at, parse_kv, read_text

log = logging.getLogger("firmbom.detect.synology")

REGISTRY = "/var/packages"
MAX_PACKAGES = 2000
MAX_FIELD = 256
_SPK_INFO = re.compile(r"^(?P<pkg>.*\.spk)/INFO$")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", re.ASCII)  # DSM forbids : / > < | = in the identity
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}", re.ASCII)
_PAYLOAD = re.compile(r"/package\.tgz/")


def _text(value: str | None) -> str | None:
    v = (value or "").strip()
    return v[:MAX_FIELD] if v else None


def component(info: dict[str, str], loc: str, files: list[str], shipped: str | None) -> Candidate | None:
    """One DSM package from its INFO fields; None when the identity or version is not one DSM accepts."""
    name = (info.get("package") or "").strip()
    version = (info.get("version") or "").strip()
    if not _NAME.fullmatch(name) or (version and not _VERSION.fullmatch(version)):
        return None
    props: dict[str, str] = {}
    for prop, value in (("firmbom:arch", _text(info.get("arch"))),
                        ("firmbom:dsm_min_version", _text(info.get("firmware")) or _text(info.get("os_min_ver"))),
                        ("firmbom:display_name", _text(info.get("displayname")))):
        if value:
            props[prop] = value
    if shipped:
        props["firmbom:package_file"] = shipped
    where = "a shipped .spk package" if shipped else "the DSM package registry"
    return Candidate(
        name=name, version=version or None, type="application", supplier=_text(info.get("maintainer")),
        purl_type="generic", files=files, owns_files=bool(files),
        group_key=f"pkgfile:{shipped}" if shipped else f"synology:{name}", properties=props,
        description=_text(info.get("description")),
        evidence=[Evidence("package-file:spk" if shipped else "package-db:synology",
                           f"DSM package INFO of {where}", loc,
                           f"Package: {name}\nVersion: {version}"[:200], 0.95)])


def _installed(root, seen: set[str]) -> list[Candidate]:
    out: list[Candidate] = []
    if node_at(root, REGISTRY) is None:
        return out
    for d in sorted(root.listdir(REGISTRY))[:MAX_PACKAGES]:
        path = f"{REGISTRY}/{d}/INFO"
        text = read_text(root, path, SMALL_LIMIT)
        if not text:
            continue
        loc = location(root, path)
        if loc in seen:
            continue
        seen.add(loc)
        try:
            c = component(parse_kv(text), loc, [], None)
        except Exception:  # noqa: BLE001
            log.debug("skipping malformed DSM INFO %s", loc, exc_info=True)
            continue
        if c is not None:
            out.append(c)
    return out


def _shipped(view) -> list[Candidate]:
    nodes = list(view.leaf_files())
    spk = [n for n in nodes if _SPK_INFO.match(n.path)]
    if not spk:
        return []
    leaves = sorted(n.path for n in nodes)
    out: list[Candidate] = []
    for node in spk[:MAX_PACKAGES]:
        try:
            pkg = _SPK_INFO.match(node.path).group("pkg")
            raw = view.read(node, SMALL_LIMIT)
            i = bisect.bisect_left(leaves, pkg + "/")
            j = bisect.bisect_left(leaves, pkg + "0")  # "0" follows "/" in code point order: the prefix's end
            files = [p for p in leaves[i:j] if _PAYLOAD.search(p[len(pkg):])]
            c = component(parse_kv(raw.decode("utf-8", "replace")), node.path, files, pkg)
        except Exception:  # noqa: BLE001
            log.debug("skipping malformed .spk INFO %s", node.path, exc_info=True)
            continue
        if c is not None:
            out.append(c)
    return out


def detect_synology(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    seen: set[str] = set()
    for root in detection_roots(view):
        try:
            out.extend(_installed(root, seen))
        except Exception:  # noqa: BLE001
            log.exception("Synology registry scan of %s failed", root.label)
    try:
        out.extend(_shipped(view))
    except Exception:  # noqa: BLE001
        log.exception("Synology .spk scan failed")
    return out


DETECTORS = [detect_synology]
