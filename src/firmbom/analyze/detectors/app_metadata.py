"""Application metadata of desktop and automotive Linux images: Flatpak, AppStream/AppData, OSTree.

- Flatpak (https://docs.flatpak.org/en/latest/): ``/var/lib/flatpak/app/<id>/<arch>/<branch>/active/metadata``
  is a GKeyFile; its ``[Application]`` group gives ``name=`` (the app id) and ``runtime=``. The app's
  ``files/share/metainfo/<id>.metainfo.xml`` gives the newest release. ``/var/lib/flatpak/runtime/...`` holds
  runtimes (``[Runtime]`` group); a runtime's version is its branch.
- AppStream metainfo (https://www.freedesktop.org/software/appstream/docs/chap-Metadata.html):
  ``/usr/share/metainfo/*.metainfo.xml`` and legacy ``/usr/share/appdata/*.appdata.xml``. Read: the component
  ``type``, ``<id>``, ``<name>``, ``<summary>``, ``<project_license>``, ``<developer>/<name>`` and the newest
  ``<release>`` (by ``date``/``timestamp``). External releases come from ``releases/<id>.releases.xml`` beside
  the file. A file a package database lists is left to that database (``firmbom:only_if_unowned``).
- OSTree (https://ostreedev.github.io/ostree/deployment/): ``/ostree/deploy/<osname>/deploy/<checksum>.<serial>.origin``
  is a GKeyFile whose ``[origin] refspec=<remote>:<ref>`` names the ref. One component per deployment.
"""

from __future__ import annotations

import logging
import posixpath
import re
import time
import xml.etree.ElementTree as ET

from ...model import Candidate, Evidence
from ._util import SMALL_LIMIT, classify_origin, detection_roots, is_file, location, owned_paths, read_text

log = logging.getLogger("firmbom.detect.appmeta")

MAX_ENTRIES = 5000
FLATPAK_APPS = "/var/lib/flatpak/app"
FLATPAK_RUNTIMES = "/var/lib/flatpak/runtime"
METAINFO_DIRS = ("/usr/share/metainfo", "/usr/share/appdata")
OSTREE_DEPLOY = "/ostree/deploy"

_IDENT = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,254}$")
_REF = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./+-]{0,511}$")
_ORIGIN = re.compile(r"^([0-9a-f]{64})\.(\d{1,9})\.origin$")
_XML_LANG = "{http://www.w3.org/XML/1998/namespace}lang"


def _names(root, path: str) -> list[str]:
    try:
        return sorted(root.listdir(path))[:MAX_ENTRIES]
    except Exception:  # noqa: BLE001
        return []


def parse_keyfile(text: str) -> dict[str, dict[str, str]]:
    """GKeyFile text: ``{group: {key: value}}``; comments skipped, first occurrence of a key wins."""
    out: dict[str, dict[str, str]] = {}
    cur: dict[str, str] | None = None
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s[0] in "#;":
            continue
        if s.startswith("[") and s.endswith("]"):
            cur = out.setdefault(s[1:-1], {})
            continue
        k, sep, v = s.partition("=")
        if cur is not None and sep and k.strip():
            cur.setdefault(k.strip(), v.strip())
    return out


def xml_root(text: str) -> ET.Element | None:
    """Root element of a metainfo or releases document. A DTD or entity declaration is refused (the usual
    attack, and never needed here); text that is not XML raises and the caller drops the record."""
    text = text.lstrip("﻿")
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        return None
    return ET.fromstring(text)


def _release_date(rel: ET.Element) -> str:
    d = (rel.get("date") or "").strip()
    if len(d) >= 10 and d[4:5] == "-" and d[7:8] == "-" and d[:4].isdigit():
        return d[:10]
    ts = (rel.get("timestamp") or "").strip()
    return time.strftime("%Y-%m-%d", time.gmtime(int(ts))) if ts.isdigit() and len(ts) <= 10 else ""


def newest_release(el: ET.Element) -> str | None:
    """Version of the latest ``<release>`` by date or timestamp (the first listed wins a tie), as written."""
    best, best_key = None, ""
    for rel in el.iter("release"):
        ver = (rel.get("version") or "").strip()
        if not ver or len(ver) > 64:
            continue
        key = _release_date(rel)
        if best is None or key > best_key:
            best, best_key = ver, key
    return best


def _plain(el: ET.Element, tag: str) -> str | None:
    """Text of the first child that is not a translation (no xml:lang)."""
    for child in el.findall(tag):
        text = " ".join((child.text or "").split())
        if text and child.get(_XML_LANG) is None:
            return text[:300]
    return None


def parse_metainfo(text: str) -> dict | None:
    """Fields of one AppStream component; None when the text is not a component with a usable id."""
    root = xml_root(text)
    if root is not None and root.tag == "components":  # flatpak and legacy files wrap one <component>
        root = next((c for c in root if c.tag in ("component", "application")), None)
    if root is None or root.tag not in ("component", "application"):
        return None
    cid = (root.findtext("id") or "").strip()
    if not _IDENT.match(cid):
        return None
    dev = root.find("developer")
    rels = root.find("releases")
    external = rels is not None and rels.get("type") == "external"
    return {
        "id": cid,
        "type": (root.get("type") or "").strip() or None,
        "name": _plain(root, "name"),
        "summary": _plain(root, "summary"),
        "license": (root.findtext("project_license") or "").strip() or None,
        "developer": (_plain(dev, "name") if dev is not None else None) or _plain(root, "developer_name"),
        "version": newest_release(rels) if rels is not None and not external else None,
        "external": external,
    }


def _read_metainfo(root, path: str) -> dict | None:
    text = read_text(root, path, SMALL_LIMIT)
    if not text:
        return None
    try:
        info = parse_metainfo(text)
        if info is not None and info["external"] and info["version"] is None:
            # <releases type="external"/>: the list lives in releases/<id>.releases.xml beside the metainfo
            rel = read_text(root, f"{posixpath.dirname(path)}/releases/{info['id']}.releases.xml", SMALL_LIMIT)
            el = xml_root(rel) if rel else None
            info["version"] = newest_release(el) if el is not None else None
        return info
    except (ET.ParseError, ValueError):
        log.debug("malformed metainfo %s", path)
        return None


def _component(*, name: str, version: str | None, ctype: str, method: str, where: str, quote: str,
               files: list[str], props: dict[str, str], group: str, info: dict | None = None,
               ref_detail: str | None = None) -> Candidate:
    """A component described by one metadata file. ``info`` carries the AppStream fields when there are any."""
    lic = [info["license"]] if info and info["license"] else []
    return Candidate(
        name=name, version=version or None, type=ctype, origin=classify_origin(lic), licenses=lic,
        supplier=(info or {}).get("developer") or None, purl_type="generic", namespace=None, files=files,
        evidence=[Evidence(method=method, detail=f"{name} {version or ref_detail or ''} described by {where}"
                           .replace("  ", " ").strip(), location=where, quote=quote, confidence=0.9)],
        properties=props, group_key=group, owns_files=True,
        description=(info or {}).get("summary") or None)


def _flatpak_install(root, kind: str, d: str, ident: str, arch: str, branch: str) -> Candidate | None:
    path = f"{d}/metadata"
    text = read_text(root, path, SMALL_LIMIT)
    section = "Application" if kind == "app" else "Runtime"
    group = parse_keyfile(text).get(section) if text else None
    if group is None or not _IDENT.match(group.get("name") or ident):
        return None
    name = group.get("name") or ident
    version: str | None = None if kind == "app" else branch
    info, files = None, [path]
    if kind == "app":
        meta = f"{d}/files/share/metainfo/{name}.metainfo.xml"
        info = _read_metainfo(root, meta)
        if info is not None:
            version = info["version"]
            files.append(meta)
    props = {"firmbom:arch": arch, "firmbom:branch": branch, "firmbom:flatpak_kind": kind}
    if group.get("runtime"):
        props["firmbom:flatpak_runtime"] = group["runtime"]
    return _component(
        name=name, version=version, ctype="application" if kind == "app" else "framework",
        method="manifest:flatpak-metadata", where=location(root, path), quote=f"[{section}]\nname={name}",
        files=owned_paths(root, files), props=props, group=f"appmeta:flatpak:{kind}:{name}/{arch}/{branch}",
        info=info, ref_detail=branch)


def _flatpak(root) -> list[Candidate]:
    out: list[Candidate] = []
    for kind, base in (("app", FLATPAK_APPS), ("runtime", FLATPAK_RUNTIMES)):
        for ident in _names(root, base):
            for arch in _names(root, f"{base}/{ident}"):
                for branch in _names(root, f"{base}/{ident}/{arch}"):
                    try:
                        c = _flatpak_install(root, kind, f"{base}/{ident}/{arch}/{branch}/active",
                                             ident, arch, branch)
                    except Exception:  # noqa: BLE001
                        log.debug("skipping flatpak install %s", ident, exc_info=True)
                    else:
                        if c is not None:
                            out.append(c)
    return out


def _appstream(root) -> list[Candidate]:
    out: list[Candidate] = []
    found = [(base, f"{base}/{f}") for base in METAINFO_DIRS for f in _names(root, base)
             if f.endswith((".metainfo.xml", ".appdata.xml"))][:MAX_ENTRIES]
    if not found:
        return out
    for base, path in found:
        try:
            info = _read_metainfo(root, path) if is_file(root, path) else None
            if info is None:
                continue
            props = {k: v for k, v in (("firmbom:appstream_type", info["type"]),
                                       ("firmbom:appstream_name", info["name"])) if v}
            props["firmbom:only_if_unowned"] = "true"  # a package database listing the file reports the package
            out.append(_component(
                name=info["id"], version=info["version"],
                ctype="application" if "application" in (info["type"] or "") else "library",
                method="manifest:appdata-legacy" if base.endswith("appdata") else "manifest:appstream-metainfo",
                where=location(root, path), quote=f"<id>{info['id']}</id>",
                files=owned_paths(root, [path]), props=props, group=f"appmeta:appstream:{info['id']}",
                info=info))
        except Exception:  # noqa: BLE001
            log.debug("skipping metainfo %s", path, exc_info=True)
    return out


def _ostree_deployment(root, osname: str, m: re.Match, path: str) -> Candidate | None:
    text = read_text(root, path, SMALL_LIMIT)
    if not text:
        return None
    refspec = parse_keyfile(text).get("origin", {}).get("refspec", "")
    remote, sep, ref = refspec.partition(":")
    if not sep:
        remote, ref = "", refspec
    if not _REF.match(ref) or ".." in ref:
        return None
    checksum, serial = m.group(1), m.group(2)
    props = {"firmbom:ostree_osname": osname, "firmbom:ostree_checksum": checksum,
             "firmbom:ostree_serial": serial}
    if remote:
        props["firmbom:ostree_remote"] = remote
    return _component(
        name=ref, version=None, ctype="operating-system", method="manifest:ostree-origin",
        where=location(root, path), quote=f"[origin]\nrefspec={refspec}", files=owned_paths(root, [path]),
        props=props, group=f"appmeta:ostree:{osname}/{checksum}.{serial}")


def _ostree(root) -> list[Candidate]:
    out: list[Candidate] = []
    for osname in _names(root, OSTREE_DEPLOY):
        d = f"{OSTREE_DEPLOY}/{osname}/deploy"
        for fname in _names(root, d) if _IDENT.match(osname) else []:
            m = _ORIGIN.match(fname)
            try:
                c = _ostree_deployment(root, osname, m, f"{d}/{fname}") if m else None
            except Exception:  # noqa: BLE001
                log.debug("skipping ostree origin %s", fname, exc_info=True)
                continue
            if c is not None:
                out.append(c)
    return out


def detect_app_metadata(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for root in detection_roots(view):
        for stage in (_flatpak, _ostree, _appstream):
            try:
                out.extend(stage(root))
            except Exception:  # noqa: BLE001
                log.exception("application metadata scan of %s failed", root.label)
    return out


DETECTORS = [detect_app_metadata]
