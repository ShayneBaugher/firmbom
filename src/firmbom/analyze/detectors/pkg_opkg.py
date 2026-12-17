"""OpenWrt / opkg package database.

Reads ``status`` (RFC822 paragraphs), ``info/<pkg>.control`` (licence, maintainer, source when the
status lacks them) and ``info/<pkg>.list`` (installed files, absolute paths). The same layout is
checked under /rom and /overlay (squashfs lower layer, overlay upper layer).
"""

from __future__ import annotations

import logging
import posixpath

from ...model import Candidate
from ._util import (build_package, deb_relations, detection_roots, is_file, node_at, os_namespace, parse_paragraphs,
                    read_records, read_text)

log = logging.getLogger("firmbom.detect.opkg")

STATUS_SUFFIXES = ("/usr/lib/opkg/status", "/var/lib/opkg/status")
PREFIXES = ("", "/rom", "/overlay", "/overlay/upper")


def detect_opkg(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for root in detection_roots(view):
        try:
            out.extend(_scan_root(root, facts))
        except Exception as e:  # noqa: BLE001 - a broken database must not stop the scan; it makes it partial
            log.exception("opkg scan of %s failed", root.label)
            errors = getattr(facts, "errors", None)
            if errors is not None:
                errors.append({"where": f"{root.label}: opkg database", "error": f"{type(e).__name__}: {e}"[:300]})
    return out


DETECTORS = [detect_opkg]


def _scan_root(root, facts=None) -> list[Candidate]:
    out: list[Candidate] = []
    seen: set[int] = set()
    for pre in PREFIXES:
        for suffix in STATUS_SUFFIXES:
            sp = pre + suffix
            node = node_at(root, sp)  # follows symlinks: /var/lib/opkg -> /usr/lib/opkg counts once
            if node is None or node.kind != "file" or node.id in seen:
                continue
            seen.add(node.id)
            text = read_records(root, sp, facts)
            if not text:
                continue
            out.extend(_scan_status(root, sp, pre, text))
    return out


def _scan_status(root, sp: str, pre: str, text: str) -> list[Candidate]:
    info_dir = posixpath.dirname(sp) + "/info"
    paras = parse_paragraphs(text)
    # with no os-release: OpenEmbedded records the recipe ("Source: openssh_9.6p1.bb"), OpenWrt a feed path
    # (the status may leave Source to info/<pkg>.control: the first few packages' control files decide)
    yocto = any(p.get("Source", "").strip().endswith(".bb") for p in paras) or any(
        _control(root, info_dir, p.get("Package", "").strip()).get("Source", "").strip().endswith(".bb")
        for p in paras[:5] if p.get("Package", "").strip() and not p.get("Source")) \
        or is_file(root, "/usr/share/common-licenses/license.manifest")  # Yocto's image licence manifest
    ns = os_namespace(root, default="yocto" if yocto else "openwrt")
    out: list[Candidate] = []
    for para in paras:
        name = para.get("Package", "").strip()
        if not name or "not-installed" in para.get("Status", "") or _stub(root, pre, info_dir, name, para):
            continue
        try:
            out.append(_package(root, sp, pre, info_dir, name, para, ns))
        except Exception:  # noqa: BLE001
            log.debug("skipping malformed opkg record %r in %s", name, sp, exc_info=True)
    return out


def _stub(root, pre: str, info_dir: str, name: str, para: dict[str, str]) -> bool:
    """A package that installs nothing but placeholder files ships no code: OpenWrt's "libiconv" and "libintl"
    built against the C library's own functions (Version "7", only /tmp/.libiconv-placeholder)."""
    files = _installed_files(root, pre, info_dir, name, para)
    return bool(files) and all(f.endswith("-placeholder") for f in files)


def _package(root, sp, pre, info_dir, name, para, ns) -> Candidate:
    ctrl = _control(root, info_dir, name)
    return build_package(
        root, sp,
        name=name,
        version=para.get("Version") or ctrl.get("Version"),
        purl_type="opkg",
        namespace=ns,
        method="package-db:opkg",
        rel_paths=_installed_files(root, pre, info_dir, name, para),
        supplier=para.get("Maintainer") or ctrl.get("Maintainer"),
        licenses=[para.get("License") or ctrl.get("License")],
        source=para.get("Source") or ctrl.get("Source"),
        arch=para.get("Architecture") or ctrl.get("Architecture"),
        depends=deb_relations(para.get("Pre-Depends") or ctrl.get("Pre-Depends"),
                              para.get("Depends") or ctrl.get("Depends")),
        provides=[n for g in deb_relations(para.get("Provides") or ctrl.get("Provides")) for n in g],
    )


def _control(root, info_dir: str, name: str) -> dict[str, str]:
    for d in dict.fromkeys([info_dir, "/usr/lib/opkg/info"]):
        t = read_text(root, f"{d}/{name}.control")
        if t:
            paras = parse_paragraphs(t)
            if paras:
                return paras[0]
    return {}


def _installed_files(root, pre: str, info_dir: str, name: str, para: dict[str, str]) -> list[str]:
    listed: list[str] = []
    for line in para.get("Installed-Files", "").splitlines():
        parts = line.split()
        if parts:
            listed.append(parts[0])
    lst = None
    for d in dict.fromkeys([info_dir, "/usr/lib/opkg/info"]):
        lst = read_text(root, f"{d}/{name}.list")
        if lst is not None:
            break
    if lst:
        # opkg >= 0.4 writes "path<TAB>mode" (e.g. "/sbin/badblocks\t0100755"); paths may contain spaces
        listed += [ln.split("\t", 1)[0].strip() for ln in lst.splitlines() if ln.strip()]
    rel: list[str] = []
    for p in listed:
        p = "/" + p.lstrip("/")
        rel.append(p)
        if pre:
            # the DB under /rom or /overlay: the same listed path may also live under that prefix
            rel.append(pre + p)
    return rel
