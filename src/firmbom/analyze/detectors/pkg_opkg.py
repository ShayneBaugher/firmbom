"""OpenWrt / opkg package database.

Reads ``status`` (RFC822 paragraphs), ``info/<pkg>.control`` (licence, maintainer, source when the
status lacks them) and ``info/<pkg>.list`` (installed files, absolute paths). The same layout is
checked under /rom and /overlay (squashfs lower layer, overlay upper layer).

The database need not be in its default place: ``/etc/opkg.conf`` and ``/etc/opkg/*.conf`` name it
(``option status_file``, ``option info_dir``, ``dest <name> <dir>``). PTXdist moves it to
/usr/share/opkg, which is also tried in an image that no longer has the configuration.
"""

from __future__ import annotations

import logging
import posixpath

from ...model import Candidate
from ._util import (build_package, deb_relations, detection_roots, is_file, item, node_at, os_namespace, parse_paragraphs,
                    read_records, read_text)

log = logging.getLogger("firmbom.detect.opkg")

STATUS_SUFFIXES = ("/usr/lib/opkg/status", "/var/lib/opkg/status", "/usr/share/opkg/status")
PREFIXES = ("", "/rom", "/overlay", "/overlay/upper")
MAX_CONFS = 32  # configuration files read per root and layer
MAX_DATABASES = 16  # status files the configuration may add per root and layer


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
        # the configured places first: their info_dir goes with them
        configured: list[tuple[str, str | None]] = []
        with item(facts, f"{root.label}{pre}/etc/opkg.conf"):  # a broken configuration loses only the places it names
            configured = _configured(root, pre)
        databases = configured + [(pre + suffix, None) for suffix in STATUS_SUFFIXES]
        for sp, info_dir in databases:
            node = node_at(root, sp)  # follows symlinks: /var/lib/opkg -> /usr/lib/opkg counts once
            if node is None or node.kind != "file" or node.id in seen:
                continue
            seen.add(node.id)
            text = read_records(root, sp, facts)
            if not text:
                continue
            out.extend(_scan_status(root, sp, pre, text, facts, info_dir))
    return out


def _configured(root, pre: str) -> list[tuple[str, str | None]]:
    """The databases opkg's configuration under ``pre`` names: [(status file, info directory or None)].
    Paths are read inside the image's root; one that does not exist is simply not found."""
    confs = [pre + "/etc/opkg.conf"]
    try:
        confs += [f"{pre}/etc/opkg/{n}" for n in sorted(root.listdir(pre + "/etc/opkg")) if n.endswith(".conf")]
    except Exception:  # noqa: BLE001
        log.debug("no opkg configuration directory in %s", root.label, exc_info=True)
    options: dict[str, str] = {}
    dests: list[str] = []
    for path in confs[:MAX_CONFS]:
        for line in (read_text(root, path) or "").splitlines():
            words = line.split()
            if len(words) >= 3 and words[0] == "option":
                options.setdefault(words[1], words[2])
            elif len(words) >= 3 and words[0] == "dest":
                dests.append(words[2])
    status, info = options.get("status_file"), options.get("info_dir")
    info = pre + "/" + info.strip("/") if info else None
    out: list[tuple[str, str | None]] = []
    if status:
        out.append((pre + "/" + status.strip("/"), info))
    for dest in dests[:MAX_DATABASES]:
        base = "/" + dest.strip("/")
        if base == "/":
            continue
        # another installation destination keeps its own database, at the configured place under it or the default
        for rel in [status] if status else ["usr/lib/opkg/status", "var/lib/opkg/status"]:
            out.append((f"{pre}{base}/{rel.strip('/')}", None))
    return out[:MAX_DATABASES]


def _scan_status(root, sp: str, pre: str, text: str, facts=None, info_dir: str | None = None) -> list[Candidate]:
    info_dir = info_dir or posixpath.dirname(sp) + "/info"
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
        with item(facts, f"{root.label}{sp} ({name})"):
            out.append(_package(root, sp, pre, info_dir, name, para, ns))
    return out


def _stub(root, pre: str, info_dir: str, name: str, para: dict[str, str]) -> bool:
    """A package that installs nothing but placeholder files ships no code: OpenWrt's "libiconv" and "libintl"
    built against the C library's own functions (Version "7", only /tmp/.libiconv-placeholder)."""
    files = _installed_files(root, pre, info_dir, name, para)
    return bool(files) and all(f.endswith("-placeholder") for f in files)


def _package(root, sp, pre, info_dir, name, para, ns) -> Candidate:
    ctrl = _control(root, info_dir, name)
    source = para.get("Source") or ctrl.get("Source")
    if source and "://" in source:
        source = None  # a home page, not a source package (PTXdist writes its own URL in every package)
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
        source=source,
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
