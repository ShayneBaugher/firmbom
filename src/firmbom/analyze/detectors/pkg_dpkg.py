"""Debian / Ubuntu dpkg database, plus distroless status.d fragments.

Licences are not in the dpkg status file: they come from /usr/share/doc/<pkg>/copyright (every DEP-5
``License:``, else the licence texts of a free-form file). Files come from /var/lib/dpkg/info/<pkg>[:arch].list.
A package maintained by Debian or Ubuntu outside the non-free archive components is open source by archive
policy even when its copyright file was stripped from the image.
"""

from __future__ import annotations

import logging
import re

from ...model import ORIGIN_OSS, ORIGIN_UNKNOWN, Candidate
from ...package_identity import deb_source
from ..licenses import detect_licenses
from ._util import SMALL_LIMIT, build_package, deb_relations, verify_digests, detection_roots, is_file, node_at, os_id, parse_paragraphs, read_records, read_text

log = logging.getLogger("firmbom.detect.dpkg")

STATUS = "/var/lib/dpkg/status"
STATUS_D = "/var/lib/dpkg/status.d"
INFO = "/var/lib/dpkg/info"
DOC = "/usr/share/doc"

_LICENSE_RE = re.compile(r"^License:[ \t]*(.+?)[ \t]*$", re.M)
MAX_LICENSES = 16
_COMMON_LICENSES = re.compile(r"/usr/share/common-licenses/((?:L?GPL|GFDL|MPL|CC0|Apache|Artistic|BSD)[-\w.]*)")
_LATER = re.compile(r"(?i)any later version")
_DISTRO_MAINTAINER = re.compile(r"(?i)@(?:lists\.)?(?:ubuntu\.com|debian\.org|canonical\.com)\b|"
                                r"@lists\.alioth\.debian\.org|@tracker\.debian\.org")
# contrib is free software that depends on non-free software: still DFSG-free itself
_NON_FREE_SECTION = re.compile(r"(?i)^(?:non-free(?:-firmware)?|restricted|multiverse)/")


def detect_dpkg(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for root in detection_roots(view):
        try:
            out.extend(_scan_root(root, facts))
        except Exception as e:  # noqa: BLE001 - recorded: a lost package database makes the scan partial
            log.exception("dpkg scan of %s failed", root.label)
            errors = getattr(facts, "errors", None)
            if errors is not None:
                errors.append({"where": f"{root.label}: dpkg database", "error": f"{type(e).__name__}: {e}"[:300]})
    return out


DETECTORS = [detect_dpkg]


def _scan_root(root, facts=None) -> list[Candidate]:
    ns = os_id(root) or ("debian" if is_file(root, "/etc/debian_version") else None)
    out: list[Candidate] = []
    seen: set[int] = set()

    node = node_at(root, STATUS)
    if node is not None and node.kind == "file":
        seen.add(node.id)
        text = read_records(root, STATUS, facts)  # a truncated database is recorded, not silently cut
        if text:
            out.extend(_records(root, STATUS, text, ns, "package-db:dpkg"))

    # distroless images keep one RFC822 paragraph per file in status.d
    try:
        names = sorted(root.listdir(STATUS_D))
    except Exception:  # noqa: BLE001
        names = []
    for n in names:
        path = f"{STATUS_D}/{n}"
        fn = node_at(root, path)
        if fn is None or fn.kind != "file" or fn.id in seen:
            continue
        seen.add(fn.id)
        text = read_text(root, path)
        if text:
            out.extend(_records(root, path, text, ns, "package-db:dpkg-distroless"))
    return out


def _records(root, db: str, text: str, ns: str | None, method: str) -> list[Candidate]:
    out: list[Candidate] = []
    for para in parse_paragraphs(text):
        try:
            cand = _package(root, db, para, ns, method)
        except Exception:  # noqa: BLE001
            log.debug("skipping malformed dpkg record in %s", db, exc_info=True)
            continue
        if cand is not None:
            out.append(cand)
    return out


def _package(root, db: str, para: dict[str, str], ns: str | None, method: str) -> Candidate | None:
    name = para.get("Package", "").strip()
    if not name:
        return None
    status = para.get("Status", "").split()
    if status and status[-1] != "installed":  # 'deinstall ok config-files', 'not-installed', ...
        return None
    arch = para.get("Architecture") or None
    source_raw = para.get("Source", "")
    source, source_version = deb_source(source_raw)
    maintainer = para.get("Maintainer") or None
    cand = build_package(
        root, db,
        name=name,
        version=para.get("Version") or None,
        purl_type="deb",
        namespace=ns,
        method=method,
        rel_paths=_listed_files(root, name, arch),
        supplier=maintainer,
        licenses=_copyright_licenses(root, name),
        source=source,
        source_version=source_version,
        arch=arch,
        depends=deb_relations(para.get("Pre-Depends"), para.get("Depends")),
        provides=[n for g in deb_relations(para.get("Provides")) for n in g],
    )
    if source_raw:
        cand.properties["firmbom:deb_source"] = source_raw
    if cand.origin == ORIGIN_UNKNOWN and _DISTRO_MAINTAINER.search(maintainer or "") \
            and not _NON_FREE_SECTION.match(para.get("Section", "")):
        # Debian main / Ubuntu main+universe hold only free software (DFSG); the archive component is the
        # Section prefix ("non-free/libs", "restricted/misc", "multiverse/video"). Licence not recorded here.
        cand.origin = ORIGIN_OSS
        cand.properties["firmbom:origin_basis"] = "distribution archive policy (DFSG)"
    verify_digests(root, cand, _md5sums(root, name, arch))
    return cand


def _md5sums(root, name: str, arch: str | None) -> dict[str, tuple[str, str]]:
    """/var/lib/dpkg/info/<pkg>[:arch].md5sums: "<md5>  <path without leading slash>" (conffiles excluded)."""
    for p in ([f"{INFO}/{name}:{arch}.md5sums"] if arch else []) + [f"{INFO}/{name}.md5sums"]:
        t = read_text(root, p)
        if t is None:
            continue
        out: dict[str, tuple[str, str]] = {}
        for ln in t.splitlines():
            digest, _, rel = ln.strip().partition(" ")
            rel = rel.strip()
            if len(digest) == 32 and rel:
                out["/" + rel.lstrip("/")] = ("md5", digest)
        return out
    return {}


def _listed_files(root, name: str, arch: str | None) -> list[str]:
    candidates = []
    if arch:
        candidates.append(f"{INFO}/{name}:{arch}.list")
    candidates.append(f"{INFO}/{name}.list")
    for p in candidates:
        t = read_text(root, p)
        if t is not None:
            return [ln.strip() for ln in t.splitlines() if ln.strip()]
    return []


def _copyright_licenses(root, name: str) -> list[str]:
    """Every licence a package's copyright file declares: each DEP-5 ``License:`` (one per Files stanza: the
    program, a bundled library, a public-domain file ...), else licence texts and notices found in a
    free-form file, else its pointers into /usr/share/common-licenses."""
    t = read_text(root, f"{DOC}/{name}/copyright", SMALL_LIMIT)
    if not t:
        return []
    out: list[str] = []
    for lic in _LICENSE_RE.findall(t):
        if lic not in out and len(out) < MAX_LICENSES:
            out.append(lic)
    if out:
        return out
    out = list(detect_licenses(t))
    if out:
        return out
    for ref in _COMMON_LICENSES.findall(t):
        lic = ref + ("+" if _LATER.search(t) and ref.startswith(("GPL", "LGPL")) else "")
        if lic not in out:
            out.append(lic)
    return out
