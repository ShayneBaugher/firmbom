"""What the vulnerability engine matches and reports: a ``Subject`` (one SBOM component's identities) and a
``Finding``, and how SBOM components become subjects."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from ..core.identifiers import norm_hashes
from ..package_identity import deb_source, rpm_source


@dataclass
class Finding:
    id: str  # CVE id, or the advisory id when it has none (GHSA-..., PYSEC-...)
    component: str  # bom-ref of the component the finding is reported on
    name: str
    version: str
    source: str  # "nvd" or the OSV ecosystem ("Debian:12")
    advisories: list[str] = field(default_factory=list)  # OSV ids that state it (DEBIAN-CVE-..., DSA-..., GHSA-...)
    fixed: str | None = None  # published fixed release or inferred exclusive boundary
    basis: str = ""  # how the match was made, for the reader
    severity: str | None = None
    score: float | None = None
    vector: str | None = None
    rating_source: str | None = None
    cwes: list[str] = field(default_factory=list)
    description: str = ""
    kev: bool = False
    epss: float | None = None
    published: str | None = None
    # every component that ships the same vulnerable code (a kernel and its module packages, the binary
    # packages of one source package), the reported one first
    affects: list[str] = field(default_factory=list)
    # the vulnerable project as the source names it: the NVD product (the applicability checks look it up)
    project: str | None = None
    # VEX analysis when firmbom can show the component is not affected: {"state": "not_affected",
    # "justification": "code_not_present", "detail": ...} (a kernel CVE in code the kernel configuration leaves out)
    analysis: dict[str, str] | None = None
    # what each applicability check said (firmbom.applic): [{"layer", "check", "result", "detail", ...}]
    applicability: list[dict[str, Any]] = field(default_factory=list)
    # reachability signals: they rank a finding, they never decide it
    signals: dict[str, Any] | None = None
    # prioritisation (V6): EPSS percentile; CISA KEV due date and ransomware flag; public exploits ("exploitdb:<id>",
    # "metasploit:<module>"); the upstream project's release cycle of this component (endoflife.date)
    epss_percentile: float | None = None
    kev_due: str | None = None
    kev_ransomware: str | None = None
    exploits: list[str] = field(default_factory=list)
    eol: dict[str, Any] | None = None
    # V5: the other sources' claims on this version that disagree with the one reported (see _disagreements)
    range_disagreements: list[dict[str, Any]] = field(default_factory=list)
    # 1 = first to act on among the findings not marked not affected (see _priority_key)
    priority: int | None = None
    # an unversioned component matched on every release its fingerprint allows (version is then ""), oldest first
    candidate_versions: list[str] = field(default_factory=list)
    # V2/K5: a distribution's package matched on the release's candidate versions: "affected" when every candidate
    # has the CVE, "possibly_affected" when only some do (update level unknown); None for a single known version
    tier: str | None = None
    range_end: str | None = None  # exclusive range boundary, with no published fix attached to it
    has_upper_bound: bool = False  # an advisory supplies a bound, even if it supplies no usable fix version
    affected_versions: dict[str, str] | None = None  # installed versions that differ from the advisory lookup
    _targets: set[str] = field(default_factory=set, repr=False)

    def to_dict(self) -> dict[str, Any]:
        d = {k: v for k, v in self.__dict__.items() if not k.startswith("_") and v not in (None, "", [], False)}
        if self.fixed:
            d["fixed_in"] = self.fixed  # the same release as "fixed", under the name the outputs use
            d["fix_basis"] = "range_end" if self.fixed == self.range_end else "published"
            if self.source in ("nvd", "cve5") and d["fix_basis"] == "published":
                d["fixed_evidence"] = "published"  # distinguishes this from inferred fixes in older reports
            d.pop("has_upper_bound", None)  # the fixed version already describes the bound
        return d


@dataclass
class Subject:
    """What the matcher needs of a component."""
    ref: str
    name: str
    version: str | None
    purl: str | None
    cpe: str | None
    source_package: str | None = None
    upstream_version: str | None = None
    image: str | None = None
    # releases the binary's features allow when no version was established (firmbom:possible_versions)
    possible_versions: tuple[str, ...] = ()
    # the component's hashes as {algorithm: hex} (vex_io.norm_hashes); a VEX statement that names hashes is compared
    hashes: dict[str, str] | None = None
    changelog_cves: frozenset[str] = frozenset()  # CVEs the package's own changelog says it fixed
    # the versions a distribution's package recorded by its files (firmbom:recorded_versions, contradicted builds)
    recorded_versions: tuple[str, ...] = ()
    # K5: (ecosystem, source package) when the component is the distribution's build with an unknown update level;
    # its possible_versions are then the source versions the release ships with its upstream version
    distro_inferred: tuple[str, str] | None = None
    # the component came from a package database (a source package or a package-db evidence method): the gate the
    # reviewed product map follows too (compose._cpe_by_name); a file-named grouping is not judged by a name map
    package_db: bool = False
    source_version: str | None = None
    source_raw: str | None = None


def purl_parts(purl: str) -> tuple[str, str, str, str | None, dict[str, str]] | None:
    m = re.match(r"^pkg:([a-z0-9.+-]+)/(.+?)(?:@([^?#]+))?(?:\?([^#]*))?(?:#.*)?$", purl or "")
    if not m:
        return None
    from urllib.parse import unquote
    t, path, ver, q = m.group(1), m.group(2), m.group(3), m.group(4)
    segs = [unquote(s) for s in path.split("/")]
    name = segs[-1]
    ns = "/".join(segs[:-1])
    quals = {}
    for kv in (q or "").split("&"):
        if "=" in kv:
            k, v = kv.split("=", 1)
            quals[k] = unquote(v)
    return t, ns, name, unquote(ver) if ver else None, quals


DISTRO_PACKAGE_TYPES = ("deb", "apk", "rpm", "opkg", "alpm", "ebuild")


def source_coordinate(subj: Subject, p: tuple) -> tuple[str | None, str | None, bool]:
    """Read source coordinates from inventory and supplier purls, including older scan reports."""
    kind, _ns, _name, _pver, quals = p
    name, version = subj.source_package, subj.source_version
    if kind == "rpm" and (subj.source_raw or (name or "").endswith(".rpm")):
        raw_name, raw_version, raw_release = rpm_source(subj.source_raw or name or "")
        if raw_name:
            if (name and not name.endswith(".rpm") and name != raw_name) or (
                    version and raw_version and version.split(":")[-1] != f"{raw_version}-{raw_release}"):
                return None, None, True
            name = raw_name
            version = version or f"{raw_version}-{raw_release}"
        elif name and name.endswith(".rpm"):
            name = None  # an older report stored the whole source tag here
    elif kind == "deb" and subj.source_raw:
        raw_name, raw_version = deb_source(subj.source_raw)
        if not raw_name or (name and name != raw_name) or (version and raw_version and version != raw_version):
            return None, None, True
        name, version = raw_name, version or raw_version
    other_name, _, other_version = (quals.get("upstream") or "").strip().partition("@")
    if (other_name and name and name != other_name) or (other_version and version and version != other_version):
        return None, None, True
    return name or other_name or None, version or other_version or None, False


MAX_CANDIDATES = 40  # more possible releases than this is no reading of the version at all


def _possible_versions(raw: str | None) -> tuple[str, ...]:
    vs = sorted({v.strip() for v in (raw or "").split(",") if v.strip()})
    return tuple(vs) if 0 < len(vs) <= MAX_CANDIDATES else ()


def subjects_from_components(components: Iterable) -> tuple[list[Subject], dict[str, Any]]:
    """Subjects from firmbom components (model objects or scan.json dicts), and the image's distribution."""
    subs = []
    os_id = os_ver = None
    distributions = {}
    for c in components:
        get = c.get if isinstance(c, dict) else (lambda k, _c=c: getattr(_c, k, None))
        props = get("properties") or {}
        image = props.get("firmbom:image")
        if get("type") == "operating-system" and props.get("firmbom:os_id"):
            distro = (props["firmbom:os_id"], get("version"))
            if image:
                distributions.setdefault(image, distro)
            elif os_id is None:
                os_id, os_ver = distro
        if get("type") == "cryptographic-asset":
            continue
        methods = [(e.get("method") if isinstance(e, dict) else getattr(e, "method", None)) or ""
                   for e in (get("evidence") or [])]
        subs.append(Subject(ref=get("bom_ref"), name=get("name"), version=get("version"), purl=get("purl"),
                            cpe=get("cpe"), source_package=props.get("firmbom:source_package"),
                            source_version=props.get("firmbom:source_version"),
                            source_raw=props.get("firmbom:rpm_sourcerpm") or props.get("firmbom:deb_source"),
                            upstream_version=props.get("firmbom:upstream_version"), image=image,
                            possible_versions=_possible_versions(props.get("firmbom:possible_versions")),
                            hashes=norm_hashes(get("hashes")) or None,
                            changelog_cves=frozenset((props.get("firmbom:changelog_cves") or "").split()),
                            recorded_versions=_csv(props.get("firmbom:recorded_versions")),
                            package_db=bool(props.get("firmbom:source_package")) or
                            any(str(m).startswith("package-db:") for m in methods)))
    return subs, {"os_id": os_id, "os_version": os_ver, "distributions": distributions}


def _csv(raw: str | None) -> tuple[str, ...]:
    return tuple(x.strip() for x in (raw or "").split(",") if x.strip())
