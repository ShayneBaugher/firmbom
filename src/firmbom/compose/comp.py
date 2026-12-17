"""The labeler's working component: a component being assembled from sightings before it is written out."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..core.names import ALIASES, base_name as _base
from ..core.versions import pre_release_apart, versions_agree
from ..model import ORIGIN_UNKNOWN, Candidate, Evidence

VERSION_CONF_MARGIN = 0.25  # how much stronger a release's pooled evidence must be to replace a version already held

# Evidence that is a file's own statement of its release: a licence banner or version constant of a web asset, a
# version string a signature reads. A release a directory name, a file name, a build path or a package database
# only echoes is not (it may drop the "beta" the file itself spells).
_OWN_STATEMENT = ("web-asset:banner", "web-asset:version-constant", "signature:")


def separate_releases(a_version: str | None, a_methods, b_version: str | None, b_methods) -> bool:
    """Whether two sightings state two releases that `versions_agree` would fold: a pre-release and its final
    release ("1.0.1-beta.4", "1.0.1"), each stated by a file's own banner. Where either release is only echoed
    by a name, the pre-release's spelling is the same single copy's and they fold."""
    return bool(a_version and b_version and pre_release_apart(a_version, b_version)
                and any(str(m).startswith(_OWN_STATEMENT) for m in a_methods)
                and any(str(m).startswith(_OWN_STATEMENT) for m in b_methods))


def _pooled(methods: dict[str, float]) -> float:
    """The support of one release: independent detectors that agree add up (noisy-OR); each counts once, however
    many files it saw."""
    miss = 1.0
    for conf in methods.values():
        miss *= 1.0 - min(max(conf, 0.0), 0.99)
    return 1.0 - miss


@dataclass
class _Comp:
    key: tuple[str, str]
    name: str
    version: str | None
    type: str
    origin: str
    supplier: str | None = None
    licenses: list[str] = field(default_factory=list)
    purl_type: str | None = None
    namespace: str | None = None
    cpe: str | None = None
    files: set[str] = field(default_factory=set)
    evidence: list[Evidence] = field(default_factory=list)
    properties: dict[str, str] = field(default_factory=dict)
    owner: bool = False
    group_key: str = ""
    description: str | None = None
    conflicts: set[str] = field(default_factory=set)
    embedded_in: set[tuple[str, str]] = field(default_factory=set)
    other_names: set[str] = field(default_factory=set)
    cpe_part: str | None = None
    copyright: list[str] = field(default_factory=list)
    support: dict[str, dict[str, float]] = field(default_factory=dict)  # release -> {detector: confidence}

    def __post_init__(self) -> None:
        if self.version:
            self._back(self.version, self.evidence)

    def _back(self, version: str, evidence: list) -> None:
        methods = self.support.setdefault(version, {})
        for e in evidence:
            methods[e.method] = max(e.confidence, methods.get(e.method, 0.0))

    def stated_apart_from(self, version: str | None, methods) -> bool:
        """Whether this component's release and another sighting's are a pre-release and its final release, each
        stated by a file's own banner."""
        return separate_releases(self.version, self.support.get(self.version or "", {}), version, methods)

    def _support(self, version: str) -> float:
        """Pooled support of ``version``, counting the sightings of releases that agree with it."""
        methods: dict[str, float] = {}
        for v, m in self.support.items():
            if v == version or versions_agree(v, version):
                for k, conf in m.items():
                    methods[k] = max(conf, methods.get(k, 0.0))
        return _pooled(methods)

    def absorb(self, c: Candidate) -> None:
        if self.version and not self.support.get(self.version):
            # a release set, or evidence added, after the component was made: what it holds backs that release
            self._back(self.version, self.evidence)
        if c.version:
            self._back(c.version, c.evidence)
        self.files.update(c.files)
        self.evidence.extend(c.evidence)
        for lic in c.licenses:
            if lic and lic not in self.licenses:
                self.licenses.append(lic)
        self.supplier = self.supplier or c.supplier
        self.cpe = self.cpe or c.cpe
        self.description = self.description or c.description
        for k, v in c.properties.items():
            self.properties.setdefault(k, v)
        if self.origin == ORIGIN_UNKNOWN and c.origin != ORIGIN_UNKNOWN:
            self.origin = c.origin
        if c.version and self.version and not versions_agree(self.version, c.version):
            if not self.owner and self._support(c.version) >= self._support(self.version) + VERSION_CONF_MARGIN:
                # a release with clearly more support (a build path against a soname guess, or two detectors against
                # one) wins whatever arrived first; the displaced one stays visible as a conflict
                self.conflicts.add(self.version)
                self.conflicts.discard(c.version)
                self.version = c.version
            else:
                self.conflicts.add(c.version)
        elif c.version and not self.version:
            self.version = c.version
        elif (c.version and len(c.version) > len(self.version or "") and c.version.startswith(self.version or "")
              and self.properties.get("firmbom:signature")
              and any(e.method == f"signature:{self.properties['firmbom:signature']}" for e in c.evidence)):
            # the same signature's fuller statement of the same release: openssh's "OpenSSH_9.8p1" beside a
            # tool's "OpenSSH_9.8" (a package database's version is never replaced)
            self.version = c.version
        if c.name != self.name:
            self.other_names.add(c.name)
        if c.namespace and not self.namespace and c.purl_type == self.purl_type and _base(c.name) == _base(self.name):
            self.namespace = c.namespace  # a jar manifest names no Maven group; its classes do
        if c.type == "operating-system":
            # the CPE part follows the sighting (kernel CVEs are filed against cpe:2.3:o:linux:linux_kernel);
            # the component type only when the package *is* the OS (the "kernel" package, not kmod-*)
            self.cpe_part = "o"
            if self.type in ("library", "application") and (
                    _base(self.name) == _base(c.name) or _base(self.name) in ALIASES.get(c.name, set())):
                self.type = "operating-system"


def _recipe_of(source: str) -> str:
    """Source recipe/package name of a package-DB source field: Yocto "sudo_1.9.17p2.bb" -> "sudo",
    Debian/OpenWrt "openssl" -> "openssl"."""
    s = source.strip().rsplit("/", 1)[-1]
    if s.endswith(".bb"):
        s = s[:-3]
        name, sep, ver = s.rpartition("_")
        if sep and (ver[:1].isdigit() or ver in ("git", "svn")):
            s = name
    return s.lower()
