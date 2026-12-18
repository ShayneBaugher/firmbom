"""Core data model shared by extraction, analysis, composition and output."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# --- file tree ---------------------------------------------------------------


@dataclass
class Node:
    """One entry of the virtual file tree built while unpacking an image.

    ``path`` is the virtual path, e.g. ``fw.bin/squashfs@0x40000/usr/bin/busybox``.
    Regular files have their content in the blob store under ``sha256``.
    """

    id: int
    path: str
    kind: str  # "file" | "dir" | "symlink" | "other"
    parent: int | None
    size: int = 0
    sha256: str | None = None
    fmt: str | None = None  # format identified at offset 0 ("elf", "squashfs", ...)
    link_target: str | None = None
    mode: int | None = None
    # Node id of the filesystem root this node lives under (a node whose
    # children form a rooted tree, e.g. an extracted squashfs). None = loose file.
    root: int | None = None
    # Path of this node relative to its filesystem root ("/usr/bin/busybox").
    rel: str | None = None
    extracted: bool = False  # True if this node was unpacked into children
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def is_data(self) -> bool:
        """A leaf no format claimed: unknown (`data`), or a raw image the engine only named (`meta['named_leaf']`)."""
        return self.fmt in (None, "data") or "named_leaf" in self.meta


# --- evidence & components ---------------------------------------------------


@dataclass
class Evidence:
    method: str  # e.g. "package-db:opkg", "signature:openssl", "elf:soname"
    detail: str  # human readable explanation
    location: str | None = None  # virtual path (optionally "#0x1234" offset)
    quote: str | None = None  # exact text observed in the image
    confidence: float = 0.5

    def to_dict(self) -> dict[str, Any]:
        d = {"method": self.method, "detail": self.detail, "confidence": round(self.confidence, 3)}
        if self.location:
            d["location"] = self.location
        if self.quote:
            d["quote"] = self.quote
        return d


ORIGIN_OSS = "open-source"
ORIGIN_PROPRIETARY = "proprietary"
ORIGIN_UNKNOWN = "unknown"

# Candidate property of an owning group that a build system formed rather than an identity (every binary QNX's
# build system stamped): a file of it that a sighting names as its project's own file goes to that project.
# Compose drops the property from the output.
YIELDS_TO_IDENTIFIED = "firmbom:yields_to_identified"
# ... its value for a group named only by its file's own metadata (a QNX_info NAME without TAGID): it yields too,
# but is no build system that built the project ("true" otherwise)
YIELDS_NAME_ONLY = "name-only"


@dataclass
class Candidate:
    """A component sighting produced by one detector; composition merges these."""

    name: str
    version: str | None = None
    type: str = "library"  # CycloneDX component type
    supplier: str | None = None
    origin: str = ORIGIN_UNKNOWN
    licenses: list[str] = field(default_factory=list)
    purl_type: str | None = None  # "generic", "deb", "opkg", "apk", "rpm", "golang", ...
    namespace: str | None = None
    cpe: str | None = None  # CPE 2.3 vendor:product hint, "vendor:product"
    files: list[str] = field(default_factory=list)  # virtual paths
    evidence: list[Evidence] = field(default_factory=list)
    properties: dict[str, str] = field(default_factory=dict)
    # A key that groups sightings that must merge (e.g. package name in a pkgdb).
    group_key: str | None = None
    # True if the sighting owns its files (package-db ownership); owners win
    # file attribution over signature sightings.
    owns_files: bool = False
    description: str | None = None


@dataclass
class Component:
    bom_ref: str
    name: str
    version: str | None
    type: str
    origin: str
    supplier: str | None = None
    licenses: list[str] = field(default_factory=list)
    purl: str | None = None
    cpe: str | None = None
    files: list[str] = field(default_factory=list)
    hashes: dict[str, str] = field(default_factory=dict)
    evidence: list[Evidence] = field(default_factory=list)
    confidence: float = 0.5
    properties: dict[str, str] = field(default_factory=dict)
    description: str | None = None
    contains: list[str] = field(default_factory=list)  # bom_refs of sub-components
    version_conflicts: list[str] = field(default_factory=list)
    copyright: list[str] = field(default_factory=list)  # statements from the component's shipped notices


@dataclass
class ScanStats:
    input_bytes: int = 0
    nodes: int = 0
    files: int = 0
    unique_blobs: int = 0
    extracted_containers: int = 0
    unextracted_containers: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    limits_hit: list[str] = field(default_factory=list)
    carve_rejects: int = 0
    # carved containers whose handler accepted the header and then failed: content that may be hidden
    carve_failures: list[dict[str, Any]] = field(default_factory=list)
    attributed_files: int = 0
    executable_files: int = 0
    attributed_executables: int = 0
    seconds: float = 0.0
