"""Release floors from ELF symbol versioning (.gnu.version_d).

A shared library that defines the version node ``LIBMOUNT_2.39`` (``ZLIB_1.2.12``, ``GLIBC_2.38``,
``OPENSSL_3.0.0``, ``LIBSYSTEMD_255``) contains symbols first released in that version: the library can
be no older. Projects that name their nodes after their own releases are listed in NODES; ABI-only node
names (``LIBJPEG_8.0``, ``NETTLE_8``) say nothing about the release and are not.

Each library yields a versionless sighting carrying ``firmbom:version_floor``; it folds into the package
that owns the file (or names the library when nothing else does). Compose flags a reported version below
the floor (``firmbom:version_conflict``).
"""

from __future__ import annotations

import re

from ...model import ORIGIN_OSS, Candidate, Evidence

# version-node prefix -> signature id; every node of the project encodes a release of that project
NODES = {
    "GLIBC": "glibc", "ZLIB": "zlib", "OPENSSL": "openssl", "LIBSYSTEMD": "systemd", "LIBUDEV": "systemd",
    "LIBMOUNT": "util_linux", "BLKID": "util_linux", "UUID": "util_linux", "SMARTCOLS": "util_linux",
    "FDISK": "util_linux", "XZ": "xz", "LIBXML2": "libxml2", "GCRYPT": "libgcrypt", "GCC": "gcc",
    "ATTR": "libattr", "ACL": "libacl",
}
_NODE = re.compile(r"^([A-Z][A-Z0-9]*?)_(\d+(?:[._]\d+)*[a-z]?)$")


def vkey(v: str) -> tuple:
    """Numeric sort key: "1.2.13.dfsg-1" -> (1, 2, 13); "1_1_1d" -> (1, 1, 1, 'd'); epoch dropped."""
    v = v.split(":", 1)[1] if re.match(r"^\d+:", v) else v
    m = re.match(r"v?(\d+(?:[._]\d+)*)([a-z])?(?![a-z])", v)
    if not m:
        return ()
    nums = tuple(int(x) for x in re.split(r"[._]", m.group(1)))
    return nums + ((m.group(2),) if m.group(2) else ())


def floors(version_defs: list[str]) -> dict[str, tuple[str, str]]:
    """signature id -> (highest release floor, the node that gives it)."""
    out: dict[str, tuple[str, str]] = {}
    for node in version_defs:
        m = _NODE.match(node)
        if not m or m.group(1) not in NODES:
            continue
        name = NODES[m.group(1)]
        ver = m.group(2).replace("_", ".")
        if name not in out or vkey(ver) > vkey(out[name][0]):
            out[name] = (ver, node)
    return out


def detect_symbol_versions(view, facts) -> list[Candidate]:
    from ..signatures import get_database
    sigs = get_database().signatures
    out: list[Candidate] = []
    seen: set[str] = set()
    for n in view.leaf_files():
        if n.fmt != "elf" or not n.sha256 or n.sha256 in seen:
            continue
        seen.add(n.sha256)
        ef = facts.elf(n) or {}
        defs = ef.get("version_defs") or []
        if not defs:
            continue
        for sid, (ver, node) in sorted(floors(defs).items()):
            sig = sigs.get(sid)
            if sig is None:
                continue
            out.append(Candidate(
                name=sig.name, version=None, type=sig.type, origin=ORIGIN_OSS, purl_type=sig.purl_type or "generic",
                supplier=sig.supplier, cpe=sig.cpe, licenses=[sig.license] if sig.license else [],
                files=[n.path], owns_files=False, group_key=f"sig:{sid}",
                evidence=[Evidence("elf:symbol-versions", f"defines symbol version {node}: release {ver} or later",
                                   n.path, node, 0.6)],
                properties={"firmbom:version_floor": ver, "firmbom:version_floor_basis": f"ELF version node {node}"}))
    return out


DETECTORS = [detect_symbol_versions]
