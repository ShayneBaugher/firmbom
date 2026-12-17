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
from ._util import item

# version-node prefix -> signature id; every node of the project encodes a release of that project
NODES = {
    "GLIBC": "glibc", "ZLIB": "zlib", "OPENSSL": "openssl", "LIBSYSTEMD": "systemd", "LIBUDEV": "systemd",
    "LIBMOUNT": "util_linux", "BLKID": "util_linux", "UUID": "util_linux", "SMARTCOLS": "util_linux",
    "FDISK": "util_linux", "XZ": "xz", "LIBXML2": "libxml2", "GCRYPT": "libgcrypt", "GCC": "gcc",
    "ATTR": "libattr", "ACL": "libacl",
}
# The project's own libraries (soname or file name). Other libraries reuse node names: libgcc_s defines
# GLIBC_2.0 compatibility nodes on 32-bit Arm, libxslt's version script names its nodes LIBXML2_*.
OWN_LIBS = {
    "GLIBC": r"(?:libc|ld|ld-linux[\w.-]*|libm|libmvec|libpthread|libdl|librt|libresolv|libnsl|libutil|libanl|"
             r"libBrokenLocale|libcrypt|libnss_\w+|libthread_db|libc_malloc_debug|libmemusage|libpcprofile|"
             r"libcidn|libSegFault)",
    "ZLIB": r"libz", "OPENSSL": r"lib(?:ssl|crypto)", "LIBSYSTEMD": r"libsystemd", "LIBUDEV": r"libudev",
    "LIBMOUNT": r"libmount", "BLKID": r"libblkid", "UUID": r"libuuid", "SMARTCOLS": r"libsmartcols",
    "FDISK": r"libfdisk", "XZ": r"liblzma", "LIBXML2": r"libxml2", "GCRYPT": r"libgcrypt",
    "GCC": r"lib(?:gcc_s|stdc\+\+|gfortran|gomp|atomic|quadmath|itm)", "ATTR": r"libattr", "ACL": r"libacl",
}
_OWN = {k: re.compile(rf"^{v}(?:[-.][\w.+-]*)?\.so(?:\.[\d.]+)?$") for k, v in OWN_LIBS.items()}
# the last LIBUDEV node eudev shares with systemd (eudev forked from systemd 196 and followed its ABI to 215)
UDEV_SHARED_MAX = 215
_NODE = re.compile(r"^([A-Z][A-Z0-9]*?)_(\d+(?:[._]\d+)*[a-z]?)$")


def vkey(v: str) -> tuple:
    """Numeric sort key: "1.2.13.dfsg-1" -> (1, 2, 13); "1_1_1d" -> (1, 1, 1, 'd'); epoch dropped."""
    v = v.split(":", 1)[1] if re.match(r"^\d+:", v) else v
    m = re.match(r"v?(\d+(?:[._]\d+)*)([a-z])?(?![a-z])", v)
    if not m:
        return ()
    nums = tuple(int(x) for x in re.split(r"[._]", m.group(1)))
    return nums + ((m.group(2),) if m.group(2) else ())


def floors(version_defs: list[str], lib_names: tuple[str, ...] = ()) -> dict[str, tuple[str, str]]:
    """signature id -> (highest release floor, the node that gives it). With ``lib_names`` (soname, file
    name), only nodes the project's own libraries define count."""
    out: dict[str, tuple[str, str]] = {}
    # glibc's libraries define only GLIBC_* nodes: libxcrypt's libcrypt.so.1 defines GLIBC_2.2.5 beside its own
    # XCRYPT_2.0 for binaries linked against glibc's old libcrypt
    prefixes = {m.group(1) for m in map(_NODE.match, version_defs) if m}
    shim = prefixes - {"GLIBC"}
    # eudev's libudev (libudev.so.1.6.x) defines the same LIBUDEV_183..LIBUDEV_215 nodes as systemd's: only a node
    # systemd added after eudev forked (LIBUDEV_247, LIBUDEV_251) says the library is systemd's
    udev = [vkey(m.group(2)) for m in map(_NODE.match, version_defs) if m and m.group(1) == "LIBUDEV"]
    udev_shared = bool(udev) and max(udev) <= (UDEV_SHARED_MAX,)
    for node in version_defs:
        m = _NODE.match(node)
        if not m or m.group(1) not in NODES:
            continue
        if m.group(1) == "GLIBC" and shim:
            continue
        if m.group(1) == "LIBUDEV" and udev_shared:
            continue
        if lib_names and not any(_OWN[m.group(1)].match(x) for x in lib_names if x):
            continue
        name = NODES[m.group(1)]
        ver = m.group(2).replace("_", ".")
        if name not in out or vkey(ver) > vkey(out[name][0]):
            out[name] = (ver, node)
    return out


# Version nodes that carry a project's exact release, defined by its private libraries and required by every
# binary of the same build that links them (only the project's own build links its private libraries):
# Samba's "SAMBA_4.22.11_PRIVATE_SAMBA" (a distribution's vendor suffix may follow the release)
EXACT = {re.compile(r"^SAMBA_(\d+\.\d+\.\d+)(?:_[A-Z0-9_.]+)?_PRIVATE_SAMBA$"): "samba"}


def exact_releases(nodes: list[str]) -> dict[str, tuple[str, str]]:
    """signature id -> (release, node) for nodes that state a release exactly; one release per project only."""
    found: dict[str, dict[str, str]] = {}
    for node in nodes:
        for rx, sid in EXACT.items():
            m = rx.match(node)
            if m:
                found.setdefault(sid, {}).setdefault(m.group(1), node)
    return {sid: (next(iter(v)), next(iter(v.values()))) for sid, v in found.items() if len(v) == 1}


def detect_symbol_versions(view, facts) -> list[Candidate]:
    from ..rules.index import get_database
    sigs = get_database().signatures
    out: list[Candidate] = []
    seen: set[str] = set()
    for n in view.leaf_files():
        with item(facts, n.path):
            if n.fmt != "elf" or not n.sha256 or n.sha256 in seen:
                continue
            seen.add(n.sha256)
            ef = facts.elf(n) or {}
            defs = ef.get("version_defs") or []
            needs = [v for rec in ef.get("version_needs") or [] if isinstance(rec, dict) for v in rec.get("versions") or []]
            for sid, (ver, node) in sorted(exact_releases([*defs, *needs]).items()):
                sig = sigs.get(sid)
                if sig is not None:
                    out.append(Candidate(
                        name=sig.name, version=ver, type=sig.type, origin=ORIGIN_OSS, purl_type=sig.purl_type or "generic",
                        supplier=sig.supplier, cpe=sig.cpe, licenses=[sig.license] if sig.license else [],
                        files=[n.path], owns_files=False, group_key=f"sig:{sid}",
                        evidence=[Evidence("elf:symbol-versions", f"symbol version {node} states the release", n.path,
                                           node, 0.8)],
                        properties={"firmbom:version_basis": "ELF symbol version naming the exact release"}))
            if not defs:
                continue
            names = (str(ef.get("soname") or ""), n.path.rsplit("/", 1)[-1])
            for sid, (ver, node) in sorted(floors(defs, names).items()):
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
