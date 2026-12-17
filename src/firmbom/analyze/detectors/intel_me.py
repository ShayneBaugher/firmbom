"""Intel Management Engine family firmware (ME, CSME, TXE, SPS) inside SPI flash images.

The ME region of a PC/server/automotive SPI image carries code partitions signed with ``$MN2`` manifests.
A manifest header (little-endian) is::

    0x00 type (4)   0x04 header length in dwords   0x08 header version   0x10 vendor (0x8086)
    0x14 date (BCD yyyymmdd)   0x1C "$MN2"   0x24 major  0x26 minor  0x28 hotfix  0x2A build (u16 each)

CSE firmware (CSME 11+, TXE 3+, SPS 4+) wraps partitions in ``$CPD`` directories whose header names the
partition (FTPR, NFTP, RBEP, ...); the ``$FPT`` table at the start of the region lists all partitions.
The version reported is the one most manifests carry (all code partitions of a build normally agree).
Only raw images outside any file system are read, so the cost stays at one byte search per image.
"""

from __future__ import annotations

import mmap
import re
import struct
from collections import Counter

from ...model import Candidate, Evidence
from ._util import item

TAG_MN2 = b"$MN2"
TAG_CPD = b"$CPD"
TAG_FPT = b"$FPT"
MAX_IMAGE = 128 << 20
MIN_IMAGE = 4096
MAX_MANIFESTS = 256
_NAME = re.compile(rb"^[A-Z0-9$][A-Z0-9_$]{2,3}$")


def parse_manifest(buf, tag_at: int) -> dict | None:
    """The version fields of the ``$MN2`` manifest whose tag is at ``tag_at``; None if it is not one."""
    base = tag_at - 0x1C
    if base < 0 or base + 0x2C > len(buf):
        return None
    mtype, hlen, hver, _flags, vendor, date = struct.unpack_from("<IIIIII", buf, base)
    if mtype != 4 or vendor != 0x8086 or hlen not in (0xA1, 0xE1, 0x121) or hver not in (0x10000, 0x21000):
        return None
    major, minor, hotfix, build = struct.unpack_from("<HHHH", buf, base + 0x24)
    if not 0 < major < 64 or minor > 99 or hotfix > 999:
        return None
    ds = f"{date:08x}"
    return {"offset": base, "version": f"{major}.{minor}.{hotfix}.{build}", "major": major,
            "date": f"{ds[:4]}-{ds[4:6]}-{ds[6:]}" if ds.isdigit() else None}


def _cpd_names(buf) -> list[str]:
    names = set()
    for m in re.finditer(re.escape(TAG_CPD), buf):
        name = bytes(buf[m.start() + 0xC:m.start() + 0x10]).rstrip(b"\0")
        if _NAME.match(name):
            names.add(name.decode())
    return sorted(names)


def _fpt_names(buf) -> list[str]:
    at = buf.find(TAG_FPT)
    if at < 0 or at + 0x20 > len(buf):
        return []
    count = struct.unpack_from("<I", buf, at + 4)[0]
    if not 0 < count <= 64 or at + 0x20 + count * 0x20 > len(buf):
        return []
    names = []
    for i in range(count):
        name = bytes(buf[at + 0x20 + i * 0x20:at + 0x24 + i * 0x20]).rstrip(b"\0")
        if not _NAME.match(name):
            return []  # not a partition table after all
        names.append(name.decode())
    return sorted(set(names))


def scan_me(buf) -> dict | None:
    """ME facts of an image buffer: version (most common manifest version), manifests, partitions."""
    found = []
    pos = 0
    while len(found) < MAX_MANIFESTS:
        at = buf.find(TAG_MN2, pos)
        if at < 0:
            break
        pos = at + 4
        info = parse_manifest(buf, at)
        if info:
            found.append(info)
    if not found:
        return None
    counts = Counter(f["version"] for f in found)
    best = max(counts.values())
    key = lambda v: tuple(int(x) for x in v.split("."))  # noqa: E731
    version = max((v for v, c in counts.items() if c == best), key=key)
    first = min((f for f in found if f["version"] == version), key=lambda f: f["offset"])
    return {"version": version, "major": first["major"], "date": first["date"], "offset": first["offset"],
            "manifests": len(found), "versions": sorted(counts, key=key),
            "cpd_partitions": _cpd_names(buf), "fpt_partitions": _fpt_names(buf)}


def _family(info: dict) -> tuple[str, str]:
    """(component name, description). Majors 11+ are CSME; lower majors are shared by ME, TXE and SPS."""
    if info["major"] >= 11:
        return "intel-csme-firmware", "Intel Converged Security and Management Engine firmware"
    return "intel-me-firmware", "Intel Management Engine family firmware (ME/TXE/SPS)"


def detect_intel_me(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    seen: set[str] = set()
    for n in view.files():
        with item(facts, n.path):
            size = n.size or 0
            if n.root is not None or n.sha256 in seen or not MIN_IMAGE <= size <= MAX_IMAGE or n.fmt == "elf":
                continue
            seen.add(n.sha256)
            try:
                with open(view.blob_path(n), "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    if mm.find(TAG_MN2) < 0:
                        continue
                    info = scan_me(mm)
            except (OSError, ValueError, struct.error):
                continue
            if not info:
                continue
            name, desc = _family(info)
            props = {"firmbom:intel_me_manifests": str(info["manifests"])}
            if info["date"]:
                props["firmbom:intel_me_build_date"] = info["date"]
            if len(info["versions"]) > 1:
                props["firmbom:intel_me_versions"] = ", ".join(info["versions"])
            parts = info["fpt_partitions"] or info["cpd_partitions"]
            if parts:
                props["firmbom:intel_me_partitions"] = " ".join(parts)
            out.append(Candidate(
                name=name, version=info["version"], type="firmware", supplier="Intel Corporation",
                origin="proprietary", licenses=["LicenseRef-proprietary"], purl_type="generic", files=[n.path],
                group_key=f"intel-me:{info['version']}", owns_files=False, properties=props, description=desc,
                evidence=[Evidence("intel-me:manifest", f"$MN2 manifest version {info['version']}",
                                   f"{n.path}#0x{info['offset']:x}",
                                   f"$MN2 {info['version']}, {info['manifests']} manifests"
                                   + (f", partitions {' '.join(parts)}" if parts else ""), 0.95)]))
    return out


DETECTORS = [detect_intel_me]
