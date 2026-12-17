"""CPU microcode updates shipped in the image: BIOS/UEFI firmware volumes, /lib/firmware/intel-ucode, amd-ucode.

Each Intel update (checksum-validated) is a (CPUID, platform flags, revision, date); each AMD patch in a
Linux container is a (CPUID via the equivalence table, patch level, date). Updates are reported per
bundle (a directory of loose update files, or one firmware file): one ``intel-microcode`` /
``amd-microcode`` component whose version is the newest update date (as Linux microcode packages are
versioned), listing every update as a property. Which revision a CPU runs decides its exposure to CPU
vulnerabilities.
"""

from __future__ import annotations

import posixpath
import re

from ...model import Candidate, Evidence
from ..microcode import AMD_MAGIC, find_updates, parse_amd_container
from ._util import item

MAX_SCAN = 64 << 20
MAX_LIST = 16000
_HINT = re.compile(r"(?i)(?:^|/)(?:intel-ucode|amd-ucode|microcode|ucode)(?:/|[^/]*$)|"
                   r"(?:bios|uefi|ovmf|edk2|coreboot)[^/]*\.(?:fd|rom|bin|cap)$")
_LOOSE_DIR = re.compile(r"(?i)/(?:intel|amd)-ucode(?:-with-caveats)?$")
_VENDORS = {"intel": ("intel-microcode", "Intel Corporation"),
            "amd": ("amd-microcode", "Advanced Micro Devices, Inc.")}


def _describe(vendor: str, key: tuple) -> str:
    if vendor == "intel":
        c, pf, r = key
        return f"cpuid 0x{c:05x} pf 0x{pf:x} rev 0x{r:x}"
    c, eq, r = key
    return (f"cpuid 0x{c:08x}" if c else f"equiv 0x{eq:04x}") + f" patch 0x{r:08x}"


def detect_microcode(view, facts) -> list[Candidate]:
    bundles: dict[tuple[str, str], dict] = {}
    seen: set[str] = set()
    for n in view.leaf_files():
        with item(facts, n.path):
            if not n.sha256 or n.sha256 in seen or not (64 <= (n.size or 0) <= MAX_SCAN) or n.fmt == "elf":
                continue
            if n.root is not None and not _HINT.search(n.rel or n.path):
                continue  # inside a filesystem only microcode locations and BIOS/UEFI images are scanned
            seen.add(n.sha256)
            try:
                buf = view.read(n, MAX_SCAN)
            except OSError:
                continue
            if buf[:4] == AMD_MAGIC.to_bytes(4, "little"):
                vendor = "amd"
                ups = {(u["cpuid"] or 0, u["equiv_id"], u["revision"]): (u["date"] or "", u["offset"])
                       for u in parse_amd_container(buf)}
            else:
                vendor = "intel"
                ups = {(u["cpuid"], u["platform_flags"], u["revision"]): (u["date"], u["offset"])
                       for u in find_updates(buf)} if len(buf) >= 2048 else {}
            if not ups:
                continue
            d = posixpath.dirname(n.path)
            b = bundles.setdefault((vendor, d if _LOOSE_DIR.search(d) else n.path), {"updates": {}, "files": []})
            b["files"].append(n.path)
            for k, (date, off) in ups.items():
                b["updates"].setdefault(k, (date, n.path, off))
    out: list[Candidate] = []
    for vendor, key in sorted(bundles):
        b = bundles[(vendor, key)]
        name, supplier = _VENDORS[vendor]
        ups = sorted(b["updates"].items())
        newest = max(date for date, _p, _o in b["updates"].values())
        listed = "; ".join(f"{_describe(vendor, k)} {date}".rstrip() for k, (date, _p, _o) in ups)
        k0, (d0, p0, o0) = ups[0]
        out.append(Candidate(
            name=name, version=newest.replace("-", "") or None, type="firmware", supplier=supplier,
            origin="proprietary", licenses=["LicenseRef-proprietary"], purl_type="generic",
            files=sorted(b["files"]), group_key=f"ucode:{vendor}:{key}", owns_files=False,
            evidence=[Evidence(f"microcode:{vendor}",
                               "checksum-valid Intel microcode update header" if vendor == "intel"
                               else "AMD microcode container patch section",
                               f"{p0}#0x{o0:x}", f"{_describe(vendor, k0)} {d0}".rstrip(), 0.95)],
            properties={"firmbom:microcode_updates": str(len(ups)), "firmbom:microcode_list": listed[:MAX_LIST]},
            description="CPU microcode updates"))
    return out


DETECTORS = [detect_microcode]
